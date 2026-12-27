//! Desired objects for one server. Pure, so the same input always gives the
//! same output.
use crate::resource::{AuthikaServer, CONNECTIONS};
use k8s_openapi::api::{
    apps::v1::Deployment,
    core::v1::{Service, ServiceAccount},
    networking::v1::NetworkPolicy,
    policy::v1::PodDisruptionBudget,
};
use serde_json::{Value, json};

pub struct Children {
    pub account: ServiceAccount,
    pub service: Service,
    pub policy: NetworkPolicy,
    pub budget: PodDisruptionBudget,
    pub deployment: Deployment,
}

/// Name and UID come from the API server and are always present on objects
/// read back from it.
pub fn children(server: &AuthikaServer) -> Result<Children, serde_json::Error> {
    let name = server.metadata.name.as_deref().unwrap_or_default();
    let uid = server.metadata.uid.as_deref().unwrap_or_default();
    let spec = &server.spec;
    let selector = json!({
        "app.kubernetes.io/name": "authika",
        "app.kubernetes.io/instance": name,
    });
    let mut labels = selector.clone();
    labels["app.kubernetes.io/managed-by"] = "authika-operator".into();
    let metadata = json!({
        "name": name,
        "labels": labels,
        "ownerReferences": [{
            "apiVersion": "authika.io/v1alpha1", "kind": "AuthikaServer",
            "name": name, "uid": uid, "controller": true, "blockOwnerDeletion": true,
        }],
    });

    let mut env = vec![
        json!({"name": "AUTHIKA_BIND", "value": "0.0.0.0:8080"}),
        json!({"name": "AUTHIKA_MAX_IN_FLIGHT", "value": spec.max_in_flight.to_string()}),
        json!({"name": "AUTHIKA_DRAIN_SECONDS", "value": spec.drain_seconds.to_string()}),
    ];
    let mut egress = vec![json!({"ports": [
        {"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]})];
    let (mut mounts, mut volumes) = (vec![], vec![]);
    if let Some(database) = &spec.database {
        env.push(
            json!({"name": "AUTHIKA_DATABASE_URL", "valueFrom": {"secretKeyRef": {
            "name": database.url_secret.name, "key": database.url_secret.key}}}),
        );
        egress.push(json!({"ports": [{"protocol": "TCP", "port": database.port}]}));
        if let Some(ca) = &database.ca_config_map {
            env.push(json!({"name": "SSL_CERT_FILE",
                "value": format!("/etc/authika/ca/{}", ca.key)}));
            mounts.push(json!({"name": "ca", "mountPath": "/etc/authika/ca", "readOnly": true}));
            volumes.push(json!({"name": "ca", "configMap": {"name": ca.name}}));
        }
    }
    let probe = |path: &str, period: i32, failures: i32| {
        json!({"httpGet": {"path": path, "port": "http"}, "periodSeconds": period,
               "timeoutSeconds": 3, "failureThreshold": failures})
    };
    let pod = json!({
        "serviceAccountName": name,
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        // Drain delay, ten seconds to finish requests and a margin.
        "terminationGracePeriodSeconds": spec.drain_seconds + 15,
        "securityContext": {
            "runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "topologySpreadConstraints": [{
            "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
            "whenUnsatisfiable": "ScheduleAnyway", "labelSelector": {"matchLabels": selector},
        }],
        "containers": [{
            "name": "server",
            "image": spec.image,
            "securityContext": {
                "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
                "capabilities": {"drop": ["ALL"]},
            },
            "env": env,
            "ports": [{"name": "http", "containerPort": 8080}],
            "startupProbe": probe("/health/startup", 1, 30),
            "livenessProbe": probe("/health/live", 10, 3),
            "readinessProbe": probe("/health/ready", 2, 1),
            "resources": {
                "requests": {"cpu": "100m", "memory": "64Mi"},
                "limits": {"cpu": "1", "memory": "256Mi"},
            },
            "volumeMounts": mounts,
        }],
        "volumes": volumes,
    });
    let build = |spec: Value| json!({"metadata": metadata, "spec": spec});
    Ok(Children {
        account: serde_json::from_value(
            json!({"metadata": metadata, "automountServiceAccountToken": false}),
        )?,
        service: serde_json::from_value(build(json!({
            "type": "ClusterIP", "selector": selector,
            "ports": [{"name": "http", "protocol": "TCP", "port": 80, "targetPort": "http"}],
        })))?,
        policy: serde_json::from_value(build(json!({
            "podSelector": {"matchLabels": selector},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"ports": [{"protocol": "TCP", "port": "http"}]}],
            "egress": egress,
        })))?,
        budget: serde_json::from_value(build(json!({
            "maxUnavailable": 1, "selector": {"matchLabels": selector},
        })))?,
        deployment: serde_json::from_value(build(json!({
            "replicas": spec.replicas,
            "revisionHistoryLimit": 5,
            "strategy": {"type": "RollingUpdate",
                         "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}},
            "selector": {"matchLabels": selector},
            "template": {"metadata": {"labels": labels}, "spec": pod},
        })))?,
    })
}

/// The schema enforces this too. Checking again keeps the bound even when
/// someone installs an edited schema.
pub fn fits_budget(server: &AuthikaServer) -> bool {
    let spec = &server.spec;
    spec.database.as_ref().is_none_or(|database| {
        i64::from(spec.replicas + 1) * i64::from(CONNECTIONS)
            <= i64::from(database.connection_budget)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(spec: Value) -> AuthikaServer {
        serde_json::from_value(json!({
            "apiVersion": "authika.io/v1alpha1", "kind": "AuthikaServer",
            "metadata": {"name": "demo", "uid": "u-1"}, "spec": spec,
        }))
        .unwrap()
    }

    #[test]
    fn repeats_exactly_and_marks_ownership() {
        let server = server(json!({"image": "authika-server:one"}));
        let (first, second) = (children(&server).unwrap(), children(&server).unwrap());
        assert_eq!(first.deployment, second.deployment);
        let owner = &first.deployment.metadata.owner_references.unwrap()[0];
        assert_eq!((owner.uid.as_str(), owner.controller), ("u-1", Some(true)));
    }

    #[test]
    fn passes_credentials_by_reference() {
        let server = server(json!({"image": "authika-server:one", "database": {
            "urlSecret": {"name": "db", "key": "url"},
            "caConfigMap": {"name": "db-ca", "key": "ca.pem"}}}));
        let pod = serde_json::to_value(children(&server).unwrap().deployment).unwrap();
        let env = &pod["spec"]["template"]["spec"]["containers"][0]["env"];
        assert_eq!(
            env[3]["valueFrom"]["secretKeyRef"],
            json!({"name": "db", "key": "url"})
        );
        assert!(env[3]["value"].is_null());
        assert_eq!(env[4]["value"], "/etc/authika/ca/ca.pem");
    }

    #[test]
    fn bounds_connections() {
        let spec = |replicas: i32, budget: i32| {
            server(json!({"image": "a:b", "replicas": replicas, "database": {
                "urlSecret": {"name": "db", "key": "url"}, "connectionBudget": budget}}))
        };
        assert!(fits_budget(&spec(4, 55)));
        assert!(!fits_budget(&spec(4, 54)));
        assert!(fits_budget(&server(
            json!({"image": "a:b", "replicas": 50})
        )));
    }
}
