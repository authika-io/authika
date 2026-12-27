//! Drive observed objects towards the declared state.
use crate::{
    children::{Children, children, fits_budget},
    resource::{AuthikaServer, AuthikaServerStatus, CONFIRM, FINALIZER},
};
use k8s_openapi::{
    NamespaceResourceScope,
    api::apps::v1::Deployment,
    apimachinery::pkg::apis::meta::v1::{Condition, Time},
    jiff::Timestamp,
};
use kube::{
    Api, Client, Resource, ResourceExt,
    api::{Patch, PatchParams, PostParams},
    runtime::controller::Action,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{fmt::Debug, sync::Arc, time::Duration};

const MANAGER: &str = "authika-operator";
/// Watches deliver changes. This only catches a missed event.
const RESYNC: Duration = Duration::from_secs(300);

pub struct Context {
    pub client: Client,
}

#[derive(Debug)]
pub enum Error {
    Api(kube::Error),
    Build(serde_json::Error),
    /// An object of this kind and name belongs to someone else.
    Foreign(String),
    OverBudget,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Api(error) => write!(f, "Kubernetes API: {error}"),
            Self::Build(error) => write!(f, "building objects: {error}"),
            Self::Foreign(what) => write!(f, "{what} exists and is not owned by this server"),
            Self::OverBudget => {
                f.write_str("a rollout could open more connections than the budget")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<kube::Error> for Error {
    fn from(error: kube::Error) -> Self {
        Self::Api(error)
    }
}

impl Error {
    fn reason(&self) -> &'static str {
        match self {
            Self::Api(_) => "ApiError",
            Self::Build(_) => "InvalidObject",
            Self::Foreign(_) => "ForeignObject",
            Self::OverBudget => "ConnectionBudget",
        }
    }
}

pub async fn reconcile(server: Arc<AuthikaServer>, context: Arc<Context>) -> Result<Action, Error> {
    let namespace = server.namespace().unwrap_or_default();
    let servers: Api<AuthikaServer> = Api::namespaced(context.client.clone(), &namespace);
    let guarded = server.finalizers().iter().any(|f| f == FINALIZER);
    let deleting = server.meta().deletion_timestamp.is_some();

    if deleting {
        if !guarded {
            return Ok(Action::await_change());
        }
        if confirmed(&server) {
            // Owner references let the garbage collector remove the children.
            set_guard(&servers, &server, false).await?;
            return Ok(Action::await_change());
        }
        // Fall through and keep an unconfirmed server healthy.
    } else if !guarded {
        // Guard first, so no child exists without protection.
        set_guard(&servers, &server, true).await?;
        return Ok(Action::await_change());
    }

    let applied = apply_all(&server, &context.client, &namespace).await;
    let status = observe(&server, &applied, deleting);
    if server.status.as_ref() != Some(&status) {
        servers
            .patch_status(
                &server.name_any(),
                &PatchParams::default(),
                &Patch::Merge(json!({"status": status})),
            )
            .await?;
    }
    applied.map(|_| Action::requeue(RESYNC))
}

pub fn retry(server: Arc<AuthikaServer>, error: &Error, _: Arc<Context>) -> Action {
    eprintln!("{} will be retried: {error}", server.name_any());
    Action::requeue(Duration::from_secs(10))
}

/// A confirmation copied from an earlier object of the same name is void.
fn confirmed(server: &AuthikaServer) -> bool {
    server
        .uid()
        .is_some_and(|uid| server.annotations().get(CONFIRM) == Some(&uid))
}

/// Replace the finalizer list only if the object has not changed since.
async fn set_guard(
    servers: &Api<AuthikaServer>,
    server: &AuthikaServer,
    present: bool,
) -> Result<(), kube::Error> {
    let mut finalizers = server.finalizers().to_vec();
    finalizers.retain(|f| f != FINALIZER);
    if present {
        finalizers.push(FINALIZER.into());
    }
    let patch = json!({"metadata": {
        "resourceVersion": server.resource_version(), "finalizers": finalizers}});
    servers
        .patch(
            &server.name_any(),
            &PatchParams::default(),
            &Patch::Merge(patch),
        )
        .await
        .map(drop)
}

async fn apply_all(
    server: &AuthikaServer,
    client: &Client,
    namespace: &str,
) -> Result<Deployment, Error> {
    if !fits_budget(server) {
        return Err(Error::OverBudget);
    }
    let Children {
        account,
        service,
        policy,
        budget,
        deployment,
    } = children(server).map_err(Error::Build)?;
    let uid = server.uid().unwrap_or_default();
    // Restrict traffic before the first pod can exist.
    apply(client, namespace, &uid, policy).await?;
    apply(client, namespace, &uid, account).await?;
    apply(client, namespace, &uid, budget).await?;
    apply(client, namespace, &uid, service).await?;
    apply(client, namespace, &uid, deployment).await
}

/// Create the object, or correct every field this operator declares.
async fn apply<K>(client: &Client, namespace: &str, owner: &str, mut object: K) -> Result<K, Error>
where
    K: Resource<DynamicType = (), Scope = NamespaceResourceScope>
        + Clone
        + Debug
        + Serialize
        + DeserializeOwned,
{
    let api: Api<K> = Api::namespaced(client.clone(), namespace);
    let name = object.name_any();
    let Some(found) = api.get_opt(&name).await? else {
        // Unlike apply, create fails if somebody else is faster.
        let params = PostParams {
            field_manager: Some(MANAGER.into()),
            ..Default::default()
        };
        return Ok(api.create(&params, &object).await?);
    };
    let ours = found
        .owner_references()
        .iter()
        .any(|o| o.controller == Some(true) && o.uid == owner);
    if !ours {
        return Err(Error::Foreign(format!("{} {name}", K::kind(&()))));
    }
    // Refuse to patch a replacement that appeared after the check.
    object.meta_mut().uid = found.uid();
    let params = PatchParams::apply(MANAGER).force();
    Ok(api.patch(&name, &params, &Patch::Apply(&object)).await?)
}

/// Summarize in terms a person can act on. Never include object contents.
fn observe(
    server: &AuthikaServer,
    applied: &Result<Deployment, Error>,
    deleting: bool,
) -> AuthikaServerStatus {
    let previous = server.status.clone().unwrap_or_default();
    let generation = server.meta().generation;
    let (ready_replicas, ready, reason, message) = match applied {
        Ok(deployment) => {
            let seen = deployment.status.clone().unwrap_or_default();
            let current = seen.observed_generation == deployment.metadata.generation;
            let count = seen.ready_replicas.unwrap_or(0);
            let updated = seen.updated_replicas.unwrap_or(0);
            let want = server.spec.replicas;
            if current && count >= want && updated >= want {
                (count, true, "Available", String::new())
            } else {
                let message = format!("{count} of {want} replicas ready, {updated} updated");
                (count, false, "Progressing", message)
            }
        }
        // API errors can echo request content, so report only their kind.
        Err(Error::Api(_)) => (
            previous.ready_replicas,
            false,
            "ApiError",
            "the Kubernetes API refused a request, see the operator log".into(),
        ),
        Err(error) => (
            previous.ready_replicas,
            false,
            error.reason(),
            error.to_string(),
        ),
    };
    let mut conditions = vec![condition(
        &previous, generation, "Ready", ready, reason, message,
    )];
    if deleting {
        conditions.push(condition(
            &previous,
            generation,
            "DeletionBlocked",
            true,
            "ConfirmationRequired",
            format!("annotate this object with {CONFIRM} set to its UID to delete it"),
        ));
    }
    AuthikaServerStatus {
        observed_generation: generation,
        ready_replicas,
        conditions,
    }
}

fn condition(
    previous: &AuthikaServerStatus,
    generation: Option<i64>,
    type_: &str,
    value: bool,
    reason: &str,
    message: String,
) -> Condition {
    let status = if value { "True" } else { "False" };
    // Only a changed status moves the transition time.
    let since = previous
        .conditions
        .iter()
        .find(|c| c.type_ == type_ && c.status == status)
        .map(|c| c.last_transition_time.clone());
    Condition {
        type_: type_.into(),
        status: status.into(),
        reason: reason.into(),
        message,
        observed_generation: generation,
        last_transition_time: since.unwrap_or_else(now),
    }
}

/// Whole seconds, the precision the API server stores.
fn now() -> Time {
    let seconds = Timestamp::now().as_second();
    Time(Timestamp::from_second(seconds).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(metadata: serde_json::Value) -> AuthikaServer {
        serde_json::from_value(json!({
            "apiVersion": "authika.io/v1alpha1", "kind": "AuthikaServer",
            "metadata": metadata, "spec": {"image": "authika-server:one"},
        }))
        .unwrap()
    }

    #[test]
    fn deletion_needs_the_matching_uid() {
        for (annotations, expected) in [
            (json!({}), false),
            (json!({CONFIRM: "yes"}), false),
            (json!({CONFIRM: "u-1"}), false),
            (json!({CONFIRM: "u-2"}), true),
        ] {
            let object = server(json!({"name": "a", "uid": "u-2", "annotations": annotations}));
            assert_eq!(confirmed(&object), expected);
        }
    }

    #[test]
    fn unchanged_state_gives_an_unchanged_status() {
        let mut object = server(json!({"name": "a", "uid": "u", "generation": 1}));
        let deployment: Deployment = serde_json::from_value(json!({
            "metadata": {"generation": 3},
            "status": {"observedGeneration": 3, "readyReplicas": 2, "updatedReplicas": 2}
        }))
        .unwrap();
        let applied = Ok(deployment);
        let mut first = observe(&object, &applied, false);
        first.conditions[0].last_transition_time = Time(Timestamp::UNIX_EPOCH);
        object.status = Some(first.clone());
        assert_eq!(observe(&object, &applied, false), first);
        let blocked = observe(&object, &applied, true);
        assert_eq!(blocked.conditions[1].type_, "DeletionBlocked");
        let failed = observe(&object, &Err(Error::Foreign("Service a".into())), false);
        assert_eq!(failed.conditions[0].reason, "ForeignObject");
        assert_ne!(
            failed.conditions[0].last_transition_time,
            Time(Timestamp::UNIX_EPOCH)
        );
    }
}
