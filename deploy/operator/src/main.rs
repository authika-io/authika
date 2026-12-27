//! Kubernetes operator for Authika evaluation servers. It watches a single
//! namespace and holds no permission to read secrets.
mod children;
mod reconcile;
mod resource;

use futures::StreamExt;
use k8s_openapi::api::{
    apps::v1::Deployment,
    core::v1::{Service, ServiceAccount},
    networking::v1::NetworkPolicy,
    policy::v1::PodDisruptionBudget,
};
use kube::{
    Api, Client, CustomResourceExt,
    runtime::{Controller, watcher},
};
use reconcile::{Context, reconcile, retry};
use resource::AuthikaServer;
use std::{error::Error, sync::Arc};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("crd") => {
            println!("{}", serde_json::to_string_pretty(&AuthikaServer::crd())?);
            return Ok(());
        }
        Some(_) => return Err("the only argument is crd, which prints the schema".into()),
        None => {}
    }
    let namespace = std::env::var("OPERATOR_NAMESPACE")
        .ok()
        .filter(|name| !name.is_empty())
        .ok_or("set OPERATOR_NAMESPACE to the one namespace to manage")?;
    let client = Client::try_default().await?;
    let servers: Api<AuthikaServer> = Api::namespaced(client.clone(), &namespace);
    let all = watcher::Config::default;
    eprintln!("watching AuthikaServer objects in {namespace}");
    Controller::new(servers, all())
        .owns(
            Api::<Deployment>::namespaced(client.clone(), &namespace),
            all(),
        )
        .owns(
            Api::<Service>::namespaced(client.clone(), &namespace),
            all(),
        )
        .owns(
            Api::<ServiceAccount>::namespaced(client.clone(), &namespace),
            all(),
        )
        .owns(
            Api::<NetworkPolicy>::namespaced(client.clone(), &namespace),
            all(),
        )
        .owns(
            Api::<PodDisruptionBudget>::namespaced(client.clone(), &namespace),
            all(),
        )
        .shutdown_on_signal()
        .run(reconcile, retry, Arc::new(Context { client }))
        .for_each(|_| async {})
        .await;
    Ok(())
}
