//! The declarative interface. Generated schemas reject invalid input at the
//! API server, before the operator ever sees it.
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::{CustomResource, KubeSchema};
use serde::{Deserialize, Serialize};

/// Ten repository connections and one for readiness.
pub const CONNECTIONS: i32 = 11;
/// Holds the object until an operator confirms its deletion.
pub const FINALIZER: &str = "authika.io/deletion-guard";
/// Must carry the UID of the very object that should go away.
pub const CONFIRM: &str = "authika.io/confirm-deletion";

// Clippy reads the repeated column types as duplicates.
#[allow(clippy::duplicated_attributes)]
#[derive(CustomResource, KubeSchema, Serialize, Deserialize, Clone, Debug)]
#[kube(
    group = "authika.io",
    version = "v1alpha1",
    kind = "AuthikaServer",
    namespaced,
    status = "AuthikaServerStatus",
    shortname = "authika",
    printcolumn(
        name = "Ready",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].status"
    ),
    printcolumn(
        name = "Reason",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].reason"
    ),
    printcolumn(
        name = "Replicas",
        type_ = "integer",
        json_path = ".status.readyReplicas"
    )
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[x_kube(validation = Rule::new("!has(self.database) || (self.replicas + 1) * 11 <= self.database.connectionBudget")
    .message("a rollout could open more connections than database.connectionBudget"))]
pub struct AuthikaServerSpec {
    /// Image with an explicit tag or digest.
    #[x_kube(validation = Rule::new("self.matches('^[a-z0-9][a-z0-9._:/-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[0-9a-f]{64})$') && !self.endsWith(':latest')")
        .message("use an explicit tag other than latest, or a sha256 digest"))]
    #[schemars(length(max = 512))]
    pub image: String,
    #[serde(default = "replicas")]
    #[schemars(range(min = 1, max = 50))]
    pub replicas: i32,
    /// Omit to run the health endpoints without a database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Database>,
    #[serde(default = "drain_seconds")]
    #[schemars(range(min = 0, max = 60))]
    pub drain_seconds: i32,
    #[serde(default = "max_in_flight")]
    #[schemars(range(min = 1, max = 4096))]
    pub max_in_flight: i32,
}

#[derive(KubeSchema, Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Database {
    /// Secret in the same namespace that holds the connection URL. The
    /// operator passes the reference on and cannot read the value.
    pub url_secret: KeyRef,
    /// PEM bundle of a private CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_config_map: Option<KeyRef>,
    #[serde(default = "port")]
    #[schemars(range(min = 1, max = 65535))]
    pub port: i32,
    /// Connections PostgreSQL reserves for this server.
    #[serde(default = "connection_budget")]
    #[schemars(range(min = 22, max = 10000))]
    pub connection_budget: i32,
}

#[derive(KubeSchema, Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct KeyRef {
    #[schemars(length(min = 1, max = 253))]
    pub name: String,
    #[schemars(length(min = 1, max = 253), regex(pattern = r"^[A-Za-z0-9._-]+$"))]
    pub key: String,
}

#[derive(KubeSchema, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AuthikaServerStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub ready_replicas: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

fn replicas() -> i32 {
    2
}
fn drain_seconds() -> i32 {
    5
}
fn max_in_flight() -> i32 {
    256
}
fn port() -> i32 {
    5432
}
fn connection_budget() -> i32 {
    60
}
