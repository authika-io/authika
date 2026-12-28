#![forbid(unsafe_code)]

//! Domain and internal persistence boundary.

pub mod roles;

pub const PRODUCT_NAME: &str = "Authika";

pub mod accounts;
pub mod activation;
pub mod agents;
pub mod analytics;
pub mod approvals;
pub mod attributes;
pub mod audit_events;
pub mod authorization;
pub mod branding;
pub mod broker;
pub mod cache;
pub mod client_secrets;
pub mod delegation;
pub mod devices;
pub mod domains;
pub mod email_challenge;
pub mod federation;
pub mod flow;
pub mod form_binding;
pub mod grants;
pub mod impersonation;
pub mod legacy_password;
pub mod localization;
pub mod mfa_recovery;
pub mod notifications;
pub mod organization;
pub mod password_policy;
pub mod plugin_catalog;
pub mod postgres;
pub mod privileged;
pub mod rate_limit;
pub mod readiness;
pub mod realm;
pub mod session;
pub mod signing;
pub mod step_up;
