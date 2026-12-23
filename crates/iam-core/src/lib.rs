#![forbid(unsafe_code)]

//! Domain and internal persistence boundary.

pub mod roles;

pub const PRODUCT_NAME: &str = "Authika";

pub mod analytics;
pub mod attributes;
pub mod cache;
pub mod flow;
pub mod organization;
pub mod password_policy;
pub mod postgres;
pub mod rate_limit;
pub mod readiness;
pub mod realm;
pub mod session;
