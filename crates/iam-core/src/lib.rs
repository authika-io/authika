#![forbid(unsafe_code)]

//! Domain and internal persistence boundary.

pub const PRODUCT_NAME: &str = "Authika";

pub mod analytics;
pub mod flow;
pub mod organization;
pub mod postgres;
pub mod readiness;
pub mod realm;
pub mod session;
