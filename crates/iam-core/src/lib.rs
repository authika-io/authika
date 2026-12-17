#![forbid(unsafe_code)]

//! Domain and internal persistence boundary.

pub const PRODUCT_NAME: &str = "Authika";

pub mod realm;
pub mod postgres;
