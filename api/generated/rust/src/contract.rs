//! Generated from api/admin-demo/0.1.0.json in authika-io/authika. Do not edit.
/// Version of the administration API specification.
pub const SPEC_VERSION: &str = "0.1.0";
/// SHA-256 of that specification.
pub const SPEC_DIGEST: &str = "0a4a89c35f12b88af2514f4f7186413c5d04e6673c136cab4ea3645a1bf8a898";
pub(crate) const ENDPOINT: &str = "http://127.0.0.1:8082/api";
pub(crate) const MAX_PAGE: usize = 100;
pub(crate) const RETRYABLE: [&str; 2] = ["read", "list"];
pub(crate) const ERRORS: [(u16, &str); 6] = [
    (400, "invalid"),
    (401, "unauthorized"),
    (403, "denied"),
    (404, "not_found"),
    (409, "conflict"),
    (503, "unavailable"),
];
