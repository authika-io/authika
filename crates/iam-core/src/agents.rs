//! Non-human principals: lifecycle, scoped grants, credentials, delegation,
//! activity records and MCP tool authorization. In-memory contracts only.
//! Trusted application code resolves actors, clocks and storage. Timestamps
//! are Unix seconds.
pub mod activity;
pub mod authorization;
pub mod credentials;
pub mod delegation;
pub mod identity;
pub mod machine;
pub mod mcp;
#[cfg(test)]
mod tests;

/// The single, uninformative failure for every denied operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Denied;
