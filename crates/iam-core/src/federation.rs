//! Enterprise directory and assertion contracts. No network access or runtime wiring.
use crate::realm::RealmSlug;

pub mod active_directory;
pub mod ldap;
pub mod saml;
pub mod scim;

/// A lowercase ASCII name with at least two labels. Never an IP address.
fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| RealmSlug::parse(label).is_ok())
        && host
            .rsplit_once('.')
            .is_some_and(|(_, top)| top.bytes().all(|b| b.is_ascii_lowercase()))
}
