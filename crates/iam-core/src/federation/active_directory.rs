//! Active Directory profile for the LDAP federation policy. Supports direct
//! LDAP to a domain controller of one domain. No forest or trust traversal.
use super::{
    dns_name,
    ldap::{Config, Dn, Entry, Profile, Settings},
};
use crate::password_policy::history::Denied;
use uuid::Uuid;

/// Subject, login and group membership come first, as in every profile.
pub(super) const ATTRIBUTES: [&str; 5] = [
    "objectGUID",
    "sAMAccountName",
    "memberOf",
    "userAccountControl",
    "accountExpires",
];

const ACCOUNT_DISABLED: u32 = 0x2;
const NORMAL_ACCOUNT: u32 = 0x200;
/// Temporary duplicate, interdomain, workstation and server trust accounts.
const SPECIAL_ACCOUNTS: u32 = 0x100 | 0x800 | 0x1000 | 0x2000;
/// Seconds between 1601-01-01 and 1970-01-01.
const EPOCH_OFFSET: u64 = 11_644_473_600;
const TICKS_PER_SECOND: u64 = 10_000_000;

/// The host must be a controller directly inside the domain, and every
/// configured name must belong to that domain.
pub fn config(settings: Settings, domain: &str) -> Result<Config, Denied> {
    let controller = settings
        .host
        .strip_suffix(domain)
        .and_then(|h| h.strip_suffix('.'))
        .ok_or(Denied)?;
    // Global catalog replicas omit attributes that this mapping relies on.
    if !dns_name(domain) || controller.contains('.') || matches!(settings.port, 3268 | 3269) {
        return Err(Denied);
    }
    let names = [&settings.bind_dn, &settings.base_dn]
        .into_iter()
        .chain(settings.groups.iter().map(|(name, _)| name));
    for name in names {
        if !Dn::parse(name)?.in_domain(domain) {
            return Err(Denied);
        }
    }
    Config::build(settings, Profile::ActiveDirectory)
}

/// objectGUID stores its first three fields in little-endian order.
pub(super) fn guid(bytes: &[u8]) -> Result<Uuid, Denied> {
    let id = Uuid::from_bytes_le(bytes.try_into().map_err(|_| Denied)?);
    if id.is_nil() {
        return Err(Denied);
    }
    Ok(id)
}

/// Missing or malformed status is an error, never an enabled account. The
/// controller itself enforces lockout and password expiry during the bind.
pub(super) fn enabled(entry: &Entry, now: u64) -> Result<bool, Denied> {
    let number = |name| {
        let text = entry.text(name)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denied);
        }
        text.parse::<u64>().map_err(|_| Denied)
    };
    let control = u32::try_from(number("userAccountControl")?).map_err(|_| Denied)?;
    let expires = number("accountExpires")?;
    if expires > i64::MAX as u64 {
        return Err(Denied);
    }
    let current = now
        .checked_add(EPOCH_OFFSET)
        .and_then(|s| s.checked_mul(TICKS_PER_SECOND))
        .ok_or(Denied)?;
    // Zero means never, as does the largest signed value.
    Ok(control & (ACCOUNT_DISABLED | SPECIAL_ACCOUNTS) == 0
        && control & NORMAL_ACCOUNT != 0
        && (expires == 0 || expires > current))
}

#[cfg(test)]
mod tests;
