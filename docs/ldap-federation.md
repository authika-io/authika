# LDAP and Active Directory federation (#222, #223)

[`Federation`](../crates/iam-core/src/federation/ldap.rs) decides which
directory entries become local accounts and who may sign in. It opens no
connection. A trusted `Client` must supply TLS, LDAP and secret handling. All
tests use an in-memory directory, so a real TLS handshake, bind and server
have not been exercised.

## Connection rules

Configuration accepts LDAPS or StartTLS, a DNS host name, a trust anchor, a
bind name and an opaque secret reference. Plain LDAP, IP addresses and
incomplete settings are rejected. The client reports what its TLS library
verified. Unless the host and anchor match and the version is TLS 1.2 or later,
the exchange ends before a search or password is sent.

The client must refuse referrals and downgrade, bound time and size, and check
the user's password on a separate connection. An empty password is rejected
first, because LDAP servers treat it as an anonymous bind that succeeds.

## Synchronization

| Directory state | Local effect |
| --- | --- |
| New active entry | A new account with a random ID |
| Changed login or mapped group | The same account is updated |
| Missing or disabled entry | The account is closed, groups are cleared and sessions end |
| Entry returns with the same subject | The same account reopens |
| Known login with a different subject | A new account, never the old one |

Entries are matched by `entryUUID` or `objectGUID`, never by login or email.
Only configured group names map to local groups. A login must be printable
ASCII.

A run needs a complete result. An outage, partial result, malformed entry,
duplicate subject, duplicate login or truncated group list changes nothing.
One bad entry therefore stops all updates, including deprovisioning, so alert
on failed runs. `max_deactivations` also stops a run that would close too many
accounts. Check the directory before raising it. The `Writer` applies all
changes in one transaction and must refuse logins held by other local accounts.

Sign-in requires a synchronized, active link and rechecks the entry before the
password bind. A disabled entry is refused at once. Existing sessions end only
at the next run, so its interval is the longest revocation delay. An unknown
login skips the bind and answers faster. Apply rate limits and equalize
response times to avoid revealing which logins exist.

## Supported Active Directory topology

One domain in one forest is supported, reached directly on a writable or
read-only domain controller. `active_directory::config` requires a controller
directly inside the domain, and the bind, base and group names must use its
`dc` components.

| Topic | Behavior |
| --- | --- |
| Global catalog, child domains and trusts | Rejected. Configure one connection per domain. |
| Login | `sAMAccountName` only, not `userPrincipalName` |
| Disabled and expired accounts | Read from `userAccountControl` and `accountExpires`. Missing values deny. |
| Lockout, password expiry and logon hours | Enforced by the controller during the bind |
| Computer and trust accounts | Never provisioned |
| Groups | Direct `memberOf` only. Nested groups and the primary group are not resolved. |
| Large memberships | A ranged `memberOf` result stops the run |
| Kerberos, NTLM and certificate sign-in | Not supported |

Give the bind account read access to the listed attributes and nothing else.

Run `cargo test --locked -p iam-core --lib federation::ldap` and
`cargo test --locked -p iam-core --lib federation::active_directory`. The tests
cover configuration, TLS evidence, filter escaping, name comparison, mapping,
deprovisioning, outage, recovery, competing runs and account status. Before
runtime use, approve an LDAP client dependency, test it against a disposable
directory with valid and invalid certificates, and obtain human security review.
