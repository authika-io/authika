# LDAP and Active Directory federation (#222, #223)

[`Federation`](../crates/iam-core/src/federation/ldap.rs) decides which
directory entries become local accounts and who may sign in.
[`Connector`](../crates/iam-core/src/federation/ldap/client.rs) is the network
client behind it. No server route uses either one yet.

The client is tested against OpenLDAP 2.6 and a Samba 4.19 domain controller,
which implements the Active Directory schema and account rules. Microsoft
Active Directory itself has not been tested. A synthetic server covers the
faults that real servers do not produce on request.

## Connection rules

Configuration accepts LDAPS or StartTLS, a DNS host name, a trust anchor, a
bind name and an opaque secret reference. Plain LDAP, IP addresses and
incomplete settings are rejected. The client reports what its TLS library
verified. Unless the host and anchor match and the version is TLS 1.2 or later,
the exchange ends before a search or password is sent.

The client must refuse referrals and downgrade, bound time and size, and check
the user's password on a separate connection. An empty password is rejected
first, because LDAP servers treat it as an anonymous bind that succeeds.

## The network client

`Connector` uses ldap3 0.12.1 and rustls 0.23.49 with the ring provider. The
caller resolves the trust anchor and bind secret for the configured realm and
directory. Supply those two IDs in `Material` along with both references. All
four must match before the connector opens a socket. The resolver is trusted
to check access to the actual material. Scope IDs alone do not prove access.

A connection prepared for a search is consumed on the first attempt. Changing
the settings, directory profile or search base between connection and search
fails before the reader bind. Password checks require a user DN below the
configured base. Passwords must be nonempty, free of NUL bytes and at most
1024 bytes long.

- Only the supplied root certificates are trusted, never the system store. The
  chain, validity dates and host name are checked on every connection, and no
  option turns this off.
- Revocation lists and OCSP are not checked. Replace the trust anchor to
  withdraw trust in a compromised certificate.
- With StartTLS nothing but the upgrade request is sent in plaintext, and
  anything the server sent early is discarded. Prefer LDAPS, because the
  unencrypted first exchange can be blocked by an attacker.
- Results are read in pages. An error on any page, a referral, too many entries
  or a missing paging control makes the run fail. The server must support the
  paged results control (RFC 2696).
- One time limit covers each connection, search or password check as a whole.
- ldap3 panics on some malformed replies. The client contains the panic and
  reports a failure, but the panic message can put directory data in standard
  error, so treat that output as sensitive.
- ldap3 does not limit the size of a single reply. A hostile directory could
  use memory until the time limit ends, so keep the limit short.
- Calls block. Run them on a blocking thread in an async service. Use `pinned`
  to connect to an approved address instead of resolving the host name.

The ring provider has no post-quantum key exchange, for which rustls marks it
as deprecated. It is kept because the database client already uses it.

## Synchronization

| Directory state | Local effect |
| --- | --- |
| New active entry | A new account with a random ID |
| Changed login or newly mapped group | The same account is updated |
| Removed mapped group | Keep the account active and end sessions with stale claims |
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
password bind. A disabled entry, a renamed login or a missing previously
mapped group blocks sign-in immediately. Sessions with removed privileges end
at the next successful sync. A failed sync extends that delay, so monitor
the age of the last successful run and plan an emergency revocation path. An unknown
login skips the bind and answers faster. Apply rate limits and equalize
response times to avoid revealing which logins exist.

## Supported Active Directory topology

One domain in one forest is supported, reached directly on a writable or
read-only domain controller. `active_directory::config` requires a controller
directly inside the domain, and the bind, base and group names must use its
`dc` components as a contiguous suffix, with one component per DNS label.

| Topic | Behavior |
| --- | --- |
| Global catalog, child domains and trusts | Rejected. Configure one connection per domain. |
| Login | `sAMAccountName` only, not `userPrincipalName` |
| Disabled and expired accounts | Read from `userAccountControl` and `accountExpires`. Missing values deny. |
| Lockout, password expiry and logon hours | Enforced by the controller during the bind |
| Computer, temporary duplicate and trust accounts | Never provisioned, even if the normal-account flag is also set |
| Groups | Direct `memberOf` only. Nested groups and the primary group are not resolved. |
| Large memberships | A ranged `memberOf` result stops the run |
| Kerberos, NTLM and certificate sign-in | Not supported |

OpenLDAP returns at most 500 entries to a client by default, which stops the
run in a larger directory. Raise the limit for the bind account only, for
example with `limits dn.exact="cn=reader,dc=example,dc=com" size=unlimited`.
Group mapping needs the `memberof` overlay.

Use an organizational unit as the base. A search from the domain root returns
referrals to other partitions, which stop the run.

Give the bind account read access to the listed attributes and nothing else.

Run `cargo test --locked -p iam-core --lib federation::ldap` and
`cargo test --locked -p iam-core --lib federation::active_directory`. The tests
cover configuration, TLS evidence, filter escaping, name comparison, mapping,
deprovisioning, stale group claims, outage, recovery, competing runs and
account status. The client tests need the `openssl` command to make short-lived
certificates. They cover
LDAPS, StartTLS refusal and injection, an unknown issuer, a wrong host name, an
expired certificate, wrong passwords, paging, partial results, malformed
replies, timeouts and reuse of secret handles across realms or directories.
Obtain human security review before runtime use.

`tests/ldap/live.sh` runs the same client against real OpenLDAP and Samba
servers with synthetic users. It covers 1,100 entries, both transports, wrong
roots, names and passwords, group removal, disabled, expired and deleted
accounts, domain-root referrals, outage and recovery. It needs root and changes
system directories, so use a disposable machine. CI runs it in `directory.yml`.
