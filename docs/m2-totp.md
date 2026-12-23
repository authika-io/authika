# TOTP verification rehearsal

The `authenticators` integration target exercises a synthetic TOTP
factor for #119. It delegates generation and verification to
`totp-rs` 6.0.0 with the `std`, `gen_secret` and `zeroize` features.
The selected profile uses HMAC-SHA-256, eight ASCII digits and
30-second steps. A device must support that exact profile.

## Enrollment and verification

An authorized service supplies an active realm, account and unique
factor ID. Provisioning generates a private seed, borrows it once for
the pairing callback and aborts if the callback fails. The verifier
retains the library's zeroizing secret in memory. Keep the seed and
submitted values out of logs, errors and telemetry. A production
pairing channel must authenticate its recipient and require a successful
proof before enabling the factor.

Verify against the current active registration, verified primary session
and trusted server clock. Accept the current, immediately previous or
immediately following step. Reject clock regression, missing state,
foreign factors and malformed codes. The library returns the matched
step. A single mutex protects the check and advance of the highest
accepted step. After accepting an ahead-of-clock code the user must
wait until a later step. The replay record has constant size.

## Limits

The fixture has one authoritative instance per enrollment. Before
runtime integration, review secret storage, encrypted backups,
enrollment authorization, recovery, removal, attempt throttling and
clock monitoring. Store the consumed step durably and update it
atomically across all replicas with the sign-in decision. The test
adapter cannot preserve replay state across restarts. TOTP alone
does not provide phishing resistance.

Run `cargo test --locked -p iam-core --test authenticators totp::`.
The tests cover public RFC 6238 Appendix B vectors, generated pairing,
wrong scope, unavailable clock, adjacent-step boundaries, replay and
simultaneous redemption.
