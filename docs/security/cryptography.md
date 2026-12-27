# Cryptography inventory (#285)

This is an engineering self-review for a qualified human reviewer. It is not
an independent assessment. No Authika code implements a cryptographic primitive.
Versions come from Cargo.lock, so recheck them with `cargo tree --locked`.

## Algorithms and libraries

| Use | Algorithm | Library | Where |
|---|---|---|---|
| Password storage | Argon2id, 32 MiB, 3 passes, 1 lane, 16-byte salt, 32-byte output | argon2 0.5.3 | [Credential store](../../crates/iam-core/src/password_policy/credential.rs) |
| Client secret and code digests | SHA-256 over 256-bit random values | sha2 0.10.9 | [Client secrets](../../crates/iam-core/src/client_secrets.rs), [grants](../../crates/iam-core/src/postgres/grants.rs) |
| ID token signatures | RS256 with 2048-bit RSA | jsonwebtoken with aws-lc-rs | [Issuer example](../../apps/server/examples/oidc/signing.rs) only |
| Database transport | TLS with certificate and hostname verification | rustls with ring | [Readiness](../../crates/iam-core/src/readiness.rs), [repository](../../crates/iam-core/src/postgres.rs) |
| Backup encryption | CMS AuthEnvelopedData, AES-256-GCM, RSA-OAEP with SHA-256 | OpenSSL 3 command | [Backup tool](../../tools/backup.sh) |
| Manifest and artifact signatures | RSA-PSS with SHA-256 and a 32-byte salt | OpenSSL 3 command | [Verifier](../../tools/verify-artifact.sh) |

An unsalted fast digest suits only high-entropy random secrets. Passwords and
recovery codes chosen by people need Argon2id.

## Entropy, custody and rotation

- Salts come from the operating system generator and failures deny the
  operation. The issuer example uses the thread generator of the rand crate
  for 256-bit codes and tokens.
- Example signing keys live in process memory and disappear on restart. The
  key generator passes the private PEM over a pipe and never writes a file.
- Production keys must stay in a managed signer under
  [ADR 0004](../adr/0004-keys-and-extensions.md). None is selected.
- Backups use two key pairs. The backup host holds the recipient certificate
  and the signing key. Keep the decryption key offline with separate custody.
  Losing it makes every backup unreadable, so test a restore after each change.

## Key recovery exercise

Run `cargo test --locked -p authika-server --example oidc signing::` for lost,
interrupted and revoked keys. Run the [signing client](../../tests/oidc_signing.py)
for the same events over HTTP. The [control matrix](controls.md) lists the
expected results. To recover a real signer, follow this order.

1. **Lost but not exposed.** Issuance stops. Existing tokens verify until
   expiry. Install a new key and publish it before signing.
2. **Exposed or uncertain.** Revoke first, even if no replacement is available.
   Revocation ends all sessions in the realm. Then install a new key and
   require fresh sign-in. Never publish the revoked key again.
3. **Interrupted rotation.** Read the published keys before retrying. A second
   rotation is refused while the previous key is still needed by valid tokens.

## Findings

| ID | Finding | Severity | Disposition |
|---|---|---|---|
| C-1 | Two TLS and signature backends are built, ring for the server and aws-lc-rs for the example. | Low | Accept for the example. Choose one before a production issuer. |
| C-2 | The example starts the OpenSSL command found on PATH. | Medium | Block production use. A managed signer replaces it. |
| C-3 | Verifiers with a cached key set accept a revoked key until refresh. | High | Open as control KEYS-06. Block production. |
| C-4 | RS256 is the only supported signature algorithm. | Low | Required by OpenID Connect. Plan ES256 or EdDSA with key rotation. |
| C-5 | Restoring a backup writes the decrypted archive to a private temporary directory. | Medium | Restore only on an encrypted disk in the isolated recovery environment. |
