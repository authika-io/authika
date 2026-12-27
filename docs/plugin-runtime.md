# Plugin runtime, limits, contract and registry (#264, #266, #268, #269)

The [plugin host](../crates/plugin-host/src/lib.rs) runs one approved event
transform in a WebAssembly sandbox. It extends the
[plugin catalog](plugin-catalog.md) and follows
[ADR 0004](adr/0004-keys-and-extensions.md). The server does not link it.

## Order of checks

1. The registry checks the publisher, plugin, builder, source digest,
   permissions, versions, module bytes and signature.
2. The catalog publishes the approved manifest and grants one event.
3. The host compiles only approved bytes and denies every import.
4. The host reserves a slot, rechecks the registry and consumes the grant.
5. The guest runs in a new instance. No lock is held.
6. The host validates the output, then checks the registry and catalog again.
   Any change in the meantime discards the output.

A failure after step 4 spends the grant. A retry needs a new decision. A full
quota fails before step 4 and spends nothing.

## Runtime choice

| Option | Assessment on 2026-12-26 |
|---|---|
| Wasmtime 48.0.12, selected | Long-term support line with security backports, continuous fuzzing and published advisories. Fuel, epoch deadlines and memory limits match ADR 0004. It adds a compiler and about 55 locked packages. |
| Wasmi 2.0.6 | Smaller. Its two published audits cover 0.31 and 0.36 to 0.38. The 2.0 releases of November 2026 fixed memory-safety and limiter bugs. |
| Wasmi 0.38 | Audited but no longer receives fixes. |

The host pins an exact version and enables only the compiler, runtime and
standard library features. Components, garbage collection, threads, WASI and
the baseline compiler are off, as are SIMD, tail calls, 64-bit memory and
multiple memories. Wasmtime advisories are frequent, so the daily RustSec job
must stay green and patch releases need prompt review. A sandbox escape would
expose the host process. Keep the host in a process without signing keys or
database credentials.

## Budgets

| Budget | Enforcement |
|---|---|
| Module | 256 KiB, compiled one at a time by an administrator |
| Memory | Configured, at most 16 MiB. Growth beyond it ends the guest. |
| Execution | Configured fuel, including any start function |
| Time | Configured, at most 30 seconds, checked about every 10 ms |
| Stack | 256 KiB |
| Concurrency | Per realm and in total, at most 64 |
| Event | 4,096 bytes in each direction |

One realm can exhaust its own quota but not a slot reserved for others when
`per_realm` is below `total`. Quotas are per process. The deadline does not
cover compilation. Choose production values from measurements. The limits in
the tests are examples only.

## Guest contract

[plugin-contract](../crates/plugin-contract/src/lib.rs) defines host API 1 and
event schema 1 as Rust types without dependencies. An event has a kind and up
to 16 sorted text attributes. A guest may change or drop attribute values. It
cannot add attributes or change the kind, and the host enforces this again.
There are no host functions.

Implement `Transform`, call `export_transform!` and unit test with `run`. The
[redaction example](../examples/plugins/redact/src/lib.rs) needs no unsafe
blocks. From the repository root:

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path examples/plugins/redact/Cargo.toml
cargo test --locked -p plugin-host --test host -- --ignored
```

For a guest project, use the [standalone Rust plugin SDK](https://github.com/authika-io/authika-rust/tree/main/plugin).
Its typed filter can inspect the event kind, edit attributes or remove them.
The backend HTTP client is a separate crate. Review the Rust revision in
`tests/sdk.lock` before running `bash tests/plugin-sdk.sh` with Node 22+
and the wasm32 target above. This builds the SDK tests against the local
contract, then builds its example against the SDK's own pinned revision.
The ABI check denies imports, exercises truncated input and verifies the
exact redacted result in two realms. The sandbox tests above separately
cover capability denial, quotas and revocation.

## Registry

One registry per realm maps publisher identifiers to an Ed25519 key, allowed
plugins and allowed builders. The signature covers every manifest field with a
domain prefix. The only permission that policy accepts is `TransformEvent`.
Provision publishers from an out-of-band review.

Revoking a publisher is terminal for its identifier. Rotate a key by trusting
a new identifier first. Module revocation accepts digests the registry has
never seen. Both take effect for modules that are already loaded, including a
guest that is still running. The source digest is a signed statement by the
publisher. Nothing here rebuilds the module or verifies a build attestation.

## Failures and review

Callers see `Denied`, `Busy`, `Exhausted` or `Guest`. None contains guest text,
event content or identifiers. Discard the event projection or deny the
dependent login. Never continue with partial output.

Run `cargo test --locked -p plugin-contract -p plugin-host` for synthetic
import, fault, runaway, quota, signature, revocation and replay cases. Before
adoption require human platform and cryptographic review of the dependency,
manifest encoding and trust policy. Runtime use also needs durable registry
and catalog storage, revocation across replicas and process isolation.
