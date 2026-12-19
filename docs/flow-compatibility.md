# Authentication flow comparison (#190)

Run this offline check alongside the [migration preview](migration-compatibility.md).
Use only authorized synthetic projections. Keep the complete ordered execution
list, including unsupported steps. Omitted source executions cannot be detected
by this tool. Raw exports, keys, credentials and personal information are out of
scope.

Save this example as `source.json` in a temporary directory.

```json
{
  "version": 1, "realm": "east", "flow": "browser", "snapshot": 3,
  "executions": [
    {"authenticator": "auth-username-password-form", "requirement": "REQUIRED"},
    {"authenticator": "auth-otp-form", "requirement": "REQUIRED"}
  ]
}
```

Save the independently selected target profile as `target.json`.

```json
{
  "version": 1, "realm": "east", "flow": "browser", "snapshot": 3,
  "required": ["identify", "password", "mfa:otp"]
}
```

From the repository root, substitute the paths to those files.

```sh
python3 -B tools/migration/compatibility.py east /tmp/example/source.json /tmp/example/target.json
python3 tests/compatibility.py
```

Supply the trusted realm separately. Both projections must match that realm,
flow identifier and source snapshot. OS file permissions control read access.
The tool does not authenticate operators or fetch data. Each UTF-8 input is
limited to 1 MiB and 1–64 executions or steps. Duplicate JSON keys are invalid.

| Exit | Decision |
|---|---|
| 0 | Exact structural match. Human security review remains mandatory. |
| 1 | Block. Inspect the fixed reasons and one-based source execution positions locally. |
| 2 | Block. Verify invocation, file availability, schema, scope and snapshot. |

The only modeled sequences are required username/password alone or followed
by required OTP. Target steps must match in order. A generic MFA step cannot
replace OTP. Custom providers, nested flows, additional configuration,
conditional or alternative steps and disabled executions require manual review.
The tool never skips an unsupported execution, emits a migration plan or writes
to a target. Reports omit names, paths and field values.

The [transition model](flow-engine.md) does not enforce the proposed OTP
profile. Before approving any migration, independently verify provider identity,
factor configuration, enrollment, recovery paths, anti-replay controls and
equivalent assurance. A structural match cannot prove those properties.
