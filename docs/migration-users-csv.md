# Synthetic user CSV preview (#200)

Use Python 3.11+ from the repository root with synthetic fixtures only.
This offline converter reads stdin and returns a user projection or CSV
on stdout. It never connects to a source or target. The operator must supply
the authorized realm and current snapshot from a trusted source. The tool
checks those values against every record but cannot authenticate an operator.

```sh
printf 'realm,snapshot,id,username\neast,3,01,Alice\n' |
  python3 -B -m tools.migration.users_csv import east 3 |
  python3 -B -m tools.migration.users_csv export east 3
```

Import returns the version 1 JSON projection consumed by the migration
preview. Export accepts only a user-only projection at the requested
snapshot. A mixed realm, unsupported object, unknown field or credential
blocks the whole operation. Run the independent target preview before
considering any migration. Target writes remain blocked pending approved
contracts, authorization, security review and a reviewed dry run.

## Format and recovery

Use UTF-8 without a BOM and the exact comma-separated header shown above.
Use a canonical decimal snapshot and 1 to 10,000 users. Input and output
are each limited to 1 MiB. Source IDs are case sensitive. Logins must
be unique ignoring ASCII case. Both fields start with an ASCII letter
or digit and may contain letters, digits, dot, underscore, @ and hyphen
up to 128 characters. The same allowlist applies after CSV unquoting and
before export. Reject spreadsheet formulas, whitespace and control characters
instead of modifying identity data. Treat IDs as text to preserve leading
zeros. Do not edit the file in a spreadsheet that coerces numbers or dates.

On validation failure stdout is empty and stderr contains a fixed error
and a one-based data record number. Zero means a file-level failure.
For example, a repeated login in the second record yields
`{"error": "duplicate user", "record": 2}`. Correct the source and retry.
Use fresh private output files and check exit status before accepting any
result. Shell redirection can truncate existing files and interrupted output
can be incomplete. Never log successful output or attach it to issues.

Run `python3 tests/users_csv.py` for round trips through the preview,
malformed rows and encodings, size limits, scope denial, concurrent use,
duplicate checks, formula rejection and redacted failures.
