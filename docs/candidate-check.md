# Verify a private Authika 1.0 evidence bundle (#308)

This optional offline format extends the [release review record](security/release-review.md).
Use Python 3.11 or later. Keep the bundle on an immutable private filesystem
outside the checkout. Obtain all four pins independently from the reviewed
candidate and evidence custodian. An attacker who controls both the files
and pins could substitute the entire bundle.

From the repository root, run

```sh
python3 -B -m tools.release.check_candidate "$BUNDLE" "$MANIFEST_DIGEST" "$COMMIT" "$IMAGE_DIGEST" "$SBOM_DIGEST"
python3 -B tests/candidate.py
```

The commit is a full lowercase 40-digit Git ID. Each digest is `sha256:`
followed by 64 lowercase hex digits. The first digest binds the exact UTF-8
bytes of `candidate.json` (maximum 64 KiB). The [synthetic fixture](../tests/candidate.py)
builds a complete example. Use exactly these root fields.

| Field | Contents |
| --- | --- |
| version | String `1.0.0` |
| review | Existing five-gate record. Replace every evidence location and remediation_record with a digest of its supporting bytes. The two architecture references identify distinct server binaries. |
| notes | Digest of the candidate release notes |
| risks | Digest of the written residual risk disposition |
| signoffs | Object containing security, release and maintainer record digests |

Store each referenced document, the raw OCI manifest and the SBOM beside
`candidate.json` under its 64-digit hash without the prefix. References
may share a document. Keep the directory read-only during verification.
Never embed credentials or public links to restricted reports.

Exit 1 indicates missing, malformed, blocked or inconsistent evidence.
Restore the reviewed files from trusted storage before retrying. Changing
the record requires a new independent pin and renewed review of affected
gates. Exit 0 confirms structure and byte integrity only. Reviewers must
still authenticate the signers, validate artifact signatures and provenance,
inspect release notes and residual risks, and independently verify every
claim. The command cannot grant approval, deploy or publish anything.
