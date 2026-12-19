"""Offline, synthetic flow comparison. No enrollment, writes or approvals."""
import json
import sys

from preview import IDENTIFIER, REALM, load, require


# Compare exact provider profiles. Generic MFA cannot establish OTP equivalence.
PROFILES = {
    "auth-username-password-form": ["identify", "password"],
    "auth-otp-form": ["mfa:otp"],
}


def analyze(realm, source, target):
    require(REALM.fullmatch(realm))
    for obj, field in ((source, "executions"), (target, "required")):
        require(set(obj) == {"version", "snapshot", "realm", "flow", field})
        require(obj["realm"] == realm)
        require(isinstance(obj["flow"], str) and IDENTIFIER.fullmatch(obj["flow"]))
        require(isinstance(obj[field], list) and 1 <= len(obj[field]) <= 64)
    require(source["flow"] == target["flow"])
    require(source["snapshot"] == target["snapshot"])
    require(all(isinstance(step, str) and 1 <= len(step) <= 128
                for step in target["required"]))

    errors = []
    expected = []
    providers = []
    for index, execution in enumerate(source["executions"], 1):
        require(isinstance(execution, dict))
        if set(execution) != {"authenticator", "requirement"}:
            errors.append({"execution": index, "reason": "unsupported execution shape"})
            continue
        provider = execution["authenticator"]
        requirement = execution["requirement"]
        require(isinstance(provider, str) and provider)
        require(isinstance(requirement, str) and requirement)
        if requirement != "REQUIRED":
            errors.append({"execution": index, "reason": "unsupported requirement"})
        if provider not in PROFILES:
            errors.append({"execution": index, "reason": "unsupported authenticator"})
            continue
        providers.append(provider)
        expected.extend(PROFILES[provider])

    if not errors:
        if providers not in (["auth-username-password-form"],
                             ["auth-username-password-form", "auth-otp-form"]):
            errors.append({"reason": "unsupported authentication sequence"})
        if expected != target["required"]:
            errors.append({"reason": "required target steps differ"})
    return {"status": "blocked" if errors else "review_required", "errors": errors}


def main(args):
    if len(args) != 3:
        print("Usage: compatibility.py REALM SOURCE.json TARGET.json", file=sys.stderr)
        return 2
    try:
        report = analyze(args[0], load(args[1]), load(args[2]))
    except (ValueError, RecursionError, OSError):
        print('{"status":"blocked","errors":[{"reason":"invalid or unreadable projection"}]}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(bool(report["errors"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
