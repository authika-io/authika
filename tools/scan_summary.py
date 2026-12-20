"""Summarize pinned Trivy output without rendering arbitrary report markup."""
import json
import re
import sys


def field(value):
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9.+_:/@~-]{1,160}", value):
        return f"`{value}`"
    return "unavailable"


def summarize(report):
    results = report["Results"]
    packages = {pkg["Name"] for row in results if row.get("Class") == "os-pkgs"
                for pkg in row.get("Packages", []) if pkg.get("Version")}
    if not {"base-files", "libc6", "libgcc-s1", "gcc-12-base"} <= packages:
        raise ValueError("Missing runtime OS inventory")
    findings = []
    for row in results:
        items = row.get("Vulnerabilities", [])
        if not isinstance(items, list):
            raise ValueError("Invalid vulnerability list")
        findings.extend(items)
    print("### Runtime scan")
    critical = sum(item["Severity"] == "CRITICAL" for item in findings)
    high = sum(item["Severity"] == "HIGH" for item in findings)
    print(f"{critical} critical and {high} high package findings.")
    if not findings:
        return 0
    fixes = sum(bool(item.get("FixedVersion")) for item in findings)
    print(f"Trivy lists a fixed version for {fixes} of {len(findings)} findings.")
    print("\nSeverity | Package | Installed | Advisory | Fixed version")
    print("--- | --- | --- | --- | ---")
    keys = ("Severity", "PkgName", "InstalledVersion", "VulnerabilityID", "FixedVersion")
    for item in findings[:100]:
        print(" | ".join(field(item.get(key)) for key in keys))
    print("\nShowing up to 100 findings. See the JSON artifact for the full report.")
    return 1


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as source:
        sys.exit(summarize(json.load(source)))
