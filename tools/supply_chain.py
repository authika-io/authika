"""Offline supply-chain policy for workflows, images, update rules and licenses."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ACTION = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\b")
CARGO = re.compile(r"\bcargo(?:\s+\+\S+)?\s+(bench|build|check|clippy|doc|fetch|install"
                   r"|metadata|run|rustc|test|tree)\b([^;&|]*)")
UNTRUSTED = re.compile(r"\$\{\{[^}]*(github\.event\.|github\.head_ref|inputs\.)")
ECOSYSTEMS = {"cargo", "github-actions", "docker", "docker-compose", "pip"}
# Permissive terms compatible with distributing this Apache-2.0 project.
ALLOWED = {"0BSD", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause",
           "BSD-3-Clause", "BSL-1.0", "CC0-1.0", "ISC", "MIT", "MIT-0", "Unicode-3.0",
           "Unlicense", "Zlib"}
# File-level copyleft may support tests. It needs review before distribution.
TEST_ONLY = {"MPL-2.0"}


def logical(text):
    """Yield (line number, text) with shell continuations joined and comments dropped."""
    start, held = None, ""
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        start = start or number
        if line.endswith("\\"):
            held += line[:-1] + " "
            continue
        yield start, held + line
        start, held = None, ""
    if held:
        yield start, held


def script_lines(lines):
    """Yield only the shell text belonging to run keys."""
    inside = None
    for number, line in lines:
        indent = len(line) - len(line.lstrip())
        if inside is not None and line.strip() and indent <= inside:
            inside = None
        if inside is not None:
            yield number, line
            continue
        match = re.match(r"(\s*(?:- )?)run:\s*(.*)", line)
        if match and match[2].strip() in {"|", "|-", ">", ">-"}:
            inside = len(match[1])
        elif match:
            yield number, match[2]


def jobs(text):
    """Split the jobs mapping into job name and body."""
    result, name = {}, None
    _, found, body = text.partition("\njobs:\n")
    for line in body.splitlines() if found else []:
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
        if match:
            name = match[1]
            result[name] = ""
        elif name:
            result[name] += line + "\n"
    return result


def workflow(text):
    problems = []
    lines = list(logical(text))
    head, _, _ = text.partition("\njobs:\n")
    if not re.search(r"^permissions:\n  contents: read\n(?! )", head + "\n", re.M):
        problems.append((1, "workflow permissions must be exactly contents: read"))
    if re.search(r"\b(pull_request_target|workflow_run)\b", head):
        problems.append((1, "privileged trigger"))
    for name, body in jobs(text).items():
        if re.search(r"^\s+permissions:\s*(write-all|\{)", body, re.M):
            problems.append((1, f"job {name} uses an opaque permission grant"))
        if re.search(r"^\s+[a-z-]+: write\s*$", body, re.M):
            triggers = set(re.findall(r"^  ([a-z_]+):", head.partition("\npermissions:")[0], re.M))
            if triggers != {"workflow_dispatch"} or not re.search(r"^    environment: \S+", body, re.M):
                problems.append((1, f"job {name} can write without manual start and an environment"))
    for number, line in lines:
        uses = re.match(r"\s*(?:- )?uses:\s*(\S+)", line)
        if uses and not ACTION.fullmatch(uses[1]):
            problems.append((number, "action must use a full commit ID"))
        image = re.match(r"\s*image:\s*(\S+)", line)
        if image and not DIGEST.search(image[1]):
            problems.append((number, "image must use a digest"))
    if text.count("actions/checkout@") != text.count("persist-credentials: false"):
        problems.append((1, "every checkout must drop its credentials"))
    for number, line in script_lines(lines):
        for command, rest in CARGO.findall(line):
            if not re.search(r"--(locked|frozen)\b", rest):
                problems.append((number, f"cargo {command} must be locked"))
        if re.search(r"\bdocker run\b", line) and not (DIGEST.search(line) or " authika:" in line):
            problems.append((number, "docker run needs a pinned digest"))
        if UNTRUSTED.search(line):
            problems.append((number, "pass event or input values through env"))
    return problems


def dockerfile(text):
    problems, stages = [], {"scratch"}
    for number, line in logical(text):
        match = re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if match:
            if match[1] not in stages and not DIGEST.search(match[1]):
                problems.append((number, "base image must use a digest"))
            if match[2]:
                stages.add(match[2])
        for command, rest in CARGO.findall(line):
            if not re.search(r"--(locked|frozen)\b", rest):
                problems.append((number, f"cargo {command} must be locked"))
    return problems


def updates(text):
    entries = re.split(r"^  - ", text, flags=re.M)[1:]
    found = {}
    for entry in entries:
        name = re.match(r"package-ecosystem: (\S+)", entry)
        interval = re.search(r"interval: (\S+)", entry)
        if name and interval and interval[1] in {"daily", "weekly"}:
            found[name[1]] = interval[1]
    return [(1, f"no scheduled updates for {name}") for name in sorted(ECOSYSTEMS - set(found))]


def repository(root=ROOT):
    problems = []
    workflows = sorted((root / ".github/workflows").glob("*.y*ml"))
    if not workflows:
        problems.append("no workflows found")
    checks = [(path, workflow) for path in workflows]
    checks += [(root / "Dockerfile", dockerfile), (root / ".github/dependabot.yml", updates)]
    for path, check in checks:
        for number, message in check(path.read_text(encoding="utf-8")):
            problems.append(f"{path.relative_to(root)}:{number}: {message}")
    for number, line in logical((root / "compose.yaml").read_text(encoding="utf-8")):
        if re.match(r"\s*image:", line) and not DIGEST.search(line):
            problems.append(f"compose.yaml:{number}: image must use a digest")
    if not (root / "Cargo.lock").is_file():
        problems.append("Cargo.lock is missing")
    return problems


def permitted(expression, allowed):
    """Evaluate an SPDX expression. AND binds tighter than OR."""
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+", expression.replace("/", " OR "))
    if "".join(tokens) != re.sub(r"\s+", "", expression.replace("/", " OR ")):
        raise ValueError("unreadable license expression")
    position = 0

    def take():
        nonlocal position
        if position >= len(tokens):
            raise ValueError("incomplete license expression")
        position += 1
        return tokens[position - 1]

    def atom():
        token = take()
        if token == "(":
            value = either()
            if take() != ")":
                raise ValueError("unbalanced license expression")
            return value
        if token in {")", "AND", "OR", "WITH"}:
            raise ValueError("invalid license expression")
        if position < len(tokens) and tokens[position] == "WITH":
            take()
            token += " WITH " + take()
        return token in allowed

    def both():
        value = atom()
        while position < len(tokens) and tokens[position] == "AND":
            take()
            value = atom() and value
        return value

    def either():
        value = both()
        while position < len(tokens) and tokens[position] == "OR":
            take()
            value = both() or value
        return value

    result = either()
    if position != len(tokens):
        raise ValueError("invalid license expression")
    return result


def licenses(provenance, sbom):
    """Check the full lockfile report, then the narrower distributed inventory."""
    if provenance["target"] is not None or provenance["excluded"] or not provenance["packages"]:
        raise ValueError("a complete provenance report is required")
    shipped = {(item["name"], item["version"]) for item in sbom["components"]}
    if not shipped:
        raise ValueError("empty server inventory")
    recorded = {(item["name"], item["version"]) for item in provenance["packages"]}
    problems, review = [], []
    for item in provenance["packages"]:
        key = item["name"], item["version"]
        label = "@".join(key)
        if permitted(item["license"], ALLOWED):
            continue
        if not permitted(item["license"], ALLOWED | TEST_ONLY):
            problems.append(f"{label}: license {item['license']} is not approved")
        elif key in shipped:
            problems.append(f"{label}: {item['license']} cannot ship without review")
        else:
            review.append(f"{label}: {item['license']}, outside the server")
    for name, version in sorted(shipped - recorded):
        if name != "iam-core":
            problems.append(f"{name}@{version}: no provenance record")
    return problems, review


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("policy", help="check workflows, images and update rules")
    scan = commands.add_parser("licenses", help="check provenance.json against the server SBOM")
    scan.add_argument("provenance", type=Path)
    scan.add_argument("sbom", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "policy":
            problems, review = repository(), []
        else:
            problems, review = licenses(json.loads(args.provenance.read_text(encoding="utf-8")),
                                        json.loads(args.sbom.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Supply-chain check failed: {error}")
    for line in review:
        print(f"Review: {line}")
    if problems:
        sys.exit("\n".join(problems))
    print(f"Supply-chain {args.command} check passed")


if __name__ == "__main__":
    main()
