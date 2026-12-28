"""Check versioned API specifications and generate SDK constants without dependencies."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
API = ROOT / "api"
GENERATED = API / "generated"
ADMIN = "admin-demo"

VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
NOTES = {"title", "description", "summary", "default", "example", "examples", "writeOnly"}
LOWER = {"minimum", "minLength", "minItems"}
UPPER = {"maximum", "maxLength", "maxItems"}
KNOWN = NOTES | LOWER | UPPER | {"$ref", "type", "enum", "pattern", "oneOf", "items",
                                 "properties", "required", "additionalProperties"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def number(name):
    match = VERSION.fullmatch(name)
    if not match:
        raise ValueError(f"invalid version {name}")
    return tuple(map(int, match.groups()))


class Comparison:
    """Collect incompatibilities. Requests may only widen and responses may only narrow."""

    def __init__(self, old, new):
        self.old, self.new, self.found = old, new, []

    def report(self, where, what):
        self.found.append(f"{where}: {what}")

    def resolve(self, spec, schema):
        if "$ref" in schema:
            prefix, name = schema["$ref"].rsplit("/", 1)
            if prefix != "#/components/schemas" or len(schema) != 1:
                raise ValueError("unsupported reference")
            schema = spec["components"]["schemas"][name]
        unknown = schema.keys() - KNOWN
        if unknown:
            raise ValueError(f"unsupported schema keywords {sorted(unknown)}")
        return schema

    def schema(self, where, old, new, request):
        old, new = self.resolve(self.old, old), self.resolve(self.new, new)

        def options(schema, key):
            value = schema.get(key)
            return None if value is None else set(value if isinstance(value, list) else [value])

        for key in ("type", "enum"):
            before, after = options(old, key), options(new, key)
            # The narrower side must stay within the wider side. None accepts everything.
            narrow, wide = (before, after) if request else (after, before)
            if wide is not None and (narrow is None or not narrow <= wide):
                self.report(where, f"{key} changed incompatibly")
        for key in LOWER | UPPER:
            before, after = old.get(key), new.get(key)
            narrow, wide = (before, after) if request else (after, before)
            if wide is not None and (narrow is None or (narrow < wide if key in LOWER else narrow > wide)):
                self.report(where, f"{key} changed incompatibly")
        if old.get("pattern") != new.get("pattern"):
            relaxed = "pattern" not in new if request else "pattern" not in old
            if not relaxed:
                self.report(where, "pattern changed")
        if request and new.get("additionalProperties") is False and "additionalProperties" not in old:
            self.report(where, "additional fields rejected")

        before, after = old.get("properties", {}), new.get("properties", {})
        for name in sorted(before.keys() - after.keys()):
            self.report(f"{where}.{name}", "field removed")
        for name in sorted(before.keys() & after.keys()):
            self.schema(f"{where}.{name}", before[name], after[name], request)
        required = set(old.get("required", [])), set(new.get("required", []))
        gained = required[1] - required[0] if request else required[0] - required[1]
        for name in sorted(gained):
            self.report(f"{where}.{name}", "now required" if request else "no longer guaranteed")

        if ("items" in old) != ("items" in new):
            self.report(where, "items changed")
        elif "items" in old:
            self.schema(where + "[]", old["items"], new["items"], request)
        variants = old.get("oneOf", []), new.get("oneOf", [])
        if len(variants[1]) != len(variants[0]):
            self.report(where, "variants changed")
        for index, pair in enumerate(zip(*variants)):
            self.schema(f"{where}({index})", *pair, request)

    def content(self, where, old, new, request):
        for media in old.get("content", {}):
            if media not in new.get("content", {}):
                self.report(where, f"{media} removed")
            else:
                self.schema(where, old["content"][media]["schema"], new["content"][media]["schema"], request)

    def operation(self, where, old, new):
        if old.get("security") != new.get("security"):
            self.report(where, "authentication changed")
        parameters = [{(p["in"], p["name"]): p for p in o.get("parameters", [])} for o in (old, new)]
        for key, parameter in parameters[0].items():
            if key not in parameters[1]:
                self.report(where, f"parameter {key[1]} removed")
            else:
                self.schema(f"{where} {key[1]}", parameter["schema"], parameters[1][key]["schema"], True)
        for key, parameter in parameters[1].items():
            if parameter.get("required") and not parameters[0].get(key, {}).get("required"):
                self.report(where, f"parameter {key[1]} now required")
        body = old.get("requestBody", {}), new.get("requestBody", {})
        if body[1].get("required") and not body[0].get("required"):
            self.report(where, "request body now required")
        self.content(where + " request", *body, True)
        for status, response in old["responses"].items():
            current = new["responses"].get(status)
            if current is None:
                self.report(where, f"status {status} removed")
                continue
            if response.get("x-authika-error") != current.get("x-authika-error"):
                self.report(where, f"status {status} changed meaning")
            self.content(f"{where} {status}", response, current, False)
        for name, before in old.get("x-authika-operations", {}).items():
            after = new.get("x-authika-operations", {}).get(name)
            if after is None:
                self.report(where, f"operation {name} removed")
            elif (set(after["requires"]) - set(before["requires"])
                  or not (set(before["requires"]) | set(before.get("optional", []))
                          <= set(after["requires"]) | set(after.get("optional", [])))
                  or before["idempotent"] and not after["idempotent"]
                  or before["result"] != after["result"]):
                self.report(where, f"operation {name} changed")

    def run(self):
        if [s["url"] for s in self.old["servers"]] != [s["url"] for s in self.new["servers"]]:
            self.report("servers", "changed")
        for path, methods in self.old["paths"].items():
            for method, operation in methods.items():
                current = self.new["paths"].get(path, {}).get(method)
                where = f"{method.upper()} {path}"
                if current is None:
                    self.report(where, "removed")
                else:
                    self.operation(where, operation, current)
        return self.found


def breaking(old, new):
    return Comparison(old, new).run()


def published(root):
    """Map each API to its versions in ascending order."""
    result = {}
    for path in root.glob("*/*.json"):
        number(path.stem)
        result.setdefault(path.parent.name, []).append(path)
    return {name: sorted(paths, key=lambda p: number(p.stem)) for name, paths in sorted(result.items())}


def problems(root):
    lock = root / "versions.json"
    if not lock.is_file():
        return ["versions.json is missing"]
    recorded, found = json.loads(lock.read_text()), []
    seen = set()
    for name, paths in published(root).items():
        previous = None
        for path in paths:
            key, spec = f"{name}/{path.stem}", json.loads(path.read_text())
            seen.add(key)
            if key not in recorded:
                found.append(f"{key} is unrecorded in versions.json")
            elif recorded[key] != digest(path):
                found.append(f"{key} changed after publication. Add a version instead")
            if spec["info"]["version"] != path.stem:
                found.append(f"{key} declares version {spec['info']['version']}")
            # Comparing a specification with itself rejects unsupported constructs.
            breaking(spec, spec)
            if previous:
                before, after = number(previous[0]), number(path.stem)
                # Before 1.0.0 a minor version marks an incompatible preview.
                boundary = after[0] > before[0] or before[0] == 0 and after[1] > before[1]
                if not boundary:
                    found += [f"{key} breaks {previous[0]}: {c}" for c in breaking(previous[1], spec)]
            previous = path.stem, spec
    return found + [f"{key} is missing" for key in sorted(recorded.keys() - seen)]


def values():
    """Constants every Admin API client shares, in a fixed order."""
    path = published(API)[ADMIN][-1]
    spec = json.loads(path.read_text())
    (route, methods), = spec["paths"].items()
    operation, schemas = methods["post"], spec["components"]["schemas"]
    limit = schemas["Command"]["properties"]["limit"]
    return {
        "version": path.stem,
        "digest": digest(path),
        "endpoint": spec["servers"][0]["url"] + route,
        "slug": schemas["Command"]["properties"]["realm"]["pattern"],
        "revision": schemas["Record"]["properties"]["version"]["pattern"],
        "limit": limit["maximum"],
        "safe": [n for n, o in operation["x-authika-operations"].items() if o["idempotent"]],
        "errors": {int(s): r["x-authika-error"] for s, r in operation["responses"].items()
                   if "x-authika-error" in r},
    }


NOTICE = "Generated from api/admin-demo/{version}.json in authika-io/authika. Do not edit."


def node(v):
    errors = "".join(f'  {s}: "{e}",\n' for s, e in v["errors"].items())
    return f"""// {NOTICE.format(**v)}
export const specVersion = "{v['version']}";
export const specDigest = "{v['digest']}";
export const endpoint = "{v['endpoint']}";
export const slug = /{v['slug']}/;
export const revision = /{v['revision']}/;
export const maxPage = {v['limit']};
export const retryable = Object.freeze({json.dumps(v['safe'])});
export const errors = Object.freeze({{
{errors}}});
"""


def python(v):
    errors = "".join(f'    {s}: "{e}",\n' for s, e in v["errors"].items())
    return f'''"""{NOTICE.format(**v)}"""
SPEC_VERSION = "{v['version']}"
SPEC_DIGEST = "{v['digest']}"
ENDPOINT = "{v['endpoint']}"
SLUG = r"{v['slug']}"
REVISION = r"{v['revision']}"
MAX_PAGE = {v['limit']}
RETRYABLE = frozenset({json.dumps(v['safe'])})
ERRORS = {{
{errors}}}
'''


def go(v):
    safe = ", ".join(f'"{o}": true' for o in v["safe"])
    errors = "".join(f'\t{s}: "{e}",\n' for s, e in v["errors"].items())
    return f"""// Code generated from api/admin-demo/{v['version']}.json in authika-io/authika. DO NOT EDIT.

package authika

// SpecVersion is the version of the administration API specification.
const SpecVersion = "{v['version']}"

// SpecDigest is the SHA-256 of that specification.
const SpecDigest = "{v['digest']}"

const (
	adminEndpoint = "{v['endpoint']}"
	adminSlug     = `{v['slug']}`
	adminRevision = `{v['revision']}`
	adminMaxPage  = {v['limit']}
)

var adminRetryable = map[string]bool{{{safe}}}

var adminErrors = map[int]string{{
{errors}}}
"""


def php(v):
    safe = ", ".join(f"'{o}'" for o in v["safe"])
    errors = "".join(f"        {s} => '{e}',\n" for s, e in v["errors"].items())
    return f"""<?php
declare(strict_types=1);

namespace Authika;

/** {NOTICE.format(**v)} */
final class AdminContract
{{
    public const SPEC_VERSION = '{v['version']}';
    public const SPEC_DIGEST = '{v['digest']}';
    public const ENDPOINT = '{v['endpoint']}';
    public const SLUG = '/{v['slug']}/D';
    public const REVISION = '/{v['revision']}/D';
    public const MAX_PAGE = {v['limit']};
    public const RETRYABLE = [{safe}];
    public const ERRORS = [
{errors}    ];
}}
"""


def java(v):
    safe = ", ".join(f'"{o}"' for o in v["safe"])
    errors = ",\n".join(f'        {s}, "{e}"' for s, e in v["errors"].items())
    return f"""package io.authika;

import java.util.Map;
import java.util.Set;

/** {NOTICE.format(**v)} */
public final class AdminContract {{
    /** Version of the administration API specification. */
    public static final String SPEC_VERSION = "{v['version']}";
    /** SHA-256 of that specification. */
    public static final String SPEC_DIGEST = "{v['digest']}";
    static final String ENDPOINT = "{v['endpoint']}";
    static final String SLUG = "{v['slug']}";
    static final String REVISION = "{v['revision']}";
    static final int MAX_PAGE = {v['limit']};
    static final Set<String> RETRYABLE = Set.of({safe});
    static final Map<Integer, String> ERRORS = Map.of(
{errors});

    private AdminContract() {{}}
}}
"""


def rust(v):
    safe = ", ".join(f'"{o}"' for o in v["safe"])
    errors = "".join(f'    ({s}, "{e}"),\n' for s, e in v["errors"].items())
    return f"""//! {NOTICE.format(**v)}
/// Version of the administration API specification.
pub const SPEC_VERSION: &str = "{v['version']}";
/// SHA-256 of that specification.
pub const SPEC_DIGEST: &str = "{v['digest']}";
pub(crate) const ENDPOINT: &str = "{v['endpoint']}";
pub(crate) const MAX_PAGE: usize = {v['limit']};
pub(crate) const RETRYABLE: [&str; {len(v['safe'])}] = [{safe}];
pub(crate) const ERRORS: [(u16, &str); {len(v['errors'])}] = [
{errors}];
"""


# Keys are relative to the output directory. Each file is copied into its SDK repository.
TARGETS = {
    "node/contract.mjs": node,
    "python/authika/_contract.py": python,
    "go/contract.go": go,
    "php/src/AdminContract.php": php,
    "java/src/main/java/io/authika/AdminContract.java": java,
    "rust/src/contract.rs": rust,
}


def generate(root):
    shared = values()
    for name, render in TARGETS.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render(shared), encoding="utf-8")


def stale(root):
    """List generated files under a directory that differ from the current specification."""
    shared = values()
    return [name for name, render in TARGETS.items()
            if not (root / name).is_file() or (root / name).read_text(encoding="utf-8") != render(shared)]


def main(args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("root", nargs="?", type=Path, default=API)
    commands.add_parser("generate").add_argument("output", nargs="?", type=Path, default=GENERATED)
    commands.add_parser("compare", help="compare generated files with SDK checkouts").add_argument(
        "sdks", type=Path)
    options = parser.parse_args(args)
    if options.command == "generate":
        generate(options.output)
        return 0
    if options.command == "compare":
        found = [f"{name} differs from the specification" for name in stale(options.sdks)]
    else:
        found = problems(options.root)
        if options.root == API:
            found += [f"generated/{name} is stale" for name in stale(GENERATED)]
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
