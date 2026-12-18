"""Generate or check a deterministic CycloneDX 1.5 inventory for authika-server."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SERVER = "authika-server"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def digest(path):
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("expected a nonempty binary file")
    result = hashlib.sha256()
    with path.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def runtime_graph(metadata, tree):
    """Match normal edges to the server's target-specific resolved features."""
    packages = {}
    for package in metadata["packages"]:
        ref = f"pkg:cargo/{package['name']}@{package['version']}"
        if ref in packages:
            raise ValueError("ambiguous package source for " + ref)
        packages[ref] = package
    normal = {
        node["id"]: {d["pkg"] for d in node["deps"]
                     if any(kind["kind"] is None for kind in d["dep_kinds"])}
        for node in metadata["resolve"]["nodes"]
    }
    # cargo metadata alone can include optional edges enabled elsewhere.
    # Cargo tree marks repeated subtrees with (*), preserving the parent edge.
    edges = {}
    stack = []
    for line in tree.splitlines():
        depth, _, label = line.partition("|")
        level = int(depth)
        name, version, *_ = label.split()
        ref = f"pkg:cargo/{name}@{version.removeprefix('v')}"
        pkg = packages[ref]
        if pkg["source"] != REGISTRY and pkg["id"] not in metadata["workspace_members"]:
            raise ValueError("unsupported dependency source for " + ref)
        if level > len(stack) or (level == 0 and stack):
            raise ValueError("unexpected dependency tree structure")
        del stack[level:]
        if stack:
            parent = stack[-1]
            if pkg["id"] not in normal[packages[parent]["id"]]:
                raise ValueError("unexpected dependency edge for " + ref)
            edges[parent].add(ref)
        elif name != SERVER or pkg["id"] not in metadata["workspace_members"]:
            raise ValueError("unexpected dependency root")
        stack.append(ref)
        edges.setdefault(ref, set())
    if not stack:
        raise ValueError("empty dependency tree")
    return packages, edges, stack[0]


def generate(binary, target):
    metadata = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1",
                              "--filter-platform", target))
    tree = run("cargo", "tree", "--locked", "--color", "never", "--target", target,
               "-p", SERVER, "--edges", "normal,no-proc-macro", "--prefix", "depth",
               "--format", "|{p}")
    packages, edges, root = runtime_graph(metadata, tree)

    def component(ref):
        pkg = packages[ref]
        return {"type": "application" if ref == root else "library",
                "bom-ref": ref, "purl": ref, "name": pkg["name"], "version": pkg["version"]}

    subject = component(root)
    subject["hashes"] = [{"alg": "SHA-256", "content": digest(binary)}]
    subject["properties"] = [{"name": "authika:target", "value": target},
                             {"name": "authika:Cargo.lock:sha256", "value": digest(ROOT / "Cargo.lock")}]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": subject},
            "components": [component(ref) for ref in sorted(edges) if ref != root],
            "dependencies": [{"ref": ref, "dependsOn": sorted(edges[ref])} for ref in sorted(edges)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--target")
    parser.add_argument("--verify", type=Path, help="compare with a previously generated file")
    args = parser.parse_args()
    try:
        target = args.target or run("rustc", "--print", "host-tuple").strip()
        bom = generate(args.binary, target)
        encoded = (json.dumps(bom, sort_keys=True, indent=2) + "\n").encode()
        if args.verify:
            if args.verify.read_bytes() != encoded:
                sys.exit("SBOM differs from the current artifact or dependency inventory")
        else:
            sys.stdout.buffer.write(encoded)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"SBOM generation failed: {error}")


if __name__ == "__main__":
    main()
