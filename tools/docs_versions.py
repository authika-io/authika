"""Build dev from this checkout and each release tag from its own source."""
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
RELEASE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")


def run(root, *command):
    return subprocess.run(command, cwd=root, check=True, capture_output=True, text=True).stdout


def build_all(output, root=ROOT):
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError("output directory is not empty")
    tags = [tag for tag in run(root, "git", "tag", "--list").split() if RELEASE.fullmatch(tag)]
    # A tag's own generator knows its pages. dev runs last, so its list covers all.
    with TemporaryDirectory() as temp:
        for tag in tags:
            source = Path(temp).resolve() / tag
            run(root, "git", "worktree", "add", "--detach", str(source), f"refs/tags/{tag}")
            try:
                run(source, sys.executable, "-B", "tools/docs_site.py", "--version", tag, "--output", str(output))
            finally:
                run(root, "git", "worktree", "remove", "--force", str(source))
    run(root, sys.executable, "-B", "tools/docs_site.py", "--output", str(output))
    return ["dev", *tags]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: docs_versions.py OUTPUT")
    try:
        print("Built", ", ".join(build_all(sys.argv[1])))
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Documentation build failed: {exc.stderr.strip()}")
    except (OSError, ValueError) as exc:
        sys.exit(f"Documentation build failed: {exc}")
