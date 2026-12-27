"""Check that the control matrix cites tests that exist and run in CI."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "docs/security/controls.md"
HEADER = ["ID", "Requirement", "Evidence", "Status", "Remaining work"]
STATUSES = {"tested", "partial", "open"}


def rows(text):
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells == HEADER or set("".join(cells)) <= set("-: "):
            continue
        yield cells


def runs(path, symbol, root, workflows):
    """Decide whether CI executes this test. Ignored Rust tests need an explicit step."""
    if path.suffix == ".rs":
        source = path.read_text(encoding="utf-8")
        position = re.search(rf"\bfn {symbol}\b", source).start()
        attributes = source[:position].rpartition("}")[2]
        if "#[ignore" not in attributes:
            return True
        module = path.stem
        scripts = "".join(p.read_text(encoding="utf-8") for p in (root / "tests/postgres").glob("*.sh")
                          if f"tests/postgres/{p.name}" in workflows)
        return f"::{symbol}" in workflows or f"postgres::{module}::tests -- --ignored" in scripts
    name = path.relative_to(root).as_posix()
    if name in workflows:
        return True
    importers = [p for p in (root / "tests").glob("*.py")
                 if re.search(rf"^from {path.stem} import .*\b{symbol}\b", p.read_text(encoding="utf-8"), re.M)]
    return any(p.relative_to(root).as_posix() in workflows for p in importers)


def check(text, root=ROOT):
    workflows = "".join(p.read_text(encoding="utf-8")
                        for p in sorted((root / ".github/workflows").glob("*.yml")))
    problems, seen = [], {}
    for cells in rows(text):
        name = cells[0]
        if len(cells) != len(HEADER) or not re.fullmatch(r"[A-Z]+-[0-9]{2}", name):
            problems.append(f"{name}: malformed row")
            continue
        _, _, evidence, status, remaining = cells
        if name in seen:
            problems.append(f"{name}: duplicate ID")
        seen[name] = status
        references = re.findall(r"`([^`]+)`", evidence)
        if status not in STATUSES:
            problems.append(f"{name}: unknown status")
        if status != "open" and not references:
            problems.append(f"{name}: {status} without evidence")
        if status != "tested" and remaining in {"", "None", "-"}:
            problems.append(f"{name}: {status} must state the remaining work")
        for reference in references:
            location, _, symbol = reference.partition("::")
            path = root / location
            if not symbol or path.resolve() != path or not path.is_file():
                problems.append(f"{name}: missing file {reference}")
            elif not re.search(rf"(?<![\w-]){re.escape(symbol)}(?![\w-])", path.read_text(encoding="utf-8")) \
                    or (path.suffix == ".rs" and f"fn {symbol}" not in path.read_text(encoding="utf-8")):
                problems.append(f"{name}: missing test {reference}")
            elif not runs(path, symbol, root, workflows):
                problems.append(f"{name}: CI does not run {reference}")
    if not seen:
        problems.append("no controls found")
    return seen, problems


if __name__ == "__main__":
    controls, found = check(MATRIX.read_text(encoding="utf-8"))
    if found:
        sys.exit("\n".join(found))
    counts = {status: list(controls.values()).count(status) for status in sorted(STATUSES)}
    print(f"{len(controls)} controls cite runnable tests: {counts}. Independent review still required.")
