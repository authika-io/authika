"""Build a versioned, script-free subset of the Authika documentation."""
import argparse
from html import escape
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SECTIONS = {
    "Start here": ["README", "docs/development", "docs/oidc-demo", "docs/site"],
    "Design": ["docs/architecture", "docs/authentication-sdk-contracts",
               "docs/migration-compatibility", "docs/platform-rfcs"],
    "Storage": ["docs/realm-repository-contract",
                "docs/realm-persistence", "docs/realm-persistence-dependency-validation"],
    "Decisions": ["docs/adr/0001-modular-monolith", "docs/adr/0002-tenancy-storage",
                  "docs/adr/0003-protocol-security", "docs/adr/0004-keys-and-extensions"],
    "Delivery": ["docs/ci-plan", "docs/m0-release-gates", "docs/foundation-evidence"],
    "Security": ["SECURITY", "docs/security/threat-model",
                 "docs/security/recovery",
                 "docs/security/dependency-audit", "docs/security/release-review", "docs/release-signing"],
    "Community": ["ROADMAP", "CONTRIBUTING", "GOVERNANCE", "CODE_OF_CONDUCT", "docs/brand-review", "FUNDING"],
}
# Include companion documents only in versions where those features exist.
for section, names in {
    "Start here": ["configuration", "production", "sizing", "kubernetes", "tracing"],
    "Design": ["sign-in-service", "flow-engine", "high-availability", "multi-region"],
    "Storage": ["identity-storage", "migrations", "user-search", "query-performance",
                "backup", "privacy"],
    "Security": ["security/provenance", "security/sbom", "security/incident-response",
                 "security/controls", "security/cryptography", "security/disclosure",
                 "security/supply-chain"],
    "Delivery": ["benchmarks", "testing", "api-deprecation", "backward-compatibility",
                 "support-policy", "oidc-conformance", "release-evidence"],
}.items():
    for name in names:
        if (ROOT / "docs" / (name + ".md")).is_file():
            SECTIONS[section].append("docs/" + name)

PAGES = {Path(name + ".md"): ("index" if name == "README" else name.split("/")[-1].lower())
         + ".html" for section in SECTIONS.values() for name in section}
TOKEN = re.compile(r"`([^`]+)`|\[([^\]]+)\]\(([^)]*)\)|\*\*(.+?)\*\*")
HEADING = re.compile(r"^(#{1,4}) (.+)")
ITEM = re.compile(r"^(?:-|(\d+)\.) (.+)")


def anchors(lines):
    result, fenced = {}, False
    for i, line in enumerate(lines):
        if line.startswith("```"):
            fenced = not fenced
        match = HEADING.match(line)
        if match and not fenced:
            slug = re.sub(r"[^\w -]", "", match[2].lower()).replace(" ", "-")
            if not slug or slug in result.values():
                raise ValueError(f"invalid or duplicate heading {match[2]}")
            result[i] = slug
    if fenced:
        raise ValueError("unclosed code fence")
    return result


def href(source, url, ids, version):
    if any(ord(c) < 33 or c in '\\%' for c in url):
        raise ValueError("unsafe URL")
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname and parts.username is None:
        return url
    if (parts.scheme or parts.netloc or parts.query or url.startswith("/")
            or not re.fullmatch(r"[a-zA-Z0-9_./#-]+", url)):
        raise ValueError("invalid or unsafe link")
    path = source.parent / parts.path if parts.path else source
    dest = (ROOT / path).resolve().relative_to(ROOT)
    if dest in ids:
        if parts.fragment and parts.fragment not in ids[dest].values():
            raise ValueError(f"unknown anchor in {url}")
        return PAGES[dest] + ("#" + parts.fragment if parts.fragment else "")
    if (ROOT / dest).is_dir() and not parts.fragment and parts.path:
        ref = "main" if version == "dev" else version
        return f"https://github.com/authika-io/authika/tree/{ref}/{dest.as_posix()}"
    if parts.fragment or not (ROOT / dest).is_file():
        raise ValueError(f"missing link target {url}")
    ref = "main" if version == "dev" else version
    return f"https://github.com/authika-io/authika/blob/{ref}/{dest.as_posix()}"


def inline(line, source, ids, version):
    out, start = [], 0
    for token in TOKEN.finditer(line):
        out.append(escape(line[start:token.start()]))
        code, label, url, bold = token.groups()
        if code:
            out.append(f"<code>{escape(code)}</code>")
        elif bold:
            out.append(f"<strong>{escape(bold)}</strong>")
        else:
            link = href(source, url, ids, version)
            out.append(f'<a href="{escape(link)}">{escape(label)}</a>')
        start = token.end()
    return "".join(out) + escape(line[start:])


def join_items(lines):
    """Attach wrapped list text to its item. None marks a consumed line."""
    result, item, fenced = [], None, False
    for i, line in enumerate(lines):
        if line.startswith("```"):
            fenced = not fenced
        text = not fenced and line and not line.startswith(("```", "|")) and not HEADING.match(line)
        if text and item is not None and not ITEM.match(line):
            result[item] += " " + line.strip()
            result.append(None)
            continue
        item = i if text and ITEM.match(line) else None
        result.append(line)
    return result


def article(source, lines, ids, version):
    output, block = [], None
    for i, line in enumerate(join_items(lines) + [""]):
        if line is None:
            continue
        if block == "pre":
            if line.startswith("```"):
                output.append("</code></pre>")
                block = None
            else:
                output.append(escape(line))
            continue
        if line.startswith('<img src="assets/brand/icon.svg"'):
            continue
        heading = HEADING.match(line)
        item = ITEM.match(line)
        kind = ("pre" if line.startswith("```") else "table" if line.startswith("|")
                else "ol" if item and item[1] else "ul" if item else None if not line or heading else "p")
        first = block != kind
        if first and block:
            output.append(f"</{block}>")
        if first and kind:
            output.append("<pre><code>" if kind == "pre"
                          else f'<ol start="{int(item[1])}">' if kind == "ol" else f"<{kind}>")
        block = kind
        if heading:
            tag = "h" + str(len(heading[1]))
            output.append(f'<{tag} id="{ids[source][i]}">{escape(heading[2])}</{tag}>')
        elif kind == "table":
            if re.fullmatch(r"[ |:-]+", line):
                continue
            tag = "th" if first else "td"
            cells = [inline(c.strip(), source, ids, version) for c in line.strip("|").split("|")]
            output.append("<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>")
        elif kind in {"ul", "ol"}:
            output.append("<li>" + inline(item[2], source, ids, version) + "</li>")
        elif kind == "p":
            output.append(inline(line, source, ids, version))
    return "\n".join(output)


CSS = """
*{box-sizing:border-box}body{background:#fcfcfa;color:#192838;font:17px/1.65 system-ui;margin:auto;
max-width:1180px;display:grid;grid-template-columns:270px minmax(0,1fr)}
nav{padding:2rem 1rem;position:sticky;top:0;max-height:100vh;overflow:auto;background:#edf3f2}
nav a{display:block;color:inherit;text-decoration:none;padding:.35rem .6rem;font-size:.92rem}
nav summary{cursor:pointer;font-size:.77rem;display:block;margin:1.6rem .6rem .3rem;text-transform:uppercase;letter-spacing:.1em}
nav a:hover,nav [aria-current]{background:#154f52;color:white;border-radius:6px}
main{padding:3rem clamp(1rem,5vw,5rem);overflow-wrap:anywhere}h1,h2,h3{line-height:1.2}
h1{font-size:2.5rem;letter-spacing:-.04em}h2{margin-top:2rem}a{color:#00625b}
pre{overflow:auto;background:#142b36;color:#d9f9ee;padding:1rem;border-radius:8px}
code{font-size:.91em}table{display:block;overflow:auto;border-collapse:collapse;font-size:.92rem}
td,th{text-align:left;padding:.6rem;vertical-align:top;border-bottom:1px solid #ccd9d8}th{background:#edf3f2}
.versions{display:block}td:first-child{overflow-wrap:normal}
@media(max-width:760px){body{display:block}nav{position:static;max-height:14rem}main{padding-top:1rem}}
"""


def build(output, version):
    if not re.fullmatch(r"dev|v[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("expected dev or a vMAJOR.MINOR.PATCH tag")
    if len(set(PAGES.values())) != len(PAGES):
        raise ValueError("duplicate output path")
    docs = {}
    for page in PAGES:
        source = ROOT / page
        if source.resolve() != source or not source.is_file():
            raise ValueError(f"missing or redirected document {page}")
        docs[page] = source.read_text(encoding="utf-8").splitlines()
        if not docs[page] or not docs[page][0].startswith("# "):
            raise ValueError(f"missing title {page}")
    ids = {page: anchors(lines) for page, lines in docs.items()}
    names = {page: escape(lines[0].removeprefix("# ")) for page, lines in docs.items()}
    destination = output / version
    if destination.exists() or destination.is_symlink():
        raise ValueError("version already exists")
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        (stage / "style.css").write_text(CSS, encoding="utf-8")
        for page, lines in docs.items():
            nav = [f'<a href="index.html">Authika · {version}</a>']
            for title, pages in SECTIONS.items():
                expanded = " open" if page.with_suffix("").as_posix() in pages else ""
                nav.append(f"<details{expanded}><summary>{title}</summary>")
                for name in pages:
                    key = Path(name + ".md")
                    active = ' aria-current="page"' if key == page else ""
                    nav.append(f'<a href="{PAGES[key]}"{active}>{names[key]}</a>')
                nav.append("</details>")
            body = article(page, lines, ids, version)
            html = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; base-uri 'none'">
<title>{names[page]} · Authika {version}</title><link rel="stylesheet" href="style.css">
<body><nav aria-label="Documentation">{''.join(nav)}</nav>
<main><small>Authika / {version} · Pre-alpha</small>{body}</main></body></html>"""
            (stage / PAGES[page]).write_text(html, encoding="utf-8")
        stage.rename(destination)
    write_index(output)
    return destination / "index.html"


def write_index(output):
    """List every built version, newest release first and dev last."""
    releases = [d.name for d in output.iterdir()
                if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", d.name) and (d / "index.html").is_file()]
    releases.sort(key=lambda name: [int(part) for part in name[1:].split(".")], reverse=True)
    if (output / "dev/index.html").is_file():
        releases.append("dev")
    items = "".join(f'<li><a href="{name}/index.html">{name}</a></li>' for name in releases)
    html = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; base-uri 'none'">
<title>Authika documentation versions</title><link rel="stylesheet" href="{releases[0]}/style.css">
<body class="versions"><main><h1>Authika documentation</h1><ul>{items}</ul></main></body></html>"""
    # Replace in one step so readers never see a partial list.
    with TemporaryDirectory(dir=output) as temp:
        staged = Path(temp) / "index.html"
        staged.write_text(html, encoding="utf-8")
        staged.replace(output / "index.html")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="dev")
    parser.add_argument("--output", type=Path, default=ROOT / "target/site")
    args = parser.parse_args()
    try:
        print(build(args.output, args.version))
    except (ValueError, OSError) as exc:
        sys.exit(f"Documentation build failed: {exc}")
