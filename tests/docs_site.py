"""Build both channels, crawl the HTML and exercise failure paths offline."""
from html.parser import HTMLParser
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import docs_site as site
from tools import docs_versions


class Links(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = []
        self.ids = set()
        self.current = []
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if "id" in values:
            self.ids.add(values["id"])
        if "href" in values:
            self.links.append(values["href"])
        if values.get("aria-current") == "page":
            self.current.append(values["href"])


class Documentation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.output = self.root / "site"

    def test_build_and_crawl(self):
        for version in ("dev", "v1.2.3"):
            home = site.build(self.output, version)
            directory = home.parent
            pages = {f.name: Links(f) for f in directory.glob("*.html")}
            self.assertEqual(set(pages), set(site.PAGES.values()))
            self.assertTrue(set(pages).issubset(pages[home.name].links))
            for name, page in pages.items():
                self.assertEqual(page.current, [name])
                for link in page.links:
                    if link.startswith("https://"):
                        continue
                    target, _, fragment = link.partition("#")
                    self.assertTrue((directory / target).is_file(), (name, link))
                    if fragment:
                        self.assertIn(fragment, pages[target].ids)

    def test_reject_unsafe_links(self):
        source = Path("README.md")
        for url in ("javascript:alert", "data:text/html,x", "//example.test",
                    "https://user:pass@example.test", "../../outside", "/absolute",
                    "does-not-exist.md", "#missing", "docs%2fdevelopment.md"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                site.href(source, url, {source: {}}, "dev")

    def test_raw_html_and_code(self):
        lines = ['<script>alert(1)</script>', '```', '[example](missing.md)', '```']
        html = site.article(Path("README.md"), lines, {}, "dev")
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("[example](missing.md)", html)
        self.assertNotIn("<script>", html)

    def test_lists(self):
        lines = ["1. first", "   wrapped", "2. second", "", "3. third", "- bullet", "  more", "",
                 "Text 1. stays", "```", "- code", "next", "```"]
        html = site.article(Path("README.md"), lines, {}, "dev")
        self.assertEqual(html, '<ol start="1">\n<li>first wrapped</li>\n<li>second</li>\n</ol>\n'
                         '<ol start="3">\n<li>third</li>\n</ol>\n<ul>\n<li>bullet more</li>\n</ul>\n'
                         '<p>\nText 1. stays\n</p>\n<pre><code>\n- code\nnext\n</code></pre>')

    def test_versions_are_immutable(self):
        for version in ("../escape", "/tmp/site", "v1.2.3/extra", "release"):
            with self.assertRaises(ValueError):
                site.build(self.output, version)
        home = site.build(self.output, "dev")
        original = home.read_bytes()
        with self.assertRaises(ValueError):
            site.build(self.output, "dev")
        self.assertEqual(home.read_bytes(), original)

    def test_version_list(self):
        for version in ("dev", "v1.9.0", "v1.10.0"):
            site.build(self.output, version)
        index = Links(self.output / "index.html")
        self.assertEqual(index.links, ["v1.10.0/style.css", "v1.10.0/index.html",
                                       "v1.9.0/index.html", "dev/index.html"])
        for link in index.links:
            self.assertTrue((self.output / link).is_file())

    def test_missing_and_redirected_inputs(self):
        source = self.root / "README.md"
        with patch.object(site, "ROOT", self.root):
            with self.assertRaises(ValueError):
                site.build(self.output, "dev")
            outside = self.root / "other.md"
            outside.write_text("# Unlisted")
            source.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "redirected"):
                site.build(self.output, "dev")
        self.assertFalse(self.output.exists())

    def test_failure_leaves_no_partial_version(self):
        with patch.object(site, "article", side_effect=ValueError("broken link")):
            with self.assertRaisesRegex(ValueError, "broken link"):
                site.build(self.output, "dev")
        self.assertFalse(list(self.output.iterdir()))


class Versions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "source"
        self.output = self.root.parent / "site"
        subprocess.run(["git", "clone", "--quiet", "--no-tags", str(site.ROOT), str(self.root)], check=True)

    def git(self, *command):
        identity = ["-c", "user.name=fixture", "-c", "user.email=fixture@example.test"]
        return subprocess.run(["git", *identity, *command], cwd=self.root, check=True,
                              capture_output=True, text=True).stdout

    def change(self, text):
        (self.root / "SECURITY.md").write_text(text, encoding="utf-8")
        self.git("commit", "--quiet", "--all", "--message", "fixture")

    def test_each_tag_uses_its_own_source(self):
        self.git("tag", "--no-sign", "v0.0.1")
        self.git("tag", "--no-sign", "candidate")
        self.change("# Changed policy\n")
        self.assertEqual(sorted(docs_versions.build_all(self.output, self.root)), ["dev", "v0.0.1"])
        self.assertIn("Changed policy", (self.output / "dev/security.html").read_text())
        self.assertNotIn("Changed policy", (self.output / "v0.0.1/security.html").read_text())
        self.assertIn("v0.0.1/index.html", Links(self.output / "index.html").links)
        self.assertEqual(len(self.git("worktree", "list").splitlines()), 1)
        with self.assertRaisesRegex(ValueError, "not empty"):
            docs_versions.build_all(self.output, self.root)

    def test_broken_tag_stops_the_build(self):
        self.change("# Broken\n\n[missing](does-not-exist.md)\n")
        self.git("tag", "--no-sign", "v0.0.1")
        with self.assertRaises(subprocess.CalledProcessError):
            docs_versions.build_all(self.output, self.root)
        self.assertFalse((self.output / "index.html").exists())
        self.assertEqual(len(self.git("worktree", "list").splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
