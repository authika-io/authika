"""Build both channels, crawl the HTML and exercise failure paths offline."""
from html.parser import HTMLParser
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import docs_site as site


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


if __name__ == "__main__":
    unittest.main()
