# Documentation site

Run `python3 tools/docs_site.py` from the repository root with Python 3.11 or
later. Open `target/site/dev/index.html` in a browser. Use a fresh output
directory for each rebuild. Existing versions are never overwritten.

Each build refreshes `target/site/index.html`, which lists all built versions.
Keep the earlier version directories in the output to publish them together.

Build a tagged version from its matching checkout with
`python3 tools/docs_site.py --version v0.1.0 --output target/site`.
The tag is illustrative. Verify the source tag before publication.
The generator makes no network requests and performs no deployment.

## Writing pages

The navigation in `tools/docs_site.py` explicitly lists published sources.
Use headings, paragraphs, single-line inline links, fenced code, simple
bullet lists and pipe tables. Raw HTML is escaped. Links to other repository
files open the GitHub source for the selected tag or main for dev.
External destinations require HTTPS. Check external availability separately.

Run `python3 tests/docs_site.py` before proposing a change. Publication
requires maintainer review of the generated directory and hosting destination. CI keeps the built site as a
`documentation` artifact for seven days. No public site exists yet.

## Build checks

The test suite builds both development and example tagged sites in a temporary
directory. It crawls every generated page, checks navigation and fragments,
and confirms blocked links, redirected inputs and failed builds cannot publish
a partial version. Each section expands without JavaScript. Keep the current
version directory intact and stage new output separately for review.
