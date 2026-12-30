# 0025. hugo-geekdoc theme for the documentation site

- Status: accepted
- Date: 2026-12-29
- Amends: [0024](0024-documentation-site-hugo.md)

## Context

ADR-0024 used a small theme of our own. A maintained documentation theme gives navigation, breadcrumbs, a table of contents, dark mode and mobile layout without our having to maintain them.

## Decision

- The site uses **[hugo-geekdoc](https://github.com/thegeeklab/hugo-geekdoc)** (`theme = "hugo-geekdoc"` in `site/hugo.toml`). It replaces our own layouts and CSS.
- **Pinned release bundle.** `make docs` and `make docs-serve` download release `v5.0.1` into `site/themes/hugo-geekdoc` and check its SHA-256 before unpacking. The theme's repository does not contain the built assets, so neither a Git clone nor a Hugo module would work without Node.js. To upgrade, change `GEEKDOC_VERSION` and `GEEKDOC_SHA256` in the Makefile and delete `site/themes`.
- **What stays from ADR-0024:** the repository Markdown is the only source, the content adapters create the pages, and our link render hook maps repository links to site pages. The hook overrides the theme's.
- **Home and configuration pages** are now ordinary content files. Small shortcodes insert the repository files: `repofile` for README.md, `repofile-code` for the example YAML, and `adr-index` for the ADR table with statuses.
- ADR pages are titled "NNNN. Title", so the menu shows the numbers. The ADR index uses the bare titles.

## Consequences

- The first `make docs` needs network access to GitHub. After that, builds work offline.
- Search is off (`geekdocSearch = false`). Turning it on is a config change.
- Theme upgrades can change layouts. `--panicOnWarning` and the link check in review catch most breakage.
