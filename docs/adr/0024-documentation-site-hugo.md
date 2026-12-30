# 0024. Documentation site built with Hugo

- Status: accepted, amended by [0025](0025-geekdoc-theme.md)
- Date: 2026-12-29

## Context

The documentation is Markdown in the repository: README.md, docs/architecture.md, docs/adr/ and docs/nimbus.example.yaml. That reads well on a code host, but there is no navigable site: no ADR index with statuses, no previous/next between decisions, and no single place to send users. Copying the Markdown into a site directory would create a second copy that drifts.

## Decision

- **Hugo** builds the site from `site/`. `make docs` writes it to `bin/site/`, with `--panicOnWarning` so warnings fail the build. `make docs-serve` previews it.
- **The repository Markdown stays the only source.** Hugo module mounts expose README.md, docs/architecture.md, the ADRs and the example config to the site as assets. Nothing is copied, and the files get no front matter.
  - Content adapters (`_content.gotmpl`) turn them into pages. Titles come from each file's first heading. For ADRs the number becomes the page weight, and the status line goes into the index table.
  - The home page renders README.md. The configuration page shows the annotated example file.
- **Links.** A link render hook maps repository paths (`docs/adr/0012-….md`, `architecture.md`, `docs/nimbus.example.yaml`) to site pages, so the Markdown keeps links that also work on a code host. Links to files that are not on the site, such as Makefile, go to `params.repoURL` if set, or are shown as plain text.
- **A small theme of our own** (layouts and one CSS file in `site/`), with light and dark modes, a sidebar and an ADR index. It needs no theme download, no Node.js and no network access to build.

## Consequences

- One Markdown file serves both the repository and the site. Editing docs works as before.
- A new top-level document needs an entry in `site/content/_content.gotmpl`. New ADRs appear automatically.
- Building the docs needs Hugo (≥ 0.146 for the layout lookup and content adapters used). `make check` does not build the docs, so Go development does not need Hugo.
- Hosting (GitHub Pages or another static host) is not decided. Set `baseURL` and `params.repoURL` in `site/hugo.toml` when it is.
