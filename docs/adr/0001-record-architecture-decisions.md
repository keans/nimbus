# 0001. Record architecture decisions

- Status: accepted
- Date: 2026-12-29

## Context

Nimbus makes many design choices: control-plane shape, data plane, protocol, storage and security model. Without a record, the reasons behind them get lost and later changes re-argue settled questions.

## Decision

We will record every architecturally significant decision as an Architecture Decision Record (ADR) in `docs/adr/`, using the short MADR-style format in [template.md](template.md): Status, Context, Decision, Consequences.

- Files are numbered sequentially (`NNNN-kebab-title.md`) and listed in [README.md](README.md).
- Accepted ADRs are not edited in substance. A changed decision gets a new ADR, and the old one is marked `superseded by`.
- A change that introduces or reverses a decision includes its ADR in the same commit.

## Consequences

- Reviewers and newcomers can find out why things are the way they are.
- Writing the ADR adds a small cost to each significant change.
