# Governance

This document describes how OwnMesh is governed, how decisions are made, and how contributors can take on greater responsibility in the project.

## Principles

- **Transparency:** Design discussions, roadmap priorities, and architecture decisions happen in public issues, pull requests, and ADRs (`docs/adr/`), except for sensitive security and Code of Conduct matters.
- **Security first:** Because OwnMesh operates on user-owned machines with optional elevated capabilities, changes affecting authentication, policy, IPC, sandboxing, or supply-chain integrity undergo stricter review.
- **Honest surface area:** Shipped capabilities match documented contracts and machine-checked manifests (`release/SUPPORTED_SURFACES.json`).

## Roles

### Contributors

Anyone who participates in the community by opening issues, joining discussions, improving documentation, reporting bugs, reviewing PRs, or submitting code.

### Reviewers

Trusted contributors who regularly review pull requests, triage issues, and help enforce code quality and test standards in one or more areas of the repository.

### Maintainers

Maintainers hold commit and release responsibilities for OwnMesh. They are listed in [`MAINTAINERS.md`](./MAINTAINERS.md) and are responsible for:

- Reviewing and merging pull requests once quality gates pass
- Approving Architecture Decision Records (ADRs)
- Managing releases, signing keys, and security advisories
- Upholding the [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)

## Decision making

### Routine changes

Bug fixes, documentation updates, tests, and non-breaking enhancements follow **lazy consensus**: a pull request may be merged once CI passes and at least one maintainer approves, with no unresolved objections.

### Architectural and breaking changes

Changes that alter protocol envelopes, authentication, policy boundaries, privilege separation, `unsafe` code exceptions, or public CLI/MCP surfaces require an **Architecture Decision Record (ADR)** under `docs/adr/` (using `docs/adr/ADR_TEMPLATE.md`).

- ADRs are proposed via pull request and discussed publicly before implementation lands.
- Significant ADRs require explicit approval from active maintainers (consensus preferred; majority vote if consensus cannot be reached).

## Becoming a maintainer

Consistent, high-quality contributions over time — including code, reviews, security diligence, and constructive community participation — are the path to maintainership:

1. An existing maintainer nominates a candidate (or a contributor expresses interest to the maintainers).
2. Existing maintainers review the nomination privately and reach consensus.
3. Upon acceptance, the new maintainer is added to [`MAINTAINERS.md`](./MAINTAINERS.md) and granted repository permissions.

## Stepping down & emeritus status

Maintainers may step down at any time by opening a PR to move themselves to the Emeritus section of [`MAINTAINERS.md`](./MAINTAINERS.md). Maintainers who have been inactive for 12 months may also be moved to Emeritus status after a polite check-in, with an open invitation to return.

## Code of Conduct

All participants, including maintainers, are bound by [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md). Reports involving a maintainer are handled with recusal of the involved party.
