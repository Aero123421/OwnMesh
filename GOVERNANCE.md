# Governance

This document describes how OwnMesh is governed today. OwnMesh is a solo-maintainer project: [@Aero123421](https://github.com/Aero123421) is the only maintainer and makes the final decision on every change.

## Principles

- **Transparency:** Design discussions, roadmap priorities, and architecture decisions happen in public issues, pull requests, and ADRs (`docs/adr/`), except for sensitive security and Code of Conduct matters.
- **Security first:** Because OwnMesh operates on user-owned machines with optional elevated capabilities, changes affecting authentication, policy, IPC, sandboxing, or supply-chain integrity undergo stricter review.
- **Honest surface area:** Shipped capabilities match documented contracts and machine-checked manifests (`release/SUPPORTED_SURFACES.json`).

## Roles

### Contributors

Anyone who participates by opening issues, improving documentation, reporting bugs, reviewing PRs, or submitting code.

### Maintainer

The maintainer listed in [`MAINTAINERS.md`](./MAINTAINERS.md) holds commit and release responsibilities and is responsible for:

- Reviewing and merging pull requests once quality gates pass
- Approving Architecture Decision Records (ADRs)
- Managing releases, signing keys, and security advisories
- Upholding the [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)

## Decision making

### Routine changes

Bug fixes, documentation updates, tests, and non-breaking enhancements are merged by the maintainer once CI passes and review feedback is addressed.

### Architectural and breaking changes

Changes that alter protocol envelopes, authentication, policy boundaries, privilege separation, `unsafe` code exceptions, or public CLI/MCP surfaces require an **Architecture Decision Record (ADR)** under `docs/adr/` (using `docs/adr/ADR_TEMPLATE.md`).

- ADRs are proposed via pull request and discussed publicly before implementation lands.
- The maintainer approves or rejects ADRs after considering public feedback.

## Future maintainers

If additional maintainers join, they will be added to [`MAINTAINERS.md`](./MAINTAINERS.md), and this document will be updated with an explicit multi-maintainer decision process (for example, consensus with a majority-vote fallback and recusal for conflicts of interest). Until then, no such process exists. Contributors interested in maintainership can say so in a [GitHub issue](https://github.com/Aero123421/OwnMesh/issues).

## Code of Conduct

All participants, including the maintainer, are bound by [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md). Reports that concern the maintainer can go to GitHub's abuse reporting, as described in that document.
