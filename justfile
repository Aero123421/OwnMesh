# OwnMesh developer task runner (Issues #382 / #383).
# Canonical CI suites live in scripts/ci/suites.toml and run via scripts/ci/run.py.

set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Install pinned local tools (via mise when present), git hooks, and JS deps.
bootstrap:
    if command -v mise >/dev/null 2>&1; then mise install; fi
    if command -v lefthook >/dev/null 2>&1; then lefthook install; fi
    pnpm install --frozen-lockfile

# Run full local verification matching PR fast gates.
check: lint test-fast anti-slop

# Fast parallel test suite using cargo-nextest (with cargo test fallback) + TS + CI unit tests.
# The fallback runs the stateful ownmeshd / ownmesh-session-host suites serially.
test-fast:
    if command -v cargo-nextest >/dev/null 2>&1; then \
        cargo nextest run --workspace --locked; \
    else \
        cargo test --workspace --locked --exclude ownmesh-session-host --exclude ownmeshd; \
        cargo test -p ownmeshd --locked -- --test-threads=1; \
        cargo test -p ownmesh-session-host --locked -- --test-threads=1; \
    fi
    pnpm -r test
    python3 -m unittest discover -s scripts/ci/tests -p '*test*.py'

# Format Rust workspace in place.
fmt:
    cargo fmt --all

# Run Rust formatting check, Clippy, and TypeScript typecheck/lint.
lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    pnpm -r typecheck
    pnpm -r lint

# Run the monotonic LOC and #[allow(...)] anti-slop ratchet check.
anti-slop:
    python3 scripts/ci/anti_slop.py

# Audit Rust dependency advisories, licenses, bans, and sources via cargo-deny.
audit-deps:
    cargo deny check
