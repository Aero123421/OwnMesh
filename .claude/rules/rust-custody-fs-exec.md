---
paths:
  - "crates/ownmesh-{fs,exec,transfer,persist}/**"
---

# Rust Workspace Custody, FS, Exec & Persistence

Changes in `ownmesh-fs` and `ownmesh-exec` are cross-platform sensitive (Linux, Windows, macOS) and enforce host custody boundaries.

## Mandatory Invariants

- **Workspace root confinement (`ownmesh-fs`)**: Canonicalize and verify every target path stays inside the authorized workspace root. Defend against symlink/junction escapes, `..` traversal, TOCTOU races, and Windows/macOS path normalization quirks.
- **Safe command execution (`ownmesh-exec`)**: Avoid unescaped shell interpolation; pass argv explicitly, enforce cwd/env/timeout/output byte bounds, and terminate child process trees cleanly on cancel or timeout.
- **Unsafe FFI discipline**: Only `ownmesh-fs` and `ownmesh-exec` may use `unsafe` for OS FFI (never `ownmesh-transfer` or `ownmesh-persist`). Every `unsafe` block must be minimal and documented with `// SAFETY:`.
- **Resumable transfers (`ownmesh-transfer`)**: Enforce size/chunk limits, verify cryptographic integrity/checksums before commit, commit atomically via temp-file + rename, and fail closed on partial or corrupted state. Cloud file relay remains off by default.
- **Crash-safe persistence (`ownmesh-persist`)**: Use atomic write-temp + fsync + rename; set owner-only permissions (`0600` / restrictive ACLs) on sensitive state files.

## Verification

- Run focused crate tests: `cargo test -p ownmesh-fs`, `cargo test -p ownmesh-exec`, `cargo test -p ownmesh-transfer`, `cargo test -p ownmesh-persist`.
- Keep builds warning-free under `RUSTFLAGS=-D warnings` (`clippy::all` + `clippy::pedantic`).
