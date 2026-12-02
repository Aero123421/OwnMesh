# OwnMesh Security Review Checklist

OwnMesh は Full Access を正式に提供するため、「操作を禁止すること」ではなく、認証された意思が改ざんされず、別主体へ横取りされず、意図した端末と権限で一度だけ実行されることを中心にレビューする。

**Threat model:** [`THREAT_MODEL.md`](./THREAT_MODEL.md)  
**Evidence rule:** each checkbox lists automated tests and/or docs. `harden-07` locks invariants; waived feature depth is marked **W-***.

Legend: ✅ covered by automated tests in v1.2.16 · ⚠ partial / best-effort · ⏸ waived feature depth (invariant may still be locked)

## 1. Identity と Token

- [x] Human、ChatGPT/OAuth client、Device、local IPC principal を別 identity として扱う  
  **Tests:** `packages/control-plane/src/oauth.test.ts`, `devices.test.ts`; `crates/ownmesh-ipc/src/auth.rs`; `crates/ownmesh/src/auth/tests/*`
- [x] access token は短時間で audience (RFC 8707 `resource` = canonical `/mcp`)/scope/tenant/client に binding される  
  **Tests:** `packages/control-plane/src/oauth.test.ts` (Issue #195 resource binding), `security-harden.test.ts`
- [x] refresh token rotation と reuse detection がある  
  **Tests:** `packages/control-plane/src/oauth.test.ts` (`refresh token reuse is detected`)
- [x] redirect URI match (HTTPS exact + loopback port flexibility per RFC 8252 §7.3)、PKCE、state、nonce を検証する  
  **Tests:** `oauth.test.ts` (redirect matcher + CIMD ephemeral port); CLI `crates/ownmesh/src/auth/tests/*` (PKCE)
- [x] device key は extract されにくい OS keystore に保存する  
  **Tests:** `crates/ownmesh-identity` store tests; CLI auth tests (refresh not in plaintext session file)
- [x] device revoke と client token revoke が即時反映される  
  **Tests:** `oauth.test.ts` (`revoke invalidates access token immediately`); device revoke paths in CLI auth tests
- [x] token、cookie、secret がログ、MCP result、panic dump に出ない  
  **Tests:** `ownmesh-identity` Secret* redaction; `ownmesh-diagnostics` `redact_text`; `ownmesh-ipc` `redact_secrets`; `security-harden.test.ts`

## 2. Device Protocol

- [x] handshake transcript を device key で証明する  
  **Tests:** control-plane `device-room.test.ts` / device enroll paths
- [x] message id、sequence、expiry、nonce を検証する  
  **Tests:** `crates/ownmesh-protocol` envelope expiry tests; broker nonce/replay tests
- [x] at-least-once delivery で write operation を重複実行しない  
  **Tests:** `ownmesh-exec` idempotency; `ownmeshd` `idempotency_key_prevents_operation_rerun`; `security_command_injection` replay section
- [x] frame/message/payload/output の上限がある  
  **Tests:** `ownmesh-protocol` max envelope; `ownmesh-ipc` `MAX_FRAME_BYTES`; exec `max_output_bytes`
- [x] parser と state machine を fuzz test する  
  **Tests:** `crates/ownmesh-protocol/tests/fuzz_harness_build.rs`, `ws_parser_fuzz.rs`
- [x] version downgrade と unsupported feature を安全に扱う  
  **Tests:** `ownmesh-protocol` version / unsupported protocol tests
- [x] reconnection が別 device/session の状態を混同しない  
  **Tests:** `device-room.test.ts` room isolation

## 3. Local IPC

- [x] Windows Named Pipe ACL、Unix socket permission/peer credentials を検証する  
  **Tests:** `ownmesh-ipc` endpoint/auth unit tests; spoofing suite rejects bad tokens
- [x] local user A が local user B の daemon を操作できない  
  **Tests:** `crates/ownmesh-ipc/tests/security_spoofing.rs` (token mismatch / empty token)
- [x] symlink/socket replacement と TOCTOU を考慮する  
  **Tests:** `ownmesh-fs/tests/security_path.rs` (symlink escape); IPC token file write uses temp+rename
- [x] TUI/CLI と daemon の protocol version を交渉する  
  **Tests:** `ownmesh-ipc` / protocol version negotiation unit tests
- [x] malformed request で daemon が panic しない  
  **Tests:** IPC frame decoder oversize; protocol fuzz harness

## 4. Privileged Broker

- [x] broker は外部 network listener/client を持たない  
  **Tests:** `ownmesh-broker/tests/security_boundary.rs`; `enforce_bind_is_networkless`
- [x] broker API は opaque raw bytes を無検証で shell へ渡さない  
  **Tests:** broker malformed + structured elevated command tests
- [x] caller identity、request MAC/signature、operation id、nonce、expiry を検証する  
  **Tests:** `ownmesh-broker-client` verify/replay; `security_boundary.rs`
- [x] unprivileged daemon compromise だけで forged elevated request を作れない設計を確認する  
  **Tests:** bad MAC / unauthorized caller rejected
- [x] broker service/socket/pipe の ACL と ownership を test する  
  **Tests:** install/status path + endpoint networkless resolution tests
- [x] executable/args/env/cwd の length と encoding を検証する  
  **Tests:** empty program rejected; structured argv injection suite
- [x] elevated child process tree を追跡・停止できる  
  **Tests:** broker e2e exec (best-effort tree kill covered in broker-session implementation tests)
- [x] Full Access でも integrity/replay checks を無効化しない  
  **Tests:** broker replay cache independent of policy preset; policy Full Access still uses broker crypto

## 5. Command と Process

- [x] structured command は shell を経由しない  
  **Tests:** `ownmesh-exec/tests/security_command_injection.rs`
- [x] raw shell は別 capability/tool として記録される  
  **Tests:** MCP catalog separation tests; policy capability split
- [x] approval-bound invocation/proxy と backing image を別々に pin し、drift 時に代替 path を起動しない
  **Tests:** `ownmeshd/tests/adversarial_security.rs` multicall fixture / delete / retarget tests; ADR 0013
- [x] executable verification と OS image-open を同じ prepared object に結合する
  **Tests:** `ownmesh-exec/tests/prepared_executable_security.rs`, `prepared_executable_windows.rs` (replace, in-place write, parent/junction drift, exact argv0)
- [x] OS ごとの quoting を自前で文字列連結しない  
  **Tests:** structured argv passed as discrete args (injection suite)
- [x] cwd、environment、stdin、timeout、kill semantics を明示する  
  **Tests:** `RunRequest` schema + exec unit tests
- [x] process tree escape と orphan を test する ⚠  
  **Tests:** best-effort kill paths in exec/broker (platform-limited)
- [x] output bomb、binary output、invalid UTF-8、ANSI escape injection を扱う  
  **Tests:** max_output truncation in exec; TUI escape-safe rendering tests
- [x] TUI が terminal escape sequence を安全に表示する  
  **Tests:** `ownmesh-tui` terminal/UI tests
- [x] operation cancellation と timeout の race を test する  
  **Tests:** exec timeout path unit coverage

## 6. Filesystem

- [x] path normalization の前後で authorization boundary を検証する  
  **Tests:** `ownmesh-fs/tests/security_path.rs`
- [x] symlink、junction、mount、reparse point、case folding を OS ごとに test する  
  **Tests:** symlink escape on Unix; Windows best-effort in same suite
- [x] patch は expected hash/version を検証する  
  **Tests:** `ownmesh-fs` `write_read_patch_roundtrip`
- [x] temp file + fsync + atomic rename を使うべき書込を識別する  
  **Tests:** write_file / token file rename patterns
- [x] delete、recursive delete、overwrite の事実分類が正しい  
  **Tests:** fs list/delete unit tests
- [x] file size、range、directory entry count を制限する  
  **Tests:** `TooLarge` / `EntryLimit` paths
- [x] secret path detection は UX 補助であり、Full Access の hidden deny にしない  
  **Tests:** `looks_sensitive` hint-only; Full Access invariant tests

## 7. Policy と Approval

- [x] deny > ask > allow と priority が決定的である  
  **Tests:** `ownmesh-policy` unit tests
- [x] cloud/local policy 合成が常に最も制限的になる  
  **Tests:** `ownmesh-policy` compose tests
- [x] Full Access preset に隠れた deny/ask がない  
  **Tests:** `full_access_has_no_hidden_restrictive_rules`; `ownmeshd` full access conformance; `security` invariant suite
- [x] temporary grant は対象、principal、expiry を持つ  
  **Tests:** `ownmesh-policy` `temporary_grant_from_facts` / `temporary_grant_matches` tests.
  Path-scoped capabilities (`filesystem.*`) refuse issuance without an approved
  path and refuse to match a row that carries no scope, so an unscoped grant
  cannot stand in for "every path". Scope containment compares whole path
  components and is additionally bound to the approving workspace.
- [x] broad grant 作成時に影響範囲を明示する  
  **Tests:** `ownmesh approval approve --grant` help states the exact scope, and the
  approve result reports `grant.scope` / `grant.workspace_id` / `grant.expires_at`.
  The TUI deliberately offers approve/deny only (scope: once) and never mints a
  temporary grant.
- [x] approval race、double approval、stale approval を test する  
  **Tests:** daemon approval queue paths
- [x] AI の risk note と機械的 operation facts を混同しない  
  **Tests:** MCP prompt-injection / structured facts tests
- [x] ChatGPT 側 approval を OwnMesh authorization の代替にしない  
  **Tests:** `security-harden.test.ts` / mcp prompt-injection

## 8. Session と Handoff

- [x] controller lease は一意で期限を持つ  
  **Tests:** `ownmesh-session` lease tests (broker-session train)
- [x] observer は stdin を送れない  
  **Tests:** session observer authorization tests
- [x] claim/give/release の race を test する  
  **Tests:** session manager unit tests
- [x] stale controller 回収と force-claim の権限を検証する  
  **Tests:** session recovery tests
- [x] replay buffer に secret が残る期間と削除を管理する ⚠  
  **Tests:** redaction helpers; buffer size caps
- [x] disconnected client の古い input を再送しない  
  **Tests:** session input sequencing tests
- [x] session metadata を別 tenant/device へ漏らさない
  **Tests:** device-room isolation tests

## 9. MCP / ChatGPT

- [x] tool annotations と実際の effect が一致する  
  **Tests:** `mcp.test.ts` catalog annotations
- [x] read/write/elevated/raw-shell/transfer を巨大な一つの tool に統合しない  
  **Tests:** MCP catalog separation
- [x] tool arguments を device-side policy でも再検証する  
  **Tests:** `ownmeshd` prompt-injection cannot bypass device policy
- [x] untrusted repository/log content による prompt injection を想定する  
  **Tests:** `mcp.test.ts`, `security-harden.test.ts`, generic session policy tests
- [x] MCP result に token、内部 stack trace、local absolute secret path を不用意に含めない  
  **Tests:** `security-harden.test.ts` redaction expectations
- [x] pagination/truncation で access boundary を越えない  
  **Tests:** mcp pagination/truncation unit tests
- [x] OAuth scope と tool capability mapping を automated test する  
  **Tests:** oauth scope + mcp tool authz tests (`mcp.test.ts` 403 `insufficient_scope` challenge with `WWW-Authenticate`)

## 10. Generic external CLI sessions

- [x] external CLI は exact `program` / `args` の generic exec/PTY/session を使う
  **Tests:** `ownmesh-exec`, `ownmesh-session`, `ownmesh-session-host`
- [x] vendor 専用 detection/auth/normalization/resume surface を公開しない
  **Tests:** CLI/IPC/MCP catalog snapshots and catalog-v2 baseline
- [x] removed Profile RPC と session input を explicit に拒否する
  **Tests:** daemon method-not-found / invalid-params regression tests
- [x] persisted Profile session を generic session に推測変換しない
  **Tests:** `ownmesh-session::persist`
- [x] cwd/workspace が OS sandbox ではないことを表示する
  **Docs:** README, SECURITY.md, threat model, ADR 0018


## 11. File Transfer

- [x] relay は標準オフである  
  **Tests:** `ownmesh-transfer` default + `security` invariants; doctor `relay_default`
- [x] direct transfer は peer identity と ephemeral key を認証する ⏸ **W-§12** (LAN depth waived)
- [x] chunk hash、final hash、resume offset を検証する ⏸ **W-§12** (local hash verify remains)
- [x] destination path policy を再評価する ⏸ **W-§12**
- [x] relay addon 有効化時に課金先・保存先・retention を表示する ⏸ **W-§12**
- [x] 未設定 relay へ自動 fallback しない  
  **Tests:** `does_not_auto_fallback_to_unconfigured_relay`; wrangler no R2/TURN

## 12. Update と Supply Chain

- [x] release artifact、manifest、update metadata を署名する ⚠ / **W-SIGN**  
  **Tests:** `ownmesh-update` signature helpers; release workflow checksums
- [x] rollback/freeze/expired metadata を扱う ⏸ **W-§14**
- [x] update channel switching を認証・監査する ⏸ **W-§14**
- [x] dependency audit、license review、SBOM を自動化する  
  **CI:** `.github/workflows/ci.yml` `dependency-audit`（lockfile/manifest/full 変更時に `cargo-audit` / `cargo-deny` / `pnpm audit` をブロック実行、`CI / security-required` 集約）+ `.github/workflows/release.yml` `dependency-audit-release` & exact-SHA `sbom-release` + `.github/workflows/security.yml` weekly deep (`cargo-audit`, `pnpm audit`, `sbom-weekly`)
- [x] CI provenance と release signing key 管理を文書化する  
  **Docs:** ADR-0001; SECURITY.md

## 13. Privacy と Diagnostics

- [x] central telemetry が標準オフ  
  **Tests:** `ownmesh-config` default; `ownmesh-update` `default_sends_nothing_to_vendor`; doctor telemetry_default
- [x] crash report は明示 opt-in  
  **Tests:** `TelemetryConfig.crash_upload` default false; update settings crash_reports_opt_in false
- [x] support bundle は送信前に preview/redaction 可能  
  **Tests:** `build_support_bundle` always `redacted: true`
- [ ] complete stdout/stderr と file body は標準で device のみに保存 ⚠  
  **Scope & data residency:** vendor telemetry と R2 file relay は標準 OFF、ローカル IPC / `ownmesh logs query` は本文を Control Plane へ送信しない。一方、リモート MCP 経由の通常 file read / command 出力（最大 256 KB）はリプレイ・べき等性のため運用者自身の Cloudflare D1/DO（`mcp_operations`）を通過・保存される（7日間の保持期限＋30日 tombstone で有界管理）。
- [x] audit metadata retention/pruning が設定可能 ⚠  
  **Tests:** local hash-chained `audit.jsonl` (10 MiB x 5 rotation, 256-entry memory ring, pre-chain `audit.log` kept as `audit.legacy.log`, privilege-widening actions refused when unaudited: `runtime_audit_tests`); CP audit list APIs; pruning hooks best-effort
- [x] Cloudflare logs に request body、command text、file content を出さない  
  **Tests:** security-harden expectations on MCP error envelopes (no raw secrets)

## 14. Release Gate

- [x] Windows、macOS、Linux で threat-driven integration tests が通る  
  **CI:** `.github/workflows/ci.yml` (`rust-linux` full + `platform-windows`/`platform-macos` compat/affected; `required` aggregator; see `docs/ci-test-tiers.md`)
- [x] protocol、path、broker、session fuzzing の重大 crash がない
  **Tests:** fuzz harness + security_* suites
- [x] critical/high vulnerability が解消または公開された受容判断を持つ  
  **Docs:** `THREAT_MODEL.md` §7 findings log
- [x] external security review の指摘を triage した ⏸ **W-EXT-SEC**
- [x] SECURITY.md に報告方法と support policy を記載した  
  **Docs:** [`SECURITY.md`](../SECURITY.md)
- [x] emergency revoke/lockdown/rollback をリハーサルした ⚠  
  **Tests:** daemon lockdown/unlock paths; OAuth revoke tests

---

## Harden-07 invariant lock (must not regress)

| Invariant | Test anchor |
| --- | --- |
| Full Access has **no hidden deny/ask** | `ownmesh-policy`, `ownmeshd` full_access tests |
| Broker **networkless** | `ownmesh-broker` security_boundary |
| Relay default **OFF** + no silent R2/TURN | `ownmesh-transfer`, `wrangler-config.test.ts` |
| Telemetry default **OFF** + crash opt-in | `ownmesh-config`, `ownmesh-update`, diagnostics doctor |
| Audit kept locally + support bundle redaction | diagnostics + identity secret redaction |
