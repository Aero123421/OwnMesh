<div align="center">

# OwnMesh

**自分の Cloudflare アカウントだけで動かす、Windows / macOS / Linux 向けセルフホスト MCP ケイパビリティランタイム。**

[![CI](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/Aero123421/OwnMesh)](https://github.com/Aero123421/OwnMesh/releases/latest)
[![MSRV: 1.92](https://img.shields.io/badge/MSRV-1.92-orange.svg)](./rust-toolchain.toml)

[English](./README.md) | 日本語

[アーキテクチャ](#アーキテクチャ) · [主な機能](#主な機能) · [クイックスタート](#クイックスタート) · [セキュリティ設計](#セキュリティ設計) · [リリース保証](#リリース保証と未完了項目) · [ドキュメント](#ドキュメント)

</div>

---

OwnMesh は、ChatGPT・Claude・Perplexity をはじめとする Streamable HTTP 対応 MCP クライアント、人間、自動化ツールから、自分の Windows / macOS / Linux マシンを安全に操作するためのセルフホストランタイムです。各デバイスにはオープンソースの Rust エージェント（`ownmeshd`）を導入し、コントロールプレーンは自分の Cloudflare アカウントにデプロイした Worker として動かします。**ベンダー管理 SaaS、テレメトリ、既定のクラウドファイルリレーは一切ありません。**

OwnMesh は AI オーケストレータでもリモートデスクトップでもありません。ローカルの `ownmeshd` は常に通常ユーザー権限で動作し、任意の特権処理はネットワークアクセスを持たない別プロセス（`ownmesh-broker`）だけに隔離します。

## アーキテクチャ

```mermaid
flowchart LR
  Client["AI クライアント / 運用者\n(MCP / OAuth 2.1 / Passkey)"]
  CP["Cloudflare コントロールプレーン\n(Workers / D1 / DO / R2*)"]
  Local["ローカル ownmeshd\n(ポリシー / ワークスペース / 監査)"]
  Broker["ownmesh-broker\n(任意導入・ネットワークレス)"]

  Client <-->|"HTTPS + OAuth 2.1 / Passkey"| CP
  CP <-->|"認証済み Device WebSocket"| Local
  Local -. "ローカル IPC (MAC + Nonce)" .-> Broker
```

*\*クラウドファイルリレー（R2）とベンダーテレメトリは既定 OFF であり、ローカル IPC や `ownmesh logs query` はデバイス内に留まります。一方、リモート MCP 経由の通常ファイル読み取りおよびコマンド出力（最大 256 KB）は運用者自身の Cloudflare D1/DO オペレーションストアを通過・保持されます（7 日間保持＋30 日 tombstone）。クレート構成とセキュリティ境界の詳細は [`ARCHITECTURE.md`](./ARCHITECTURE.md) を参照してください。*

## 主な機能

| 領域 | OwnMesh が提供するもの |
| --- | --- |
| **コンパクトな MCP v2 カタログ（`/mcp`）** | 11 個の標準ツール（`ownmesh_inspect` / `ownmesh_fs_read` / `ownmesh_fs_write` / `ownmesh_fs_delete` / `ownmesh_git_read` / `ownmesh_exec` / `ownmesh_session_control` / `ownmesh_copy` / `ownmesh_artifact` / `ownmesh_ops_read` / `ownmesh_query`）と任意導入の `ownmesh_admin`。Streamable HTTP、OAuth 2.1、PKCE `S256`、RFC 8707 `resource` 拘束、動的クライアント登録に対応。 |
| **ポリシーと Passkey 実在確認** | ワークスペース単位の `allow` / `ask` / `deny` ルール、厳密なアクション拘束と冪等性。承認・ポリシー変更・ロック解除・隔離などの機微な操作は、その操作専用の fresh passkey step-up を要求。 |
| **プロンプトインジェクション対策** | 非信頼出力のスポットライト化、OAuth グラント単位の taint 追跡、デバイス間・クライアント間エクスポートのゲート制御。 |
| **ホスト OS サンドボックスと監査** | `developer` プリセットでは **Linux**（Landlock + seccomp）で実実行サンドボックスを強制し、`ownmesh sandbox doctor` が実際のティアと未対応点を報告（macOS Seatbelt プロファイル生成と Windows 段階的制限定義は現時点で診断のみ・実行時未強制）。加えて `ownmesh audit verify` でオフライン検証できるハッシュ連鎖付きローテーション監査ログ（`audit.jsonl`）を提供。 |
| **緊急隔離（キルスイッチ）** | Durable Object によるグローバルロックダウン（オフライン Ed25519 break-glass 付き）、署名付き確認応答を伴うリモート `revoke` / `wipe`、および[インシデント対応ランブック](./docs/runbooks/incident-response.md)。 |
| **マルチデバイス運用 UX** | CLI と内蔵 TUI（`ownmesh`）、4 言語対応の Web 認証 UI・TUI（`en-US` / `ja-JP` / `zh-Hans` / `ru-RU`）、任意有効化のデスクトップ承認通知（`ownmesh notify`、Linux / macOS 対応・Windows は未対応と報告）。 |
| **表示と事実の一致** | UI は検証済みの事実だけを表示。出荷される CLI サーフェスは機械検査され、[`release/SUPPORTED_SURFACES.json`](./release/SUPPORTED_SURFACES.json) に正本があります。 |

## クイックスタート

### 前提条件

- **コントロールプレーン導入:** [Node.js](https://nodejs.org/) `>= 22.6`、`pnpm`（Corepack 経由の `9.15.0`）、[Cloudflare](https://dash.cloudflare.com/) アカウント
- **ローカルマシン:** Linux / macOS / Windows（署名済みバイナリをインストーラで導入、ソースビルド時は Rust `1.92`）

### 1. マシンに OwnMesh をインストールする

**Linux / macOS:**

```bash
curl -fsSL https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.sh | sh
```

**Windows PowerShell:**

```powershell
$p="$env:TEMP\ownmesh-installer.ps1"; Invoke-WebRequest https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.ps1 -OutFile $p; powershell -NoProfile -ExecutionPolicy Bypass -File $p
```

どちらの installer も、minisign 署名と SHA-256 checksum の検証が通ってからシステムに導入します。初回導入後の更新は全 OS 共通で 1 コマンドです:

```bash
ownmesh update
```

`ownmesh update` は署名チェーンの再検証、セッションのドレイン、5 バイナリの原子置換、サービス再起動、バージョン確認までを実行し、失敗時は旧バイナリへロールバックします（進行状況は `ownmesh update status` で確認可能）。

<details>
<summary>手動の署名検証、パッケージマネージャ、installer の保証事項</summary>

- **macOS / Linux の `minisign` 取得:** macOS の 1 行インストールは署名検証用の `minisign` を Homebrew で取得します（`minisign` を自分で入れるか `OWNMESH_MINISIGN` で既存バイナリを指定すれば不要）。Linux では未導入時にハッシュ固定の `minisign` を取得します。
- **手動検証:** installer 本体と `SHA256SUMS`、`SHA256SUMS.minisig` をダウンロードして検証してから実行してください。公開鍵は検証対象のリリースではなくリポジトリのクローンから取得してください（リリース資産は自分自身を保証できません）: [`docs/release-keys/minisign.pub`](./docs/release-keys/minisign.pub)（key ID `C596813EFB0946A4`）。
- **パッケージマネージャ:** OwnMesh が配布しているのは署名付きリリースアーカイブとこれらの installer であり、Homebrew・WinGet・Scoop パッケージはまだありません（リリースには生成済み `ownmesh.rb` formula ファイルが添付されますが、Homebrew tap はありません）。Nix や自前パッケージなどが管理する環境では `ownmesh update` は書き換えを拒否します。管理元パッケージマネージャで更新するか、GitHub Releases から署名付きアーカイブを取得してください。
- **installer の防御仕様:** 自身に埋め込まれた公開鍵だけを信頼し、リダイレクトでの HTTPS ダウングレードを拒否します。`OWNMESH_ALLOW_DOWNGRADE=1` を指定しない限り、新しいバージョンの上に古いバージョンを上書きしません。

</details>

### 2. コントロールプレーンを導入する

リポジトリをクローンし、guided deploy を実行します:

```bash
git clone https://github.com/Aero123421/OwnMesh.git
cd OwnMesh/packages/control-plane
corepack enable
pnpm install --frozen-lockfile
pnpm run deploy:guided
```

guided deploy は D1 の作成/再利用、マイグレーション適用、Worker デプロイ、シークレット設定を行い、オーナーログイン URL、MCP URL（`https://<your-worker>/mcp`）、次に実行する `ownmesh setup` コマンドを表示します。データ配置に関する注記: ベンダーテレメトリと R2 クラウドファイル中継は標準で **OFF** であり、ローカル IPC や `ownmesh logs query` の本文はデバイス外へ送信されません。一方、リモート MCP 経由の通常ファイル読み取りおよびコマンド出力（最大 256 KB）はリプレイ・べき等性のために**運用者自身の** Cloudflare D1 / Durable Object オペレーションストアを通過・保持されます（7 日間の有界保持＋30 日 tombstone）。

クライアント別の接続手順は [`docs/deploy-cloudflare.md`](./docs/deploy-cloudflare.md)、[`docs/chatgpt-connection.md`](./docs/chatgpt-connection.md)、[`docs/mcp-clients.md`](./docs/mcp-clients.md) を参照してください。

### 3. マシンを接続する

1 コマンドで preflight とサンドボックス診断を実行し、設定を書き込んでコントロールプレーンに登録します:

```bash
ownmesh up --domain your-worker.example
```

- **デスクトップ TUI:** `ownmesh` を起動して **Finish setup** を選択できます。
- **スクリプト導入:** `--non-interactive` を付けると対話プロンプトを出さずに fail-closed します。
- **SSH / ヘッドレス環境:** URL と短いコードを表示し、別デバイスから承認できます:

```bash
ownmesh setup --control-plane-url https://your-worker.example --quickstart --device-login --non-interactive --force
```

### 4. 確認する

読み取り専用の診断コマンドです（状態は変更しません）。`--check-network` を付けるとコントロールプレーンの `/health` も確認でき、`ownmesh sandbox doctor` でホスト OS サンドボックスの詳細も確認できます:

```bash
ownmesh doctor --json
```

<details>
<summary>社内ネットワーク（外向き HTTP プロキシとプライベート CA）</summary>

デバイスエージェントのコントロールプレーン接続は、外向き HTTP プロキシと追加の社内ルート CA に対応します。`config.toml` で設定するか、未設定のまま環境変数（`HTTPS_PROXY` / `ALL_PROXY` と `NO_PROXY`、`OWNMESH_CA_BUNDLE` / `SSL_CERT_FILE`）を使います:

```toml
[network]
proxy_url = "http://proxy.corp.example:3128"
ca_bundle_path = "/etc/ssl/certs/corp-root.pem"
```

追加 CA はプラットフォームのルート証明書に追加されるだけで、置き換えはしません。プロキシの認証情報は `config.toml` ではなくサービスの `HTTPS_PROXY` に入れてください。`407` を返すプロキシは `OWNMESH_E_PROXY_AUTH` として報告されます。エージェントはコントロールプレーンの時刻も測定するため、ホストの時計が数分ずれていてもリクエストの有効期限チェックは壊れません。

</details>

## 外部 CLI の汎用セッション

OwnMesh は coding agent 専用プロファイルやベンダー固有アダプタを同梱しません。任意の外部 CLI は、実行ファイルと引数ベクタを明示して汎用セッションとして起動します:

```bash
ownmesh session open dev_example --idempotency-key session-001 -- my-tool --mode batch
```

MCP 側の対応ツールは `ownmesh_session_control`（`action: "open"`、`program: "my-tool"`、`args: ["--mode", "batch"]`）です。OwnMesh が認可・監査する境界はそのプロセス/セッションの起動と制御までであり、外部 CLI が内部で呼び出すツールの意味や権限までは解釈・認可しません。`workspace_id` と `cwd` はパス解決の文脈であり、OS サンドボックスではありません。子プロセス自体の隔離が必要な場合は OS の隔離機構を併用してください。

## セキュリティ設計

- **完全セルフホスト:** コントロールプレーンの所有者はユーザー自身。中央 SaaS は不要です。
- **プライバシー既定 OFF:** テレメトリ、クラウドファイルリレー（R2）、自動アップデート確認、通知はすべて**既定 OFF** です。ローカル IPC と `ownmesh logs query` はデバイス外に出ず、リモート MCP 経由の読み取り・コマンド出力（最大 256 KB）はリプレイ・べき等性のために運用者自身の Cloudflare D1/DO のみに保存されます（7 日間保持＋30 日 tombstone）。
- **OS 資格情報ストア:** シークレットは OS credential store に保存し、`config.toml` には書きません。
- **型付き管理操作と実在確認:** 管理操作は型付きの専用操作のみで、汎用 method/params パススルーはありません。同一ユーザーのローカル socket だけでは人間の実在確認として扱いません。
- **最小権限と任意導入ブローカー:** `ownmeshd` は常に通常ユーザー権限です。ネットワークアクセスを持たない任意の特権ブローカーは必要な場合だけ別途導入します:

```bash
sudo ownmesh privileged install && ownmesh service install
```

*（Windows では最初のコマンドを管理者 PowerShell で、次を通常ユーザーで実行します。）*

- **緊急隔離と監査:** グローバルロックダウン（`LockdownCoordinatorDO` + オフライン Ed25519 break-glass）、リモート `revoke`/`wipe`、オフライン検証可能なハッシュ連鎖監査ログ（`ownmesh audit verify`）。詳細は [`docs/runbooks/incident-response.md`](./docs/runbooks/incident-response.md) を参照してください。
- **透明なポリシー:** Full Access に隠れた hard deny はありません。選択したポリシーの `allow` / `ask` / `deny` は記載どおりに適用されます。

## リリース保証と未完了項目

リリースは **Windows x64** / **macOS arm64・x64** / **Linux musl arm64・x64** のポータブルアーカイブとして配布され、SHA-256 checksum、必須の minisign 署名、ロックファイル由来の CycloneDX 1.5 SBOM、GitHub build provenance が付属します。

| 項目 | 検証済み | 未完了（実機証明済みとは表現しません） |
| --- | --- | --- |
| **特権ブローカー** | 3 OS でネットワークレス lifecycle 実装済み、Linux ネイティブ root receipt 取得済み | macOS / Windows のネイティブ root receipt、MCP → Agent → broker の一連の receipt |
| **MCP クライアント** | ChatGPT CIMD・OAuth・passkey・refresh・MCP、および標準 OAuth 2.1 + PKCE `S256` クライアントをローカル再現テストで検証済み | live のベンダー実機 receipt（[`docs/client-compatibility.md`](./docs/client-compatibility.md) では全クライアント `unverified` または `experimental` 維持）と自動化された外部カナリア |
| **パッケージと OS 署名** | 署名付きポータブルアーカイブと検証済み shell / PowerShell installer | Authenticode、Apple notarization、MSI / NSIS、macOS ネイティブパッケージ、Homebrew / WinGet / Scoop tap |
| **外部レビュー** | リポジトリ内の脅威モデル、セキュリティチェックリスト、CI セキュリティゲート | 独立した第三者セキュリティレビュー |

## 開発

Rust `1.92` / Node `>= 22.6` / `pnpm 9.15.0` をリポジトリ側で固定しています。CI と同一のスイートを `scripts/ci/run.py` で実行できます（定義は [`scripts/ci/suites.toml`](./scripts/ci/suites.toml)）。`just` が入っている環境では `just check` も利用できます:

```bash
python3 scripts/ci/run.py --list
python3 scripts/ci/run.py rust-linux
python3 scripts/ci/run.py rust-linux-stateful
python3 scripts/ci/run.py typescript
```

<details>
<summary>ローカルの cargo / pnpm 品質ゲート全コマンド</summary>

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --all-targets --locked --exclude ownmesh-session-host --exclude ownmeshd
# ownmeshd と ownmesh-session-host はプロセス/OS の状態を共有するため直列で実行します。
cargo test -p ownmeshd --locked -- --test-threads=1
cargo test -p ownmesh-session-host --all-targets --locked -- --test-threads=1
pnpm install --frozen-lockfile
pnpm -r test
pnpm -r typecheck
pnpm -r lint
```

</details>

セットアップと PR の方針は [`CONTRIBUTING.md`](./CONTRIBUTING.md) を参照してください。

## ドキュメント

| カテゴリ | ドキュメント |
| --- | --- |
| **導入とクライアント接続** | [初期設定とサービス](./docs/onboarding.md) · [Cloudflare デプロイ](./docs/deploy-cloudflare.md) · [ChatGPT 接続](./docs/chatgpt-connection.md) · [その他の MCP クライアント](./docs/mcp-clients.md) · [クライアント互換性マトリクス](./docs/client-compatibility.md) |
| **設計とリリース** | [アーキテクチャ](./ARCHITECTURE.md) · [v2.0.4 リリースノート](./docs/RELEASE_NOTES_v2.0.4.md) · [変更履歴 (CHANGELOG)](./CHANGELOG.md) · [公開サーフェス正本](./release/SUPPORTED_SURFACES.json) · [ロードマップ](./docs/ROADMAP.md) |
| **セキュリティと運用** | [脅威モデル](./docs/THREAT_MODEL.md) · [セキュリティポリシー](./SECURITY.md) · [インシデント対応ランブック](./docs/runbooks/incident-response.md) |
| **プロジェクト情報** | [English README](./README.md) · [コントリビューション](./CONTRIBUTING.md) · [サポート](./SUPPORT.md) · [ガバナンス](./GOVERNANCE.md) · [メンテナ](./MAINTAINERS.md) |

## ライセンス

Apache License 2.0 — [LICENSE](./LICENSE) および [NOTICE](./NOTICE) を参照してください。
