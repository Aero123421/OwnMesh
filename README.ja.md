# OwnMesh

[![CI](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/Aero123421/OwnMesh)](https://github.com/Aero123421/OwnMesh/releases/latest)
[![MSRV: 1.92](https://img.shields.io/badge/MSRV-1.92-orange.svg)](./rust-toolchain.toml)

OwnMesh は、ChatGPT などの AI クライアントから、自分の Windows / macOS /
Linux マシンを使えるようにするソフトウェアです。すべてセルフホストです。
各デバイスにはオープンソースの Agent を入れ、コントロールプレーンは
自分の Cloudflare アカウントにデプロイした Cloudflare Worker として動きます。
ベンダー管理のサービスはなく、テレメトリも送信もありません。

AI オーケストレータでもリモートデスクトップでもありません。ローカルの
Agent はユーザー権限で動作し、特権処理は任意導入の別プロセス（ネットワーク
アクセスなしのブローカー）だけが担当します。

## アーキテクチャ

```mermaid
flowchart LR
  Client["AI クライアント\n(ChatGPT / MCP)"]
  CP["Cloudflare コントロールプレーン\n(Workers / D1 / DO / R2*)"]
  Local["ローカル ownmeshd\n(ポリシー / ワークスペース管理)"]
  Broker["ownmesh-broker\n(任意導入・ネットワークレス)"]

  Client <-->|"HTTPS + OAuth 2.1 / Passkey"| CP
  CP <-->|"認証済み Device WebSocket"| Local
  Local -. "ローカル IPC (MAC + Nonce)" .-> Broker
```

*\*クラウドファイルリレー（R2）は既定 OFF です。明示的に転送しない限り、ファイル・コマンド出力・ログはローカルに留まります。クレート構成とセキュリティ境界の詳細は [`ARCHITECTURE.md`](./ARCHITECTURE.md) を参照してください。*

## できること

- **ChatGPT がそのままクライアントになる。** MCP エンドポイントを OAuth・
  動的クライアント登録・オーナー向け passkey ログイン付きで公開します。
- **複数マシンの操作。** CLI または内蔵 TUI でデバイスを登録すると、
  コマンド実行、許可パスの読み書き、ログ照会、対話セッション、マシン間
  ファイル転送ができます。
- **ポリシーは自分で決める。** すべての要求が allow/ask/deny ルールを通過
  します。承認・ポリシー変更・解除などの敏感な操作は、その操作専用の
  fresh passkey 承認を追加で要求します。
- **表示と実際の一致。** UI は検証済みの事実だけを表示します。出荷される
  CLI サーフェスは機械検査され、
  [`release/SUPPORTED_SURFACES.json`](./release/SUPPORTED_SURFACES.json)
  に正本があります。

## クイックスタート

### 前提条件

- **コントロールプレーン導入:** [Node.js](https://nodejs.org/) `>= 22.6`、`pnpm`（Corepack 経由の `9.15.0`）、[Cloudflare](https://dash.cloudflare.com/) アカウント
- **ローカルマシン:** Linux / macOS / Windows（署名済みバイナリをインストーラで導入、ソースビルド時は Rust `1.92`）

### 1. マシンに OwnMesh をインストールする

Linux / macOS:

```bash
curl -fsSL https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.sh | sh
```

Windows PowerShell:

```powershell
$p="$env:TEMP\ownmesh-installer.ps1"; Invoke-WebRequest https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.ps1 -OutFile $p; powershell -NoProfile -ExecutionPolicy Bypass -File $p
```

どちらの installer も、署名と checksum の検証が通ってからインストールしま
す。macOS の 1 行インストールは署名検証用の `minisign` を Homebrew で取得
します（`minisign` を自分で入れるか `OWNMESH_MINISIGN` で指定すれば不要）。
Linux では見つからない場合に hash 固定の `minisign` を取得します。

手動で確認したい場合は、installer 本体と `SHA256SUMS`、`SHA256SUMS.minisig`
をダウンロードし、実行前に検証してください。公開鍵は検証対象のリリースでは
なくリポジトリのクローンから取ってください（リリース資産は自分自身を保証で
きません）: [`docs/release-keys/minisign.pub`](./docs/release-keys/minisign.pub)、
key ID `C596813EFB0946A4`。

初回インストール後の更新は、全 OS 共通で 1 コマンドです。

```bash
ownmesh update
```

署名チェーンの再検証、session の終了、5 バイナリの原子置換、サービスの再
起動、version 確認までを行い、失敗時は旧バイナリへ戻します。進行状況は
`ownmesh update status` で見られます。

OwnMesh が配布しているのは署名付きリリースアーカイブとこれらの installer
で、Homebrew・WinGet・Scoop のパッケージはまだありません（リリースには生成
済みの `ownmesh.rb` formula ファイルが添付されますが、Homebrew tap はありま
せん）。パッケージマネージャー（Nix や自前のパッケージなど）が管理するイン
ストールは `ownmesh update` が書き換えを拒否するので、そのパッケージマネー
ジャーで更新するか、GitHub Releases から署名付きリリースアーカイブを取得し
てください。

installer は自身に埋め込まれた公開鍵だけを信頼し、リダイレクトでの HTTPS
ダウングレードを拒否します。また `OWNMESH_ALLOW_DOWNGRADE=1` を設定しない限
り、新しいバージョンの上に古いバージョンをインストールしません。

### 2. コントロールプレーンを導入する

リポジトリをクローンし、guided deploy を実行します（`Node >=22.6` と `pnpm` が必要です）:

```bash
git clone https://github.com/Aero123421/OwnMesh.git
cd OwnMesh/packages/control-plane
corepack enable
pnpm install --frozen-lockfile
pnpm run deploy:guided
```

guided deploy は D1 の作成/再利用、migration、Worker deploy、secret 設定を
行い、オーナーログイン URL と ChatGPT MCP URL、そして次に実行する
`ownmesh setup` コマンドを表示します。詳細は
[`docs/deploy-cloudflare.md`](./docs/deploy-cloudflare.md) と
[`docs/chatgpt-connection.md`](./docs/chatgpt-connection.md) を参照してください。

### 3. マシンを接続する

1 コマンドで preflight と sandbox probe を実行し、設定を書き込み、このデバイ
スをコントロールプレーンに登録します:

```bash
ownmesh up --domain your-worker.example
```

スクリプトからのインストールでは `--non-interactive` を付けます（プロンプト
を出さずに fail closed します）。デスクトップなら代わりに TUI を起動して
**Finish setup** を選べます。

```bash
ownmesh
```

SSH やヘッドレス環境では、URL と短いコードが表示され、別のデバイスから承認
します。

```bash
ownmesh setup --control-plane-url https://your-worker.example --quickstart --device-login --non-interactive --force
```

### 4. 確認する

読み取り専用で、状態は変えません。`--check-network` を付けるとコントロー
ルプレーンの `/health` も確認します。

```bash
ownmesh doctor --json
```

### 社内ネットワーク（プロキシとプライベート CA）

デバイスエージェントのコントロールプレーン接続は、外向き HTTP プロキシと追
加の社内ルート CA に対応します。`config.toml` で設定するか、未設定のまま環境
変数（`HTTPS_PROXY` / `ALL_PROXY` と `NO_PROXY`、`OWNMESH_CA_BUNDLE` /
`SSL_CERT_FILE`）を使います:

```toml
[network]
proxy_url = "http://proxy.corp.example:3128"
ca_bundle_path = "/etc/ssl/certs/corp-root.pem"
```

追加 CA はプラットフォームのルート証明書に追加されるだけで、置き換えはしませ
ん。プロキシの認証情報は `config.toml` ではなくサービスの `HTTPS_PROXY` に入
れてください。`407` を返すプロキシは `OWNMESH_E_PROXY_AUTH` として報告されま
す。エージェントはコントロールプレーンの時刻も測定するため、ホストの時計が数
分ずれていてもリクエストの有効期限チェックは壊れません。

## 外部 CLI の汎用セッション

OwnMesh は coding agent 専用 Profile やベンダー固有 Adapter を同梱しません。
任意の外部 CLI は、実行ファイルと引数を正確に指定して汎用 session として起動
します。

```bash
ownmesh session open dev_example --idempotency-key session-001 -- my-tool --mode batch
```

MCP では `ownmesh_session_open` に `program: "my-tool"` と
`args: ["--mode", "batch"]` を渡します。OwnMesh が認可・監査する境界は、その
process/session の起動と制御までです。外部 CLI が内部で呼ぶ tool の意味や権限
までは解釈・認可しません。`workspace_id` と `cwd` はパス解決の文脈であり、OS
sandbox ではありません。子 process 自体の隔離が必要な場合は OS の隔離機構
を併用してください。

## セキュリティ設計

- コントロールプレーンの所有者はユーザー自身。中央 SaaS は不要です。
- telemetry・cloud relay・update の自動確認は既定 OFF。ファイル、コマンド
  出力、ログは、明示的に転送しない限りローカルに留まります。
- credential は OS credential store に保存され、`config.toml` には書きませ
  ん。
- 管理操作は型付きの操作として定義されており、任意の method/params を通す
  経路はありません。同一ユーザーのローカル socket だけでは人の存在として
  扱いません。
- `ownmeshd` は常にユーザー権限です。任意の特権ブローカーはネットワークア
  クセスを持たず、必要な場合だけ別途導入します:

```bash
sudo ownmesh privileged install && ownmesh service install
```

（Windows では最初のコマンドを Administrator PowerShell で、次を通常ユーザー
で実行します。）

- Full Access に隠れた hard deny はありません。選択した policy の
  allow/ask/deny は記載どおりに適用されます。

## リリース保証と未完了項目

リリースは Windows x64 / macOS arm64・x64 / Linux musl arm64・x64 の
portable archive で提供され、SHA-256 checksum、minisign 署名、CycloneDX
SBOM、GitHub build provenance が付きます。

検証済みのことと、まだ残っていること:

- ネットワークレス特権ブローカーの lifecycle は 3 OS 実装済みです。Linux
  は root 実機 receipt を取得済み。macOS/Windows の native receipt と
  MCP → Agent → broker の一連の receipt は未取得で、実機証明済みとは表現し
  ません。
- ChatGPT の動的登録・OAuth・passkey return・refresh・MCP link は実装済み
  で、ローカルの再現可能なテストで検証しています。live の ChatGPT receipt は
  まだリポジトリに記録されていないため、
  [`docs/client-compatibility.md`](./docs/client-compatibility.md) では
  `unverified` のままです。自動化された外部検証も今後の項目です。
- Authenticode、Apple notarization、MSI/NSIS、macOS native package はこの
  リリース列の対象外です。

## 開発

Rust `1.92` / Node `>= 22.6` / `pnpm 9.15.0` をリポジトリ側で固定しています。品質ゲー
ト:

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

CI は同じゲートを `python3 scripts/ci/run.py <suite>`（例: `rust-linux`、
`rust-linux-stateful`）で実行します。各 suite のコマンドは
[`scripts/ci/suites.toml`](./scripts/ci/suites.toml) にあります。セットアップと
PR の方針は [`CONTRIBUTING.md`](./CONTRIBUTING.md) を参照してください。

## ドキュメント

- [English README](./README.md)
- [アーキテクチャ](./ARCHITECTURE.md)
- [変更履歴 (CHANGELOG)](./CHANGELOG.md)
- [公開サーフェス](./release/SUPPORTED_SURFACES.json)
- [初期設定とサービス](./docs/onboarding.md)
- [Cloudflare deployment](./docs/deploy-cloudflare.md)
- [ChatGPT connection](./docs/chatgpt-connection.md)
- [Threat model](./docs/THREAT_MODEL.md)
- [セキュリティポリシー](./SECURITY.md)
- [ロードマップ](./docs/ROADMAP.md) — 次に何をやり、何をやらないか
- [サポート](./SUPPORT.md)・[ガバナンス](./GOVERNANCE.md)・[メンテナ](./MAINTAINERS.md)

## ライセンス

Apache License 2.0 — [LICENSE](./LICENSE) および [NOTICE](./NOTICE) を参照してください。
