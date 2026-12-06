# SBOM / CBOM 整備および SLSA Build Level 3 対応ガイド

[English reference](slsa-sbom-cbom.md) · 日本語

> **ステータス**: CycloneDX 1.6 SBOM / CBOM / EU CRA VEX（`vex.cdx.json`）生成・検証基盤、ワークフロー/Dockerfile 固定化、`cargo-deny`、GitHub Artifact Attestations、独立オブザーバ型 SLSA Build L3 パイプラインを実装済み。
> **関連ファイル**:
> - チェックイン済み CBOM: [`docs/security/cbom.cdx.json`](cbom.cdx.json)
> - BOM 生成・検証スクリプト: [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs)
> - コンプライアンステスト: [`test/bom-compliance.test.mjs`](../../test/bom-compliance.test.mjs)
> - Rust サプライチェーンポリシー: [`deny.toml`](../../deny.toml)
> - CI / リリースワークフロー: [`.github/workflows/check.yml`](../../.github/workflows/check.yml) / [`.github/workflows/supply-chain.yml`](../../.github/workflows/supply-chain.yml) / [`.github/workflows/release.yml`](../../.github/workflows/release.yml)

---

SBOM・CBOM・VEX は構成要素や脆弱性影響評価を記録し、SLSA の来歴証明は成果物がどのワークフローで作られたかを検証するために使う。暗号実装や配備環境のセキュリティー評価は別途必要であり、soraneSend は評価用の working prototype として提供する。[検証範囲](../../README.md#validation-status)

## 1. 全体アーキテクチャ

soraneSend は TypeScript/Node.js（Cloudflare Workers・PWA・プロトコルライブラリ）、Rust（単一バイナリリレー・CLI）、ベンダー同梱 PQC 暗号バンドル（`protocol/vendor/*.mjs`）、および OCI コンテナから成るマルチエコシステム構成を採用している。本整備では **CycloneDX 1.6** を共通フォーマットとして SBOM・CBOM・EU CRA VEX を一元管理し、**SLSA v1.0/v1.1 Build Level 3** に適合するビルド・来歴署名・検証パイプラインを構築した。

```mermaid
flowchart LR
  subgraph Sources["ソース・ロックファイル・コンテナ"]
    PL["package-lock.json (npm)"]
    CL["Cargo.lock / Cargo.toml (Rust)"]
    VP["protocol/vendor/*.mjs (PQC)"]
    DF["deploy/*/Dockerfile (SHA256固定)"]
  end

  subgraph BOM["scripts/generate-bom.mjs (CycloneDX 1.6)"]
    SBOM["sbom.cdx.json"]
    CBOM["cbom.cdx.json (docs/security/ にチェックイン)"]
    VEX["vex.cdx.json (EU CRA VEX)"]
    UBOM["bom.cdx.json (統合 SBOM+CBOM)"]
  end

  subgraph CI["GitHub Actions (SHA固定・最小権限)"]
    CHK["check.yml / supply-chain.yml\nbom:check / cargo-deny / Scorecard"]
    BLD["release.yml: build-release\n決定論的アーカイブ + GitHub Attestations"]
    CNT["release.yml: build-containers\nGHCR + BuildKit SBOM/Provenance"]
    OBS["release.yml: slsa-l3-provenance\nslsa-framework/actions 独立オブザーバ"]
    PUB["release.yml: publish-release\nGitHub Release 公開"]
  end

  Sources --> BOM
  BOM --> CHK
  BOM --> BLD
  BOM --> CNT
  BLD --> OBS
  BLD --> PUB
  CNT --> PUB
  OBS --> PUB
```

---

## 2. SBOM（Software Bill of Materials）の整備

### 2.1 生成対象とフォーマット
[`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs) は外部ネットワーク依存ゼロの Node.js 26 LTS スクリプトとして、**OWASP CycloneDX 1.6 JSON Schema** に厳密準拠した 4 ファイル（`sbom.cdx.json`, `cbom.cdx.json`, `vex.cdx.json`, `bom.cdx.json`）を決定論的に生成する（PR #92 で EU CRA VEX を追加）。

| 生成ファイル | 用途 | 収録範囲 |
| :--- | :--- | :--- |
| `bom-out/sbom.cdx.json` | ソフトウェア依存関係台帳 | npm 全解決パッケージ（`SHA-512` SRI→hex 変換、SPDX ライセンス、`runtime`/`dev`/`optional` スコープ、依存グラフ）、Rust 6 ワークスペース crate（`send-types`, `send-crypto`, `send-crypto-ffi`, `send-relay-core`, `send-relay-bin`, `send-client`）+ 全推移的 crate（`Cargo.lock` `SHA-256`、依存グラフ）、ベンダー同梱 PQC バンドル 3 点（ライブ `SHA-256`）、Dockerfile ベースイメージ 3 点（`@sha256:` ダイジェスト） |
| `docs/security/cbom.cdx.json` | 暗号資産台帳（Git 管理） | 暗号アルゴリズム 23 件（プロトコル暗号 16 件＋ICAO 9303 旅券互換 7 件）、暗号プロトコル 8 件、鍵・秘密マテリアル分類 5 件、第一者暗号実装モジュール 6 件（`send-crypto-ffi` を含む）、ベンダー同梱 PQC バンドル 3 件、`dependsOn` / `provides` 関係グラフ |
| `bom-out/bom.cdx.json` | 統合 BOM（Attestation 用） | SBOM と CBOM を重複なしに統合した単一 CycloneDX 1.6 ドキュメント。`actions/attest` の `sbom-path` としてリリース成果物およびコンテナに署名紐付けされる |

### 2.2 ベンダー同梱 PQC コードの可視化
`protocol/vendor/xwing.mjs` / `slh-dsa.mjs` / `fn-dsa.mjs` は `package-lock.json` に現れないため、一般的な npm SBOM スキャナでは欠落する。本ジェネレータはこれらを明示的な `library` コンポーネント（`vendor:noble-*`）として抽出し、各ファイルのライブ `SHA-256` ハッシュ、MIT ライセンス、上流パッケージ情報（`@noble/post-quantum`, `@noble/curves`, `@noble/ciphers`）、および暗号アルゴリズムへの `provides` 関係を記録する。

### 2.3 ローカル実行コマンド

```sh
# SBOM / CBOM / 統合 BOM を bom-out/ に生成
npm run bom:generate

# チェックイン済み docs/security/cbom.cdx.json を更新
npm run bom:update-cbom

# CycloneDX 1.6 整合性・CBOM ドリフト・弱暗号スキャン・SLSA SHA/ダイジェスト固定を検証
npm run bom:check
```

`SOURCE_DATE_EPOCH` 環境変数または `--timestamp` 引数に対応しており、`serialNumber` は正規化コンテンツから決定論的 UUIDv5 で算出されるため、同一ソースから常にバイト単位で再現可能な BOM が生成される。

---

## 3. CBOM（Cryptography Bill of Materials）と耐量子暗号ポスチャ

[`docs/security/cbom.cdx.json`](cbom.cdx.json) は Git リポジトリにチェックインされ、CI の `npm run bom:check` と [`test/bom-compliance.test.mjs`](../../test/bom-compliance.test.mjs) により **ゼロドリフト** と **参照ファイル実在性** が強制される。暗号実装を変更した PR では必ず CBOM 差分がレビュー対象となる。

### 3.1 暗号アルゴリズム一覧（NIST Quantum Security Level 別）

| アルゴリズム | Primitive | COSE alg / OID | NIST PQC Level | 実装ランタイム | 用途・方針 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **X-Wing** (`ML-KEM-768` + `X25519` + `SHA3-256`) | `combiner` | `-65537` | **3** | TS / Rust | 既定のハイブリッド PQC KEM。宛先 Manifest に X-Wing 鍵がある場合は排他的に使用し HNDL を防止 |
| **ML-KEM-768** (FIPS 203) | `kem` | `2.16.840.1.101.3.4.4.2` | **3** | TS / Rust | X-Wing 内部の耐量子 KEM 要素 |
| **SLH-DSA-SHA2-128f** (FIPS 205) | `signature` | `-65538` / `2.16.840.1.101.3.4.3.21` | **1** | TS のみ | オプションのハッシュベース PQC 署名（Rust 未実装） |
| **FN-DSA-512** (Falcon-512 / FIPS 206 draft) | `signature` | `-65539` | **1** | TS のみ | オプションのコンパクト格子 PQC 署名（Rust 未実装・標準化ドラフト） |
| **AES-256-GCM** | `ae` (`gcm`) | `3` / `2.16.840.1.101.3.4.1.46` | **5** | TS / Rust | COSE CEK 暗号化・KEK ラップ・単発/チャンク Blob 暗号化・ローカル Vault 保護 |
| **HMAC-SHA256** | `mac` | `1.2.840.113549.2.9` | **5** | TS / Rust | AWS SigV4・CloudEvents Webhook 署名・Blind 個人エイリアス導出 |
| **HKDF-SHA256** | `kdf` | RFC 5869 | **5** | TS / Rust | COSE KEK 導出（`sorane.delivery.kek.v2`）・WebAuthn PRF Vault 鍵導出 |
| **PBKDF2-HMAC-SHA256** (310,000 iter) | `kdf` | `1.2.840.113549.1.5.12` | **5** | TS / Rust | WebAuthn PRF 非対応環境向けパスフレーズ Vault フォールバック |
| **OS-CSPRNG** (`getRandomValues` / `OsRng`) | `drbg` | — | **5** | TS / Rust | 鍵・CEK・96bit IV・64bit チャンクプレフィックス・Salt・Challenge 生成 |
| **SHA-256** (FIPS 180-4) | `hash` | `2.16.840.1.101.3.4.2.1` | **2** | TS / Rust | `did:jwk` `key_hash`・`envelope_id`・`blob_id`・`plain_sha256`・SD-JWT `sd_hash`・SigV4 |
| **SHA3-256** (FIPS 202) | `hash` | `2.16.840.1.101.3.4.2.8` | **2** | TS / Rust | X-Wing コンバイナ（ドメインラベル `\./^\\`） |
| **X25519** (RFC 7748) | `key-agree` | `1.3.101.110` | **0** | TS / Rust | X-Wing 内部の古典 ECDH 要素（単独使用なし） |
| **ECDSA-P256-SHA256 (ES256)** | `signature` | `-7` / `1.2.840.10045.4.3.2` | **0** | TS / Rust | 既定の署名アルゴリズム（COSE_Sign1・Manifest・`KeySuccessionCert`・VC Receipt・VAPID・`kb+jwt`・mDOC / X.509・Social Graph） |
| **ECDH-ES-P256 (ECDH-ES+HKDF-256)** | `key-agree` | `-29` / `1.2.840.10045.3.1.7` | **0** | TS / Rust | 古典フォールバック KEM のみ（X-Wing 鍵併用時は禁止） |
| **RSASSA-PKCS1-v1_5-SHA256 (RS256)** | `signature` | `1.2.840.113549.1.1.11` | **0** | TS のみ | 外部 OIDC IdP / VC Issuer 検証専用（鍵生成・署名には不使用） |
| **SHA-1** (RFC 6455 限定) | `hash` | `1.3.14.3.2.26` | **0** | 推移依存のみ | `tungstenite` / `ws` 内の WebSocket `Sec-WebSocket-Accept` ハンドシェイク限定。第一者コードでの使用は CI で禁止 |

Android / iOS の旅券読取には ICAO Doc 9303 Part 11 で定められた暗号方式を使用する。Rust の `passauf`（`crates/send-crypto-ffi/src/passport.rs`）が MRZ から鍵を導出し、PACE または BAC で確立したセッション上で DG1 を読む。CBOM は旅券互換用の SHA-1、2 鍵 Triple DES-CBC、Retail MAC、AES-CBC、AES-CMAC、DH、ECDH（計 7 件）を `crypto:proto:icao-9303-passport-access` 配下に記録する。

### 3.2 暗号移行・改善トラッキング項目
1. **PQC 署名の Rust パリティ**: 現在 `SLH-DSA-SHA2-128f` と `FN-DSA-512` は TypeScript（`protocol/vendor/`）のみ対応。Rust `send-crypto` への FIPS 205 (`slh-dsa`) / FIPS 204 (`ml-dsa`) 実装追加時は本 CBOM の `send:rust-parity` を更新する。
2. **弱暗号回帰ガード**: `scripts/generate-bom.mjs --check` は `protocol/`・`worker/`・`crates/`・`deploy/`・`site/`・`mcp/`・`interop/go/`・`sdk/`・`scripts/` の第一者ソース全体（TS/JS/Rust/Go/Kotlin/Swift）から `MD5` / `SHA-1` / `RC4` / `DES` / `3DES` / `AES-ECB` の混入を自動検知して CI を失敗させる。

---

## 4. SLSA Build Level 3 対応状況とギャップ分析

### 4.1 なぜ二重の来歴署名を行うのか
GitHub Actions では、ビルドジョブ内のステップとして `actions/attest-build-provenance` を実行すると **GitHub Artifact Attestations**（`gh attestation verify`・GitHub Packages 統合）が即座に得られる一方、同一ジョブ内の先行ビルドステップがランナー環境や OIDC トークンを共有するため、厳密な **SLSA Build Level 3（隔離された偽造不可能な来歴生成）** の要件を単独では満たしきれない。

そこで [`.github/workflows/release.yml`](../../.github/workflows/release.yml) では以下を併用する：

1. **独立オブザーバ型 SLSA Build L3 来歴（`slsa-l3-provenance` ジョブ）**:
   - アーカイブ済みの旧 `slsa-github-generator` の公式後継である **`slsa-framework/actions/.github/workflows/attest_actions.yml`**（コミット SHA 固定）を、`build-release` とは完全に分離された再利用ワークフロージョブとして呼び出す。
   - オブザーバは `slsa-attester`（自身のリリース来歴を検証済みバイナリとして取得：`build-from-source: false`, `verify: true`）を用いてビルド成果物を独立検証・ハッシュ化し、`slsa-framework/actions` の独立した Sigstore OIDC ID で SLSA Provenance v1.0（`https://slsa.dev/buildtypes/watcher/v1`）に署名する。
2. **GitHub Artifact Attestations（`actions/attest-build-provenance` + `actions/attest`）**:
   - リリースアーカイブおよび GHCR コンテナダイジェストに対して SLSA Provenance v1.0 と統合 CycloneDX 1.6 `bom.cdx.json` の両方を Sigstore 署名し、GitHub Attestations API および OCI レジストリに格納する。

### 4.2 SLSA v1.0/v1.1 適合マトリクス

| 要件カテゴリ | 項目 | 状態 | 実装箇所 / 備考 |
| :--- | :--- | :---: | :--- |
| **Build L1** | スクリプト化された再現可能なビルド・来歴生成 | 実装済み | `.github/workflows/release.yml`（`--locked`、`SOURCE_DATE_EPOCH`、決定論的 tar） |
| **Build L2** | ホスト型ビルドサービス＋署名付き来歴 | 実装済み | GitHub-hosted `ubuntu-latest` + `actions/attest-build-provenance` + `actions/attest` |
| **Build L3** | 隔離された一時ビルド環境・ビルドジョブから独立した偽造不能来歴 | 実装済み | `slsa-framework/actions/.github/workflows/attest_actions.yml` 独立ジョブ + `verify: true` |
| **ワークフロー衛生** | 全 GitHub Actions / 再利用ワークフローの 40 桁 SHA 固定 | 実装済み | 全 `.github/workflows/*.yml`（`npm run bom:check` で回帰防止） |
| **ワークフロー衛生** | トップレベル `permissions: {}` 最小権限・`persist-credentials: false` | 実装済み | 全ワークフロー（`npm run bom:check` で回帰防止） |
| **コンテナ衛生** | Dockerfile ベースイメージの `@sha256:` ダイジェスト固定・非 root 実行 | 実装済み | `deploy/container/Dockerfile` (`USER node`)・`deploy/rust/Dockerfile` (`USER send`) |
| **依存関係ガバナンス** | 脆弱性・ライセンス・レジストリ制限・自動更新 | 実装済み | `deny.toml` (`cargo-deny`)・`cargo audit`・`.github/dependabot.yml`・OpenSSF Scorecard |
| **Source / Repo 設定** | `main` ブランチ保護 / Ruleset（PR 必須・レビュー必須・ステータスチェック必須） | **要メンテナ設定** | GitHub Repository Settings → Rules → Rulesets（下記 §4.3 参照） |
| **Source / Repo 設定** | タグ保護 Ruleset（`v*.*.*` 作成権限の限定・削除/強制上書禁止） | **要メンテナ設定** | GitHub Repository Settings → Rules → Tag Rulesets |
| **Source / Repo 設定** | コミット署名（GPG / SSH / Sigstore gitsign）必須化 | **要メンテナ設定** | GitHub Rulesets で `Require signed commits` を有効化 |
| **Source / Repo 設定** | GitHub Actions デフォルト権限を Read-only に設定 | **要メンテナ設定** | Settings → Actions → General → Workflow permissions |

### 4.3 メンテナ向け GitHub リポジトリ設定チェックリスト（SLSA Build L3 + Source Track 完結用）

リポジトリのコード・ワークフロー側で完結しない GitHub プラットフォーム設定について、メンテナは以下の設定を有効化すること：

1. **Settings → Actions → General → Workflow permissions**:
   - `Read repository contents and packages permissions` を選択し、ワークフロー側で明示しない限り書き込み権限を付与しない。
2. **Settings → Rules → Rulesets（Branch: `main`）**:
   - `Restrict deletions` / `Block force pushes` を有効化。
   - `Require a pull request before merging`（承認数 >= 1、Code owner review 推奨）。
   - `Require status checks to pass`: `checks`, `Rust relay checks`, `Generate & verify CycloneDX 1.6 SBOM/CBOM` を必須化。
   - `Require signed commits` を有効化（SLSA Source Track 対応）。
3. **Settings → Rules → Rulesets（Tag: `v*.*.*`）**:
   - リリースマネージャのみタグ作成可能にし、削除・更新を禁止。
4. **Settings → Code security and analysis**:
   - Dependabot alerts / Dependabot security updates / Secret scanning / Push protection を有効化。

---

## 5. 成果物・来歴・SBOM/CBOM の検証手順

### 5.1 リリースアーカイブのチェックサムおよび GitHub Attestation 検証

```sh
# 1. チェックサム検証
sha256sum -c SHA256SUMS.txt

# 2. SLSA Build Provenance 検証（GitHub Artifact Attestations）
gh attestation verify send-relay-linux-x86_64.tar.gz \
  --repo sorane-dev/send \
  --signer-workflow sorane-dev/send/.github/workflows/release.yml

# 3. 統合 CycloneDX 1.6 SBOM+CBOM Attestation 検証
gh attestation verify send-relay-linux-x86_64.tar.gz \
  --repo sorane-dev/send \
  --predicate-type https://cyclonedx.org/bom
```

### 5.2 独立オブザーバ SLSA Build L3 来歴の検証（`slsa-verifier`）

[`slsa-framework/verifier`](https://github.com/slsa-framework/verifier) を用いて、GitHub リリースに添付された独立オブザーバ署名付き来歴ファイルを検証する：

```sh
slsa-verifier verify-build \
  --attestation provenance.intoto.json \
  --artifact send-relay-linux-x86_64.tar.gz \
  --require-signatures \
  --signer "https://github.com/slsa-framework/actions/.github/workflows/attest_actions.yml@refs/tags/v0.2.3" \
  --expected-source "github.com/sorane-dev/send" \
  --expected-builder "https://github.com/sorane-dev/send/.github/workflows/release.yml"
```

### 5.3 GHCR コンテナイメージの検証

```sh
# SLSA Build Provenance 検証
gh attestation verify oci://ghcr.io/sorane-dev/send-relay-rust:vX.Y.Z \
  --repo sorane-dev/send \
  --signer-workflow sorane-dev/send/.github/workflows/release.yml

# CycloneDX 1.6 SBOM+CBOM Attestation 検証
gh attestation verify oci://ghcr.io/sorane-dev/send-relay-rust:vX.Y.Z \
  --repo sorane-dev/send \
  --predicate-type https://cyclonedx.org/bom
```
