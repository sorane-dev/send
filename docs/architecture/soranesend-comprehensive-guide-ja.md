---
type: architecture-guide
title: soraneSend 総合設計書・技術解説書
subtitle: 暗号アジリティー・3 層 DID・Social Graph・自律エージェント・法令対応の全体像
version: "2.0"
status: active
topic: Architecture
audience: ["architect", "developer", "security-auditor", "operator"]
updated_at: "2026-12-08"
tags:
  - soraneSend
  - architecture
  - crypto-agility
  - pqc
  - cnsa-2.0
  - social-graph
  - oid4vc
  - mcp
  - compliance
  - lean4
---

# soraneSend 総合設計書・技術解説書

> [!IMPORTANT] 評価プロトタイプとしての位置づけ
> **soraneSend** は、全層暗号アジリティー（Cryptographic Agility）とケイパビリティーベースの分散文書配信を検証する **working prototype** です。公開デモ・クライアント・リレーの評価には合成データとテスト鍵を使用してください。本番稼働には独立したセキュリティー監査・実ストレージ大容量検証・法務体制の整備が必要です（[検証範囲](../../README.md#validation-status)）。

> [!TIP] soraneDocs での閲覧・変換（DOCX / PDF/A / Live Base View）
> 本書は **soraneDocs**（`sorane-dev/docs`）のネイティブ機能（CommonMark 0.31.2・Mermaid オフライン描画・LaTeX 数式・Callout・OKF v0.3 YAML フロントマター）に準拠して記述しています。`docs/` フォルダごと soraneDocs で開くと [`docs/soranesend-docs.base.md`](../soranesend-docs.base.md) から全設計書を Live Base 表として横断閲覧でき、CLI でそのまま高品質な DOCX / PDF/A-2b へ書き出せます（詳細は [第 10 章](#10-lean-4-形式検証と-soranedocs-連携ワークフロー)）。

---

## 目次

1. [全体アーキテクチャと設計思想](#1-全体アーキテクチャと設計思想)
2. [暗号プロトコルと全層暗号アジリティー](#2-暗号プロトコルと全層暗号アジリティー)
3. [3 段階データプレーンとカスタム S3 ストレージ](#3-3-段階データプレーンとカスタム-s3-ストレージ)
4. [3 層 `did:jwk` モデルと一般化 Social Graph](#4-3-層-didjwk-モデルと一般化-social-graph)
5. [Core と Optional Profiles（A〜E）](#5-core-と-optional-profilesae)
6. [現場受付（soraneSpot）・避難所名簿・手続きテンプレート](#6-現場受付soranespot避難所名簿手続きテンプレート)
7. [リレーランタイム・5 クラウド KVS・TEE 基盤](#7-リレーランタイム5-クラウド-kvstee-基盤)
8. [AI エージェント連携（CLI / MCP / A2A / Skills）](#8-ai-エージェント連携cli--mcp--a2a--skills)
9. [法令対応・安全性・サプライチェーン（SBOM / CBOM / SLSA L3）](#9-法令対応安全性サプライチェーンsbom--cbom--slsa-l3)
10. [Lean 4 形式検証と soraneDocs 連携ワークフロー](#10-lean-4-形式検証と-soranedocs-連携ワークフロー)

---

## 1. 全体アーキテクチャと設計思想

soraneSend は、**「リレー運営者が本文・添付ファイルを一切復号できないゼロトラスト中継（E2EE）」**と、**「量子計算機時代・暗号危殆化時にも無停止でアルゴリズムを切り替えられる全層暗号アジリティー」**を両立する分散文書配信基盤です。

設計の根幹として、以下の 4 層を疎結合に分離し、すべての層で自己認証型の **`did:jwk`** と署名付き **`EndpointManifest`** を共通契約として共有します。

```mermaid
flowchart TB
    subgraph Clients["クライアント / エージェント層"]
        PWA["Web PWA (/app/)\nPasskey PRF Vault / 名簿 / HITL"]
        SPOT["soraneSpot (/spot/)\nオフライン QR フォーム受付"]
        MOB["Android (Kotlin) / iOS (Swift)\nUniFFI + NFC IC / ePassport"]
        CLI["TS / Rust / Go CLI & SDK\nMCP Server (19 tools) / A2A"]
    end

    subgraph Protocol["共通プロトコル層 (Core + Social Graph + Profiles A-E)"]
        DID["3層 did:jwk & EndpointManifest\n(crypto_capabilities / submission_policy)"]
        COSE["COSE Sign-then-Encrypt\nX-Wing / ML-KEM-1024 + ML-DSA-65/87 + Agile AEAD/KDF"]
        AGILE["AgilityPolicy エンジン\n4段階ライフサイクル + minQuantumSecurityLevel"]
    end

    subgraph Relays["ステートレス / ステートフル リレー層 (/api/delivery/v1)"]
        CF["Cloudflare Workers\nDurable Objects + R2"]
        NODE["Node.js Relay\nSQLite / 5-Cloud KVS"]
        RUST["Rust Axum Relay\nSQLite / 5-Cloud KVS + TLS 1.3 + TEE"]
    end

    subgraph Storage["オブジェクトストレージ & 監査"]
        S3["S3 互換ストレージ (R2 / S3 / GCS / Azure / Custom S3)\nPresigned PUT & Streaming Chunked-AEAD Multipart"]
        COMP["ComplianceStore\nWrite-Only PQC 監査封緘 & エポック遷移監査チェーン"]
    end

    Clients --> Protocol
    Protocol --> Relays
    Relays --> Storage
```

### クロススタック実装の全体構成

| スタック | 主なパス | 役割・実装範囲 |
| :--- | :--- | :--- |
| **TypeScript プロトコル & リレー** | [`protocol/`](../../protocol/), [`worker/`](../../worker/), [`deploy/container/`](../../deploy/container/) | リファレンス COSE / PQC / 暗号アジリティー、PQC 移行監査、Social Graph、名簿・避難所・手続きテンプレートコンパイラ、Profiles A〜E、5 クラウド KVS & `ComplianceStore`、Cloudflare Worker/DO/R2 |
| **Rust ランタイム・CLI・FFI** | [`crates/`](../../crates/) | 単一バイナリ Axum/SQLite & 5 クラウド KVS リレー（TS/OpenAPI フルパリティ・TLS 1.3 限定）、`send-crypto`（ML-DSA-65/87・ML-KEM-1024・AgilityPolicy・Vault 再暗号化）、`send-client` CLI、`send-identity-match`、UniFFI バインディング |
| **Go 相互運用 SDK・CLI** | [`interop/go/`](../../interop/go/) | Go 標準ライブラリ暗号のみ（`crypto/mlkem`, `crypto/ecdh`, `crypto/sha3`）、`CryptoCapabilities` / `AgilityPolicy`、Core・Multipart・OID4VP・Social Graph・Profile E |
| **Android / iOS ネイティブ** | [`sdk/android/`](../../sdk/android/), [`sdk/ios/SendKit/`](../../sdk/ios/SendKit/) | Kotlin/Compose & SwiftUI アプリ、UniFFI XCFramework、NFC マイナンバーカード/旅券（ICAO 9303）読取、OID4VP/DC API、HITL 承認 |
| **Web PWA / soraneSpot** | [`site/app/`](../../site/app/), [`site/spot/`](../../site/spot/) | Service Worker オフライン完結の静的クライアント（Passkey PRF Vault、S3 管理、HITL 承認、避難所名簿・QR スキャン、APPI/GDPR・E2EE 通報） |
| **AI エージェント基盤** | [`mcp/`](../../mcp/), [`skills/`](../../skills/) | ゼロ依存 MCP サーバー（`send_*` 13 種＋`roster_*` 6 種、stdio / OAuth HTTP）、A2A 拡張（`send-cose-a2a-v1`）、7 種の Agent Skills |
| **Lean 4 形式検証スイート** | [`docs/formal/delivery/`](../formal/delivery/README-ja.md) | 15 モジュール・zero-`sorry` / zero-`axiom` の機械検証済みプロトコル不変条件 |

---

## 2. 暗号プロトコルと全層暗号アジリティー

詳細仕様: [文書配信プロトコル設計書](../design/distributed-document-delivery-ja.md) / [全層暗号アジリティーと予行演習設計書](../design/crypto-agility-and-fire-drill-ja.md)

### 2.1 COSE Sign-then-Encrypt と HNDL 排他性

すべての配信ペイロードは、送信者による内側署名（`COSE_Sign1`）の後に、受信者鍵への暗号化（`COSE_Encrypt`）を行う **Sign-then-Encrypt** 構造をとります。宛先 DID・文書 ID・メタデータを External AAD へ束縛することで、受信者取り違えやコンテキスト転用を防止します。

```mermaid
sequenceDiagram
    participant S as 送信者 (Sender)
    participant R as リレー (Zero-Trust Relay)
    participant D as 受信者 (Recipient)

    S->>R: GET /manifests/{recipient_key_hash}
    R-->>S: 署名付き EndpointManifest (公開鍵群 + crypto_capabilities)
    Note over S: 1. Manifest 署名と AgilityPolicy を検証<br/>2. PQC KEM (X-Wing / ML-KEM-1024) 優先選択 (HNDL 排他)<br/>3. AEAD / KDF / Hash を交差集合で交渉
    Note over S: 4. Payload を COSE_Sign1 で署名 (ML-DSA / ES256)<br/>5. CEK で AEAD 暗号化し、KEM + KDF で CEK をラップ
    S->>R: POST /submit (COSE_Encrypt バイナリ)
    R-->>S: SubmissionReceiptCredential (リレー署名 VC)
    D->>R: GET /inbox (認証セッション)
    R-->>D: 暗号化封筒 + DeliveryReceipt
    Note over D: 6. AgilityPolicy (effectiveAlgorithmState) で受信検証<br/>7. KEM 復号 → AEAD 復号 → COSE_Sign1 検証
    D->>R: POST /inbox/ack (受領署名)
```

> [!WARNING] HNDL（Harvest Now, Decrypt Later）排他ルール
> 受信者の `EndpointManifest` に利用可能な耐量子 KEM 鍵（`X-Wing` または `ML-KEM-1024`）が存在する場合、送信者は **PQC 鍵のみ** へ CEK をラップし、同一封筒に古典 `P-256` 受領者エントリを併記することを禁止します（Lean 4 定理で検証済み）。

### 2.2 4 段階ライフサイクルと推移的ファミリー評価

すべての暗号ファミリー（`sha2`, `sha3`, `blake3`, `aes`, `camellia`, `chacha20`, `ecdsaP256`, `ecdhP256`, `mlKem`, `x25519`, `mlDsa`, `fnDsa`, `slhDsa`）に対し、`AgilityPolicy` は以下の全順序束（Lattice）で状態を管理します。

$$
\text{denied} \prec \text{verify-only} \prec \text{allowed} \prec \text{preferred}
$$

複数の暗号ファミリー $F(A) = \{f_1, \dots, f_k\}$ に依存するアルゴリズム $A$ の実効状態は、依存ファミリー状態の最厳格値（meet）と量子セキュリティ下限（`minQuantumSecurityLevel`）の合成として `effectiveAlgorithmState()` で一意に決定されます（空ファミリーは fail-closed で `denied`）：

$$
\text{effectiveState}(P, A) =
\begin{cases}
\text{denied} & \text{if } F(A) = \emptyset \lor \text{qLevel}(A) < P.\text{minQuantumSecurityLevel} \\
\bigwedge_{f \in F(A)} P(f) & \text{otherwise}
\end{cases}
$$

- **推移的キルスイッチ**: たとえば `sha2 = denied` を設定するだけで、`SHA-256`、`HKDF-SHA256`、`ECDH-ES+HKDF-256`、`ES256`、`SLH-DSA-SHA2-128f` が漏れなく連鎖遮断されます。
- **外部ポリシー設定（`DELIVERY_AGILITY_POLICY`）**: Worker / Rust リレーでは環境変数 `DELIVERY_AGILITY_POLICY` にプリセット名（`default` / `cnsa-2.0`）または JSON ポリシー文字列を指定するだけで、コード変更なしにランタイム挙動を切り替えられます（`parseAgilityPolicy` / `AgilityPolicy::parse`）。
- **既定ポリシーのハードニング（PR #124）**: ドラフト標準の `FN-DSA-512`、ソフトウェア実装 PoC の `Camellia-256-GCM` / Cascade、および未標準化の `BLAKE3` は既定で `denied` とし、Fire Drill や評価時のみ明示オプトインで有効化します。

### 2.3 クロス SDK アルゴリズム対応マトリクス（TS / Rust / Go）

| アルゴリズム | COSE Alg | 標準 / 位置づけ | TS | Rust | Go | クロス SDK 相互運用性 |
| :--- | ---: | :--- | :---: | :---: | :---: | :--- |
| `ML-KEM-1024` | `-65542` | FIPS 203 / **CNSA 2.0 (Cat. 5)** | ○ | ○ | ○ | バイト完全一致（TS ↔ Rust ↔ Go 1.24 stdlib `crypto/mlkem`, 64B seed） |
| `X-Wing` (`ML-KEM-768` + `X25519`) | `-65537` | IETF draft（既定ハイブリッド KEM） | ○ | ○ | ○ | バイト完全一致（3 言語） |
| `ECDH-ES+HKDF-256` | `-29` | RFC 9053（古典フォールバック） | ○ | ○ | ○ | バイト完全一致（3 言語） |
| `AES-256-GCM` | `3` | FIPS 197 / **CNSA 2.0**（既定 AEAD） | ○ | ○ | ○ | バイト完全一致（3 言語） |
| `ChaCha20-Poly1305` | `24` | RFC 8439（定数時間代替 AEAD） | ○ | ○ | ○ | バイト完全一致（3 言語） |
| `Camellia-256-GCM` / Cascade | `-65540` / `-65541` | RFC 3713 / 実験ハイブリッド | ○ | ○ | ○ | バイト完全一致（3 言語・既定 `denied` / オプトイン） |
| `SHA-384` / `SHA-512` / `HKDF-384/512` | — | FIPS 180-4 / **CNSA 2.0** | ○ | ○ | ○ | バイト完全一致（3 言語、COSE KDF ID 4 / 5） |
| `SHA-256` / `SHA3-256` / `KMAC256` | — | FIPS 180-4 / 202 / SP 800-185 | ○ | ○ | ○ | バイト完全一致（3 言語） |
| `ML-DSA-87` | `-50` | FIPS 204 / RFC 9964 / **CNSA 2.0 (Cat. 5)** | ○ | ○ | — | バイト完全一致（TS ↔ Rust） |
| `ML-DSA-65` | `-49` | FIPS 204 / RFC 9964（Cat. 3） | ○ | ○ | — | バイト完全一致（TS ↔ Rust） |
| `SLH-DSA-SHA2-128f` / `SHAKE-128f` | `-65538` / `-65543` | FIPS 205（Cat. 1 非格子ハッシュベース） | ○ | ○ | — | TS ↔ Rust パリティ（SHA-2 / SHAKE256 両対応） |
| `SLH-DSA-SHA2-256f` / `SHAKE-256f` | `-65544` / `-65545` | FIPS 205（**Cat. 5 非格子バックアップ**） | ○ | ○ | Policy | TS ↔ Rust パリティ・リリース耐量子署名対応 |
| `ES256` (`ECDSA P-256`) | `-7` | RFC 9053（ライフサイクル管理対象） | ○ | ○ | ○ | バイト完全一致（3 言語） |
| `FN-DSA-512` | `-65539` | **FIPS 206 ドラフト**（既定 `denied`） | ○ *(R3)* | ○ *(draft)* | — | 意図的に非互換を回帰観測（3 差異を記録済み） |

### 2.4 PQC 移行・CNSA 2.0 準備度監査・実トラフィックテレメトリ

- **ワンクリック PQC 移行（[`protocol/pqc-migration.ts`](../../protocol/pqc-migration.ts)）**: 既存の古典鍵から新 PQC 鍵（`standard`: `ML-DSA-65` + `X-Wing`、または `cnsa-2.0`: `ML-DSA-87` + `ML-KEM-1024`）へ双方向署名の `KeySuccessionCert` を発行し、`POST /manifests/{old_key_hash}/succeed` で無停止切替します。
- **厳格 CNSA 2.0 監査（`assessManifestPqcReadiness`）**: `crypto_capabilities` の全要素が Cat. 5 基準を満たすか（`.every()`）および非 Cat. 5 のアクティブ PQC 鍵（例: `X-Wing`）の残存を厳格に検出します。
- **実トラフィック観測とレディネス API（`GET /internal/admin/crypto-readiness`）**: Worker/TS と Rust リレーの双方で Manifest PUT の暗号利用をリアルタイム観測し、管理者 Bearer 認証付き API から `active_policy`・`telemetry`・`quantum_vulnerable_observations`（量子脆弱観測数）・`external_standard_dependencies`（WebAuthn Passkey P-256 や WebPKI 証明書等の外部標準固定依存）を取得できます。
- **TLS 1.3 ＋ 耐量子ハイブリッド鍵交換**: Rust リレー（`crates/send-relay-bin`）は `rustls` の `prefer-post-quantum` を有効化して `X25519MLKEM768` を最優先とし、Valkey TLS 接続を TLS 1.3-only に強制します。
- **保存データ再暗号化（`rekey_vault_bytes`）**: Rust [`crates/send-crypto/src/vault.rs`](../../crates/send-crypto/src/vault.rs) は `PBKDF2-HMAC-SHA256/512/SHA3-256` と `AeadAlg` のアジリティ対応および保存済み Vault のオンライン再暗号化を備えます。

---

## 3. 3 段階データプレーンとカスタム S3 ストレージ

詳細仕様: [利用者別 S3 と大容量転送設計書](../design/custom-s3-storage-ja.md)

| 転送ティア | サイズ基準 | 仕組み | 完全性・暗号化 |
| :--- | :--- | :--- | :--- |
| **Tier 1: Inline COSE** | `<= 512 KiB` | `POST /submit` へ生バイナリ `COSE_Encrypt` を直接送信 | 封筒 AEAD + External AAD |
| **Tier 2: Single Presigned PUT** | `< 10 MiB` | リレーが S3/R2 署名付き URL を発行し、暗号化 Blob を直接 PUT | 単発 AEAD + `plain_digest` / `cipher_digest` |
| **Tier 3: Streaming Multipart** | `>= 10 MiB` または利用者別 S3 指定時 | ストリーミングチャンク AEAD（最大 64 MiB/chunk）で 1 パス暗号化・アップロード | 64-bit プレフィックス＋チャンク番号ノンス＋最終チャンクフラグ＋`TaggedDigest` |

- **Push / Pull 両モード**: 受信者ホスト型（Push）に加え、送信者ホスト型（Pull / `blob_url`）では検疫フラグと二重ハッシュ照合（平文・暗号文）を実施します。
- **チャンク Blob アジリティー（PR #124）**: `encryptBlobChunks` / `decryptBlobChunks` は `AgilityPolicy` と交渉された `AeadAlg`・`HashAlg`（`TaggedDigest`）に従って暗号化・復号し、従来の `AES-256-GCM` / `SHA-256` 固定を撤廃しました。
- **利用者別 S3 バケット（`/storage/buckets`）**: アカウントごとに独自 S3 互換バケット（AWS S3 / Cloudflare R2 / GCS / Azure Blob 互換等）を登録でき、認証情報はリレー側で暗号化保存されます（共有ストレージ 10 MB 上限、カスタムバケット既定 5 GB・検証済み 10 GB）。

---

## 4. 3 層 `did:jwk` モデルと一般化 Social Graph

詳細仕様: [DID 管理・Pairwise スパム対策・Social Graph 設計書](../design/did-management-and-social-graph-ja.md) / [DID 名前解決設計書](../design/did-name-resolution-ja.md)

soraneSend は DID メソッドを増やさず、単一の `did:jwk` を役割と公開範囲で 3 層に分類し、あらゆる人間関係・行政申請・組織収集を **「2 プリミティブ（`Invite` / `Knock`）× 3 軸」** に集約しています。

| 層 | 役割 | 公開ディレクトリー | ライフサイクル |
| :--- | :--- | :---: | :--- |
| **1. Public / Anchor DID** | 組織・個人の公開窓口・信頼アンカー（`corp:jp:*`, `web:*`, `github:*`, DNS TXT） | 公開 | 長期運用（`KeySuccessionCert`） |
| **2. Pairwise Relationship DID** | 1 対 1 の継続チャネル兼 256-bit スパム対策ケイパビリティーバケット | 非公開 | 相手単位でローカル `revoked` |
| **3. Thread / Ephemeral DID** | 電子申請・マイナンバー収集・匿名相談などの案件単位チャネル | 非公開 | 完了時に `archived` / 破棄 |

### 2 プリミティブ × 3 軸

1. **確立プリミティブ**:
   - **`Invite`**: 回数・期限付き `ChannelInvitation`（避難所・イベント QR 等の `max_uses > 1` は `channel.invite-upgrade` で応答者ごとの個別 Pairwise DID へ自動昇格）。
   - **`Knock`**: 公開 Anchor の `submission_policy`（IdP / VC 信頼レベル・PoW・OID4VP）を通過し、認証付きで専用チャネルへ昇格。
2. **信頼ブートストラップ（直交ガード）**: OOB / なし、Anchor 署名、第三者紹介（`EndorsementAttestation`・信頼格上げ禁止）、**代理委任証明**（Profile E `AgentDelegationCredential` の `channel:establish`＋`allowed_target_anchors`）、OID4VP / 属性 VC。
3. **運用パラメータ**: `kind`（`relationship` | `thread`）、`key_scope`（`personal` | `org_duty` | `role_restricted`）、`privacy_tier`（`standard` | `high`）。

### `ContactVault` 5 状態 Join-Semilattice 同期

複数端末間で Passkey PRF 暗号化 `ContactVault` をマージする際、チャネル状態は以下の半束（Join-Semilattice）に従い、**失効（`revoked`）が常に最優先で勝利**します（Lean 4 [`SocialGraph.lean`](../formal/delivery/DeliverySpec/SocialGraph.lean) の 25 定理で証明済み）。

```mermaid
stateDiagram-v2
    [*] --> invited
    invited --> pending_verification
    pending_verification --> active
    active --> archived
    invited --> revoked
    pending_verification --> revoked
    active --> revoked
    archived --> revoked
    revoked --> [*]
```

$$
\text{invited} < \text{pending\_verification} < \text{active} < \text{archived} < \text{revoked}
$$

---

## 5. Core と Optional Profiles（A〜E）

リレー API（`/api/delivery/v1`、OpenAPI: [`docs/schemas/delivery-relay-v1.openapi.json`](../schemas/delivery-relay-v1.openapi.json)）は **Core** のみで相互運用可能であり、以下の Optional Profiles を独立して採用できます。

| 層 | 提供機能 | 主なエンドポイント・要素 | 参照設計書 |
| :--- | :--- | :--- | :--- |
| **Core（必須）** | `did:jwk`、署名付き `EndpointManifest`、COSE 封筒、Inbox、S3 Presign / Multipart | `/challenge`, `/auth/session`, `/manifests/*`, `/submit`, `/inbox`, `/inbox/ack`, `/blobs/*` | [文書配信プロトコル](../design/distributed-document-delivery-ja.md) |
| **Profile A: Directory** | 公開・テナント限定 Blind エイリアス解決、OIDC / VC 紐付け、TOFU Vault | `/aliases/bind`, `/aliases/resolve`, `/accounts/*` | [DID 名前解決](../design/did-name-resolution-ja.md) / [OIDC 適合試験](../conformance/oidc-registration.md) |
| **Profile B: Realtime & Signaling** | 生バイナリ COSE WebSocket（DO Hibernation）、SSE、Web Push / CloudEvents Webhook（アジリティ HMAC）、WebRTC シグナリング | `/inbox/stream`, `/inbox/ephemeral`, `/notifications/subscriptions`, `webrtc.*` | [文書配信プロトコル](../design/distributed-document-delivery-ja.md) |
| **Profile C: eDelivery & Workflow** | 3 層送達証跡 VC（受付・引渡・受領）と審査ステータス遷移を伴う業務スレッド | `/receipts/:envelope_id`, `/threads*` | [文書配信プロトコル](../design/distributed-document-delivery-ja.md) |
| **Profile D: Identity Authz** | OpenID4VCI Wallet（ISO 18013-5 mdoc 受領）と OpenID4VP（SD-JWT VC / mdoc による Pull 認可・Push 窓口制限・DC API） | `oid4vci.*`, `oid4vp.*`, `submission_policy.require_oid4vp`, `x-delivery-oid4vp` | [OID4VP / mdoc / DC API](../design/oid4vp-mdoc-dc-api.md) / [OIDF HAIP 結果](../conformance/openid4vc.md) |
| **Profile E: Agent Delegation & Audit** | スコープ縮小付き `AgentDelegationCredential`、`seq++` 即時失効、Passkey HITL `ApprovalAttestation`、`OrgOpenAuditEntry` v2 監査チェーン | `/auth/session`（委任）、`agent.approval.*`、CLI / MCP / Skills | [エージェント委任・MCP](../design/agent-delegation-and-mcp-ja.md) |

---

## 6. 現場受付（soraneSpot）・避難所名簿・手続きテンプレート

詳細仕様: [名簿管理・QR 受付・VC 発行・AI 補助設計書](../design/roster-management-ja.md) / [申請テンプレートの作り方](../procedure-template-ja.md)

- **soraneSpot（`/spot/`）**: アカウント不要のオフライン対応 QR フォーム受付。主催者の署名付き招待を検証後、回答を `COSE_Encrypt0`（`X-Wing` / `ML-KEM-1024` / `P-256`、`AgilityPolicy` 適用済み）で封緘し、Base45 QR 手渡しまたは通信復旧後のオンライン再送を行います。
- **避難所・災害現場オペレーション**: カメラ QR 連続スキャン、世帯代理受付（`proxy_by`）、DV 支援措置向けのロール限定暗号化カラム（`restricted_envelopes`）、物資配給チェックイン打刻、PII を一切含まない本部向け集計レポート、名簿行からの ISO mDOC / SD-JWT VC 発行および退所時の自動失効検出、カスタム S3 暗号化イベント同期に対応します。
- **オフライン本人照合（[`crates/send-identity-match/`](../../crates/send-identity-match/README.md)）**: 異体字・和暦/西暦・かな表記ゆれ・旧姓を吸収したオフライン名寄せエンジンを Rust クレートとして提供します。
- **宣言的手続きテンプレート（`.procedure.md` × `soraneDocs` 連携）**: `soraneDocs` で紙 Excel の様式から `.procedure.md` 下書きを作成し、[`protocol/procedure-template.ts`](../../protocol/procedure-template.ts) でコンパイルすることで、名簿スキーマ・`soraneSpot` フォーム・審査チェックリストを一貫生成できます（例: [罹災証明テンプレート](../templates/risai-shomei.procedure.md)）。

---

## 7. リレーランタイム・5 クラウド KVS・TEE 基盤

詳細仕様: [KVS バックエンド・Immutable コンテナ・Confidential Computing 設計書](../design/kvs-stateless-containers-ja.md)

soraneSend リレーは **TypeScript（Node.js / Cloudflare Workers）** と **Rust（単一バイナリ Axum）** の両スタックで OpenAPI 3.1 フルパリティを維持し、ステートレス水平スケールと機密コンピューティングに対応しています。

| 配備形態 | 状態ストア | Blob ストレージ | 特徴 |
| :--- | :--- | :--- | :--- |
| **Cloudflare Workers** | Durable Objects (SQLite) | Cloudflare R2 | WebSocket Hibernation、エッジ低遅延 |
| **単一コンテナ（Node / Rust）** | 組み込み SQLite | ローカル FS / 任意 S3 | 最小構成・オンプレミス・自治体閉域網向け |
| **5 クラウドステートレス KVS** | Firestore / DynamoDB / Valkey / OCI NoSQL / Cosmos DB | GCS / S3 / Azure Blob / OCI OS | Claim Check パターン・CAS 原子的監査連鎖・Immutable コンテナ（非 root 実行） |

- **TEE / Confidential Computing**: GCP Confidential Space アテステーションおよび KMS アンラップ基盤（[`crates/send-relay-bin/src/tee_gcp.rs`](../../crates/send-relay-bin/src/tee_gcp.rs)）と、TLS 1.3 限定 `rustls` を統合済みです。
- **受信箱スパム防護**: 全ストア実装で未検証送信者の受信箱占有上限（64 / 256 スロット、検証済み送信者用に 192 スロット予約）と、予約済み名前空間（`web:` / `matrix:`）の自己申告拒否を強制します。

---

## 8. AI エージェント連携（CLI / MCP / A2A / Skills）

詳細仕様: [エージェント委任・CLI・MCP・Skills 設計書](../design/agent-delegation-and-mcp-ja.md) / [MCP HTTP 転送](../design/mcp-http.md) / [A2A 拡張 (`send-cose-a2a-v1`)](../design/send-cose-a2a-v1.md) / [アプリ内 AI と BYOAI](../design/ai-assistant-and-byoai-ja.md)

- **ゼロ依存 MCP サーバー（[`mcp/`](../../mcp/)）**:
  - 送受信・委任・OID4VP 向け **`send_*` 13 ツール** と、名簿・避難所トリアージ向け **`roster_*` 6 ツール**（計 19 ツール）を stdio および OAuth 保護 HTTP トランスポートで提供。
  - 申請者入力を常に `untrusted_external_input` として隔離し、制限カラムやマイナンバー等の高機密 PII を LLM コンテキストから分離（`pii-vault`）します。
  - 重要操作（送信・名簿確定・VC 一括発行）は Passkey 保護された人間の **HITL 承認（`ApprovalAttestation`）** を必須とし、未承認時は `hitl_approval_required`＋`draft_sha256` を返却します。
- **Agent-to-Agent（A2A）拡張**: `send-cose-a2a-v1` により、A2A エンドポイント間で COSE 暗号化タスク・暗号化レシートを交換できます。
- **7 種の Agent Skills（[`skills/`](../../skills/)）**: `sorane-send-operator`、`sorane-send-intake-triage`、`sorane-send-oid4vp-verifier`、`sorane-send-evidence-auditor`、`sorane-send-delegation-admin`、`sorane-send-a2a-bridge`、`sorane-send-bcp-ops`。

---

## 9. 法令対応・安全性・サプライチェーン（SBOM / CBOM / SLSA L3）

詳細仕様: [法令対応・安全性設計書](../design/legal-compliance-and-safety-ja.md) / [運用ランブック](../operations/compliance-runbook-ja.md) / [SBOM・CBOM・SLSA L3 ガイド](../security/slsa-sbom-cbom-ja.md)

### 9.1 法令対応と E2EE 非復号の両立

- **Write-Only 公開鍵封緘アクセス証跡**: リレーには公開鍵（`DELIVERY_AUDIT_PUBLIC_KEY_JWK`）のみを配置し、CGNAT/MAP-E 対応の **IP アドレス＋TCP 送信元ポート＋UTC ミリ秒時刻** を **`P-256` ECIES（`p256v1:`）、`X-Wing`（`xwing1:`）、または `ML-KEM-1024`（`mlkem1024v1:`）** で追記専用暗号化します。復号は開示請求時のみオフライン CLI（[`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs)）で行います。
- **エポック遷移対応の管理者監査チェーン**: すべての管理操作（テイクダウン `451`、凍結 `403`、Legal Hold、開示エクスポート）をハッシュチェーン（`sha-256` / `sha-384` / `sha-512` / `sha3-256` エポック遷移対応）へ記録し、改ざんを即時検知します。
- **APPI / GDPR / 情プラ法 / DMCA / EU DSA / CRA**: 本人データ出力・完全消去（`/self/export`, `DELETE /self`）、E2EE 暗号学的証拠付き通報（`sorane.delivery.abuse_report.v1`）、DMCA `dispute_hold` / `restore_after_ms` 10〜14 営業日待機ガード / 3-strike、EU DSA 理由書・Trusted Flagger、EU CRA CycloneDX 1.6 VEX（`vex.cdx.json`）を TS / Rust 両リレーでパリティ実装しています。
- **クライアント側マルウェア多層防御（[`protocol/file-safety.ts`](../../protocol/file-safety.ts), [`crates/send-client/src/file_safety.rs`](../../crates/send-client/src/file_safety.rs)）**: Unicode BiDi RLO 除去、危険/二重拡張子検知、Magic Bytes 実種別検査、Push 添付検疫、`onBeforeSaveScan` AV フック、Windows MOTW（`:Zone.Identifier`）付与。

### 9.2 サプライチェーン保証（CycloneDX 1.6 & SLSA Build Level 3 & PQC リリース署名）

- **決定論的 SBOM / CBOM / VEX 生成（[`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs)）**: npm・Cargo・ベンダー同梱 PQC バンドル・`@sha256:` 固定コンテナイメージから CycloneDX 1.6 準拠の 4 ファイル（`sbom.cdx.json`, `cbom.cdx.json`, `vex.cdx.json`, `bom.cdx.json`）を生成します（最新 CBOM: **38 アルゴリズム、8 プロトコル、5 鍵マテリアル**）。
- **CI 自動ガード（`npm run bom:check`）**: CBOM ゼロドリフト検査、**第一者暗号ソース網羅ドリフト検知（`checkCbomSourceCoverage`）**、弱暗号（MD5 / SHA-1 / RC4 / DES / 3DES / AES-ECB）混入スキャン、GitHub Actions 40 桁 SHA 固定・最小権限検査を自動実行します。
- **SLSA Build Level 3 ＋ PQC リリース署名**: リリースワークフロー（[`.github/workflows/release.yml`](../../.github/workflows/release.yml)）が GitHub Artifact Attestations・独立オブザーバ（`slsa-framework/actions`）に加え、CNSA 2.0 `SHA384SUMS.txt` / `SHA512SUMS.txt` および [`scripts/release-pqc-sign.mjs`](../../scripts/release-pqc-sign.mjs) による `ML-DSA-87` / `SLH-DSA-SHA2-256f` デタッチド PQC 署名を付与します。

---

## 10. Lean 4 形式検証と soraneDocs 連携ワークフロー

### 10.1 Lean 4 形式検証スイート（17 モジュール・zero-`sorry`）

[`docs/formal/delivery/`](../formal/delivery/README-ja.md) にて、以下の主要プロトコル不変条件を Lean 4 で機械検証しています：

| 対象領域 | 主なモジュール | 検証済み不変条件の例 |
| :--- | :--- | :--- |
| **暗号・アルゴリズム選択・Vault** | `CryptoAgility.lean`, `Protocol.lean` (`Crypto.lean`) | HNDL 排他性、空ファミリー fail-closed、CNSA 2.0 `minQuantumSecurityLevel` 貫通防止、`sha2` キルスイッチ連鎖排除、`AES→Camellia` フェイルオーバー、`TaggedDigest` 混同拒否、監査エポック遷移、Vault 再暗号化非ダウングレード |
| **並行性・攻撃者モデル** | `Concurrency.lean`, `Adversary.lean` | 分割フェーズ TOCTOU 耐性、Dolev-Yao 攻撃者下での機密性・認証性 |
| **Social Graph・名簿・手続き** | `SocialGraph.lean`（25 定理）, `Roster.lean`（16 定理）, `ProcedureTemplate.lean`（6 定理） | 5 状態 Join-Semilattice 失効優先、紹介の信頼格上げ禁止、名簿列隔離、CRDT 抹消優先、テンプレート限定閲覧/OID4VP 保存、自己申告と審査確定の分離、HITL コミット境界 |
| **データプレーン・KVS・委任・A2A** | `DataPlaneAndAuthz.lean`, `KvsStateless.lean`, `Delegation.lean`, `CustomStorage.lean` | 任意位置チャンク順序検証、5 クラウド Claim Check・TEE アテステーション結合、委任スコープ縮小・MCP HTTP OAuth 二重縮小・A2A タスク/レシート束縛 |
| **法令対応・安全性** | `Compliance.lean`（10 定理） | Legal Hold の削除優位性（ACK/TTL/APPI `DELETE /self` → `423`）、Write-Only 公開鍵封緘と非平文 IP 保存、HTTP 451 / CSAM 自動保全 / DMCA `dispute_hold`、E2EE 通報三者束縛 |

### 10.2 soraneDocs を駆使した文書出力・ナレッジ運用レシピ

`soraneDocs`（`sorane-dev/docs`）を併用することで、本リポジトリのドキュメント群をそのまま配布資料・監査ワークブック・動的データベースとして活用できます。

```sh
# 1. 本総合設計書を高品質 DOCX または長期保存用 PDF/A-2b へ変換（Mermaid 図・数式・Callout 保持）
soraneDocs --export docx    --out-dir ./out/docs docs/architecture/soranesend-comprehensive-guide-ja.md
soraneDocs --export pdfa-2b --out-dir ./out/docs docs/architecture/soranesend-comprehensive-guide-ja.md

# 2. Marp 解説スライドを PowerPoint (.pptx) または PDF プレゼン資料へ変換
soraneDocs --export pptx --out-dir ./out/slides docs/architecture/soranesend-overview-slides-ja.marp.md
soraneDocs --export pdf  --out-dir ./out/slides docs/architecture/soranesend-overview-slides-ja.marp.md

# 3. 取扱説明書を配布用 PDF へ変換
soraneDocs --export pdf --out-dir ./out/manual docs/manual/user-manual-ja.md

# 4. CycloneDX 1.6 CBOM から PQC 移行リスク評価ワークブック（XLSX）を生成
soraneDocs --export cbom-migration --out-file ./out/soranesend-pqc-migration.xlsx docs/security/cbom.cdx.json
```

> [!TIP] Live Base View でドキュメント全体を横断管理する
> `soraneDocs` デスクトップ版で本リポジトリの `docs/` フォルダを開き、`⇧⌘D`（Windows/Linux: `Ctrl+Shift+D`）で [`docs/soranesend-docs.base.md`](../soranesend-docs.base.md) を表示すると、全設計書・マニュアル・コンプライアンス文書・スキーマが 1 枚の動的テーブルとして一覧化され、カテゴリ絞込や 1 クリック `.xlsx` 書き出しが可能です。
