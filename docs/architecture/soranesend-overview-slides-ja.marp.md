---
marp: true
theme: default
paginate: true
type: presentation
title: soraneSend アーキテクチャ & 機能解説スライド
status: active
topic: Architecture
audience: ["executive", "architect", "developer", "operator"]
updated_at: "2026-12-08"
tags:
  - soraneSend
  - slides
  - marp
  - crypto-agility
  - pqc
---

# soraneSend
## 全層暗号アジリティー × ケイパビリティーベース分散文書配信

**Working Prototype — 総合解説スライド（2026-12 最新版）**

- Zero-Trust E2EE（COSE + 耐量子 KEM / 署名）
- 3 層 `did:jwk` & Social Graph（2 プリミティブ × 3 軸）
- AI エージェント委任（Profile E / MCP / A2A）＆ 法令対応
- TypeScript / Rust / Go / Android / iOS / Web PWA / Lean 4

---

## 1. 解決する課題と 4 層アーキテクチャ

| 従来の課題 | soraneSend のアプローチ |
| :--- | :--- |
| サーバー侵害・HNDL による機密漏えい | **COSE Sign-then-Encrypt** + **PQC 排他選択**（`X-Wing` / `ML-KEM-1024`） |
| 暗号アルゴリズム危殆化時の大規模改修 | **全層暗号アジリティー**（KEM・署名・AEAD・KDF・Hash をポリシー駆動） |
| 公開窓口へのスパム・なりすまし | **3 層 `did:jwk`** + 非公開 Pairwise ケイパビリティーバケット |
| AI エージェントへの過度な鍵権限委譲 | **Profile E スコープ委任** + Passkey **HITL 承認** + 改ざん検知監査 |
| E2EE と法令対応（情プラ法・APPI）の衝突 | **Write-Only PQC 公開鍵封緘** + Legal Hold + 451 テイクダウン |

---

## 2. システム全体構成

```mermaid
flowchart LR
    subgraph Client["クライアント群"]
        W["Web PWA / soraneSpot"]
        M["Android / iOS (UniFFI + NFC)"]
        A["CLI / MCP (19 tools) / A2A"]
    end

    subgraph Relay["ステートレス / 準ステートフル リレー"]
        CF["Cloudflare Workers (DO + R2)"]
        RS["Rust Axum / Node.js\n(SQLite & 5-Cloud KVS)"]
    end

    subgraph Store["データ & 監査"]
        S3["S3 互換ストレージ\n(Chunked-AEAD Multipart)"]
        AUD["ComplianceStore\n(Write-Only PQC 監査)"]
    end

    Client -->|"COSE Sign-then-Encrypt"| Relay
    Relay --> Store
```

---

## 3. 全層暗号アジリティー（Phase 1〜6 / PR #124 完了）

- **4 段階ライフサイクル + 量子レベル下限**:
  `denied < verify-only < allowed < preferred` を `effectiveAlgorithmState()` で統一評価
- **推移的ファミリー依存**:
  `sha2 = denied` だけで `SHA-256` / `HKDF-SHA256` / `ECDH-ES+HKDF-256` / `ES256` / `SLH-DSA-SHA2` を連鎖排除
- **CNSA 2.0 厳格プロファイル（Category 5）**:
  `ML-KEM-1024` + `ML-DSA-87` + `AES-256-GCM` + `SHA-384/512`（TS ↔ Rust パリティ）
- **ランタイム切替**:
  `DELIVERY_AGILITY_POLICY` 環境変数（`default` / `cnsa-2.0` / JSON）で無停止適用
- **安全な既定値**:
  ドラフト `FN-DSA-512`・PoC `Camellia`・`BLAKE3` は既定 `denied`（Fire Drill 時のみオプトイン）

---

## 4. クロス SDK 相互運用性（TS ↔ Rust ↔ Go）

| 領域 | 採用アルゴリズム | TS | Rust | Go |
| :--- | :--- | :---: | :---: | :---: |
| **KEM（PQC 優先）** | `ML-KEM-1024` / `X-Wing` / `P-256` | ○ / ○ / ○ | ○ / ○ / ○ | — / ○ / ○ |
| **署名** | `ML-DSA-87` / `ML-DSA-65` / `SLH-DSA` / `ES256` | ○ / ○ / ○ / ○ | ○ / ○ / ○ / ○ | — / — / — / ○ |
| **AEAD** | `AES-256-GCM` / `ChaCha20-Poly1305` / `Camellia*` | ○ / ○ / ○ | ○ / ○ / ○ | ○ / ○ / ○ |
| **KDF / Hash** | `HKDF-SHA256/384/512` / `HKDF-SHA3` / `KMAC256` | ○ | ○ | ○ *(SHA2/3/KMAC)* |
| **能力交渉** | `EndpointManifest.crypto_capabilities` | ○ | ○ | ○ |

> \* `Camellia-256-GCM`・Cascade・`FN-DSA-512` は既定 `denied`（オプトイン検証用）。Go SDK は Go 標準ライブラリ暗号のみ（外部暗号依存ゼロ）。

---

## 5. 3 段階データプレーンとカスタム S3

```mermaid
flowchart LR
    P["平文ペイロード"] --> S1{"サイズ / 保存先"}
    S1 -->|"<= 512 KiB"| T1["Tier 1: Inline COSE\nPOST /submit"]
    S1 -->|"< 10 MiB"| T2["Tier 2: Single Presign PUT\n単発 AEAD + TaggedDigest"]
    S1 -->|">= 10 MiB / Custom S3"| T3["Tier 3: Streaming Multipart\nChunked-AEAD (<=64MiB/chunk)"]
```

- **Push / Pull 両対応**: 送信者ホスト型（Pull / `blob_url`）では検疫＆二重ハッシュ検証
- **チャンク Blob アジリティー**: `AES-256-GCM` / `ChaCha20-Poly1305` 等と `TaggedDigest` をポリシー交渉
- **利用者別 S3 バケット（`/storage/buckets`）**: AWS S3 / R2 / GCS / Azure 互換（既定 5 GB、検証済み 10 GB）

---

## 6. 3 層 `did:jwk` と一般化 Social Graph

- **2 プリミティブ × 3 軸** で個人チャット・避難所 QR・電子申請・マイナンバー収集・代理申請を統一：
  1. **確立**: `Invite`（回数・期限付き招待 → 個別 Pairwise 昇格） / `Knock`（公開窓口 → 認証昇格）
  2. **信頼ガード**: OOB / Anchor 署名 / 第三者紹介 / Profile E 委任 / OID4VP（mdoc・SD-JWT）
  3. **運用軸**: `kind`（relationship / thread）、`key_scope`（personal / org_duty / role_restricted）、`privacy_tier`
- **`ContactVault` 5 状態 Join-Semilattice**:
  `revoked > archived > active > pending_verification > invited`（失効が常に勝利）

---

## 7. Core + Optional Profiles（A〜E）

| Profile | 主な機能 |
| :--- | :--- |
| **Core** | `did:jwk`、署名付き Manifest、COSE 封筒、Inbox、S3 Presign / Multipart |
| **A: Directory** | 公開・テナント限定 Blind エイリアス、OIDC / VC 紐付け、TOFU Vault |
| **B: Realtime** | バイナリ COSE WebSocket（DO Hibernation）、SSE、Web Push / Webhook、WebRTC |
| **C: eDelivery** | 3 層送達証跡 VC（受付・引渡・受領）＆ 業務審査スレッド |
| **D: Identity Authz** | OpenID4VCI Wallet（HAIP 1.0 23/23 通過）＆ OpenID4VP（mdoc / SD-JWT / DC API） |
| **E: Agent Delegation** | スコープ縮小委任、`seq++` 即時失効、Passkey HITL 承認、監査チェーン v2 |

---

## 8. 現場受付（soraneSpot）・避難所名簿 × soraneDocs

- **オフライン完結受付（`/spot/`）**: Service Worker プリキャッシュ＋IndexedDB キュー＋Base45 QR 手渡し
- **災害・行政現場機能**:
  - カメラ QR 連続スキャン・世帯代理受付（`proxy_by`）・DV 保護ロール限定暗号化
  - 物資配給チェックイン・PII レス本部集計・ISO mDOC / SD-JWT VC 発行＆自動失効
  - Rust オフライン本人照合（`send-identity-match`：異体字・和暦・かな・旧姓対応）
- **soraneDocs 連携**:
  紙 Excel 様式 → `.procedure.md` 下書き → soraneSend で名簿・フォーム・審査ルールを一貫生成

---

## 9. AI エージェント基盤（MCP / A2A / Skills）

- **ゼロ依存 MCP サーバー（計 19 ツール）**:
  - `send_*` 13 ツール（宛先解決・下書き・承認付き送信・OID4VP 検証・監査確認）
  - `roster_*` 6 ツール（フォーム起案・名簿集計・トリアージ・本人照合・VC 一括起案・確定）
  - stdio および OAuth 保護 HTTP トランスポート対応
- **安全性ガード**:
  - 外部入力を `untrusted_external_input` に隔離、PII は `pii-vault` で LLM から分離
  - 重要操作は人間の Passkey **HITL 承認（`ApprovalAttestation`）** が必須
- **A2A 拡張 (`send-cose-a2a-v1`)** & **7 種の Agent Skills**

---

## 10. 法令対応・安全性・サプライチェーン

- **E2EE × 法令対応（情プラ法・電通法・APPI・DMCA・EU DSA/CRA）**:
  - **Write-Only 公開鍵封緘**: `P-256` / `X-Wing` / `ML-KEM-1024` で IP＋TCP ポートを追記専用暗号化（リレーに秘密鍵なし）
  - **エポック遷移監査チェーン**: `sha-256` / `sha-384` / `sha-512` / `sha3-256` で管理操作を連続検証
  - **クライアント多層防御**: BiDi RLO 除去・危険拡張子・Magic Bytes・AV フック・MOTW
- **CycloneDX 1.6 SBOM / CBOM / VEX & SLSA Build Level 3 & PQC リリース署名**:
  - CBOM（38 アルゴリズム・非格子 Cat. 5 `SLH-DSA-256f` 含む）のゼロドリフト＆**ソース網羅ドリフト自動検知（`checkCbomSourceCoverage`）**
  - `SHA384SUMS/SHA512SUMS`＋`ML-DSA-87`/`SLH-DSA-256f` デタッチド署名（`scripts/release-pqc-sign.mjs`）、実トラフィック観測 API（`GET /internal/admin/crypto-readiness`）
  - `slsa-framework/actions` 独立オブザーバ＋GitHub Artifact Attestations

---

## 11. 形式検証（Lean 4）と soraneDocs 変換コマンド

- **Lean 4 形式検証**: 17 モジュール・zero-`sorry` / zero-`axiom`（`CryptoAgility.lean`, `SocialGraph.lean` 25 定理, `Roster.lean` 16 定理, `Compliance.lean` 10 定理, `ProcedureTemplate.lean` 6 定理, `KvsStateless.lean`, `Delegation.lean` 等）
- **soraneDocs での変換・監査ワークブック出力**:

```sh
# 本スライドを PowerPoint (.pptx) / PDF へ書き出し
soraneDocs --export pptx --out-dir ./out docs/architecture/soranesend-overview-slides-ja.marp.md

# 総合設計書を DOCX / PDF/A-2b へ書き出し
soraneDocs --export docx    --out-dir ./out docs/architecture/soranesend-comprehensive-guide-ja.md
soraneDocs --export pdfa-2b --out-dir ./out docs/architecture/soranesend-comprehensive-guide-ja.md

# CycloneDX 1.6 CBOM から PQC 移行リスク評価 XLSX を生成
soraneDocs --export cbom-migration --out-file ./out/pqc-migration.xlsx docs/security/cbom.cdx.json
```
