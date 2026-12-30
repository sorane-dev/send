---
type: base-view
title: soraneSend ドキュメント体系・設計書一覧（Live Base）
source:
  folders: ["architecture", "design", "manual", "operations", "security", "conformance", "formal"]
  kinds: ["markdown", "json"]
  doc_types: []
columns:
  - key: title
    label: タイトル
  - key: type
    label: 種別
  - key: topic
    label: 領域
  - key: status
    label: 状態
  - key: updated_at
    label: 更新日
  - key: tags
    label: タグ
filters:
  - key: status
    op: neq
    value: archived
sort:
  - key: updated_at
    dir: desc
---

# soraneSend ドキュメント体系マップ（soraneDocs Live Base View）

本ファイルは **soraneDocs**（`sorane-dev/docs`）の **Live Base View（OKF v0.3 `type: base-view`）** 定義です。`soraneDocs` で `docs/` フォルダを開き `⇧⌘D`（`Ctrl+Shift+D`）で本ビューを表示すると、配下の設計書・マニュアル・コンプライアンス文書・CBOM を 1 枚の動的テーブルとして横断フィルタ・検索・`.xlsx` 書き出しできます。

## 1. まず読むドキュメント（総合ガイド・スライド・マニュアル）

| ドキュメント | 用途 | soraneDocs 推奨出力 |
| :--- | :--- | :--- |
| [soraneSend 総合設計書・技術解説書](architecture/soranesend-comprehensive-guide-ja.md) | 全機能・暗号・プロトコル・運用・形式検証を一貫解説 | `--export docx` / `--export pdfa-2b` |
| [soraneSend 概要解説スライド（Marp）](architecture/soranesend-overview-slides-ja.marp.md) | 意思決定者・開発者向け 12 枚プレゼン資料 | `--export pptx` / `--export pdf` |
| [取扱説明書（利用者・現場運用者マニュアル）](manual/user-manual-ja.md) | PWA・PQC 移行・soraneSpot・避難所名簿・CLI/MCP 操作手順 | `--export pdf` |
| [共通語彙 Crosswalk](soranesend-ontology.crosswalk.md) | ドキュメント横断プロパティの語彙統合定義 | Live Base 動的 Crosswalk |

## 2. 領域別 詳細設計書・仕様書インデックス

| 領域 | 日本語ドキュメント | English Reference |
| :--- | :--- | :--- |
| **コア配信プロトコル** | [文書配信プロトコル設計書](design/distributed-document-delivery-ja.md) | [Distributed Delivery Design](design/distributed-document-delivery.md) |
| **全層暗号アジリティー** | [全層暗号アジリティーと予行演習](design/crypto-agility-and-fire-drill-ja.md) | [Crypto Agility & Fire Drill](design/crypto-agility-and-fire-drill.md) |
| **DID・Social Graph** | [DID 管理・Pairwise・Social Graph](design/did-management-and-social-graph-ja.md) | [DID & Social Graph](design/did-management-and-social-graph.md) |
| **DID 名前解決** | [DID 名前解決設計書](design/did-name-resolution-ja.md) | [DID Name Resolution](design/did-name-resolution.md) |
| **大容量・利用者別 S3** | [利用者別 S3 と大容量転送](design/custom-s3-storage-ja.md) | [Custom S3 Storage](design/custom-s3-storage.md) |
| **5 クラウド KVS・TEE** | [KVS・Immutable コンテナ・TEE](design/kvs-stateless-containers-ja.md) | [KVS Stateless Containers](design/kvs-stateless-containers.md) |
| **名簿・避難所・手続き** | [名簿管理・QR・VC・AI 補助](design/roster-management-ja.md) / [申請テンプレート](procedure-template-ja.md) / [対話申請コンシェルジュ UX](design/procedure-concierge-ux-ja.md) | [Roster Management](design/roster-management.md) |
| **AI 委任・MCP・A2A** | [エージェント委任・CLI・MCP・Skills](design/agent-delegation-and-mcp-ja.md) / [アプリ内 AI・BYOAI](design/ai-assistant-and-byoai-ja.md) / [MCP HTTP](design/mcp-http-ja.md) / [A2A (`send-cose-a2a-v1`)](design/send-cose-a2a-v1-ja.md) | [Agent Delegation](design/agent-delegation-and-mcp.md) / [MCP HTTP](design/mcp-http.md) / [A2A (`send-cose-a2a-v1`)](design/send-cose-a2a-v1.md) |
| **モバイル SDK・UniFFI** | [モバイル SDK（iOS SendKit / Android SendApp）＆ UniFFI 設計書](design/mobile-sdk-and-ffi-ja.md) | *(日本語先行)* |
| **OID4VP / mdoc / DC API** | [OID4VP / mdoc / DC API](design/oid4vp-mdoc-dc-api.md) / [OIDF HAIP 結果](conformance/openid4vc-ja.md) / [EUDI プライバシー](conformance/eudi-privacy-ja.md) | [OIDF HAIP Results](conformance/openid4vc.md) / [EUDI Privacy](conformance/eudi-privacy.md) |
| **OIDC 登録・AuthZEN・SSF** | [OIDC 登録 / AuthZEN](conformance/oidc-registration-ja.md) / [Shared Signals (SSF 1.0)](conformance/shared-signals-ja.md) | [OIDC Registration](conformance/oidc-registration.md) / [Shared Signals](conformance/shared-signals.md) |
| **法令対応・安全性** | [法令対応・安全性設計](design/legal-compliance-and-safety-ja.md) / [運用ランブック](operations/compliance-runbook-ja.md) | [Legal Compliance Design](design/legal-compliance-and-safety.md) / [Compliance Runbook](operations/compliance-runbook.md) |
| **SBOM / CBOM / SLSA** | [SBOM・CBOM・SLSA L3 ガイド](security/slsa-sbom-cbom-ja.md) / [CBOM JSON](security/cbom.cdx.json) | [SBOM / CBOM / Provenance](security/slsa-sbom-cbom.md) |
| **形式検証・スキーマ** | [Lean 4 形式検証スイート](formal/delivery/README-ja.md) | [Lean 4 Suite](formal/delivery/README.md) / [OpenAPI 3.1](schemas/delivery-relay-v1.openapi.json) / [Protocol Schema](schemas/delivery-protocol-v2.schema.json) |
