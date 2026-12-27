# B2B 高機密電子申請 — 取引先審査・反社/コンプラ申告・調達登録（Domain 3）設計書

## 1. 目的と位置づけ

本設計書は、Domain 1（自治体・災害 BCP）および Domain 2（企業人事・マイナンバー収集）に続き、`soraneSend` 上で **B2B 高機密電子申請（新規取引先審査・反社会的勢力/コンプライアンス申告・適格請求書登録確認・年次再審査・調達マスタ出力）** を運用するための Domain 3 仕様を定義します。

既存テンプレート（`docs/templates/site-entry.procedure.md` 等）の後方互換性を維持し、新規外部依存ゼロで実装しています。

## 2. 4 層ロール分離アーキテクチャ

```text
取引先・委託先端末（ブラウザ / Spot PWA）
  ├─ 一般調達情報 (general)           ──> 調達担当鍵 (procurement_staff) + hq_escrow
  ├─ コンプラ・反社 (compliance_officer)──> コンプラ審査鍵 + hq_escrow
  │    ├─ 反社排除誓約書・登記事項証明書・セキュリティ評価シート（E2EE Blob Claim Check）
  │    └─ 実質的支配者（UBO）申告（repeatable_group, 最大10名）
  └─ 財務・口座情報 (finance_officer)   ──> 財務審査鍵 + hq_escrow
       ├─ 振込先金融機関・口座番号
       └─ 決算資料 PDF（E2EE Blob Claim Check, 最大20MB × 3）
```

- `buildB2bRecipientManifest` は、`general`・`compliance_officer`・`finance_officer`・`hq_escrow` 間の **全ペア** で鍵 ID 重複および公開鍵（JWK）流用を検出し、fail-closed で拒否します。
- 適格取引先 VC（`mso_mdoc` / `dc+sd-jwt`）は `vendor_code`・`corporate_number`・`company_name`・`invoice_registration_number`・`risk_tier`・`next_review_date` のみを投影し、銀行口座・決算資料・UBO 情報は一切含めません。

## 3. 法人番号・適格請求書・UBO 検証

- **法人番号（13 桁）**: `validateCorporateNumberField` が [`protocol/alias-normalization.ts`](../../protocol/alias-normalization.ts) の検査数字検証・正規化を再利用し、`corp:jp:<13桁>` エイリアス（g-BizID 連携互換）を生成します。
- **適格請求書登録番号（`T` + 13 桁）**: `validateInvoiceRegistrationNumber` が全角文字・ハイフン・小文字 `t` を正規化し、必要に応じて法人番号 13 桁との一致を検証します。
- **実質的支配者（UBO）**: `validateBeneficialOwners` が氏名・生年月日（厳密カレンダー検証）・議決権保有比率（0〜100%、合計 100% 以下）・25% 超支配者有無を判定します。

## 4. オフライン反社・制裁ウォッチリスト照合（fail-closed HITL）

`screenVendorAgainstWatchlist` は、外部 API に機密情報を送信せず **エアギャップ環境** で以下を照合します。

- 法人番号の完全一致（`anti_social` / `sanctions` 一致時は即座に `blocked`）
- 商号の異体字・法人格揺らぎ正規化一致（例: `(株)髙橋商事` と `株式会社高橋商事` → `hitl_review_required`）
- 代表者氏名および UBO 氏名の異体字正規化一致（例: `﨑山 太郎` と `崎山太郎` → `hitl_review_required`）
- UBO 申告不備または法人番号不正時の `hitl_review_required`（fail-closed）

照合結果 JSON には対象者の実名を含めず、`watchlist_id`・`category`・`match_kind`・`target_role`・`confidence` のみ出力します。

## 5. 2 名承認（職務分掌 / Four-Eyes Gate）

`createVendorApprovalAttestation` / `verifyDualVendorApproval` は、取引先審査スナップショットの SHA-256 ダイジェスト（`computeVendorReviewDigest`）と `(roster_id, entry_id, corporate_number)` に束縛された `COSE_Sign1` 承認署名を検証します。

- 既定では `compliance_officer` と `finance_officer` の両方の承認が必須
- **同一の `approver_did` が複数ロールを承認することは職務分掌違反として拒否**
- 1 件でも `rejected` がある場合は fail-closed

## 6. 年次再審査・VC 失効・監査チェーン・ERP CSV 出力

- `evaluateVendorReviewExpiry`: `valid` / `renewal_due`（既定 30 日前警告）/ `expired` / `revoked` を PII レス判定
- `createVendorRevocationEvents`: 有効な適格取引先 VC の失効イベント（`entry.credential_revoked`）とステータス変更または `entry.removed` を署名生成（Status List 公開と連携可能）
- `buildB2bAuditChain` / `verifyB2bAuditChain` / `formatB2bAuditNdjson`: 項目 ID とメタデータのみを `COSE_Sign1` + SHA-256 ハッシュチェーン化
- `exportB2bVendorMasterCsv`: 数式インジェクション対策済みの ERP 連携マスタ CSV を出力（`compliance_officer` / `finance_officer` の暗号化封筒は一切復号・出力しない）

## 7. オフライン運用 CLI（`scripts/b2b-vendor-ops.mjs`）

```bash
# ウォッチリスト照合（必要に応じて compliance_officer 鍵で UBO も復号照合）
node scripts/b2b-vendor-ops.mjs \
  --mode screen \
  --bundle vendor-roster.sroster.cose \
  --roster-id rst_b2b_2026 \
  --roster-title "2026年度取引先審査" \
  --sign-key auditor-sign.json \
  --watchlist watchlist.json \
  --compliance-key compliance-priv-jwk.json \
  --recipient-did "did:jwk:..." \
  --out-report screening-report.json \
  --out-audit-json audit-screen.json \
  --out-audit-ndjson audit-screen.ndjson

# 2名承認（職務分掌）検証
node scripts/b2b-vendor-ops.mjs \
  --mode verify-approval \
  --approvals approvals.json \
  --roster-id rst_b2b_2026 \
  --entry-id ent_v1 \
  --corporate-number 1234567890123 \
  --review-sha256 "<sha256>"

# 年次再審査期限チェック
node scripts/b2b-vendor-ops.mjs \
  --mode check-renewal \
  --bundle vendor-roster.sroster.cose \
  --roster-id rst_b2b_2026 \
  --as-of 2027-03-15

# ERP 連携用マスタ CSV 出力（制限項目除外・監査チェーン連結）
node scripts/b2b-vendor-ops.mjs \
  --mode export-master \
  --bundle vendor-roster.sroster.cose \
  --roster-id rst_b2b_2026 \
  --roster-title "2026年度取引先審査" \
  --sign-key auditor-sign.json \
  --operator-did "did:jwk:..." \
  --reason "ERP 取引先マスタ月次同期" \
  --prev-audit audit-screen.json \
  --out-csv vendor-master.csv \
  --out-audit-json audit-export.json

# 監査チェーンの独立検証
node scripts/b2b-vendor-ops.mjs \
  --mode verify-audit \
  --verify audit-export.json \
  --signer-did "did:jwk:..."
```

## 8. 主な成果物

- プロトコル: [`protocol/b2b-vendor-screening.ts`](../../protocol/b2b-vendor-screening.ts)
- テンプレート: [`docs/templates/b2b-vendor-screening.procedure.md`](../templates/b2b-vendor-screening.procedure.md)
- オフライン CLI: [`scripts/b2b-vendor-ops.mjs`](../../scripts/b2b-vendor-ops.mjs)
- E2E テスト: [`test/b2b-vendor-screening.test.mjs`](../../test/b2b-vendor-screening.test.mjs)
