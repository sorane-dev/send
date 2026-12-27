# 企業人事・マイナンバー収集電子申請（Domain 2）設計書

## 1. 目的と適用範囲

本設計書は、`soraneSend` を企業の人事・労務部門における **特定個人情報（マイナンバー / 個人番号）収集・扶養親族情報管理・法定届出出力・廃棄証明** まで一貫運用するための Domain 2 拡張仕様をまとめます。

既存テンプレート（`docs/templates/employee-onboarding.procedure.md`）の後方互換性を維持しつつ、実務版テンプレート・法令準拠ライブラリ・オフライン運用 CLI を追加しています。

## 2. 番号法・特定個人情報ガイドライン安全管理措置との対応

| 安全管理措置区分 | 要件概要 | `soraneSend` での実装 |
| --- | --- | --- |
| 組織的安全管理措置 | 取扱責任者・担当者の明確化、取扱状況の記録 | 3 層ロール分離マニフェスト（`buildHrRecipientManifest`）、`特定個人情報取扱記録簿`（`buildMyNumberAuditChain`） |
| 人的安全管理措置 | 権限のない担当者によるアクセス遮断 | `general` / `payroll_officer` / `my_number_officer`（+ `hq_escrow`）の鍵分離、同一鍵 ID・同一公開鍵流用の fail-closed 拒否 |
| 技術的安全管理措置（暗号化） | 通信経路・保存時の暗号化、添付書類の保護 | COSE 封筒（PQC Hybrid / ECDH）、役割別二重暗号化（`restricted_envelopes`）、E2EE Blob Claim Check（確認書類最大 10MB × 2 ファイル/項目） |
| 技術的安全管理措置（アクセス制御） | 利用目的の特定・記録、チェックデジット検証 | `openMyNumberRestrictedEnvelope` による利用目的・理由の必須検証、番号法施行令 第 8 条チェックデジット検証 |
| 廃棄・削除管理 | 法定保存期間満了後の確実な廃棄と証跡 | `evaluateEntryRetention`（税務 7 年 / 雇用保険 4 年 / 社会保険 2 年）、`createCryptoShreddingEvents`（社員証 VC 失効 + `entry.removed` + `mynumber.crypto_shredded`）、`purgeShreddedRestrictedEnvelopes` |
| 漏えい防止（ログ・VC・CSV） | ログ・証明書への平文出力禁止、数式インジェクション対策 | `assertNoPlaintextMyNumber`、`maskMyNumber`、社員証 VC への非転記、`escapeCsvCell` |

## 3. 3 層役割分離アーキテクチャ

```text
応募者・内定者端末（ブラウザ / Spot PWA）
  ├─ 一般人事情報 (general)          ──> 人事一般鍵 (hr_staff) + hq_escrow
  ├─ 給与振込口座 (payroll_officer)  ──> 給与担当鍵 (payroll_officer) + hq_escrow
  └─ 特定個人情報 (my_number_officer)──> 特定個人情報担当鍵 (my_number_officer) + hq_escrow
       ├─ 個人番号（12桁）
       ├─ 番号確認書類 / 身元確認書類 / 在留カード（E2EE Blob Claim Check）
       └─ 扶養親族情報・個人番号（repeatable_group, 最大10名）
```

- `buildHrRecipientManifest` は、`general`・`payroll_officer`・`my_number_officer`・`hq_escrow` 間で **鍵 ID 重複** および **公開鍵（JWK）使い回し** を検出し、即座にエラーで拒否します。
- `hr_staff` は外側封筒のみ開け、`payroll_officer` や `my_number_officer` の内部封筒は暗号学的に復号できません。
- `payroll_officer` は口座情報のみ復号でき、個人番号にはアクセスできません。
- 発行される社員証 VC（`mso_mdoc` / `dc+sd-jwt`）は `employee_no`・`full_name`・`department`・`job_title`・`hire_date` のみを投影し、個人番号・口座情報は一切含みません。

## 4. 特定個人情報取扱記録簿（COSE_Sign1 ハッシュチェーン）

`protocol/mynumber-compliance.ts` の `buildMyNumberAuditChain` は、以下を **完全に個人情報（PII）レス** で SHA-256 ハッシュチェーン化し、`COSE_Sign1` で署名します。

- RosterCore イベント（`entry.created`, `entry.updated`, `entry.status_changed`, `entry.credential_issued`, `entry.credential_revoked`, `entry.removed`）※変更項目 ID のみ、値自体は記録しない
- 取扱操作記録（`mynumber.collected`, `mynumber.accessed`, `mynumber.verified`, `mynumber.exported`, `mynumber.crypto_shredded`）
- 出力時に `assertNoPlaintextMyNumber` を fail-closed で実行し、万一チェックデジットが成立する 12 桁番号が混入していた場合は生成を中断します（64 文字 SHA-256 ハッシュや 13 桁タイムスタンプは境界判定で誤検知を回避）。

## 5. 法定保存期間と廃棄（暗号化シュレッディング）

- **税務（7 年）**: `withholding_tax` / `dependent_deduction` / `resident_tax` — 退職等の年の翌年 1 月 10 日（法定提出期限）の翌日から 7 年後（`year + 8`-`01-11`）
- **雇用保険（4 年）**: `employment_insurance` — 基準日から 4 年後の応当日
- **健康保険・厚生年金（2 年）**: `health_pension_insurance` — 基準日から 2 年後の応当日（うるう年 2/29 → 2/28 補正）

保存期間満了後の廃棄フロー:
1. `evaluateEntryRetention` で満了対象（`due_for_shredding`）を抽出（PII レス）
2. `createCryptoShreddingEvents` で有効な社員証 VC を失効し、`entry.removed` と廃棄証明（`mynumber.crypto_shredded`）を生成
3. 元のイベントチェーンを検証した上で `purgeShreddedRestrictedEnvelopes` でアーカイブから暗号文本体を削除し、廃棄証明付き監査チェーンを保管

## 6. オフライン運用 CLI（`scripts/hr-mynumber-ops.mjs`）

### 権限確認済み給与・税務 CSV 出力
```bash
node scripts/hr-mynumber-ops.mjs \
  --mode export \
  --bundle roster.sroster.cose \
  --roster-id rst_hr_2026 \
  --roster-title "2026年度入社手続き" \
  --sign-key auditor-sign.json \
  --mynumber-key mynumber-priv-jwk.json \
  --recipient-did "did:jwk:..." \
  --purpose withholding_tax \
  --reason "令和8年分 源泉徴収票作成" \
  --mask \
  --out-csv payroll-masked.csv \
  --out-audit-json audit-export.json \
  --out-audit-ndjson audit-export.ndjson
```

### 法定保存期間チェック（PII レス）
```bash
node scripts/hr-mynumber-ops.mjs \
  --mode check-retention \
  --bundle roster.sroster.cose \
  --roster-id rst_hr_2026 \
  --as-of 2035-02-01 \
  --enc-key hq-escrow-priv-jwk.json \
  --recipient-did "did:jwk:..."
```

### 満了エントリの暗号化シュレッディングと廃棄証明
```bash
node scripts/hr-mynumber-ops.mjs \
  --mode shred-expired \
  --bundle roster.sroster.cose \
  --roster-id rst_hr_2026 \
  --roster-title "2026年度入社手続き" \
  --sign-key auditor-sign.json \
  --as-of 2035-02-01 \
  --prev-audit audit-export.json \
  --out-events purged-events.json \
  --out-audit-json audit-shred.json \
  --out-audit-ndjson audit-shred.ndjson
```

### 取扱記録簿の独立検証
```bash
node scripts/hr-mynumber-ops.mjs \
  --mode verify-audit \
  --verify audit-shred.json \
  --signer-did "did:jwk:..."
```

## 7. 主な成果物

- プロトコル: [`protocol/mynumber-compliance.ts`](../../protocol/mynumber-compliance.ts)
- テンプレート: [`docs/templates/hr-mynumber-onboarding.procedure.md`](../templates/hr-mynumber-onboarding.procedure.md)
- オフライン CLI: [`scripts/hr-mynumber-ops.mjs`](../../scripts/hr-mynumber-ops.mjs)
- E2E テスト: [`test/enterprise-hr-mynumber.test.mjs`](../../test/enterprise-hr-mynumber.test.mjs)
