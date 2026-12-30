# soraneSend 電子申請スイート 統合アーキテクチャガイド（Phase 4）

## 1. 全体像

`soraneSend` の電子申請スイートは、**エンドツーエンド暗号化（COSE + X-Wing PQC Hybrid KEM）**・**役割分離暗号化（`role_restricted`）**・**Claim Check E2EE Blob**・**W3C VC / ISO mdoc（Token Status List 失効連携）**・**改ざん検知可能な `COSE_Sign1` ハッシュチェーン監査ログ** を共通基盤として、以下の 3 領域を単一プラットフォームで提供します。

| 領域 | テンプレート | 必須外部担当ロール | 発行 VC | 監査ログスキーマ | 運用 CLI |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Domain 1: 自治体・災害 BCP（避難所）** | [`shelter-evacuee-bcp.procedure.md`](../templates/shelter-evacuee-bcp.procedure.md) | `medical_officer` | `shelter-evacuee-pass-v1` | `sorane.municipal.audit-chain.v1` | [`scripts/municipal-audit-export.mjs`](../../scripts/municipal-audit-export.mjs) |
| **Domain 1: 自治体・災害 BCP（罹災証明）** | [`risai-shomei-field.procedure.md`](../templates/risai-shomei-field.procedure.md) | `damage_inspector` | `risai-certificate-v1` | `sorane.municipal.audit-chain.v1` | [`scripts/risai-reconcile.mjs`](../../scripts/risai-reconcile.mjs) |
| **Domain 2: 企業人事・マイナンバー収集** | [`hr-mynumber-onboarding.procedure.md`](../templates/hr-mynumber-onboarding.procedure.md) | `my_number_officer`, `payroll_officer` | `hr-employee-id-v1` | `sorane.mynumber.audit-chain.v1` | [`scripts/hr-mynumber-ops.mjs`](../../scripts/hr-mynumber-ops.mjs) |
| **Domain 3: B2B 高機密電子申請（取引先審査）** | [`b2b-vendor-screening.procedure.md`](../templates/b2b-vendor-screening.procedure.md) | `compliance_officer`, `finance_officer` | `b2b-qualified-vendor-v1` | `sorane.b2b.audit-chain.v1` | [`scripts/b2b-vendor-ops.mjs`](../../scripts/b2b-vendor-ops.mjs) |

## 2. 共通セキュリティ境界（Phase 4 統合層）

[`protocol/eapp-suite.ts`](../../protocol/eapp-suite.ts) が全領域共通の検証・統合インターフェースを提供します。

1. **公開鍵 JWK 検証とマルチロール鍵マップ**（`parsePublicEncryptionJwk` / `parseExternalRoleKeysJson`）
   - 秘密鍵フィールド（`d` / `seed` / `priv` / `k`）の混入を拒否
   - 予約ロール名（`general`, `hq_escrow`）の上書きを防止
2. **ペアワイズ鍵分離検証**（`validateRoleKeyIsolation`）
   - `general`・全外部担当ロール・`hq_escrow` 間で、鍵 ID 重複および公開鍵 JWK 流用を fail-closed 拒否
3. **テンプレート準備度・VC 漏えい検査**（`inspectProcedureReadiness`）
   - 必須 `allowed_roles` の充足状況、`SPOT_V2_MAX_FIELDS`（24 項目）適合性、本人確認必須フラグを検査
   - `sensitivity: restricted` 項目が VC クレーム（`credential.claims`）へ誤って投影されていないことを機械検証
4. **統合監査チェーン検証**（`verifyAnyEappAuditChain` / `formatAnyEappAuditNdjson`）
   - Domain 1 / 2 / 3 いずれの `COSE_Sign1` ハッシュチェーン監査ログもスキーマ判別して単一インターフェースで検証・SIEM 用 NDJSON 変換

## 3. Web アプリ（`/app/`）でのマルチロール鍵運用

受付画面の **「詳細設定 → 役割分離・BCP 鍵設定」** パネルに外部担当ロール公開鍵マップ JSON 入力欄（`#roster-external-role-keys-json`）を追加しました。

```json
{
  "compliance_officer": { "kty": "AKP", "alg": "X-Wing", "pub": "..." },
  "finance_officer": { "kty": "AKP", "alg": "X-Wing", "pub": "..." }
}
```

- 保存時に `validateRoleKeyIsolation` が一般鍵・`hq_escrow`・外部救護班鍵（`medical_officer`）・追加ロール鍵すべての分離を検証します。
- 受付フォームの必須ロールが未登録の場合、招待発行前に**不足している具体的なロール名**を表示してブロックします。

## 4. MCP（AI エージェント連携）の PII レス統合ツール

[`mcp/roster-tools.ts`](../../mcp/roster-tools.ts) に `roster:read_summary` スコープの PII レス 2 ツールを追加しました。

- `roster_eapp_catalog`: 3 領域 4 本の実務テンプレートカタログ（`EAPP_DOMAIN_CATALOG`）を返却
- `roster_check_lifecycle`: 保存済み名簿に対して法定保存期間判定（`enterprise_hr`）または年次再審査期限判定（`b2b_procurement`）を実行（実名・口座・個人番号は一切返さない）

## 5. 統合検証 CLI（`scripts/eapp-verify.mjs`）

```bash
# 全 *.procedure.md のパース・コンパイル・VC 漏えい・Spot v2 項目数上限を一括検査
node scripts/eapp-verify.mjs --mode catalog

# Domain 1 / 2 / 3 いずれかの監査チェーン JSON を独立検証
node scripts/eapp-verify.mjs --mode verify-audit \
  --verify audit.json \
  --signer-did "did:jwk:..."

# Manifest の署名・ペアワイズ鍵分離・テンプレート必須ロール充足性を検証
node scripts/eapp-verify.mjs --mode check-manifest \
  --manifest manifest.json \
  --template docs/templates/b2b-vendor-screening.procedure.md
```

## 6. 関連設計書

- Domain 1 Step 1（避難所 BCP）: [`shelter-bcp-step1-ja.md`](shelter-bcp-step1-ja.md)
- Domain 1 Step 2（罹災証明書）: [`risai-shomei-step2-ja.md`](risai-shomei-step2-ja.md)
- Domain 1 Step 3（自治体本番ガードレール）: [`municipal-production-step3-ja.md`](municipal-production-step3-ja.md)
- Domain 2（企業人事・マイナンバー収集）: [`enterprise-hr-mynumber-ja.md`](enterprise-hr-mynumber-ja.md)
- Domain 3（B2B 高機密・取引先審査）: [`b2b-vendor-screening-ja.md`](b2b-vendor-screening-ja.md)
- 申請者向け対話コンシェルジュ UX（URL スコープ型 FAQ × 勧奨 × チャット入力 × Wallet 引き出し）: [`procedure-concierge-ux-ja.md`](procedure-concierge-ux-ja.md)
