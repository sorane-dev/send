# soraneSend 法令対応・運用ランブック（Operations Runbook）

[English](compliance-runbook.md) · **日本語**

本ドキュメントは、`soraneSend` リレー運用者向けの標準運用手順書（SOP）です。
情報流通プラットフォーム対処法（日本）、DMCA §512 / 18 U.S.C. § 2258A（米国）、EU DSA / GDPR / CRA、個人情報保護法（APPI）に基づく実務フローと、本番シークレット管理・監査手順を定義します。

> **重要**: 本書は技術・運用手順を定めるものであり、個別の法的判断・開示可否・意見照会文面については必ず顧問弁護士の確認を経てください。

---

## 1. 本番初期セットアップ & 鍵管理（Write-Only 設計）

### 1.1 Write-Only P-256 ECIES 監査鍵ペアの生成

リレー本体には **公開鍵のみ** を配置し、秘密鍵はオフライン媒体（HSM / KMS / 暗号化 USB 等の物理隔離環境）に保管します。これにより、リレーサーバーが侵害されても過去の送信元 IP・TCP ポートは復号不能となります。

```bash
# 1. オフライン端末または安全な管理端末で鍵ペア生成（秘密鍵は 0600 で保存）
node scripts/compliance-ops.mjs keygen \
  --private-out /secure-offline-media/audit-private.jwk.json \
  --public-out  ./audit-public.jwk.json
```

### 1.2 本番環境変数 / シークレット投入

| 環境変数 | 設定先 | 内容・注意点 |
| --- | --- | --- |
| `ADMIN_AUTH_TOKEN` | Secret | 32バイト以上の高エントロピー文字列（管理 API `Authorization: Bearer ...` 用） |
| `DELIVERY_AUDIT_PUBLIC_KEY_JWK` | Env / Secret | 1.1 で生成した **公開鍵 JWK のみ**（`P-256`・`X-Wing`・`ML-KEM-1024` に対応。秘密鍵 `d` / `priv` を含まないこと） |
| `DELIVERY_TRUSTED_FLAGGER_DIDS` | Env | EU DSA Art. 22 認定 Trusted Flagger の DID をカンマ区切りで指定（任意） |
| `ACCESS_LOG_TTL_DAYS` | Env | アクセス監査ログの自動消去期間（デフォルト: `90` 日） |

**Cloudflare Workers の例:**
```bash
npx wrangler secret put ADMIN_AUTH_TOKEN
npx wrangler secret put DELIVERY_AUDIT_PUBLIC_KEY_JWK < ./audit-public.jwk.json
```

### 1.3 非公開窓口の開通
- `/ja/legal/abuse/` と `/legal/abuse/` の法務フォームで、開示・保全要請、権利侵害、個人データに関する請求を受け付けます。TLS のリレー URL と法務専用の受信者を用意し、受信用鍵と案件ファイルは担当者の管理下に置きます。

```sh
npm run build
node mcp/cli.js principal init --name legal --relay "$LEGAL_RELAY_URL"
node mcp/cli.js manifest publish --principal legal
node mcp/cli.js legal configure --principal legal > legal-intake.json
SEND_LEGAL_INTAKE="$(cat legal-intake.json)" npm run build:site
```

リレー URL は `https://…/api/delivery/v1` を指定し、公開したマニフェストが取得できることを確認します。別オリジンのリレーを使う場合は、公開サイトからのマニフェスト取得と暗号文送信の CORS を確認してください。`SEND_LEGAL_INTAKE` はサイトのビルド変数です。値は署名済みの招待、宛先 DID、リレー URL だけを含みます。未設定のビルドではフォームは受付を開始しません。

担当者はファイル保存後に ACK します。出力先は担当者だけがアクセスできる暗号化ストレージ上の新規ファイルを指定します。CLI は復号した本文を標準出力に表示せず、ファイルへの同期が済んでから ACK します。`--ack` を省くとリレー上のデータが残ります。ACK 未確認の案件は次回の取得に含まれることがあるため、`envelopeId` を案件側の重複判定に使います。

```sh
node mcp/cli.js legal collect --principal legal --config legal-intake.json \
  --output "$LEGAL_CASE_EXPORT" --ack
```

フォームの送信控えはリレーが受け付けた暗号文の ID です。担当者は要請者の身元・権限を別途確認し、返信先 DID が提示されていれば soraneSend で連絡します。書類の添付が必要な場合は、返信で暗号化配送を案内します。
- `security@sorane.dev`: 脆弱性報告・EU CRA 窓口（`https://send.sorane.dev/.well-known/security.txt` に記載済み）

---

## 2. 情報流通プラットフォーム対処法：発信者情報開示請求・リーガルホールド

### 2.1 受領時の初動（消去禁止命令 / 証拠保全）

裁判所の消去禁止命令または正当な保全要請を受領した場合、配送データの保存期限は30日、監査ログは既定で90日です。対象が期限切れや受領確認で失われないよう、直ちに **Legal Hold** を設定します。

```bash
curl -sS -X POST "${RELAY_URL}/internal/admin/legal-hold" \
  -H "Authorization: Bearer ${ADMIN_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<対象アカウントの64文字hex key_hash または envelope_id>",
    "case_ref": "JP-COURT-2026-XXXX",
    "operator_id": "legal-ops-01",
    "hold_days": 180
  }'
```

- Legal Hold が有効な間、対象アカウントの APPI 自己削除（`DELETE /api/delivery/v1/self`）は `423 Locked` で自動保留され、受信 ACK 時の暗号化エンベロープは `compliance_preserved_evidence` に自動保全されます。

### 2.2 アクセス監査ログの抽出 & オフライン復号

開示決定・命令が確定し（かつ原則として発信者への意見照会手続を経た後）、該当期間のアクセス監査ログを取得してオフライン環境で復号します。

```bash
# 1. リレーから暗号化済みアクセス監査ログを取得
curl --fail-with-body -sS -X POST "${RELAY_URL}/internal/admin/disclosure-export" \
  -H "Authorization: Bearer ${ADMIN_AUTH_TOKEN}" \
  -H 'Content-Type: application/json' \
  --data '{"case_ref":"CASE-2026-001","target_id":"<target_id>","from_ms":1760000000000,"to_ms":1760000001000}' \
  -o /tmp/audit-sealed.json

# 2. オフライン環境へ移送し、保管中の秘密鍵で復号（出力は mode 0600）
node scripts/compliance-ops.mjs decrypt-audit \
  --private-key /secure-offline-media/audit-private.jwk.json \
  --input /tmp/audit-sealed.json \
  --out /secure-offline-media/disclosure-JP-COURT-2026-XXXX.json

# 3. 作業用の一時ファイルを確実に削除
rm -f /tmp/audit-sealed.json
```

出力には `occurred_at_utc`（UTC ミリ秒精度）、`network_info.ip`（送信元 IP）、`action`、`target_id` が含まれます。Cloudflare Worker はエッジから渡された IP を使い、TCP 送信元ポートは記録しません。

保全中で受信箱に残っている配送データは、対象の `envelope_id` を `target_id` に指定し、`recipient_bucket` を添えると暗号文を取得できます。

---

## 3. テイクダウン（`451`）・DMCA §512・EU DSA Art. 17 対応

### 3.1 即時テイクダウン（マルウェア・違法コンテンツ・裁判所命令）

```bash
curl -sS -X POST "${RELAY_URL}/internal/admin/takedown" \
  -H "Authorization: Bearer ${ADMIN_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<key_hash>",
    "reason": "malware_distribution",
    "case_ref": "CASE-2026-001",
    "operator_id": "trust-safety-01",
    "statement_of_reasons": {
      "decision_type": "account_suspension",
      "facts_and_circumstances": "Verified COSE_Sign1 abuse report confirming malicious payload distribution.",
      "legal_or_tos_ground": "ToS Section 4 (Prohibited Conduct: Malware)",
      "redress_options": "Appeal within 30 days using the legal request form and cite CASE-2026-001."
    }
  }'
```

- 対象への送信・解決・受信リクエストは `451 Unavailable For Legal Reasons` を返却します。

### 3.2 DMCA §512(c) テイクダウン（`dispute_hold`）と Counter-Notice 復元

DMCA 通知に基づく措置では `status: "dispute_hold"` と `record_strike: true` を指定します（3 ストライク到達で自動的に `repeat_infringer_policy` による恒久停止へ昇格）。

```bash
# DMCA 暫定停止（dispute_hold + ストライク加算）
curl -sS -X POST "${RELAY_URL}/internal/admin/takedown" \
  -H "Authorization: Bearer ${ADMIN_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<key_hash>",
    "status": "dispute_hold",
    "reason": "dmca_takedown",
    "case_ref": "DMCA-2026-0042",
    "operator_id": "dmca-agent-01",
    "record_strike": true
  }'
```

有効な Counter-Notice（17 U.S.C. § 512(g)）を受領し、法定待機期間（10〜14 営業日）内に提訴通知がない場合は復元します。

```bash
curl -sS -X POST "${RELAY_URL}/internal/admin/dispute-restore" \
  -H "Authorization: Bearer ${ADMIN_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "target_kind": "key_hash",
    "target_id": "<key_hash>",
    "case_ref": "DMCA-2026-0042-COUNTER",
    "operator_id": "dmca-agent-01"
  }'
```

---

## 4. CSAM 通報対応（18 U.S.C. § 2258A / NCMEC）

1. 受信者または Trusted Flagger から `reason_code: "csam"` の署名付き通報が `POST /api/delivery/v1/abuse/report` に届くと、リレーは **自動的に 90 日間の Legal Hold**（`case_ref: "NCMEC-AUTO-<report_id>"`）を送信者・エンベロープへ設定します。
2. 運用担当者は `GET /internal/admin/abuse-reports` を定期監視（またはアラート連携）し、`reason_code === "csam"` を確認した場合：
   - **絶対に復号・閲覧を目的とした私的複製を行わないこと**。
   - 米国向け運用では速やかに **NCMEC CyberTipline** へ報告し、CyberTipline 受付番号を記録する。
   - 送信者アカウントを即時 `takedown`（`451`）し、法定保全期間（最低 90 日、延長要請があれば延長）の経過まで Legal Hold を維持する。

---

## 5. 定期監査 & 透明性レポート（月次 / 四半期）

### 5.1 管理監査チェーンの改ざん検証（週次推奨）

```bash
node scripts/compliance-ops.mjs verify-chain \
  --relay "${RELAY_URL}" \
  --token "${ADMIN_AUTH_TOKEN}"
```

`OK: Admin audit hash chain verified (...)` が出力されることを確認します。失敗した場合は直ちにセキュリティインシデントとしてエスカレーションしてください。

### 5.2 透明性レポートの生成（四半期 / 年次：EU DSA・情プラ法対応）

```bash
node scripts/compliance-ops.mjs transparency-report \
  --relay "${RELAY_URL}" \
  --token "${ADMIN_AUTH_TOKEN}" \
  --period 2026-Q4 \
  --out ./transparency-2026-Q4.md
```

### 5.3 EU CRA CycloneDX 1.6 SBOM / CBOM / VEX の更新

リリースごとに以下を実行し、依存脆弱性がある場合は `docs/security/vex-advisories.json` へ CycloneDX 1.6 VEX エントリを追記します。

```bash
npm run bom:check
node scripts/generate-bom.mjs --out-dir bom-out
# bom-out/sbom.cdx.json, cbom.cdx.json, bom.cdx.json, vex.cdx.json をリリース成果物に添付
```

### 5.4 PQC レディネス・実トラフィック暗号観測（NSA PP-26-4956 / OMB M-26-15 対応）

TS（Worker）および Rust（`send-relay-bin`）の双方で、`GET /internal/admin/crypto-readiness` から稼働中トラフィックの暗号利用分布・量子脆弱観測数（`quantum_vulnerable_observations`）・外部標準固定依存（`external_standard_dependencies`: WebAuthn Passkey P-256 / WebPKI 証明書）を取得できます。

```bash
curl -sS "${RELAY_URL}/internal/admin/crypto-readiness" \
  -H "Authorization: Bearer ${ADMIN_AUTH_TOKEN}" | jq .
```

- `telemetry.sunset_ready_families` に現れた `verify-only` ファミリーは、実トラフィック観測ゼロが確認できたため `denied` への移行候補となります。
- DMCA 異議申立復元（`POST /internal/admin/dispute-restore`）では、`restore_after_ms`（10〜14 営業日の待機期間）経過前の復元要求は TS / Rust 双方で `409 Conflict` (`dispute_waiting_period_active`) により自動拒否されます。

---

## 6. 外部手続き・ローンチ前チェックリスト

- [ ] **鍵投入**: 本番リレーへ `ADMIN_AUTH_TOKEN` と `DELIVERY_AUDIT_PUBLIC_KEY_JWK`（公開鍵のみ：`P-256` / `X-Wing` / `ML-KEM-1024`）を設定し、秘密鍵をオフライン隔離保管
- [ ] **リリース PQC 署名鍵**: 必要に応じて `node scripts/release-pqc-sign.mjs keygen --alg ML-DSA-87` で鍵を生成し、`RELEASE_PQC_SIGNING_KEY_JWK` シークレットへ登録
- [ ] **窓口開通**: 日英の法務フォームから合成データを送信し、担当者による復号・保存・ACK を確認。セキュリティ窓口は別途確認
- [ ] **法務レビュー**: 弁護士による `/legal/terms/`・`/legal/privacy/`・`/legal/abuse/` ドラフトおよび開示請求フローの最終承認
- [ ] **DMCA Designated Agent 登録**: 米国著作権局（US Copyright Office DMCA Directory）への登録（米国向け運用時、3年更新）
- [ ] **NCMEC CyberTipline ESP 登録**: 米国向け運用時の報告アカウント登録
- [ ] **EU 法定代理人**: EU 域内ユーザー向け本格展開時の DSA Art. 13 / GDPR Art. 27 代理人選定
- [ ] **定期ジョブ設定**: 週次の `verify-chain` 実行、`GET /internal/admin/crypto-readiness` 監視、および四半期ごとの `transparency-report` 公開
