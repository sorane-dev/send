# 自治体本番導入・運用ガードレール 設計書（Step 3）

> 位置づけ: Step 1（避難所BCPエッジボックス）と Step 2（罹災証明書・大容量写真・LGWAN住基照合・再調査差し替え）を土台に、**自治体本番運用に不可欠な「失効検証の公開配信」「PIIゼロ改ざん検知監査ログ」「JPKI / マイナンバーカード（OID4VP）紐づけ」「ガバメントクラウド / 庁内DMZ 配備キット」** を統合する。

---

## 1. Step 1 → Step 2 → Step 3 の完成形マップ

| フェーズ | 主な達成事項 | 主な成果物 |
|---|---|---|
| **Step 1**（避難所BCP） | オフラインエッジボックス、本部エスクロー＋外部救護班鍵分離、`.sroster.cose`、PIIゼロ `EVAC1:` 紙パスQR・世帯物資重複防止 | `deploy/shelter-box/`, `docs/templates/shelter-evacuee-bcp.procedure.md`, `test/shelter-bcp-step1.test.mjs` |
| **Step 2**（罹災証明書） | `visible_when` 条件表示（DAG）、`repeatable_group`、E2EE大容量複数写真Blob、LGWAN住基照合CLI、再調査差し替えイベント生成 | `protocol/lgwan-reconcile.ts`, `scripts/risai-reconcile.mjs`, `docs/templates/risai-shomei-field.procedure.md`, `test/risai-shomei-step2.test.mjs` |
| **Step 3**（本番運用ガードレール） | Token Status List JWT 配信・検証、PIIゼロ改ざん検知監査チェーン＆SIEM NDJSON出力、JPKI/OID4VP紐づけ（HITLゲート付き）、GovCloud配備キット | `protocol/status-list.ts`, `protocol/municipal-audit.ts`, `protocol/jpki-intake-bridge.ts`, `scripts/municipal-audit-export.mjs`, `deploy/govcloud/*`, `test/municipal-production-step3.test.mjs` |

---

## 2. Step 3 ワークパッケージ設計

### 2.1 Token Status List（`application/statuslist+jwt`）配信・検証
- **`protocol/status-list.ts`**:
  - `buildRosterStatusListJwt()` が `entry.credential_revoked`（再調査差し替え含む）および `auto_revoke_on_statuses` を集約し、RFC 9901 / OIDF HAIP 互換の 1-bit/VC Zlib 圧縮ビット文字列を ES256 署名付き JWT として生成。
  - `verifySdJwtPresentationWithStatusList()` が検証者（金融機関・支援金窓口等）側で以下を一貫検証：
    1. 発行体 ES256 署名・`iss`・`exp` / `iat`
    2. 選択的開示（SD-JWT `_sd` ダイジェスト一致・予約クレーム上書き禁止）
    3. 保有者 Key-Binding JWT（`kb+jwt`: `aud`, `nonce`, `sd_hash`, `iat`）
    4. Status List JWT の署名・対象URI・鮮度・対象ビット（`1` = 失効なら即座に拒否）
- **`crates/send-relay-bin/src/router.rs`**:
  - `PUT /api/delivery/v1/status-lists/{owner_bucket}/{list_id}`（所有者ルート鍵認証・JWT署名/発行者/期限検証・同一ID上書き更新対応）
  - `GET /api/delivery/v1/status-lists/{owner_bucket}/{list_id}`（認証不要・`Cache-Control: public, max-age=300`・`X-Content-Type-Options: nosniff`・`ETag`）

### 2.2 PII ゼロ改ざん検知監査ログ（`protocol/municipal-audit.ts`, `scripts/municipal-audit-export.mjs`）
- 申請データの「値」を一切含まず、操作種別・対象 `entry_id`・変更項目ID一覧・ステータス遷移・VC ID/失効理由・イベント署名ダイジェスト・LGWAN照合件数サマリーのみを記録。
- 各レコードを SHA-256 ハッシュチェーン（`prev_hash → entry_hash`）で連結し、チェーン先頭サマリーを `COSE_Sign1` で署名。
- 1文字の改ざん・レコード削除・並べ替え・署名差し替えを `verifyMunicipalAuditChain()` が Fail-Closed で検知。
- `formatMunicipalAuditNdjson()` により SIEM 取り込み用 NDJSON と独立監査人向け検証 CLI（`--verify`）を提供。

### 2.3 JPKI / マイナンバーカード（OID4VP）紐づけブリッジ（`protocol/jpki-intake-bridge.ts`）
- `createProcedureOid4vpRequest()`: コンパイル済み `.procedure.md` の `identity_verification` 定義から最小限の DCQL クエリ・ワンタイム `bound_nonce`・法令根拠（`StatutoryBasis`）付きセッションを生成。個人番号クレームが含まれる場合は番号法根拠欠落を Fail-Closed で拒否。
- `bindVerifiedIdentityToRosterEntry()`: `send-identity-match`（Rust）による照合結果に基づき：
  - `exact`: 署名付き `entry.updated` を発行し `trust_level: 'vc_attested'` + `vc_attested_fields` を更新。
  - `hitl_review_required`（異体字 `髙橋↔高橋`・和暦・旧姓・住所揺れ等）: 職員確認理由（`staffOverrideReason`）がなければ `requiresStaffApproval: true` を返し自動昇格を禁止。
  - `mismatch`: イベントを発行せず拒否。

### 2.4 ガバメントクラウド / 庁内DMZ 配備キット（`deploy/govcloud/`）
- `municipal-compose.yml`: `read_only: true`・`cap_drop: [ALL]`・`no-new-privileges:true` の堅牢化構成で `nginx-pqc`（TLS 1.3 + `X25519MLKEM768`）＋ `send-relay` を起動。
- `env.municipal.example`: `ALLOWED_RECIPIENT_BUCKETS`・`CRYPTO_PROFILE=pqc-preferred`・`TRUSTED_ISSUER_JWKS`・`ACCESS_LOG_ENC_KEY`・任意 S3/GovCloud 連携を網羅。
- `README.md`: 三層分離トポロジ・プロキシ/WAF設定要件・Status List運用・監査ログ検証・本番チェックリスト。

---

## 3. 検証構成

- Node E2E: `test/municipal-production-step3.test.mjs`
  - Step 3.1: 罹災証明 VC 一次発行（`半壊`）→ Status List JWT 公開 → 選択的開示提示 OK → 再調査差し替え（`大規模半壊`）→ Status List 再公開 → **旧VC提示が拒否され新VC提示のみ通ること**＋署名改ざん拒否。
  - Step 3.2: 監査チェーン生成・検証・JSON/NDJSON に市民 PII 非含有・改ざん/削除検知・`.sroster.cose` からの CLI 出力＆`--verify` 実行。
  - Step 3.3: `createProcedureOid4vpRequest` による最小 DCQL/法令根拠チェック＋実バイナリ `send-client match-identity` での完全一致自動昇格／異体字 HITL 停止＆職員承認後昇格／不一致拒否。
- Rust 統合テスト: `crates/send-relay-bin/src/router/tests.rs::status_list_publish_and_public_fetch_flow`
