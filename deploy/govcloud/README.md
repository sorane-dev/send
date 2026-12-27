# 自治体本番配備・運用手順書（ガバメントクラウド / 庁内DMZ）

本手順書は、**soraneSend** を自治体電子申請（避難所BCP・罹災証明書交付申請等）の本番環境としてガバメントクラウドまたは庁内 DMZ に配備し、LGWAN 閉域網と安全に連携するためのリファレンス構成です。

---

## 1. ネットワーク分離構成（三層分離・α/βモデル準拠）

| ゾーン | 配置コンポーネント | 保持データ | 外部通信 |
|---|---|---|---|
| **インターネット / DMZ** | `nginx-pqc` (TLS 1.3 + `X25519MLKEM768`) + `send-relay` (Rust) | **暗号文のみ**（COSE封筒・AES-256-GCM Blob・署名済みフォーム・Status List） | HTTPS (443) のみ公開 |
| **庁内プロキシ / ファイアウォール** | 既存プロキシ・WAF・送信元制限 | なし（中継のみ） | `ALLOWED_RECIPIENT_BUCKETS` で宛先制限 |
| **LGWAN 閉域網（完全オフライン可）** | 自治体審査PWA・`risai-reconcile.mjs`・`municipal-audit-export.mjs`・`send-client` | 復号済み申請データ・住基台帳CSV・審査秘密鍵・HSM/YubiKey | **インターネット遮断**（`.sroster.cose` 媒体交換または片方向中継） |

> **重要**: DMZ 側の `send-relay` には復号鍵・住基台帳・個人情報を一切置きません。万一 DMZ サーバーが侵害されても、過去・現在の申請内容および被害状況写真の平文は漏えいしません。

---

## 2. 配備手順（Docker Compose）

```bash
# 1. 静的PWA（/app/, /spot/）をビルド
cd /path/to/send
npm run build && npm run build:site

# 2. 環境変数ファイルを作成・権限設定
cd deploy/govcloud
cp env.municipal.example .env.municipal
chmod 600 .env.municipal
# .env.municipal 内の ADMIN_AUTH_TOKEN / ACCESS_LOG_ENC_KEY / ALLOWED_RECIPIENT_BUCKETS 等を設定

# 3. TLS 証明書パスを確認して起動（OpenSSL 3.5+ で X25519MLKEM768 対応）
# ※ docker network 内でプロキシする場合は nginx-pqc-tls.conf の proxy_pass を
#    http://send-relay:8080 に変更してください。
docker compose -f municipal-compose.yml --env-file .env.municipal up -d

# 4. ヘルスチェック確認
curl -fsS https://send.example.lg.jp/healthz
```

### 庁内プロキシ / WAF 設定時の注意点
1. **ML-DSA-87 / COSE 認証ヘッダサイズ**: `did:jwk` や COSE 認証ヘッダが大きくなるため、リバースプロキシ・WAF のヘッダ上限を **32KB 以上**（`large_client_header_buffers 8 32k`）に設定してください。
2. **大容量被害写真（Blob Claim Check）**: `client_max_body_size 128m` 以上および `proxy_request_buffering off` を維持してください。
3. **SSE リアルタイム受信**: `/api/delivery/v1/inbox/stream` は長時間接続（`proxy_read_timeout 3600s`）を許可してください。
4. **公開 Status List キャッシュ**: `GET /api/delivery/v1/status-lists/{owner_bucket}/{list_id}` は `Cache-Control: public, max-age=300` と `ETag` を返すため、CDN/プロキシキャッシュが有効です。

---

## 3. Token Status List（失効リスト）の運用

罹災証明 VC の再調査差し替え（`半壊` → `大規模半壊`）や取り消し発生時は、LGWAN 側で `buildRosterStatusListJwt()` により新しい `application/statuslist+jwt` を署名し、所有者ルート鍵認証で DMZ リレーへ公開します。

```text
PUT /api/delivery/v1/status-lists/{owner_bucket}/{list_id}
Content-Type: application/statuslist+jwt
```

- 検証者（金融機関・支援金窓口等）は認証不要で `GET /api/delivery/v1/status-lists/{owner_bucket}/{list_id}` を取得し、発行体の署名・有効期限・失効ビットをオフライン検証できます。
- 失効リストには **ビット配列のみ** が含まれ、市民氏名・住所・証明書番号等の個人情報は一切含まれません。

---

## 4. PII ゼロ改ざん検知監査ログのエクスポートと独立監査

日次・週次で `.sroster.cose` 暗号化名簿バンドルと LGWAN 照合サマリーから、個人情報を含まないハッシュチェーン監査ログ（COSE_Sign1 署名付き）を出力します。

```bash
# エクスポート（JSON + SIEM向け NDJSON）
node scripts/municipal-audit-export.mjs \
  --bundle /secure/roster.sroster.cose \
  --roster-id rst_risai-shomei-field-v2 \
  --roster-title "罹災証明書 交付申請（2026年）" \
  --sign-key /secure/audit-signing-key.json \
  --enc-key /secure/roster-enc-private-jwk.json \
  --recipient-did "did:jwk:..." \
  --reconcile-report /secure/reconcile-report.json \
  --out-json /audit/risai-audit-2026-01.json \
  --out-ndjson /audit/risai-audit-2026-01.ndjson

# 独立監査人による検証（秘密鍵不要・公開鍵 DID のみで全チェーンと署名を検証）
node scripts/municipal-audit-export.mjs \
  --verify /audit/risai-audit-2026-01.json \
  --signer-did "did:jwk:..."
```

---

## 5. 本番稼働前セキュリティチェックリスト

- [ ] `ADMIN_AUTH_TOKEN`・`MAINTENANCE_AUTH_TOKEN`・`ACCESS_LOG_ENC_KEY` をすべて乱数生成済み
- [ ] `ALLOWED_RECIPIENT_BUCKETS` に自自治体の公式手続きバケットのみを設定済み
- [ ] `CRYPTO_PROFILE=pqc-preferred`（または `pqc-required`）が有効で `npm run bom:check` がパス
- [ ] 救護班鍵（`medical_officer`）・調査担当鍵（`damage_inspector`）・災害対策本部エスクロー鍵（`hq_escrow`）が物理的に分離保管されている
- [ ] `GET /api/delivery/v1/status-lists/{owner}/{id}` の失効反映テスト（再調査差し替え後に旧VCが拒否されること）が完了
- [ ] `municipal-audit-export.mjs --verify` で監査ログの改ざん検知・PII非含有を確認済み
- [ ] 15分避難所訓練（`deploy/shelter-box/README.md`）およびオフライン住基照合（`scripts/risai-reconcile.mjs`）のリハーサルを完了
