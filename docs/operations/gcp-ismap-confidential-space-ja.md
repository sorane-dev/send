# `soraneSend` Google Cloud ISMAP・国内リージョン・Confidential Space 配備プロファイル

- **準拠要件**: `SORANE-SEC-GL` `SEC-SYS-07`（Confidential Computing）・`SEC-SYS-12`（DS-310 / ISMAP / 国内固定）・`SEC-SYS-13`（WORM 監査ログ）
- **対応実装**: [`crates/send-relay-bin/src/tee_gcp.rs`](../../crates/send-relay-bin/src/tee_gcp.rs) / [`deploy/gcp/deploy-confidential-space.sh`](../../deploy/gcp/deploy-confidential-space.sh)
- **関連文書**: [WORM 監査ログ設計書（`sorane`）](../../../sorane/docs/security/governance/worm-audit-log-design.md) / [DS-310 評価（`sorane`）](../../../sorane/docs/security/governance/cloud-assessment-ds310.md)

---

## 1. 配備プロファイル比較（3 モード）

| 項目 | パブリックエッジ（Cloudflare） | 試験・低コスト国内ノード（Cloud Run） | **規制・ISMAP・高保証プロファイル（Confidential Space）** |
| --- | --- | --- | --- |
| スクリプト | `wrangler deploy` | [`deploy/gcp/deploy-cloud-run.sh`](../../deploy/gcp/deploy-cloud-run.sh) | [`deploy/gcp/deploy-confidential-space.sh`](../../deploy/gcp/deploy-confidential-space.sh) |
| リージョン | グローバルエッジ（平文非保持） | `asia-northeast1`（東京） | `asia-northeast1` / `asia-northeast2`（国内固定・強制） |
| 実行隔離 | V8 Isolate（E2EE 暗号文のみ） | gVisor / Cloud Run | **AMD SEV-SNP / Intel TDX（ハードウェア TEE）** |
| 署名鍵保護 | Workers Secret | Secret Manager | **Cloud KMS HSM ラップ + WIF アテステーション条件付き復号** |
| SSH / デバッグ面 | なし | なし | `confidential-space` 本番イメージのみ（`-debug` 禁止・SSH 無効） |
| 適用要件 | E2EE ゼロ知識リレー | 試験・PoC・非規制環境 | **公的調達 / ISMAP / `SEC-SYS-07` 本番平文処理** |

---

## 2. リモートアテステーション・鍵解放フロー（`tee_gcp.rs`）

```mermaid
sequenceDiagram
  participant Client as クライアント / 監査者
  participant Relay as send-relay-bin (TEE 内)
  participant Launcher as Confidential Space<br/>(teeserver.sock)
  participant STS as GCP STS (WIF)
  participant KMS as Cloud KMS (HSM)

  Relay->>Launcher: 1. OIDC Token 要求 (audience, report_data=SHA-256(issuer||nonce))
  Launcher-->>Relay: 2. ハードウェア計測値入り OIDC JWT
  Relay->>STS: 3. Token Exchange (swname, hwmodel, image_digest, dbgstat 検証)
  STS-->>Relay: 4. 短命アクセストークン (ZeroizedSecret)
  Relay->>KMS: 5. :decrypt (RELAY_SIGNING_KEY_CIPHERTEXT_B64)
  KMS-->>Relay: 6. 平文署名鍵 (メモリ内 ZeroizedSecret 限定)
  Client->>Relay: 7. GET /api/delivery/v1/attestation
  Relay-->>Client: 8. sorane.relay.attestation.v1 (quote_b64u, report_data_hex, image_digest)
```

WIF OIDC プロバイダは以下の 4 条件すべてを `attribute-condition` でピン留めする。
1. `assertion.swname == 'CONFIDENTIAL_SPACE'`
2. `assertion.hwmodel == 'GCP_AMD_SEV_SNP'`（または `'GCP_INTEL_TDX'`）
3. `assertion.submods.container.image_digest == '<sha256:...>'`
4. `assertion.dbgstat == 'disabled-since-boot'`

---

## 3. 環境変数一覧（`tee_gcp.rs` / `main.rs` 整合）

| 環境変数 | 値・制約 | 説明 |
| --- | --- | --- |
| `TEE_ATTESTATION_MODE` | `confidential-space` | `ConfidentialSpaceAttestationProvider` を有効化 |
| `TEE_PLATFORM` | `amd_sev_snp` / `intel_tdx` | ハードウェア TEE プラットフォーム指定 |
| `TEE_IMAGE_DIGEST` | `sha256:<64-hex>` | `@sha256:` ピン留めイメージのダイジェスト |
| `TEE_ATTESTATION_AUDIENCE` | 例: `https://send.sorane.dev/relay/attestation` | OIDC アテステーション JWT の `aud` |
| `TEE_ATTESTATION_SOCKET` | 既定: `/run/container_launcher/teeserver.sock` | Confidential Space Unix ドメインソケット |
| `TEE_KEY_PROVIDER` | `gcp-kms` | `GcpKmsTeeUnwrapConfig` を有効化 |
| `TEE_WIF_AUDIENCE` | `//iam.googleapis.com/projects/.../providers/...` | WIF OIDC プロバイダ完全リソース名 |
| `TEE_KMS_KEY_RESOURCE` | `projects/.../locations/.../keyRings/.../cryptoKeys/...` | Cloud KMS HSM 鍵リソース名 |
| `RELAY_SIGNING_KEY_CIPHERTEXT_B64` | Base64 暗号文 | Cloud KMS でラップした受領証署名鍵（平文 `RELAY_SIGNING_KEY_JWK` は **禁止**） |
| `TRUST_PROXY` | `true` | プロキシ配下のクライアント IP 判定 |
| `RATE_LIMIT_PER_MIN` | 既定: `120` | クライアント単位のレート制限 |

---

## 4. アテステーション検証手順

```bash
# 1. リレーからアテステーションレポートを取得
curl -fsS "https://<relay-endpoint>/api/delivery/v1/attestation" -o attestation.json

# 2. スキーマ・プラットフォーム・ダイジェスト・quote_b64u の基本確認
jq '{schema, platform, relay_issuer_did, nonce, report_data_hex, image_digest}' attestation.json

# 3. quote_b64u を Base64URL デコードして OIDC JWT ペイロードを確認
jq -r '.quote_b64u' attestation.json | tr '_-' '/+' | base64 -d 2>/dev/null \
  | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null \
  | jq '{swname, hwmodel, dbgstat, image_digest: .submods.container.image_digest, eat_nonce}'
```

確認必須項目:
- `schema == "sorane.relay.attestation.v1"`
- `swname == "CONFIDENTIAL_SPACE"`
- `dbgstat == "disabled-since-boot"`
- `submods.container.image_digest` が承認済みリリースビルドのダイジェストと一致
- `eat_nonce` に `report_data_hex`（`SHA-256(relay_issuer_did || nonce)`）が結合されていること

---

## 5. WORM 監査ログ連携・国内固定・出口戦略チェックリスト

- [ ] 配備リージョンが `asia-northeast1` または `asia-northeast2` であること（`deploy-confidential-space.sh` が強制）。
- [ ] `tee-container-log-redirect` の出力を別プロジェクトの GCS WORM バケット（`sorane-audit-worm`、1,095 日 Bucket Lock）へ `roles/storage.objectCreator` のみで転送していること。
- [ ] ログ出力に平文ペイロード・秘密鍵・生 IP・認証トークンが含まれないこと（`sorane.audit.event.v1` 準拠）。
- [ ] 署名鍵ローテまたは契約終了時は、Cloud KMS HSM 鍵バージョンの破棄（Crypto-Shredding）および WIF Pool 信頼関係・Compute インスタンスの削除を実施すること。
- [ ] 本スクリプトのドライラン検証: `deploy/gcp/deploy-confidential-space.sh --dry-run`。
