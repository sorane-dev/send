# Government Cloud / On-Premise Proxy PQC TLS Deployment Guide (`CA-DES-06`, `CA-COM-02`)

本ガイドは、官公庁ネットワーク（プロキシ / WAF / TLS インスペクション装置）およびガバメントクラウド上の Nginx / コンテナ構成で、`soraneSend` の PQC ハイブリッド TLS・ML-DSA-65/87 署名ペイロード・大容量チャンク転送を疎通させるための推奨構成と経路診断手順を定義する。

## 1. TLS 終端・リバースプロキシ要件

1. **TLS 1.3 限定・ハイブリッド鍵交換**:
   - `ssl_protocols TLSv1.3;` を必須とし、TLS 1.2 以下を禁止する（`CA-COM-01`）。
   - OpenSSL 3.5+ / BoringSSL 環境で `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` を優先設定する（`CA-COM-02`）。
2. **PQC ヘッダー・ボディサイズの許容（`CA-DES-05`）**:
   - `ML-DSA-65` / `ML-DSA-87` の `did:jwk`（最大 ~4.7 KB）や `COSE_Sign1` を扱うため、上流プロキシおよび WAF で `large_client_header_buffers 8 32k;` および `client_max_body_size 128m;` 以上を許可する。
   - HTTP/2・WAF のヘッダー長制限を回避するため、大容量署名クライアントは `POST /api/delivery/v1/auth/session`（短命 Bearer トークン交換）へ自動切替する。
3. **S3 Presign / DELETE パススルー**:
   - `PUT /api/delivery/v1/blobs/{blob_id}` および未受領取消・受領後削除のための `DELETE /api/delivery/v1/blobs/{blob_id}` を WAF / ロードバランサでブロックしないこと。
4. **暗号プロファイル適用（無改修ポリシー切替）**:
   - [`docs/schemas/crypto-profile-gov-pqc-2027.json`](../schemas/crypto-profile-gov-pqc-2027.json) または環境変数 `DELIVERY_AGILITY_POLICY` を適用し、再ビルドなしで厳格 PQC ポリシーへ切替可能にする。

設定テンプレートは [`deploy/govcloud/nginx-pqc-tls.conf`](../../deploy/govcloud/nginx-pqc-tls.conf) を参照。

## 2. 経路診断 CLI (`send-client doctor`)

実ネットワーク経路（プロキシ / WAF / TLS インスペクション装置越し）での事前確認として以下を実行する：

```bash
cargo run --manifest-path Cargo.toml -p send-client -- doctor https://send.example.go.jp/api/delivery/v1
```

検査項目：
- `healthz`: 基本疎通・HTTP 応答確認
- `receipt_issuer`: リレー受領証発行鍵（DID / アルゴリズム）確認
- `pqc_ml_dsa_session_auth`: `ML-DSA-65` COSE チャレンジによる `POST /auth/session` ボディ署名交換確認
- `pqc_manifest_roundtrip`: `ML-DSA-65` + `X-Wing` Manifest の `PUT`/`GET` 往復確認
- `blob_put_get_delete`: 暗号化 Blob の `PUT` / `GET` / `DELETE` メソッド疎通確認
