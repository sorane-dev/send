# Shared Signals Framework（SSF 1.0 / CAEP / RISC）プッシュ受信仕様・適合性記録

> English source: [`docs/conformance/shared-signals.md`](shared-signals.md)

Send Worker、Node および Rust リレーは、署名付き [SSF 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) イベントを [RFC 8935 プッシュ配信](https://www.rfc-editor.org/rfc/rfc8935.html) 経由で受信できる。
環境変数 `DELIVERY_SSF_RECEIVER` に HTTPS `issuer`、ストリーム `audience`、および発行者の公開 `jwks` を設定し、Transmitter の鍵ローテーションに合わせてピン留め鍵を更新する。

Transmitter 側でプッシュストリームを作成し、配信先に Send リレーの `/api/delivery/v1/ssf/push` を指定する。monban と連携する場合は、Send が把握するペアワイズ `sub` と一致させるため OIDC 登録と同一クライアントを使用する。[RISC プロファイル](https://openid.net/specs/openid-risc-1_0-final.html) の `account-disabled` および `account-enabled` を購読する。受信器は `issuer`・`audience`・SET タイプ・署名・`iss_sub` サブジェクトを検証し、より新しいイベントを採用する（同一秒の場合は `account-disabled` が優先）。

## 1. プッシュストリーム管理 CLI

Transmitter 管理 API の認証は、静的 Bearer トークン（`SSF_MANAGEMENT_TOKEN`）または OAuth Client Credentials（`SSF_TOKEN_ENDPOINT` + `SSF_CLIENT_ID` + `SSF_CLIENT_SECRET`、`ssf.read` / `ssf.manage` スコープ）のいずれかを選択する。

```sh
npm run build
node deploy/shared-signals/manage-stream.mjs create \
  --issuer "$SSF_ISSUER" --audience "$SSF_AUDIENCE" --push "$SSF_PUSH_URL" \
  > send-ssf-receiver.json
```

生成された JSON（ピン留め公開鍵、`stream_id`、ランダム `verification_state` を含む）を `DELIVERY_SSF_RECEIVER` へ設定したうえで、疎通確認を実行する：

```sh
node deploy/shared-signals/manage-stream.mjs verify \
  --issuer "$SSF_ISSUER" --audience "$SSF_AUDIENCE" \
  --stream-id "$(jq -r .stream_id send-ssf-receiver.json)" \
  --state "$(jq -r .verification_state send-ssf-receiver.json)"
```

検証プッシュが HTTP 202 を返すことを確認する。`delete` コマンドは削除前にストリームの `issuer` を検証する。

## 2. アカウントライフサイクルへの影響範囲

- **`account-disabled`**: 対応する OIDC エイリアスを新規の公開解決から非表示にし、該当 `sub` による新規 OIDC 公開をブロックする。
- **`account-enabled`**: 他ポリシーによる停止がない限り、既存バインディングの公開可視性を復元する。
- **E2EE 鍵・既存会話への非干渉**: PWA はエイリアスによる新規チャット開始時に解決を再取得する一方、既存会話でピン留め済みの DID・暗号鍵・保管済み暗号文および Vault 鍵はそのまま維持される。また `CAEP session-revoked` イベントはエイリアス可視性を変更しない（Send の OIDC 登録は IdP 連動セッションを作成しないため）。

## 3. OIDF SSF Receiver CAEP Interop 適合性試験結果

```sh
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/shared-signals/test-oidf-local.mjs \
  /path/to/receiver-test.pem /path/to/receiver-test.key
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/shared-signals/test-oidf-local.mjs \
  /path/to/receiver-test.pem /path/to/receiver-test.key --auth dynamic
```

- **静的認可モード（Plan `eLRZzgIwIYXfU` / 再実行 `GNExGLKw0rwQp`）**: OIDF Suite 5.3.5（`246b2c1`）で **11 `PASSED`**（ストリーム作成/削除、検証 SET、不正 state/subject/issuer 拒否、不正 SET 拒否、キュー・重複配信、CAEP イベントを全通過）。
- **動的認可モード（Plan `Hptn8tVXBDhGP`、`client_secret_basic`）**: **12 `PASSED`**（20 秒失効トークンでの再取得・ストリーム削除を含む）。
- monban + Send Workerd の隔離環境でも、管理者画面からのアカウント無効化→エイリアス非表示→有効化→可視性復元の E2E フローを確認済み。
