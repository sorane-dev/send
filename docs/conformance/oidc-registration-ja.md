# OIDC エイリアス登録・AuthZEN 認可・OIDF RP 適合性仕様

> English source: [`docs/conformance/oidc-registration.md`](oidc-registration.md)

Send PWA Wallet は、TypeScript リレーをコンフィデンシャル OIDC Relying Party（RP）として利用する。
公開エイリアスを登録する前に Send アイデンティティを公開しておくと、同一オリジンのリレーに OIDC 登録が設定されている場合、Wallet に **Verify and publish** が表示される。エイリアス欄が空の場合はプロバイダー既定のエイリアス（Google は検証済みメールアドレス、汎用 OIDC は `issuer` と `sub`）が使用される。プロバイダーから戻った後に同一 Send Vault を解錠すると公開エイリアスが確定し、送信者は **New chat** にフルエイリアスを入力して受信者 Manifest を解決・検証できる。

## 1. リレー設定

S256 PKCE 付き認可コードフローに対応する OpenID Provider へコンフィデンシャルクライアントを登録し、コールバック URL を厳密に `https://<send-host>/api/delivery/v1/oauth/oidc/callback` に設定する。

環境変数 `DELIVERY_OIDC_REGISTRATION` に以下のような JSON を設定する：

```json
{
  "provider": "google",
  "issuer": "https://accounts.google.com",
  "client_id": "CLIENT_ID",
  "redirect_uri": "https://send.example/api/delivery/v1/oauth/oidc/callback"
}
```

- 既定の `client_secret_basic` ではクライアントシークレットを `DELIVERY_OIDC_CLIENT_SECRET` に設定する。
- リレー専用の `DELIVERY_OIDC_COOKIE_KEY`（32 バイト乱数の Base64url）をシークレットとして設定し、同一リレーの全インスタンスで共有する（鍵ローテーション時は進行中の登録トランザクションが失効する）。
- ID Token 署名は既定で RS256。プロバイダーと ES256 で合意している場合は `"id_token_alg": "ES256"` を指定する。
- プロバイダーが [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) を宣言している場合、Send は正常応答・認可キャンセル等のエラー応答の双方で `iss` パラメーターを必須検証する。
- **Mikaki（`private_key_jwt`）構成**: ES256 公開 JWK（`kid` 付き）を登録し、`"provider": "oidc"`、`"token_endpoint_auth_method": "private_key_jwt"`、`"id_token_alg": "ES256"`、`"scope": "openid"`、秘密鍵を `DELIVERY_OIDC_CLIENT_SIGNING_JWK` へ設定する。Send はトークン要求ごとに新規クライアントアサーション（`aud` = 発見済みトークンエンドポイント）を署名する。

### 法人・Workspace 組織エイリアスの所有者制御
OIDC ベースの法人・Workspace 組織エイリアス更新には、`DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS` により正規化エイリアス → 信頼済み Issuer → 認可済み `sub` の明示的マッピングが必要であり、組織クレーム自体もエイリアスと一致していなければならない。

```json
{
  "google:hd:example.jp": {
    "https://accounts.google.com": ["AUTHORIZED_SUBJECT"]
  },
  "corp:jp:8000012010038": {
    "https://idp.example.jp": ["AUTHORIZED_SUBJECT"]
  }
}
```

g-BizID の法人窓口では、TS と Rust の両リレーで種別と公開権限を照合する。
`prime` は法人または部署、`member` は部署に限って登録できる。`entry` は登録できない。
`gbizid_account_type` と `account_type` のどちらにも既知の値がない場合や、両方があり内容が矛盾する場合は拒否する。
ローカルの法人所有者指定は部署にも適用する。AuthZEN の対象に指定した窓口は、判定不能時もローカルの許可に切り替えない。
Rust では `/accounts/bind-oidc` の法人窓口が対象で、設定の形式が不正な場合は起動を中止する。

TS リレーはアカウントライフサイクル連携（SSF 等）のため検証済み `sub` を内部保持するが、公開解決レスポンスには出力しない。

## 2. AuthZEN 1.0 PDP への組織エイリアス認可委譲

外部の [AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0-final.html) Policy Decision Point（PDP）へ認可判定を委譲する場合、`DELIVERY_OIDC_ALIAS_AUTHZEN` および Bearer トークン `DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN` を設定する。

```json
{
  "endpoint": "https://idp.example.jp/access/v1/evaluation",
  "issuer": "https://idp.example.jp",
  "aliases": ["corp:jp:8000012010038"]
}
```

- Send は署名済み OIDC ID と組織クレーム一致を検証した後、`subject`（`oidc-user`、`sub`、`properties.issuer`）、`action`（`publish`）、`resource`（`send-organization-alias` = 正規化エイリアス）で PDP へ問い合わせる。
- 判定拒否・不正レスポンス・PDP 到達不能のいずれでも新規バインド／更新をフェイルクローズで拒否する。既存エントリは [Shared Signals](shared-signals-ja.md) または管理者 API で停止可能。
- OIDF AuthZEN Basic PDP プランでは、monban `6bdf2d63` / `114f32cf` に対して **41 PASSED**（失敗ゼロ）を確認済み。

## 3. OIDF RP 適合性テストの実行と実績

GitHub Actions ワークフロー **OIDC RP conformance** は、`deploy/oidc-registration/compose.oidf.yml` のピン留めされた OIDF Suite 5.3.5（`246b2c1`）を用いて Basic / Configuration / Core RP（`private_key_jwt`、RS256・ES256 ID Token）の各プランを自動実行する。

```sh
npm run build
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs --profile config
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs --profile private-key-jwt
NODE_EXTRA_CA_CERTS=/path/to/suite-ca.pem node deploy/oidc-registration/test-oidf-local.mjs --profile private-key-jwt --id-token-alg ES256
```

- **Basic RP プラン**: 13 `PASSED`、1 `SKIPPED`（Send が署名必須のため unsigned ID Token モジュールをスキップ）。
- **Configuration RP プラン**: 5 `PASSED`、1 `SKIPPED`（Discovery・Issuer 不一致拒否・JWKS 取得・署名鍵ローテーション両ケース）。
- **Core RP（`private_key_jwt`）**: RS256 で **19 `PASSED`**、ES256 で **9 `PASSED`**。
- Mikaki Worker（`3b47fd40`）および monban + Chromium + Workerd 環境での実ブラウザー E2E 検証も完了済み。
