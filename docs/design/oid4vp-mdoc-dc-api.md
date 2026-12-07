# OpenID4VP / mdoc (ISO 18013-5 / 18013-7) × W3C Digital Credentials API 連携仕様

本文書は、soraneSend の E2EE 封筒（`oid4vp.request` / `oid4vp.response`）上で ISO/IEC 18013-5 mdoc（mDL / EU PID 等）および W3C Digital Credentials API（OpenID4VP 1.0）を扱うための暗号検証・SDK ブリッジ・外部ウォレット（Multipaz Wallet 等）との相互運用設計を定義する。

## 1. 全体アーキテクチャ

1. **Verifier 側（セッション生成〜`oid4vp.request` 送信）**:
   - `Oid4vpVerifierSession::create`（[`crates/send-crypto/src/mdoc.rs`](../../crates/send-crypto/src/mdoc.rs)）により、使い捨てセッション（`session_id`, `expected_holder_did`, `expected_origin`, `client_id`, `bound_nonce`, `ephemeral_jwe_key`, `allowed_claims`, `expires_at`）を生成する。
   - `build_dcql_query` で最小開示 DCQL クエリを構築し、`Oid4vpRequestPayload` として COSE E2EE 封筒（`kind = "oid4vp.request"`）で Holder へ送信する。
2. **Holder 側（ポリシー検証〜OS Credential Manager 呼び出し）**:
   - `Oid4vpDcApiBridge.validateRequestPolicy` が DCQL クエリを事前検証する。
     - 空/ワイルドカードの `claims` を拒否（明示的 `[namespace, claim_name]` のみ許可）。
     - 個人番号（`individual_number` / `my_number` 等）を含む場合、**`openid4vp-v1-signed` かつ有効な `StatutoryBasis`（法令根拠）** がなければ OS ウォレット起動前に拒否する。
   - Android では [`DigitalCredentialPresenter`](../../sdk/android/send-android/src/main/kotlin/dev/sorane/send/android/DigitalCredentialPresenter.kt) が `androidx.credentials.GetDigitalCredentialOption` 経由で OS Credential Manager（Multipaz Wallet 等の対応ウォレット）を呼び出す。
   - 返却された `DigitalCredential.credentialJson` を `Oid4vpResponsePayload`（`kind = "oid4vp.response"`）として Verifier へ返送する。
3. **Verifier 側（JWE 復号・PKIX・DeviceAuth 検証）**:
   - レスポンスが JWE（`data.response`）で暗号化されている場合、`EphemeralP256JweKey::decrypt_jwe_compact`（`ECDH-ES` + `A128GCM` / `A256GCM`）で復号し、`vp_token[queryId]`（配列または文字列）から `DeviceResponse` CBOR を取り出す。
   - `extract_x5chain_from_device_response` で `issuerAuth` の `x5chain` を抽出し、[`X5ChainVerifier`](../../sdk/android/send-core/src/main/kotlin/dev/sorane/send/X5ChainVerifier.kt) / [`X5ChainVerifier.swift`](../../sdk/ios/SendKit/Sources/SendKit/X5ChainVerifier.swift) で信頼済み IACA ルート証明書に対して PKIX 検証し、Leaf DS 公開鍵（P-256 JWK）を確定する。
   - `Oid4vpVerifierSession::verify_and_consume_with_encryption` で以下を一括検証し、セッションを消費済み（リプレイ不可）にする：
     - `actual_sender_did == expected_holder_did`
     - `now_sec <= expires_at`
     - `OpenID4VPHandover` `SessionTranscript` に基づく `DeviceSigned.deviceAuth.deviceSignature`（および `MSO.deviceKeyInfo.deviceKey`）
     - `IssuerSigned.issuerAuth`（COSE_Sign1）および各 `IssuerSignedItem` の SHA-256 ダイジェスト一致
     - `MSO.validityInfo`（`validFrom` / `validUntil`）と要求外クレーム非開示（`allowed_claims`）

## 2. `OpenID4VPHandover` と `jwkThumbprint`（OpenID4VP 1.0 Appendix B.2.6.1）

`build_oid4vp_session_transcript` は以下の CBOR 構造を構築する：

```text
SessionTranscript = [
  null,
  null,
  [
    "OpenID4VPHandover",
    SHA256(CBOR([clientId, nonce, jwkThumbprint, origin]))
  ]
]
```

- **暗号化レスポンス（JWE: `data.response`）の場合**: `jwkThumbprint` にはリクエストに含めた `ephemeral_jwe_key.public_jwk` の RFC 7638 SHA-256 Thumbprint（Base64url）を設定する（`is_jwe_encrypted = true`）。
- **非暗号化レスポンス（平文 `data.vp_token`）の場合**: `jwkThumbprint` は `null` とする（`is_jwe_encrypted = false`）。

## 3. プラットフォーム別実装状況と制約

| プラットフォーム | Credential Manager / DC API | 検証・暗号（FFI） | 現状の制約・補足 |
| :--- | :--- | :--- | :--- |
| **Android** (`sdk/android`) | 実装済み (`GetDigitalCredentialOption`) | 実装済み (`send-crypto-ffi`) | サンプルアプリ (`sdk/android/app`) に Verifier 送信・IACA PEM 設定・検証 UI を実装済み |
| **iOS** (`sdk/ios`) | スタブ (`IosDigitalCredentialPresenter`) | 実装済み (`send-crypto-ffi`) | `IdentityDocumentServices` には Apple 審査の Entitlement が必要。未承認環境では `unsupportedPlatform` を返す（`openid4vp://` / `haip-vp://` フォールバック未実装）。macOS での XCFramework 再生成時に `verifyOid4vpVerifierSessionResponseWithEncryption` へ同期が必要 |
| **Web PWA** (`site/app`) | 未実装 | — | `navigator.credentials.get({ digital: ... })` および `oid4vp.*` ペイロード処理は未実装 |
| **Relay** (`worker/`, `crates/send-relay-bin`) | — | 実装済み（SD-JWT Push ゲート） | `oid4vp.request` / `oid4vp.response` は E2EE 封筒内部のためリレーは素通り。TS（`worker/vc-verifier.ts`）および Rust（`crates/send-relay-bin/src/router.rs`）双方で `submission_policy.require_oid4vp` に対する SD-JWT / JWT-VC（`kb+jwt` ホルダー鍵結合・nonce・`aud`・`iss` JWKS；TS では `ES256` に加え `ML-DSA-65` ホルダー鍵結合も対応、PR #103）検証を実装済み（`mdoc` はクライアント/MCP 側で検証） |

## 4. 検証不変条件と Multipaz Wallet（Android）相互運用テスト手順

1. **Detached Payload 強制・PKIX / mDOC / JWE ハードニング（PR #69, #71, #89, #94, #98）**:
   - ISO 18013-5 `DeviceSigned.deviceAuth.deviceSignature` の `COSE_Sign1` は、必ず `payload`（要素 `[2]`）が CBOR `null`（detached）であり、保護ヘッダの `alg == -7`（ES256）であることを TS / Rust / Go 全 3 言語で強制検証し、`SessionTranscript` に束縛された `DeviceAuthenticationBytes` のみを受理する。
   - X.509 PKIX 検証では `pathLenConstraint`、未知の critical extension 拒否、重複 OID・署名アルゴリズム・leaf key usage を TS / Rust で強制する。mDOC 検証では既定の有効期間タイムスタンプ検証、Status CWT の `exp` / `nbf` チェック、必須 JWE 暗号化（TS / Go パリティ）を適用する。
   - 埋め込み SD-JWT ホルダー鍵結合検証では `cnf.jwk`・`exp`/`nbf`・`alg`・`KB-JWT` を必須とし、MCP `send_verify_oid4vp_response` では監査済み封筒に紐づけるため開封済み `envelope_id` を必須とする（PR #95）。
2. **JAR（`signed_request_jwt`）と `origin` / `client_id` の一致（PR #71, #90, #103）**:
   - `openid4vp-v1-signed` では `signed_request_jwt` の署名検証（TS は `ES256` および `ML-DSA-65` 対応、未アンカーの自己署名 `header.jwk` は TS/Rust 双方で拒否）と内包 `dcql_query` の外側クエリとの一致検証を行う。`verify_oid4vp_request_jwt` は UniFFI 経由で Android / iOS にも公開され、Go SDK を含め同一ルールを強制する。
   - Android の `CredentialManager` は、呼び出し元 Send アプリの署名証明書から導出した `android:apk-key-hash:<base64url(sha256)>` を `origin` として Wallet に渡す。
   - `openid4vp-v1-unsigned` で検証する場合、Verifier 側の `expected_origin` および `client_id` を Holder 側 Send アプリの `android:apk-key-hash:...`（サンプルアプリの Identity タブで確認可能）に一致させる必要がある。
3. **テスト手順（Android 実機）**:
   1. 実機に Multipaz Wallet APK と `cargo ndk` でネイティブライブラリを同梱した soraneSend App をインストールし、Multipaz Wallet にテスト用 mDL / EU PID をプロビジョニングする。
   2. Send App の **Identity** タブに Multipaz のテスト IACA ルート証明書（PEM）を保存し、`Publish Manifest` を実行する。
   3. **Send** タブの **OID4VP Credential Request** から `Self`（または相手端末）宛てに `Send OID4VP Request` を送信する。
   4. **Inbox** タブで `oid4vp.request` の **Present Credential** を押し、Multipaz Wallet で提示を承認する。
   5. 返却された `oid4vp.response` に対して **Verify mdoc** を実行し、PKIX・`SessionTranscript`・`DeviceAuth` 検証結果と抽出クレームを確認する。

## 5. OID4VP 1.0 Final / HAIP 1.0 の HTTPS Verifier

mdoc の発行受領と、保管庫の同じ mdoc を提示する手順は [Send Wallet](../../deploy/oid4vci-wallet/README.md) を参照してください。

[`deploy/oid4vp-verifier/server.mjs`](../../deploy/oid4vp-verifier/server.mjs) は mDL ひとつの `family_name` を要求する単体の Node.js HTTPS サービスです。CA 発行の Reader 証明書を使った `x509_hash` 署名付き Request Object を GET/POST で配信し、`direct_post.jwt` で受け取った mdoc を既存の暗号検証器で検証します。IACA と失効リスト取得先は起動時の設定で指定します。

`OID4VP_CREDENTIAL_FORMAT=sd_jwt_vc` を指定すると、EU PID の SD-JWT VC で `family_name` を要求します。`OID4VP_SD_JWT_ISSUER_ROOTS` に発行者 CA の PEM ファイル、`OID4VP_SD_JWT_ISSUER_ORIGINS` に発行者の HTTPS オリジンを指定します。発行者署名の証明書チェーン、Holder の KB-JWT、DCQL の型と開示属性を検証します。`status_list` がある場合は、許可された取得先から JWT を受け取り、発行者署名と失効状態を確認します。

| 設定 | 内容 |
| --- | --- |
| `OID4VP_ORIGIN` | Wallet から到達できる公開 HTTPS オリジン |
| `OID4VP_TLS_KEY`, `OID4VP_TLS_CERT` | HTTPS サーバーの鍵と証明書チェーンの PEM ファイル |
| `OID4VP_SIGNING_KEY`, `OID4VP_SIGNING_CHAIN` | ES256 の Reader 鍵と、リーフを先頭にした信頼アンカーを含まない PEM チェーン |
| `OID4VP_IACA_ROOTS` | mdoc を発行する IACA の信頼アンカー PEM ファイル |
| `OID4VP_STATUS_ORIGINS` | 検証時に取得してよいステータス配信先の HTTPS オリジンをカンマ区切りで指定 |
| `OID4VP_STATUS_TLS_CA` | ローカル試験用のステータス配信 TLS CA PEM ファイル。通常はシステム既定の信頼設定を使用 |
| `OID4VP_ADMIN_TOKEN` | セッションを作成する呼び出し元の管理トークン |
| `BIND_HOST`, `PORT` | listen アドレス。既定値は `127.0.0.1:8793` |

```sh
npm ci
npm run build
node deploy/oid4vp-verifier/server.mjs
```

アプリ側で利用者を認証した後、管理トークンで `POST /sessions` を呼び、レスポンスの Secure Cookie を開始ブラウザーに渡します。応答の `authorization_request` で Wallet を起動し、認証済みの提示から返された `redirect_uri` に同じブラウザーで戻ります。戻り先で Cookie と一度限りの `response_code` を照合してから結果が確定します。結果画面は検証の成否のみを表示します。セッションはプロセスメモリに5分間保持するため、複数インスタンスから利用する場合は同一インスタンスへのルーティングまたは共有セッション実装が必要です。

### OIDF suite での再現

1. ローカルの OIDF suite で `oid4vp-1final-verifier-haip-test-plan` を作成し、`credential_format=iso_mdl`、`response_mode=direct_post.jwt` を選びます。Verifier の Reader CA を test plan の Request Object trust anchor に設定します。
2. Suite の `/mdoc-iaca-root.pem` を Verifier 側の `OID4VP_IACA_ROOTS` に設定し、suite の HTTPS オリジンを `OID4VP_STATUS_ORIGINS` に追加します。ローカル suite の TLS 証明書にはそのホスト名を含めます。
3. モジュールごとに新しい Verifier セッションを開始します。Suite が `WAITING` になったら、エクスポートされた `authorization_endpoint` に `authorization_request` を渡します。
4. 正常系では Wallet の戻り先を開始ブラウザーで開いて検証結果を表示し、スクリーンショットをアップロードします。拒否系では `response_uri` の HTTP 400 と suite のログを確認します。

まとめて再実行するには、ローカル suite 5.3.5 を `https://localhost.emobix.co.uk:8443` で起動し、以下を揃えます。

- 一時ディレクトリに suite 開発用 HTTPS 証明書を `suite.pem` として置きます。証明書の SAN には `localhost.emobix.co.uk` を含めます。
- Suite 付属の `scripts/generate-vp-test-cert.py --hostname host.docker.internal --output <dir>/reader.json --ca-output <dir>/ca.pem` で合成 Reader 鍵と CA を生成します。
- 同じディレクトリに Verifier の一時 HTTPS 証明書と鍵を `https.pem`、`https.key` として置きます。RSA の TLS 証明書を使い、SAN に `host.docker.internal` と `localhost` を含めます。Suite コンテナから `host.docker.internal:8793` へ到達できるようにします。
- Playwright のモジュールを指定して次のコマンドを実行します。Chrome が結果画面を撮影し、画像をローカル suite に添付します。`OIDF_EVIDENCE_DIR` を指定すると、プラン ID ごとのディレクトリにも画像と `results.json` を保存します。
- SD-JWT VC では同じ CA で署名した、`digitalSignature` 用の発行者証明書付き JWK を `issuer.json` に置きます。Suite の証明書生成スクリプトの `--server-output <dir>/issuer.json` で試験用の鍵を生成できます。実行時に `OIDF_VERIFIER_FORMAT=sd_jwt_vc` を指定します。

```sh
OIDF_EVIDENCE_DIR="$PWD/artifacts/oid4vp-verifier" \
  PLAYWRIGHT_MODULE=/path/to/playwright/index.mjs \
  node deploy/oid4vp-verifier/test-oidf-local.mjs /path/to/fixture-dir
```

2026-12-07 のローカル suite 5.3.5 (`246b2c1`、plan `c1Df5ErNQJIZW`) では7モジュールすべてが `FINISHED`。不正 transcript、失効ステータス、失効識別子の3件が `PASSED`、正常系4件はスクリーンショットを添付して `REVIEW`。FAILURE/WARNING は0件でした。使用した資格情報は suite の合成 mDL です。
