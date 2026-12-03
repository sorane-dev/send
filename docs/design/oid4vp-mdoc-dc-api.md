# OpenID4VP / mdoc (ISO 18013-5 / 18013-7) × W3C Digital Credentials API 連携仕様

本文書は、Sorane Send の E2EE 封筒（`oid4vp.request` / `oid4vp.response`）上で ISO/IEC 18013-5 mdoc（mDL / EU PID 等）および W3C Digital Credentials API（OpenID4VP 1.0）を扱うための暗号検証・SDK ブリッジ・外部ウォレット（Multipaz Wallet 等）との相互運用設計を定義する。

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
| **Relay** (`worker/`, `crates/send-relay-bin`) | — | 実装済み（SD-JWT Push ゲート） | `oid4vp.request` / `oid4vp.response` は E2EE 封筒内部のためリレーは素通り。TS（`worker/vc-verifier.ts`）および Rust（`crates/send-relay-bin/src/router.rs`）双方で `submission_policy.require_oid4vp` に対する SD-JWT / JWT-VC（`kb+jwt` ホルダー鍵結合・nonce・`aud`・`iss` JWKS）検証を実装済み（`mdoc` はクライアント/MCP 側で検証） |

## 4. 検証不変条件と Multipaz Wallet（Android）相互運用テスト手順

1. **Detached Payload 強制と `alg == -7` 検証**:
   - ISO 18013-5 `DeviceSigned.deviceAuth.deviceSignature` の `COSE_Sign1` は、必ず `payload`（要素 `[2]`）が CBOR `null`（detached）であり、保護ヘッダの `alg == -7`（ES256）であることを TS / Rust / Go 全 3 言語で強制検証し、`SessionTranscript` に束縛された `DeviceAuthenticationBytes` のみを受理する。
2. **JAR（`signed_request_jwt`）と `origin` / `client_id` の一致**:
   - `openid4vp-v1-signed` では `signed_request_jwt` の署名検証と内包 `dcql_query` の一致検証を行う。
   - Android の `CredentialManager` は、呼び出し元 Send アプリの署名証明書から導出した `android:apk-key-hash:<base64url(sha256)>` を `origin` として Wallet に渡す。
   - `openid4vp-v1-unsigned` で検証する場合、Verifier 側の `expected_origin` および `client_id` を Holder 側 Send アプリの `android:apk-key-hash:...`（サンプルアプリの Identity タブで確認可能）に一致させる必要がある。
3. **テスト手順（Android 実機）**:
   1. 実機に Multipaz Wallet APK と `cargo ndk` でネイティブライブラリを同梱した Sorane Send App をインストールし、Multipaz Wallet にテスト用 mDL / EU PID をプロビジョニングする。
   2. Send App の **Identity** タブに Multipaz のテスト IACA ルート証明書（PEM）を保存し、`Publish Manifest` を実行する。
   3. **Send** タブの **OID4VP Credential Request** から `Self`（または相手端末）宛てに `Send OID4VP Request` を送信する。
   4. **Inbox** タブで `oid4vp.request` の **Present Credential** を押し、Multipaz Wallet で提示を承認する。
   5. 返却された `oid4vp.response` に対して **Verify mdoc** を実行し、PKIX・`SessionTranscript`・`DeviceAuth` 検証結果と抽出クレームを確認する。
