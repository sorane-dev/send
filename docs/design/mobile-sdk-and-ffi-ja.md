# モバイル SDK（iOS SendKit / Android SendApp）＆ UniFFI 暗号ブリッジ設計書

本文書は、soraneSend のネイティブモバイル実装（[`sdk/ios/SendKit`](../../sdk/ios/SendKit)、[`sdk/android`](../../sdk/android)）および Rust 共有暗号コア（[`crates/send-crypto-ffi`](../../crates/send-crypto-ffi)）のアーキテクチャ、鍵保管境界、FFI 契約、およびプラットフォーム固有機能の設計を定義する。

## 1. 全体アーキテクチャ

```mermaid
flowchart TB
  subgraph iOS["iOS (Swift / SendKit)"]
    IApp["SendApp (SwiftUI)"]
    IKit["SendKit\nSendClient / IdentityStore / SocialGraph\nTofuVault / X5ChainVerifier / PhysicalCardReader"]
    IFFI["send_crypto_ffi.swift\n(UniFFI Generated + XCFramework)"]
  end

  subgraph Android["Android (Kotlin / send-core + send-android)"]
    AApp["SendApp (Compose)"]
    AAnd["send-android\nAndroidIdentityStore / DigitalCredentialPresenter\nPhysicalCardReader / PasskeyPortraitStore / PortraitVaultCipher"]
    ACore["send-core\nSendClient / SendIdentity / SocialGraph\nTofuVault / X5ChainVerifier / SsrfGuard"]
    AFFI["send_crypto_ffi.kt\n(UniFFI Generated + JNI .so)"]
  end

  subgraph Rust["Rust 共有暗号・プロトコルコア"]
    FFI["crates/send-crypto-ffi\n(lib.rs + passport.rs)"]
    Crypto["crates/send-crypto\nCOSE / X-Wing / ML-KEM-1024 / ML-DSA / mdoc / Agility"]
    Types["crates/send-types\nEndpointManifest / DidJwk / SocialGraph"]
  end

  IApp --> IKit --> IFFI --> FFI
  AApp --> AAnd --> ACore --> AFFI --> FFI
  FFI --> Crypto
  FFI --> Types
```

### 設計原則
1. **暗号プリミティブの単一実装ソース（Single Source of Truth）**: COSE Sign-then-Encrypt、X-Wing / ML-KEM-1024 KEM、ML-DSA / ES256 署名、ISO 18013-5 mdoc / OID4VP 検証、および ICAO 9303 パスポート読み取り暗号（PACE/BAC/Passive Auth）をすべて Rust（`send-crypto` / `send-crypto-ffi`）に集約し、Swift / Kotlin 側での暗号再実装による脆弱性やプロトコル乖離を排除する。
2. **OS ハードウェア鍵保管の分離**: 秘密鍵・TOFU ピン・顔写真 Vault の永続化は OS ネイティブ層（iOS Keychain / Secure Enclave、Android Keystore / EncryptedSharedPreferences / Passkey）に委譲し、FFI 境界には必要最小限の操作のみを通す。
3. **SSRF・証明書検証の多層防御**: `SsrfGuard`（プライベート IP・ループバック・非 HTTPS 遮断）と `X5ChainVerifier`（IACA ルート証明書に対する PKIX 検証）を iOS / Android の双方で同一不変条件として実装する。

## 2. UniFFI 境界（`crates/send-crypto-ffi`）

[`crates/send-crypto-ffi/src/lib.rs`](../../crates/send-crypto-ffi/src/lib.rs) および [`passport.rs`](../../crates/send-crypto-ffi/src/passport.rs) は `uniffi` により Swift（XCFramework）および Kotlin（JNI `libsend_crypto_ffi.so`）向けバインディングを自動生成する。

| 機能カテゴリ | 主な `#[uniffi::export]` API | 役割 |
| :--- | :--- | :--- |
| **アイデンティティ管理** | `generate_identity_json`, `inspect_identity`, `key_hash_from_did_str` | 署名鍵・X-Wing 暗号化鍵の生成と `did:jwk` / `key_hash` 導出 |
| **チャレンジ認証 & COSE_Sign1** | `sign_challenge`, `prepare_cose_sign1_tbs`, `assemble_cose_sign1` | リレー認証チャレンジ署名、OS 鍵管理（Secure Enclave 等）と連携する外部署名フロー |
| **Manifest 署名・検証** | `build_and_sign_manifest`, `verify_manifest` | `EndpointManifest` の正規化・署名・有効期限/改ざん検証 |
| **E2EE 封筒封緘・開封** | `seal_envelope`, `open_envelope`, `open_envelope_with_manifest` | COSE Sign-then-Encrypt 封緘・復号・送信者検証・`pqc_encryption_required` 強制 |
| **OID4VP / mdoc / PKIX** | `verify_x5chain_p256_jwk`, `verify_oid4vp_request_jwt`, OID4VP Verifier セッション検証関数群 | IACA ルートに対する `x5chain` 検証、JAR 検証、`SessionTranscript` / `DeviceAuth` 検証 |
| **物理カード / パスポート** | `passport.rs` の ICAO 9303 関連エクスポート | NFC 経由でのパスポート（eMRTD）読み取りおよび Passive Authentication |

## 3. Android SDK 構成（`sdk/android`）

Android は純粋な JVM/Kotlin テストが可能な `send-core` と、Android Framework 依存を持つ `send-android`、サンプルアプリの `app` の 3 モジュール構成をとる。

- **`send-core`** (`sdk/android/send-core`):
  - `SendClient.kt` / `SendIdentity.kt` / `Models.kt`: リレー HTTP 通信、封筒送受信、Manifest 公開。
  - `SocialGraph.kt` / `TofuVault.kt`: 5 状態 Join-Semilattice 連絡先同期と TOFU 鍵ピン留め。
  - `AgentDelegationBridge.kt`: Profile E エージェント委任の作成・検証ブリッジ。
  - `Oid4vpModels.kt` / `X5ChainVerifier.kt` / `SsrfGuard.kt`: OID4VP ペイロード、PKIX 検証、SSRF 防御。
- **`send-android`** (`sdk/android/send-android`):
  - `AndroidIdentityStore.kt`: Android Keystore 保護下のアイデンティティ永続化。
  - `DigitalCredentialPresenter.kt`: `androidx.credentials.GetDigitalCredentialOption` 経由での OS Credential Manager（Multipaz Wallet 等）呼び出し。
  - `PhysicalCardReader.kt` / `PassportCard.kt` / `PhysicalCardImportPolicy.kt`: NFC 物理カード読み取りとインポートポリシー制御。
  - `PasskeyPortraitStore.kt` / `PortraitVaultCipher.kt`: 顔写真等の機密属性をローカル暗号化保管する Vault 暗号器。

## 4. iOS SDK 構成（`sdk/ios/SendKit`）

- **Swift Package (`SendKit`)**:
  - `SendClient.swift` / `IdentityStore.swift` / `Models.swift`: Keychain 連携およびリレー通信。
  - `SocialGraph.swift` / `TofuVault.swift` / `AgentDelegationBridge.swift` / `SsrfGuard.swift`: Android `send-core` と同一プロトコル意味論の Swift 実装。
  - `DigitalCredentialPresenter.swift` / `Oid4vpModels.swift` / `X5ChainVerifier.swift`: OID4VP / mdoc 提示・検証（`IdentityDocumentServices` Entitlement 未承認環境では明示的に `unsupportedPlatform` を返す）。
  - `PhysicalCardReader.swift` / `PassportCard.swift` / `PhysicalCardVaultStore.swift` / `PortraitVaultCipher.swift`: CoreNFC 物理カード読み取りおよびローカル暗号 Vault。
  - `Generated/`: UniFFI が生成した `send_crypto_ffi.swift`、`send_crypto_ffiFFI.h`、`send_crypto_ffiFFI.modulemap`。

## 5. CI ビルド・検証

- **Android CI** (`Build SendApp APK & Test send-core`): `cargo ndk` による JNI ネイティブビルド、`send-core` / `send-android` 単体テスト、および `SendApp` APK ビルドを PR ごとに検証。
- **iOS CI** (`Build XCFramework & Test SendKit`): macOS ランナー上で Rust ターゲット向け XCFramework ビルドおよび `SendKit` Swift テストを PR ごとに検証。
