# SendKit (iOS / macOS Swift SDK)

Swift SDK for soraneSend eDelivery, powered by `URLSession` + `Keychain` on the Swift side and `crates/send-crypto-ffi` (Mozilla UniFFI) for X-Wing post-quantum KEM, COSE/CBOR, and chunked AES-256-GCM cryptography.

SendKit and the SwiftUI SendApp are part of the soraneSend cryptographic
agility working prototype. Evaluate them with synthetic documents and test
credentials. [Validation status](../../../README.md#validation-status)

## In-app guide

In SendApp, open **AI** between **トーク (Chats)** and **ウォレット (Wallet)**.
Use a sample question or enter Japanese text or common English keywords to
search the bundled help. The guide keeps questions and results in memory and
runs independently of the chat and Wallet data.

## File transfers

Use `SendClient.sendFile` for a file URL or `sendStream` for an `InputStream`
with a known byte length. `downloadBlob` stages a file and publishes it at the
destination after verifying all chunks and hashes. SendApp exposes attachment
sending, verified downloads, and S3 bucket management.

Use a Node or Cloudflare Worker relay for per-account bucket registration,
default selection, and disabling. [Storage specification](../../../docs/design/custom-s3-storage.md)

## Capabilities & Architecture

- **Core & Crypto FFI**: `SendClient` (`URLSession` + `Keychain` via `IdentityStore`), `TofuVault`, and `SsrfGuard` backed by `crates/send-crypto-ffi` (`SendCryptoFfi.xcframework`) for X-Wing, COSE/CBOR, and chunked AES-256-GCM.
- **Social Graph (`SocialGraph.swift`)**: 3-tier `did:jwk` model, `Invite` / `Knock` × 3-axis channel establishment (including multi-use invite Pairwise upgrade, `EndorsementAttestation`, and proxy channel `role: "principal"` binding), and `ContactVault` 5-state sync lattice + LWW mute.
- **Delegation & OID4VP**: Profile E delegation & HITL approval (`AgentDelegationBridge.swift`) and OID4VP / mdoc presentation & `x5chain` verification (`DigitalCredentialPresenter.swift`, `Oid4vpModels.swift`, `X5ChainVerifier.swift`).
- **Physical ID & Passkey Vault**: On-device NFC reader (`PhysicalCardReader.swift`, `PassportCard.swift`), hybrid My Number Card local-import policy (`PhysicalCardImportPolicy.swift` — driving licences and passports unrestricted; My Number Card restricted to users without カード代替電磁的記録 via automatic device/card checks + user attestation), and Passkey PRF-encrypted portrait/passport vault (`PortraitVaultCipher.swift`, `PhysicalCardVaultStore.swift`).

## Build XCFramework & Generate Swift Bindings (macOS + Xcode)

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
./sdk/ios/SendKit/scripts/build-xcframework.sh
```

This builds `SendCryptoFfi.xcframework` and generates `Sources/SendKit/Generated/send_crypto_ffi.swift` using `uniffi-bindgen`.

## Archive soraneSend for iOS and macOS

Install XcodeGen and build the XCFramework above. From the repository root,
generate the Xcode project and run either archive command:

```sh
xcodegen generate --spec sdk/ios/SendApp/project.yml
xcodebuild -project sdk/ios/SendApp/soraneSend.xcodeproj \
  -scheme soraneSend-iOS -destination 'generic/platform=iOS' \
  -archivePath target/soraneSend-iOS.xcarchive archive
xcodebuild -project sdk/ios/SendApp/soraneSend.xcodeproj \
  -scheme soraneSend-macOS -destination 'generic/platform=macOS' \
  -archivePath target/soraneSend-macOS.xcarchive archive
```

The two schemes use the App Store Connect record
[`6843213533`](https://appstoreconnect.apple.com/apps/6843213533/distribution),
bundle ID `dev.sorane.send`, and Apple team `B9XQU4JP48`. Both archive for ARM64,
matching the existing XCFramework. The default marketing version is `1.0`.
Set `CURRENT_PROJECT_VERSION` for each new upload and
`MARKETING_VERSION` when the App Store version changes.

For the signing stage, configure the Apple Developer account in Xcode and
use the distribution identity and profiles for this app. The iOS App ID and
profile must authorize NFC Tag Reading. The macOS app uses App Sandbox,
outgoing network access, and read access to user-selected attachments.
Review the signed app's entitlements before distribution.

For a build-only check on a machine without signing credentials, append
`CODE_SIGNING_ALLOWED=NO` to each command. These archives can verify the
bundle, icons and privacy manifest locally. The same checks are available in
the **Apple App Store build and upload** GitHub workflow on `main`.

- Dispatch with `platform`, the App Store marketing version, and an unused build
  number. The workflow records those values and the source commit as an artifact.
- Dispatch with `upload=true` to sign and upload. The `app-store-connect` GitHub
  environment needs `ASC_API_KEY_ID`, `ASC_API_ISSUER_ID`, and
  `ASC_API_KEY_P8_BASE64` for the Apple team API key with signing and upload
  access. Xcode manages signing for the selected team and App ID.
- Check the app record for Apple processing and TestFlight group availability
  after upload. App Review submission and public distribution use the App
  Store Connect release settings.

With the SendKit XCFramework already built and the team account signed in to
local Xcode, `scripts/archive-apple-store.sh ios 1.0 2 --upload` runs the
equivalent upload locally. Use `macos` to select the Mac target.

## Run Swift Tests (macOS)

```sh
swift test --package-path sdk/ios/SendKit
```
