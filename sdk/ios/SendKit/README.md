# SendKit (iOS / macOS Swift SDK)

Swift SDK for Sorane Send eDelivery, powered by `URLSession` + `Keychain` on the Swift side and `crates/send-crypto-ffi` (Mozilla UniFFI) for X-Wing post-quantum KEM, COSE/CBOR, and chunked AES-256-GCM cryptography.

SendKit and the SwiftUI SendApp are part of the Sorane Send cryptographic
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

## Run Swift Tests (macOS)

```sh
swift test --package-path sdk/ios/SendKit
```
