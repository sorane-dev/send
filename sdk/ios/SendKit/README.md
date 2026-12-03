# SendKit (iOS / macOS Swift SDK)

Swift SDK for Sorane Send eDelivery, powered by `URLSession` + `Keychain` on the Swift side and `crates/send-crypto-ffi` (Mozilla UniFFI) for X-Wing post-quantum KEM, COSE/CBOR, and chunked AES-256-GCM cryptography.

SendKit and the SwiftUI SendApp are part of the Sorane Send cryptographic
agility working prototype. Evaluate them with synthetic documents and test
credentials. [Validation status](../../../README.md#validation-status)

## File transfers

Use `SendClient.sendFile` for a file URL or `sendStream` for an `InputStream`
with a known byte length. `downloadBlob` stages a file and publishes it at the
destination after verifying all chunks and hashes. SendApp exposes attachment
sending, verified downloads, and S3 bucket management.

Use a Node or Cloudflare Worker relay for per-account bucket registration,
default selection, and disabling. [Storage specification](../../../docs/design/custom-s3-storage.md)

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
