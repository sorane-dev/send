# SendKit (iOS / macOS Swift SDK)

Swift SDK for Sorane Send eDelivery, powered by `URLSession` + `Keychain` on the Swift side and `crates/send-ffi` (Mozilla UniFFI) for X-Wing post-quantum KEM, COSE/CBOR, and chunked AES-256-GCM cryptography.

## Build XCFramework & Generate Swift Bindings (macOS + Xcode)

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
./sdk/ios/SendKit/scripts/build-xcframework.sh
```

This builds `SendFfi.xcframework` and generates `Sources/SendKit/Generated/send_ffi.swift` using `uniffi-bindgen`.

## Run Swift Tests (macOS)

```sh
swift test --package-path sdk/ios/SendKit
```
