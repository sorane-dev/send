# Sorane Send Android / Kotlin SDK

Kotlin-first SDK for Sorane Send (`:send-core` + `:send-android`) backed by a minimal Rust FFI (`crates/send-crypto-ffi`) via UniFFI for X-Wing (ML-KEM-768 + X25519), COSE_Sign1/COSE_Encrypt, chunked AES-256-GCM, and VC receipts.

## Architecture

- **`crates/send-crypto-ffi`**: Thin UniFFI wrapper over `send-crypto` and `send-types` (pure Rust, no network/DB dependencies).
- **`sdk/android/send-core`**: Kotlin/JVM library implementing HTTP transport (OkHttp), Coroutines API (`SendClient`), SSRF guard (`SsrfGuard`), and `TofuVault`.
- **`sdk/android/send-android`**: Android Library module integrating `EncryptedSharedPreferences` / Android Keystore (`AndroidSendStorage`) and JNA `.aar`.

## Regenerating Kotlin UniFFI Bindings

```bash
cargo build -p send-crypto-ffi
cargo run -p send-crypto-ffi --bin uniffi-bindgen generate \
  --library target/debug/libsend_crypto_ffi.so \
  --language kotlin \
  --out-dir sdk/android/send-core/src/main/kotlin
```

## Building Android Native Libraries (`.so`)

Install `cargo-ndk` and Android Rust targets:

```bash
cargo install cargo-ndk
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

Build `jniLibs` into `send-android`:

```bash
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o sdk/android/send-android/src/main/jniLibs \
  build --release -p send-crypto-ffi
```

## Running Tests

```bash
cargo test -p send-crypto-ffi
cargo build -p send-crypto-ffi
cd sdk/android && gradle :send-core:test
```
