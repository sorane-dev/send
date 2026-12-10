#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
SDK_DIR="$ROOT_DIR/sdk/ios/SendKit"
GEN_DIR="$SDK_DIR/Sources/SendKit/Generated"
BUILD_DIR="$ROOT_DIR/target/ios-xcframework"

rm -rf "$BUILD_DIR" "$SDK_DIR/SendCryptoFfi.xcframework"
mkdir -p "$BUILD_DIR/headers" "$GEN_DIR"

echo "Building send-crypto-ffi for iOS device, iOS simulator, and macOS..."
cargo build --release -p send-crypto-ffi --target aarch64-apple-ios --manifest-path "$ROOT_DIR/Cargo.toml"
cargo build --release -p send-crypto-ffi --target aarch64-apple-ios-sim --manifest-path "$ROOT_DIR/Cargo.toml"
cargo build --release -p send-crypto-ffi --target aarch64-apple-darwin --manifest-path "$ROOT_DIR/Cargo.toml"

echo "Generating Swift bindings via uniffi-bindgen..."
cargo run -p send-crypto-ffi --features bindgen-cli --bin uniffi-bindgen --manifest-path "$ROOT_DIR/Cargo.toml" -- \
    generate \
    --library "$ROOT_DIR/target/aarch64-apple-darwin/release/libsend_crypto_ffi.dylib" \
    --language swift \
    --out-dir "$GEN_DIR"

cp "$GEN_DIR/send_crypto_ffiFFI.h" "$BUILD_DIR/headers/"
cat > "$BUILD_DIR/headers/module.modulemap" <<'EOF'
module send_crypto_ffiFFI {
    header "send_crypto_ffiFFI.h"
    export *
}
EOF
rm -f "$GEN_DIR/send_crypto_ffiFFI.modulemap" "$GEN_DIR/send_crypto_ffiFFI.h"

echo "Creating SendCryptoFfi.xcframework..."
xcodebuild -create-xcframework \
    -library "$ROOT_DIR/target/aarch64-apple-ios/release/libsend_crypto_ffi.a" \
    -headers "$BUILD_DIR/headers" \
    -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libsend_crypto_ffi.a" \
    -headers "$BUILD_DIR/headers" \
    -library "$ROOT_DIR/target/aarch64-apple-darwin/release/libsend_crypto_ffi.a" \
    -headers "$BUILD_DIR/headers" \
    -output "$SDK_DIR/SendCryptoFfi.xcframework"

echo "Done! SendCryptoFfi.xcframework and Swift bindings generated at $SDK_DIR"
