#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
SDK_DIR="$ROOT_DIR/sdk/ios/SendKit"
GEN_DIR="$SDK_DIR/Sources/SendKit/Generated"
BUILD_DIR="$ROOT_DIR/target/ios-xcframework"

rm -rf "$BUILD_DIR" "$SDK_DIR/SendFfi.xcframework"
mkdir -p "$BUILD_DIR/headers" "$GEN_DIR"

echo "Building send-ffi for iOS device, iOS simulator, and macOS..."
cargo build --release -p send-ffi --target aarch64-apple-ios --manifest-path "$ROOT_DIR/Cargo.toml"
cargo build --release -p send-ffi --target aarch64-apple-ios-sim --manifest-path "$ROOT_DIR/Cargo.toml"
cargo build --release -p send-ffi --target aarch64-apple-darwin --manifest-path "$ROOT_DIR/Cargo.toml"

echo "Generating Swift bindings via uniffi-bindgen..."
cargo run -p send-ffi --bin uniffi-bindgen --manifest-path "$ROOT_DIR/Cargo.toml" -- \
    generate \
    --library "$ROOT_DIR/target/aarch64-apple-darwin/release/libsend_ffi.dylib" \
    --language swift \
    --out-dir "$GEN_DIR"

cp "$GEN_DIR/send_ffiFFI.h" "$BUILD_DIR/headers/"
cat > "$BUILD_DIR/headers/module.modulemap" <<'EOF'
module send_ffiFFI {
    header "send_ffiFFI.h"
    export *
}
EOF
rm -f "$GEN_DIR/send_ffiFFI.modulemap" "$GEN_DIR/send_ffiFFI.h"

echo "Creating SendFfi.xcframework..."
xcodebuild -create-xcframework \
    -library "$ROOT_DIR/target/aarch64-apple-ios/release/libsend_ffi.a" \
    -headers "$BUILD_DIR/headers" \
    -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libsend_ffi.a" \
    -headers "$BUILD_DIR/headers" \
    -library "$ROOT_DIR/target/aarch64-apple-darwin/release/libsend_ffi.a" \
    -headers "$BUILD_DIR/headers" \
    -output "$SDK_DIR/SendFfi.xcframework"

echo "Done! SendFfi.xcframework and Swift bindings generated at $SDK_DIR"
