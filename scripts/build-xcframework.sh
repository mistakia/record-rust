#!/usr/bin/env bash
# Build record-ffi into ios/RecordFFI.xcframework (device and simulator
# slices) with Swift bindings at ios/RecordFFIPackage/Sources/RecordFFI.
# Uses uniffi-bindgen from this workspace rather than cargo-swift, which
# lags the UniFFI version.
set -euo pipefail
cd "$(dirname "$0")/.."

profile=release
targets=(aarch64-apple-ios aarch64-apple-ios-sim)
build_dir=ios/build
package_dir=ios/RecordFFIPackage
rm -rf "$build_dir" ios/RecordFFI.xcframework
mkdir -p "$build_dir/headers" "$package_dir/Sources/RecordFFI"

for target in "${targets[@]}"; do
  cargo build -p record-ffi --lib --profile "$profile" --target "$target"
done
cargo build -p record-ffi --lib --profile "$profile"
cargo run -q -p record-ffi --bin uniffi-bindgen -- generate \
  --library "target/$profile/librecord_ffi.dylib" --language swift --out-dir "$build_dir/bindings"

cp "$build_dir/bindings/record_ffiFFI.h" "$build_dir/headers/"
cp "$build_dir/bindings/record_ffiFFI.modulemap" "$build_dir/headers/module.modulemap"
cp "$build_dir/bindings/record_ffi.swift" "$package_dir/Sources/RecordFFI/record_ffi.swift"

xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/$profile/librecord_ffi.a" -headers "$build_dir/headers" \
  -library "target/aarch64-apple-ios-sim/$profile/librecord_ffi.a" -headers "$build_dir/headers" \
  -output ios/RecordFFI.xcframework
echo "built ios/RecordFFI.xcframework"
