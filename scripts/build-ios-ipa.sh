#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${ROOT_DIR}/core-rust"
IOS_DIR="${ROOT_DIR}/ios-app"
DIST_DIR="${ROOT_DIR}/dist"
GENERATED_DIR="${IOS_DIR}/ZeroStore/CoreBridge/Generated"

# Guard against Homebrew OpenSSL/pkg-config/SDKROOT leaking into iOS cross-compilation
unset OPENSSL_DIR OPENSSL_LIB_DIR OPENSSL_INCLUDE_DIR PKG_CONFIG_PATH SDKROOT || true
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

echo "==> 1. Building zerostore_core for aarch64-apple-ios..."
rustup target add aarch64-apple-ios >/dev/null 2>&1 || true
cargo build --manifest-path "${CORE_DIR}/Cargo.toml" --release --target aarch64-apple-ios

echo "==> 2. Generating Swift UniFFI bindings..."
mkdir -p "${CORE_DIR}/target/bindings" "${CORE_DIR}/target/xcframework-headers" "${GENERATED_DIR}"
(cd "${CORE_DIR}" && cargo run --bin uniffi-bindgen --features bindgen-cli -- generate \
  --library "${CORE_DIR}/target/aarch64-apple-ios/release/libzerostore_core.a" \
  --language swift \
  --out-dir "${CORE_DIR}/target/bindings")

cp "${CORE_DIR}/target/bindings/ZeroStoreCoreFFI.h" "${CORE_DIR}/target/xcframework-headers/"
cp "${CORE_DIR}/target/bindings/ZeroStoreCoreFFI.modulemap" "${CORE_DIR}/target/xcframework-headers/module.modulemap"

cp "${CORE_DIR}/target/bindings/ZeroStoreCore.swift" "${GENERATED_DIR}/ZeroStoreCore.swift"
cp "${CORE_DIR}/target/bindings/ZeroStoreCoreFFI.h" "${GENERATED_DIR}/ZeroStoreCoreFFI.h"
cp "${CORE_DIR}/target/bindings/ZeroStoreCoreFFI.modulemap" "${GENERATED_DIR}/ZeroStoreCoreFFI.modulemap"

echo "==> 3. Creating ZeroStoreCore.xcframework..."
rm -rf "${IOS_DIR}/Frameworks/ZeroStoreCore.xcframework"
mkdir -p "${IOS_DIR}/Frameworks"
xcodebuild -create-xcframework \
  -library "${CORE_DIR}/target/aarch64-apple-ios/release/libzerostore_core.a" \
  -headers "${CORE_DIR}/target/xcframework-headers" \
  -output "${IOS_DIR}/Frameworks/ZeroStoreCore.xcframework"

echo "==> 4. Generating Xcode project via XcodeGen..."
(cd "${IOS_DIR}" && ZEROSTORE_INCLUDE_TUNNEL="${ZEROSTORE_INCLUDE_TUNNEL:-1}" bash ./generate-project.sh)

echo "==> 5. Building unsigned Release app bundle..."
xcodebuild \
  -project "${IOS_DIR}/ZeroStore.xcodeproj" \
  -scheme ZeroStore \
  -configuration Release \
  -sdk iphoneos \
  -arch arm64 \
  -derivedDataPath "${IOS_DIR}/build" \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO \
  AD_HOC_CODE_SIGNING_ALLOWED=YES \
  ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES=YES \
  build

echo "==> 6. Packaging unsigned ZeroStore.ipa..."
APP_PATH="${IOS_DIR}/build/Build/Products/Release-iphoneos/ZeroStore.app"
test -f "${APP_PATH}/ZeroStore"
test -f "${APP_PATH}/Info.plist"
if [[ "${ZEROSTORE_INCLUDE_TUNNEL:-1}" != "0" ]]; then
  test -d "${APP_PATH}/PlugIns/TunnelExtension.appex"
  test -f "${APP_PATH}/PlugIns/TunnelExtension.appex/Info.plist"

  # Fail fast if Xcode ignored our custom Info.plist (e.g., missing NSExtension causes IXErrorDomain Code=17)
  plutil -p "${APP_PATH}/PlugIns/TunnelExtension.appex/Info.plist" | grep -q "NSExtensionPointIdentifier"
  plutil -p "${APP_PATH}/PlugIns/TunnelExtension.appex/Info.plist" | grep -q "com.apple.networkextension.packet-tunnel"
else
  echo "==> Free-ID build: TunnelExtension.appex intentionally omitted"
  test ! -d "${APP_PATH}/PlugIns/TunnelExtension.appex"
fi
plutil -p "${APP_PATH}/Info.plist" | grep -q "BGTaskSchedulerPermittedIdentifiers"
plutil -p "${APP_PATH}/Info.plist" | grep -q "dev.zerostore.app.refresh"

rm -rf "${DIST_DIR}/Payload"
mkdir -p "${DIST_DIR}/Payload"
cp -R "${APP_PATH}" "${DIST_DIR}/Payload/ZeroStore.app"
rm -rf "${DIST_DIR}/Payload/ZeroStore.app/_CodeSignature"
rm -rf "${DIST_DIR}/Payload/ZeroStore.app/PlugIns/TunnelExtension.appex/_CodeSignature" || true
(cd "${DIST_DIR}" && zip -qry ZeroStore.ipa Payload)

echo "==> Done: ${DIST_DIR}/ZeroStore.ipa"
shasum -a 256 "${DIST_DIR}/ZeroStore.ipa"
