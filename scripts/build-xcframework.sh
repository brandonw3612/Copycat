#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_SRC_DIR="$ROOT_DIR/src/copycat-go"
INCLUDE_DIR="$ROOT_DIR/src/copycat-swift/include"
BUILD_DIR="$ROOT_DIR/build/xcframework-work"
OUTPUT_XCFRAMEWORK="$ROOT_DIR/build/CCopycat.xcframework"
ARTIFACTS_DIR="$ROOT_DIR/artifacts"

FRAMEWORK_NAME="CCopycat"
BUNDLE_IDENTIFIER="com.brandonw3612.CCopycat"
MACOS_MIN_VERSION="${MACOS_MIN_VERSION:-13.0}"
CREATE_ZIP=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Builds CCopycat.xcframework (macOS arm64 dynamic framework) from src/copycat-go.

Options:
  --zip       Also package artifacts/CCopycat.xcframework.zip and print SwiftPM checksum
  -h, --help  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --zip)
            CREATE_ZIP=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

rm -rf "$BUILD_DIR" "$OUTPUT_XCFRAMEWORK"
mkdir -p "$BUILD_DIR/macos-arm64"

CC_BIN="$(xcrun --sdk macosx --find clang)"
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
CFLAGS="-isysroot ${SDK_PATH} -arch arm64 -mmacosx-version-min=${MACOS_MIN_VERSION}"
INSTALL_NAME="@rpath/${FRAMEWORK_NAME}.framework/Versions/A/${FRAMEWORK_NAME}"
LDFLAGS="${CFLAGS} -Wl,-headerpad_max_install_names -Wl,-install_name,${INSTALL_NAME}"
DYLIB_PATH="$BUILD_DIR/macos-arm64/lib${FRAMEWORK_NAME}.dylib"

echo "==> Building macOS (arm64) dynamic library..."
(
    cd "$GO_SRC_DIR"
    CGO_ENABLED=1 \
    GOOS=darwin \
    GOARCH=arm64 \
    CC="$CC_BIN" \
    CGO_CFLAGS="$CFLAGS" \
    CGO_LDFLAGS="$LDFLAGS" \
    go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o "$DYLIB_PATH" main.go
)

FRAMEWORK_DIR="$BUILD_DIR/macos-arm64/${FRAMEWORK_NAME}.framework"
VERSION_DIR="$FRAMEWORK_DIR/Versions/A"

echo "==> Assembling ${FRAMEWORK_NAME}.framework..."
mkdir -p "$VERSION_DIR/Headers" "$VERSION_DIR/Modules" "$VERSION_DIR/Resources"

cp "$DYLIB_PATH" "$VERSION_DIR/${FRAMEWORK_NAME}"
cp "$INCLUDE_DIR/CCopycat.h" "$VERSION_DIR/Headers/CCopycat.h"

cat > "$VERSION_DIR/Modules/module.modulemap" <<EOF
framework module ${FRAMEWORK_NAME} {
    umbrella header "${FRAMEWORK_NAME}.h"
    export *
    module * { export * }
}
EOF

cat > "$VERSION_DIR/Resources/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${FRAMEWORK_NAME}</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_IDENTIFIER}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${FRAMEWORK_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MACOS_MIN_VERSION}</string>
</dict>
</plist>
EOF

ln -sfn "A" "$FRAMEWORK_DIR/Versions/Current"
ln -sfn "Versions/Current/${FRAMEWORK_NAME}" "$FRAMEWORK_DIR/${FRAMEWORK_NAME}"
ln -sfn "Versions/Current/Headers" "$FRAMEWORK_DIR/Headers"
ln -sfn "Versions/Current/Modules" "$FRAMEWORK_DIR/Modules"
ln -sfn "Versions/Current/Resources" "$FRAMEWORK_DIR/Resources"

install_name_tool -id "$INSTALL_NAME" "$VERSION_DIR/${FRAMEWORK_NAME}"
codesign --force --sign - "$FRAMEWORK_DIR"

echo "==> Creating ${FRAMEWORK_NAME}.xcframework..."
xcodebuild -create-xcframework \
    -framework "$FRAMEWORK_DIR" \
    -output "$OUTPUT_XCFRAMEWORK"

rm -rf "$BUILD_DIR"
echo "==> Created: $OUTPUT_XCFRAMEWORK"

if [[ "$CREATE_ZIP" -eq 1 ]]; then
    mkdir -p "$ARTIFACTS_DIR"
    ZIP_PATH="$ARTIFACTS_DIR/${FRAMEWORK_NAME}.xcframework.zip"
    rm -f "$ZIP_PATH"
    (
        cd "$(dirname "$OUTPUT_XCFRAMEWORK")"
        ditto -c -k --sequesterRsrc --keepParent "$(basename "$OUTPUT_XCFRAMEWORK")" "$ZIP_PATH"
    )
    CHECKSUM="$(swift package compute-checksum "$ZIP_PATH")"
    echo "==> Created: $ZIP_PATH"
    echo "==> SwiftPM checksum: $CHECKSUM"
fi
