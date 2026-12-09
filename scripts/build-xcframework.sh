#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_SRC_DIR="$ROOT_DIR/src/copycat-go"
INCLUDE_DIR="$ROOT_DIR/src/copycat-swift/include"
BUILD_DIR="$ROOT_DIR/build/xcframework-work"
OUTPUT_XCFRAMEWORK="$ROOT_DIR/build/CopycatCore.xcframework"
ARTIFACTS_DIR="$ROOT_DIR/artifacts"

MACOS_MIN_VERSION="${MACOS_MIN_VERSION:-13.0}"
CREATE_ZIP=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Builds CopycatCore.xcframework (macOS arm64) from src/copycat-go.

Options:
  --zip       Also package artifacts/CopycatCore.xcframework.zip and print SwiftPM checksum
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
FLAGS="-isysroot ${SDK_PATH} -arch arm64 -mmacosx-version-min=${MACOS_MIN_VERSION}"
ARCHIVE_PATH="$BUILD_DIR/macos-arm64/libCopycatCore.a"

echo "==> Building macOS (arm64)..."
(
    cd "$GO_SRC_DIR"
    CGO_ENABLED=1 \
    GOOS=darwin \
    GOARCH=arm64 \
    CC="$CC_BIN" \
    CGO_CFLAGS="$FLAGS" \
    CGO_LDFLAGS="$FLAGS" \
    go build -buildmode=c-archive -trimpath -ldflags="-s -w" -o "$ARCHIVE_PATH" main.go
)

echo "==> Creating CopycatCore.xcframework..."
xcodebuild -create-xcframework \
    -library "$ARCHIVE_PATH" \
    -headers "$INCLUDE_DIR" \
    -output "$OUTPUT_XCFRAMEWORK"

rm -rf "$BUILD_DIR"
echo "==> Created: $OUTPUT_XCFRAMEWORK"

if [[ "$CREATE_ZIP" -eq 1 ]]; then
    mkdir -p "$ARTIFACTS_DIR"
    ZIP_PATH="$ARTIFACTS_DIR/CopycatCore.xcframework.zip"
    rm -f "$ZIP_PATH"
    (
        cd "$(dirname "$OUTPUT_XCFRAMEWORK")"
        ditto -c -k --sequesterRsrc --keepParent "$(basename "$OUTPUT_XCFRAMEWORK")" "$ZIP_PATH"
    )
    CHECKSUM="$(swift package compute-checksum "$ZIP_PATH")"
    echo "==> Created: $ZIP_PATH"
    echo "==> SwiftPM checksum: $CHECKSUM"
fi
