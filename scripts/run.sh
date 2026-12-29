#!/usr/bin/env sh
set -eu

REPO="${COPYCAT_REPO:-__COPYCAT_REPO__}"
case "$REPO" in
    __COPYCAT_*__|"") REPO="brandonw3612/Copycat" ;;
esac

RELEASE_TAG="${COPYCAT_VERSION:-__COPYCAT_TAG__}"
case "$RELEASE_TAG" in
    __COPYCAT_*__|"") RELEASE_TAG="latest" ;;
esac

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
    Darwin) GOOS="darwin" ;;
    Linux)  GOOS="linux" ;;
    *)
        echo "Unsupported OS: $OS_RAW" >&2
        exit 1
        ;;
esac

case "$ARCH_RAW" in
    arm64|aarch64) GOARCH="arm64" ;;
    x86_64|amd64)  GOARCH="amd64" ;;
    *)
        echo "Unsupported architecture: $ARCH_RAW" >&2
        exit 1
        ;;
esac

if [ "$GOOS" = "darwin" ] && [ "$GOARCH" != "arm64" ]; then
    echo "Unsupported macOS architecture '$ARCH_RAW': only Apple Silicon (arm64) is supported." >&2
    exit 1
fi

BINARY_NAME="copycat-${GOOS}-${GOARCH}"

if [ -n "${COPYCAT_BASE_URL:-}" ]; then
    BASE_URL="${COPYCAT_BASE_URL%/}"
elif [ "$RELEASE_TAG" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    BASE_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}"
fi

if [ "$GOOS" = "darwin" ]; then
    DATA_ROOT="${HOME}/Library/Application Support"
else
    DATA_ROOT="${XDG_DATA_HOME:-${HOME}/.local/share}"
fi

CACHE_DIR="${DATA_ROOT}/ProjectCirrus/Copycat/bin/${RELEASE_TAG}"
mkdir -p "$CACHE_DIR"

BINARY_PATH="${CACHE_DIR}/${BINARY_NAME}"
CHECKSUMS_URL="${BASE_URL}/checksums.txt"
BINARY_URL="${BASE_URL}/${BINARY_NAME}"

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print tolower($1)}'
    else
        echo "Neither sha256sum nor shasum is available." >&2
        exit 1
    fi
}

CHECKSUMS_CONTENT="$(curl -fsSL "$CHECKSUMS_URL")"
EXPECTED_HASH="$(printf '%s\n' "$CHECKSUMS_CONTENT" | awk -v target="$BINARY_NAME" '
    {
        name = $2
        sub(/^\*/, "", name)
        if (name == target) {
            print tolower($1)
            exit
        }
    }
')"

if [ -z "$EXPECTED_HASH" ]; then
    echo "Checksum for '${BINARY_NAME}' not found in ${CHECKSUMS_URL}" >&2
    exit 1
fi

NEEDS_DOWNLOAD=1
if [ -x "$BINARY_PATH" ]; then
    ACTUAL_HASH="$(sha256_file "$BINARY_PATH")"
    if [ "$ACTUAL_HASH" = "$EXPECTED_HASH" ]; then
        NEEDS_DOWNLOAD=0
    fi
fi

if [ "$NEEDS_DOWNLOAD" -eq 1 ]; then
    echo "[*] Downloading ${BINARY_NAME} (${RELEASE_TAG})..." >&2
    TMP_PATH="${BINARY_PATH}.tmp.$$"
    trap 'rm -f "$TMP_PATH"' EXIT INT TERM
    curl -fsSL "$BINARY_URL" -o "$TMP_PATH"
    DOWNLOADED_HASH="$(sha256_file "$TMP_PATH")"
    if [ "$DOWNLOADED_HASH" != "$EXPECTED_HASH" ]; then
        echo "SHA256 verification failed for ${BINARY_NAME} (expected ${EXPECTED_HASH}, got ${DOWNLOADED_HASH})." >&2
        exit 1
    fi
    chmod 755 "$TMP_PATH"
    mv -f "$TMP_PATH" "$BINARY_PATH"
    trap - EXIT INT TERM
fi

exec "$BINARY_PATH" "$@"
