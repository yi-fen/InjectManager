#!/bin/bash
# Builds the compression libraries used by ArchiveBridgeC as iOS static archives.
# The repository only ships headers and .tbd stubs; without these archives the
# final app has @rpath/liblzma.5.dylib and @rpath/libzstd.1.dylib load commands
# that are absent from a stock RootHide install and crashes at dyld startup.
set -euo pipefail

XZ_VERSION="5.4.6"
XZ_SHA256="aeba3e03bf8140ddedf62a0a367158340520f6b384f75ca6045ccc6c0d43fd5c"
ZSTD_VERSION="1.5.6"
ZSTD_SHA256="8c29e06cf42aacc1eafc4077ae2ec6c6fcb96a626157e0593d5e82a34fd403c1"
IOS_DEPLOYMENT_TARGET="15.0"
ARCH="arm64"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK_DIR="${RUNNER_TEMP:-/tmp}/injectmanager-archive-deps"
DEST_DIR="$ROOT_DIR/Bridges/ArchiveBridgeC/vendor-static"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 2)"

mkdir -p "$WORK_DIR" "$DEST_DIR"
cd "$WORK_DIR"

download_and_verify() {
  local url="$1" file="$2" expected="$3"
  if [[ ! -f "$file" ]]; then
    curl -fL --retry 3 --retry-delay 2 -o "$file" "$url"
  fi
  local actual
  actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    echo "Checksum mismatch for $file" >&2
    echo "expected: $expected" >&2
    echo "actual:   $actual" >&2
    exit 1
  fi
}

XZ_FILE="xz-${XZ_VERSION}.tar.gz"
ZSTD_FILE="zstd-${ZSTD_VERSION}.tar.gz"
download_and_verify \
  "https://github.com/tukaani-project/xz/releases/download/v${XZ_VERSION}/${XZ_FILE}" \
  "$XZ_FILE" "$XZ_SHA256"
download_and_verify \
  "https://github.com/facebook/zstd/releases/download/v${ZSTD_VERSION}/${ZSTD_FILE}" \
  "$ZSTD_FILE" "$ZSTD_SHA256"

rm -rf "xz-${XZ_VERSION}" "zstd-${ZSTD_VERSION}"
tar -xzf "$XZ_FILE"
tar -xzf "$ZSTD_FILE"

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CC="xcrun --sdk iphoneos clang -arch ${ARCH} -target ${ARCH}-apple-ios${IOS_DEPLOYMENT_TARGET} -isysroot ${SDK_PATH}"
AR="$(xcrun -f ar)"
RANLIB="$(xcrun -f ranlib)"
COMMON_CFLAGS="-O2 -fPIC -arch ${ARCH} -target ${ARCH}-apple-ios${IOS_DEPLOYMENT_TARGET} -isysroot ${SDK_PATH}"

echo "Building liblzma ${XZ_VERSION} for iOS ${ARCH}"
(
  cd "xz-${XZ_VERSION}"
  ./configure \
    --host=aarch64-apple-darwin \
    --disable-shared \
    --enable-static \
    --disable-doc \
    --disable-scripts \
    --disable-nls \
    --disable-assembler \
    CC="$CC" \
    CFLAGS="$COMMON_CFLAGS" \
    AR="$AR" \
    RANLIB="$RANLIB"
  make -j "$JOBS"
)
cp "xz-${XZ_VERSION}/src/liblzma/.libs/liblzma.a" "$DEST_DIR/liblzma.a"

echo "Building libzstd ${ZSTD_VERSION} for iOS ${ARCH}"
make -C "zstd-${ZSTD_VERSION}/lib" -j "$JOBS" libzstd.a \
  CC="$CC" \
  AR="$AR" \
  RANLIB="$RANLIB" \
  CFLAGS="$COMMON_CFLAGS -DZSTD_NO_ASM=1"
cp "zstd-${ZSTD_VERSION}/lib/libzstd.a" "$DEST_DIR/libzstd.a"

for archive in "$DEST_DIR/liblzma.a" "$DEST_DIR/libzstd.a"; do
  [[ -f "$archive" ]]
  echo "== $archive =="
  lipo -info "$archive"
  ar t "$archive" >/dev/null
done

echo "Static archive dependencies are ready in $DEST_DIR"
