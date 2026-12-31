#!/bin/bash
set -euo pipefail
APP_PATH="${1:?usage: prepare-theos-package.sh <InjectManager.app> <rootless|roothide>}"
MODE="${2:?usage: prepare-theos-package.sh <InjectManager.app> <rootless|roothide>}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LAYOUT="$ROOT/Build/Packaging/layout"
PACKAGE_ID="cn.yfen.injectmanager"
VERSION="0.1.36-136"
[[ -d "$APP_PATH" && -f "$APP_PATH/Info.plist" ]] || { echo "App bundle not found: $APP_PATH" >&2; exit 2; }
command -v ditto >/dev/null 2>&1 || { echo "ditto is required on the macOS build runner" >&2; exit 2; }
BUNDLE_ID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP_PATH/Info.plist")
APP_VERSION=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP_PATH/Info.plist")
APP_BUILD=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP_PATH/Info.plist")
[[ "$BUNDLE_ID" == "$PACKAGE_ID" && "$APP_VERSION" == "0.1.36" && "$APP_BUILD" == "136" ]] || {
  echo "App metadata mismatch: $BUNDLE_ID / $APP_VERSION / $APP_BUILD" >&2; exit 3;
}
case "$MODE" in
  rootless) ARCH="iphoneos-arm64" ;;
  roothide) ARCH="iphoneos-arm64e" ;;
  *) echo "Only rootless and roothide are supported" >&2; exit 2 ;;
esac
rm -rf "$LAYOUT"
mkdir -p "$LAYOUT/Applications" "$LAYOUT/DEBIAN"
ditto "$APP_PATH" "$LAYOUT/Applications/InjectManager.app"
cat > "$LAYOUT/DEBIAN/control" <<CONTROL
Package: $PACKAGE_ID
Name: InjectManager
Version: $VERSION
Architecture: $ARCH
Description: InjectManager jailbreak application and package management.
Maintainer: InjectManager Project
Author: InjectManager Project
Section: Applications
Priority: optional
Depends: firmware (>= 15.0)
X-InjectManager-Build: 136
X-InjectManager-Scheme: $MODE
CONTROL
chmod 0755 "$LAYOUT/DEBIAN"
chmod 0644 "$LAYOUT/DEBIAN/control"
printf 'Prepared Build136 %s layout (%s).\n' "$MODE" "$ARCH"
