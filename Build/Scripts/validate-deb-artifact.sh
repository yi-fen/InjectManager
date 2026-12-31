#!/bin/bash
set -euo pipefail
DEB="${1:?usage: validate-deb-artifact.sh <package.deb> <rootless|roothide> <app-binary> <entitlements.plist>}"
MODE="${2:?missing mode}"
APP_BINARY="${3:?missing app binary}"
ENTITLEMENTS="${4:?missing extracted entitlements}"
PACKAGE_ID="cn.yfen.injectmanager"
VERSION="0.1.31-131"
BUILD="131"

for tool in dpkg-deb python3; do command -v "$tool" >/dev/null 2>&1 || { echo "Missing required tool: $tool" >&2; exit 10; }; done
[[ -f "$DEB" && -f "$APP_BINARY" && -f "$ENTITLEMENTS" ]] || { echo 'Missing DEB, app binary, or entitlement plist.' >&2; exit 11; }
case "$MODE" in
  rootless) EXPECTED_ARCH="iphoneos-arm64"; EXPECTED_EXEC="./var/jb/Applications/InjectManager.app/InjectManager" ;;
  roothide) EXPECTED_ARCH="iphoneos-arm64e"; EXPECTED_EXEC="./Applications/InjectManager.app/InjectManager" ;;
  *) echo "Unsupported package mode: $MODE" >&2; exit 2 ;;
esac
field() { dpkg-deb -f "$DEB" "$1"; }
[[ "$(field Package)" == "$PACKAGE_ID" ]]
[[ "$(field Version)" == "$VERSION" ]]
[[ "$(field X-InjectManager-Build)" == "$BUILD" ]]
[[ "$(field Architecture)" == "$EXPECTED_ARCH" ]]
CONTENTS="$(dpkg-deb --contents "$DEB")"
grep -Fq "$EXPECTED_EXEC" <<<"$CONTENTS" || { echo "Expected executable path missing: $EXPECTED_EXEC" >&2; exit 12; }
if [[ "$MODE" == rootless ]]; then
  ! grep -Eq '^\./(Applications|usr|Library)/' <<<"$CONTENTS" || { echo 'Rootless package contains an unprefixed system path.' >&2; exit 13; }
else
  ! grep -Fq './var/jb/' <<<"$CONTENTS" || { echo 'RootHide package unexpectedly contains /var/jb payload.' >&2; exit 14; }
fi

LIPO_TOOL="${LIPO:-}"
if [[ -z "$LIPO_TOOL" ]]; then
  if command -v lipo >/dev/null 2>&1; then LIPO_TOOL="$(command -v lipo)"
  elif command -v llvm-lipo >/dev/null 2>&1; then LIPO_TOOL="$(command -v llvm-lipo)"
  else echo 'Neither lipo nor llvm-lipo is available.' >&2; exit 15; fi
fi
"$LIPO_TOOL" "$APP_BINARY" -verify_arch arm64

python3 - "$ENTITLEMENTS" "$MODE" <<'PY'
import plistlib, sys
path, mode = sys.argv[1:]
with open(path, 'rb') as f:
    ent = plistlib.load(f)
required = (
    'platform-application',
    'com.apple.private.security.no-sandbox',
    'com.apple.private.security.storage.AppBundles',
    'com.apple.private.security.storage.AppDataContainers',
)
missing = [key for key in required if ent.get(key) is not True]
if missing:
    raise SystemExit('Missing/false required entitlements: ' + ', '.join(missing))
if mode == 'rootless' and ent.get('com.apple.private.persona-mgmt') is not True:
    raise SystemExit('Rootless entitlement profile lacks com.apple.private.persona-mgmt')
if mode == 'roothide' and 'com.apple.private.persona-mgmt' in ent:
    raise SystemExit('RootHide profile unexpectedly includes Rootless-specific persona-mgmt entitlement')
PY
printf 'Validated Build%s %s package: %s (%s)\n' "$BUILD" "$MODE" "$DEB" "$EXPECTED_ARCH"
