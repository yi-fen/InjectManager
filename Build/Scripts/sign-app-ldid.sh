#!/bin/bash
set -euo pipefail
APP_PATH="${1:?usage: sign-app-ldid.sh <InjectManager.app> <rootless|roothide>}"
MODE="${2:?usage: sign-app-ldid.sh <InjectManager.app> <rootless|roothide>}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
case "$MODE" in
  rootless) ENTITLEMENTS="$ROOT/Build/Signing/Rootless.entitlements" ;;
  roothide) ENTITLEMENTS="$ROOT/Build/Signing/RootHide.entitlements" ;;
  *) echo "Unsupported jailbreak scheme: $MODE" >&2; exit 2 ;;
esac
[[ -d "$APP_PATH" && -f "$APP_PATH/Info.plist" ]] || { echo "Missing app bundle" >&2; exit 2; }
command -v ldid >/dev/null || { echo "ldid is required" >&2; exit 2; }
EXECUTABLE=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP_PATH/Info.plist")
MAIN_BINARY="$APP_PATH/$EXECUTABLE"
[[ -f "$MAIN_BINARY" ]] || { echo "Missing main executable: $MAIN_BINARY" >&2; exit 3; }
lipo -verify_arch arm64 "$MAIN_BINARY"
COUNT=0
while IFS= read -r -d '' FILE; do
  if file -b "$FILE" | grep -q 'Mach-O'; then
    if [[ "$FILE" == "$MAIN_BINARY" ]]; then ldid -S"$ENTITLEMENTS" "$FILE"; else ldid -S "$FILE"; fi
    COUNT=$((COUNT+1))
  fi
done < <(find "$APP_PATH" -type f -print0)
(( COUNT > 0 )) || { echo "No Mach-O executable found" >&2; exit 4; }
ldid -e "$MAIN_BINARY" > "${RUNNER_TEMP:-/tmp}/injectmanager-entitlements.plist"
SIGNED_ENTITLEMENTS="${RUNNER_TEMP:-/tmp}/injectmanager-entitlements.plist"
/usr/libexec/PlistBuddy -c 'Print :platform-application' "$SIGNED_ENTITLEMENTS" >/dev/null
/usr/libexec/PlistBuddy -c 'Print :com.apple.private.security.no-sandbox' "$SIGNED_ENTITLEMENTS" >/dev/null
/usr/libexec/PlistBuddy -c 'Print :com.apple.private.security.storage.AppBundles' "$SIGNED_ENTITLEMENTS" >/dev/null
/usr/libexec/PlistBuddy -c 'Print :com.apple.private.security.storage.AppDataContainers' "$SIGNED_ENTITLEMENTS" >/dev/null
if [[ "$MODE" == "rootless" ]]; then
  /usr/libexec/PlistBuddy -c 'Print :com.apple.private.persona-mgmt' "$SIGNED_ENTITLEMENTS" >/dev/null
fi
printf 'Signed %s Mach-O file(s) for %s.\n' "$COUNT" "$MODE"
