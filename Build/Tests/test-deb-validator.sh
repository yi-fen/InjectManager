#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VALIDATOR="$ROOT/Build/Scripts/validate-deb-artifact.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/rootless/DEBIAN" "$TMP/rootless/var/jb/Applications/InjectManager.app" \
         "$TMP/roothide/DEBIAN" "$TMP/roothide/Applications/InjectManager.app"
cat > "$TMP/bin/lipo" <<'LIPO'
#!/bin/sh
[ -f "$1" ] && [ "$2" = "-verify_arch" ] && [ "$3" = "arm64" ]
LIPO
chmod +x "$TMP/bin/lipo"
printf 'fake Mach-O test fixture\n' > "$TMP/fake-macho"
cat > "$TMP/entitlements.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>platform-application</key><true/>
<key>com.apple.private.security.no-sandbox</key><true/>
<key>com.apple.private.persona-mgmt</key><true/>
<key>com.apple.private.security.storage.AppBundles</key><true/>
<key>com.apple.private.security.storage.AppDataContainers</key><true/>
</dict></plist>
PLIST
cat > "$TMP/entitlements-rootless.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>platform-application</key><true/>
<key>com.apple.private.security.no-sandbox</key><true/>
<key>com.apple.private.persona-mgmt</key><true/>
<key>com.apple.private.security.storage.AppBundles</key><true/>
<key>com.apple.private.security.storage.AppDataContainers</key><true/>
</dict></plist>
PLIST
for mode in rootless roothide; do
  if [[ "$mode" == rootless ]]; then arch=iphoneos-arm64; appdir="$TMP/rootless/var/jb/Applications/InjectManager.app"; pkgroot="$TMP/rootless"; ent="$TMP/entitlements-rootless.plist"
  else arch=iphoneos-arm64e; appdir="$TMP/roothide/Applications/InjectManager.app"; pkgroot="$TMP/roothide"; ent="$TMP/entitlements.plist"; fi
  cp "$TMP/fake-macho" "$appdir/InjectManager"
  cat > "$pkgroot/DEBIAN/control" <<CONTROL
Package: cn.yfen.injectmanager
Version: 0.1.44-144
Architecture: $arch
Description: Build144 validator fixture
Maintainer: InjectManager Project
X-InjectManager-Build: 144
CONTROL
  dpkg-deb --build --root-owner-group "$pkgroot" "$TMP/$mode.deb" >/dev/null
  LIPO="$TMP/bin/lipo" "$VALIDATOR" "$TMP/$mode.deb" "$mode" "$appdir/InjectManager" "$ent"
done
# Negative contract: wrong architecture must fail closed. Build from a dedicated
# root so the assertion does not depend on in-place sed behavior or reused build state.
WRONG="$TMP/wrong-arch-root"
mkdir -p "$WRONG/DEBIAN" "$WRONG/Applications/InjectManager.app"
cp "$TMP/fake-macho" "$WRONG/Applications/InjectManager.app/InjectManager"
cat > "$WRONG/DEBIAN/control" <<'CONTROL'
Package: cn.yfen.injectmanager
Version: 0.1.44-144
Architecture: iphoneos-arm64
Description: Build144 wrong-architecture validator fixture
Maintainer: InjectManager Project
X-InjectManager-Build: 144
CONTROL
dpkg-deb --build --root-owner-group "$WRONG" "$TMP/wrong-arch.deb" >/dev/null
if LIPO="$TMP/bin/lipo" "$VALIDATOR" "$TMP/wrong-arch.deb" roothide "$WRONG/Applications/InjectManager.app/InjectManager" "$TMP/entitlements.plist" >/dev/null 2>&1; then
  echo 'Negative test failed: wrong architecture was accepted.' >&2; exit 1
fi
echo 'Build144 DEB validator integration tests passed (2 positive, 1 negative).'
