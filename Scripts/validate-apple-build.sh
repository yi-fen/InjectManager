#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: Apple SDK validation must run on macOS; current host=$(uname -s)." >&2
  exit 20
fi
command -v xcodebuild >/dev/null || { echo "ERROR: xcodebuild not found." >&2; exit 21; }
command -v xcodegen >/dev/null || { echo "ERROR: xcodegen not found; install XcodeGen before generating the project." >&2; exit 22; }
xcodebuild -version
xcodegen generate --spec project.yml --project InjectManager.xcodeproj
xcodebuild -resolvePackageDependencies -project InjectManager.xcodeproj -scheme InjectManager
xcodebuild -project InjectManager.xcodeproj -scheme InjectManager -configuration Debug -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
xcodebuild -project InjectManager.xcodeproj -scheme InjectManager -configuration Release -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
printf '\nApple SDK build steps completed. Device signing/install/runtime acceptance remains a separate explicit step.\n'
