#!/bin/sh
# Read-only device inventory. This script does NOT invoke Persona99 or perform privileged writes.
set -eu
MODE="${1:-unknown}"
case "$MODE" in rootless|roothide) ;; *) echo "usage: $0 <rootless|roothide>" >&2; exit 2 ;; esac
OUT="${2:-./InjectManager-Build117-device-preflight-$(date +%Y%m%d-%H%M%S).txt}"
{
  echo 'InjectManager Build117 device preflight (read-only)'
  echo "ExpectedEnvironment=$MODE"
  echo "Date=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "Kernel=$(uname -a)"
  echo "UID=$(id -u) GID=$(id -g)"
  echo "PATH=$PATH"
  for command_name in dpkg dpkg-deb dpkg-query ldid; do
    if command -v "$command_name" >/dev/null 2>&1; then
      command_path=$(command -v "$command_name")
      echo "$command_name=$command_path"
      ls -ln "$command_path" 2>/dev/null || true
    else
      echo "$command_name=NOT_FOUND"
    fi
  done
  if [ -d /var/jb ]; then echo 'VarJB=/var/jb'; else echo 'VarJB=NOT_FOUND'; fi
  if [ -n "${JBROOT:-}" ]; then echo "JBROOT_ENV=$JBROOT"; else echo 'JBROOT_ENV=UNSET'; fi
  if [ -x /var/jb/usr/bin/dpkg ]; then echo 'RootlessDPKG=/var/jb/usr/bin/dpkg'; fi
  if [ -x /var/jb/usr/bin/dpkg-query ]; then echo 'RootlessDPKGQuery=/var/jb/usr/bin/dpkg-query'; fi
  echo 'Persona99Result=NOT_TESTED_BY_THIS_SCRIPT'
  echo 'ManagedWriteResult=NOT_TESTED_BY_THIS_SCRIPT'
  echo 'Note=Run the signed InjectManager app and capture its Persona99 worker result; shell UID 0 is not proof of Persona99 spawn success.'
} > "$OUT"
printf 'Wrote read-only preflight report: %s\n' "$OUT"
