#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0
[[ "$(id -u)" != 0 && -t 0 && -t 1 && -t 2 && "$#" == 3 && -n "${DISPLAY:-}" && -n "${XAUTHORITY:-}" ]] || {
 echo "Trusted interactive SSH/noVNC operator launch required." >&2; exit 2;
}
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="$HOME/.cache/isoc-dp-electron/45.5.0/electron"
[[ -x "$runtime" && -O "$runtime" && ! -L "$runtime" ]] || { echo "Pinned runtime not installed." >&2; exit 2; }
[[ "${TMPDIR:-}" == /dev/shm/isoc-novnc.* && -O "$TMPDIR" ]] || { echo "Private wrapper required." >&2; exit 2; }
unset SSLKEYLOGFILE DEBUG PWDEBUG ELECTRON_RUN_AS_NODE ELECTRON_DISABLE_SECURITY_WARNINGS ELECTRON_ENABLE_LOGGING ISOC_CERT_FIXTURE_WORK ISOC_CERT_REAL_TARGETS ISOC_PUBLIC_CERT_PIN
export ISOC_REMOTE_LAUNCH=1
exec "$runtime" "$base" --operator-gateway "$@"
