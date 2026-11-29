#!/usr/bin/env bash
# Local graphical client launch; never accepts DP credentials or TLS exceptions.
set -euo pipefail
umask 077
ulimit -c 0
[[ "$(id -u)" != 0 && -n "${DISPLAY:-}" && "$#" == 2 ]] || {
  printf '%s\n' 'Usage (trusted non-root graphical Linux user): launch-personal.sh HTTPS_ORIGIN USERNAME' >&2
  exit 2
}
unset SSLKEYLOGFILE DEBUG PWDEBUG
export ISOC_PERSONAL_LAUNCH=1
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec node "$base/personal_stdio.mjs" "$@"
