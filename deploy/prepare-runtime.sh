#!/usr/bin/env bash
# Non-root Linux development candidate preparation only. No service install,
# reverse proxy, credentials, trust-store change or automatic startup.
set -euo pipefail
umask 077
ulimit -c 0
if [[ "$(id -u)" == 0 || "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  echo "Non-root Linux x64 build account required." >&2
  exit 2
fi
offline=false
case "${1:-}" in
  "") [[ "$#" == 0 ]] || exit 2 ;;
  --offline) [[ "$#" == 1 ]] || exit 2; offline=true ;;
  *) echo "Usage: prepare-runtime.sh [--offline]" >&2; exit 2 ;;
esac
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
export PATH="$HOME/.cargo/bin:$PATH"
command -v node >/dev/null
command -v npm >/dev/null
command -v cargo >/dev/null
node -e 'if(Number(process.versions.node.split(".")[0])<22) process.exit(1)'
npm_args=(ci --ignore-scripts --no-audit --no-fund)
cargo_args=(build --locked --bin native_execution)
if "$offline"; then
  npm_args+=(--offline)
  cargo_args+=(--offline)
  # Do not enter the downloader if the pinned local runtime is missing.
  [[ -x "$HOME/.cache/isoc-dp-electron/45.5.0/electron" ]] || {
    echo "Pinned Electron runtime missing; offline preparation cannot continue." >&2
    exit 1
  }
fi
# Reuse the existing pinned runtime installer and its version/archive checks.
bash "$base/poc/cert-verify/setup-runtime.sh"
# Only the server-side SDK dependencies are needed by the candidate runtime.
# Playwright is a separate development/test dependency.
(cd "$base/poc/mcp" && npm "${npm_args[@]}")
(cd "$base/poc/rust-core" && cargo "${cargo_args[@]}")
(cd "$base" && node --input-type=module -e 'import {checkRustExecution} from "./poc/cert-verify/native_execution.mjs"; if(!await checkRustExecution())process.exit(1)')
echo "Runtime prerequisites prepared (development build). No service started; trusted login controller and actual product acceptance still required."
