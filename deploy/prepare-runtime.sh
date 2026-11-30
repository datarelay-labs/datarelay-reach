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
build_only=false
for flag in "$@"; do
  case "$flag" in
    --offline) offline=true ;;
    --build-only) build_only=true ;;
    *) echo "Usage: prepare-runtime.sh [--offline] [--build-only]" >&2; exit 2 ;;
  esac
done
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
export PATH="$HOME/.cargo/bin:$PATH"
# The runtime resolves the binary from this checkout, even if the caller has
# configured a different Cargo target directory.
export CARGO_TARGET_DIR="$base/poc/rust-core/target"
command -v node >/dev/null
command -v npm >/dev/null
command -v cargo >/dev/null
node -e 'if(Number(process.versions.node.split(".")[0])<22) process.exit(1)'
npm_args=(ci --ignore-scripts --no-audit --no-fund)
cargo_args=(build --release --locked --bin native_execution)
if "$offline"; then
  npm_args+=(--offline)
  cargo_args+=(--offline)
fi
if ! "$build_only"; then
  # Offline builds must never enter the Electron downloader.
  if "$offline" && [[ ! -x "$HOME/.cache/isoc-dp-electron/45.5.0/electron" ]]; then
    echo "Pinned Electron runtime missing; offline preparation cannot continue." >&2
    exit 1
  fi
  bash "$base/poc/cert-verify/setup-runtime.sh"
fi
# Only the server-side SDK dependencies are needed by the candidate runtime.
# Playwright is a separate development/test dependency.
(cd "$base/poc/mcp" && npm "${npm_args[@]}")
(cd "$base/poc/rust-core" && cargo "${cargo_args[@]}")
(cd "$base" && node --input-type=module <<'JS'
import {openRustExecution} from "./poc/cert-verify/native_execution.mjs";
const backend=await openRustExecution({
  proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>({authenticated:false})},
  dispose:async()=>{}
},{profile:"release",initiallyAuthenticated:false});
try{
  const status=await backend.invoke("auth_status");
  if(status.status!=="OK"||status.authenticated!==false)throw Error("Anonymous execution smoke failed");
}finally{await backend.close();}
JS
)
if "$build_only"; then
  echo "Optimized backend built and anonymous execution smoke passed. Electron runtime check skipped."
  exit
fi
echo "Optimized runtime prepared and anonymous execution smoke passed. Trusted login controller and actual product acceptance still required."
