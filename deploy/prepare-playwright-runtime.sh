#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
profile=${1:-release}
if [[ $profile != debug && $profile != release ]]; then
  echo "Usage: $0 [debug|release]" >&2
  exit 2
fi

npm --prefix "$root/poc/mcp" ci --ignore-scripts --no-audit --no-fund
npm --prefix "$root/poc/browser" ci --ignore-scripts --no-audit --no-fund
(
  cd "$root/poc/browser"
  npx --no-install playwright install chromium
)
cargo_args=(build --locked --manifest-path "$root/poc/rust-core/Cargo.toml" --bin native_execution)
if [[ $profile == release ]]; then cargo_args+=(--release); fi
cargo "${cargo_args[@]}"
