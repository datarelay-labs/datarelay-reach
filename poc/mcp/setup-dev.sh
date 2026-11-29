#!/usr/bin/env bash
# Install pinned development dependencies only. No system or trust-store changes.
set -euo pipefail
[[ "$(id -u)" != 0 && "$(uname -s)" == Linux ]] || { echo "Non-root Linux user required." >&2; exit 2; }
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
command -v node >/dev/null; command -v npm >/dev/null
node -e 'if(Number(process.versions.node.split(".")[0])<22) process.exit(1)'
for d in "$base" "$base/../browser"; do
  (cd "$d"; npm ci --ignore-scripts --no-audit --no-fund)
done
(cd "$base/../browser"; npx --no-install playwright install chromium)
echo "Development dependencies installed. No service or certificate configuration changed."
