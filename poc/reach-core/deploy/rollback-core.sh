#!/bin/bash
# Returns dev-atlas from Reach Core to the Node gateway (run as root).
#
# The Node gateway's state directory is never written by the Core (migrate-state only reads it), so rolling back needs
# no restore: stop the Core, start the Node service. Grants or sign-ins created while the Core served stay in the
# Core's state directory and are not carried back; sign in again if the Node gateway asks.
set -euo pipefail

systemctl stop reach-core-dev.service || true
systemctl start isoc-mcp-dev.service
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${PORT:-18548}/.well-known/oauth-protected-resource" >/dev/null 2>&1; then
    echo "the Node gateway is serving again"
    exit 0
  fi
  sleep 1
done
echo "the Node gateway did not become healthy; check: journalctl -u isoc-mcp-dev.service" >&2
exit 1
