#!/bin/bash
# Development switch from the Node gateway to Reach Core (run as root on dev-atlas).
#
#   deploy-core.sh SHA
#
# Follows the development deploy rules: it refuses to run while a client is connected or an E2E marker exists, backs
# up /var/lib/isoc-mcp first, and keeps the OAuth grants, registered sites and saved sign-ins by adopting them into the
# Core's own state directory (never writing to the legacy one). `rollback-core.sh` returns to the Node gateway.
# Production is never touched by this script.
set -euo pipefail

SHA=${1:?usage: deploy-core.sh SHA}
[[ $SHA =~ ^[0-9a-f]{40}$ ]] || { echo "SHA must be 40 lowercase hex digits" >&2; exit 2; }

WORK=${WORK:-/home/aella/o14-obs}
CRATES=$WORK/poc/reach-core
PORT=${PORT:-18548}
LEGACY=/var/lib/isoc-mcp
CORE_STATE=/var/lib/isoc-mcp-core
CONFIG_DIR=/etc/reach-core
RELEASE_DIR=/home/aella/reach-core-release
BACKUPS=/home/aella/backups
E2E_MARKER=${E2E_MARKER:-/home/aella/isoc-reports/e2e-active}
STAMP=$(date -u +%Y%m%dT%H%MZ)
as_aella() { /usr/sbin/runuser -u aella -- env HOME=/home/aella PATH=/home/aella/.cargo/bin:/usr/local/bin:/usr/bin:/bin "$@"; }

# 1. Rules: no connection, no E2E in progress.
connections=$(ss -Htn state established "( sport = :$PORT )" | wc -l)
if [[ $connections -ne 0 ]]; then
  echo "refusing: $connections connection(s) on port $PORT" >&2
  exit 3
fi
if [[ -e $E2E_MARKER ]]; then
  echo "refusing: an E2E is in progress ($E2E_MARKER)" >&2
  exit 3
fi

# 2. Exact revision, built before anything is stopped.
as_aella git -C "$WORK" fetch -q origin
as_aella git -C "$WORK" checkout -q --detach "$SHA"
as_aella bash -c "cd '$CRATES' && cargo build --release --locked --offline -p reach-core"
install -d -o aella -g aella -m 0755 "$RELEASE_DIR"
install -o aella -g aella -m 0755 "$CRATES/target/release/reach-core" "$RELEASE_DIR/reach-core.$SHA"
[[ -x $RELEASE_DIR/reach-core.$SHA ]]

# 3. Backup of the legacy state before the switch.
install -d -o aella -g aella -m 0700 "$BACKUPS"
BACKUP=$BACKUPS/isoc-mcp-state-$STAMP-predeploy-core-${SHA:0:7}
cp -a "$LEGACY" "$BACKUP"
echo "backup $BACKUP"

# 4. Configuration. The session key must be the legacy one so saved sign-ins stay readable.
install -d -o aella -g aella -m 0700 "$CONFIG_DIR"
if [[ ! -e $CONFIG_DIR/session-state.key ]]; then
  install -o aella -g aella -m 0600 "$LEGACY/session-state/state.key" "$CONFIG_DIR/session-state.key"
fi
if [[ ! -e $CONFIG_DIR/core.json ]]; then
  install -o aella -g aella -m 0600 "$CRATES/deploy/core.dev.example.json" "$CONFIG_DIR/core.json"
fi
install -m 0644 "$CRATES/deploy/reach-core-dev.service.example" /etc/systemd/system/reach-core-dev.service
systemctl daemon-reload

# 5. Stop the Node gateway (nothing is connected), adopt its state, start the Core.
systemctl stop isoc-mcp-dev.service
ln -sfn "$RELEASE_DIR/reach-core.$SHA" "$RELEASE_DIR/reach-core"
MIGRATION_BACKUP=$BACKUPS/reach-core-state-$STAMP-premigrate
as_aella "$RELEASE_DIR/reach-core" migrate-state "$CONFIG_DIR/core.json" "$LEGACY" "$MIGRATION_BACKUP"
systemctl start reach-core-dev.service

# 6. The Core must answer before this is called done; otherwise go back to the Node gateway.
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "reach-core $SHA is serving on $PORT; roll back with rollback-core.sh"
    exit 0
  fi
  sleep 1
done
echo "the Core did not become healthy; rolling back" >&2
"$(dirname "$0")/rollback-core.sh"
exit 4
