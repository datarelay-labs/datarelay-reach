#!/bin/bash
# Development switch from the Node gateway to Reach Core (run as root on dev-atlas).
#
#   deploy-core.sh SHA
#
# Follows the development deploy rules: it refuses to run while a client is connected or an E2E marker exists, backs
# up /var/lib/isoc-mcp first (verified byte for byte), and keeps the OAuth grants, registered sites and saved sign-ins
# by adopting them into the Core's own state directory (never writing to the legacy one). Production is never touched.
#
# Order of work, and what a failure at each point leaves behind:
#   1. rules, baseline health, lock          nothing changed
#   2. build in a separate worktree          nothing changed (the live work tree is not touched)
#   3. configuration + `check-config`        nothing changed except the release/config files
#   4. verified backup                       nothing changed except the backup
#   5. stop Node, adopt state, start Core    any failure from here on RESTORES the previous service (see recover)
#   6. readiness + stability window          the same
#
# `rollback-core.sh` returns to the Node gateway later on demand. A second run with a new SHA while the Core is
# serving is an upgrade: the Core state is backed up instead, and a failed upgrade restores the previous release.
set -eEuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=deploy-lib.sh
source "$HERE/deploy-lib.sh"

SHA=${1:?usage: deploy-core.sh SHA}
[[ $SHA =~ ^[0-9a-f]{40}$ ]] || {
  echo "SHA must be 40 lowercase hex digits" >&2
  exit 2
}

WORK=${WORK:-/home/aella/o14-obs}
BUILD_ROOT=${BUILD_ROOT:-/home/aella/reach-core-build}
BUILD_TARGET=${BUILD_TARGET:-/home/aella/cargo-target-release}
PREBUILT_BINARY=${PREBUILT_BINARY:-}
PREBUILT_WORKER=${PREBUILT_WORKER:-}
WORKER_TARGET=${WORKER_TARGET:-/home/aella/cargo-target-rdp-worker}
RUN_AS=${RUN_AS-/usr/sbin/runuser -u aella --}
as_aella() { $RUN_AS env HOME=/home/aella PATH=/home/aella/.cargo/bin:/usr/local/bin:/usr/bin:/bin "$@"; }
install_owned() { install ${INSTALL_OWNER:+$INSTALL_OWNER} "$@"; }

PHASE=prepare   # prepare -> switching -> done; only "switching" has something to undo
MODE=initial    # initial (Node -> Core) or upgrade (Core -> newer Core)
PREVIOUS_RELEASE=""
RECOVERING=0
WORKTREE=""

cleanup() {
  if [[ -n $WORKTREE && -d $WORKTREE ]]; then
    as_aella git -C "$WORK" worktree remove --force "$WORKTREE" >/dev/null 2>&1 || rm -rf -- "$WORKTREE"
    as_aella git -C "$WORK" worktree prune >/dev/null 2>&1 || true
  fi
}

# ---- Recovery ------------------------------------------------------------------------------------------------------
recover() {
  local reason=$1
  [[ $RECOVERING == 0 ]] || return 0
  RECOVERING=1
  set +e
  trap - ERR
  log "FAILED during the switch: $reason; restoring the previous service" >&2
  "$SYSTEMCTL" stop "$CORE_UNIT" >/dev/null 2>&1
  "$SYSTEMCTL" reset-failed "$CORE_UNIT" >/dev/null 2>&1
  wait_stopped "$CORE_UNIT" || die "the Core did not stop cleanly; refusing fallback" 5
  mkdir -p "$BACKUPS" 2>/dev/null
  if [[ $MODE == upgrade && -n $PREVIOUS_RELEASE && -x $PREVIOUS_RELEASE ]]; then
    # Check the previous release with its own worker pin before changing the
    # release link or config. An incompatible fallback must not become the
    # next restart target.
    local previous_config="$CONFIG_DIR/core.json"
    [[ ! -e $CONFIG_DIR/core.json.pre-$SHA ]] || previous_config="$CONFIG_DIR/core.json.pre-$SHA"
    local current_mode previous_mode
    current_mode=$(state_startup_mode "$CONFIG_DIR/core.json") ||
      die "unknown current startup mode; refusing fallback" 6
    previous_mode=$(state_startup_mode "$previous_config") ||
      die "unknown previous startup mode; refusing fallback" 6
    if [[ $current_mode == existing_native && $previous_mode != existing_native ]]; then
      die "previous configuration removes the initialized Native fence; refusing fallback" 6
    fi
    if native_history_present && ! as_aella "$PREVIOUS_RELEASE" check-native-history "$previous_config"; then
      die "previous release cannot authenticate/read native intent history; refusing downgrade and Node fallback" 6
    fi
    ln -sfn "$PREVIOUS_RELEASE" "$RELEASE_DIR/reach-core"
    [[ ! -e $CONFIG_DIR/core.json.pre-$SHA ]] || mv -f "$CONFIG_DIR/core.json.pre-$SHA" "$CONFIG_DIR/core.json"
    "$SYSTEMCTL" start "$CORE_UNIT"
    if wait_ready "$CORE_UNIT" core_ready; then
      log "the previous Core release is serving again ($PREVIOUS_RELEASE)" >&2
      exit 4
    fi
    log "the previous Core release did not come back ($READY_WHY); falling back to the Node gateway" >&2
    "$SYSTEMCTL" stop "$CORE_UNIT" >/dev/null 2>&1
    wait_stopped "$CORE_UNIT" || die "the previous Core did not stop cleanly; refusing fallback" 5
  fi
  if native_history_present; then
    die "refusing Node fallback: native intent history exists or cannot be excluded" 6
  fi
  if [[ -s $RELEASE_DIR/legacy.manifest ]] && [[ -d $LEGACY ]]; then
    if [[ $(manifest "$LEGACY") != "$(cat "$RELEASE_DIR/legacy.manifest")" ]]; then
      log "WARNING: the legacy state changed after the Node gateway was stopped; the pre-deploy backup is ${BACKUP:-none}" >&2
    fi
  fi
  "$SYSTEMCTL" start "$NODE_UNIT"
  if wait_ready "$NODE_UNIT" gateway_ready; then
    log "the Node gateway is serving again; nothing was lost (backup: ${BACKUP:-none})" >&2
    exit 4
  fi
  log "CRITICAL: the Node gateway did not come back ($READY_WHY). Backup: ${BACKUP:-none}; see journalctl -u $NODE_UNIT" >&2
  exit 5
}

on_error() {
  local line=$1
  if [[ $PHASE == switching ]]; then
    recover "command failed at line $line"
  fi
  log "ERROR: command failed at line $line (nothing had been switched yet)" >&2
}
on_signal() {
  if [[ $PHASE == switching ]]; then
    recover "interrupted"
  fi
  exit 130
}
on_exit() {
  local status=$?
  # A deliberate `exit` (a refusal, a verification failure) while the Node gateway is stopped must not leave it down.
  if [[ $PHASE == switching && $RECOVERING == 0 ]]; then
    recover "stopped with status $status"
  fi
  cleanup
}
trap on_exit EXIT
trap 'on_error $LINENO' ERR
trap on_signal INT TERM HUP

# ---- 1. Rules, baseline, lock --------------------------------------------------------------------------------------
take_lock
connections=$(port_connections)
[[ $connections -eq 0 ]] || die "refusing: $connections connection(s) on port $PORT" 3
[[ ! -e $E2E_MARKER ]] || die "refusing: an E2E is in progress ($E2E_MARKER)" 3

if "$SYSTEMCTL" is-active --quiet "$CORE_UNIT"; then
  MODE=upgrade
  PREVIOUS_RELEASE=$(readlink -f "$RELEASE_DIR/reach-core" || true)
  core_ready || die "refusing: the running Core is not healthy ($READY_WHY); fix or roll back first" 5
  # A restart ends every browser a person is signing in to or holds, every signed-in browser whose sign-in is not
  # saved, and every desktop session (a Windows sign-in is never saved); asking first keeps a deploy from costing anyone a sign-in. ALLOW_SESSION_LOSS=1 accepts the loss knowingly.
  health=$(probe_body "$BASE/health")
  health=${health#*$'\n'}
  at_risk=$(jq -r '(.sessions.with_person // 0) + (.sessions.desktops // 0) + ((.sessions.signed_in // 0) - (.sessions.saved // 0))' <<<"$health" 2>/dev/null || echo 0)
  if [[ ${at_risk:-0} -gt 0 && -z ${ALLOW_SESSION_LOSS:-} ]]; then
    die "refusing: a restart would end $at_risk sign-in(s) ($(jq -c .sessions <<<"$health")); wait, or ALLOW_SESSION_LOSS=1" 3
  fi
else
  "$SYSTEMCTL" is-active --quiet "$NODE_UNIT" || die "refusing: neither gateway is running; start the Node gateway first" 5
  gateway_ready || die "refusing: the Node gateway is not ready ($READY_WHY)" 5
fi
log "mode: $MODE"

# ---- 2. Exact revision, built in a separate worktree ---------------------------------------------------------------
BIN=$RELEASE_DIR/reach-core.$SHA
install_owned -d -m 0755 "$RELEASE_DIR"
if [[ -n $PREBUILT_BINARY ]]; then
  install_owned -m 0755 "$PREBUILT_BINARY" "$BIN"
else
  as_aella git -C "$WORK" fetch -q origin
  as_aella git -C "$WORK" cat-file -e "$SHA^{commit}" || die "unknown revision $SHA" 2
  [[ -n $(as_aella git -C "$WORK" branch -r --contains "$SHA") ]] || die "revision $SHA is not pushed to origin" 2
  install_owned -d -m 0755 "$BUILD_ROOT"
  WORKTREE=$BUILD_ROOT/$SHA
  [[ ! -e $WORKTREE ]] || as_aella git -C "$WORK" worktree remove --force "$WORKTREE" || rm -rf -- "$WORKTREE"
  as_aella git -C "$WORK" worktree add -q --detach "$WORKTREE" "$SHA"
  as_aella env CARGO_TARGET_DIR="$BUILD_TARGET" bash -c \
    "cd '$WORKTREE/poc/reach-core' && cargo build --release --locked --offline -p reach-core"
  install_owned -m 0755 "$BUILD_TARGET/release/reach-core" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
fi
[[ -x $BIN ]] || die "release binary missing: $BIN" 6

# The Core refuses any RDP worker that is not the build pinned by its digest, so a configured worker is rebuilt from
# the deployed revision and pinned below (a stale binary from an older protocol cannot even say HELLO).
RDP_WORKER=""
if jq -e '.rdp.worker' "$CONFIG_DIR/core.json" >/dev/null 2>&1; then
  RDP_WORKER=$RELEASE_DIR/reach-rdp-worker.$SHA
  if [[ -n $PREBUILT_WORKER ]]; then
    install_owned -m 0755 "$PREBUILT_WORKER" "$RDP_WORKER"
  else
    [[ -n $WORKTREE ]] || die "a configured RDP worker needs a source build (or PREBUILT_WORKER)" 6
    as_aella env CARGO_TARGET_DIR="$WORKER_TARGET" bash -c \
      "cd '$WORKTREE/poc/rdp/worker' && cargo build --release --locked --offline"
    install_owned -m 0755 "$WORKER_TARGET/release/reach-rdp-worker" "$RDP_WORKER.new"
    mv -f "$RDP_WORKER.new" "$RDP_WORKER"
  fi
  [[ -x $RDP_WORKER ]] || die "RDP worker missing: $RDP_WORKER" 6
fi
(cd "$RELEASE_DIR" && sha256sum "reach-core.$SHA" >"reach-core.$SHA.sha256")
log "release $BIN ($(cut -c1-12 "$RELEASE_DIR/reach-core.$SHA.sha256"))"

# ---- 3. Configuration and pre-flight -------------------------------------------------------------------------------
install_owned -d -m 0700 "$CONFIG_DIR"
# The Core's state parent is what StateDirectory= creates at first start; the pre-flight needs it now.
install_owned -d -m 0700 "$CORE_STATE"
if [[ ! -e $CONFIG_DIR/session-state.key ]]; then
  # The session key must be the legacy one so saved sign-ins stay readable.
  install_owned -m 0600 "$LEGACY/session-state/state.key" "$CONFIG_DIR/session-state.key"
fi
if [[ ! -e $CONFIG_DIR/core.json ]]; then
  install_owned -m 0600 "$HERE/core.dev.example.json" "$CONFIG_DIR/core.json"
fi
for secret in "$CONFIG_DIR/session-state.key" "$CONFIG_DIR/core.json"; do
  [[ $(stat -c %a "$secret") == 600 ]] || die "$secret must have mode 0600" 6
done
[[ $(stat -c %s "$CONFIG_DIR/session-state.key") == 32 ]] || die "the session key must be exactly 32 bytes" 6
if [[ -e $LEGACY/session-state/state.key ]]; then
  cmp -s "$LEGACY/session-state/state.key" "$CONFIG_DIR/session-state.key" ||
    die "the Core session key differs from the legacy one; saved sign-ins would be unreadable" 6
fi
if [[ -n $RDP_WORKER ]]; then
  # Keep the configuration the previous release runs with; a failed upgrade puts it back.
  cp -p "$CONFIG_DIR/core.json" "$CONFIG_DIR/core.json.pre-$SHA"
  digest=$(sha256sum "$RDP_WORKER" | cut -d' ' -f1)
  pinned=$(mktemp)
  jq --arg worker "$RDP_WORKER" --arg digest "$digest" '.rdp.worker = $worker | .rdp.worker_sha256 = $digest' \
    "$CONFIG_DIR/core.json" >"$pinned"
  install_owned -m 0600 "$pinned" "$CONFIG_DIR/core.json.new"
  rm -f "$pinned"
  mv -f "$CONFIG_DIR/core.json.new" "$CONFIG_DIR/core.json"
  log "RDP worker $RDP_WORKER pinned (${digest:0:12})"
fi
as_aella "$BIN" check-config "$CONFIG_DIR/core.json"
if native_history_present; then
  [[ $MODE == upgrade ]] || die "refusing legacy adoption over existing native intent history" 6
  as_aella "$BIN" check-native-history "$CONFIG_DIR/core.json" ||
    die "candidate cannot authenticate/read native intent history" 6
fi
node_bin=$(jq -er '.node' "$CONFIG_DIR/core.json")
worker_script=$(jq -er '.worker_script' "$CONFIG_DIR/core.json")
"$node_bin" --check "$worker_script" || die "the browser worker script does not parse" 6
install -m 0644 "$HERE/reach-core-dev.service.example" "$UNIT_DIR/reach-core-dev.service"
"$SYSTEMCTL" daemon-reload

# ---- 4. Verified backup --------------------------------------------------------------------------------------------
install_owned -d -m 0700 "$BACKUPS"
if [[ $MODE == initial ]]; then
  BACKUP=$BACKUPS/isoc-mcp-state-$STAMP-predeploy-core-${SHA:0:7}
  backup_verified "$LEGACY" "$BACKUP"
else
  BACKUP=$BACKUPS/reach-core-state-$STAMP-preupgrade-${SHA:0:7}
fi

# ---- 5. Switch -----------------------------------------------------------------------------------------------------
# Nothing may have connected or started an E2E while the build and the backup ran.
# A client's HTTP connection to the Core is short but not instant, so the switch waits (bounded) for the port to be quiet instead of
# refusing on the first connection it sees; the guards themselves are unchanged: connections 0, no E2E, and no sign-in a restart
# would lose (the count is read again here, because a person can sign in while the build runs).
quiet_waited=0
until [[ $(port_connections) -eq 0 && ! -e $E2E_MARKER ]]; do
  [[ -e $E2E_MARKER ]] && die "refusing: an E2E started during preparation" 3
  ((quiet_waited >= SWITCH_QUIET_WAIT)) && die "refusing: a client stayed connected during preparation" 3
  sleep 1
  quiet_waited=$((quiet_waited + 1))
done
if [[ $MODE == upgrade && -z ${ALLOW_SESSION_LOSS:-} ]]; then
  health=$(probe_body "$BASE/health")
  health=${health#*$'\n'}
  at_risk=$(jq -r '(.sessions.with_person // 0) + (.sessions.desktops // 0) + ((.sessions.signed_in // 0) - (.sessions.saved // 0))' <<<"$health" 2>/dev/null || echo 0)
  [[ ${at_risk:-0} -le 0 ]] || die "refusing: a sign-in began during preparation; a restart would end $at_risk ($(jq -c .sessions <<<"$health"))" 3
fi
PHASE=switching
if [[ $MODE == initial ]]; then
  "$SYSTEMCTL" stop "$NODE_UNIT"
  wait_stopped "$NODE_UNIT" || {
    READY_WHY="the Node gateway did not stop cleanly"
    false
  }
  # The state as the Node gateway left it. The Core never writes it; rollback checks that it is still the same.
  manifest "$LEGACY" >"$RELEASE_DIR/legacy.manifest"
  ln -sfn "$BIN" "$RELEASE_DIR/reach-core"
  MIGRATION_BACKUP=$BACKUPS/reach-core-state-$STAMP-premigrate
  as_aella "$BIN" migrate-state "$CONFIG_DIR/core.json" "$LEGACY" "$MIGRATION_BACKUP"
else
  "$SYSTEMCTL" stop "$CORE_UNIT"
  wait_stopped "$CORE_UNIT" || {
    READY_WHY="the running Core did not stop cleanly"
    false
  }
  # The Core is stopped, so this copy is quiet; it is what a failed upgrade or a later rollback keeps.
  backup_verified "$CORE_STATE" "$BACKUP"
  if native_history_present; then
    as_aella "$BIN" check-native-history "$CONFIG_DIR/core.json" ||
      recover "candidate cannot authenticate/read the stopped native intent history"
  fi
  # The same state in the form `reach-core restore-state` reads, so a failed upgrade can put it back.
  as_aella "$BIN" backup-state "$CONFIG_DIR/core.json" "$BACKUP-native"
  ln -sfn "$BIN" "$RELEASE_DIR/reach-core"
fi
"$SYSTEMCTL" start "$CORE_UNIT"

# ---- 6. Ready and stable, or back ----------------------------------------------------------------------------------
wait_ready "$CORE_UNIT" core_ready || recover "the Core did not become ready: $READY_WHY"
stable_for "$CORE_UNIT" core_ready || recover "the Core was not stable: $READY_WHY"
PHASE=done
trap - ERR
printf '%s\n' "$SHA" >"$RELEASE_DIR/current-sha"
log "reach-core $SHA is serving on $PORT (backup: $BACKUP); return to the Node gateway with rollback-core.sh"
