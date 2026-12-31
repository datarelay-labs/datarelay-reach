#!/bin/bash
# Development switch from the Node gateway to Reach Core (run as root on dev-atlas).
#
#   deploy-core.sh SHA
#   FIRST_CONFIG=/path/core.json deploy-core.sh SHA      on a host that never had a Core or the Node gateway
#   deploy-core.sh --recover   after a switch that was cut off (killed, power lost): finishes it when the new release serves
#                              and passes every check of a finished one, and brings back what served before otherwise
#
# Follows the development deploy rules: it refuses to run while an E2E marker exists or while a restart would end a sign-in
# that nothing brings back (and says whose), lets the calls under way finish before it stops the Core, backs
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
SHA=${1:?usage: deploy-core.sh SHA | --recover}
if [[ $SHA != --recover ]]; then
  [[ $SHA =~ ^[0-9a-f]{40}$ ]] || {
    echo "SHA must be 40 lowercase hex digits" >&2
    exit 2
  }
  WORKTREE=$(cd "$HERE/../../.." && pwd -P)
  [[ $(git -C "$WORKTREE" rev-parse HEAD) == "$SHA" ]] || { echo "candidate HEAD mismatch" >&2; exit 2; }
  dirty=$(git -C "$WORKTREE" status --porcelain --untracked-files=no)
  [[ -z $dirty ]] || { echo "candidate tree is dirty" >&2; exit 2; }
fi
# shellcheck source=deploy-lib.sh
source "$HERE/deploy-lib.sh"


BUILD_TARGET=${BUILD_TARGET:-/home/aella/cargo-target-release}
PREBUILT_BINARY=${PREBUILT_BINARY:-}
PREBUILT_WORKER=${PREBUILT_WORKER:-}
WORKER_TARGET=${WORKER_TARGET:-/home/aella/cargo-target-rdp-worker}
# The host that builds serves at the same time: the build takes what is left, and never more than half of the processors.
BUILD_NICE=(nice -n 19 ionice -c 3 env "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$((($(nproc) + 1) / 2))}")
PHASE=prepare   # prepare -> switching -> done; only "switching" has something to undo
MODE=initial    # initial (Node -> Core), first (nothing -> Core) or upgrade (Core -> newer Core)
FIRST_CONFIG=${FIRST_CONFIG:-}
PREVIOUS_RELEASE=""
RECOVERING=0
NEW=$CONFIG_DIR/candidate.json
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
  go_back
  end_switch
  exit 4
}

# Brings back what served before the switch, as far as its files prove it. The Core is stopped. Everything here can be done again
# when it is cut off itself.
go_back() {
  mkdir -p "$BACKUPS" 2>/dev/null
  if [[ $MODE == upgrade || $MODE == rollback ]]; then
    restore_previous
    log "verified previous release restored" >&2
    return 0
  fi
  if [[ $MODE == first ]]; then
    # Nothing served before, so nothing is started. What was put in place is taken back, and what the Core wrote is set
    # aside, so that the next try finds the host as this one did.
    [[ ! -e $LIVE ]] || mv -f "$LIVE" "$NEW"
    "$SYSTEMCTL" disable "$CORE_UNIT" >/dev/null 2>&1
    rm -f -- "$UNIT" "$RELEASE_DIR/reach-core"
    "$SYSTEMCTL" daemon-reload
    if [[ -e $CORE_STATE/state ]]; then mv "$CORE_STATE/state" "$CORE_STATE/state.failed-$STAMP"; fi
    log "the first installation was taken back; the configuration it tried is $NEW" >&2
    return 0
  fi
  local adoption_config=$LIVE
  if [[ ! -e $LIVE ]]; then adoption_config=$NEW; fi
  if native_history_present "$adoption_config" initial; then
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
    return 0
  fi
  log "CRITICAL: the Node gateway did not come back ($READY_WHY). Backup: ${BACKUP:-none}; see journalctl -u $NODE_UNIT" >&2
  exit 5
}

# After a switch that was cut off. What is there decides, not how far the script had come: the service may have been started by
# the host in the meantime.
recover_switch() {
  local rev pin config
  [[ -e $SWITCH ]] || { log "no switch was cut off here; nothing to do"; exit 0; }
  MODE=$(jq -er .mode "$SWITCH") && rev=$(jq -er .to.sha "$SWITCH") && pin=$(jq -r .to.pin "$SWITCH") &&
    config=$(jq -r .to.config "$SWITCH") && BACKUP=$(jq -r .backup "$SWITCH") && STAMP=$(jq -er .stamp "$SWITCH") ||
    die "$SWITCH cannot be read; nothing was changed" 6
  log "the switch of $STAMP was cut off (mode: $MODE, to $rev)"
  if [[ $MODE == edge ]]; then exec 9>&-; exec bash "$HERE/edge.sh" recover; fi
  # What a rollback goes to, and what is only started again, served before. A candidate has to pass whole.
  local way_back=""
  [[ $MODE != rollback && $MODE != restart ]] || way_back=1
  if "$SYSTEMCTL" is-active --quiet "$CORE_UNIT" && wait_ready "$CORE_UNIT" core_ready &&
    WAY_BACK=$way_back verify_loaded "$rev" "$config" "$pin" >/dev/null && stable_for "$CORE_UNIT" core_ready; then
    # Everything a finished switch is asked for holds: only the last lines of the script were missing.
    record_current "$rev"
    if [[ $MODE == first ]]; then "$SYSTEMCTL" enable "$CORE_UNIT"; fi
    end_switch
    log "reach-core $rev serves and passed every check: the switch is finished"
    exit 0
  fi
  case $MODE in
    upgrade | rollback)
      SET=$(jq -er .set "$SWITCH")
      # Asked before anything is stopped: files that contradict each other are for a person to look at.
      previous_ready || die "the release before cannot be proven ($SET); nothing was changed" 6
      if "$SYSTEMCTL" is-active --quiet "$CORE_UNIT" && core_ready && [[ $(digest "$LIVE") == "$OLD_HASH" ]] &&
        WAY_BACK=1 verify_loaded "$OLD" "$OLD_HASH" "$OLD_PIN" >/dev/null; then
        # It never stopped serving. It may have been asked to make room.
        if [[ -n $OLD_UNIT ]]; then install -m 0644 "$OLD_UNIT" "$UNIT" && "$SYSTEMCTL" daemon-reload; fi
        if can_drain; then DRAINED=1; resume_core; fi
        record_current "$OLD"
        end_switch
        log "reach-core $OLD never stopped serving; nothing was switched"
        exit 0
      fi ;;
    restart)
      # The same release: only the Core has to run again.
      "$SYSTEMCTL" start "$CORE_UNIT" && wait_ready "$CORE_UNIT" core_ready && stable_for "$CORE_UNIT" core_ready &&
        WAY_BACK=1 verify_loaded "$rev" "$config" "$pin" >/dev/null || die "reach-core $rev does not come up ($READY_WHY); look at journalctl -u $CORE_UNIT" 5
      end_switch
      log "reach-core $rev serves again"
      exit 0 ;;
    first | initial) ;;
    *) die "$SWITCH names no switch of this script; nothing was changed" 6 ;;
  esac
  "$SYSTEMCTL" stop "$CORE_UNIT" >/dev/null 2>&1 || true
  "$SYSTEMCTL" reset-failed "$CORE_UNIT" >/dev/null 2>&1 || true
  # The Node gateway of a first adoption may still hold the port: then it was never stopped.
  [[ $MODE == initial ]] && "$SYSTEMCTL" is-active --quiet "$NODE_UNIT" || wait_stopped "$CORE_UNIT" ||
    die "the Core did not stop cleanly; refusing fallback" 5
  set +e
  go_back
  set -e
  end_switch
  log "the switch was taken back"
  exit 0
}

on_error() {
  local line=$1
  if [[ $PHASE == switching ]]; then
    recover "command failed at line $line"
  fi
  log "ERROR: command failed at line $line (nothing had been switched yet)" >&2
  not_switched
}
# The Core that is still running takes calls again, and only then nothing is left to be finished.
not_switched() {
  resume_core || return 0
  [[ $SWITCHING == 0 ]] || end_switch
}
on_signal() {
  if [[ $PHASE == switching ]]; then
    recover "interrupted"
  fi
  not_switched
  exit 130
}
on_exit() {
  local status=$?
  # A deliberate `exit` (a refusal, a verification failure) while the Node gateway is stopped must not leave it down.
  if [[ $PHASE == switching && $RECOVERING == 0 ]]; then
    recover "stopped with status $status"
  fi
  [[ $PHASE != prepare ]] || not_switched
}
if [[ $SHA == --recover ]]; then
  take_lock
  recover_switch
fi
trap on_exit EXIT
trap 'on_error $LINENO' ERR
trap on_signal INT TERM HUP

# ---- 1. Rules, baseline, lock --------------------------------------------------------------------------------------
take_lock
no_switch_left
# A Core that can make room may have people connected to it: they wait a moment, and lose nothing. Anything else is only
# replaced while nobody is there.
ROOM=0
if "$SYSTEMCTL" is-active --quiet "$CORE_UNIT" && can_drain; then ROOM=1; fi
connections=$(port_connections)
[[ $ROOM == 1 || $connections -eq 0 ]] || die "refusing: $connections connection(s) on port $PORT" 3
[[ ! -e $E2E_MARKER ]] || die "refusing: an E2E is in progress ($E2E_MARKER)" 3

if "$SYSTEMCTL" is-active --quiet "$CORE_UNIT"; then
  MODE=upgrade
  if [[ -e $SET || -L $SET ]]; then
    valid_history_record "$SET" || die "invalid previous history record" 6
  fi
  PREVIOUS_RELEASE=$(readlink -f "$RELEASE_DIR/reach-core" || true)
  core_ready || die "refusing: the running Core is not healthy ($READY_WHY); fix or roll back first" 5
  # A restart ends every browser a person is signing in to or holds, every signed-in browser whose sign-in is not
  # saved, and every desktop session (a Windows sign-in is never saved); asking first keeps a deploy from costing anyone a sign-in. ALLOW_SESSION_LOSS=1 accepts the loss knowingly.
  check_session_risk
elif [[ -n $FIRST_CONFIG ]]; then
  MODE=first
  # Only where there is nothing to lose: whatever is found here belongs to an installation, and is not guessed about.
  for found in "$LIVE" "$UNIT" "$CORE_STATE/state" "$LEGACY"; do
    [[ ! -e $found && ! -L $found ]] || die "refusing a first installation: $found exists" 6
  done
  ! "$SYSTEMCTL" is-active --quiet "$NODE_UNIT" || die "refusing a first installation: $NODE_UNIT is running" 6
  [[ -z $("$SS" -Htln "( sport = :$PORT )") ]] || die "refusing a first installation: port $PORT is in use" 6
  [[ -f $FIRST_CONFIG ]] || die "no such configuration: $FIRST_CONFIG" 6
  [[ $(jq -r '.listen // empty' "$FIRST_CONFIG" 2>/dev/null) == "127.0.0.1:$PORT" ]] ||
    die "the configuration has to listen on 127.0.0.1:$PORT" 6
else
  "$SYSTEMCTL" is-active --quiet "$NODE_UNIT" ||
    die "refusing: neither gateway is running; start the one that is installed, or name FIRST_CONFIG on a host that has none" 5
  gateway_ready || die "refusing: the Node gateway is not ready ($READY_WHY)" 5
fi
log "mode: $MODE"

# ---- 2. Exact revision, built in a separate worktree ---------------------------------------------------------------
BIN=$RELEASE_DIR/reach-core.$SHA
install_owned -d -m 0755 "$RELEASE_DIR"
[[ $PREVIOUS_RELEASE != "$BIN" ]] || die "revision already active" 2
build_bundle "$SHA" "$WORKTREE/poc"
BUNDLE=$RELEASE_DIR/reach-worker.$SHA
PIN=$(cat "$BUNDLE/WORKER.sha256")
if [[ -n $PREBUILT_BINARY ]]; then
  install_owned -m 0755 "$PREBUILT_BINARY" "$BIN"
else
  (cd "$WORKTREE/poc/reach-core" && as_aella "${BUILD_NICE[@]}" env CARGO_TARGET_DIR="$BUILD_TARGET" cargo build --release --locked --offline -p reach-core)
  install_owned -m 0755 "$BUILD_TARGET/release/reach-core" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
fi
[[ -x $BIN ]] || die "release binary missing: $BIN" 6

# The Core refuses any RDP worker that is not the build pinned by its digest, so a configured worker is rebuilt from
# the deployed revision and pinned below (a stale binary from an older protocol cannot even say HELLO).
RDP_WORKER=""
if [[ -n $PREBUILT_WORKER || -z $PREBUILT_BINARY ]]; then
  RDP_WORKER=$RELEASE_DIR/reach-rdp-worker.$SHA
  if [[ -n $PREBUILT_WORKER ]]; then
    install_owned -m 0755 "$PREBUILT_WORKER" "$RDP_WORKER"
  else
    [[ -n $WORKTREE ]] || die "a configured RDP worker needs a source build (or PREBUILT_WORKER)" 6
    (cd "$WORKTREE/poc/rdp/worker" && as_aella "${BUILD_NICE[@]}" env CARGO_TARGET_DIR="$WORKER_TARGET" cargo build --release --locked --offline)
    install_owned -m 0755 "$WORKER_TARGET/release/reach-rdp-worker" "$RDP_WORKER.new"
    mv -f "$RDP_WORKER.new" "$RDP_WORKER"
  fi
  digest "$RDP_WORKER" >"$RDP_WORKER.sha256"
  [[ -x $RDP_WORKER ]] || die "RDP worker missing: $RDP_WORKER" 6
fi
(cd "$RELEASE_DIR" && sha256sum "reach-core.$SHA" >"reach-core.$SHA.sha256")
log "release $BIN ($(cut -c1-12 "$RELEASE_DIR/reach-core.$SHA.sha256"))"

# ---- 3. Configuration and pre-flight -------------------------------------------------------------------------------
install_owned -d -m 0700 "$CONFIG_DIR"
# The Core's state parent is what StateDirectory= creates at first start; the pre-flight needs it now.
install_owned -d -m 0700 "$CORE_STATE"
if [[ $MODE == first ]]; then
  # A key an earlier try made was never used for anything that is kept.
  if [[ ! -e $CONFIG_DIR/session-state.key ]]; then
    install_owned -m 0600 /dev/null "$CONFIG_DIR/session-state.key"
    head -c 32 /dev/urandom >"$CONFIG_DIR/session-state.key"
  fi
elif [[ ! -e $CONFIG_DIR/session-state.key ]]; then
  # The session key must be the legacy one so saved sign-ins stay readable.
  install_owned -m 0600 "$LEGACY/session-state/state.key" "$CONFIG_DIR/session-state.key"
fi
if [[ $MODE == upgrade && ! -f $LIVE ]]; then die "missing live configuration" 6; fi
BASE_CONFIG=${FIRST_CONFIG:-$HERE/core.dev.example.json}
if [[ -e $LIVE ]]; then
  [[ $(stat -c %a "$LIVE") == 600 ]] || die "config must have mode 0600" 6
  BASE_CONFIG=$LIVE
  if [[ $MODE == upgrade ]]; then
    receipt=$RELEASE_DIR/config.${PREVIOUS_RELEASE##*.}.sha256
    if [[ -e $receipt || $(jq -r '.worker_manifest_sha256 // empty' "$LIVE") != "" ]]; then
      [[ $(digest "$LIVE") == "$(cat "$receipt")" ]] || die "unverified config drift" 6
    fi
  fi
fi
[[ $(stat -c %a "$CONFIG_DIR/session-state.key") == 600 ]] || die "key must have mode 0600" 6
[[ $(stat -c %s "$CONFIG_DIR/session-state.key") == 32 ]] || die "the session key must be exactly 32 bytes" 6
if [[ -e $LEGACY/session-state/state.key ]]; then
  cmp -s "$LEGACY/session-state/state.key" "$CONFIG_DIR/session-state.key" ||
    die "the Core session key differs from the legacy one; saved sign-ins would be unreadable" 6
fi
rdp_hash=""
if [[ -n $RDP_WORKER ]]; then rdp_hash=$(digest "$RDP_WORKER"); fi
install_owned -m 0600 /dev/null "$NEW"
# Preserve deployment policy and state bindings. Executable selection is entirely candidate-owned.
jq --arg worker "$RDP_WORKER" --arg digest "$rdp_hash" --arg node "$NODE" --arg ssl "$OPENSSL" \
   --arg script "$BUNDLE/worker-host/worker_main.mjs" --arg pin "$PIN" '
   .node=$node | .openssl=$ssl | .worker_script=$script | .worker_manifest_sha256=$pin |
   if .rdp then .rdp.worker=$worker | .rdp.worker_sha256=$digest else . end' "$BASE_CONFIG" >"$NEW" || die "invalid configuration" 6
if [[ $MODE == first ]]; then
  # Where the state and its key lie is this script's to say.
  jq --arg state "$CORE_STATE/state" --arg key "$CONFIG_DIR/session-state.key" \
    '.state_dir=$state | .state_key_file=$key' "$NEW" >"$NEW.bound" && cat "$NEW.bound" >"$NEW"
  rm -f -- "$NEW.bound"
fi
NEW_HASH=$(digest "$NEW")
verify_files "$SHA" "$NEW" "$PIN" || die "candidate verification failed" 6
if [[ $MODE != upgrade ]]; then
  if native_history_present "$NEW" initial; then die "refusing legacy adoption over existing native intent history" 6; fi
else
  history_check "$BIN" "$NEW" || die "candidate cannot authenticate/read native intent history" 6
fi

# ---- 4. Verified backup --------------------------------------------------------------------------------------------
install_owned -d -m 0700 "$BACKUPS"
if [[ $MODE == first ]]; then
  BACKUP="none, there was nothing"
elif [[ $MODE == initial ]]; then
  BACKUP=$BACKUPS/isoc-mcp-state-$STAMP-predeploy-core-${SHA:0:7}
  backup_verified "$LEGACY" "$BACKUP"
else
  BACKUP=$BACKUPS/reach-core-state-$STAMP-preupgrade-${SHA:0:7}
  prev=${PREVIOUS_RELEASE##*.}
  [[ $prev =~ ^[a-f0-9]{40}$ && $PREVIOUS_RELEASE == "$RELEASE_DIR/reach-core.$prev" ]] || die "unknown previous release" 6
  [[ $(cat "$RELEASE_DIR/current-sha") == "$prev" ]] || die "inconsistent prior revision" 6
  old_cfg=$LIVE
  old_pin=$(jq -r '.worker_manifest_sha256 // empty' "$LIVE")
  if [[ -z $old_pin ]]; then
    # Legacy binaries reject unknown config fields. Bind their fallback externally in previous.set.
    old_dir=$RELEASE_DIR/reach-worker.$prev
    if [[ ! -e $old_dir/WORKER.json ]]; then
      prior=$(mktemp -d "$WORKTREE/prior.XXXXXXXX")
      chmod 0755 "$prior"
      git -C "$WORKTREE" archive "$prev" poc | tar -x -C "$prior"
      build_bundle "$prev" "$prior/poc"
      rm -rf -- "$prior"
    fi
    old_pin=$(cat "$old_dir/WORKER.sha256")
    old_cfg=$CONFIG_DIR/legacy.json
    install_owned -m 0600 /dev/null "$old_cfg"
    jq --arg script "$old_dir/worker-host/worker_main.mjs" --arg node "$NODE" --arg ssl "$OPENSSL" \
      '.worker_script=$script | .node=$node | .openssl=$ssl | del(.worker_manifest_sha256)' "$LIVE" >"$old_cfg"
  fi
  [[ $(readlink "${PROC_ROOT:-/proc}/$(unit_show MainPID "$CORE_UNIT")/exe") == "$PREVIOUS_RELEASE" ]] ||
    die "running Core and previous release disagree" 6
  # Verify the staged record before replacing an existing rollback set.
  published_set=$SET
  SET=$SET.pending
  save_previous "$prev" "$old_cfg" "$old_pin"
fi

# ---- 5. Switch -----------------------------------------------------------------------------------------------------
# Nothing may have connected or started an E2E while the build and the backup ran.
# A client's HTTP connection to the Core is short but not instant, so the switch waits (bounded) for the port to be quiet instead of
# refusing on the first connection it sees; the guards themselves are unchanged: connections 0, no E2E, and no sign-in a restart
# would lose (the count is read again here, because a person can sign in while the build runs).
quiet_waited=0
until [[ ($ROOM == 1 || $(port_connections) -eq 0) && ! -e $E2E_MARKER ]]; do
  [[ -e $E2E_MARKER ]] && die "refusing: an E2E started during preparation" 3
  ((quiet_waited >= SWITCH_QUIET_WAIT)) && die "refusing: a client stayed connected during preparation" 3
  sleep 1
  quiet_waited=$((quiet_waited + 1))
done
if [[ $MODE == upgrade ]]; then
  previous_ready || die "previous release cannot be restored" 6
  # What is at risk is asked before anybody is made to wait, and again when nothing can change any more.
  check_session_risk
  if [[ $ROOM == 1 ]]; then
    # From here on the running Core takes no calls: also that is something a script that is killed must not leave as it is.
    begin_switch "$MODE" "$SET" "$SHA" "$PIN" "$NEW_HASH"
    drain_core
    check_session_risk
  fi
  [[ ($ROOM == 1 || $(port_connections) -eq 0) && ! -e $E2E_MARKER ]] || die "busy after verification" 3
fi
[[ $(digest "$NEW") == "$NEW_HASH" ]] || die "candidate config changed" 6
if [[ $MODE == upgrade ]]; then
  pending_set=$SET
  cp -p "$SET" "$published_set.new"
  mv -f "$published_set.new" "$published_set"
  SET=$published_set
fi
begin_switch "$MODE" "$SET" "$SHA" "$PIN" "$NEW_HASH"
if [[ $MODE == upgrade ]]; then rm -f -- "$pending_set"; fi
PHASE=switching
install_unit
"$SYSTEMCTL" daemon-reload
if [[ $MODE == first ]]; then
  mv -f "$NEW" "$LIVE"
  ln -sfn "$BIN" "$RELEASE_DIR/reach-core"
elif [[ $MODE == initial ]]; then
  "$SYSTEMCTL" stop "$NODE_UNIT"
  wait_stopped "$NODE_UNIT" || {
    READY_WHY="the Node gateway did not stop cleanly"
    false
  }
  # The state as the Node gateway left it. The Core never writes it; rollback checks that it is still the same.
  manifest "$LEGACY" >"$RELEASE_DIR/legacy.manifest"
  mv -f "$NEW" "$LIVE"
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
  history_check "$BIN" "$NEW" || recover "candidate cannot authenticate/read the stopped native intent history"
  # Manual recovery copy only. Code rollback always keeps current state.
  as_aella "$BIN" backup-state "$NEW" "$BACKUP-native"
  mv -f "$NEW" "$LIVE"
  ln -sfn "$BIN" "$RELEASE_DIR/reach-core"
fi
"$SYSTEMCTL" start "$CORE_UNIT"

# ---- 6. Ready and stable, or back ----------------------------------------------------------------------------------
wait_ready "$CORE_UNIT" core_ready || recover "the Core did not become ready: $READY_WHY"
stable_for "$CORE_UNIT" core_ready || recover "the Core was not stable: $READY_WHY"
verify_loaded "$SHA" "$NEW_HASH" "$PIN" || recover "loaded release mismatch"
record_current "$SHA"
# A host that is started again starts its Core again.
if [[ $MODE == first ]]; then "$SYSTEMCTL" enable "$CORE_UNIT"; fi
end_switch
PHASE=done
trap - ERR
case $MODE in
  upgrade) BACK="deploy the earlier SHA to go back to it" ;;
  first) BACK="there is no earlier release to go back to" ;;
  *) BACK="return to the Node gateway with rollback-core.sh" ;;
esac
log "reach-core $SHA is serving on $PORT (backup: $BACKUP); $BACK"
log "$(find "$BACKUPS" -maxdepth 1 -name 'reach-core-state-*' ! -name '*.manifest' | wc -l) copies of the state are kept in $BACKUPS; none is removed by itself"
