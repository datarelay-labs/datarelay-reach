#!/bin/bash
# Returns dev-atlas from Reach Core to the Node gateway (run as root).
#
#   rollback-core.sh
#
# The Core never writes the Node gateway's state directory (migrate-state only reads it), so the Node gateway starts on
# exactly the state it was stopped with. This script proves that before it starts the Node gateway, and it never
# deletes anything: whatever the Core changed while it served is backed up (verified) and reported, so the owner can
# decide what to carry over. There is no reverse migration; sign-ins or grants created while the Core served have to be
# made again on the Node gateway.
set -eEuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=deploy-lib.sh
source "$HERE/deploy-lib.sh"

take_lock
no_switch_left
if [[ ${1:-} == --previous-release ]]; then
  [[ -e $SET || -L $SET ]] || die "there is no earlier release here to go back to" 6
  ROOM=0
  if can_drain; then ROOM=1; fi
  trap 'resume_core || true' EXIT
  [[ ($ROOM == 1 || $(port_connections) -eq 0) && ! -e $E2E_MARKER ]] || die "busy; refusing rollback" 3
  check_session_risk
  previous_ready || die "previous set incompatible with current state; refusing rollback" 6
  # Its fixes go with the release that serves. That is a decision, and never the default.
  serving=$(security_level "$RELEASE_DIR/reach-core")
  before=$(security_level "$RELEASE_DIR/reach-core.$OLD")
  if ((before < serving)) && [[ ${2:-} != --accept-older-security ]]; then
    die "the release before lacks security fixes this one has (level $before, now $serving); refusing rollback. If it has to be, say --accept-older-security" 6
  fi
  if [[ $ROOM == 1 ]]; then drain_core; fi
  check_session_risk
  [[ ($ROOM == 1 || $(port_connections) -eq 0) && ! -e $E2E_MARKER ]] || die "busy after verification" 3
  # What serves now is kept as a verified set of its own: when the one before does not come up, this one comes back.
  serving=$(cat "$RELEASE_DIR/current-sha")
  pin=$(jq -r '.worker_manifest_sha256 // empty' "$LIVE")
  (SET=$RELEASE_DIR/serving.set SHA=rollback-$serving BACKUP=none
    save_previous "$serving" "$LIVE" "${pin:-$(cat "$RELEASE_DIR/reach-worker.$serving/WORKER.sha256")}") ||
    die "what serves now cannot be kept to come back to; refusing rollback" 6
  begin_switch rollback "$RELEASE_DIR/serving.set" "$OLD" "$OLD_PIN" "$OLD_HASH"
  DRAINED=0
  "$SYSTEMCTL" stop "$CORE_UNIT"
  wait_stopped "$CORE_UNIT" || die "Core did not stop" 5
  if (restore_previous); then
    end_switch
    log "verified previous Core release restored"
    exit 0
  fi
  log "the previous release does not serve; the one that was serving comes back" >&2
  "$SYSTEMCTL" stop "$CORE_UNIT" >/dev/null 2>&1 || true
  "$SYSTEMCTL" reset-failed "$CORE_UNIT" >/dev/null 2>&1 || true
  wait_stopped "$CORE_UNIT" || die "Core did not stop; see deploy-core.sh --recover" 5
  SET=$RELEASE_DIR/serving.set
  restore_previous
  end_switch
  die "not rolled back: reach-core $serving serves again" 4
fi
[[ $# == 0 ]] || die "unknown rollback mode" 2
# A host that was installed without the Node gateway has nothing to return to. Say so before anything is stopped.
[[ -d $LEGACY ]] || die "refusing Node rollback: there is no Node gateway on this host ($LEGACY); for the previous Core use --previous-release" 6
# Never knowingly stop a healthy service to switch to a runtime which does
# not share the durable intent history.
if native_history_present; then
  die "refusing Node rollback: native intent history exists or cannot be excluded" 6
fi
connections=$(port_connections)
[[ $connections -eq 0 ]] || log "warning: $connections connection(s) on port $PORT will be cut"
[[ ! -e $E2E_MARKER ]] || log "warning: an E2E marker exists ($E2E_MARKER)"

# 1. Stop the Core and make sure it is gone (port free) before anything else touches the state.
"$SYSTEMCTL" stop "$CORE_UNIT" || true
"$SYSTEMCTL" reset-failed "$CORE_UNIT" >/dev/null 2>&1 || true
wait_stopped "$CORE_UNIT" || die "the Core did not stop; not starting the Node gateway on a busy port" 5

# 2. What the Core changed since the switch is kept: a verified copy of its state, plus a report.
REPORT=""
if [[ -d $CORE_STATE ]]; then
  install ${INSTALL_OWNER:+$INSTALL_OWNER} -d -m 0700 "$BACKUPS"
  CORE_BACKUP=$BACKUPS/reach-core-state-$STAMP-prerollback
  backup_verified "$CORE_STATE" "$CORE_BACKUP"
  if [[ -d $CORE_STATE/state/metadata ]]; then
    changed=0
    added=0
    while IFS= read -r -d '' file; do
      relative=${file#"$CORE_STATE/state/metadata/"}
      if [[ ! -e $LEGACY/$relative ]]; then
        added=$((added + 1))
      elif ! cmp -s "$file" "$LEGACY/$relative"; then
        changed=$((changed + 1))
      fi
    done < <(find "$CORE_STATE/state/metadata" -type f -print0)
    REPORT="$added file(s) exist only in the Core state and $changed differ from the Node state"
  fi
  log "Core state kept at $CORE_STATE and backed up at $CORE_BACKUP${REPORT:+ ($REPORT)}"
fi

# 3. The legacy state must be what the deploy left. A difference is reported loudly but does not block the way back.
if [[ -s $RELEASE_DIR/legacy.manifest && -d $LEGACY ]]; then
  if [[ $(manifest "$LEGACY") == "$(cat "$RELEASE_DIR/legacy.manifest")" ]]; then
    log "the Node state is unchanged since the switch"
  else
    log "WARNING: the Node state differs from the one the switch left (the pre-deploy backups are in $BACKUPS)" >&2
  fi
fi

# Recheck after shutdown: a late reservation could have been written after
# the first check. Keep the backup and restore the same compatible Core only.
if native_history_present; then
  log "refusing Node rollback: native intent history appeared during shutdown" >&2
  if [[ -x $RELEASE_DIR/reach-core ]] && history_check "$RELEASE_DIR/reach-core" "$LIVE"; then
    "$SYSTEMCTL" start "$CORE_UNIT"
    wait_ready "$CORE_UNIT" core_ready || die "compatible Core did not become ready" 5
  fi
  exit 6
fi

# 4. Start the Node gateway and require the same readiness a client needs, held for a few seconds.
"$SYSTEMCTL" start "$NODE_UNIT"
if wait_ready "$NODE_UNIT" gateway_ready && stable_for "$NODE_UNIT" gateway_ready; then
  rm -f "$RELEASE_DIR/current-sha"
  log "the Node gateway is serving again"
  exit 0
fi
log "the Node gateway did not become healthy ($READY_WHY); check: journalctl -u $NODE_UNIT" >&2
exit 1
