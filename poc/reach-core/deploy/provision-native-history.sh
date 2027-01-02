#!/bin/bash
# First use of native writes on dev-atlas (run as root): creates the empty native intent history once.
#
#   provision-native-history.sh --first-use
#
# Every native write is recorded in that history before it is sent, so a Core without one refuses to write. Creating it
# is the owner's decision: afterwards the Node gateway fallback is refused for good (deploy-lib.sh), and only a Core that
# can read the history may serve. It never enables a write by itself; `native_write_tenants` still decides that.
# An existing, damaged or uncertain history is refused, never replaced.
set -eEuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=deploy-lib.sh
source "$HERE/deploy-lib.sh"

[[ $# == 1 && $1 == --first-use ]] || die "usage: provision-native-history.sh --first-use" 2
BIN=$(readlink -f "$RELEASE_DIR/reach-core")
SHA=$(cat "$RELEASE_DIR/current-sha")
BACKUP=$BACKUPS/reach-core-state-$STAMP-preprovision-${SHA:0:7}

idle() {
  [[ $(port_connections) -eq 0 ]] || die "refusing: connection(s) on port $PORT" 3
  [[ ! -e $E2E_MARKER ]] || die "refusing: an E2E is in progress ($E2E_MARKER)" 3
  check_session_risk
}
serve() {
  "$SYSTEMCTL" start "$CORE_UNIT"
  wait_ready "$CORE_UNIT" core_ready && stable_for "$CORE_UNIT" core_ready
}

take_lock
no_switch_left
[[ $BIN == "$RELEASE_DIR/reach-core.$SHA" ]] || die "inconsistent serving revision" 6
[[ $(digest "$LIVE") == "$(cat "$RELEASE_DIR/config.$SHA.sha256")" ]] || die "unverified config drift" 6
"$SYSTEMCTL" is-active --quiet "$CORE_UNIT" && core_ready || die "refusing: the running Core is not healthy ($READY_WHY)" 5
native_history_present && die "refusing: native intent history exists or cannot be excluded" 6
install_owned -d -m 0700 "$BACKUPS"
idle

# The Core is down from here on. Whatever happens, the same release is started again; when this script is killed, by
# deploy-core.sh --recover.
begin_switch restart "" "$SHA" "$(jq -r '.worker_manifest_sha256 // empty' "$LIVE")" "$(digest "$LIVE")"
trap 'trap - ERR EXIT INT TERM HUP; if serve; then end_switch; else log "the Core did not become ready; investigate" >&2; fi; exit 5' ERR INT TERM HUP
"$SYSTEMCTL" stop "$CORE_UNIT"
wait_stopped "$CORE_UNIT"
made=0
if as_aella "$BIN" provision-native-history "$LIVE" "$BACKUP" --first-use; then made=1; fi
trap - ERR
serve || die "the Core did not become ready ($READY_WHY); state before this step: $BACKUP" 5
end_switch
[[ $made == 1 ]] || die "not provisioned; the same release is serving again" 4
history_check "$BIN" "$LIVE" && [[ $HISTORY == verified ]] || die "the new history could not be verified" 6
log "native intent history created; reach-core $SHA is serving (backup: $BACKUP)"
