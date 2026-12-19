#!/bin/bash
# Runs deploy-core.sh and rollback-core.sh against stand-ins for systemctl, curl, ss and journalctl, in a temporary
# directory. Nothing real is touched; it needs no privileges.
#
#   test-deploy.sh            (prints one line per check and "ALL OK", or the failures and exit status 1)
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SHA1=1111111111111111111111111111111111111111
SHA2=2222222222222222222222222222222222222222
failures=0
checks=0

ok() { # DESCRIPTION CONDITION-COMMAND...
  local description=$1
  shift
  checks=$((checks + 1))
  if "$@"; then
    echo "ok   $description"
  else
    echo "FAIL $description"
    failures=$((failures + 1))
  fi
}
is() { [[ $1 == "$2" ]]; }
active() { [[ -e $S/active.$1 ]]; }
inactive() { [[ ! -e $S/active.$1 ]]; }

TEMPS=()
trap 'rm -rf "${TEMPS[@]}"' EXIT
WORKER_FILE=""

setup() {
  WORKER_FILE=""
  T=$(mktemp -d)
  TEMPS+=("$T")
  S=$T/sys
  mkdir -p "$S" "$T/bin" "$T/legacy/session-state" "$T/legacy/oauth" "$T/etc" "$T/units"
  head -c 32 /dev/zero >"$T/legacy/session-state/state.key"
  chmod 600 "$T/legacy/session-state/state.key"
  echo '{"grant":1}' >"$T/legacy/oauth/grants.json"
  echo 'export {}' >"$T/worker.mjs"
  printf '{"node":"/bin/true","worker_script":"%s","state_dir":"%s"}' "$T/worker.mjs" "$T/core-state/state" >"$T/etc/core.json"
  chmod 600 "$T/etc/core.json"
  touch "$S/active.isoc-mcp-dev.service"

  cat >"$T/bin/systemctl" <<'EOF'
#!/bin/bash
S=$T/sys
cmd=$1; shift
case $cmd in
  is-active) [[ ${1:-} == --quiet ]] && shift; [[ -e $S/active.$1 ]] ;;
  start)
    [[ -e $S/start_fails.$1 ]] && exit 1
    touch "$S/active.$1"
    if [[ $1 == reach-core-dev.service ]]; then
      rm -f "$S/active.isoc-mcp-dev.service"
      if grep -q BADRELEASE "$(readlink -f "$RELEASE_DIR/reach-core")"; then touch "$S/core_unhealthy"; else rm -f "$S/core_unhealthy"; fi
    else
      rm -f "$S/active.reach-core-dev.service"
    fi ;;
  stop) rm -f "$S/active.$1" ;;
  reset-failed|daemon-reload) ;;
  show)
    shift   # -p
    prop=$1; shift; shift   # PROP --value
    unit=$1
    case $prop in
      MainPID) echo 4242 ;;
      NRestarts)
        n=$(cat "$S/restarts.$unit" 2>/dev/null || echo 0)
        if [[ -e $S/flap.$unit ]]; then n=$((n + 1)); echo "$n" >"$S/restarts.$unit"; fi
        echo "$n" ;;
    esac ;;
esac
EOF
  cat >"$T/bin/curl" <<'EOF'
#!/bin/bash
S=$T/sys
out=/dev/stdout; dump=""; fmt=""
while (($#)); do
  case $1 in
    -o) out=$2; shift ;;
    -D) dump=$2; shift ;;
    -w) fmt=$2; shift ;;
    -X|-H|-d|--max-time) shift ;;
    -sS|-s) ;;
    *) url=$1 ;;
  esac
  shift
done
if [[ -e $S/active.reach-core-dev.service ]]; then who=core
elif [[ -e $S/active.isoc-mcp-dev.service ]]; then who=node
else exit 7; fi
path=${url#http://127.0.0.1:*}; path=/${path#*/}
status=200; body=''
case $path in
  /.well-known/oauth-protected-resource) body='{"resource":"https://dp"}' ;;
  /.well-known/oauth-authorization-server) body='{"token_endpoint":"https://dp/token"}' ;;
  /mcp) status=401; body='{"error":"authentication_required"}' ;;
  /native-login/member/) body='<html></html>' ;;
  /health) if [[ $who == core && ! -e $S/core_unhealthy ]]; then
      if [[ -e $S/sessions ]]; then body="{\"status\":\"ok\",\"sessions\":$(cat "$S/sessions")}"; else body='{"status":"ok","sessions":{"with_person":0,"signed_in":0,"saved":0,"desktops":0}}'; fi
    else status=404; fi ;;
esac
if [[ $who == node && -e $S/node_unready && $path == /.well-known/oauth-protected-resource ]]; then status=503; fi
if [[ $who == core && -e $S/core_unhealthy && $path == /.well-known/oauth-protected-resource ]]; then status=503; fi
[[ -n $dump ]] && printf 'HTTP/1.1 %s\r\nWWW-Authenticate: Bearer resource_metadata="x"\r\n\r\n' "$status" >"$dump"
if [[ $out == /dev/null ]]; then :; else printf '%s' "$body" >"$out"; fi
[[ -n $fmt ]] && printf '%b' "${fmt//%\{http_code\}/$status}"
exit 0
EOF
  cat >"$T/bin/ss" <<'EOF'
#!/bin/bash
S=$T/sys
if [[ " $* " == *" -Htln "* ]]; then
  if [[ -e $S/active.reach-core-dev.service || -e $S/active.isoc-mcp-dev.service ]]; then echo "LISTEN 0 128 127.0.0.1:18999"; fi
else
  [[ -e $T/connections ]] && cat "$T/connections"
fi
exit 0
EOF
  cat >"$T/bin/journalctl" <<'EOF'
#!/bin/bash
[[ -e $T/journal ]] && cat "$T/journal"
exit 0
EOF
  cat >"$T/release-good" <<'EOF'
#!/bin/bash
case $1 in
  check-config) [[ -e $T/fail_check ]] && { echo refused >&2; exit 1; }; echo "Configuration OK" ;;
  check-native-history) [[ -e $T/reject_history ]] && exit 1; [[ -e $T/reject_previous_history && $0 == *1111111111111111111111111111111111111111 ]] && exit 1; echo "Native intent history compatible and authenticated" ;;
  migrate-state) [[ -e $T/fail_migrate ]] && exit 1; mkdir -p "$4"; echo migrated ;;
  backup-state) [[ -e $T/fail_backup ]] && exit 1; mkdir -p "$3"; echo backed-up ;;
esac
EOF
  sed 's/^#!\/bin\/bash$/#!\/bin\/bash\n# BADRELEASE/' "$T/release-good" >"$T/release-bad"
  chmod +x "$T"/bin/* "$T/release-good" "$T/release-bad"
  export T
}

run_deploy() { # SHA [binary]
  (
    export PATH="$T/bin:$PATH" SYSTEMCTL=systemctl CURL=curl SS=ss JOURNALCTL=journalctl
    export PORT=18999 LEGACY=$T/legacy CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
    export BACKUPS=$T/bk E2E_MARKER=$T/e2e LOCK_FILE=$T/lock UNIT_DIR=$T/units INSTALL_OWNER= RUN_AS=
    export READY_TIMEOUT=3 STABLE_SECONDS=2 STOP_TIMEOUT=3 PREBUILT_BINARY=${2:-$T/release-good} PREBUILT_WORKER=$WORKER_FILE
    export RELEASE_DIR
    bash "$HERE/deploy-core.sh" "$1"
  ) >"$T/out" 2>&1
  RC=$?
}
run_rollback() {
  (
    export PATH="$T/bin:$PATH" SYSTEMCTL=systemctl CURL=curl SS=ss JOURNALCTL=journalctl
    export PORT=18999 LEGACY=$T/legacy CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
    export BACKUPS=$T/bk E2E_MARKER=$T/e2e LOCK_FILE=$T/lock UNIT_DIR=$T/units INSTALL_OWNER=
    export READY_TIMEOUT=3 STABLE_SECONDS=2 STOP_TIMEOUT=3
    bash "$HERE/rollback-core.sh"
  ) >"$T/out" 2>&1
  RC=$?
}
backups() { find "$T/bk" -maxdepth 1 -mindepth 1 -name "$1" -not -name '*.manifest' 2>/dev/null | wc -l; }
mentions() { grep -q -- "$1" "$T/out"; }

echo "== a clean first deploy"
setup
run_deploy $SHA1
ok "exit status 0" is "$RC" 0
ok "the Core is running and the Node gateway is stopped" bash -c "[[ -e $S/active.reach-core-dev.service && ! -e $S/active.isoc-mcp-dev.service ]]"
ok "the release link points at the new binary" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA1"
ok "a verified backup of the legacy state exists with its manifest" is "$(backups 'isoc-mcp-state-*-predeploy-core-1111111')$(ls "$T"/bk/isoc-mcp-state-*.manifest 2>/dev/null | wc -l)" "11"
ok "the legacy state is untouched" is "$(cat "$T/legacy/oauth/grants.json")" '{"grant":1}'
ok "the key was copied with mode 0600" is "$(stat -c %a "$T/etc/session-state.key")" 600
ok "the legacy manifest was recorded" test -s "$T/rel/legacy.manifest"
ok "the current revision was recorded" is "$(cat "$T/rel/current-sha")" $SHA1

echo "== refusals leave everything as it was"
setup
echo "ESTAB 0 0 127.0.0.1:18999 127.0.0.1:5555" >"$T/connections"
run_deploy $SHA1
ok "a connected client: exit 3" is "$RC" 3
ok "the Node gateway keeps running" active isoc-mcp-dev.service
ok "no backup was made" is "$(backups '*')" 0
setup
touch "$T/e2e"
run_deploy $SHA1
ok "an E2E marker: exit 3" is "$RC" 3
ok "the Node gateway keeps running (marker)" active isoc-mcp-dev.service
setup
touch "$S/node_unready"
run_deploy $SHA1
ok "an unhealthy baseline: exit 5" is "$RC" 5
ok "nothing was stopped" active isoc-mcp-dev.service

echo "== pre-flight failures happen before the Node gateway is stopped"
setup
touch "$T/fail_check"
run_deploy $SHA1
ok "a refused configuration stops the deploy" test "$RC" -ne 0
ok "the Node gateway keeps running (check-config)" active isoc-mcp-dev.service
ok "no backup was made (check-config)" is "$(backups '*')" 0
setup
printf 'short' >"$T/legacy/session-state/state.key"
rm -f "$T/etc/session-state.key"
run_deploy $SHA1
ok "a session key that is not 32 bytes stops the deploy" test "$RC" -ne 0
ok "the Node gateway keeps running (key)" active isoc-mcp-dev.service

echo "== failures after the stop bring the Node gateway back"
setup
touch "$T/fail_migrate"
run_deploy $SHA1
ok "a failed state migration: exit 4" is "$RC" 4
ok "the Node gateway is serving again (migration)" bash -c "[[ -e $S/active.isoc-mcp-dev.service && ! -e $S/active.reach-core-dev.service ]]"
ok "the legacy state is intact (migration)" is "$(cat "$T/legacy/oauth/grants.json")" '{"grant":1}'
ok "the backup is kept (migration)" is "$(backups 'isoc-mcp-state-*')" 1
setup
touch "$S/start_fails.reach-core-dev.service"
run_deploy $SHA1
ok "a Core that does not start: exit 4" is "$RC" 4
ok "the Node gateway is serving again (start)" active isoc-mcp-dev.service
setup
run_deploy $SHA1 "$T/release-bad"
ok "a Core that starts but is not ready: exit 4" is "$RC" 4
ok "the Node gateway is serving again (not ready)" bash -c "[[ -e $S/active.isoc-mcp-dev.service && ! -e $S/active.reach-core-dev.service ]]"
ok "the failure is explained" mentions "did not become ready"
setup
touch "$S/flap.reach-core-dev.service"
run_deploy $SHA1
ok "a Core that keeps restarting: exit 4" is "$RC" 4
ok "the Node gateway is serving again (flapping)" active isoc-mcp-dev.service
setup
echo "thread 'main' panicked at x" >"$T/journal"
run_deploy $SHA1
ok "a Core that logs a panic: exit 4" is "$RC" 4
ok "the Node gateway is serving again (panic)" active isoc-mcp-dev.service
setup
touch "$S/start_fails.reach-core-dev.service" "$S/start_fails.isoc-mcp-dev.service"
run_deploy $SHA1
ok "when the Node gateway cannot come back either: exit 5 and the backup is named" bash -c "[[ $RC == 5 ]] && grep -q 'CRITICAL' $T/out && grep -q 'Backup: ' $T/out"

echo "== an upgrade does not cost anyone a sign-in unasked"
setup
run_deploy $SHA1
echo '{"desktops":0,"signed_in":2,"saved":1,"with_person":0}' >"$S/sessions"
run_deploy $SHA2
ok "a signed-in browser whose sign-in is not saved: exit 3" is "$RC" 3
ok "the Core keeps serving the old release" bash -c "[[ \$(readlink '$T/rel/reach-core') == '$T/rel/reach-core.$SHA1' && -e $S/active.reach-core-dev.service ]]"
echo '{"desktops":0,"signed_in":1,"saved":1,"with_person":1}' >"$S/sessions"
run_deploy $SHA2
ok "a person in the middle of signing in: exit 3" is "$RC" 3
echo '{"desktops":0,"signed_in":1,"saved":1,"with_person":0,"login_wait":1,"authenticating":0}' >"$S/sessions"
run_deploy $SHA2
ok "a sign-in page nobody started (past its link's time) holds nothing: the upgrade goes ahead" is "$RC" 0
setup
run_deploy $SHA1
echo '{"desktops":0,"signed_in":1,"saved":1,"with_person":1,"login_wait":1,"authenticating":0}' >"$S/sessions"
run_deploy $SHA2
ok "a sign-in link handed out a moment ago is still a person's: exit 3" is "$RC" 3
echo '{"desktops":0,"signed_in":1,"saved":1,"with_person":1,"login_wait":0,"authenticating":1}' >"$S/sessions"
run_deploy $SHA2
ok "a person who started signing in is never let go: exit 3" is "$RC" 3
for counts in 'null' '{"signed_in":0,"saved":0,"with_person":0}' \
    '{"signed_in":0,"saved":1,"with_person":0,"desktops":1}' \
    '{"signed_in":0,"saved":0,"with_person":0,"desktops":"unknown"}'; do
  echo "$counts" >"$S/sessions"
  run_deploy $SHA2
  ok "incomplete or inconsistent session counts refuse upgrade: $counts" is "$RC" 3
done
echo '{"signed_in":1,"saved":1,"with_person":0,"desktops":1}' >"$S/sessions"
run_deploy $SHA2
ok "an open desktop session (a Windows sign-in is never saved): exit 3" is "$RC" 3
echo '{"desktops":0,"signed_in":3,"saved":3,"with_person":0}' >"$S/sessions"
run_deploy $SHA2
ok "every sign-in saved and no desktop open: the upgrade goes ahead" is "$RC" 0
rm -f "$S/sessions"

echo "== upgrade while the Core serves"
setup
run_deploy $SHA1
echo "state-after-switch" >"$T/core-state/marker"
run_deploy $SHA2
ok "a good upgrade: exit 0" is "$RC" 0
ok "the release link moved" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA2"
ok "the Core state was backed up first" is "$(backups 'reach-core-state-*-preupgrade-???????')" 1
ok "and in the form restore-state reads" is "$(backups 'reach-core-state-*-preupgrade-*-native')" 1
ok "the Core state is still there" test -e "$T/core-state/marker"
setup
run_deploy $SHA1
run_deploy $SHA2 "$T/release-bad"
ok "a bad upgrade: exit 4" is "$RC" 4
ok "the previous release is restored and serving" bash -c "[[ \$(readlink '$T/rel/reach-core') == '$T/rel/reach-core.$SHA1' && -e $S/active.reach-core-dev.service ]]"
ok "the Node gateway was not started" inactive isoc-mcp-dev.service
setup
run_deploy $SHA1
touch "$T/fail_backup"
run_deploy $SHA2
rm -f "$T/fail_backup"
ok "an upgrade whose native backup fails is not switched: exit 4" is "$RC" 4
ok "and the previous release keeps serving" bash -c "[[ \$(readlink '$T/rel/reach-core') == '$T/rel/reach-core.$SHA1' && -e $S/active.reach-core-dev.service ]]"

echo "== a configured RDP worker is rebuilt from the deployed revision and pinned"
setup
printf '{"node":"/bin/true","worker_script":"%s","state_dir":"%s","rdp":{"worker":"/old","worker_sha256":"%s"}}' "$T/worker.mjs" "$T/core-state/state" "$(printf 0%.0s {1..64})" >"$T/etc/core.json"
printf 'WORKER-ONE' >"$T/worker-1"
printf 'WORKER-TWO' >"$T/worker-2"
WORKER_FILE=$T/worker-1
run_deploy $SHA1
ok "exit status 0 (worker)" is "$RC" 0
ok "the configuration names this revision's worker" is "$(jq -r .rdp.worker "$T/etc/core.json")" "$T/rel/reach-rdp-worker.$SHA1"
ok "and pins its digest" is "$(jq -r .rdp.worker_sha256 "$T/etc/core.json")" "$(sha256sum "$T/worker-1" | cut -d' ' -f1)"
ok "the configuration stays owner-only" is "$(stat -c %a "$T/etc/core.json")" 600
WORKER_FILE=$T/worker-2
run_deploy $SHA2 "$T/release-bad"
ok "a failed upgrade: exit 4 (worker)" is "$RC" 4
ok "the previous release's worker pin is back" is "$(jq -r .rdp.worker_sha256 "$T/etc/core.json")" "$(sha256sum "$T/worker-1" | cut -d' ' -f1)"
ok "and its worker path" is "$(jq -r .rdp.worker "$T/etc/core.json")" "$T/rel/reach-rdp-worker.$SHA1"
WORKER_FILE=$T/worker-2
run_deploy $SHA2
ok "a good upgrade pins the new worker" is "$(jq -r .rdp.worker_sha256 "$T/etc/core.json")" "$(sha256sum "$T/worker-2" | cut -d' ' -f1)"

echo "== rollback"
setup
run_deploy $SHA1
echo "grant-made-on-core" >"$T/core-state/new-grant"
run_rollback
ok "exit status 0" is "$RC" 0
ok "the Node gateway is serving and the Core is stopped" bash -c "[[ -e $S/active.isoc-mcp-dev.service && ! -e $S/active.reach-core-dev.service ]]"
ok "the Core state is kept, not deleted" test -e "$T/core-state/new-grant"
ok "the Core state was backed up and verified" is "$(backups 'reach-core-state-*-prerollback')" 1
ok "the Node state is reported unchanged" mentions "unchanged since the switch"
ok "the current revision marker is gone" test ! -e "$T/rel/current-sha"
setup
run_deploy $SHA1
echo tampered >"$T/legacy/oauth/grants.json"
run_rollback
ok "a changed legacy state is reported, and the way back stays open" bash -c "[[ $RC == 0 ]] && grep -q 'WARNING' $T/out"
setup
run_deploy $SHA1
touch "$S/start_fails.isoc-mcp-dev.service"
run_rollback
ok "a Node gateway that does not start: exit 1 and the Core state is still kept" bash -c "[[ $RC != 0 && -d $T/core-state ]]"

echo "== native intent rollback boundary"
setup
run_deploy $SHA1
mkdir -p "$T/core-state/state/metadata/native-intents"
printf 'fixture history' > "$T/core-state/state/metadata/native-intents/ledger.json"
run_rollback
ok "native history blocks Node rollback before stopping Core" is "$RC" 6
ok "the Core keeps serving" active reach-core-dev.service
ok "Node remains stopped" inactive isoc-mcp-dev.service
ok "the ledger is preserved" is "$(cat "$T/core-state/state/metadata/native-intents/ledger.json")" "fixture history"
touch "$T/reject_history"
run_deploy $SHA2
ok "incompatible new Core is refused in preflight" test "$RC" -ne 0
ok "previous Core remains running" active reach-core-dev.service
rm -f "$T/reject_history"
run_deploy $SHA2 "$T/release-bad"
ok "compatible previous release can recover failed upgrade" is "$RC" 4
ok "Node remains stopped after compatible recovery" inactive isoc-mcp-dev.service
touch "$T/reject_previous_history"
run_deploy $SHA2 "$T/release-bad"
ok "incompatible previous Core cannot recover or fall back to Node" is "$RC" 6
ok "Node remains stopped after incompatible recovery" inactive isoc-mcp-dev.service
ok "Core remains stopped rather than serving an incompatible ledger" inactive reach-core-dev.service
ok "incompatible rollback does not select the old binary" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA2"
ok "history was not discarded" is "$(cat "$T/core-state/state/metadata/native-intents/ledger.json")" "fixture history"

echo "== explicit initialized Native startup fence"
setup
run_deploy $SHA1
jq '.state_startup="existing_native"' "$T/etc/core.json" > "$T/strict.json"
cat "$T/strict.json" > "$T/etc/core.json"
run_rollback
ok "initialized mode blocks Node rollback even with absent Native namespace" is "$RC" 6
ok "Core stays running under the strict config" active reach-core-dev.service
ok "Node stays stopped under the strict config" inactive isoc-mcp-dev.service
touch "$T/reject_history"
run_deploy $SHA2
ok "initialized mode requires history compatibility even when namespace is absent" test "$RC" -ne 0
ok "strict preflight refusal keeps the previous Core" active reach-core-dev.service
setup
run_deploy $SHA1
cp "$T/etc/core.json" "$T/etc/core.json.pre-$SHA2"
jq '.state_startup="existing_native"' "$T/etc/core.json" > "$T/strict.json"
cat "$T/strict.json" > "$T/etc/core.json"
run_deploy $SHA2 "$T/release-bad"
ok "failed upgrade cannot select a previous configuration that drops the fence" is "$RC" 6
ok "mode mismatch keeps Node stopped" inactive isoc-mcp-dev.service
ok "mode mismatch does not restart incompatible Core" inactive reach-core-dev.service
ok "strict configuration is retained" is "$(jq -r .state_startup "$T/etc/core.json")" existing_native
ok "old binary was not selected" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA2"
setup
run_deploy $SHA1
mkdir -p "$T/core-state/state"
printf 'unknown format' > "$T/core-state/state/metadata"
run_rollback
ok "non-directory canonical metadata blocks Node rollback" is "$RC" 6
ok "unknown format leaves the Core running" active reach-core-dev.service
setup
run_deploy $SHA1
jq '.state_startup="unknown"' "$T/etc/core.json" > "$T/strict.json"
cat "$T/strict.json" > "$T/etc/core.json"
run_rollback
ok "unknown startup mode is not permission for Node rollback" is "$RC" 6
ok "unknown mode leaves the Core running" active reach-core-dev.service

echo "== backup verification"
setup
cat >"$T/badcp" <<'EOF'
#!/bin/bash
cp "$@" && echo corrupt >>"${@: -1}/oauth/grants.json"
EOF
chmod +x "$T/badcp"
(
  # shellcheck source=deploy-lib.sh
  source "$HERE/deploy-lib.sh"
  CP=$T/badcp
  backup_verified "$T/legacy" "$T/bk-bad"
) >"$T/out" 2>&1
ok "a copy that differs from its source is not accepted" bash -c "[[ $? != 0 ]] && grep -q 'could not be verified' $T/out"
ok "and it leaves no half backup behind" test ! -e "$T/bk-bad"

echo
if ((failures == 0)); then
  echo "ALL OK ($checks checks)"
else
  echo "$failures of $checks checks FAILED"
  exit 1
fi
