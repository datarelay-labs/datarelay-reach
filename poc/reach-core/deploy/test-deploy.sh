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
trap 'chmod -R u+w "${TEMPS[@]}"; rm -rf "${TEMPS[@]}"' EXIT
WORKER_FILE=""

# Export only tracked sources. No local dependency directory is a fixture input.
ORIGINAL=$HERE
FIXTURE=$(mktemp -d)
TEMPS+=("$FIXTURE")
export FIXTURE
(
  set -eo pipefail
  cd "$ORIGINAL/../../.."
  git archive HEAD poc/{worker-host,browser,worker-protocol,mcp,native-api,cert-verify} | tar -x -C "$FIXTURE"
  mkdir -p "$FIXTURE/poc/reach-core" "$FIXTURE/deps"
  cp -r "$ORIGINAL" "$FIXTURE/poc/reach-core/deploy"
  # Even a broken setup must never resolve the example's production state paths.
  example=$FIXTURE/poc/reach-core/deploy/core.dev.example.json
  jq --arg root "$FIXTURE" '.state_dir=($root+"/unused/state") |
    .state_key_file=($root+"/unused/key")' "$example" >"$example.tmp"
  mv "$example.tmp" "$example"
  cp poc/browser/package{,-lock}.json "$FIXTURE/deps"
  cd "$FIXTURE/deps"
  npm ci --omit=dev --ignore-scripts --offline --no-audit --no-fund >/dev/null
  rev=$(jq -er '.browsers[]|select(.name=="chromium")|.revision' node_modules/playwright-core/browsers.json)
  mkdir -p "$FIXTURE/cache/chromium-$rev/chrome-linux64"
  printf '#!/bin/true\n' >"$FIXTURE/cache/chromium-$rev/chrome-linux64/chrome"
  chmod +x "$FIXTURE/cache/chromium-$rev/chrome-linux64/chrome"
  sed -i "s|^Environment=PLAYWRIGHT_BROWSERS_PATH=.*|Environment=PLAYWRIGHT_BROWSERS_PATH=$FIXTURE/cache|" "$FIXTURE/poc/reach-core/deploy/reach-core-dev.service.example"
)
[[ $? == 0 ]] || exit 1
HERE=$FIXTURE/poc/reach-core/deploy
export NPM_CI='cp -a "$FIXTURE/deps/node_modules" .'
export RUN_AS=
setup() {
  WORKER_FILE=""
  T=$(mktemp -d)
  TEMPS+=("$T")
  S=$T/sys
  mkdir -p "$T/core-state/state/metadata"
  mkdir -p "$S" "$T/bin" "$T/legacy/session-state" "$T/legacy/oauth" "$T/etc" "$T/units" "$T/units/needrestart/conf.d"
  head -c 32 /dev/zero >"$T/legacy/session-state/state.key"
  chmod 600 "$T/legacy/session-state/state.key"
  echo '{"grant":1}' >"$T/legacy/oauth/grants.json"
  echo 'export {}' >"$T/worker.mjs"
  printf '{"node":"/bin/true","worker_script":"%s","state_dir":"%s","state_key_file":"%s"}' "$T/worker.mjs" "$T/core-state/state" "$T/etc/session-state.key" >"$T/etc/core.json"
  chmod 600 "$T/etc/core.json"
  touch "$S/active.isoc-mcp-dev.service"

  mkdir -p "$T/proc/4242"
  export PROC_ROOT=$T/proc
  cat >"$T/bin/git" <<'EOF'
#!/bin/bash
case $3 in
  rev-parse) echo "${FAKE_HEAD:-$REV}" ;;
  archive) tar -C "$FIXTURE" -cf - poc/{worker-host,browser,worker-protocol,mcp,native-api,cert-verify} ;;
  status) [[ ! -e $T/dirty ]] || echo ' M tracked'; exit 0 ;;
  *) exit 2 ;;
esac
EOF
  cat >"$T/bin/systemctl" <<'EOF'
#!/bin/bash
S=$T/sys
cmd=$1; shift
# The address service and nginx beside the two gateways.
case "$cmd $*" in
  "restart reach-core-dev.service") "$0" stop "$1"; exec "$0" start "$1" ;;
  "restart reach-edge.service") [[ -e $S/start_fails.$1 ]] && exit 1; touch "$S/active.$1"; exit 0 ;;
  "disable --now reach-edge.service") rm -f "$S/active.$2" "$S/enabled.$2"; exit 0 ;;
  "reload nginx") echo reload >>"$S/nginx"; exit 0 ;;
esac
case $cmd in
  is-active) [[ ${1:-} == --quiet ]] && shift; [[ -e $S/active.$1 ]] ;;
  start)
    [[ -e $S/start_fails.$1 ]] && exit 1
    touch "$S/active.$1"
    if [[ $1 == reach-core-dev.service ]]; then
      bin=$(readlink -f "$RELEASE_DIR/reach-core")
      ln -sfn "$bin" "$T/proc/4242/exe"
      printf '%s\0' "$RELEASE_DIR/reach-core" "$CONFIG_DIR/core.json" >"$T/proc/4242/cmdline"
      printf 'PLAYWRIGHT_BROWSERS_PATH=%s/cache\0' "$FIXTURE" >"$T/proc/4242/environ"
      if [[ $bin == *.1111111111111111111111111111111111111111 && -e $T/fail_first ]]; then rm -f "$S/active.$1"; exit 1; fi
      if [[ $bin == *.2222222222222222222222222222222222222222 ]]; then
        [[ ! -e $T/fail_start ]] || { rm -f "$S/active.$1"; exit 1; }
        [[ ! -e $T/partial ]] || ln -sfn "$T/release-good" "$T/proc/4242/exe"
        [[ ! -e $T/unknown_on_start ]] || rmdir "$CORE_STATE/state/metadata"
        [[ ! -e $T/reject_on_start ]] || touch "$T/reject_previous_history"
        if [[ -e $T/strict_on_start ]]; then
          jq '.state_startup="existing_native"' "$CONFIG_DIR/core.json" >"$T/strict.json"
          cat "$T/strict.json" >"$CONFIG_DIR/core.json"
        fi
      fi
      rm -f "$S/active.isoc-mcp-dev.service" "$S/draining"
      if grep -q BADRELEASE "$(readlink -f "$RELEASE_DIR/reach-core")"; then touch "$S/core_unhealthy"; else rm -f "$S/core_unhealthy"; fi
    else
      rm -f "$S/active.reach-core-dev.service"
    fi ;;
  stop)
    echo "$1" >>"$S/stops"
    rm -f "$S/active.$1"
    if [[ $1 == reach-core-dev.service ]]; then
      [[ ! -e $T/unknown_on_stop ]] || rmdir "$CORE_STATE/state/metadata" 2>/dev/null
      if [[ -e $T/history_on_stop ]]; then
        mkdir -p "$CORE_STATE/state/metadata/native-intents"
        echo anchor >"$CORE_STATE/state/metadata/native-intents/key-v1"
      fi
    fi ;;
  reset-failed|daemon-reload) ;;
  enable) touch "$S/enabled.$1" ;;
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
      # A Core that can make room for a restart says whether it is doing so.
      if [[ -e $T/roomy ]]; then body="{\"draining\":$([[ -e $S/draining ]] && echo true || echo false),${body#\{}"; fi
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
  # What the Core does when it is asked for room: it takes no more calls, and its report counts down what is under way.
  cat >"$T/bin/signal" <<'EOF'
#!/bin/bash
S=$T/sys
echo "$1 $2" >>"$S/signals"
if [[ $1 == -USR1 ]]; then
  touch "$S/draining"
  [[ ! -e $T/loss_while_draining ]] || cp "$T/loss_while_draining" "$S/sessions"
  report() { printf '{"pid":4242,"draining":true,"calls":%s,"saving":0,"losses":%s}' "$1" "$(cat "$T/losses" 2>/dev/null || echo '[]')" >"$T/restart.json.next"; mv "$T/restart.json.next" "$T/restart.json"; }
  report 1
  [[ -e $T/stuck ]] || (sleep 1; report 0) >/dev/null 2>&1 &
else
  rm -f "$S/draining"
fi
EOF
  cat >"$T/bin/journalctl" <<'EOF'
#!/bin/bash
[[ -e $T/journal ]] && cat "$T/journal"
exit 0
EOF
  cat >"$T/release-good" <<'EOF'
#!/bin/bash
case $1 in
  check-config)
    [[ $2 == *.json ]] || { echo "configuration requires a .json or .toml extension" >&2; exit 1; }
    [[ -e $T/fail_check ]] && { echo refused >&2; exit 1; }
    echo "Configuration OK" ;;
  check-native-history)
    echo "$0" >>"$T/strict-calls"
    state=$(jq -er .state_dir "$2") || exit 1
    if [[ ! -s $state/metadata/native-intents/key-v1 ]]; then
      echo "State command refused: native intent key anchor missing" >&2
      exit 1
    fi
    [[ -e $T/reject_history ]] && exit 1
    [[ -e $T/reject_previous_history && $0 == *1111111111111111111111111111111111111111 ]] && exit 1
    echo "Native intent history compatible and authenticated" ;;
  # Where a test says so, the first release is one from before these questions: it knows neither.
  check-restrictions) [[ ! -e $T/pass_over && ! ( -e $T/old_first && $0 == *1111111111111111111111111111111111111111 ) ]] ;;
  security-level) [[ ! ( -e $T/old_first && $0 == *1111111111111111111111111111111111111111 ) ]] || exit 2; echo 1 ;;
  migrate-state) [[ -e $T/fail_migrate ]] && exit 1; mkdir -p "$4" "$CORE_STATE/state/metadata"; echo migrated ;;
  backup-state) [[ -e $T/fail_backup ]] && exit 1; mkdir -p "$3"; echo backed-up ;;
  provision-native-history)
    [[ $4 == --first-use && ! -e $T/fail_provision ]] || exit 1
    state=$(jq -er .state_dir "$2") || exit 1
    mkdir "$3" "$state/metadata/native-intents" || exit 1
    echo anchor >"$state/metadata/native-intents/key-v1" ;;
esac
EOF
  sed 's/^#!\/bin\/bash$/#!\/bin\/bash\n# BADRELEASE/' "$T/release-good" >"$T/release-bad"
  chmod +x "$T"/bin/* "$T/release-good" "$T/release-bad"
  export T
}

edge_places() { # also `deploy-core.sh --recover` finishes a change of the address service
  export EDGE_DIR=$T/edge EDGE_STATE=$T/edge-state EDGE_RUN=$T/edge-run EDGE_NGINX=$T/conf.d/reach.conf NGINX=$T/bin/nginx CERTBOT=/usr/bin/certbot
  export EDGE_HOST=${EDGE_HOST-reach.example} EDGE_CERT=$T/fullchain.pem EDGE_KEY=$T/privkey.pem EDGE_SITE=$T/sites/reach EDGE_WEBROOT=$T/acme EDGE_CERTBOT_NAME=reach.example PREBUILT_EDGE=$T/reach-edge
  export EDGE_WAIT=6
  export ALLOW_UNPRIVILEGED=1 SERVICE_USER=$(id -un)
}
run_deploy() { # SHA [binary]
  (
    edge_places
    export PATH="$T/bin:$PATH" SYSTEMCTL=systemctl CURL=curl SS=ss JOURNALCTL=journalctl
    export PORT=18999 LEGACY=$T/legacy CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
    export BACKUPS=$T/bk E2E_MARKER=$T/e2e LOCK_FILE=$T/lock UNIT_DIR=$T/units INSTALL_OWNER= RUN_AS=
    export SIGNAL=signal DRAIN_WAIT=3 RESTART_REPORT=$T/restart.json
    export READY_TIMEOUT=3 STABLE_SECONDS=2 STOP_TIMEOUT=3 PREBUILT_BINARY=${2:-$T/release-good} PREBUILT_WORKER=$WORKER_FILE
    export RELEASE_DIR REV=$1
    ${LAUNCH:-} bash "$HERE/deploy-core.sh" "$1"
  ) >"$T/out" 2>&1
  RC=$?
}
run_rollback() {
  (
    export PATH="$T/bin:$PATH" SYSTEMCTL=systemctl CURL=curl SS=ss JOURNALCTL=journalctl
    export PORT=18999 LEGACY=$T/legacy CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
    export BACKUPS=$T/bk E2E_MARKER=$T/e2e LOCK_FILE=$T/lock UNIT_DIR=$T/units INSTALL_OWNER=
    export SIGNAL=signal DRAIN_WAIT=3 RESTART_REPORT=$T/restart.json
    export READY_TIMEOUT=3 STABLE_SECONDS=2 STOP_TIMEOUT=3
    ${LAUNCH:-} bash "$HERE/rollback-core.sh" "$@"
  ) >"$T/out" 2>&1
  RC=$?
}
run_provision() {
  (
    export PATH="$T/bin:$PATH" SYSTEMCTL=systemctl CURL=curl SS=ss JOURNALCTL=journalctl
    export PORT=18999 LEGACY=$T/legacy CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
    export BACKUPS=$T/bk E2E_MARKER=$T/e2e LOCK_FILE=$T/lock UNIT_DIR=$T/units INSTALL_OWNER=
    export SIGNAL=signal DRAIN_WAIT=3 RESTART_REPORT=$T/restart.json
    export READY_TIMEOUT=3 STABLE_SECONDS=2 STOP_TIMEOUT=3
    ${LAUNCH:-} bash "$HERE/provision-native-history.sh" "$@"
  ) >"$T/out" 2>&1
  RC=$?
}
backups() { find "$T/bk" -maxdepth 1 -mindepth 1 -name "$1" -not -name '*.manifest' 2>/dev/null | wc -l; }
mentions() { grep -q -- "$1" "$T/out"; }

pinned() {
  local bundle=$T/rel/reach-worker.$1
  [[ $(jq -r .worker_script "$T/etc/core.json") == "$bundle/worker-host/worker_main.mjs" &&
     $(jq -r .worker_manifest_sha256 "$T/etc/core.json") == "$(sha256sum "$bundle/WORKER.json" | cut -d' ' -f1)" &&
     $(cat "$T/rel/current-sha") == "$1" && -e $S/active.reach-core-dev.service ]]
}
bare() { # what a new host has: a configuration the operator wrote, and nothing else
  setup
  rm -rf "$T/legacy" "$T/core-state" "$T/etc" "$S/active.isoc-mcp-dev.service"
  printf '{"listen":"127.0.0.1:18999","origin":"https://reach.example","members_file":"%s","worker_script":"-"}' "$T/members.json" >"$T/first.json"
}
run_edge() {
  (
    export PATH="$T/bin:$PATH" SYSTEMCTL=systemctl CURL=curl SS=ss JOURNALCTL=journalctl ALLOW_UNPRIVILEGED=1
    export PORT=18999 LEGACY=$T/legacy CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
    export BACKUPS=$T/bk E2E_MARKER=$T/e2e LOCK_FILE=$T/lock UNIT_DIR=$T/units INSTALL_OWNER= RUN_AS= SERVICE_USER=$(id -un)
    export SIGNAL=signal DRAIN_WAIT=3 RESTART_REPORT=$T/restart.json READY_TIMEOUT=3 STABLE_SECONDS=2 STOP_TIMEOUT=3
    edge_places
    ${LAUNCH:-} bash "$HERE/edge.sh" "$@"
  ) >"$T/out" 2>&1
  RC=$?
}
edge_setup() {
  setup
  run_deploy $SHA1
  jq '.origin="https://reach.example"' "$T/etc/core.json" >"$T/c" && cat "$T/c" >"$T/etc/core.json"
  sha256sum "$T/etc/core.json" | cut -d' ' -f1 >"$T/rel/config.$SHA1.sha256"
  mkdir -p "$T/sites" "$T/available" "$T/conf.d"
  echo "server { }" >"$T/available/reach"
  ln -s "$T/available/reach" "$T/sites/reach"
  touch "$T/fullchain.pem" "$T/privkey.pem"
  printf '#!/bin/bash\nexit 0\n' >"$T/bin/nginx"
  cat >"$T/reach-edge" <<'EOF'
#!/bin/bash
[[ $1 == status && -e $T/sys/active.reach-edge.service ]] || exit 1
working=$([[ -e $T/edge_silent ]] && echo false || echo true)
printf '{"working":%s,"origin":"%s"}' "$working" "$(cat "$T/moved" 2>/dev/null || echo https://reach.example)"
EOF
  chmod +x "$T/bin/nginx" "$T/reach-edge"
}
# test-switch.sh takes the fixtures and has checks of its own.
if [[ ${FIXTURE_ONLY:-0} == 1 ]]; then return 0; fi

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

echo "== a first installation, on a host that has neither"
bare
run_deploy $SHA1
ok "without a configuration it says what is missing: exit 5" is "$RC$(mentions FIRST_CONFIG && echo said)" 5said
ok "and leaves nothing behind" bash -c "[[ ! -e $T/etc/core.json && ! -e $T/units/reach-core-dev.service ]]"
FIRST_CONFIG=$T/first.json run_deploy $SHA1
ok "exit status 0 (first)" is "$RC" 0
ok "the Core runs and comes back with the host" bash -c "[[ -e $S/active.reach-core-dev.service && -e $S/enabled.reach-core-dev.service ]]"
ok "it has a key of its own, 32 bytes, mode 0600" is "$(stat -c '%a %s' "$T/etc/session-state.key")" "600 32"
ok "the operator's configuration was taken, with the places of this deployment" is \
  "$(jq -r '[.origin,.state_dir,.state_key_file]|join(" ")' "$T/etc/core.json")" "https://reach.example $T/core-state/state $T/etc/session-state.key"
ok "the unit names them too" bash -c "grep -Fxq 'ExecStart=$T/rel/reach-core $T/etc/core.json' $T/units/reach-core-dev.service && grep -Fxq 'ReadWritePaths=$T/core-state' $T/units/reach-core-dev.service"
ok "updates of the host do not restart it by themselves" bash -c "grep -Fxq '\$nrconf{override_rc}{qr(^reach-core-dev\.service\$)} = 0;' $T/units/needrestart/conf.d/reach-core.conf"
mkdir -p "$T/core-state/state/metadata"
run_rollback
ok "there is no Node gateway to return to: exit 6, and the Core goes on" is "$RC$([[ -e $S/active.reach-core-dev.service ]] && echo on)" 6on
run_rollback --previous-release
ok "nor an earlier release: exit 6, and the Core goes on" is "$RC$([[ -e $S/active.reach-core-dev.service ]] && echo on)" 6on
key=$(sha256sum "$T/etc/session-state.key")
rm -f "$T/units/needrestart/conf.d/reach-core.conf"
ln -s "$T/elsewhere" "$T/units/needrestart/conf.d/reach-core.conf"
FIRST_CONFIG=$T/first.json run_deploy $SHA2
ok "from then on a deploy is an upgrade, with the key and the configuration it has" is "$RC$(mentions 'mode: upgrade' && echo up)$(sha256sum "$T/etc/session-state.key")" "0up$key"
ok "a link under the name of the rule about updates is not followed" bash -c "[[ -L $T/units/needrestart/conf.d/reach-core.conf && ! -e $T/elsewhere && \$(ls -A $T/units/needrestart/conf.d | wc -l) == 1 ]]"
rm -f "$T/units/needrestart/conf.d/reach-core.conf"
mkfifo "$T/rule-pipe"
rule_check() (
  source "$HERE/deploy-lib.sh"
  RESTART_RULE=$T/units/needrestart/conf.d/reach-core.conf
  "$@" "$T/rule-pipe" "$RESTART_RULE" || exit 1
  export RESTART_RULE CORE_UNIT
  export -f place_restart_rule restart_rule
  timeout 5 bash -c place_restart_rule | grep -q "stays as it is"
  kept=$?
  rm -f "$RESTART_RULE"
  exit $kept
)
ok "one that leads to a pipe is not opened" rule_check ln -s
ok "nor is a pipe under that name" rule_check ln
rm -f "$T/rule-pipe"
run_rollback --previous-release
ok "and it goes back" is "$RC$(cat "$T/rel/current-sha")" "0$SHA1"
for left in etc/core.json core-state/state legacy units/reach-core-dev.service; do
  bare
  mkdir -p "$(dirname "$T/$left")"
  touch "$T/$left"
  FIRST_CONFIG=$T/first.json run_deploy $SHA1
  ok "something of an installation is there ($left): exit 6, untouched" is "$RC$(find "$T/$left" -empty | wc -l)$(ls "$S" | grep -c '^active')" 610
done
bare
touch "$S/start_fails.reach-core-dev.service"
FIRST_CONFIG=$T/first.json run_deploy $SHA1
ok "a first Core that does not start: exit 4, and nothing is left in place" bash -c "[[ $RC == 4 && ! -e $T/etc/core.json && ! -e $T/units/reach-core-dev.service && ! -e $T/core-state/state && ! -L $T/rel/reach-core ]]"
rm -f "$S/start_fails.reach-core-dev.service"
FIRST_CONFIG=$T/first.json run_deploy $SHA1
ok "the next try works" is "$RC" 0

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

echo "== an upgrade makes room instead of waiting for nobody"
signals() { [[ $(cut -d' ' -f1 "$S/signals" 2>/dev/null | tr '\n' ' ') == "$1" ]]; }
serving() { [[ $(readlink "$T/rel/reach-core") == "$T/rel/reach-core.$1" && -e $S/active.reach-core-dev.service ]]; }
connected() { echo "ESTAB 0 0 127.0.0.1:18999 127.0.0.1:5555" >"$T/connections"; }
setup
run_deploy $SHA1
connected
run_deploy $SHA2
ok "a Core of before is never sent a signal it would end from, and is not replaced under a client: exit 3" bash -c "[[ $RC == 3 && ! -e $S/signals ]]"
touch "$T/roomy"
run_deploy $SHA2
ok "with clients connected and a call under way the upgrade goes ahead: exit 0" is "$RC" 0
ok "it asked for room once and waited for the call" bash -c "grep -q 'nothing is under way any more' $T/out && [[ \$(cat $S/signals) == '-USR1 4242' ]]"
ok "the new release serves" serving $SHA2
setup
run_deploy $SHA1
touch "$T/roomy" "$T/stuck"
connected
run_deploy $SHA2
ok "a call that does not end is not cut off: exit 3" is "$RC" 3
ok "it says what is under way" mentions '1 call(s)'
ok "and the running Core takes calls again" signals "-USR1 -USR2 "
ok "under the old release" serving $SHA1
setup
run_deploy $SHA1
touch "$T/roomy"
echo '{"signed_in":1,"saved":0,"with_person":0,"desktops":1}' >"$S/sessions"
echo '{"pid":4242,"draining":false,"calls":null,"saving":0,"losses":[{"member":"kim","what":"desktop","name":"Lab PC"},{"member":"lee","what":"sign_in_not_saved","name":"AIO"}]}' >"$T/restart.json"
run_deploy $SHA2
ok "what nothing brings back stops the upgrade before anybody has to wait: exit 3" bash -c "[[ $RC == 3 && ! -e $S/signals ]]"
ok "it names whose desktop" mentions 'kim: desktop session (Lab PC)'
ok "and whose sign-in" mentions 'lee: signed in, and the sign-in could not be saved (AIO)'
echo '{"pid":7,"draining":false,"calls":null,"saving":0,"losses":[{"member":"old","what":"desktop","name":"x"}]}' >"$T/restart.json"
run_deploy $SHA2
ok "the report of another process names nobody" bash -c "[[ $RC == 3 ]] && ! grep -q 'old: ' $T/out"
rm -f "$S/sessions"
echo '{"signed_in":1,"saved":1,"with_person":1,"desktops":0}' >"$T/loss_while_draining"
run_deploy $SHA2
ok "a person who began to sign in meanwhile is not cut off: exit 3" is "$RC" 3
ok "and the running Core takes calls again" signals "-USR1 -USR2 "

echo "== a failed upgrade takes its unit file with it"
setup
run_deploy $SHA1
echo "# as it was" >>"$T/units/reach-core-dev.service"
cp "$T/units/reach-core-dev.service" "$T/unit-before"
run_deploy $SHA2 "$T/release-bad"
ok "exit 4" is "$RC" 4
ok "the unit is the one the restored release ran with" cmp -s "$T/unit-before" "$T/units/reach-core-dev.service"
run_deploy $SHA2
ok "a good one brings its own" bash -c "[[ $RC == 0 ]] && ! grep -q 'as it was' $T/units/reach-core-dev.service"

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
printf '{"node":"/bin/true","worker_script":"%s","state_dir":"%s","state_key_file":"%s","rdp":{"worker":"/old","worker_sha256":"%s"}}' "$T/worker.mjs" "$T/core-state/state" "$T/etc/session-state.key" "$(printf 0%.0s {1..64})" >"$T/etc/core.json"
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

setup
run_deploy $SHA1
run_deploy $SHA2
touch "$T/fail_first"
run_rollback --previous-release
ok "a release of before that does not start: exit 4, and the one that was serving serves again" bash -c "[[ $RC == 4 && $(cat "$T/rel/current-sha") == $SHA2 && -e $S/active.reach-core-dev.service && ! -e $T/rel/switch.json ]]"

echo "== what was withdrawn stays withdrawn"
SHA3=3333333333333333333333333333333333333333
setup
touch "$T/old_first"
run_deploy $SHA1
run_deploy $SHA2
run_rollback --previous-release
ok "a release with fewer security fixes: refused with exit 6, and the Core goes on" bash -c "[[ $RC == 6 && $(cat "$T/rel/current-sha") == $SHA2 ]] && grep -q 'lacks security fixes' $T/out"
ok "nothing was stopped for it" active reach-core-dev.service
guard=$T/core-state/state/metadata/state-guard
mkdir -p "$guard"
echo tag >"$guard/key"
run_rollback --previous-release --accept-older-security
ok "it is done when the operator says so" bash -c "[[ $RC == 0 && $(cat "$T/rel/current-sha") == $SHA1 ]]"
run_deploy $SHA2
echo 1 >"$guard/application-access"
run_rollback --previous-release --accept-older-security
ok "a restriction the release before does not know: refused with exit 6 whatever the operator says" bash -c "[[ $RC == 6 && $(cat "$T/rel/current-sha") == $SHA2 ]] && grep -q 'application-access' $T/out"
ok "and the Core goes on" active reach-core-dev.service
touch "$T/pass_over"
run_deploy $SHA3
ok "nor is a release taken that would pass over it" bash -c "[[ $RC != 0 && $(cat "$T/rel/current-sha") == $SHA2 ]]"
rm -f "$T/pass_over" "$T/old_first"
run_rollback --previous-release
ok "a release before that honours it and has the same fixes serves again" bash -c "[[ $RC == 0 && $(cat "$T/rel/current-sha") == $SHA1 ]]"
ok "the restriction is still in the state" test -s "$guard/application-access"

echo "== native intent rollback boundary"
setup
run_deploy $SHA1
fixture_history() {
  mkdir -p "$T/core-state/state/metadata/native-intents"
  printf 'fixture anchor' >"$T/core-state/state/metadata/native-intents/key-v1"
}
fixture_history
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
touch "$T/reject_on_start"
run_deploy $SHA2 "$T/release-bad"
ok "incompatible previous Core cannot recover or fall back to Node" is "$RC" 6
ok "Node remains stopped after incompatible recovery" inactive isoc-mcp-dev.service
ok "Core remains stopped rather than serving an incompatible ledger" inactive reach-core-dev.service
ok "incompatible rollback does not select the old binary" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA2"
ok "strict recovery refusal tells operator to investigate" mentions investigate
ok "strict recovery keeps candidate config" is "$(jq -r .worker_script "$T/etc/core.json")" "$T/rel/reach-worker.$SHA2/worker-host/worker_main.mjs"
ok "history was not discarded" is "$(cat "$T/core-state/state/metadata/native-intents/ledger.json")" "fixture history"

echo "== explicit initialized Native startup fence"
setup
run_deploy $SHA1
jq '.state_startup="existing_native"' "$T/etc/core.json" > "$T/strict.json"
cat "$T/strict.json" > "$T/etc/core.json"
sha256sum "$T/etc/core.json" | cut -d' ' -f1 >"$T/rel/config.$SHA1.sha256"
run_rollback
ok "initialized mode blocks Node rollback even with absent Native namespace" is "$RC" 6
ok "Core stays running under the strict config" active reach-core-dev.service
ok "Node stays stopped under the strict config" inactive isoc-mcp-dev.service
run_deploy $SHA2
ok "initialized mode requires history compatibility even when namespace is absent" test "$RC" -ne 0
ok "strict preflight refusal keeps the previous Core" active reach-core-dev.service
ok "initialized mode reaches the missing anchor check" mentions "State command refused: native intent key anchor missing"
fixture_history
touch "$T/reject_previous_history"
run_deploy "$SHA2"
ok "incompatible previous binary blocks initialized upgrade" is "$RC" 6
ok "previous binary failed the strict preflight" mentions "previous release incompatible with current history"
ok "initialized refusal keeps the original binary" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA1"
ok "initialized refusal leaves Core serving" active reach-core-dev.service
rm "$T/reject_previous_history"
run_deploy "$SHA2"
ok "initialized upgrade with compatible history succeeds" is "$RC" 0
ok "initialized set records verified history" is "$(jq -r .check_native_history "$T/rel/previous.set")" verified
setup
run_deploy $SHA1
# The fence changes after snapshot, before fallback. A stale pre-file is never trusted.
touch "$T/strict_on_start"
run_deploy $SHA2 "$T/release-bad"
ok "failed upgrade cannot select a previous configuration that drops the fence" is "$RC" 6
ok "mode mismatch keeps Node stopped" inactive isoc-mcp-dev.service
ok "mode mismatch does not restart incompatible Core" inactive reach-core-dev.service
ok "strict configuration is retained" is "$(jq -r .state_startup "$T/etc/core.json")" existing_native
ok "old binary was not selected" is "$(readlink "$T/rel/reach-core")" "$T/rel/reach-core.$SHA2"
setup
run_deploy $SHA1
rmdir "$T/core-state/state/metadata"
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

echo "== offline worker inventory"
bundle_rejected() {
  local dir=$FIXTURE/invalid-$1
  if PLAYWRIGHT_BROWSERS_PATH="$FIXTURE/cache" node --experimental-vm-modules "$HERE/worker-bundle.mjs" build "$dir" "$SHA1" "$FIXTURE/poc" >"$FIXTURE/rejection" 2>&1; then
    return 1
  fi
  grep -Fq "$2" "$FIXTURE/rejection"
}
entry=$FIXTURE/poc/worker-host/worker_main.mjs
cp "$entry" "$FIXTURE/original.mjs"
echo 'export {missing} from "./does-not-exist.mjs";' >>"$entry"
ok "missing re-export refuses a bundle" bundle_rejected relative does-not-exist.mjs
cp "$FIXTURE/original.mjs" "$entry"
echo 'import "unlocked-package";' >>"$entry"
ok "bare import outside the lock refuses a bundle" bundle_rejected bare "unlocked import"
cp "$FIXTURE/original.mjs" "$entry"
mv "$FIXTURE/cache" "$FIXTURE/cache.off"
ok "missing Chromium revision refuses a bundle" bundle_rejected chromium chromium-
mv "$FIXTURE/cache.off" "$FIXTURE/cache"
# Keep even the default-config path inside this fixture on a first install.
install_pristine() {
  cp "$HERE/core.dev.example.json" "$T/example"
  jq --arg d "$T/core-state/state" --arg k "$T/etc/session-state.key" \
    '.state_dir=$d | .state_key_file=$k' "$T/example" >"$HERE/core.dev.example.json"
  run_deploy "$SHA1"
  cp "$T/example" "$HERE/core.dev.example.json"
}
echo "== verified release set"
setup
FAKE_HEAD=$SHA2 run_deploy "$SHA1"
ok "mismatched checkout HEAD is refused" is "$RC" 2
touch "$T/dirty"
run_deploy "$SHA1"
ok "tracked changes are refused" is "$RC" 2
rm "$T/dirty" "$T/etc/core.json"
rmdir "$T/core-state/state/metadata"
install_pristine
ok "fresh install selects a pinned worker" pinned "$SHA1"
restart_fixture() (
  export RELEASE_DIR=$T/rel CONFIG_DIR=$T/etc SYSTEMCTL=$T/bin/systemctl INSTALL_OWNER=
  source "$HERE/deploy-lib.sh"
  "$SYSTEMCTL" stop "$CORE_UNIT" && "$SYSTEMCTL" start "$CORE_UNIT" &&
    verify_loaded "$SHA1" "$(digest "$LIVE")" "$(jq -r .worker_manifest_sha256 "$LIVE")" >"$T/restart-log"
)
ok "restart locates the same worker and handshakes" restart_fixture
printf ' ' >>"$T/etc/core.json"
run_deploy "$SHA2"
ok "manual configuration drift refused before switching" is "$RC" 6
jq 'del(.worker_manifest_sha256)|.worker_script="/obsolete/shared/worker_main.mjs"' "$T/etc/core.json" >"$T/legacy-config"
cat "$T/legacy-config" >"$T/etc/core.json"
rm "$T/rel/config.$SHA1.sha256"
mv "$T/rel/reach-worker.$SHA1" "$T/rel/not-installed"
run_deploy "$SHA2"
ok "unpinned shared worker upgraded to candidate" pinned "$SHA2"
ok "legacy release rebuilt for safe fallback" test -f "$T/rel/reach-worker.$SHA1/WORKER.json"
# A pinned release of before a manifest named the installed trees: it is the way back, and nobody can add to it.
aged() { # JQ-FILTER: the manifest of SHA1 as that release wrote it, with its pin and the record of its configuration
  local dir=$T/rel/reach-worker.$SHA1 pin
  chmod u+w "$dir" "$dir/WORKER.json" "$dir/WORKER.sha256"
  jq "$1" "$dir/WORKER.json" >"$T/aged" && cat "$T/aged" >"$dir/WORKER.json"
  pin=$(sha256sum "$dir/WORKER.json" | cut -d' ' -f1)
  echo "$pin" >"$dir/WORKER.sha256"
  jq --arg pin "$pin" '.worker_manifest_sha256=$pin' "$T/etc/core.json" >"$T/aged" && cat "$T/aged" >"$T/etc/core.json"
  sha256sum "$T/etc/core.json" | cut -d' ' -f1 >"$T/rel/config.$SHA1.sha256"
}
setup
run_deploy "$SHA1"
aged 'del(.modules_sha256)'
run_deploy "$SHA2"
ok "a previous manifest that names one installed tree only is refused" is "$RC" 6
ok "and what serves stays" pinned "$SHA1"
aged 'del(.browsers)'
browser=$(echo "$FIXTURE"/cache/chromium-*/chrome-linux64/chrome)
mv "$browser" "$T/taken"
run_deploy "$SHA2"
ok "an older release without its browser is no way back" is "$RC" 6
ok "and nothing was switched for it" pinned "$SHA1"
mv "$T/taken" "$browser"
# Without a pin in the configuration nothing vouches for what its folder says of itself.
cp "$T/etc/core.json" "$T/with-pin"
jq 'del(.worker_manifest_sha256)' "$T/with-pin" >"$T/aged" && cat "$T/aged" >"$T/etc/core.json"
sha256sum "$T/etc/core.json" | cut -d' ' -f1 >"$T/rel/config.$SHA1.sha256"
run_deploy "$SHA2"
ok "an older manifest without a pin is refused" is "$RC" 6
cat "$T/with-pin" >"$T/etc/core.json"
sha256sum "$T/etc/core.json" | cut -d' ' -f1 >"$T/rel/config.$SHA1.sha256"
touch "$T/fail_start"
run_deploy "$SHA2"
rm "$T/fail_start"
ok "a failed upgrade from an older manifest is taken back" is "$RC" 4
ok "and the older release serves again" pinned "$SHA1"
run_deploy "$SHA2"
ok "a release with an older manifest is upgraded" is "$RC" 0
ok "and the candidate serves" pinned "$SHA2"
run_rollback --previous-release
ok "and is still the way back" is "$RC" 0
ok "and serves after it" pinned "$SHA1"
setup
run_deploy "$SHA1"
for fault in fail_start partial probe; do
  touch "$T/$fault"
  if [[ $fault == probe ]]; then
    # Valid bundle and digest, but an actual negative handshake.
    sed -i 's/payload.workerKind==="browser"/payload.workerKind==="invalid"/' "$FIXTURE/poc/worker-host/worker_main.mjs"
    [[ ! -e $T/rel/reach-worker.$SHA2 ]] || mv "$T/rel/reach-worker.$SHA2" "$T/rel/before-probe"
  fi
  run_deploy "$SHA2"
  ok "$fault fails the switch" is "$RC" 4
  ok "$fault recovery records absent legacy history" is "$(jq -r .check_native_history "$T/rel/previous.set")" absent
  ok "$fault restores the previous verified set" pinned "$SHA1"
  rm "$T/$fault"
done
sed -i 's/payload.workerKind==="invalid"/payload.workerKind==="browser"/' "$FIXTURE/poc/worker-host/worker_main.mjs"
mv "$T/rel/reach-worker.$SHA2" "$T/rel/negative-handshake"
mkdir "$T/rel/reach-worker.$SHA2"
run_deploy "$SHA2"
ok "partial bundle replaced on successful upgrade" pinned "$SHA2"
ok "legacy upgrade succeeds without a namespace" is "$RC" 0
record=$T/rel/previous.set
ok "legacy set records absent history" is "$(jq -r .check_native_history "$record")" absent
cp "$record" "$T/valid-set"
for value in "" unverified; do
  jq --arg value "$value" '.check_native_history=$value' "$T/valid-set" >"$record"
  run_rollback --previous-release
  ok "invalid history value '$value' blocks rollback" is "$RC" 6
  ok "invalid history value '$value' keeps running set" pinned "$SHA2"
done
cat "$T/valid-set" >"$record"
echo current >"$T/core-state/marker"
saved=$(jq -er .config.path "$record")
cp "$saved" "$T/clean-config"
printf ' ' >>"$saved"
run_rollback --previous-release
ok "rollback rejects changed saved config before stop" is "$RC" 6
ok "refused rollback keeps the running set" pinned "$SHA2"
cat "$T/clean-config" >"$saved"
run_rollback --previous-release
ok "explicit rollback verifies previous release" is "$RC" 0
ok "rollback reselects the complete set" pinned "$SHA1"
ok "rollback keeps current state" is "$(cat "$T/core-state/marker")" current
run_deploy "$SHA2"
ok "second upgrade records absent before history appears" is "$(jq -r .check_native_history "$record")" absent
fixture_history
touch "$T/reject_previous_history"
run_rollback --previous-release
ok "new history requires compatible previous binary despite absent record" is "$RC" 6
ok "new incompatible history keeps running set" pinned "$SHA2"
rm "$T/reject_previous_history"
run_rollback --previous-release
ok "compatible previous binary accepts new history" is "$RC" 0
ok "compatible rollback restores pinned set" pinned "$SHA1"
bundle=$T/rel/reach-worker.$SHA1
mv "$bundle" "$T/rel/missing"
run_deploy "$SHA2"
ok "missing previous bundle blocks switch" test "$RC" -ne 0
mv "$T/rel/missing" "$bundle"
for file in worker-host/worker_main.mjs WORKER.json; do
  chmod u+w "$bundle/$file"
  cp "$bundle/$file" "$T/original"
  echo changed >>"$bundle/$file"
  run_deploy "$SHA2"
  ok "tamper detected in $file" test "$RC" -ne 0
  cat "$T/original" >"$bundle/$file"
done
absent() { grep -rEq -- "$1" "${@:2}"; [[ $? == 1 ]]; }
ok "no shared checkout in deploy" absent 'o14''-obs' "$ORIGINAL"
ok "scripts never invoke state restoration" absent 'restore''-state' "$ORIGINAL"/{deploy,deploy-core,deploy-lib,rollback-core}.sh

echo "== RELFIX2 history boundaries"
probe() (
  CORE_STATE=$T/core-state CONFIG_DIR=$T/etc RELEASE_DIR=$T/rel
  source "$HERE/deploy-lib.sh"
  native_history_state "$@"
)
snapshot() {
  readlink "$T/rel/reach-core"
  for path in "$T/etc/core.json" "$T/rel/previous.set" "$T/core-state/marker" "$S/stops"; do
    if [[ -f $path ]]; then sha256sum "$path"; else echo missing; fi
  done
}
kept_running() {
  [[ $RC == 6 && $(snapshot) == "$before" && ! -e $S/core_unhealthy ]] &&
    active reach-core-dev.service && inactive isoc-mcp-dev.service
}
setup
# Only the initial adoption path can proceed with neither config nor metadata.
mv "$T/etc/core.json" "$T/template"
rmdir "$T/core-state/state/metadata"
ok "pristine host outside initial is unknown" is "$(probe)" unknown
install_pristine
ok "pristine initial adoption succeeds" pinned "$SHA1"
meta=$T/core-state/state/metadata
echo current >"$T/core-state/marker"
cp "$T/etc/core.json" "$T/live"
for fault in missing relative mode malformed no_metadata link file empty dangling entry; do
  case $fault in
    missing) mv "$T/etc/core.json" "$T/removed" ;;
    relative) jq '.state_dir="relative"' "$T/live" >"$T/etc/core.json" ;;
    mode) jq '.state_startup="other"' "$T/live" >"$T/etc/core.json" ;;
    malformed) echo '{' >"$T/etc/core.json" ;;
    no_metadata) rmdir "$meta" ;;
    link) rmdir "$meta"; mkdir "$T/other"; ln -s "$T/other" "$meta" ;;
    file) rmdir "$meta"; touch "$meta" ;;
    empty) mkdir "$meta/native-intents" ;;
    dangling) ln -s nowhere "$meta/native-intents" ;;
    entry) touch "$meta/native-intents" ;;
  esac
  expected=unknown
  case $fault in empty|dangling|entry) expected=present ;; esac
  ok "$fault probe is $expected" is "$(probe)" "$expected"
  before=$(snapshot)
  run_rollback
  ok "$fault blocks Node before stop" kept_running
  if [[ $fault == no_metadata || $fault == empty || $fault == missing ]]; then
    run_deploy "$SHA2"
    ok "$fault blocks switch before stop" kept_running
  fi
  cp "$T/live" "$T/etc/core.json"
  chmod 600 "$T/etc/core.json"
  case $fault in
    link|file) rm "$meta"; mkdir "$meta" ;;
    no_metadata) mkdir "$meta" ;;
    empty) rmdir "$meta/native-intents" ;;
    dangling|entry) rm "$meta/native-intents" ;;
  esac
done
mkdir -p "$T/custom/metadata"
jq --arg d "$T/custom" '.state_dir=$d' "$T/live" >"$T/etc/core.json"
touch "$meta/native-intents"
ok "default namespace fences custom state" is "$(probe)" present
rm "$meta/native-intents"
touch "$T/custom/metadata/native-intents"
ok "configured namespace fences custom state" is "$(probe)" present
cp "$T/live" "$T/etc/core.json"
jq '.state_startup="existing_native"' "$T/live" >"$T/tested"
ok "tested initialized mode alone requires strict check" is "$(probe "$T/tested")" present
run_deploy "$SHA2"
record=$T/rel/previous.set
cp "$record" "$T/valid"
saved=$(jq -er .config.path "$record")
cp "$saved" "$T/original-config"
for field in state_dir state_key_file; do
  jq --arg f "$field" '.[$f]="/different"' "$T/original-config" >"$saved"
  jq --arg h "$(sha256sum "$saved" | cut -d' ' -f1)" '.config.sha256=$h' "$T/valid" >"$record"
  ok "$field mismatch is unknown" is "$(probe "$saved")" unknown
  before=$(snapshot)
  run_rollback --previous-release
  ok "$field mismatch blocks manual before stop" kept_running
done
cp "$T/original-config" "$saved"
for value in "" unverified; do
  jq --arg v "$value" '.check_native_history=$v' "$T/valid" >"$record"
  before=$(snapshot)
  run_deploy "$SHA1"
  ok "bad record '$value' blocks switch before stop" kept_running
  run_rollback --previous-release
  ok "bad record '$value' blocks manual before stop" kept_running
done
cp "$T/valid" "$record"
mkdir "$meta/native-intents"
before=$(snapshot)
run_rollback --previous-release
ok "missing anchor blocks manual before stop" kept_running
ok "manual strict failure reports missing anchor" mentions "State command refused: native intent key anchor missing"
rmdir "$meta/native-intents"
jq '.check_native_history="verified"' "$T/valid" >"$record"
run_rollback --previous-release
ok "verified record permits currently confirmed absence" pinned "$SHA1"
touch "$T/unknown_on_start"
run_deploy "$SHA2" "$T/release-bad"
stopped_on() {
  [[ $RC == 6 && $(readlink "$T/rel/reach-core") == "$T/rel/reach-core.$1" &&
    $(jq -r .worker_script "$T/etc/core.json") == "$T/rel/reach-worker.$1/worker-host/worker_main.mjs" ]] &&
    inactive reach-core-dev.service && inactive isoc-mcp-dev.service && mentions investigate
}
ok "unknown during recovery leaves candidate stopped and selected" stopped_on "$SHA2"
for path in switch manual; do
  for late in history unknown; do
    setup
    run_deploy "$SHA1"
    selected=$SHA1
    if [[ $path == manual ]]; then run_deploy "$SHA2"; selected=$SHA2; fi
    touch "$T/${late}_on_stop"
    if [[ $path == manual ]]; then run_rollback --previous-release; else run_deploy "$SHA2"; fi
    if [[ $late == unknown ]]; then
      ok "$path refuses unknown after stop without swap" stopped_on "$selected"
    else
      if [[ $path == manual ]]; then expected=$SHA1; else expected=$SHA2; fi
      ok "$path authenticates late history with selected binary" grep -Fxq "$T/rel/reach-core.$expected" "$T/strict-calls"
      ok "$path starts compatible release after late history" pinned "$expected"
    fi
  done
done

echo "== first-use native history"
setup
run_deploy "$SHA1"
made=$T/core-state/state/metadata/native-intents/key-v1
stops() { wc -l <"$S/stops"; }
stopped=$(stops)
serving() { [[ -e $S/active.reach-core-dev.service && $(readlink "$T/rel/reach-core") == "$T/rel/reach-core.$SHA1" ]]; }
untouched() { [[ $RC == "$1" && ! -e $made && $(stops) == "$stopped" ]] && serving; }
run_provision
ok "first use must be stated" untouched 2
touch "$T/e2e"
run_provision --first-use
ok "an E2E marker refuses it before the stop" untouched 3
rm "$T/e2e"
echo '{"with_person":1,"signed_in":0,"saved":0,"desktops":0}' >"$S/sessions"
run_provision --first-use
ok "a session at risk refuses it before the stop" untouched 3
rm "$S/sessions"
cp "$T/etc/core.json" "$T/live"
echo >>"$T/etc/core.json"
run_provision --first-use
ok "config drift refuses it before the stop" untouched 6
cp "$T/live" "$T/etc/core.json"
touch "$T/fail_provision"
run_provision --first-use
ok "a refused creation serves the same release again" bash -c "[[ $RC == 4 && ! -e $made && -e $S/active.reach-core-dev.service ]]"
rm "$T/fail_provision"
run_provision --first-use
ok "the history is created and the same release serves" bash -c "[[ $RC == 0 && -s $made && -e $S/active.reach-core-dev.service ]]"
ok "the serving binary authenticated it" grep -Fxq "$T/rel/reach-core.$SHA1" "$T/strict-calls"
ok "a backup was taken first" is "$(backups 'reach-core-state-*-preprovision-1111111')" 1
stopped=$(stops)
run_provision --first-use
ok "a second run is refused before the stop" bash -c "[[ $RC == 6 && $(stops) == $stopped && -s $made ]]"

echo "== the address service"
config_known() { is "$(sha256sum "$T/etc/core.json" | cut -d' ' -f1)" "$(cat "$T/rel/config.$SHA1.sha256")"; }
as_before() { [[ -L $T/sites/reach && $(readlink "$T/sites/reach") == "$T/available/reach" && ! -e $S/active.reach-edge.service && ! -e $T/edge/edge.json && -e $S/active.reach-core-dev.service && $(jq -r '.edge // "none"' "$T/etc/core.json") == none ]]; }
edge_setup
run_edge install $SHA2
ok "the service of another revision than the Core: exit 2, untouched" bash -c "[[ $RC == 2 && ! -e $T/edge && -L $T/sites/reach ]]"
EDGE_HOST=other.example run_edge install $SHA1
ok "a name the Core does not serve: exit 2, untouched" bash -c "[[ $RC == 2 && ! -e $T/edge && -L $T/sites/reach ]]"
echo '{"desktops":1,"signed_in":0,"saved":0,"with_person":0}' >"$S/sessions"
run_edge install $SHA1
ok "a desktop is open: exit 3, untouched" bash -c "[[ $RC == 3 && ! -e $T/edge && -L $T/sites/reach ]]"
rm "$S/sessions"
run_edge install $SHA1
ok "it is put in place" is "$RC" 0
ok "the site of before is set aside and the Core knows the service" bash -c "[[ ! -e $T/sites/reach && -e $S/active.reach-edge.service && -e $S/enabled.reach-edge.service && -e $S/active.reach-core-dev.service && \$(jq -r .edge.socket $T/etc/core.json) == $T/edge-run/edge.sock ]]"
ok "the changed configuration is the one the next upgrade expects" config_known
ok "its own configuration names what serves now, for root only" is "$(jq -r '[.initial.host,.initial.https_port,.core,.core_restart[2],.certbot]|join(" ")' "$T/edge/edge.json") $(stat -c %a "$T/edge/edge.json")" "reach.example 443 127.0.0.1:18999 reach-core-dev.service /usr/bin/certbot 600"
ok "root there writes for this Reach only" bash -c "grep -qx ProtectSystem=strict $T/units/reach-edge.service && grep -qx ReadWritePaths=$T/conf.d $T/units/reach-edge.service && grep -qx ReadWritePaths=-$T/acme $T/units/reach-edge.service && ! grep -q '/etc/nginx/conf.d\|/var/www/reach-acme' $T/units/reach-edge.service"
run_edge install $SHA1
ok "the program is replaced without touching the rest" bash -c "[[ $RC == 0 && ! -e $T/sites/reach ]]"
cp "$T/rel/reach-edge" "$T/edge-first"
cat >"$T/reach-edge" <<'EOF'
#!/bin/bash
echo '{"working":false,"origin":"https://reach.example"}'
EOF
run_edge install $SHA1
ok "a program that answers but does not serve: exit 4, and the one of before serves" bash -c "[[ $RC == 4 && ! -e $T/rel/switch.json ]] && cmp -s $T/rel/reach-edge $T/edge-first"
cp "$T/edge-first" "$T/reach-edge"
touch "$T/edge_silent"
run_edge install $SHA1
ok "a service that does not work is not replaced: exit 5" is "$RC" 5
rm "$T/edge_silent"
run_deploy $SHA2
ok "an upgrade of the Core keeps it" is "$RC$(jq -r .edge.socket "$T/etc/core.json")" "0$T/edge-run/edge.sock"
echo https://elsewhere.example >"$T/moved"
run_edge remove
ok "it is not taken away while another address is in use: exit 2" bash -c "[[ $RC == 2 && -e $S/active.reach-edge.service ]]"
rm "$T/moved"
run_edge remove
ok "taken away, the site and the configuration of before are back" bash -c "$(declare -f as_before); T=$T S=$S; [[ $RC == 0 ]] && as_before"
edge_setup
touch "$S/start_fails.reach-edge.service"
run_edge install $SHA1
ok "a service that does not start: exit 4, and everything is as before" bash -c "$(declare -f as_before); T=$T S=$S; [[ $RC == 4 ]] && as_before"
ok "the configuration is the known one" config_known
edge_setup
touch "$T/roomy" "$T/fail_check"
run_edge install $SHA1
rm "$T/fail_check"
ok "a configuration the Core refuses: exit 4, and everything is as before" bash -c "$(declare -f as_before); T=$T S=$S; [[ $RC == 4 && ! -e $T/etc/core.edge.json ]] && as_before"
ok "and the Core that was not restarted takes calls again" bash -c "[[ ! -e $S/draining ]]"
ok "the configuration is still the known one" config_known
edge_setup
touch "$T/edge_silent"
run_edge install $SHA1
ok "a Reach that does not answer through it: exit 4, and everything is as before" bash -c "$(declare -f as_before); T=$T S=$S; [[ $RC == 4 ]] && as_before"
ok "the configuration is the known one again" config_known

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
