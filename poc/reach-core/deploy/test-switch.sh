#!/bin/bash
# Ends every switch of these scripts with SIGKILL after each single step it takes, as a lost power supply would, and proves what is
# left: a new switch is refused, and `deploy-core.sh --recover` leaves one whole release, the new one or the one of before, with its
# program, configuration and unit. The same stand-ins as test-deploy.sh; nothing real is touched.
#
#   test-switch.sh [upgrade|initial|first|rollback|history|edge|edge-program|edge-away ...]     (default: all of them, side by side)
set -u
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export FIXTURE_ONLY=1
# shellcheck source=test-deploy.sh
source "$SELF/test-deploy.sh"
SHA3=3333333333333333333333333333333333333333
export EDGE_WAIT=6

cat >"$FIXTURE/launch" <<'EOF'
#!/bin/bash
echo $$ >"$T/pid"
exec "$@"
EOF
# Does what it stands for. Once a switch has begun it counts, and after step number `kill_at` the whole script is gone.
cat >"$FIXTURE/step" <<'EOF'
#!/bin/bash
name=$(basename "$0")
real=/usr/bin/$name
# What the service manager does it does as a whole, whoever asked for it.
[[ $name != systemctl ]] || real="env PATH=/usr/bin:$PATH $T/bin/real/systemctl"
$real "$@"
status=$?
[[ $name != systemctl || $1 =~ ^(start|stop|restart|enable|disable|daemon-reload)$ ]] || exit $status
if [[ -e $T/kill_at && -e $RELEASE_DIR/switch.json ]]; then
  echo "$name $*" >>"$T/steps"
  if (($(wc -l <"$T/steps") == $(cat "$T/kill_at"))); then
    touch "$T/killed"
    kill -9 -- "-$(cat "$T/pid")"
  fi
fi
exit $status
EOF
chmod +x "$FIXTURE/launch" "$FIXTURE/step"

steps_counted() { # after setup: the commands that change something are counted from now on
  mkdir -p "$T/bin/real"
  mv "$T/bin/systemctl" "$T/bin/real/systemctl"
  local name
  for name in systemctl mv ln cp rm install; do cp "$FIXTURE/step" "$T/bin/$name"; done
  touch "$T/roomy"
}
marked() { # the unit of the release that serves now is told apart from the next one
  sha256sum "$T/units/reach-core-dev.service" | cut -d' ' -f1 >"$T/unit.plain"
  echo "# of before" >>"$T/units/reach-core-dev.service"
}
run_recover() { run_deploy --recover; }
settled() { [[ ! -e $T/rel/switch.json && ! -e $S/draining ]]; }
one_release() { # program, configuration, records and unit are of one and the same release, and it serves
  local sha
  sha=$(cat "$T/rel/current-sha")
  pinned "$sha" && [[ $(readlink "$T/rel/reach-core") == "$T/rel/reach-core.$sha" &&
    $(sha256sum "$T/etc/core.json" | cut -d' ' -f1) == "$(cat "$T/rel/config.$sha.sha256")" ]]
}
unit_of() { # REVISION-OF-BEFORE
  if [[ $(cat "$T/rel/current-sha") == "$1" ]]; then grep -q '^# of before' "$T/units/reach-core-dev.service"; else ! grep -q '^# of before' "$T/units/reach-core-dev.service"; fi
}

cut_off() { # WHOLE COMMAND...: what must hold after the recovery, and the switch
  local whole=$1 n
  shift
  local kept
  kept=$(mktemp -d)
  cp -a "$T/." "$kept"
  for ((n = 1; n < 60; n++)); do
    chmod -R u+w "$T"
    find "$T" -mindepth 1 -delete
    cp -a "$kept/." "$T"
    echo "$n" >"$T/kill_at"
    : >"$T/steps"
    "$@"
    rm -f "$T/kill_at"
    if [[ ! -e $T/killed ]]; then
      ok "$SCENARIO: with nothing cut off it is done (after $((n - 1)) steps)" is "$RC" 0
      ok "$SCENARIO: and leaves nothing to finish" settled
      break
    fi
    local step
    step="$SCENARIO, cut off after step $n ($(tail -1 "$T/steps" | cut -d' ' -f1-2 | sed "s#$T/##g"))"
    sleep 1.2 # what the Core of the fixture does by itself
    if [[ -e $T/rel/switch.json ]]; then
      run_deploy $SHA3
      ok "$step: another switch is refused" is "$RC" 8
      if ((n % 4 == 1)); then
        # The recovery is cut off itself.
        rm -f "$T/killed"
        echo 2 >"$T/kill_at"
        : >"$T/steps"
        run_recover
        rm -f "$T/kill_at"
      fi
      run_recover
      ok "$step: recovered" is "$RC" 0
    fi
    ok "$step: nothing is left to finish" settled
    ok "$step: $whole" "$whole"
    if ((failures > seen)); then
      sed 's/^/     /' "$T/out"
      seen=$failures
    fi
  done
  ok "$SCENARIO: every step was the last one once" test "$n" -gt 2
  chmod -R u+w "$kept"
  rm -rf "$kept"
}

upgrade_whole() { one_release && unit_of $SHA1; }
rollback_whole() { one_release && unit_of $SHA2; }
initial_whole() {
  if [[ -e $S/active.reach-core-dev.service ]]; then one_release; else [[ -e $S/active.isoc-mcp-dev.service && $(cat "$T/legacy/oauth/grants.json") == '{"grant":1}' ]]; fi
}
first_whole() {
  if [[ -e $S/active.reach-core-dev.service ]]; then one_release && [[ -e $S/enabled.reach-core-dev.service ]]; else
    [[ ! -e $T/etc/core.json && ! -e $T/units/reach-core-dev.service && ! -e $T/core-state/state && ! -e $T/rel/reach-core ]]
  fi
}
history_whole() { one_release && [[ $(cat "$T/rel/current-sha") == "$SHA1" ]]; }
edge_whole() { # either the address service with a Core that knows it, or the site of before and a Core that does not
  one_release || return 1
  if [[ -e $S/active.reach-edge.service ]]; then
    [[ -e $T/edge/edge.json && ! -e $T/sites/reach && $(jq -r .edge.socket "$T/etc/core.json") == "$T/edge-run/edge.sock" ]]
  else
    [[ ! -e $T/edge/edge.json && $(readlink "$T/sites/reach") == "$T/available/reach" && $(jq -r '.edge // "none"' "$T/etc/core.json") == none ]]
  fi
}
program_whole() { edge_whole && [[ -e $S/active.reach-edge.service ]] && { cmp -s "$T/rel/reach-edge" "$T/edge-first" || cmp -s "$T/rel/reach-edge" "$T/edge-second"; }; }

scenario() {
  SCENARIO=$1
  failures=0
  checks=0
  seen=0
  TEMPS=()
  trap 'chmod -R u+w "${TEMPS[@]}"; rm -rf "${TEMPS[@]}"' EXIT
  case $1 in
    upgrade)
      setup && run_deploy $SHA1 && marked && steps_counted
      cut_off upgrade_whole run_deploy $SHA2 ;;
    rollback)
      setup && run_deploy $SHA1 && run_deploy $SHA2 && marked && steps_counted
      cut_off rollback_whole run_rollback --previous-release ;;
    initial)
      setup && steps_counted
      cut_off initial_whole run_deploy $SHA1 ;;
    first)
      bare && steps_counted
      export FIRST_CONFIG=$T/first.json
      cut_off first_whole run_deploy $SHA1 ;;
    history)
      setup && run_deploy $SHA1 && steps_counted
      cut_off history_whole run_provision --first-use ;;
    edge)
      edge_setup && steps_counted
      cut_off edge_whole run_edge install $SHA1 ;;
    edge-away)
      edge_setup && run_edge install $SHA1 && steps_counted
      cut_off edge_whole run_edge remove ;;
    edge-program)
      edge_setup && run_edge install $SHA1 && steps_counted
      cp "$T/reach-edge" "$T/edge-first"
      echo "# second" >>"$T/reach-edge"
      cp "$T/reach-edge" "$T/edge-second"
      cut_off program_whole run_edge install $SHA1 ;;
    *) echo "FAIL no such switch: $1" ;;
  esac
}

all=("$@")
((${#all[@]})) || all=(upgrade rollback initial first history edge edge-away edge-program)
export LAUNCH="setsid --wait $FIXTURE/launch"
results=$FIXTURE/results
mkdir "$results"
for name in "${all[@]}"; do
  (scenario "$name") >"$results/$name" 2>&1 &
  while (($(jobs -rp | wc -l) >= ${SIDE_BY_SIDE:-4})); do wait -n; done
done
wait
cat "$results"/*
echo
failed=$(cat "$results"/* | grep -c '^FAIL')
passed=$(cat "$results"/* | grep -c '^ok ')
done_ones=$(cat "$results"/* | grep -c 'every step was the last one once')
if ((failed == 0 && done_ones == ${#all[@]})); then
  echo "ALL OK ($passed checks)"
else
  echo "$failed checks FAILED; $done_ones of ${#all[@]} switches went through every step"
  exit 1
fi
