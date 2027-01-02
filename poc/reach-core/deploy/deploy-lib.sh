#!/bin/bash
# Shared by deploy-core.sh and rollback-core.sh (sourced, never run on its own).
#
# Every external command and every path can be replaced through the environment, which is how test-deploy.sh runs the
# whole switch against stand-ins without touching a real service.

SYSTEMCTL=${SYSTEMCTL:-systemctl}
CURL=${CURL:-curl}
SS=${SS:-ss}
JOURNALCTL=${JOURNALCTL:-journalctl}
PORT=${PORT:-18548}
BASE=${BASE:-http://127.0.0.1:$PORT}
NODE_UNIT=${NODE_UNIT:-isoc-mcp-dev.service}
CORE_UNIT=${CORE_UNIT:-reach-core-dev.service}
LEGACY=${LEGACY:-/var/lib/isoc-mcp}
CORE_STATE=${CORE_STATE:-/var/lib/isoc-mcp-core}
CONFIG_DIR=${CONFIG_DIR:-/etc/reach-core}
RELEASE_DIR=${RELEASE_DIR:-/home/aella/reach-core-release}
BACKUPS=${BACKUPS:-/home/aella/backups}
E2E_MARKER=${E2E_MARKER:-/home/aella/isoc-reports/e2e-active}
LOCK_FILE=${LOCK_FILE:-/run/lock/reach-core-deploy.lock}
UNIT_DIR=${UNIT_DIR:-/etc/systemd/system}
# Who the Core runs as and builds as, and where that account lives.
SERVICE_USER=${SERVICE_USER:-aella}
SERVICE_HOME=${SERVICE_HOME:-/home/$SERVICE_USER}
# "-o USER -g USER" in production; the tests run unprivileged and clear it.
INSTALL_OWNER=${INSTALL_OWNER--o $SERVICE_USER -g $SERVICE_USER}
# Seconds the replacement must keep answering, unrestarted, before the switch counts as done.
READY_TIMEOUT=${READY_TIMEOUT:-40}
STABLE_SECONDS=${STABLE_SECONDS:-15}
STOP_TIMEOUT=${STOP_TIMEOUT:-60}
SWITCH_QUIET_WAIT=${SWITCH_QUIET_WAIT:-90}
# How long the calls that are under way get to finish once nothing new is taken, and the Core's own report of what a
# restart would end (see restart.rs; the unit's RuntimeDirectory).
DRAIN_WAIT=${DRAIN_WAIT:-150}
RESTART_REPORT=${RESTART_REPORT:-/run/reach-core/restart.json}
SIGNAL=${SIGNAL:-kill}
STAMP=${STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() {
  log "ERROR: $1" >&2
  exit "${2:-1}"
}

# Print one state. Only initial Node adoption may opt into the pristine-host
# exception. No Core compatibility check or bare rollback ever opts in.
native_history_state() {
  local result
  result=$("$NODE" - "$LIVE" "${1:-$LIVE}" "$CORE_STATE/state" "${2:-}" <<'JS'
const fs = require("node:fs");
const {execFileSync} = require("node:child_process");
const [live, tested, canonical, context] = process.argv.slice(2);

// Shell -e cannot distinguish ENOENT from EACCES/EIO. Never follow the
// final component, including dangling links and empty intent directories.
function entry(path) {
  try { return fs.lstatSync(path); }
  catch (error) {
    if (error.code !== "ENOENT") throw error;
    return null;
  }
}
function config(path) {
  if (!entry(path)?.isFile()) throw Error();
  const data = JSON.parse(execFileSync("jq", ["-ces", "select(length == 1) | .[0]", path],
                                      {stdio: ["ignore", "pipe", "ignore"]}));
  for (const field of ["state_dir", "state_key_file"]) {
    const value = data[field];
    if (typeof value !== "string" || !value.startsWith("/") || value.includes("\0")) throw Error();
  }
  if (!Object.hasOwn(data, "state_startup")) data.state_startup = "legacy";
  if (!["legacy", "existing_native"].includes(data.state_startup)) throw Error();
  return data;
}
function metadata(state) {
  const parent = entry(state);
  if (!parent) return "missing";
  if (!parent.isDirectory()) return "unknown";
  const dir = state + "/metadata";
  const info = entry(dir);
  if (!info) return "missing";
  if (!info.isDirectory()) return "unknown";
  return entry(dir + "/native-intents") ? "present" : "absent";
}
function probe() {
  const base = metadata(canonical);
  if (!entry(live)) {
    if (context === "initial" && base === "missing") {
      const candidate = config(tested);
      if (candidate.state_startup === "legacy" && metadata(candidate.state_dir) === "missing")
        return "absent";
    }
    return "unknown";
  }
  const current = config(live);
  const target = tested === live ? current : config(tested);
  if (target.state_dir !== current.state_dir || target.state_key_file !== current.state_key_file ||
      (current.state_startup === "existing_native" && target.state_startup !== "existing_native"))
    return "unknown";
  const store = metadata(current.state_dir);
  if (base === "unknown" || store === "unknown") return "unknown";
  if (base === "present" || store === "present" ||
      current.state_startup === "existing_native" || target.state_startup === "existing_native")
    return "present";
  return store === "absent" ? "absent" : "unknown";
}
try { console.log(probe()); } catch { console.log("unknown"); }
JS
  ) || result=unknown
  printf '%s\n' "$result"
}

native_history_present() {
  [[ $(native_history_state "$@") != absent ]]
}

# ---- Readiness -----------------------------------------------------------------------------------------------------
# `/health` alone proves nothing (the Core answers it unconditionally and the Node gateway has none), so a gateway
# counts as ready only when the whole client path answers: OAuth discovery, the MCP endpoint refusing an anonymous call
# the way clients expect, and the Native Login page.
READY_WHY=""
probe_status() { # URL [curl options] -> HTTP status on stdout ("000" when nothing answered)
  local url=$1
  shift
  "$CURL" -sS -o /dev/null -w '%{http_code}' --max-time 3 "$@" "$url" 2>/dev/null || true
}
probe_body() { # URL -> "STATUS<newline>BODY"
  local out status
  out=$("$CURL" -sS --max-time 3 -w '\n%{http_code}' "$1" 2>/dev/null) || {
    printf '000\n'
    return 0
  }
  status=${out##*$'\n'}
  printf '%s\n%s\n' "$status" "${out%$'\n'*}"
}

gateway_ready() {
  local reply status body headers code
  reply=$(probe_body "$BASE/.well-known/oauth-protected-resource")
  status=${reply%%$'\n'*}
  body=${reply#*$'\n'}
  if [[ $status != 200 || $body != *'"resource"'* ]]; then
    READY_WHY="protected-resource metadata: HTTP $status"
    return 1
  fi
  reply=$(probe_body "$BASE/.well-known/oauth-authorization-server")
  status=${reply%%$'\n'*}
  body=${reply#*$'\n'}
  if [[ $status != 200 || $body != *'token_endpoint'* ]]; then
    READY_WHY="authorization-server metadata: HTTP $status"
    return 1
  fi
  headers=$(mktemp)
  code=$("$CURL" -sS -o /dev/null -D "$headers" -w '%{http_code}' --max-time 3 -X POST \
    -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"deploy-check","version":"1"}}}' \
    "$BASE/mcp" 2>/dev/null) || code=000
  if [[ $code != 401 ]] || ! grep -qi '^www-authenticate: *bearer' "$headers"; then
    rm -f "$headers"
    READY_WHY="anonymous POST /mcp: HTTP $code without a Bearer challenge"
    return 1
  fi
  rm -f "$headers"
  status=$(probe_status "$BASE/native-login/member/")
  if [[ $status != 200 ]]; then
    READY_WHY="native login page: HTTP $status"
    return 1
  fi
  READY_WHY=""
}

core_ready() {
  gateway_ready || return 1
  local reply
  reply=$(probe_body "$BASE/health")
  if [[ ${reply%%$'\n'*} != 200 || $reply != *'"ok"'* ]]; then
    READY_WHY="Core /health: HTTP ${reply%%$'\n'*}"
    return 1
  fi
}

unit_show() { "$SYSTEMCTL" show -p "$1" --value "$2" 2>/dev/null || true; }

# wait_ready UNIT FUNCTION: the function must succeed before READY_TIMEOUT, with the unit active.
wait_ready() {
  local unit=$1 check=$2 waited=0
  while ((waited < READY_TIMEOUT)); do
    if "$SYSTEMCTL" is-active --quiet "$unit" && "$check"; then
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  [[ -n $READY_WHY ]] || READY_WHY="$unit is not active"
  return 1
}

# stable_for UNIT FUNCTION: for STABLE_SECONDS the unit stays active under one process, is never restarted and keeps
# passing the readiness check, and its journal shows no panic.
stable_for() {
  local unit=$1 check=$2 pid restarts second since
  pid=$(unit_show MainPID "$unit")
  restarts=$(unit_show NRestarts "$unit")
  since=$(date -u '+%Y-%m-%d %H:%M:%S')
  for ((second = 0; second < STABLE_SECONDS; second++)); do
    sleep 1
    if ! "$SYSTEMCTL" is-active --quiet "$unit"; then
      READY_WHY="$unit stopped during the stability window"
      return 1
    fi
    if [[ $(unit_show MainPID "$unit") != "$pid" || $(unit_show NRestarts "$unit") != "$restarts" ]]; then
      READY_WHY="$unit restarted during the stability window"
      return 1
    fi
    if ! "$check"; then
      return 1
    fi
  done
  if "$JOURNALCTL" -u "$unit" --since "$since" --no-pager -q 2>/dev/null | grep -qi 'panicked'; then
    READY_WHY="$unit logged a panic"
    return 1
  fi
}

port_connections() { "$SS" -Htn state established "( sport = :$PORT )" | wc -l; }

# wait_stopped UNIT: inactive, and nothing listens on the port any more.
wait_stopped() {
  local unit=$1 waited=0
  while ((waited < STOP_TIMEOUT)); do
    if ! "$SYSTEMCTL" is-active --quiet "$unit" && [[ -z $("$SS" -Htln "( sport = :$PORT )") ]]; then
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  return 1
}

# ---- State copies --------------------------------------------------------------------------------------------------
# Content hashes plus type, mode and owner of everything below a directory: what a backup must reproduce exactly.
manifest() {
  (
    cd "$1" || exit 1
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
    find . -printf '%y %m %U:%G %p\n' | LC_ALL=C sort -k4
  )
}

# backup_verified SOURCE DEST: an owner-only copy that is proven identical (content, modes, owners) before it is
# trusted. The source is re-read until it holds still, so a periodic save during the copy cannot cause a false alarm.
backup_verified() {
  local source=$1 dest=$2 attempt before after copy
  [[ -d $source ]] || die "nothing to back up at $source" 6
  [[ ! -e $dest ]] || die "backup target already exists: $dest" 6
  for attempt in 1 2 3; do
    before=$(manifest "$source")
    (
      umask 077
      "${CP:-cp}" -a "$source" "$dest"
    ) || die "copying $source failed" 6
    copy=$(manifest "$dest")
    after=$(manifest "$source")
    if [[ $before == "$after" && $copy == "$before" ]]; then
      chmod 0700 "$dest"
      printf '%s\n' "$copy" >"$dest.manifest"
      chmod 0600 "$dest.manifest"
      log "backup verified: $dest ($(grep -c . <<<"$copy") entries)"
      return 0
    fi
    log "backup of $source did not match (attempt $attempt); retrying" >&2
    rm -rf -- "$dest" "$dest.manifest"
    sleep 1
  done
  die "backup of $source could not be verified" 6
}

# ---- Locking -------------------------------------------------------------------------------------------------------
take_lock() {
  exec 9>"$LOCK_FILE"
  flock -n 9 || die "another deploy or rollback is running ($LOCK_FILE)" 7
}

# ---- A switch that was cut off -----------------------------------------------------------------------------------------
# Written before the first thing changes and taken away when what serves then was verified. A script that is killed, or a host
# that loses its power, leaves it behind: then nobody guesses which release, configuration and unit belong together.
#   .mode   upgrade | first | initial | rollback | restart | edge
#   .set    the verified set that brings back what served before (upgrade, rollback)
#   .to     what was to serve afterwards: revision, digest of the worker manifest, digest of the configuration
SWITCH=$RELEASE_DIR/switch.json
SWITCHING=0
begin_switch() { # MODE SET REVISION PIN CONFIG-DIGEST
  jq -n --arg mode "$1" --arg set "$2" --arg rev "$3" --arg pin "$4" --arg config "$5" --arg backup "${BACKUP:-none}" --arg stamp "$STAMP" \
    '{mode:$mode,set:$set,to:{sha:$rev,pin:$pin,config:$config},backup:$backup,stamp:$stamp}' >"$SWITCH.new"
  sync "$SWITCH.new"
  mv -f "$SWITCH.new" "$SWITCH"
  sync "$RELEASE_DIR"
  SWITCHING=1
}
end_switch() {
  SWITCHING=0
  rm -f -- "$SWITCH"
  sync "$RELEASE_DIR"
}
no_switch_left() {
  [[ ! -e $SWITCH ]] ||
    die "refusing: the switch of $(jq -r '.stamp // "?"' "$SWITCH" 2>/dev/null) was cut off (${SWITCH}). Finish it or take it back first: deploy-core.sh --recover" 8
}

RUN_AS=${RUN_AS-/usr/sbin/runuser -u $SERVICE_USER --}
as_aella() { $RUN_AS env HOME="$SERVICE_HOME" PATH="$SERVICE_HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin" "$@"; }
install_owned() { install ${INSTALL_OWNER:+$INSTALL_OWNER} "$@"; }
digest() { sha256sum -- "$1" | cut -d' ' -f1; }
LIVE=$CONFIG_DIR/core.json
SET=$RELEASE_DIR/previous.set
UNIT=$UNIT_DIR/$CORE_UNIT
BROWSERS=${BROWSERS:-$(sed -n 's/^Environment=PLAYWRIGHT_BROWSERS_PATH=//p' "$HERE/reach-core-dev.service.example")}
NODE=$(jq -er .node "$HERE/core.dev.example.json")
OPENSSL=$(jq -er .openssl "$HERE/core.dev.example.json")

# The unit for this host: the example with the account and the places this deployment uses.
install_unit() {
  local state="ReadWritePaths=$CORE_STATE" runtime
  [[ $CORE_STATE != /var/lib/* ]] || state="StateDirectory=${CORE_STATE#/var/lib/}"
  runtime=$(basename "$(dirname "$RESTART_REPORT")")
  sed -e "s|/home/aella/reach-core-release|$RELEASE_DIR|g" -e "s|/etc/reach-core/|$CONFIG_DIR/|g" \
    -e "s|^Environment=PLAYWRIGHT_BROWSERS_PATH=.*|Environment=PLAYWRIGHT_BROWSERS_PATH=$BROWSERS|" \
    -e "s|^User=.*|User=$SERVICE_USER|" -e "s|^Group=.*|Group=$SERVICE_USER|" \
    -e "s|^StateDirectory=.*|$state|" -e "s|^RuntimeDirectory=.*|RuntimeDirectory=$runtime|" \
    "$HERE/reach-core-dev.service.example" >"$UNIT.new"
  chmod 0644 "$UNIT.new"
  mv -f "$UNIT.new" "$UNIT"
  place_restart_rule || echo "note: $RESTART_RULE could not be written. Updates of the host may restart the Core until it is there."
}
# Security updates of the host do not restart the Core in the middle of somebody's work. needrestart goes on naming it. A file
# somebody else wrote under this name stays, and a link or a pipe is not opened.
place_restart_rule() {
  local rule
  if [[ -d $(dirname "$RESTART_RULE") && ! -e $RESTART_RULE && ! -L $RESTART_RULE ]]; then
    rule=$(mktemp "$(dirname "$RESTART_RULE")/.reach-rule.XXXXXX" 2>/dev/null) || return 1
    # Not over a file that somebody has put there meanwhile.
    restart_rule >"$rule" && chmod 0644 "$rule" && mv -nT "$rule" "$RESTART_RULE" || { rm -f -- "$rule"; return 1; }
    rm -f -- "$rule"
  elif [[ -d $(dirname "$RESTART_RULE") ]] && ! { [[ -f $RESTART_RULE && ! -L $RESTART_RULE ]] && restart_rule | cmp -s - "$RESTART_RULE"; }; then
    echo "note: $RESTART_RULE is not as this deployment writes it, and stays as it is. It should hold:"
    restart_rule
  fi
}
restart_rule() {
  printf '%s\n' "# Written by the deployment of Reach: updates of the host do not restart it by themselves. A file that was changed stays as it is." \
    "\$nrconf{override_rc}{qr(^${CORE_UNIT//./\\.}\$)} = 0;" "\$nrconf{override_rc}{qr(^reach-edge\\.service\$)} = 0;"
}
RESTART_RULE=${RESTART_RULE:-${UNIT_DIR%/systemd/system}/needrestart/conf.d/reach-core.conf}

bundle_tool() {
  as_aella env PLAYWRIGHT_BROWSERS_PATH="$BROWSERS" "$NODE" --experimental-vm-modules "$HERE/worker-bundle.mjs" "$@"
}
build_bundle() {
  local dir=$RELEASE_DIR/reach-worker.$1
  [[ ! -L $dir ]] || die "symlink worker bundle refused" 6
  if [[ -f $dir/WORKER.json && -f $dir/WORKER.sha256 && -f $dir/worker-host/worker_main.mjs &&
        -d $dir/node_modules && -f $dir/package-lock.json && -f $dir/worker-probe.mjs ]]; then
    bundle_tool verify "$dir" "$1" || die "existing worker bundle failed verification" 6
    return
  fi
  [[ ! -e $dir.new ]] || mv -T "$dir.new" "$dir.incomplete-$$"
  install_owned -d -m 0755 "$dir.new"
  bundle_tool build "$dir.new" "$1" "$2"
  bundle_tool verify "$dir.new" "$1"
  chmod -R a-w "$dir.new"
  [[ ! -e $dir ]] || mv -T "$dir" "$dir.partial-$$"
  mv -T "$dir.new" "$dir"
}

# Always check the expected paths, even when the previous Core predates manifest support.
verify_files() {
  local rev=$1 cfg=$2 pin=$3 bin=$RELEASE_DIR/reach-core.$1 dir=$RELEASE_DIR/reach-worker.$1 rdp
  [[ $pin =~ ^[a-f0-9]{64}$ && ! -L $bin && ! -L $dir ]] || return 1
  [[ $rev =~ ^[0-9a-f]{40}$ && -x $bin && -x $NODE && -x $OPENSSL &&
     $(digest "$bin") == "$(cut -d' ' -f1 "$bin.sha256")" &&
     $(digest "$dir/WORKER.json") == "$pin" ]] || return 1
  jq -e --arg script "$dir/worker-host/worker_main.mjs" --arg pin "$pin" --arg node "$NODE" --arg ssl "$OPENSSL" '
    .worker_script==$script and .node==$node and .openssl==$ssl and
    ((.worker_manifest_sha256 // $pin)==$pin)' "$cfg" >/dev/null || return 1
  rdp=$(jq -r '.rdp.worker // empty' "$cfg") || return 1
  if [[ -f $RELEASE_DIR/reach-rdp-worker.$rev.sha256 ]]; then
    [[ -x $RELEASE_DIR/reach-rdp-worker.$rev &&
       $(digest "$RELEASE_DIR/reach-rdp-worker.$rev") == "$(cat "$RELEASE_DIR/reach-rdp-worker.$rev.sha256")" ]] || return 1
  fi
  if [[ -n $rdp ]]; then
    [[ $rdp == "$RELEASE_DIR/reach-rdp-worker.$rev" && -x $rdp &&
       $(digest "$rdp") == "$(jq -er .rdp.worker_sha256 "$cfg")" ]] || return 1
  fi
  # All that a manifest names today is asked for, unless the caller says that this is the release before (WAY_BACK=1).
  bundle_tool "$([[ ${WAY_BACK:-} == 1 ]] && echo verify-previous || echo verify)" "$dir" "$rev" || return 1
  as_aella "$NODE" --check "$dir/worker-host/worker_main.mjs" || return 1
  as_aella env PLAYWRIGHT_BROWSERS_PATH="$BROWSERS" "$bin" check-config "$cfg"
}

verify_loaded() {
  local rev=$1 cfg_hash=$2 pin=$3 pid exe dir=$RELEASE_DIR/reach-worker.$1 loaded
  pid=$(unit_show MainPID "$CORE_UNIT")
  [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  local proc=${PROC_ROOT:-/proc}/$pid
  exe=$proc/exe
  local -a args
  mapfile -d '' -t args <"$proc/cmdline" || return 1
  [[ ${#args[@]} == 2 && ${args[0]} == "$RELEASE_DIR/reach-core" && ${args[1]} == "$LIVE" ]] || return 1
  grep -zFxq "PLAYWRIGHT_BROWSERS_PATH=$BROWSERS" "$proc/environ" || return 1
  [[ $(readlink "$exe") == "$RELEASE_DIR/reach-core.$rev" &&
     $(digest "$exe") == "$(cut -d' ' -f1 "$RELEASE_DIR/reach-core.$rev.sha256")" &&
     $(digest "$LIVE") == "$cfg_hash" ]] || return 1
  verify_files "$rev" "$LIVE" "$pin" || return 1
  loaded=$(as_aella env PLAYWRIGHT_BROWSERS_PATH="$BROWSERS" "$NODE" "$dir/worker-probe.mjs" "$(jq -er .worker_script "$LIVE")") || return 1
  [[ $loaded == "$rev" && $(unit_show MainPID "$CORE_UNIT") == "$pid" ]]
}

# Restrictions that were set in the state (application access, desktop networks, people under review after a recovery): a
# release that does not know one would pass over it, and what was withdrawn would be open again. Each leaves its name in the
# state; a release says itself whether it honours them all, and one that does not know the question honours none.
restrictions_honoured() { # BINARY CONFIG
  local state left
  state=$(jq -er .state_dir "$2") || return 1
  [[ -d $state/metadata/state-guard ]] || return 0
  left=$(find "$state/metadata/state-guard" -type f ! -name key -printf '%f ') || return 1
  [[ -n $left ]] || return 0
  as_aella "$1" check-restrictions "$2" >/dev/null 2>&1 || {
    log "this release would pass over restrictions that were set since: $left" >&2
    return 1
  }
}

# How far the security fixes of a release go. One from before there was a number has none.
security_level() { # BINARY
  local level
  level=$(as_aella "$1" security-level 2>/dev/null) || level=0
  [[ $level =~ ^[0-9]+$ ]] || level=0
  printf '%s\n' "$level"
}

history_check() {
  unset HISTORY
  restrictions_honoured "$1" "$2" || return 1
  case $(native_history_state "$2") in
    absent) HISTORY=absent ;;
    present)
      as_aella "$1" check-native-history "$2" || return 1
      HISTORY=verified ;;
    *) return 1 ;;
  esac
}

save_previous() {
  local rev=$1 cfg=$2 pin=$3 bin=$RELEASE_DIR/reach-core.$1 saved=$LIVE.pre-$SHA
  # The pin of one that has none in its configuration comes from its own folder, and vouches for nothing.
  WAY_BACK=$([[ $(jq -r '.worker_manifest_sha256 // empty' "$LIVE") == "$pin" ]] && echo 1) \
    verify_files "$rev" "$cfg" "$pin" || die "previous release incomplete" 6
  history_check "$bin" "$cfg" || die "previous release incompatible with current history" 6
  if [[ -e $saved ]]; then saved=$(mktemp "$saved.XXXXXXXX"); fi
  install_owned -m 0600 "$cfg" "$saved.new"
  mv -f "$saved.new" "$saved"
  # The unit is a part of the release: it is written with the next one, so it goes back with this one.
  local unit_copy="" unit_hash=""
  if [[ -f $UNIT ]]; then
    unit_copy=$RELEASE_DIR/unit.$rev
    install_owned -m 0644 "$UNIT" "$unit_copy.new"
    mv -f "$unit_copy.new" "$unit_copy"
    unit_hash=$(digest "$unit_copy")
  fi
  local rdp rdp_hash
  rdp=$(jq -r '.rdp.worker // empty' "$cfg")
  if [[ -z $rdp && -f $RELEASE_DIR/reach-rdp-worker.$rev.sha256 ]]; then rdp=$RELEASE_DIR/reach-rdp-worker.$rev; fi
  rdp_hash=""
  if [[ -n $rdp ]]; then rdp_hash=$(digest "$rdp"); fi
  jq -n --arg rdp "$rdp" --arg rdp_hash "$rdp_hash" --arg sha "$rev" --arg bin "$bin" --arg hash "$(digest "$bin")" \
    --arg bundle "$RELEASE_DIR/reach-worker.$rev" --arg pin "$pin" --arg cfg "$saved" \
    --arg cfg_hash "$(digest "$saved")" --arg backup "$BACKUP" --arg history "$HISTORY" \
    --arg unit "$unit_copy" --arg unit_hash "$unit_hash" '
    {sha:$sha,core:{path:$bin,sha256:$hash},rdp:{path:$rdp,sha256:$rdp_hash},
     bundle:{path:$bundle,manifest_sha256:$pin},config:{path:$cfg,sha256:$cfg_hash},
     unit:{path:$unit,sha256:$unit_hash},
     state_backup:$backup,check_native_history:$history}' >"$SET.new"
  mv -f "$SET.new" "$SET"
}

valid_history_record() {
  jq -es 'length == 1 and (.[0].check_native_history == "verified" or .[0].check_native_history == "absent")' "$1" >/dev/null
}

previous_ready() {
  valid_history_record "$SET" || return 1
  local saved bin
  OLD=$(jq -er .sha "$SET") || return 1
  OLD_PIN=$(jq -er .bundle.manifest_sha256 "$SET") || return 1
  OLD_HASH=$(jq -er .config.sha256 "$SET") || return 1
  saved=$(jq -er .config.path "$SET") || return 1
  bin=$RELEASE_DIR/reach-core.$OLD
  [[ $OLD =~ ^[0-9a-f]{40}$ && $saved == "$LIVE.pre-"* && $(digest "$saved") == "$OLD_HASH" &&
     $(digest "$bin") == "$(jq -er .core.sha256 "$SET")" ]] || return 1
  local rdp
  rdp=$(jq -r .rdp.path "$SET") || return 1
  if [[ -n $rdp ]]; then
    [[ $rdp == "$RELEASE_DIR/reach-rdp-worker.$OLD" && -x $rdp &&
       $(digest "$rdp") == "$(jq -er .rdp.sha256 "$SET")" ]] || return 1
  fi
  jq -e --arg bin "$bin" --arg dir "$RELEASE_DIR/reach-worker.$OLD" --slurpfile c "$saved" '
    .core.path==$bin and .bundle.path==$dir and ($c[0].rdp==null or
    (.rdp.path==$c[0].rdp.worker and .rdp.sha256==$c[0].rdp.worker_sha256))' "$SET" >/dev/null || return 1
  # A set of before the unit was kept has none, and then the unit stays as it is.
  OLD_UNIT=$(jq -r '.unit.path // empty' "$SET") || return 1
  if [[ -n $OLD_UNIT ]]; then
    [[ $OLD_UNIT == "$RELEASE_DIR/unit.$OLD" && $(digest "$OLD_UNIT") == "$(jq -er .unit.sha256 "$SET")" ]] || return 1
  fi
  OLD_CFG=$CONFIG_DIR/previous.json
  install_owned -m 0600 "$saved" "$OLD_CFG" || return 1
  [[ $(digest "$OLD_CFG") == "$OLD_HASH" ]] || return 1
  WAY_BACK=1 verify_files "$OLD" "$OLD_CFG" "$OLD_PIN" || return 1
  history_check "$bin" "$OLD_CFG"
}

restore_previous() {
  previous_ready || die "previous set invalid or incompatible with CURRENT state; refusing fallback; investigate the recorded set and current state" 6
  mv -f "$OLD_CFG" "$LIVE" || die "config restore failed" 6
  ln -sfn "$RELEASE_DIR/reach-core.$OLD" "$RELEASE_DIR/reach-core" || die "link restore failed" 6
  if [[ -n $OLD_UNIT ]]; then
    install -m 0644 "$OLD_UNIT" "$UNIT" && "$SYSTEMCTL" daemon-reload || die "unit restore failed" 6
  fi
  "$SYSTEMCTL" start "$CORE_UNIT" && wait_ready "$CORE_UNIT" core_ready &&
    stable_for "$CORE_UNIT" core_ready && WAY_BACK=1 verify_loaded "$OLD" "$OLD_HASH" "$OLD_PIN" ||
    die "previous release failed loaded verification" 5
  record_current "$OLD" || die "cannot record restored release" 5
}
record_current() {
  digest "$LIVE" >"$RELEASE_DIR/config.$1.sha256.new" &&
    mv -f "$RELEASE_DIR/config.$1.sha256.new" "$RELEASE_DIR/config.$1.sha256" &&
    printf '%s\n' "$1" >"$RELEASE_DIR/current-sha.new" && mv -f "$RELEASE_DIR/current-sha.new" "$RELEASE_DIR/current-sha"
}

# ---- Room for a restart ------------------------------------------------------------------------------------------------
# A Core that can make room says so in /health. One from before cannot: SIGUSR1 would end it.
DRAINED=0
can_drain() {
  local reply
  reply=$(probe_body "$BASE/health")
  [[ ${reply%%$'\n'*} == 200 ]] && jq -e '.draining | type == "boolean"' <<<"${reply#*$'\n'}" >/dev/null 2>&1
}
restart_report() { # JQ-FILTER: over the report of the process that is running, and only of that one
  jq -er --argjson pid "$(unit_show MainPID "$CORE_UNIT")" "select(.pid == \$pid) | $1" "$RESTART_REPORT" 2>/dev/null
}
# Who loses what. Sign-ins that are saved come back by themselves and are not listed.
show_losses() {
  restart_report '.losses[] | "  \(.member): \(if .what == "desktop" then "desktop session" elif .what == "sign_in_under_way" then "a person is signing in or holds the browser" else "signed in, and the sign-in could not be saved" end) (\(.name))"' >&2 || true
}
# The running Core takes nothing new from here on, finishes what it has and saves every sign-in.
drain_core() {
  local waited=0 left
  "$SIGNAL" -USR1 "$(unit_show MainPID "$CORE_UNIT")" || die "the running Core could not be asked to make room" 5
  DRAINED=1
  log "the running Core takes no new calls"
  until [[ $(restart_report 'select(.draining) | .calls + .saving') == 0 ]]; do
    if ((waited >= DRAIN_WAIT)); then
      left=$(restart_report '"\(.calls) call(s), \(.saving) save(s)"') || left="no report"
      die "refusing: still under way after $DRAIN_WAIT s: $left" 3
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "nothing is under way any more (waited $waited s)"
}
# When nothing was switched, the Core that is still running takes calls again.
resume_core() {
  [[ $DRAINED == 1 ]] || return 0
  DRAINED=0
  "$SIGNAL" -USR2 "$(unit_show MainPID "$CORE_UNIT")" && log "the running Core takes calls again"
}

# Check twice. A missing counter or failed probe cannot establish that a restart is safe.
check_session_risk() {
  local reply at_risk
  reply=$(probe_body "$BASE/health")
  [[ ${reply%%$'\n'*} == 200 ]] || die "refusing: session health unavailable" 3
  at_risk=$(jq -es '
    select(length == 1) | .[0] | select(.status == "ok") | .sessions
    | select(all(.with_person, .desktops, .signed_in, .saved; type == "number" and . >= 0 and . == floor))
    | select(.saved <= .signed_in)
    | .with_person + .desktops + (.signed_in - .saved)
  ' <<<"${reply#*$'\n'}" 2>/dev/null) || die "refusing: invalid session counts" 3
  [[ $at_risk == 0 ]] && return 0
  log "a restart would end $at_risk sign-in(s) or desktop(s) that nothing brings back:" >&2
  show_losses
  [[ ${ALLOW_SESSION_LOSS:-} == 1 ]] || die "refusing: a restart would end $at_risk sign-in(s)" 3
}
