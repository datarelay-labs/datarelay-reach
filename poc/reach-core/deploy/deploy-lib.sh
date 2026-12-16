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
# "-o aella -g aella" in production; the tests run unprivileged and clear it.
INSTALL_OWNER=${INSTALL_OWNER--o aella -g aella}
# Seconds the replacement must keep answering, unrestarted, before the switch counts as done.
READY_TIMEOUT=${READY_TIMEOUT:-40}
STABLE_SECONDS=${STABLE_SECONDS:-15}
STOP_TIMEOUT=${STOP_TIMEOUT:-60}
SWITCH_QUIET_WAIT=${SWITCH_QUIET_WAIT:-90}
STAMP=${STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() {
  log "ERROR: $1" >&2
  exit "${2:-1}"
}

# The explicit initialized-mode configuration is itself a fence even if
# the entire Native namespace or canonical metadata path has disappeared.
# Invalid/unknown mode or non-directory metadata is not permission to fall
# back to a runtime that cannot share the state.
state_startup_mode() {
  jq -er 'if has("state_startup") then .state_startup | select(. == "legacy" or . == "existing_native") else "legacy" end' "$1" 2>/dev/null
}
native_history_present() {
  local metadata="$CORE_STATE/state/metadata" state mode
  [[ -e $metadata/native-intents || -L $metadata/native-intents ]] && return 0
  if [[ -e $metadata || -L $metadata ]] && [[ ! -d $metadata || -L $metadata ]]; then return 0; fi
  if [[ -e $CONFIG_DIR/core.json || -L $CONFIG_DIR/core.json ]]; then
    state=$(jq -er '.state_dir | select(type=="string" and startswith("/"))' "$CONFIG_DIR/core.json" 2>/dev/null) || return 0
    mode=$(state_startup_mode "$CONFIG_DIR/core.json") || return 0
    [[ $mode == existing_native ]] && return 0
    metadata="$state/metadata"
    [[ -e $metadata/native-intents || -L $metadata/native-intents ]] && return 0
    if [[ -e $metadata || -L $metadata ]] && [[ ! -d $metadata || -L $metadata ]]; then return 0; fi
  fi
  return 1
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
