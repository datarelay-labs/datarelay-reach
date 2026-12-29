#!/bin/bash
# Puts the service in place that lets an administrator change the address, the ports and the certificate of this Reach
# in the portal (Administration > Network, HTTPS), or takes it away again. Without it the portal does not show those pages.
#
#   edge.sh install SHA   the service of that revision, taking over the address nginx serves now
#   edge.sh remove        back to the nginx site and the configuration of before
#   edge.sh recover       after an installation or a removal that was cut off (deploy-core.sh --recover comes here too)
#
# Run as root from the tree of the revision that is deployed. `install` needs, the first time:
#   EDGE_HOST            the name people open now, the one in `origin` of core.json
#   EDGE_CERT, EDGE_KEY  the certificate (with its chain) and the key nginx uses now
#   EDGE_SITE            the nginx site that serves this Reach now (a file or link in sites-enabled); it is set aside
# and takes: EDGE_HTTPS_PORT (443), EDGE_HTTP_PORT (80), EDGE_CERTBOT_NAME (when certbot renews that certificate),
# EDGE_WEBROOT (/var/www/reach-acme; name the webroot certbot uses already), EDGE_TRIAL (300 seconds).
set -Eeuo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=deploy-lib.sh
source "$HERE/deploy-lib.sh"

EDGE_UNIT=${EDGE_UNIT:-reach-edge.service}
EDGE_DIR=${EDGE_DIR:-/etc/reach-edge}
EDGE_STATE=${EDGE_STATE:-/var/lib/reach-edge}
EDGE_RUN=${EDGE_RUN:-/run/reach-edge}
EDGE_NGINX=${EDGE_NGINX:-/etc/nginx/conf.d/reach-edge.conf}
NGINX=${NGINX:-/usr/sbin/nginx}
SYSTEMCTL_PATH=${SYSTEMCTL_PATH:-/usr/bin/systemctl}
CERTBOT=${CERTBOT-$(command -v certbot || true)}
BUILD_TARGET=${BUILD_TARGET:-/home/aella/cargo-target-core}
LIVE=$CONFIG_DIR/core.json
KEPT=$EDGE_DIR/before
BIN=$RELEASE_DIR/reach-edge
# The Core goes by the ending of a configuration, so the changed one has it too.
DRAFT=$CONFIG_DIR/core.edge.json

usage() { sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }
running_sha() { cat "$RELEASE_DIR/current-sha"; }
# The scripts of the next upgrade compare the live configuration with this record.
record_config() { digest "$LIVE" >"$RELEASE_DIR/config.$(running_sha).sha256"; }
put_config() { # FILE: checked by the Core that will read it, then in place as a whole
  as_aella env PLAYWRIGHT_BROWSERS_PATH="$BROWSERS" "$RELEASE_DIR/reach-core" check-config "$1" >/dev/null || die "the Core refuses the changed configuration" 6
  mv -f "$1" "$LIVE"
  record_config
}
restart_core() {
  "$SYSTEMCTL" restart "$CORE_UNIT"
  DRAINED=0
  wait_ready "$CORE_UNIT" core_ready
}
free_to_restart() {
  [[ ! -e $E2E_MARKER ]] || die "refusing: an E2E is running" 3
  check_session_risk
  if can_drain; then
    drain_core
    check_session_risk
  fi
}

put_back() {
  log "putting back what was there before"
  "$SYSTEMCTL" disable --now "$EDGE_UNIT" 2>/dev/null || true
  rm -f -- "$EDGE_NGINX"
  if [[ -s $KEPT/site.name ]]; then
    if [[ -s $KEPT/site.link ]]; then ln -sfn "$(cat "$KEPT/site.link")" "$(cat "$KEPT/site.name")"; else cp -p "$KEPT/site.conf" "$(cat "$KEPT/site.name")"; fi
  fi
  "$NGINX" -t 2>/dev/null && "$SYSTEMCTL" reload nginx || log "nginx has to be looked at: $NGINX -t"
  if [[ -f $LIVE ]] && jq -e .edge "$LIVE" >/dev/null; then
    install_owned -m 0600 /dev/null "$DRAFT"
    jq 'del(.edge)' "$LIVE" >"$DRAFT"
    put_config "$DRAFT"
    restart_core || die "the Core does not answer: $READY_WHY" 5
  fi
  resume_core
}

undo() {
  trap - EXIT
  put_back
  rm -f -- "$EDGE_DIR/edge.json" "$DRAFT"
  end_switch
  die "the service was not put in place; everything is as before" 4
}

working() { [[ $("$BIN" status "$EDGE_DIR/edge.json" 2>/dev/null | jq -r .working 2>/dev/null) == true ]]; }
comes_up() {
  local try
  for ((try = 0; try < ${EDGE_WAIT:-40}; try++)); do
    if working; then return 0; fi
    sleep 0.5
  done
  return 1
}
# The program and the unit of before a replacement, which are kept beside the new ones.
program_back() {
  local path
  path=$(jq -er .program "$KEPT/program.json")
  install -m 0755 "$KEPT/program" "$path.new"
  mv -f "$path.new" "$path"
  ln -sfn "$path" "$BIN"
  install -m 0644 "$KEPT/unit" "$UNIT_DIR/$EDGE_UNIT"
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" restart "$EDGE_UNIT"
  comes_up || die "the program of before does not serve either: journalctl -u $EDGE_UNIT" 5
  forget_program
}
forget_program() { rm -f -- "$KEPT/program.json" "$KEPT/unit" "$KEPT/program"; }
# Kept before anything is written over it: a program of the same revision has the same name.
keep_program() {
  working || die "the service that is there does not work; look at it before it is replaced: journalctl -u $EDGE_UNIT" 5
  install -d -m 0700 "$KEPT"
  forget_program
  install -m 0755 "$BIN" "$KEPT/program"
  install -m 0644 "$UNIT_DIR/$EDGE_UNIT" "$KEPT/unit"
  jq -n --arg program "$(readlink -f "$BIN")" '{program:$program}' >"$KEPT/program.json"
  begin_switch edge "" "$1" "" "$(digest "$LIVE")"
  trap 'trap - EXIT; program_back; end_switch; die "the new program does not serve; the one of before does" 4' EXIT
}
place_program() { # FILE REVISION
  install -m 0755 "$1" "$BIN.$2.new"
  mv -f "$BIN.$2.new" "$BIN.$2"
}

install_edge() {
  local sha=$1 first=1 origin
  [[ $sha =~ ^[a-f0-9]{40}$ ]] || usage
  [[ $sha == "$(running_sha)" ]] || die "deploy the Core of that revision first; $(running_sha) is serving" 2
  [[ -f $LIVE ]] || die "no Core is installed here" 2
  [[ ! -e $EDGE_DIR/edge.json ]] || first=0
  if [[ -z ${PREBUILT_EDGE:-} ]]; then
    (cd "$HERE/.." && as_aella env CARGO_TARGET_DIR="$BUILD_TARGET" cargo build --release --locked --offline -p reach-edge)
  fi
  [[ $first == 1 ]] || keep_program "$sha"
  place_program "${PREBUILT_EDGE:-$BUILD_TARGET/release/reach-edge}" "$sha"
  if [[ $first == 1 ]]; then
    : "${EDGE_HOST:?name the address people open now}" "${EDGE_CERT:?}" "${EDGE_KEY:?}" "${EDGE_SITE:?name the nginx site that serves it now}"
    [[ -f $EDGE_CERT && -f $EDGE_KEY && -e $EDGE_SITE ]] || die "the certificate, the key or the nginx site is not there" 2
    origin=https://$EDGE_HOST
    [[ ${EDGE_HTTPS_PORT:-443} == 443 ]] || origin=$origin:$EDGE_HTTPS_PORT
    [[ $(jq -r .origin "$LIVE") == "$origin" ]] || die "core.json serves $(jq -r .origin "$LIVE") and not $origin" 2
    free_to_restart
    install -d -m 0700 "$EDGE_DIR" "$KEPT" "$EDGE_STATE"
    install -d -m 0755 "${EDGE_WEBROOT:=/var/www/reach-acme}"
    cp -p "$LIVE" "$KEPT/core.json"
    printf '%s' "$EDGE_SITE" >"$KEPT/site.name"
    : >"$KEPT/site.link"
    [[ ! -L $EDGE_SITE ]] || readlink "$EDGE_SITE" >"$KEPT/site.link"
    cp -L "$EDGE_SITE" "$KEPT/site.conf"
    jq -n --arg run "$EDGE_RUN" --arg state "$EDGE_STATE" --arg nginx "$EDGE_NGINX" --arg test "$NGINX" --arg ctl "$SYSTEMCTL_PATH" \
      --arg core "127.0.0.1:$PORT" --arg unit "$CORE_UNIT" --arg webroot "$EDGE_WEBROOT" --arg certbot "$CERTBOT" --arg host "$EDGE_HOST" \
      --arg cert "$EDGE_CERT" --arg key "$EDGE_KEY" --arg name "${EDGE_CERTBOT_NAME:-}" --argjson uid "$(id -u "$SERVICE_USER")" \
      --argjson https "${EDGE_HTTPS_PORT:-443}" --argjson http "${EDGE_HTTP_PORT:-80}" --argjson trial "${EDGE_TRIAL:-300}" '
      {socket: ($run + "/edge.sock"), core_uid: $uid, state_dir: $state, nginx_file: $nginx, nginx_test: [$test, "-t"],
       nginx_reload: [$ctl, "reload", "nginx"], core: $core, core_restart: [$ctl, "restart", $unit], origin_file: ($run + "/origin.json"),
       certbot: (if $certbot == "" then null else $certbot end), acme_webroot: $webroot, trial_seconds: $trial,
       initial: {host: $host, https_port: $https, http_port: $http, http: "redirect", certificate_file: $cert, key_file: $key,
                 certbot_name: (if $name == "" then null else $name end)}}' >"$EDGE_DIR/edge.json.new"
    chmod 0600 "$EDGE_DIR/edge.json.new"
    begin_switch edge "" "$sha" "" "$(digest "$LIVE")"
    mv -f "$EDGE_DIR/edge.json.new" "$EDGE_DIR/edge.json"
    # However this ends before it is done, also by a refusal of its own: what was there before comes back.
    trap undo EXIT
  fi
  ln -sfn "$BIN.$sha" "$BIN"
  # The places it may write in are those of its own settings.
  sed -e "s#/home/aella/reach-core-release/reach-edge#$BIN#" -e "s#/etc/reach-edge/#$EDGE_DIR/#" \
    -e "s#^ReadWritePaths=/etc/nginx/conf.d\$#ReadWritePaths=$(dirname "$(jq -r .nginx_file "$EDGE_DIR/edge.json")")#" \
    -e "s#^ReadWritePaths=-/var/www/reach-acme\$#ReadWritePaths=-$(jq -r .acme_webroot "$EDGE_DIR/edge.json")#" \
    "$HERE/reach-edge.service.example" >"$UNIT_DIR/$EDGE_UNIT"
  "$SYSTEMCTL" daemon-reload
  if [[ $first == 1 ]]; then rm -f -- "$EDGE_SITE"; fi
  "$SYSTEMCTL" enable "$EDGE_UNIT"
  "$SYSTEMCTL" restart "$EDGE_UNIT"
  for _ in $(seq "${EDGE_WAIT:-40}"); do "$BIN" status "$EDGE_DIR/edge.json" >/dev/null 2>&1 && break; sleep 0.5; done
  "$BIN" status "$EDGE_DIR/edge.json" >/dev/null
  if [[ $first == 1 ]]; then
    install_owned -m 0600 /dev/null "$DRAFT"
    jq --arg run "$EDGE_RUN" '.edge = {socket: ($run + "/edge.sock"), origin_file: ($run + "/origin.json")}' "$LIVE" >"$DRAFT"
    put_config "$DRAFT"
    restart_core
  fi
  # An answer to a question is not enough: this Reach has to be reached through it.
  comes_up
  trap resume_core EXIT
  end_switch
  forget_program
  log "reach-edge $sha is in place; Administration > Network and HTTPS are there for platform administrators"
}

[[ ${ALLOW_UNPRIVILEGED:-0} == 1 || $(id -u) == 0 ]] || die "run this as root" 2
take_lock
[[ ${1:-} == recover ]] || no_switch_left
# A Core that was asked to make room and is not restarted after all takes calls again.
trap resume_core EXIT
case ${1:-} in
  install) [[ $# == 2 ]] || usage; install_edge "$2" ;;
  remove)
    [[ $# == 1 && -e $EDGE_DIR/edge.json ]] || usage
    # The address people use then is the one of the site that comes back, so a later one is lost.
    [[ $("$BIN" status "$EDGE_DIR/edge.json" | jq -r .origin) == "$(jq -r .origin "$LIVE")" ]] ||
      die "the address was changed since: change it back in the portal first" 2
    free_to_restart
    begin_switch edge "" "$(running_sha)" "" "$(digest "$LIVE")"
    put_back
    mv -f "$EDGE_DIR/edge.json" "$KEPT/edge.json"
    end_switch
    log "reach-edge is taken away; its certificates and settings stay in $EDGE_STATE"
    ;;
  recover)
    [[ $# == 1 && $(jq -r .mode "$SWITCH" 2>/dev/null) == edge ]] || die "no change of the address service was cut off" 2
    if [[ -s $KEPT/program.json ]]; then
      program_back
      log "the program of before serves the address again"
    else
      # Half put in place or half taken away: the nginx site and the configuration of before are what is known to work. Which
      # configuration the running Core has read cannot be told from its files, so it is started again in any case.
      if "$SYSTEMCTL" is-active --quiet "$CORE_UNIT" && core_ready; then free_to_restart; fi
      put_back
      record_config
      restart_core || die "the Core does not answer: $READY_WHY" 5
      [[ ! -e $EDGE_DIR/edge.json ]] || mv -f "$EDGE_DIR/edge.json" "$KEPT/edge.json"
      rm -f -- "$DRAFT"
      log "the nginx site and the configuration of before are back"
    fi
    end_switch
    ;;
  *) usage ;;
esac
