#!/bin/bash
# Installs a real archive below a folder and uses it: the real Core, address service, nginx, browser and Node.js, started by a
# stand-in for systemd as the account that runs this. No right of root is needed and no service of this machine is touched.
#
#   test-install-real.sh ARCHIVE [NEXT_ARCHIVE]     with a second archive, the update is tried too
#
# By hand, for a maintainer who has just built an archive. It takes the ports 21443, 21080 and 21548 of this machine.
set -Eeuo pipefail
ARCHIVE=$(readlink -f "${1:?which archive}") NEXT=${2:+$(readlink -f "$2")}
T=$(mktemp -d "${TMPDIR:-/var/tmp}/reach-real.XXXXXX")
export REACH_ROOT=$T/root W=$T/w
mkdir -p "$W" "$REACH_ROOT/etc/nginx/conf.d" "$REACH_ROOT/var" "$REACH_ROOT/run" "$REACH_ROOT/opt" "$T/a" "$T/b" "$T/nginx/logs"
stop() { for pid in "$W"/*.pid; do [[ ! -e $pid ]] || kill "$(cat "$pid")" 2>/dev/null || true; done; nginx -s stop 2>/dev/null || true; }
nginx() { command "${NGINX_REAL:-/usr/sbin/nginx}" -p "$T/nginx" -c "$T/nginx.conf" -e "$T/nginx/logs/error.log" "$@"; }
trap 'status=$?; stop; [[ $status == 0 ]] || { echo "left in $T"; exit $status; }; sleep 1; rm -rf -- "$T"' EXIT
cat >"$T/nginx.conf" <<EOF
pid $T/nginx/nginx.pid;
events {}
http {
  access_log off;
  client_body_temp_path $T/nginx/body; proxy_temp_path $T/nginx/proxy; fastcgi_temp_path $T/nginx/f; uwsgi_temp_path $T/nginx/u; scgi_temp_path $T/nginx/s;
  include $REACH_ROOT/etc/nginx/conf.d/*.conf;
}
EOF
cat >"$T/nginx-test" <<EOF
#!/bin/bash
exec ${NGINX_REAL:-/usr/sbin/nginx} -p "$T/nginx" -c "$T/nginx.conf" -e "$T/nginx/logs/error.log" "\$@"
EOF
cat >"$T/systemctl" <<'EOF'
#!/bin/bash
# What systemd does for these two units, as far as they need it: one process each, its environment, stop and start.
unit() { for u in "$@"; do [[ $u == *.service ]] && echo "$u"; done; }
alive() { [[ -e $W/$1.pid ]] && kill -0 "$(cat "$W/$1.pid")" 2>/dev/null; }
halt() { alive "$1" || return 0; kill "$(cat "$W/$1.pid")"; for _ in $(seq 300); do alive "$1" || return 0; sleep 0.1; done; kill -9 "$(cat "$W/$1.pid")"; }
run() {
  local file=$REACH_ROOT/etc/systemd/system/$1 command
  command=$(sed -n 's/^ExecStart=//p' "$file")
  mkdir -p "$REACH_ROOT/run/reach-core" "$REACH_ROOT/run/reach-edge"; chmod 700 "$REACH_ROOT/run/reach-core"
  env $(sed -n 's/^Environment=//p' "$file") RUNTIME_DIRECTORY="$REACH_ROOT/run/${1%.service}" setsid $command >>"$W/$1.log" 2>&1 9>&- </dev/null &
  echo $! >"$W/$1.pid"
}
case $1 in
  is-active) alive "${*: -1}" ;;
  show) cat "$W/${*: -1}.pid" ;;
  start) for u in $(unit "$@"); do alive "$u" || run "$u"; done ;;
  restart) for u in $(unit "$@"); do halt "$u"; run "$u"; done ;;
  stop) for u in $(unit "$@"); do halt "$u"; done ;;
  disable) [[ $* != *--now* ]] || for u in $(unit "$@"); do halt "$u"; done ;;
  reload) "$REAL_TEST/nginx-test" -s reload ;;
esac
EOF
chmod +x "$T/systemctl" "$T/nginx-test"
export REAL_TEST=$T SYSTEMCTL=$T/systemctl REACH_NGINX=$T/nginx-test LOCK=$T/lock STABLE_SECONDS=${STABLE_SECONDS:-5}
nginx
step() { printf '\n== %s\n' "$*"; }
page() { curl -sS --max-time 10 --insecure --resolve reach.example.com:21443:127.0.0.1 -H "Origin: https://reach.example.com:21443" "$@"; }
at=https://reach.example.com:21443

tar -xzf "$ARCHIVE" -C "$T/a"
A=$(echo "$T"/a/*)
step "the installation"
"$A/reach-install" preflight --https-port 21443 --http-port 21080 --core-port 21548
"$A/reach-install" install --host reach.example.com --admin tester --https-port 21443 --http-port 21080 --core-port 21548 <<<"a first password of mine"
"$A/reach-install" status
step "a person signs in and replaces the first password"
page -c "$T/jar" -o /dev/null -w '%{http_code}\n' -d 'member=tester&password=a first password of mine' "$at/native-login/member/session" | grep -qx 303
page -b "$T/jar" -c "$T/jar" -o /dev/null -w '%{http_code}\n' -d 'current=a first password of mine&new=only-they-know-it-now&again=only-they-know-it-now' "$at/native-login/member/password" | grep -qx 303
page -b "$T/jar" "$at/native-login/member/api/health" >"$T/health"
"$A/bin/node" -e 'const h=JSON.parse(require("fs").readFileSync(process.argv[1]));const all=h.summary.metrics,bad=all.filter(m=>m.status==="bad");console.log("System Health:",all.length,"facts,",bad.length,"bad;",h.info.facts.map(f=>f.label+" "+f.value).join(", "));if(!all.length||bad.length)throw Error(JSON.stringify(bad))' "$T/health"
page -b "$T/jar" -H 'content-type: application/json' -d '{"kind":"web","address":"https://example.com","name":"Example"}' "$at/native-login/member/api/applications/add" | tee "$T/added"
echo
if [[ -n $NEXT ]]; then
  step "the update"
  tar -xzf "$NEXT" -C "$T/b"
  B=$(echo "$T"/b/*)
  "$B/reach-install" upgrade
  page -c "$T/jar2" -o /dev/null -w '%{http_code}\n' -d 'member=tester&password=only-they-know-it-now' "$at/native-login/member/session" | grep -qx 303
  echo "the account and its password are there"
  A=$B
fi
step "taking it away and using it again"
"$A/reach-install" remove
"$A/reach-install" install --host reach.example.com --https-port 21443 --http-port 21080 --core-port 21548
page -c "$T/jar3" -o /dev/null -w '%{http_code}\n' -d 'member=tester&password=only-they-know-it-now' "$at/native-login/member/session" | grep -qx 303
"$A/reach-install" remove --purge <<<reach.example.com
[[ -z $(find "$REACH_ROOT" -type f ! -path '*/run/*') ]]
step "all of it worked"
