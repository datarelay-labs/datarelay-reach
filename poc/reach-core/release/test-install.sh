#!/bin/bash
# Runs reach-install against a server that is a folder: its services, nginx, browser and Core are stand-ins that keep what
# they were told in files. Nothing of this machine is touched, and no right of root is needed.
# What only a real new server can show is in docs/INSTALLATION_VM_TEST.md.
set -Eeuo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
# The shell tells of every command that was killed. Here that is meant.
exec 3>&2 2>/dev/null
CHECKS=0 FAILED=0
ok() { CHECKS=$((CHECKS + 1)); }
bad() { FAILED=$((FAILED + 1)); printf 'FAILED %s\n' "$*"; sed 's/^/    /' "$T/said" | tail -8; }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok; else bad "$what"; fi; }
says() { check "$1 says “$2”" grep -qF -- "$2" "$T/said"; }

# ---- Stand-ins ------------------------------------------------------------------------------------------------------------
BIN=$T/bin
mkdir -p "$BIN"
# Each command of the installer passes here first. The one with the number of STOP_AT fails, or ends the installer as kill -9
# does, before it does anything.
cat >"$BIN/step" <<'EOF'
n=$(($(cat "$W/steps" 2>/dev/null || echo 0) + 1)); echo $n >"$W/steps"
if [ "$n" = "${STOP_AT:-0}" ]; then
  if [ "${STOP:-fail}" = kill ]; then exec 9>&-; kill -9 "$(cat "$W/pid")"; fi
  exit 1
fi
EOF
stand_in() { { printf '#!/bin/bash\n'; cat; } >"$BIN/$1"; chmod +x "$BIN/$1"; }
stand_in systemctl <<'EOF'
case $1 in
  is-active) [[ -e $W/on.${*: -1} ]]; exit ;;
  show) echo 4242; exit ;;
esac
. "$(dirname "$0")/step"
echo "systemctl $*" >>"$W/log"
units() { for u in "$@"; do [[ $u == *.service ]] && echo "$u"; done; }
case $1 in
  restart | start)
    for u in $(units "$@"); do
      touch "$W/on.$u"
      if [[ $u == reach-edge.service ]]; then
        mkdir -p "$REACH_ROOT/run/reach-edge"
        printf '{"origin":"https://reach.example.com"}' >"$REACH_ROOT/run/reach-edge/origin.json"
        touch "$REACH_ROOT/etc/nginx/conf.d/reach.conf"
      else
        # A Core that starts may change the state.
        sed -n 's/^version=//p' "$REACH_ROOT/opt/reach/current/VERSION" >>"$REACH_ROOT/var/lib/reach/state/touched"
      fi
    done ;;
  stop) for u in $(units "$@"); do rm -f "$W/on.$u"; done ;;
  disable) for u in $(units "$@"); do rm -f "$W/on.$u"; done ;;
esac
exit 0
EOF
stand_in nginx <<<'exit 0'
stand_in ss <<'EOF'
[[ -n ${TAKEN:-} && $* == *":$TAKEN "* ]] && echo 'LISTEN 0 1 0.0.0.0 0.0.0.0:* users:(("apache2",pid=1,fd=1))'
exit 0
EOF
stand_in ldd <<'EOF'
[[ -n ${MISSING:-} ]] && printf '\t%s => not found\n' "$MISSING"
exit 0
EOF
stand_in uname <<<'echo "Linux ${ARCH:-x86_64}"'
stand_in getent <<<'exit 0'
stand_in df <<'EOF'
[[ -n ${DISK:-} ]] || exec /usr/bin/df "$@"
[[ $DISK != none ]] || { printf '1B-blocks Avail\n        -     -\n'; exit; }
awk '{printf "1B-blocks Avail\n%d %d\n", $1 * 1048576, $2 * 1048576}' <<<"$DISK"
EOF
stand_in curl <<'EOF'
url=${*: -1}
# The Core of a version that is marked broken answers nothing.
version=$(sed -n 's/^version=//p' "$REACH_ROOT/opt/reach/current/VERSION" 2>/dev/null)
[[ -e $W/on.reach-core.service && $version != "${BROKEN:-}" ]] || { printf 000; exit 7; }
# The installer is ended as kill -9 does, once this version answers.
if [[ $version == "${CUT_WHEN_UP:-}" ]]; then exec 9>&-; kill -9 "$(cat "$W/pid")"; fi
case $url in
  */health) printf '{"status":"ok","draining":false,"sessions":{"with_person":0,"desktops":%s,"signed_in":1,"saved":1}}' "${DESKTOPS:-0}" ;;
  *) printf 200 ;;
esac
EOF
stand_in signal <<'EOF'
. "$(dirname "$0")/step"
echo "signal $1" >>"$W/log"
mkdir -p "$REACH_ROOT/run/reach-core"
[[ $1 != -USR1 ]] || printf '{"pid":"4242","draining":true,"calls":0,"saving":0,"losses":[{"member":"ann","name":"Desk"}]}' >"$REACH_ROOT/run/reach-core/restart.json"
EOF

# A bundle with the programs of nobody: what the installer asks of them is what these answer.
bundle() { # VERSION
  local b=$T/bundle-$1
  mkdir -p "$b/bin" "$b/worker/worker-host" "$b/chromium/chromium_headless_shell-1/x" "$b/system"
  cp "$HERE/reach-install" "$b/"
  cp "$HERE"/system/* "$b/system/"
  printf 'version=%s\ncommit=%s\n' "$1" "$(printf %s "$1" | sha1sum | cut -d' ' -f1)" >"$b/VERSION"
  printf '#!/bin/bash\nexec %q "$@"\n' "$(command -v node)" >"$b/bin/node"
  cat >"$b/bin/reach-core" <<'EOF'
#!/bin/bash
. "$STANDINS/step"
echo "core $*" >>"$W/log"
state=$REACH_ROOT/var/lib/reach/state
field() { "$(dirname "$0")/node" -e 'const c=JSON.parse(require("fs").readFileSync(process.argv[1]));console.log(eval(process.argv[2]))' "$1" "$2"; }
[[ $PLAYWRIGHT_BROWSERS_PATH == "$(dirname "$(dirname "$0")")/chromium" ]] || exit 1
case $1 in
  check-config) [[ -s $(field "$2" c.state_key_file) && $(field "$2" c.rdp.worker_sha256) == "$(sha256sum "$(field "$2" c.rdp.worker)" | cut -d' ' -f1)" && -f $(field "$2" c.worker_script) ]] ;;
  account) read -r password; ((${#password} >= 12)) || { echo "the password is too short" >&2; exit 1; }; mkdir -p "$state"; echo "$4 $5 $6" >"$state/accounts" ;;
  provision-native-history) mkdir -p "$3"; touch "$state/history" ;;
  check-native-history) [[ -e $state/history ]] ;;
  backup-state) [[ ! -e $3 ]] && cp -a "$state" "$3" ;;
  restore-state) rm -rf "$state" && cp -a "$3" "$state" ;;
  recover) read -r pass; [[ $pass == "right horse battery" ]] || exit 1; mkdir -p "$state"; echo recovered >"$state/accounts"; touch "$state/history"; head -c 32 /dev/zero >"$(field "$2" c.state_key_file)" ;;
esac
EOF
  printf '#!/bin/bash\necho "{\\"working\\": true}"\n' >"$b/bin/reach-edge"
  echo "worker $1" >"$b/bin/reach-rdp-worker"
  echo "console.log(1)" >"$b/chromium-probe.mjs"
  touch "$b/chromium/chromium_headless_shell-1/x/chrome-headless-shell" "$b/worker/worker-host/worker_main.mjs"
  echo "pin-$1" >"$b/worker/WORKER.sha256"
  chmod 0755 "$b"/bin/* "$b/reach-install"
  (cd "$b" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)
}
bundle 1.0.0
bundle 1.1.0
bundle 1.2.0

# leaves_out RULE UNIT...: whether needrestart, which reads its rules as Perl, leaves these units alone.
leaves_out() {
  perl -e 'our %nrconf; my $file = shift; do $file; %{$nrconf{override_rc}} or die "not read";
    for my $unit (@ARGV) { grep { $unit =~ $_ && !$nrconf{override_rc}{$_} } keys %{$nrconf{override_rc}} or exit 1 }
    exit(grep({ "ssh.service" =~ $_ } keys %{$nrconf{override_rc}}) ? 1 : 0)' "$@"
}

# ---- One server ---------------------------------------------------------------------------------------------------------------
new_server() {
  W=$T/w
  rm -rf -- "$W"
  mkdir -p "$W/root/etc/nginx/conf.d" "$W/root/etc/systemd/system" "$W/root/etc/apparmor.d" "$W/root/etc/needrestart/conf.d" "$W/root/var" "$W/root/opt" "$W/root/run"
  export W REACH_ROOT=$W/root STANDINS=$BIN
}
reach() { # VERSION COMMAND...: with the password on the input
  local version=$1 status
  shift
  rm -f -- "$W/steps"
  (
    echo "$BASHPID" >"$W/pid"
    export PATH=$BIN:$PATH SYSTEMCTL=$BIN/systemctl REACH_NGINX=$BIN/nginx CURL=$BIN/curl SS=$BIN/ss SIGNAL=$BIN/signal LOCK=$W/lock
    export READY_SECONDS=1 STABLE_SECONDS=0 DRAIN_SECONDS=1 MIN_MEMORY=100 MIN_DISK=${MIN_DISK-10}
    exec "$T/bundle-$version/reach-install" "$@"
  ) >"$T/said" 2>&1 <<<"${INPUT-a first password}" && status=0 || status=$?
  # What a killed one had started ends by itself; the next one waits for it as a person would.
  flock -w 10 "$W/lock" true
  return "$status"
}
ends() { # STATUS WHAT VERSION COMMAND...
  local wanted=$1 what=$2 status=0
  shift 2
  reach "$@" || status=$?
  if [[ $status == "$wanted" ]]; then ok; else bad "$what: ended with $status and not $wanted"; fi
}
# What is there, without what a run leaves for itself.
picture() { (cd "$REACH_ROOT" && find . ! -path './run/*' ! -path ./run ! -path './var/www*' ! -path './var/backups*' ! -path ./var/lib -printf '%p %y %m %l\n' | LC_ALL=C sort; find . -type f ! -path './run/*' ! -path './var/backups*' ! -path './var/www*' -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum); }
serving() { [[ $(sed -n 's/^version=//p' "$REACH_ROOT/opt/reach/current/VERSION") == "$1" && -e $W/on.reach-core.service && -e $W/on.reach-edge.service && ! -e $REACH_ROOT/var/lib/reach-install.step ]]; }
setting() { "$(command -v node)" -p 'const c=JSON.parse(require("fs").readFileSync(process.argv[1]));eval(process.argv[2])' "$REACH_ROOT/etc/reach/$1" "$2"; }
INSTALL=(install --host reach.example.com --admin boss)

# ---- What stands in the way is said, and nothing is changed --------------------------------------------------------------------
new_server
before=$(picture)
ends 0 "a server that is ready" 1.0.0 preflight --host reach.example.com
ARCH=aarch64 ends 3 "another processor" 1.0.0 "${INSTALL[@]}"; says "another processor" "x86_64"
TAKEN=443 ends 3 "a port of another program" 1.0.0 "${INSTALL[@]}"; says "a port" "Port 443 is used by apache2"
TAKEN=18548 ends 3 "the port of the Core" 1.0.0 "${INSTALL[@]}"; says "the port of the Core" "--core-port"
MISSING=libnss3.so ends 3 "a missing library" 1.0.0 "${INSTALL[@]}"; says "a library" "libnss3.so"
MIN_DISK=999999999 ends 3 "too little room" 1.0.0 "${INSTALL[@]}"; says "too little room" "are free"
# The number that is asked for is the one with which a new Reach finds its disk good: 5 % of this one, and what the files may take.
MIN_DISK='' DISK="299271 21595" ends 3 "one MB too little" 1.0.0 "${INSTALL[@]}"; says "one MB too little" "Reach needs 21596 MiB there: 14964 MiB"
MIN_DISK='' DISK="299271 21596" ends 0 "just enough" 1.0.0 preflight --host reach.example.com
MIN_DISK='' DISK="20000 8539" ends 3 "too little on a small disk" 1.0.0 "${INSTALL[@]}"; says "too little on a small disk" "Reach needs 8540 MiB there: 1908 MiB"
MIN_DISK='' DISK="20000 8540" ends 0 "just enough on a small disk" 1.0.0 preflight --host reach.example.com
# A state that is here has limits of its own: the programs and what stays free are asked for, and the rest is not guessed at.
mkdir -p "$REACH_ROOT/var/lib/reach/state"
MIN_DISK='' DISK="20000 2907" ends 3 "a state and too little room" 1.0.0 preflight --host reach.example.com; says "a state and too little room" "Reach needs 2908 MiB there: 1908 MiB"
MIN_DISK='' DISK="20000 2908" ends 0 "a state and just enough" 1.0.0 preflight --host reach.example.com; says "a state and just enough" "System Health"
MIN_DISK='' DISK=none ends 3 "a df that names no size" 1.0.0 preflight --host reach.example.com; says "a df that names no size" "cannot be read with df"
rm -r "$REACH_ROOT/var/lib/reach"
ends 2 "no name" 1.0.0 install
ends 2 "a name that is none" 1.0.0 install --host localhost
ends 2 "a certificate without its key" 1.0.0 "${INSTALL[@]}" --cert /dev/null
ends 2 "nothing to update" 1.0.0 upgrade
ends 2 "nothing to remove" 1.0.0 remove
cp -a "$T/bundle-1.0.0" "$T/bundle-changed"
echo changed >>"$T/bundle-changed/bin/reach-rdp-worker"
ends 3 "a changed file" changed "${INSTALL[@]}"; says "a changed file" "not the one that was packed"
cp "$T/bundle-1.0.0/bin/reach-rdp-worker" "$T/bundle-changed/bin/"
touch "$T/bundle-changed/bin/extra"
ends 3 "a file more" changed "${INSTALL[@]}"; says "a file more" "were not packed"
check "nothing was changed by a refusal" [ "$(picture)" = "$before" ]

# ---- A first installation --------------------------------------------------------------------------------------------------------
ends 0 "an installation" 1.0.0 "${INSTALL[@]}"
steps=$(cat "$W/steps")
says "an installation" "https://reach.example.com/native-login/member/"
check "it serves" serving 1.0.0
check "the account is the one that was named" grep -qx 'boss Operations --server-admin' "$REACH_ROOT/var/lib/reach/state/accounts"
check "the password is in no argument" bash -c "! grep -q 'first password' '$W/log'"
check "the configuration is private" [ "$(stat -c %a "$REACH_ROOT/etc/reach/core.json" "$REACH_ROOT/etc/reach/session-state.key" "$REACH_ROOT/etc/reach/certificate/key.pem" | sort -u)" = 600 ]
check "the key has its size" [ "$(stat -c %s "$REACH_ROOT/etc/reach/session-state.key")" = 32 ]
check "the units are filled in" bash -c "! grep -rn '@[A-Z_]*@' '$REACH_ROOT/etc/systemd' '$REACH_ROOT/etc/apparmor.d'"
RULE=$REACH_ROOT/etc/needrestart/conf.d/reach.conf
check "updates of the server do not restart it by themselves" leaves_out "$RULE" reach-core.service reach-edge.service
check "the address service has the first address" [ "$(setting edge.json 'c.initial.host+c.initial.https_port')" = reach.example.com443 ]
check "the certificate is for the name" openssl x509 -in "$REACH_ROOT/etc/reach/certificate/chain.pem" -noout -checkhost reach.example.com
ends 0 "the status" 1.0.0 status
ends 2 "a second installation" 1.0.0 "${INSTALL[@]}"; says "a second installation" "upgrade"
ends 0 "an update to the same" 1.0.0 upgrade; says "the same version" "installed already"
echo x >>"$REACH_ROOT/opt/reach/current/worker/WORKER.sha256"
ends 5 "a program that was changed" 1.0.0 status; says "a program that was changed" "changed after it was installed"

# Every step can fail, and every one can be the last thing this server did.
for ((at = 1; at <= steps; at++)); do
  new_server
  before=$(picture)
  status=0
  STOP_AT=$at reach 1.0.0 "${INSTALL[@]}" || status=$?
  if [[ $status == 0 ]]; then check "step $at may fail, and it serves" serving 1.0.0; else
    check "step $at failed: ended with $status" [ "$status" = 4 ]
    check "step $at failed: the server is as before" [ "$(picture)" = "$before" ]
  fi
  new_server
  STOP_AT=$at STOP=kill reach 1.0.0 "${INSTALL[@]}" || true
  ends 0 "installed again after it was killed at step $at" 1.0.0 "${INSTALL[@]}"
  check "killed at step $at: it serves" serving 1.0.0
  check "killed at step $at: one account" [ "$(cat "$REACH_ROOT/var/lib/reach/state/accounts")" = "boss Operations --server-admin" ]
done
new_server
INPUT=short ends 4 "a password that is refused" 1.0.0 "${INSTALL[@]}"
BROKEN=1.0.0 ends 4 "a version that does not come up" 1.0.0 "${INSTALL[@]}"
says "a version that does not come up" "The server is as it was"

# ---- Updates ------------------------------------------------------------------------------------------------------------------------
installed() { # with a setting somebody changed
  new_server
  reach 1.0.0 "${INSTALL[@]}"
  "$(command -v node)" -e 'const fs=require("fs"),f=process.argv[1],c=JSON.parse(fs.readFileSync(f));c.max_workers=7;fs.writeFileSync(f,JSON.stringify(c))' "$REACH_ROOT/etc/reach/core.json"
}
installed
ends 0 "an update" 1.1.0 upgrade
steps=$(cat "$W/steps")
check "the new version serves" serving 1.1.0
check "what was set is kept" [ "$(setting core.json c.max_workers)" = 7 ]
check "the programs are the new ones" [ "$(setting core.json 'c.worker_manifest_sha256+(c.worker_script.includes("1.1.0")&&c.node.includes("1.1.0")&&c.rdp.worker.includes("1.1.0"))')" = pin-1.1.0true ]
check "the version before is kept" ls -d "$REACH_ROOT"/opt/reach/releases/1.0.0-*
check "its state is kept" ls -d "$REACH_ROOT"/var/backups/reach/1.0.0-*Z
ends 2 "an older version" 1.0.0 upgrade; says "an older version" "older than 1.1.0"
ends 0 "the next update" 1.2.0 upgrade
check "two versions are kept" [ "$(ls "$REACH_ROOT/opt/reach/releases" | wc -l)" = 2 ]
installed
DESKTOPS=1 ends 4 "somebody works at a desktop" 1.1.0 upgrade; says "somebody works" "ann: Desk"
check "it goes on" serving 1.0.0
check "it takes calls again" grep -qx 'signal -USR2' "$W/log"
DESKTOPS=1 ends 0 "that is accepted" 1.1.0 upgrade --end-sessions
installed
state=$(cat "$REACH_ROOT/var/lib/reach/state/touched")
settings=$(cat "$REACH_ROOT/etc/reach/core.json")
BROKEN=1.1.0 ends 4 "an update that does not come up" 1.1.0 upgrade; says "an update that does not come up" "1.0.0 serves again"
check "the version before serves" serving 1.0.0
check "with its configuration" [ "$(cat "$REACH_ROOT/etc/reach/core.json")" = "$settings" ]
check "and its state" [ "$(grep -c 1.1.0 "$REACH_ROOT/var/lib/reach/state/touched")" = 0 ]
for ((at = 1; at <= steps; at++)); do
  installed
  status=0
  STOP_AT=$at reach 1.1.0 upgrade || status=$?
  if [[ $status == 0 ]]; then check "update step $at may fail" serving 1.1.0; else
    check "update step $at failed: ended with $status" [ "$status" = 4 ]
    check "update step $at failed: the version before serves" serving 1.0.0
    check "update step $at failed: with its configuration" [ "$(setting core.json 'c.max_workers+c.worker_manifest_sha256')" = 7pin-1.0.0 ]
  fi
  installed
  STOP_AT=$at STOP=kill reach 1.1.0 upgrade || true
  ends 0 "updated again after it was killed at step $at" 1.1.0 upgrade
  check "update killed at step $at: it serves" serving 1.1.0
  check "update killed at step $at: what was set is kept" [ "$(setting core.json c.max_workers)" = 7 ]
done

# The update had come up, only its last step was cut off. What was done since, a withdrawal among it, is not taken back.
installed
CUT_WHEN_UP=1.1.0 reach 1.1.0 upgrade || true
check "an update is cut off when it serves already" [ -e "$REACH_ROOT/var/lib/reach-install.step" ]
echo withdrawn >"$REACH_ROOT/var/lib/reach/state/since"
ends 0 "updated again after it had come up" 1.1.0 upgrade
check "it serves" serving 1.1.0
check "what was done since is there" grep -qx withdrawn "$REACH_ROOT/var/lib/reach/state/since"

# ---- Removing, and what is kept ----------------------------------------------------------------------------------------------------
installed
key=$(sha256sum <"$REACH_ROOT/etc/reach/session-state.key")
ends 0 "removing" 1.0.0 remove; says "removing" "Kept:"
check "the rule about updates goes with it" [ ! -e "$REACH_ROOT/etc/needrestart/conf.d/reach.conf" ]
ln -s "$W/elsewhere" "$REACH_ROOT/etc/needrestart/conf.d/reach.conf"; echo 'mine' >"$REACH_ROOT/etc/needrestart/conf.d/reach.conf.new"
check "nothing runs" bash -c "! ls '$W'/on.*"
check "no program is left" [ ! -e "$REACH_ROOT/opt/reach" ]
ends 0 "installing over what was kept" 1.1.0 "${INSTALL[@]}"; says "what was kept" "are used again"
check "with the same key" [ "$(sha256sum <"$REACH_ROOT/etc/reach/session-state.key")" = "$key" ]
check "and the same settings" [ "$(setting core.json c.max_workers)" = 7 ]
check "no account was made anew" [ "$(grep -c 'core account' "$W/log")" = 1 ]
reach 1.1.0 remove
check "a link that stands under that name is not followed" [ -L "$REACH_ROOT/etc/needrestart/conf.d/reach.conf" -a ! -e "$W/elsewhere" ]
check "and a file beside it is not touched" grep -qx mine "$REACH_ROOT/etc/needrestart/conf.d/reach.conf.new"
rm -f "$REACH_ROOT"/etc/needrestart/conf.d/reach.conf{,.new}; echo 'mine' >"$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
ends 0 "installing beside a rule of somebody else" 1.1.0 "${INSTALL[@]}"; reach 1.1.0 remove
check "a rule somebody else wrote stays as it is" grep -qx mine "$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
rm -f "$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
# A folder that takes no file, also not from root: neither the installation nor an update depends on the rule.
RULES=$REACH_ROOT/etc/needrestart/conf.d; rmdir "$RULES"; ln -s /proc/self "$RULES"
ends 0 "an installation that cannot write the rule" 1.0.0 "${INSTALL[@]}"; says "it" "could not be written"
ends 0 "nor does an update need it" 1.1.0 upgrade; says "it" "could not be written"
check "and it serves" serving 1.1.0
reach 1.1.0 remove; rm -f "$RULES"; mkdir "$RULES"
ends 0 "installing once more" 1.0.0 "${INSTALL[@]}"; echo '# and mine' >>"$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
ends 0 "an update over a rule with an addition" 1.1.0 upgrade; says "it" "stays as it is"
check "keeps the addition" grep -qx '# and mine' "$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
reach 1.1.0 remove
check "and so does the removal" grep -qx '# and mine' "$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
rm -f "$REACH_ROOT/etc/needrestart/conf.d/reach.conf"
check "nothing half written is left beside it" [ -z "$(ls -A "$REACH_ROOT/etc/needrestart/conf.d")" ]
BROKEN=1.2.0 ends 4 "a failure over what was kept" 1.2.0 "${INSTALL[@]}"
check "keeps it" [ -s "$REACH_ROOT/etc/reach/session-state.key" -a -s "$REACH_ROOT/var/lib/reach/state/accounts" ]
reach 1.1.0 "${INSTALL[@]}"
INPUT=yes ends 4 "a purge that was not meant" 1.1.0 remove --purge
check "deletes nothing" serving 1.1.0
INPUT=reach.example.com ends 0 "a purge" 1.1.0 remove --purge
check "leaves nothing" [ -z "$(find "$REACH_ROOT" -type f ! -path '*/run/*')" ]

# ---- A new server from a backup ------------------------------------------------------------------------------------------------------
new_server
before=$(picture)
echo sealed >"$T/backup file"
INPUT=wrong ends 4 "a wrong passphrase" 1.0.0 recover "$T/backup file" --host reach.example.com; says "a wrong passphrase" "wrong passphrase"
check "leaves the server as before" [ "$(picture)" = "$before" ]
INPUT="right horse battery" ends 0 "a recovery" 1.0.0 recover "$T/backup file" --host reach.example.com
check "it serves" serving 1.0.0
check "with what was in the backup" grep -qx recovered "$REACH_ROOT/var/lib/reach/state/accounts"
check "the passphrase is in no argument" bash -c "! grep -q battery '$W/log'"
INPUT="right horse battery" ends 2 "a recovery over a Reach" 1.0.0 recover "$T/backup file" --host reach.example.com

# ---- Nothing of the development server is shipped --------------------------------------------------------------------------------------
check "no name of the development server" bash -c "! grep -rnE '/home/|isoc|aella|-dev\b|atlas' '$HERE/reach-install' '$HERE/system' '$HERE/chromium-probe.mjs'"

printf '%s checks, %s failed\n' "$((CHECKS + FAILED))" "$FAILED"
[[ $FAILED == 0 ]]
