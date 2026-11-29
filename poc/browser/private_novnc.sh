#!/usr/bin/env bash
# Temporary owner-operated noVNC proof. No public listener or credential relay.
set -euo pipefail
umask 077
ulimit -c 0
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
vnc_port=15900
web_port=16080
fail() { printf '%s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" != 0 ]] || fail "Run as the regular development account, not root."

if [[ "${1:-}" == "--worker" ]]; then
    shift
    work="$1"; mode="$2"; shift 2
    [[ "$work" == /dev/shm/isoc-novnc.* && -d "$work" && -O "$work" && -n "${DISPLAY:-}" && -n "${XAUTHORITY:-}" ]] || fail "Private Xvfb workspace required."
    [[ -s "$work/vnc.pass" && ! -L "$work/vnc.pass" ]] || fail "VNC authentication required."
    vpid= wpid=
    cleanup() {
        trap - EXIT INT TERM HUP
        for pid in "$wpid" "$vpid"; do
            if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi
        done
        for pid in "$wpid" "$vpid"; do
            if [[ -n "$pid" ]]; then wait "$pid" 2>/dev/null || true; fi
        done
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    x11vnc -display "$DISPLAY" -auth "$XAUTHORITY" -localhost -listen 127.0.0.1 -noipv6 \
        -rfbport "$vnc_port" -rfbauth "$work/vnc.pass" -forever -nevershared -dontdisconnect \
        -nosel -noclipboard -noxdamage -quiet >"$work/vnc.log" 2>&1 &
    vpid=$!
    websockify --web=/usr/share/novnc "127.0.0.1:$web_port" "127.0.0.1:$vnc_port" \
        >"$work/web.log" 2>&1 &
    wpid=$!
    listening() {
        local p="$1" pid="$2" rows
        rows="$(ss -H -ltnp "sport = :$p")"
        [[ -n "$rows" && "$(printf '%s\n' "$rows" | awk '{print $4}')" == "127.0.0.1:$p" && "$rows" == *"pid=$pid,"* ]]
    }
    ready=false
    for _ in {1..50}; do
        kill -0 "$vpid" "$wpid" 2>/dev/null || fail "Private browser transport startup failed."
        if listening "$vnc_port" "$vpid" && listening "$web_port" "$wpid" &&
           curl -q --noproxy '*' --silent --fail --max-time 1 "http://127.0.0.1:$web_port/vnc.html" -o /dev/null; then
            ready=true; break
        fi
        sleep 0.2
    done
    [[ "$ready" == true ]] || fail "Private loopback binding check failed."
    # GNU timeout must not detach the interactive child from the foreground TTY.
    run_bounded() {
        timeout --foreground --signal=TERM --kill-after=10s 1200s "$@"
    }
    if [[ "$mode" == selftest || "$mode" == selftest-tty ]]; then
        run_bounded node "$base/novnc_transport_smoke.mjs" "$work/synthetic.pass"
        if [[ "$mode" == selftest-tty ]]; then
            printf 'SYNTHETIC_TTY_READY\n'
            run_bounded bash -c 'IFS= read -r line; [[ "$line" == fixture-ready ]]; echo SYNTHETIC_TTY_PASS'
        fi
        exit
    fi
    [[ -t 0 && -t 1 ]] || fail "Operator terminal required."
    printf '\nPrivate noVNC ready via SSH local forwarding only.\n'
    printf 'Open http://127.0.0.1:16080/vnc.html in your own browser, click Connect, and enter the separate temporary VNC password.\n'
    printf 'Use the displayed native DP page for login; never enter DP credentials in the terminal.\n'
    printf 'Session closes after proof completion or the 20-minute limit; SSH disconnect triggers best-effort cleanup.\n\n'
    unset ISOC_POC_BATCH ISOC_POC_ROLES ISOC_POC_CHART
    if [[ "$mode" == remote-gateway ]]; then
        run_bounded bash "$base/../cert-verify/launch-remote.sh" "$@"
        exit
    elif [[ "$mode" == gateway ]]; then
        printf '%s\n' 'Private personal Gateway trial: normal certificate trust only; D06 pin mode is not yet supported.'
        run_bounded bash "$base/../mcp/launch-personal.sh" --socket "$@"
        exit
    elif [[ "$mode" == roles-chart ]]; then
        export ISOC_POC_CHART=1
    elif [[ "$mode" == roles ]]; then
        export ISOC_POC_ROLES=1
    elif [[ "$mode" == batch ]]; then
        export ISOC_POC_BATCH=1
    else
        unset ISOC_POC_BATCH
    fi
    run_bounded node "$base/operator_ui_proof.mjs" "$@"
    exit
fi

mode=operator
if [[ "${1:-}" == "--self-test" && "$#" == 1 ]]; then
    mode=selftest; shift
elif [[ "${1:-}" == "--self-test-tty" && "$#" == 1 ]]; then
    [[ -t 0 && -t 1 ]] || fail "Synthetic TTY test requires a real PTY."
    mode=selftest-tty; shift
else
    if [[ "${1:-}" == "--batch" ]]; then mode=batch; shift;
    elif [[ "${1:-}" == "--roles" ]]; then mode=roles; shift;
    elif [[ "${1:-}" == "--roles-chart" ]]; then mode=roles-chart; shift;
    elif [[ "${1:-}" == "--gateway" ]]; then mode=gateway; shift;
    elif [[ "${1:-}" == "--remote-gateway" ]]; then mode=remote-gateway; shift; fi
    [[ -t 0 && -t 1 && -t 2 ]] || fail "Trusted interactive SSH terminal required."
    if [[ "$mode" == remote-gateway ]]; then
        [[ "$#" == 3 ]] || fail "Usage: $0 --remote-gateway HTTPS_ORIGIN sha256//PUBLIC_SPKI USERNAME"
    elif [[ "$mode" == gateway ]]; then
        [[ "$#" == 2 ]] || fail "Usage: $0 --gateway HTTPS_ORIGIN USERNAME"
    else
        [[ "$#" == 1 || "$#" == 2 ]] || fail "Usage: $0 [--batch|--roles|--roles-chart] HTTPS_ORIGIN [sha256//PUBLIC_SPKI]"
    fi
fi
[[ "$(findmnt -n -o FSTYPE /dev/shm)" == tmpfs ]] || fail "Memory-backed workspace required."
for cmd in Xvfb xauth xvfb-run x11vnc websockify timeout curl ss node dbus-run-session; do
    command -v "$cmd" >/dev/null || fail "Required package missing: $cmd"
done
[[ -f /usr/share/novnc/vnc.html ]] || fail "noVNC assets missing."
for port in "$vnc_port" "$web_port"; do
    [[ -z "$(ss -H -ltn "sport = :$port")" ]] || fail "Port $port already in use; existing process untouched."
done
work="$(mktemp -d /dev/shm/isoc-novnc.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
export PLAYWRIGHT_BROWSERS_PATH="$HOME/.cache/ms-playwright"
mkdir -m 700 "$work/runtime" "$work/cache" "$work/config"
export TMPDIR="$work" XDG_CACHE_HOME="$work/cache" XDG_CONFIG_HOME="$work/config" XDG_RUNTIME_DIR="$work/runtime"
unset SSLKEYLOGFILE DEBUG PWDEBUG
if [[ "$mode" == selftest || "$mode" == selftest-tty ]]; then
    # Disposable synthetic VNC password, never used for an actual user or DP.
    fixture_password="$(openssl rand -hex 4)"
    printf %s "$fixture_password" >"$work/synthetic.pass"
    x11vnc -storepasswd "$fixture_password" "$work/vnc.pass" >/dev/null 2>&1
    unset fixture_password
else
    printf 'Set a NEW random 8-character temporary VNC password (NOT your Stellar Cyber password).\n'
    printf 'This VNC password is used only in the noVNC Connect dialog.\n'
    x11vnc -storepasswd "$work/vnc.pass"
fi
chmod 600 "$work/vnc.pass"
xvfb-run -a -f "$work/Xauthority" \
    -s '-screen 0 1440x900x24 -nolisten tcp' \
    dbus-run-session -- bash "$base/private_novnc.sh" --worker "$work" "$mode" "$@"
