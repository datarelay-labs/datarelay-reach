#!/usr/bin/env bash
# Local generated TLS fixture by default. Explicit --real-targets uses
# only previously approved AIO and public development endpoint, GET/HEAD.
set -euo pipefail
umask 077
ulimit -c 0
[[ "$(id -u)" != 0 && ( "$#" == 0 || ( "$#" == 1 && ( "$1" == --real-targets || "$1" == --rust-proof || "$1" == --native-pregrant || "$1" == --native-execution || "$1" == --memory-session ) ) ) ]] || exit 2
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="$HOME/.cache/isoc-dp-electron/45.5.0/electron"
[[ -x "$runtime" && -O "$runtime" && "$(findmnt -n -o FSTYPE /dev/shm)" == tmpfs ]] || exit 2
work="$(mktemp -d /dev/shm/isoc-cert-runtime.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
mkdir -m700 "$work/runtime" "$work/cache" "$work/config"
export ISOC_CERT_FIXTURE_WORK="$work" TMPDIR="$work" XDG_RUNTIME_DIR="$work/runtime" XDG_CACHE_HOME="$work/cache" XDG_CONFIG_HOME="$work/config"
unset SSLKEYLOGFILE ELECTRON_RUN_AS_NODE ELECTRON_DISABLE_SECURITY_WARNINGS ELECTRON_ENABLE_LOGGING ISOC_REMOTE_LAUNCH ISOC_CERT_REAL_TARGETS ISOC_PUBLIC_CERT_PIN ISOC_RUST_PROOF_FIXTURE ISOC_NATIVE_PREGRANT_FIXTURE ISOC_NATIVE_EXECUTION_FIXTURE ISOC_MEMORY_SESSION_FIXTURE
if [[ "${1:-}" == --memory-session ]]; then
 export ISOC_MEMORY_SESSION_FIXTURE=1
elif [[ "${1:-}" == --native-execution ]]; then
 export ISOC_NATIVE_EXECUTION_FIXTURE=1
elif [[ "${1:-}" == --native-pregrant ]]; then
 export ISOC_NATIVE_PREGRANT_FIXTURE=1
elif [[ "${1:-}" == --rust-proof ]]; then
 export ISOC_RUST_PROOF_FIXTURE=1
elif [[ "${1:-}" == --real-targets ]]; then
 export ISOC_CERT_REAL_TARGETS=1
 openssl s_client -connect dp.isoc.ooo:443 -servername dp.isoc.ooo -verify_hostname dp.isoc.ooo -verify_return_error </dev/null >"$work/public-tls.txt" 2>"$work/public-tls.err"
 grep -q 'Verify return code: 0 (ok)' "$work/public-tls.txt"
 openssl x509 -in "$work/public-tls.txt" -pubkey -noout >"$work/public.pem"
 openssl pkey -pubin -in "$work/public.pem" -outform DER >"$work/public.der"
 export ISOC_PUBLIC_CERT_PIN="sha256//$(openssl dgst -sha256 -binary "$work/public.der" | openssl base64 -A)"
fi
timeout --signal=TERM --kill-after=2s 25s xvfb-run -a -f "$work/Xauthority" \
 -s '-screen 0 1024x768x24 -nolisten tcp' dbus-run-session -- "$runtime" "$base" >"$work/result.log" 2>&1
grep -E '^\{' "$work/result.log" | tail -1 | node -e '
 let t="";process.stdin.on("data",b=>t+=b);process.stdin.on("end",()=>{const r=JSON.parse(t);console.log(JSON.stringify(r));if(r.pass!==true)process.exitCode=1;});'
