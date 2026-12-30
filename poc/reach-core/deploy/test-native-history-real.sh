#!/bin/bash
# REACH_CORE_BIN=/absolute/path/to/reach-core bash deploy/test-native-history-real.sh
set -euo pipefail
if [[ ${REACH_CORE_BIN:-} != /* || ! -f $REACH_CORE_BIN || ! -x $REACH_CORE_BIN ]]; then
  echo "SKIPPED: set REACH_CORE_BIN to an absolute executable Reach Core path" >&2
  exit 77
fi
if (( EUID == 0 )); then echo "SKIPPED: run unprivileged for the unreadable config test" >&2; exit 77; fi
HERE=$(cd "$(dirname "$0")" && pwd)
umask 077
root=$(mktemp -d /tmp/reach-history.XXXXXXXX)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
export HOME=$root TMPDIR=$root
CORE_STATE=$root/core
CONFIG_DIR=$root/config
RELEASE_DIR=$root
source "$HERE/deploy-lib.sh"
as_aella() { "$@"; }
meta=$CORE_STATE/state/metadata
ns=$meta/native-intents
mkdir -p "$meta" "$CONFIG_DIR"
head -c 32 /dev/urandom >key
jq -n --arg root "$root" --arg state "$CORE_STATE/state" '{
  listen:"127.0.0.1:0", origin:"https://reach.example", state_dir:$state,
  state_key_file:($root+"/key"), members_file:($root+"/members"),
  node:"/bin/sh", openssl:"/bin/sh", worker_script:"/bin/sh"
}' >"$LIVE"
cat >strict <<'WRAPPER'
#!/bin/bash
set -eu
[[ $# == 2 && $1 == check-native-history ]] || exit 2
echo "$1" >>calls
exec "$REACH_CORE_BIN" "$@"
WRAPPER
chmod 700 strict
checks=0 failures=0
check() {
  local name=$1
  shift
  checks=$((checks+1))
  if "$@"; then echo "PASS $name"; else echo "FAIL $name"; failures=$((failures+1)); fi
}
# Check the branch, return code, publication and exact number of invocations together.
expect() {
  local state=$1 status=$2 record=$3 count=$4 rc=0
  : >calls
  HISTORY=stale
  [[ $(native_history_state "$LIVE") == "$state" ]] || return 1
  history_check "$root/strict" "$LIVE" >result 2>&1 || rc=$?
  [[ $rc == "$status" && ${HISTORY:-none} == "$record" && $(wc -l <calls) == "$count" ]]
}
raw_refusal() {
  "$REACH_CORE_BIN" check-native-history "$LIVE" >raw 2>&1 && return 1
  grep -Fxq 'State command refused: native intent key anchor missing' raw
}
check "legacy absent skips strict and records absent" expect absent 0 absent 0
check "raw strict refuses legacy with missing anchor" raw_refusal
chmod 000 "$LIVE"
check "unreadable config refused without invocation" expect unknown 1 none 0
chmod 600 "$LIVE"
mv "$meta" clean
check "missing metadata refused without invocation" expect unknown 1 none 0
ln -s "$root/clean" "$meta"
check "metadata symlink refused without invocation" expect unknown 1 none 0
unlink "$meta"
touch "$meta"
check "metadata file refused without invocation" expect unknown 1 none 0
unlink "$meta"
mv clean "$meta"
# Any namespace entry is present, including these two invalid stores.
ln -s nowhere "$ns"
check "dangling namespace reaches strict and fails" expect present 1 none 1
unlink "$ns"
mkdir "$ns"
check "empty namespace reaches strict and fails" expect present 1 none 1

# No offline CLI provisions Native history. Reproduce the empty v9 fixture
# from NativeIntentKey::{from_state_key,stage_new,mac} and stage_archive in
# reach-state/src/native_intent.rs. Only the actual binary judges validity.
python3 - <<'PY'
from pathlib import Path
import hmac

namespace = Path("core/state/metadata/native-intents")
key = hmac.digest(Path("key").read_bytes(), b"reach/native-intent/key/v1", "sha256")
ledger = b'{"archive":{},"records":[],"version":9,"workflows":[]}'
(namespace / "ledger.json").write_bytes(ledger)
(namespace / "key-v1").write_bytes(hmac.digest(key, b"reach/native-intent/anchor/v1\0", "sha256"))
(namespace / "history-v1").write_bytes(hmac.digest(key, b"reach/native-intent/history/v1\0" + ledger, "sha256"))
PY
check "authenticated v9 fixture records verified" expect present 0 verified 1
head -c 32 /dev/urandom >key
check "wrong key reaches strict and fails" expect present 1 none 1
check "strict reports key mismatch" grep -Fq 'native intent key mismatch' result
echo "$checks checks, $failures failures"
((failures == 0))
