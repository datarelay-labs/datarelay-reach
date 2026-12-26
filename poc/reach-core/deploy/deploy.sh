#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && $# == 1 && $1 =~ ^[0-9a-f]{40}$ ]] || { echo 'usage (root): deploy.sh SHA' >&2; exit 2; }
SHA=$1
SRC=${SRC:-/home/aella/reach-core-src}
BUILD_ROOT=${BUILD_ROOT:-/home/aella/reach-core-build}
if [[ ! -d $SRC/.git ]]; then
  if [[ -z ${ORIGIN_URL:-} ]]; then
    mapfile -t urls < <(git -C "$(dirname "$0")" remote get-url --all origin)
    [[ ${#urls[@]} == 1 ]] || exit 2
    ORIGIN_URL=${urls[0]}
  fi
  [[ $ORIGIN_URL =~ ^(https://|ssh://|git@) ]] || { echo "remote origin required" >&2; exit 2; }
  git clone --no-local --no-checkout -- "$ORIGIN_URL" "$SRC"
fi
[[ ! -L $SRC && $(stat -c %u "$SRC/.git") == 0 ]]
[[ $(git -C "$SRC" remote get-url origin) =~ ^(https://|ssh://|git@) ]] || exit 2
git -C "$SRC" fetch --prune origin '+refs/heads/*:refs/remotes/origin/*'
[[ -n $(git -C "$SRC" for-each-ref --contains="$SHA" --format='%(refname)' refs/remotes/origin/) ]] || {
  echo 'revision is not on origin' >&2; exit 2;
}
install -d -m 0755 "$BUILD_ROOT"
tree=$(mktemp -d "$BUILD_ROOT/$SHA.XXXXXXXX")
git -C "$SRC" worktree add --detach "$tree" "$SHA"
chmod 0755 "$tree"
# The public entry point always builds the two binaries from the detached candidate.
unset PREBUILT_BINARY PREBUILT_WORKER PROC_ROOT
export SRC BUILD_ROOT
# What serves lies in the release directory. The tree is only where it was built, and one per deploy fills the disk.
trap '[[ ${KEEP_TREE:-} == 1 ]] || git -C "$SRC" worktree remove --force "$tree"' EXIT
bash "$tree/poc/reach-core/deploy/deploy-core.sh" "$SHA"
