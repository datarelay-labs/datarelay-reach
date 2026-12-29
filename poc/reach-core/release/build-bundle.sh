#!/bin/bash
# Makes the archive a customer installs, from one commit (for maintainers; the customer's server needs none of this).
#
#   build-bundle.sh VERSION OUTPUT_DIRECTORY
#
# VERSION is X.Y.Z. The tree has to be clean: the archive says from which commit it is. Nothing is downloaded that is not
# pinned: crates by Cargo.lock, packages by package-lock.json, and Node.js and Chromium are taken from this machine only when
# they are the ones named in release/pinned.sha256. The same commit gives the same archive.
#   PREBUILT=DIR       take reach-core, reach-edge and reach-rdp-worker from there instead of building them
#   SIGNING_KEY=FILE   an Ed25519 key (PEM) that signs the list of files; without it the archive is not signed, and says so
set -Eeuo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
POC=$(cd "$HERE/../.." && pwd -P)
VERSION=${1:-} OUT=${2:-}
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -n $OUT ]] || { sed -n '4,5p' "$0" >&2; exit 2; }
say() { printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }
git() { command git -C "$POC" "$@"; }
[[ -z $(git status --porcelain --untracked-files=normal) || ${ALLOW_DIRTY:-} == test ]] || die "The tree has changes that are in no commit."
SHA=$(git rev-parse HEAD)
WHEN=$(git log -1 --format=%ct)
NODE=${NODE:-/usr/bin/node}
BROWSERS=${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}
NAME=datarelay-reach-$VERSION-linux-x86_64
mkdir -p "$OUT"
STAGE=$(mktemp -d "$OUT/.bundle.XXXXXX")
trap 'rm -rf -- "$STAGE"' EXIT
B=$STAGE/$NAME
mkdir -p "$B/bin" "$B/chromium" "$B/worker"

if [[ -n ${PREBUILT:-} ]]; then
  FROM=$PREBUILT
else
  : "${CARGO_TARGET_DIR:=$POC/reach-core/target}"
  # System Health names both.
  export REACH_VERSION=$VERSION REACH_BUILD_SHA=$SHA
  export CARGO_TARGET_DIR SOURCE_DATE_EPOCH=$WHEN RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$POC=/reach --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
  (cd "$POC/reach-core" && cargo build --release --locked -p reach-core -p reach-edge)
  (cd "$POC/rdp/worker" && cargo build --release --locked)
  FROM=$CARGO_TARGET_DIR/release
fi
for program in reach-core reach-edge reach-rdp-worker; do install -m 0755 "$FROM/$program" "$B/bin/$program"; done
strip --strip-debug "$B"/bin/reach-* 2>/dev/null || true

install -m 0755 "$NODE" "$B/bin/node"
REVISION=$("$NODE" -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).packages["node_modules/playwright-core"].version' "$POC/browser/package-lock.json")
PLAYWRIGHT_BROWSERS_PATH=$B/chromium
export PLAYWRIGHT_BROWSERS_PATH
CHROMIUM=$("$NODE" -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).browsers.find(b=>b.name==="chromium").revision' "$POC/browser/node_modules/playwright-core/browsers.json" 2>/dev/null) ||
  die "Install the packages of poc/browser first (npm ci), so that the browser of playwright-core $REVISION is known."
SHELL_DIR=chromium_headless_shell-$CHROMIUM
[[ -d $BROWSERS/$SHELL_DIR ]] || die "The browser $SHELL_DIR is not on this machine: npx playwright install --only-shell chromium"
cp -a "$BROWSERS/$SHELL_DIR" "$B/chromium/"
rm -f -- "$B/chromium/$SHELL_DIR/DEPENDENCIES_VALIDATED"
# The workers use the headless browser. The one with windows is not shipped, and its folder says so.
mkdir "$B/chromium/chromium-$CHROMIUM"
say "Reach uses the headless browser beside this folder." >"$B/chromium/chromium-$CHROMIUM/NOT-SHIPPED"

PINNED=$HERE/pinned.sha256
found() { printf '%s  %s\n' "$(sha256sum "$B/bin/node" | cut -d' ' -f1)" "node $("$NODE" --version)" \
  "$("$NODE" "$HERE/../deploy/tree-digest.mjs" "$B/chromium/$SHELL_DIR")" "$SHELL_DIR"; }
if [[ ${PIN:-} == new ]]; then found >"$PINNED"; fi
diff <(found) "$PINNED" >&2 || die "Node.js or the browser of this machine is not the one release/pinned.sha256 names (left: found here)."

"$NODE" --experimental-vm-modules --no-warnings "$HERE/../deploy/worker-bundle.mjs" build "$B/worker" "$SHA" "$POC"
install -m 0755 "$HERE/reach-install" "$B/reach-install"
install -m 0644 "$HERE/chromium-probe.mjs" "$B/chromium-probe.mjs"
install -d "$B/system"
install -m 0644 "$HERE"/system/* "$B/system/"
install -m 0644 "$POC/../docs/INSTALLATION.md" "$B/INSTALLATION.md"
"$HERE/licences.sh" "$POC" "$B" >"$B/LICENCES.txt"
printf 'version=%s\ncommit=%s\nnode=%s\nchromium=%s\nbuilt_from=%s\n' "$VERSION" "$SHA" "$("$NODE" --version)" "$CHROMIUM" "$(date -u -d "@$WHEN" +%Y-%m-%d)" >"$B/VERSION"

# Nothing of the machine it was made on, and nothing of the development server.
if grep -rIlE '/home/[a-z]|isoc|reach-core-dev|dev-(dr)?atlas' "$B" --include='*' --exclude-dir=node_modules --exclude-dir=chromium --exclude-dir=bin --exclude=LICENCES.txt | sed "s#$B/##" | grep -v '^worker/' ; then
  die "These files name the machine or the development server."
fi
chmod -R u=rwX,go=rX "$B"
(cd "$B" && find . \( -type f -o -type l \) ! -name 'SHA256SUMS*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)
chmod 0644 "$B/SHA256SUMS"
if [[ -n ${SIGNING_KEY:-} ]]; then
  openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in "$B/SHA256SUMS" -out "$B/SHA256SUMS.sig"
  chmod 0644 "$B/SHA256SUMS.sig"
else
  say "NOT SIGNED: no SIGNING_KEY was given. Publish the SHA-256 of the archive where the customer can trust it."
fi
tar --sort=name --mtime="@$WHEN" --owner=0 --group=0 --numeric-owner --format=gnu -C "$STAGE" -cf - "$NAME" | gzip -n >"$STAGE/$NAME.tar.gz"
mv -f "$STAGE/$NAME.tar.gz" "$OUT/$NAME.tar.gz"
(cd "$OUT" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
say "$OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1)), from $SHA"
