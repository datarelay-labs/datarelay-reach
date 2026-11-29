#!/usr/bin/env bash
# Official pinned release archive. No system packages, trust-store changes,
# sandbox overrides or browser session persistence.
set -euo pipefail
umask 077
ulimit -c 0
[[ "$(id -u)" != 0 && "$(uname -s)" == Linux && "$(uname -m)" == x86_64 && "$#" -le 1 ]] || { echo "Non-root Linux x64 required." >&2; exit 2; }
version=45.5.0
filename="electron-v$version-linux-x64.zip"
sha=36b44cd0c3d355ee74557bea2353e4539f96e1a09733a52a052bd093134a6142
dest="$HOME/.cache/isoc-dp-electron/$version"
mkdir -p "$HOME/.cache/isoc-dp-electron"
[[ ! -L "$HOME/.cache/isoc-dp-electron" && -O "$HOME/.cache/isoc-dp-electron" ]] || exit 1
if [[ -e "$dest" ]]; then
  [[ -d "$dest" && ! -L "$dest" && -O "$dest" && -x "$dest/electron" ]] || exit 1
  [[ "$("$dest/electron" --version)" == "v$version" ]] || exit 1
  echo "Pinned Electron already installed."; exit
fi
work="$(mktemp -d "$HOME/.cache/isoc-dp-electron/.install.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
archive="${1:-}"
if [[ -z "$archive" ]]; then
  archive="$work/$filename"
  curl -q --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --max-time 180 \
     "https://github.com/electron/electron/releases/download/v$version/$filename" -o "$archive"
fi
[[ -f "$archive" ]] || exit 1
printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status
python3 - "$archive" "$work/runtime" <<'PY'
from pathlib import Path
import zipfile,sys,stat,os
with zipfile.ZipFile(sys.argv[1]) as z:
 for member in z.infolist():
  path=Path(member.filename);mode=(member.external_attr>>16)&0xffff
  if path.is_absolute() or ".." in path.parts or stat.S_ISLNK(mode):
   raise RuntimeError("Unexpected release archive entry")
  target=z.extract(member,sys.argv[2])
  if not member.is_dir(): os.chmod(target,(mode&0o777) or 0o644)
PY
[[ "$("$work/runtime/electron" --version)" == "v$version" ]] || exit 1
[[ ! -e "$dest" ]] || exit 1
mv -T -- "$work/runtime" "$dest"
echo "Official pinned Electron runtime installed; SHA-256 and executable version verified."
