#!/bin/bash
# The machine a pull request is checked on comes with a Node.js of its own. The worker refuses one that lacks the security
# fixes of poc/worker-host/node_floor.json, so CI gets the release that file names, from nodejs.org and by its checksum.
# Outside CI nothing is installed: it says whether this host's Node.js is good enough, and that is all.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

good() {
  [[ -x $1 ]] && "$1" --input-type=module -e '
    import {nodeProblem} from "./poc/worker-host/node_floor.mjs";
    const problem = nodeProblem(process.version);
    console.log(process.execPath, process.version, problem ?? "is good");
    process.exit(problem ? 1 : 0);'
}

found=$(command -v node || true)
if good /usr/bin/node && good "${found:-/usr/bin/node}"; then exit 0; fi
if [[ ${CI:-} != true ]]; then
  echo "This host needs a newer Node.js; docs/REACH_OPERATIONS.md says how it is updated." >&2
  exit 1
fi

version=$(jq -er '."24"' poc/worker-host/node_floor.json)
name=node-v$version-linux-x64
place=$(mktemp -d)
curl -fsSL --retry 3 -o "$place/$name.tar.xz" "https://nodejs.org/dist/v$version/$name.tar.xz"
curl -fsSL --retry 3 -o "$place/sums" "https://nodejs.org/dist/v$version/SHASUMS256.txt"
(cd "$place" && grep -F "  $name.tar.xz" sums | sha256sum --check --strict -)
tar -xJf "$place/$name.tar.xz" -C "$place"
sudo -n ln -sfn "$place/$name/bin/node" /usr/bin/node
if [[ -n $found && $found != /usr/bin/node ]]; then sudo -n ln -sfn "$place/$name/bin/node" "$found"; fi
hash -r
good /usr/bin/node
good "$(command -v node)"
