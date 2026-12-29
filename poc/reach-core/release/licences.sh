#!/bin/bash
# licences.sh POC BUNDLE: whose work is shipped, and under which terms. The full texts of the packages and of the browser are
# with them in the archive.
set -Eeuo pipefail
POC=$1 B=$2
printf 'DataRelay Reach is shipped with the work of others.\n\nNode.js %s: MIT and the licences named at https://github.com/nodejs/node/blob/main/LICENSE\n' "$("$B/bin/node" --version)"
printf 'Chromium (headless shell): BSD-3-Clause and the licences listed by the browser itself; see chromium/*/**/LICENSE* and chrome://credits\n\nPackages of the browser workers (worker/node_modules, each with its licence file):\n'
"$B/bin/node" -e '
  const lock=JSON.parse(require("fs").readFileSync(process.argv[1])).packages;
  for(const [path,p] of Object.entries(lock).sort()) if(path&&!p.dev) console.log("  "+path.split("node_modules/").at(-1)+" "+p.version+"  "+(p.license||"see its folder"));' "$POC/browser/package-lock.json"
for workspace in reach-core rdp/worker; do
  printf '\nRust crates in the programs of %s:\n' "$workspace"
  (cd "$POC/$workspace" && cargo metadata --format-version 1 --locked --offline --filter-platform x86_64-unknown-linux-gnu) |
    "$B/bin/node" -e '
      let text="";process.stdin.on("data",d=>text+=d).on("end",()=>{
        for(const p of JSON.parse(text).packages.filter(p=>p.source).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)) console.log("  "+p.name+" "+p.version+"  "+(p.license||"see its source"));});'
done
