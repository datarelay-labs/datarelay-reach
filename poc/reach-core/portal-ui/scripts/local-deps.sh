#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
sdk=/home/aella/reach-f0-20261218/foundation-rc3
(cd "$sdk" && sha256sum -c SHA256SUMS)
mkdir -p node_modules
tar -xzf "$sdk/datarelay-packages.tgz" -C node_modules
versions=$(node -p 'const p=require("./package.json"); Object.entries({...p.dependencies,...p.devDependencies}).filter(([k])=>!k.startsWith("@datarelay-labs/")).map(([k,v])=>k+"@"+v).join(" ")')
npm install --prefix "$PWD/node_modules/.public" --registry=https://registry.npmjs.org --no-save --no-package-lock --ignore-scripts $versions lucide-react@1.51.0
cp -a node_modules/.public/node_modules/. node_modules/
