import { build } from "esbuild";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import pkg from "./package.json" with { type: "json" };
const { outputFiles } = await build({
  entryPoints: ["src/main.tsx"],
  bundle: true,
  minify: true,
  format: "esm",
  outfile: "dist/portal.js",
  write: false,
  legalComments: "inline",
  loader: { ".svg": "dataurl" },
});
const files = {};
for (const { path, contents } of outputFiles) {
  const name = path.split("/").pop();
  files[name] = {
    sha256: createHash("sha256").update(contents).digest("hex"),
    bytes: contents.length,
  };
}
// The favicon is a browser resource, not part of the bundle: ship the repository
// asset unchanged next to it and let the gateway serve it from dist/.
const favicon = await readFile("assets/brand/reach-favicon.svg");
files["reach-favicon.svg"] = {
  sha256: createHash("sha256").update(favicon).digest("hex"),
  bytes: favicon.length,
};
await mkdir("dist", { recursive: true });
for (const f of outputFiles) await writeFile(f.path, f.contents);
await writeFile("dist/reach-favicon.svg", favicon);
await writeFile(
  "dist/manifest.json",
  JSON.stringify(
    {
      files,
      foundation: pkg.dependencies["@datarelay-labs/foundation"],
      react: pkg.dependencies.react,
    },
    null,
    2,
  ) + "\n",
);
