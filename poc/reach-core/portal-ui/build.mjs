import { build } from "esbuild";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import pkg from "./package.json" with { type: "json" };
const { outputFiles } = await build({
  entryPoints: ["src/main.tsx"],
  bundle: true,
  minify: true,
  format: "esm",
  outfile: "dist/portal.js",
  write: false,
  legalComments: "inline",
});
const files = {};
for (const { path, contents } of outputFiles) {
  const name = path.split("/").pop();
  files[name] = {
    sha256: createHash("sha256").update(contents).digest("hex"),
    bytes: contents.length,
  };
}
await mkdir("dist", { recursive: true });
for (const f of outputFiles) await writeFile(f.path, f.contents);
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
