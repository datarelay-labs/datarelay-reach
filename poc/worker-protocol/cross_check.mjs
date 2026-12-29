import assert from "node:assert/strict";
import {closeSync, mkdtempSync, openSync, readFileSync, rmdirSync, unlinkSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {encodeFrame} from "./codec.mjs";
import {loadVectors, vectorFiles, vectorHeader} from "./vector_io.mjs";

const inputs = process.argv.slice(2);
const offline = inputs[0] === "--offline";
if (offline) inputs.shift();
const files = vectorFiles(inputs);
const vectors = loadVectors(files).filter(vector => vector.kind === "encode");
assert.ok(vectors.length > 0, "No encode vectors");
const node = vectors.map(vector => {
  try {
    return {hex: encodeFrame(vectorHeader(vector.header), Buffer.from(vector.payloadHex, "hex")).toString("hex")};
  } catch (error) {
    if (!error.code) throw error;
    return {error: error.code};
  }
});
for (const [index, vector] of vectors.entries()) {
  assert.deepEqual(node[index], vector.error ? {error: vector.error} : {hex: vector.hex}, vector.name);
}
console.log(`Node checked ${vectors.length} encode vectors.`);

const manifest = fileURLToPath(new URL("../worker-protocol-rs/Cargo.toml", import.meta.url));
// File-backed child output also works when subprocess pipes cannot be used.
const scratch = mkdtempSync(join(tmpdir(), "worker-protocol-"));
const output = join(scratch, "encoded.json");
try {
  const fd = openSync(output, "wx", 0o600);
  let result;
  try {
    result = spawnSync("cargo", [
      "run", "--quiet", "--locked", ...(offline ? ["--offline"] : []),
      "--manifest-path", manifest, "--example", "encode_vectors", "--", ...files,
    ], {stdio: ["ignore", fd, "inherit"]});
  } finally {
    closeSync(fd);
  }
  if (result.error?.code === "ENOENT") {
    // Half of the comparison is no result.
    console.error("NOT_RUN Rust byte comparison: cargo is not on the PATH.");
    process.exitCode = 1;
  } else {
    if (result.error) throw result.error;
    assert.equal(result.status, 0, "Rust encoder failed");
    const rust = JSON.parse(readFileSync(output, "utf8"));
    assert.equal(rust.length, node.length);
    for (const [index, vector] of vectors.entries()) assert.deepEqual(rust[index], node[index], vector.name);
    console.log(`Rust matched Node for all ${vectors.length} encode vectors.`);
  }
} finally {
  unlinkSync(output);
  rmdirSync(scratch);
}
