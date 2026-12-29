import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {artifactVectors} from "./gen_artifact_vectors.mjs";

test("artifact store vectors match Node", {timeout: 60000}, async () => {
  const frozen = JSON.parse(await readFile(new URL("artifact.vectors.json", import.meta.url)));
  assert.deepEqual(JSON.parse(JSON.stringify(await artifactVectors())), frozen);
});
