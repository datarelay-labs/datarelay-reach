import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {policyVectors, verifierVectors} from "./gen_netproxy_vectors.mjs";

for (const [name, generate] of [["netproxy-policy", policyVectors], ["netproxy-verifier", verifierVectors]]) {
  test(name + " vectors match Node", {timeout: 15000}, async () => {
    const frozen = JSON.parse(await readFile(new URL(name + ".vectors.json", import.meta.url)));
    assert.deepEqual(JSON.parse(JSON.stringify(await generate())), frozen);
  });
}
