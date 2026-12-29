import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {gatewayCompositionVectors} from "./gen_gateway_composition.mjs";

test("MS-3c gateway exchanges, workspace mappings and TLS facts match the Node vectors", async () => {
  assert.equal(await gatewayCompositionVectors(), readFileSync(new URL("gateway_composition.vectors.json", import.meta.url), "utf8"));
});
