import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {gatewayBrowserVectors} from "./gen_gateway_browser.mjs";

test("Member Console, site registry, consent, confirmation and CIMD vectors match Node", async () => {
  assert.equal(await gatewayBrowserVectors(), readFileSync(new URL("gateway_browser.vectors.json", import.meta.url), "utf8"));
});
