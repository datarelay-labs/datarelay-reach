import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {proxyVectors} from "./gen_netproxy_proxy_vectors.mjs";

test("netproxy-proxy CONNECT admission vectors match the Node in-process proxy", {timeout: 30000}, async () => {
  const frozen = JSON.parse(await readFile(new URL("netproxy-proxy.vectors.json", import.meta.url)));
  assert.deepEqual(JSON.parse(JSON.stringify(await proxyVectors())), frozen);
});
