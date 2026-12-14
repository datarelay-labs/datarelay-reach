import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {viewerAssets} from "./gen_view_assets.mjs";
import {viewerVectors} from "./gen_view_vectors.mjs";
import {gatewayCatalog} from "./gen_gateway_catalog.mjs";
import {oauthVectors} from "./gen_oauth_vectors.mjs";
import {oauthFlow} from "./gen_oauth_flow.mjs";

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
for (const [generate, fixture] of [
  [viewerAssets, "viewer_assets.json"],
  [viewerVectors, "viewer_vectors.json"],
  [gatewayCatalog, "gateway_catalog.json"],
  [oauthVectors, "oauth_vectors.json"],
  [oauthFlow, "oauth_flow.json"],
]) {
  test(`${fixture} matches the unchanged Node reference`, async () => {
    assert.equal(sha(await generate()), sha(readFileSync(new URL(fixture, import.meta.url))));
  });
}
