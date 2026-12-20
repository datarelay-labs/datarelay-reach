import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {chmod, copyFile, mkdir, mkdtemp, readFile, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {admissionVectors, capacityVectors, stateFiles, syntheticGrantState, syntheticKey} from "./gen_vectors.mjs";
import {createGrantStore} from "../../mcp/oauth_grant_store.mjs";
import {createSessionStateStore} from "../../browser/session_state.mjs";
import {createSiteRegistry} from "../../mcp/site_registry.mjs";
import {readRoster} from "../../cert-verify/launcher.mjs";

for (const [name, generate] of [["admission",admissionVectors],["capacity",capacityVectors]]) {
  test(name + " vectors match Node", {timeout:15000}, async () => {
    const frozen = JSON.parse(await readFile(new URL(name + ".vectors.json", import.meta.url)));
    assert.deepEqual(await generate(), frozen);
  });
}

test("state fixtures remain readable by the Node stores", async () => {
  const root = await mkdtemp(join(tmpdir(),"reach-verify-state-"));
  const member = "synthetic-member", siteId = "synthetic-site", origin = "https://synthetic.invalid";
  const hash = createHash("sha256").update(member).digest("hex");
  const clock = () => 1700000000000;
  try {
    const generated = await stateFiles();
    for (const file of Object.keys(generated)) {
      const target = join(root,file);
      await mkdir(join(target,".."),{recursive:true,mode:0o700});
      await copyFile(new URL("state/" + file, import.meta.url),target);
      await chmod(target,0o600);
    }
    const oauth = await createGrantStore({directory:join(root,"oauth"),key:syntheticKey(),clock});
    assert.deepEqual(await oauth.load(),{reason:"LOADED",snapshot:{savedAt:clock(),...syntheticGrantState}});
    const signIn = await createSessionStateStore({directory:join(root,"session-state"),key:syntheticKey(),clock});
    assert.deepEqual(await signIn.load({member,siteId,origin}),
      {savedAt:clock(),state:{cookies:[],origins:[{origin,localStorage:[]}]},expiredCookiesDropped:0});
    const registry = createSiteRegistry({directory:join(root,"registered-sites"),identity:id => id === member});
    const withoutId = ({site_id,...row}) => row;
    assert.deepEqual(registry.list(member).map(withoutId),
      JSON.parse(generated["registered-sites/" + hash + ".json"]).map(withoutId));
    const {members,dp,captureSurfaces} = await readRoster(join(root,"members.json"));
    assert.deepEqual(members.map(row => row.id),[member]);
    assert.match(members[0].codeHash,/^[a-f0-9]{64}$/u);
    assert.deepEqual(dp,{});
    assert.deepEqual(captureSurfaces,[]);
  } finally {
    await rm(root,{recursive:true,force:true});
  }
});
