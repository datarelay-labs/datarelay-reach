import {test} from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";

test("operator GUI proof rejects noninteractive execution before opening browser",()=>{
  const r=spawnSync(process.execPath,[fileURLToPath(new URL("./operator_ui_proof.mjs",import.meta.url)),"https://dp.example"],
    {encoding:"utf8",env:{...process.env,DISPLAY:""},timeout:10000});
  assert.equal(r.status,1);
  assert.deepEqual(JSON.parse(r.stdout),{
    native_login_verified:false,current_user_read:false,native_logout_verified:false,
    error:"Human-operated graphical terminal with DISPLAY required."
  });
  assert.equal(r.stderr,"");
});
