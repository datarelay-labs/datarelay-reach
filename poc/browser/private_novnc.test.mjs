import {test} from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";

const script=fileURLToPath(new URL("./private_novnc.sh",import.meta.url));
test("private handoff launcher shell syntax",()=>{
  const r=spawnSync("bash",["-n",script],{encoding:"utf8",timeout:10000});
  assert.equal(r.status,0);
});
test("operator path rejects a noninteractive tool call before startup",()=>{
  const r=spawnSync("bash",[script,"https://dp.example"],{encoding:"utf8",timeout:10000});
  assert.equal(r.status,1);
  assert.match(r.stderr,process.getuid()===0?/not root/:/Trusted interactive SSH terminal required/);
  assert.equal(r.stdout,"");
});
