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

test("interactive timeout preserves foreground terminal input",()=>{
  const r=spawnSync("script",["-q","-e","-c",
    "timeout --foreground --signal=TERM --kill-after=1s 5s bash -c 'IFS= read -r line; test \"$line\" = fixture-ready && echo FOREGROUND_PASS'",
    "/dev/null"],{encoding:"utf8",input:"fixture-ready\n",timeout:10000});
  assert.equal(r.status,0,r.stdout+r.stderr);
  assert.match(r.stdout,/FOREGROUND_PASS/);
});

test("gateway wrapper rejects noninteractive launch before starting noVNC",()=>{
  const r=spawnSync("bash",[script,"--gateway","https://fixture.invalid","admin"],{encoding:"utf8",timeout:10000});
  assert.equal(r.status,1);
  assert.match(r.stderr,process.getuid()===0?/not root/:/Trusted interactive SSH terminal required/);
  assert.equal(r.stdout,"");
});

test("remote Gateway wrapper rejects noninteractive launch before native browser startup",()=>{
 const r=spawnSync("bash",[script,"--remote-gateway","https://fixture.invalid","sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","admin"],{encoding:"utf8",timeout:10000});
 assert.equal(r.status,1);assert.match(r.stderr,process.getuid()===0?/not root/:/Trusted interactive SSH terminal required/);assert.equal(r.stdout,"");
});
