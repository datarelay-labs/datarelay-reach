import {test} from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
const launch=fileURLToPath(new URL("./launch-personal.sh",import.meta.url));
test("personal entrypoint rejects headless/untrusted launch without protocol output",()=>{
 const r=spawnSync("bash",[launch,"https://fixture.invalid","admin"],{encoding:"utf8",env:{PATH:process.env.PATH||"/usr/bin:/bin",DISPLAY:""}});
 assert.equal(r.status,2);assert.equal(r.stdout,"");assert.match(r.stderr,/trusted non-root graphical Linux/);
});
test("personal entrypoint never accepts a pin argument or credentials",()=>{
 const r=spawnSync("bash",[launch,"https://fixture.invalid","admin","extra"],{encoding:"utf8",env:{PATH:process.env.PATH||"/usr/bin:/bin",DISPLAY:":99"}});
 assert.equal(r.status,2);assert.equal(r.stdout,"");
});

test("private socket launch requires trusted interactive terminal",()=>{
 const r=spawnSync("bash",[launch,"--socket","https://fixture.invalid","admin"],{encoding:"utf8",env:{PATH:process.env.PATH||"/usr/bin:/bin",DISPLAY:":99"}});
 assert.equal(r.status,2);assert.equal(r.stdout,"");assert.match(r.stderr,/trusted non-root graphical Linux/);
});
