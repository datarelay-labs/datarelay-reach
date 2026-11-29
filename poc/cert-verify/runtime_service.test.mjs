import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:net";
import {openNativeRuntime} from "./runtime_service.mjs";
const resource="https://fixture.invalid/mcp",redirects=["https://client.invalid/callback"];
async function freePort(){const s=createServer();await new Promise(r=>s.listen(0,"127.0.0.1",r));const p=s.address().port;await new Promise(r=>s.close(r));return p;}
async function canBind(port){const s=createServer();await new Promise((resolve,reject)=>{s.once("error",reject);s.listen(port,"127.0.0.1",resolve);});await new Promise(r=>s.close(r));}
test("missing or unavailable trusted controller never starts listener or binding",{timeout:10000},async()=>{
 const port=await freePort();await assert.rejects(openNativeRuntime({resource,redirects,port}),{code:"TRUSTED_LOGIN_CONTROLLER_REQUIRED"});await canBind(port);
 let closed=0,preparations=0;
 await assert.rejects(openNativeRuntime({resource,redirects,port,controller:{ready:async()=>false,approve:async()=>true,prepareNativeBinding:async()=>{preparations++;},close:async()=>{closed++;}}}),{code:"TRUSTED_LOGIN_CONTROLLER_NOT_READY"});
 assert.equal(closed,1);assert.equal(preparations,0);await canBind(port);
});
test("private runtime metadata and bearer denial; controller close exactly once",{timeout:10000},async()=>{
 let closed=0,preparations=0;
 const service=await openNativeRuntime({resource,redirects,controller:{ready:async()=>true,approve:async()=>false,prepareNativeBinding:async()=>{preparations++;},close:async()=>{closed++;}}});
 try{const url=new URL(service.url);assert.equal(url.hostname,"127.0.0.1");
  const m=await fetch(url.origin+"/.well-known/oauth-protected-resource/mcp");assert.equal(m.status,200);assert.equal((await m.json()).resource,resource);
  const denied=await fetch(url);assert.equal(denied.status,401);await denied.body.cancel();assert.equal(preparations,0);assert.equal(service.stats().runtimeStarts,0);
 }finally{const a=service.close(),b=service.close();assert.equal(a,b);await a;}
 assert.equal(closed,1);
});
