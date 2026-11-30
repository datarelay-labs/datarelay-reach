import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {StreamableHTTPClientTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js";
import {checkRustExecution,openRustExecution} from "./native_execution.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";
const resource="https://fixture.invalid/mcp";
const callbackTemplate="http://127.0.0.1/callback",redirect="http://127.0.0.1:19142/callback";
const profile=process.env.ISOC_TEST_RUST_PROFILE??"debug";
const proof=()=>({authenticated:true,current_user_read:true});
test("actual Rust runtime preserves one-shot native lifecycle and denies unverified input",{timeout:10000},async()=>{
 let logouts=0,disposals=0;const events=[];
 const backend=await openRustExecution({proof:{status:async()=>proof(),compareVisibleIdentifier:async()=>proof()},logoutCurrent:async()=>{logouts++;return {native_logout_verified:true,post_logout_read_denied:true};},dispose:async()=>{disposals++;}}, {profile,onInvalidated:r=>events.push(r)});
 try{assert.deepEqual(await backend.invoke("auth_status"),{status:"OK",authenticated:true});
   assert.equal((await backend.invoke("search_operations",{page_size:1})).pagination.total,2);
   assert.deepEqual(await backend.invoke("execute_operation",{operation_id:"user.current",parameters:{}}),{status:"OK",current_user_read:true});
   assert.equal((await backend.invoke("execute_operation",{operation_id:"system.info",parameters:{}})).status,"UNVERIFIED_OPERATION");
   assert.equal((await backend.invoke("logout",{unexpected:true})).status,"INVALID_INPUT");
   assert.equal((await backend.invoke("logout")).status,"OK");assert.equal((await backend.invoke("auth_status")).status,"AUTH_REQUIRED");
   assert.equal(logouts,1);assert.equal(disposals,1);assert.deepEqual(events,["LOGOUT_START","LOGOUT"]);
 }finally{await backend.close();}assert.equal(disposals,1);
});
test("actual SDK OAuth gateway uses one Rust process per native connection across reconnect and revocation",{timeout:15000},async()=>{
 let created=0,disposed=0,controllerClosed=0,clients=[];
 const g=await openNativeRuntime({resource,redirects:[callbackTemplate],maxSessions:2,browserConsent:true,rustProfile:profile,controller:{ready:async()=>true,approve:async()=>true,close:async()=>{controllerClosed++;},
   prepareNativeBinding:async()=>{created++;let cleaned=false;return {proof:{status:async()=>proof(),compareVisibleIdentifier:async()=>proof()},dispose:async()=>{if(!cleaned){cleaned=true;disposed++;}},logoutCurrent:async()=>({native_logout_verified:true,post_logout_read_denied:true})};},
   }});
 const base=new URL(g.url).origin;
 const post=(path,p,json=false,headers={})=>fetch(base+path,{method:"POST",redirect:"manual",
   headers:{...headers,"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
   body:json?JSON.stringify(p):new URLSearchParams(p)});
 try{
  const reg=await post("/register",{redirect_uris:[callbackTemplate],token_endpoint_auth_method:"none"},true);assert.equal(reg.status,201);const c=await reg.json();
  const grant=async()=>{
   const verifier=randomBytes(32).toString("base64url");
   const challenge=createHash("sha256").update(verifier).digest("base64url");
   const args={client_id:c.client_id,redirect_uri:redirect,response_type:"code",
    code_challenge:challenge,code_challenge_method:"S256",resource,state:"fixture-state"};
   const form=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual"});
   assert.equal(form.status,200);
   const request=(await form.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)?.[1];
   assert.ok(request);
   const approved=await post("/authorize",{request,decision:"approve"},false,{Origin:new URL(resource).origin});
   assert.equal(approved.status,302);
   const callback=new URL(approved.headers.get("location"));
   await approved.body.cancel();
   assert.equal(callback.origin+callback.pathname,redirect);
   assert.equal(callback.searchParams.get("state"),args.state);
   const code=callback.searchParams.get("code");
   assert.ok(code);
   const token=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,
    code,code_verifier:verifier,redirect_uri:redirect,resource});
   assert.equal(token.status,200);
   return token.json();
  };
  const connect=async token=>{const c=new Client({name:"rust-execution-fixture",version:"1"});clients.push(c);const t=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+token.access_token}}});await c.connect(t);return {c,t};};
  const call=async(c,name,args={})=>JSON.parse((await c.callTool({name,arguments:args})).content[0].text);
  const a=await grant(),b=await grant();assert.equal(created,2);assert.equal(g.stats().runtimeStarts,0);
  let aa=await connect(a),bb=await connect(b);assert.equal(g.stats().runtimeStarts,2);assert.equal((await aa.c.listTools()).tools.length,6);
  assert.equal((await call(aa.c,"execute_operation",{operation_id:"user.current",parameters:{}})).current_user_read,true);
  await aa.t.terminateSession();await aa.c.close();aa=await connect(a);assert.equal(g.stats().runtimeStarts,2);assert.equal(disposed,0);assert.equal((await call(aa.c,"auth_status")).authenticated,true);
  const foreign=await fetch(g.url,{method:"POST",headers:{Authorization:"Bearer "+a.access_token,"Mcp-Session-Id":bb.t.sessionId,"Content-Type":"application/json",Accept:"application/json, text/event-stream"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})});assert.equal(foreign.status,404);await foreign.body.cancel();
  const rev=await post("/revoke",{client_id:c.client_id,token:a.refresh_token});assert.equal(rev.status,200);await rev.body.cancel();assert.equal(disposed,1);
  const missing=await fetch(g.url,{headers:{Authorization:"Bearer "+a.access_token}});assert.equal(missing.status,401);await missing.body.cancel();
  assert.equal((await call(bb.c,"auth_status")).authenticated,true);assert.equal((await call(bb.c,"logout")).status,"OK");
  const stale=await fetch(g.url,{headers:{Authorization:"Bearer "+b.access_token}});assert.equal(stale.status,401);await stale.body.cancel();
  assert.ok(g.audit().some(e=>e.tool==="execute_operation"&&e.status==="OK"));
 }finally{await Promise.allSettled(clients.map(c=>c.close()));await g.close();}
 assert.equal(disposed,2);assert.equal(controllerClosed,1);
});
test("stalled proof invalidation does not accept late native result",{timeout:10000},async()=>{
 let started,release,disposed=0;const ready=new Promise(r=>started=r);const events=[];
 const backend=await openRustExecution({proof:{status:async()=>{started();return new Promise(r=>release=r);},compareVisibleIdentifier:async()=>proof()},dispose:async()=>{disposed++;}}, {profile,onInvalidated:r=>events.push(r),callTimeoutMs:1000});
 try{const pending=backend.invoke("auth_status");await ready;assert.equal((await backend.invoke("auth_status")).status,"LIMIT_EXCEEDED");assert.equal((await pending).status,"UPSTREAM_TIMEOUT");assert.equal(backend.active(),false);release(proof());assert.equal((await backend.invoke("auth_status")).status,"AUTH_REQUIRED");assert.deepEqual(events,["UPSTREAM_TIMEOUT"]);}finally{release?.(proof());await backend.close();}assert.equal(disposed,1);
});

test("execution refuses an unknown profile without probing a caller-supplied path",async()=>{
 assert.equal(await checkRustExecution("../release"),false);
 await assert.rejects(openRustExecution({}, {profile:"../release"}),/Native execution unavailable/);
});
