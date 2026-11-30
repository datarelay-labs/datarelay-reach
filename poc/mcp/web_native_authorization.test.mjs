import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {openRemoteGateway} from "./remote_gateway.mjs";
const resource="https://fixture.invalid/mcp",redirect="https://client.invalid/callback";
test("native web authorization is required before code and rechecked before token; same binding reaches MCP", {timeout:15000},async()=>{
 let approved=false,auth=false,identity=false,created=0,disposed=0,client;
 const g=await openRemoteGateway({resource,redirects:[redirect],approve:async()=>approved,
   prepareNativeBinding:async req=>{
     assert.ok(req.signal instanceof AbortSignal);assert.match(req.connection_id,/^[a-f0-9-]+$/);
     created++;
     return {proof:{status:async()=>({authenticated:auth,current_user_read:identity}),
       compareVisibleIdentifier:async()=>({authenticated:auth,current_user_read:identity})},
       dispose:async()=>{disposed++;}};
   }});
 const base=new URL(g.url).origin;
 const post=(path,p,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",
   headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
   body:json?JSON.stringify(p):new URLSearchParams(p)});
 try{
   const r=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},true);
   assert.equal(r.status,201);const c=await r.json();
   const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const p={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
   const authorize=async()=>new URL((await fetch(base+"/authorize?"+new URLSearchParams(p),{redirect:"manual"})).headers.get("location"));
   const token=code=>post("/token",{grant_type:"authorization_code",client_id:c.client_id,code,code_verifier:verifier,redirect_uri:redirect,resource});
   assert.equal((await authorize()).searchParams.get("error"),"access_denied");assert.equal(created,0);
   approved=true;
   // No native final auth, or no exact identity proof: do not issue OAuth code.
   for(const [a,i] of [[false,false],[true,false]]){
     auth=a;identity=i;
     const denied=await authorize();assert.equal(denied.searchParams.get("error"),"access_denied");assert.equal(denied.searchParams.has("code"),false);
   }
   assert.equal(created,2);assert.equal(disposed,2);
   auth=true;identity=true;
   const lost=await authorize();assert.ok(lost.searchParams.get("code"));
   auth=false;
   const denied=await token(lost.searchParams.get("code"));assert.equal(denied.status,400);assert.equal(disposed,3);
   auth=true;
   const granted=await authorize();assert.ok(granted.searchParams.get("code"));
   const tr=await token(granted.searchParams.get("code"));assert.equal(tr.status,200);const t=await tr.json();
   assert.equal(created,4);
   assert.equal((await token(granted.searchParams.get("code"))).status,400);
   client=new Client({name:"verified-native-fixture",version:"1"});
   const transport=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+t.access_token}}});
   await client.connect(transport);assert.equal(created,4);
   const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
   assert.equal((await call("auth_status")).authenticated,true);
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).current_user_read,true);
   await transport.terminateSession();await client.close();client=null;
   assert.equal(disposed,3);
   await post("/revoke",{client_id:c.client_id,token:t.refresh_token});assert.equal(disposed,4);
 }finally{await client?.close().catch(()=>{});await g.close();}
});

test("expired unexchanged code disposes the native binding and cannot issue token",{timeout:10000},async()=>{
 let abandoned=0,offset=0;
 const {createEnrollmentProvider}=await import("./enrollment_provider.mjs");
 const e=createEnrollmentProvider({resource,allowedRedirects:[redirect],approve:async()=>true,
   onAbandon:async()=>{abandoned++;},clock:()=>Date.now()+offset,maxGrants:1});
 const client={client_id:"fixture",redirect_uris:[redirect]};
 const p={redirectUri:redirect,codeChallenge:randomBytes(32).toString("base64url"),resource:new URL(resource)};
 let location;
 try{
   await e.provider.authorize(client,p,{redirect:(_status,url)=>{location=url;}});
   const code=new URL(location).searchParams.get("code");assert.ok(code);
   offset=121000;await e.sweep();assert.equal(abandoned,1);
   await assert.rejects(e.provider.challengeForAuthorizationCode(client,code));
 }finally{await e.close();}
 assert.equal(abandoned,1);
});
test("deadline cancels pending native factory and late context is disposed without grant",{timeout:10000},async()=>{
 let release,created=0,disposed=0,signal;
 const g=await openRemoteGateway({resource,redirects:[redirect],approve:async()=>true,
   approvalTimeoutMs:100,cleanupTimeoutMs:25,
   prepareNativeBinding:async req=>{
     created++;signal=req.signal;
     await new Promise(r=>{release=r;});
     return {proof:{status:async()=>({authenticated:true,current_user_read:true}),compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
       dispose:async()=>{disposed++;}};
   }});
 const base=new URL(g.url).origin;
 try{
   const r=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
   const c=await r.json();
   const p={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource};
   const auth=async()=>new URL((await fetch(base+"/authorize?"+new URLSearchParams(p),{redirect:"manual"})).headers.get("location"));
   const denied=await auth();assert.equal(denied.searchParams.get("error"),"access_denied");assert.equal(created,1);assert.equal(signal.aborted,true);
   // Unsettled context still occupies capacity, no replacement is created.
   assert.equal((await auth()).searchParams.get("error"),"access_denied");assert.equal(created,1);
   release();await new Promise(r=>setImmediate(r));assert.equal(disposed,1);
 }finally{release?.();await g.close();}
});


test("native pre-grant readiness waits for user proof; timeout and cleanup failure do not issue grant",{timeout:10000},async()=>{
 let mode="ready",reads=0,created=0,disposed=0;
 const g=await openRemoteGateway({resource,redirects:[redirect],approve:async()=>true,approvalTimeoutMs:500,nativeLoginWaitMs:100,nativeLoginPollMs:1,
   prepareNativeBinding:async()=>{created++;let polls=0;const selected=mode;return {proof:{status:async()=>{reads++;return selected==="ready"&&++polls>=3?{authenticated:true,current_user_read:true}:{authenticated:false};}},dispose:async()=>{disposed++;if(selected==="cleanup-failure")throw Error("fixture cleanup failure");}};}});
 const base=new URL(g.url).origin;
 try{
  const reg=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
  const c=await reg.json(),verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
  const p={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
  const auth=async()=>new URL((await fetch(base+"/authorize?"+new URLSearchParams(p),{redirect:"manual"})).headers.get("location"));
  const post=(path,args)=>fetch(base+path,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams(args)});
  const granted=await auth();assert.ok(granted.searchParams.get("code"));assert.equal(reads,3);
  const tr=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,code:granted.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource});assert.equal(tr.status,200);const token=await tr.json();assert.equal(reads,4);
  await post("/revoke",{client_id:c.client_id,token:token.refresh_token});assert.equal(disposed,1);
  mode="cleanup-failure";const denied=await auth();assert.equal(denied.searchParams.get("error"),"access_denied");assert.equal(denied.searchParams.has("code"),false);assert.equal(disposed,2);
  assert.equal((await auth()).searchParams.get("error"),"access_denied");assert.equal(created,2);
 }finally{await g.close();}
});


test("native factory reports failed partial cleanup and capacity is quarantined",{timeout:5000},async()=>{
 let calls=0;
 const g=await openRemoteGateway({resource,redirects:[redirect],maxSessions:1,approve:async()=>true,
   prepareNativeBinding:async()=>{calls++;const e=Error("fixture incomplete cleanup");e.code="NATIVE_CLEANUP_INCOMPLETE";throw e;}});
 const base=new URL(g.url).origin;
 try{
  const r=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
  const c=await r.json();const args={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource};
  for(let i=0;i<2;i++){const response=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual"});assert.equal(new URL(response.headers.get("location")).searchParams.get("error"),"access_denied");await response.body?.cancel();}
  assert.equal(calls,1);
 }finally{await g.close();}
});

test("disconnected authorization browser cancels native readiness and cleans up late binding",{timeout:8000},async()=>{
 let release,started,signal,disposed=0,created=0;
 const ready=new Promise(r=>started=r);
 const g=await openRemoteGateway({resource,redirects:[redirect],maxSessions:1,
   approvalTimeoutMs:60000,cleanupTimeoutMs:25,approve:async()=>true,
   prepareNativeBinding:async req=>{
     created++;signal=req.signal;
     if(created===1){started();await new Promise(r=>release=r);}
     return {proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{disposed++;}};
   }});
 const base=new URL(g.url).origin,stop=new AbortController();
 try{
   const reg=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
   const c=await reg.json();
   const args={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource};
   const auth=options=>fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual",...options});
   const disconnected=assert.rejects(auth({signal:stop.signal}));
   await ready;stop.abort();await disconnected;
   for(let i=0;i<100&&!signal.aborted;i++)await new Promise(r=>setTimeout(r,10));
   assert.equal(signal.aborted,true,"disconnect must abort the trusted login request before its deadline");
   const unavailable=await auth();assert.equal(new URL(unavailable.headers.get("location")).searchParams.has("code"),false);
   assert.equal(created,1);
   release();
   for(let i=0;i<100&&!disposed;i++)await new Promise(r=>setTimeout(r,10));
   assert.equal(disposed,1);
   const fresh=await auth();
   assert.ok(new URL(fresh.headers.get("location")).searchParams.get("code"));
   assert.equal(created,2);
 }finally{stop.abort();release?.();await g.close();}
 assert.equal(disposed,2);
});
