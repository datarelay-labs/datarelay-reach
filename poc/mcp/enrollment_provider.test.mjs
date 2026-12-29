import {errorContract} from "./error_contract.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import express from "express";
import {mcpAuthRouter} from "@modelcontextprotocol/sdk/server/auth/router.js";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
import {openPrivateHttp} from "./private_http.mjs";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
const issuer="https://fixture.invalid/",resource=issuer+"mcp",callback="https://client.invalid/callback";
test("SDK OAuth enrollment requires operator approval and enforces PKCE, binding, refresh and revoke",{timeout:15000},async()=>{
 let allow=false,approvals=0,revoked=[],offset=0,http,client,disposed=0;
 const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async()=>{approvals++;return allow;},onRevoke:async id=>{revoked.push(id);await http?.revokeOwner(id);},clock:()=>Date.now()+offset});
 const app=express();app.disable("x-powered-by");
 app.use(mcpAuthRouter({provider:e.provider,issuerUrl:new URL(issuer),resourceServerUrl:new URL(resource),scopesSupported:["mcp:tools"]}));
 const server=await new Promise(resolve=>{const s=app.listen(0,"127.0.0.1",()=>resolve(s));});
 const base="http://127.0.0.1:"+server.address().port;
 async function post(path,params,json=false){
   return fetch(base+path,{method:"POST",redirect:"manual",headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
     body:json?JSON.stringify(params):new URLSearchParams(params)});
 }
 try{
   const meta=await fetch(base+"/.well-known/oauth-protected-resource/mcp");assert.equal((await meta.json()).resource,resource);
   const bad=await post("/register",{redirect_uris:["https://other.invalid/cb"],token_endpoint_auth_method:"none"},true);
   assert.equal(bad.status,400);
   const good=await post("/register",{redirect_uris:[callback],token_endpoint_auth_method:"none"},true);
   assert.equal(good.status,201);const c=await good.json();
   const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const params={client_id:c.client_id,redirect_uri:callback,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:"fixture",scope:"mcp:tools"};
   async function auth(extra={}){return fetch(base+"/authorize?"+new URLSearchParams({...params,...extra}),{redirect:"manual"});}
   const denied=await auth();assert.equal(new URL(denied.headers.get("location")).searchParams.get("error"),"access_denied");
   allow=true;
   const wrong=await auth({resource:"https://other.invalid/mcp"});assert.equal(new URL(wrong.headers.get("location")).searchParams.get("error"),"invalid_request");
   const accepted=await auth();assert.equal(accepted.status,302);
   const loc=new URL(accepted.headers.get("location"));assert.equal(loc.searchParams.get("state"),"fixture");
   const code=loc.searchParams.get("code");assert.ok(code);
   assert.equal(approvals,2);
   const exchange={grant_type:"authorization_code",client_id:c.client_id,code,code_verifier:verifier,redirect_uri:callback,resource};
   assert.equal((await post("/token",{...exchange,code_verifier:randomBytes(32).toString("base64url")})).status,400);
   assert.equal((await post("/token",{...exchange,resource:"https://other.invalid/mcp"})).status,400);
   const tr=await post("/token",exchange);assert.equal(tr.status,200);const t=await tr.json();
   const owner=await e.authorizeToken(t.access_token);assert.ok(owner);
   assert.equal((await post("/token",exchange)).status,400);
   const refresh={grant_type:"refresh_token",client_id:c.client_id,refresh_token:t.refresh_token,resource};
   const rotated=await post("/token",refresh);assert.equal(rotated.status,200);const next=await rotated.json();
   // A request already in flight on the previous token may finish within a short grace.
   assert.equal(await e.authorizeToken(t.access_token),owner);
   assert.equal(await e.authorizeToken(next.access_token),owner);
   offset=31000;assert.equal(await e.authorizeToken(t.access_token),null);
   assert.equal(await e.authorizeToken(next.access_token),owner);
   offset=601000;assert.equal(await e.authorizeToken(next.access_token),null);
   const refreshed=await post("/token",{...refresh,refresh_token:next.refresh_token});assert.equal(refreshed.status,200);const last=await refreshed.json();
   assert.equal(await e.authorizeToken(last.access_token),owner);
   http=await openPrivateHttp({authorize:e.authorizeToken,resourceMetadataUrl:issuer+".well-known/oauth-protected-resource/mcp",createBinding:async id=>{
     assert.equal(id,owner);
     return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>{throw Error("Anonymous");}},
       dispose:async()=>{disposed++;}};
   }});
   const anon=await fetch(http.url);assert.equal(anon.status,401);
   assert.equal(anon.headers.get("www-authenticate"),'Bearer resource_metadata="'+issuer+'.well-known/oauth-protected-resource/mcp", scope="mcp:tools"');await anon.body.cancel();
   client=new Client({name:"oauth-fixture",version:"1.0.0"});
   const transport=new StreamableHTTPClientTransport(new URL(http.url),{requestInit:{headers:{Authorization:"Bearer "+last.access_token}}});
   await client.connect(transport);
   assert.equal((await client.listTools()).tools.length,4);
   const r=await client.callTool({name:"execute_operation",arguments:{operation_id:"user.current",parameters:{}}});
   assert.deepEqual(JSON.parse(r.content[0].text),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
   assert.equal((await post("/token",refresh)).status,400); // reuse of old refresh revokes family
   assert.equal(await e.authorizeToken(last.access_token),null);assert.deepEqual(revoked,[owner]);assert.equal(disposed,1);
   assert.equal((await post("/revoke",{client_id:c.client_id,token:last.refresh_token})).status,200);
   // Fresh enrollment is independent and explicitly revocable.
   const again=await auth(),code2=new URL(again.headers.get("location")).searchParams.get("code");
   const freshResponse=await post("/token",{...exchange,code:code2});assert.equal(freshResponse.status,200);
   const fresh=await freshResponse.json(),owner2=await e.authorizeToken(fresh.access_token);assert.notEqual(owner2,owner);
   assert.equal((await post("/revoke",{client_id:c.client_id,token:fresh.refresh_token})).status,200);
   assert.equal(await e.authorizeToken(fresh.access_token),null);assert.deepEqual(revoked,[owner,owner2]);
   const final=await auth(),code3=new URL(final.headers.get("location")).searchParams.get("code");
   const finalResponse=await post("/token",{...exchange,code:code3});assert.equal(finalResponse.status,200);
   const lastGrant=await finalResponse.json(),owner3=await e.authorizeToken(lastGrant.access_token);
   offset+=25*3600*1000;await e.sweep();
   assert.equal(await e.authorizeToken(lastGrant.access_token),null);assert.deepEqual(revoked,[owner,owner2,owner3]);
 }finally{await client?.close().catch(()=>{});await e.close();await http?.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
});


test("revoking a consumed code during native grant verification cancels exchange once",{timeout:5000},async()=>{
 for(const mode of ["revoke","invalidate","close"]){
  let owner,location,release,started,abandoned=0,signal;
  const ready=new Promise(r=>started=r);
  const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async req=>{owner=req.connection_id;return true;},maxGrants:1,
   validateGrant:async(_owner,s)=>{assert.equal(_owner,owner);signal=s;started();return new Promise(r=>release=r);},onAbandon:async id=>{assert.equal(id,owner);abandoned++;}});
  const c={client_id:"fixture",redirect_uris:[callback]},p={redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:new URL(resource)};
  try{await e.provider.authorize(c,p,{redirect:(_status,url)=>location=url});const code=new URL(location).searchParams.get("code");
   const exchanging=e.provider.exchangeAuthorizationCode(c,code,"fixture",callback,new URL(resource));const denied=assert.rejects(exchanging);await ready;
   if(mode==="revoke")await e.revokeConnection(owner);else if(mode==="invalidate")e.invalidateConnection(owner);else await e.close();
   await denied;assert.equal(signal.aborted,true);assert.equal(abandoned,1);release(true);await new Promise(r=>setImmediate(r));assert.equal(abandoned,1);
   await assert.rejects(e.provider.exchangeAuthorizationCode(c,code,"fixture",callback,new URL(resource)));
  }finally{release?.(false);await e.close();}
 }
});

test("refresh requires current native proof and cannot resurrect a revoked grant",{timeout:10000},async()=>{
 for(const mode of ["valid","expired","timeout","joined","revoke","invalidate","close"]){
  let owner,location,phase="initial",release,started,signal,revoked=0;
  const ready=new Promise(r=>started=r);
  const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async req=>{owner=req.connection_id;return true;},maxGrants:1,validationTimeoutMs:100,
   validateGrant:async(id,s)=>{assert.equal(id,owner);if(phase==="initial")return true;signal=s;started();
     if(mode==="valid")return true;
     if(mode==="expired")return false;
     return new Promise(r=>release=r);
   },onRevoke:async id=>{assert.equal(id,owner);revoked++;}});
  const c={client_id:"fixture",redirect_uris:[callback]},p={redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:new URL(resource)};
  try{
   await e.provider.authorize(c,p,{redirect:(_status,url)=>location=url});
   const code=new URL(location).searchParams.get("code");
   const token=await e.provider.exchangeAuthorizationCode(c,code,"fixture",callback,new URL(resource));
   phase="refresh";
   const rotate=()=>e.provider.exchangeRefreshToken(c,token.refresh_token,undefined,new URL(resource));
   if(mode==="valid"){
    const next=await rotate();assert.ok(next.access_token);assert.equal(await e.authorizeToken(next.access_token),owner);assert.equal(await e.authorizeToken(token.access_token),owner);continue;
   }
   const rejected=assert.rejects(rotate());
   await ready;
   // The same refresh token asked for again while its proof is pending joins that refresh instead of racing it.
   const joined=mode==="joined"?assert.rejects(rotate()):null;
   if(mode==="revoke"||mode==="joined")await e.revokeConnection(owner);
   if(mode==="invalidate")e.invalidateConnection(owner);
   if(mode==="close")await e.close();
   await rejected;await joined;
   assert.equal(signal.aborted,true,mode);
   assert.equal(revoked,1,mode);
   release?.(true);
   await new Promise(r=>setImmediate(r));
   assert.equal(await e.authorizeToken(token.access_token),null);
   await assert.rejects(rotate());
   assert.equal(revoked,1);
  }finally{release?.(false);await e.close();}
 }
});

test("dynamic registration recovers idle capacity without evicting active authorization",{timeout:10000},async()=>{
 let offset=0,owner,location;
 const e=createEnrollmentProvider({resource,allowedRedirects:[callback],clock:()=>offset,approve:async req=>{owner=req.connection_id;return true;}});
 const store=e.provider.clientsStore;
 const register=id=>store.registerClient({client_id:id,redirect_uris:[callback],token_endpoint_auth_method:"none"});
 try{
  for(let i=0;i<32;i++)register("client-"+i);
  assert.throws(()=>register("overflow"));
  offset=3599000;
  const active=store.getClient("client-0");
  await e.provider.authorize(active,{redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:new URL(resource)},{redirect:(_status,url)=>location=url});
  const code=new URL(location).searchParams.get("code");
  offset=3601000;
  await e.sweep();
  assert.equal(store.getClient("client-1"),undefined);
  assert.equal(store.getClient("client-0").client_id,"client-0");
  assert.equal(register("replacement").client_id,"replacement");
  const tokens=await e.provider.exchangeAuthorizationCode(active,code,"fixture",callback,new URL(resource));
  assert.equal(await e.authorizeToken(tokens.access_token),owner);
  assert.throws(()=>register("client-0"));
  offset=7199000;await e.sweep();
  assert.equal(store.getClient("client-0").client_id,"client-0");
  await e.revokeConnection(owner);
  offset+=3601000;await e.sweep();
  assert.equal(store.getClient("client-0"),undefined);
 }finally{await e.close();}
});

test("approval may span a human login with MFA (up to 5 minutes) while validation stays bounded",()=>{
 const base={resource,allowedRedirects:[callback],approve:async()=>true};
 assert.doesNotThrow(()=>createEnrollmentProvider({...base,approvalTimeoutMs:300000}));
 for(const patch of [{approvalTimeoutMs:300001},{approvalTimeoutMs:0},{validationTimeoutMs:120001}])
   assert.throws(()=>createEnrollmentProvider({...base,...patch}));
});
