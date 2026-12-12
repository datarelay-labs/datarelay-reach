import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {openRemoteGateway} from "./remote_gateway.mjs";
test("one private HTTP service exposes OAuth and MCP, and native binding is allocated only after approval",{timeout:15000},async()=>{
 const resource="https://fixture.invalid/mcp",redirect="https://client.invalid/callback";
 let approved=false,created=0,disposed=0,client;const diagnostics=[];
 const g=await openRemoteGateway({resource,redirects:[redirect,"https://chatgpt.com/connector_platform_oauth_redirect"],approve:async()=>approved,onDiagnostic:e=>diagnostics.push(e),
   createNativeBinding:async(_id,_revoke)=>{created++;return {
     proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>{throw Error("not authenticated");}},
     dispose:async()=>{disposed++;}};}});
 const base=new URL(g.url).origin;
 async function post(path,params,json=false){
   return fetch(base+path,{method:"POST",redirect:"manual",headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
     body:json?JSON.stringify(params):new URLSearchParams(params)});
 }
 try{
   const metadata=await fetch(base+"/.well-known/oauth-protected-resource/mcp"),prm=await metadata.json();assert.equal(prm.resource,resource);
   const discovery=await fetch(base+"/.well-known/oauth-authorization-server"),as=await discovery.json();
   assert.equal(as.authorization_response_iss_parameter_supported,true);
   assert.equal(as.issuer,"https://fixture.invalid");assert.equal(as.issuer,prm.authorization_servers[0]);
   const root=await fetch(base+"/.well-known/oauth-protected-resource");assert.deepEqual(await root.json(),prm);
   const dynamic=await post("/register",{redirect_uris:["https://chatgpt.com/connector/oauth/test_123"],token_endpoint_auth_method:"none"},true);assert.equal(dynamic.status,201);const dynamicClient=await dynamic.json();
   const malicious=await post("/register",{redirect_uris:["https://chatgpt.com/connector/oauth/test/other"],token_endpoint_auth_method:"none"},true);assert.equal(malicious.status,400);assert.deepEqual(as.token_endpoint_auth_methods_supported,["none"]);
   const anon=await fetch(g.url);assert.equal(anon.status,401);assert.match(anon.headers.get("www-authenticate"),/scope="mcp:tools"/);await anon.body.cancel();assert.equal(created,0);
   const reg=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},true);assert.equal(reg.status,201);const c=await reg.json();
   const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const params={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
   const dynamicDenied=await fetch(base+"/authorize?"+new URLSearchParams({...params,client_id:dynamicClient.client_id,redirect_uri:"https://chatgpt.com/connector/oauth/test_123"}),{redirect:"manual"});
   assert.equal(dynamicDenied.status,302);
   const dynamicLocation=new URL(dynamicDenied.headers.get("location"));
   assert.equal(dynamicLocation.origin+dynamicLocation.pathname,"https://chatgpt.com/connector/oauth/test_123");
   assert.equal(dynamicLocation.searchParams.get("error"),"access_denied");
   assert.equal(dynamicLocation.searchParams.get("iss"),as.issuer);
   const auth=()=>fetch(base+"/authorize?"+new URLSearchParams(params),{redirect:"manual"});
   const denied=await auth();assert.equal(new URL(denied.headers.get("location")).searchParams.get("error"),"access_denied");assert.equal(new URL(denied.headers.get("location")).searchParams.get("iss"),as.issuer);assert.equal(created,0);
   const bad=await fetch(base+"/authorize?"+new URLSearchParams({...params,code_challenge_method:"plain"}),{redirect:"manual"});
   assert.equal(new URL(bad.headers.get("location")).searchParams.get("iss"),as.issuer);
   assert.equal(new URL(bad.headers.get("location")).searchParams.get("error"),"invalid_request");
   approved=true;
   const a=await auth(),loc=new URL(a.headers.get("location")),code=loc.searchParams.get("code");assert.equal(loc.searchParams.get("iss"),as.issuer);
   const tr=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,code,code_verifier:verifier,redirect_uri:redirect,resource});
   assert.equal(tr.status,200);const t=await tr.json();
   assert.equal(created,0);
   assert.ok(diagnostics.some(e=>e.path==="/register"&&e.status===201));
   assert.ok(diagnostics.some(e=>e.status===401&&e.reason==="missing_or_invalid_bearer"));
   assert.ok(diagnostics.every(e=>Object.keys(e).every(k=>["path","method","status","reason","ms"].includes(k))));
   assert.ok(diagnostics.every(e=>e.ms===undefined||Number.isSafeInteger(e.ms)&&e.ms>=0),"the HTTP exchange time is a bounded integer");
   assert.ok(!JSON.stringify(diagnostics).includes(t.access_token));
   client=new Client({name:"test",version:"1"});
   const transport=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+t.access_token}}});
   await client.connect(transport);assert.equal(created,1);
   assert.equal(JSON.parse((await client.callTool({name:"auth_status",arguments:{}})).content[0].text).authenticated,false);
   await transport.terminateSession();await client.close();client=null;
   assert.equal(disposed,0);
   assert.equal(g.audit().length,1);
   client=new Client({name:"test-reconnect",version:"1"});
   const reconnect=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+t.access_token}}});
   await client.connect(reconnect);assert.equal(created,1);
   assert.equal(JSON.parse((await client.callTool({name:"auth_status",arguments:{}})).content[0].text).authenticated,false);
   const audit=g.audit();assert.equal(audit.length,2);
   assert.equal(audit[0].connection_id,audit[1].connection_id);
   assert.notEqual(audit[0].request_id,audit[1].request_id);
   assert.ok(audit.every(e=>e.tool==="auth_status"&&e.status==="OK"));
   assert.ok(!JSON.stringify(audit).includes(t.access_token));
   assert.ok(!JSON.stringify(audit).includes(t.refresh_token));
   await post("/revoke",{client_id:c.client_id,token:t.refresh_token});assert.equal(disposed,1);
   const again=await fetch(g.url,{headers:{Authorization:"Bearer "+t.access_token}});assert.equal(again.status,401);await again.body.cancel();
 }finally{await client?.close().catch(()=>{});await g.close();}
 assert.equal(disposed,1);
});
test("OAuth connection terminal state survives MCP transport reconnect after expiry, timeout or logout",{timeout:15000},async()=>{
 for(const cause of ["expiry","expiry-before-first-call","timeout","logout"]){
   let active=true,hang=false,release,created=0,disposed=0,reads=0,logoutCalls=0,client;
   const resource="https://fixture.invalid/mcp",redirect="https://client.invalid/callback";
   const g=await openRemoteGateway({resource,redirects:[redirect],approve:async()=>true,readTimeoutMs:30,
     prepareNativeBinding:async()=>{created++;return {
       proof:{status:async()=>hang?new Promise(r=>{release=r;}):{authenticated:active,current_user_read:active},
         compareVisibleIdentifier:async()=>{reads++;return {authenticated:active,current_user_read:active};}},
       logoutCurrent:async()=>{logoutCalls++;return {native_logout_verified:false,post_logout_read_denied:false};},
       dispose:async()=>{disposed++;}};}});
   const base=new URL(g.url).origin;
   const post=(path,p,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",
     headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
     body:json?JSON.stringify(p):new URLSearchParams(p)});
   try{
     const reg=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},true);assert.equal(reg.status,201);const c=await reg.json();
     const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
     const p={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
     const a=await fetch(base+"/authorize?"+new URLSearchParams(p),{redirect:"manual"}),code=new URL(a.headers.get("location")).searchParams.get("code");
     const tr=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,code,code_verifier:verifier,redirect_uri:redirect,resource});assert.equal(tr.status,200);const t=await tr.json();
     client=new Client({name:"terminal-fixture",version:"1"});
     const transport=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+t.access_token}}});
     await client.connect(transport);
     const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
     if(cause==="expiry-before-first-call"){active=false;assert.equal((await call("auth_status")).authenticated,false);}
     else assert.equal((await call("auth_status")).authenticated,true);
     if(cause==="expiry"){active=false;assert.equal((await call("auth_status")).authenticated,false);}
     if(cause==="timeout"){hang=true;assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).status,"UPSTREAM_TIMEOUT");release({authenticated:true,current_user_read:true});}
     if(cause==="logout"){assert.equal((await call("logout")).status,"OUTCOME_UNKNOWN");assert.equal(logoutCalls,1);}
     active=true;hang=false;
     await client.close();client=null;
     const rejected=await fetch(g.url,{method:"POST",headers:{Authorization:"Bearer "+t.access_token,"Content-Type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"reconnect",version:"1"}}})});
     assert.equal(rejected.status,401);await rejected.body.cancel();
     const refreshed=await post("/token",{grant_type:"refresh_token",client_id:c.client_id,refresh_token:t.refresh_token,resource});
     assert.equal(refreshed.status,400);await refreshed.body.cancel();
     assert.equal(created,1);assert.equal(reads,0);assert.equal(disposed,1);
     await post("/revoke",{client_id:c.client_id,token:t.refresh_token});assert.equal(disposed,1);
   }finally{release?.({authenticated:true});await client?.close().catch(()=>{});await g.close();}
 }
});
