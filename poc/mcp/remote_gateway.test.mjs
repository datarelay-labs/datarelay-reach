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
   assert.ok(diagnostics.every(e=>Object.keys(e).every(k=>["path","method","status","reason"].includes(k))));
   assert.ok(!JSON.stringify(diagnostics).includes(t.access_token));
   client=new Client({name:"test",version:"1"});
   const transport=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+t.access_token}}});
   await client.connect(transport);assert.equal(created,1);
   assert.equal(JSON.parse((await client.callTool({name:"auth_status",arguments:{}})).content[0].text).authenticated,false);
   await transport.terminateSession();await client.close();client=null;
   assert.equal(disposed,0);
   client=new Client({name:"test-reconnect",version:"1"});
   const reconnect=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+t.access_token}}});
   await client.connect(reconnect);assert.equal(created,1);
   assert.equal(JSON.parse((await client.callTool({name:"auth_status",arguments:{}})).content[0].text).authenticated,false);
   await post("/revoke",{client_id:c.client_id,token:t.refresh_token});assert.equal(disposed,1);
   const again=await fetch(g.url,{headers:{Authorization:"Bearer "+t.access_token}});assert.equal(again.status,401);await again.body.cancel();
 }finally{await client?.close().catch(()=>{});await g.close();}
 assert.equal(disposed,1);
});
