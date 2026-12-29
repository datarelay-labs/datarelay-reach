import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {openRemoteGateway} from "./remote_gateway.mjs";

const ID="https://chatgpt.com/oauth/client.json";
const REDIRECT="https://chatgpt.com/connector/oauth/abc123";
const document=(over={})=>({client_id:ID,redirect_uris:[REDIRECT,"https://chatgpt.com/connector_platform_oauth_redirect"],token_endpoint_auth_method:"none",
 grant_types:["authorization_code","refresh_token"],response_types:["code"],...over});

test("a CIMD client completes the real OAuth flow and the server advertises CIMD support",{timeout:15000},async()=>{
 const resource="https://fixture.invalid/mcp",origin=new URL(resource).origin;
 const fetched=[];
 const g=await openRemoteGateway({resource,browserConsent:true,approve:async()=>true,maxSessions:4,
  clientMetadata:{lookup:async()=>["104.18.1.1"],request:async args=>{fetched.push(args);return {status:200,headers:{"content-type":"application/json"},body:Buffer.from(JSON.stringify(document()))};}},
  prepareNativeBinding:async()=>({proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{}})});
 const base=new URL(g.url).origin;
 const post=(path,body)=>fetch(base+path,{method:"POST",redirect:"manual",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams(body)});
 try{
  const metadata=await (await fetch(base+"/.well-known/oauth-authorization-server")).json();
  assert.equal(metadata.client_id_metadata_document_supported,true);
  assert.ok(metadata.registration_endpoint,"dynamic registration remains available");
  const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
  const args={client_id:ID,redirect_uri:REDIRECT,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:"s1"};
  const page=(extra={})=>fetch(base+"/authorize?"+new URLSearchParams({...args,...extra}),{redirect:"manual"});
  for(const extra of [{redirect_uri:"https://chatgpt.com/connector/oauth/other/evil"},{redirect_uri:"https://evil.invalid/callback"},
   {client_id:"https://chatgpt.com/oauth/missing/../client.json"},{code_challenge_method:"plain"},{resource:"https://other.invalid/mcp"}]){
   const response=await page(extra);assert.equal(response.status,400,JSON.stringify(extra));await response.body.cancel();
  }
  const html=await page();assert.equal(html.status,200);
  const nonce=(await html.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  const approved=await post("/authorize",{request:nonce,decision:"approve"});assert.equal(approved.status,302);
  const location=new URL(approved.headers.get("location"));await approved.body.cancel();
  assert.equal(location.origin+location.pathname,REDIRECT);assert.equal(location.searchParams.get("state"),"s1");
  const code=location.searchParams.get("code");assert.ok(code);
  const exchange={grant_type:"authorization_code",client_id:ID,code,code_verifier:verifier,redirect_uri:REDIRECT,resource};
  const wrongClient=await post("/token",{...exchange,client_id:"https://claude.ai/oauth/client.json"});assert.equal(wrongClient.status>=400,true);await wrongClient.body.cancel();
  const token=await post("/token",exchange);assert.equal(token.status,200);
  const tokens=await token.json();assert.ok(tokens.access_token&&tokens.refresh_token);
  const refreshed=await post("/token",{grant_type:"refresh_token",client_id:ID,refresh_token:tokens.refresh_token,resource});assert.equal(refreshed.status,200);await refreshed.body.cancel();
  assert.ok(fetched.length>=1);
  assert.equal(fetched.every(call=>call.address==="104.18.1.1"&&(call.hostname==="chatgpt.com"?call.path==="/oauth/client.json":call.hostname==="claude.ai")),true);
 }finally{await g.close();}
});

test("a metadata document that names a callback outside the trusted policy is not a client",{timeout:15000},async()=>{
 const resource="https://fixture.invalid/mcp";
 const g=await openRemoteGateway({resource,browserConsent:true,approve:async()=>true,maxSessions:2,
  clientMetadata:{lookup:async()=>["104.18.1.1"],request:async()=>({status:200,headers:{"content-type":"application/json"},body:Buffer.from(JSON.stringify(document({redirect_uris:["https://evil.invalid/callback"]})))})},
  prepareNativeBinding:async()=>({proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{}})});
 try{
  const q=new URLSearchParams({client_id:ID,redirect_uri:"https://evil.invalid/callback",response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource});
  const response=await fetch(new URL(g.url).origin+"/authorize?"+q,{redirect:"manual"});assert.equal(response.status,400);await response.body.cancel();
 }finally{await g.close();}
});
