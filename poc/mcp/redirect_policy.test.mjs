import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {createRedirectPolicy} from "./redirect_policy.mjs";
import {openRemoteGateway} from "./remote_gateway.mjs";

test("loopback is opt-in, host and path are fixed, HTTPS stays exact",()=>{
 const exact="https://client.invalid/callback";
 const disabled=createRedirectPolicy([exact]);
 assert.equal(disabled.callbackAllowed("http://127.0.0.1:6000/callback"),false);
 const p=createRedirectPolicy([exact,"http://127.0.0.1/callback","http://[::1]/callback","http://localhost/callback"]);
 for(const host of ["127.0.0.1","[::1]","localhost"]){
  const r="http://"+host+"/callback";
  assert.equal(p.callbackAllowed(r),true);
  assert.equal(p.registeredCallbackAllowed([r],"http://"+host+":53219/callback"),true);
  assert.equal(p.registeredCallbackAllowed(["http://"+host+":6000/callback"],"http://"+host+":53219/callback"),true);
 }
 for(const url of ["http://127.0.0.1:0/callback","http://127.0.0.1:6000/other","http://127.0.0.1:6000/callback?x=1","http://127.0.0.1:6000/callback#x","http://127.0.0.1:6000/callback?","http://127.0.0.1:6000/callback#","http://user@127.0.0.1:6000/callback","http://127.0.0.2:6000/callback","http://2130706433:6000/callback","http://localhost.attacker.invalid/callback","https://client.invalid:6000/callback"]){
  assert.equal(p.callbackAllowed(url),false,url);
 }
 assert.equal(p.registeredCallbackAllowed(["http://localhost/callback"],"http://127.0.0.1:6000/callback"),false);
 assert.throws(()=>createRedirectPolicy(["http://other.invalid/callback"]));
 assert.throws(()=>createRedirectPolicy(["http://127.0.0.1:6000/callback"]));
});
test("actual SDK and browser consent accept variable loopback port but bind code exchange to actual callback",{timeout:15000},async()=>{
 const resource="https://fixture.invalid/mcp",origin=new URL(resource).origin;
 const registered="http://localhost/callback",redirect="http://localhost:54321/callback";
 let active=false,allocations=0,disposed=0;
 const g=await openRemoteGateway({resource,redirects:[registered],browserConsent:true,approve:async()=>true,
   prepareNativeBinding:async()=>{allocations++;return {proof:{status:async()=>({authenticated:active,current_user_read:active})},dispose:async()=>{disposed++;}};}});
 const base=new URL(g.url).origin;
 const post=(path,body,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",headers:{Origin:origin,"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},body:json?JSON.stringify(body):new URLSearchParams(body)});
 try{
  const registration=await post("/register",{redirect_uris:[registered],token_endpoint_auth_method:"none"},true);
  assert.equal(registration.status,201);const c=await registration.json();
  const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
  const args={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:"fixture"};
  const page=async(extra={})=>fetch(base+"/authorize?"+new URLSearchParams({...args,...extra}),{redirect:"manual"});
  const wrong=await page({redirect_uri:"http://127.0.0.1:54321/callback"});assert.equal(wrong.status,400);await wrong.body.cancel();
  async function approve(){
   const html=await page();assert.equal(html.status,200);
   const nonce=(await html.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
   const response=await post("/authorize",{request:nonce,decision:"approve"});assert.equal(response.status,302);
   const location=new URL(response.headers.get("location"));await response.body.cancel();
   assert.equal(location.origin+location.pathname,redirect);assert.equal(location.searchParams.get("state"),"fixture");return location;
  }
  const denied=await approve();assert.equal(denied.searchParams.get("error"),"access_denied");assert.equal(denied.searchParams.has("code"),false);
  active=true;
  const accepted=await approve();assert.ok(accepted.searchParams.get("code"));
  const exchange={grant_type:"authorization_code",client_id:c.client_id,code:accepted.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource};
  const wrongPort=await post("/token",{...exchange,redirect_uri:"http://localhost:54322/callback"});assert.equal(wrongPort.status,400);await wrongPort.body.cancel();
  const token=await post("/token",exchange);assert.equal(token.status,200);const t=await token.json();
  const revoke=await post("/revoke",{client_id:c.client_id,token:t.refresh_token});assert.equal(revoke.status,200);await revoke.body.cancel();
  assert.equal(allocations,2);assert.equal(disposed,2);
 }finally{await g.close();}
});
