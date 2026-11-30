import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {openRemoteGateway} from "./remote_gateway.mjs";
const resource="https://fixture.invalid/mcp",origin=new URL(resource).origin,redirect="https://client.invalid/callback";
test("browser consent has no terminal code or credentials; native authorization remains mandatory",{timeout:15000},async()=>{
 let approvals=0,allocations=0,disposed=0,allow=false,authenticated=false;
 const g=await openRemoteGateway({resource,redirects:[redirect],browserConsent:true,approve:async()=>{approvals++;return allow;},prepareNativeBinding:async()=>{allocations++;return {proof:{status:async()=>({authenticated,current_user_read:authenticated})},dispose:async()=>{disposed++;}};}});
 const base=new URL(g.url).origin;
 const post=(path,p,from=origin,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded",Origin:from},body:json?JSON.stringify(p):new URLSearchParams(p)});
 try{
  const reg=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},origin,true);assert.equal(reg.status,201);const c=await reg.json();
  const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
  const args={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:"fixture-state"};
  const page=async()=>{const r=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual"});assert.equal(r.status,200);assert.equal(r.headers.get("cache-control"),"no-store");assert.match(r.headers.get("content-security-policy"),/frame-ancestors 'none'/);const html=await r.text();assert.match(html,/Approve MCP connection/);assert.doesNotMatch(html,/type="password"|enrollment_code|fixture-state|code_challenge/);return html.match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];};
  const submit=(request,decision="approve",from=origin)=>post("/authorize",{request,decision},from);
  const denied=async r=>{assert.equal(r.status,302);const url=new URL(r.headers.get("location"));assert.equal(url.searchParams.get("error"),"access_denied");assert.equal(url.searchParams.has("code"),false);assert.equal(url.searchParams.get("state"),args.state);await r.body.cancel();};
  const bad=await fetch(base+"/authorize?"+new URLSearchParams({...args,redirect_uri:"https://other.invalid/callback"}));assert.equal(bad.status,400);await bad.body.cancel();
  assert.equal(allocations,0);const n=await page();assert.equal(approvals,0);
  const foreign=await submit(n,"approve",new URL(redirect).origin);assert.equal(foreign.status,403);await foreign.body.cancel();
  const forged=await post("/authorize",{request:n,decision:"approve",redirect_uri:"https://other.invalid/"});assert.ok(forged.status>=400);await forged.body.cancel();
  await denied(await submit(n,"deny"));assert.equal(approvals,0);assert.equal(allocations,0);
  const replay=await submit(n);assert.equal(replay.status,403);await replay.body.cancel();
  await denied(await submit(await page()));assert.equal(approvals,1);assert.equal(allocations,0);
  allow=true;await denied(await submit(await page()));assert.equal(allocations,1);assert.equal(disposed,1);
  authenticated=true;const granted=await submit(await page());assert.equal(granted.status,302);const loc=new URL(granted.headers.get("location"));assert.ok(loc.searchParams.get("code"));assert.equal(loc.searchParams.get("state"),args.state);await granted.body.cancel();
  const t=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,code:loc.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource});assert.equal(t.status,200);const token=await t.json();
  await post("/revoke",{client_id:c.client_id,token:token.refresh_token});assert.equal(disposed,2);
 }finally{await g.close();}
});


test("approval requests expire and capacity is bounded",{timeout:10000},async()=>{
 const {createBrowserConsent}=await import("./browser_consent.mjs");const {default:express}=await import("express");
 let now=0;const consent=createBrowserConsent({resource,lookupClient:id=>id==="fixture"?{redirect_uris:[redirect]}:null,callbackAllowed:r=>r===redirect,clock:()=>now,ttlMs:1000,capacity:1});
 const app=express();app.use("/authorize",consent.router);app.post("/authorize",(_req,res)=>res.status(204).end());
 const server=await new Promise(resolve=>{const s=app.listen(0,"127.0.0.1",()=>resolve(s));});const base="http://127.0.0.1:"+server.address().port;
 const args={client_id:"fixture",redirect_uri:redirect,response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource};
 const page=()=>fetch(base+"/authorize?"+new URLSearchParams(args));
 const submit=request=>fetch(base+"/authorize",{method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision:"approve"})});
 try{const r=await page();assert.equal(r.status,200);const n=(await r.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];const full=await page();assert.equal(full.status,429);await full.body.cancel();
 now=1000;const expired=await submit(n);assert.equal(expired.status,403);await expired.body.cancel();const fresh=await page();assert.equal(fresh.status,200);const m=(await fresh.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];assert.notEqual(n,m);consent.close();const shut=await submit(m);assert.equal(shut.status,503);await shut.body.cancel();
 }finally{consent.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
});
