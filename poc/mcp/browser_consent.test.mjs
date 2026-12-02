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

test("member-bound consent: pre-sign-in return is browser-bound and consent belongs to its member",{timeout:10000},async()=>{
 const {createBrowserConsent}=await import("./browser_consent.mjs");const {default:express}=await import("express");
 const identify=req=>{const m=/(?:^|; )member=([a-z]+)/.exec(req.headers.cookie??"");return m?m[1]:null;};
 let now=1;
 const consent=createBrowserConsent({resource,lookupClient:id=>id==="fixture"?{redirect_uris:[redirect]}:null,callbackAllowed:r=>r===redirect,identify,clock:()=>now,ttlMs:1000,signInPath:"/native-login/member/"});
 const seen=[];const app=express();app.use("/authorize",consent.router);
 app.post("/authorize",(req,res)=>{seen.push({member:consent.member(),approved:consent.approved({client_id:req.body.client_id,redirect_uri:req.body.redirect_uri,resource,scope:"mcp:tools"})});res.status(204).end();});
 const server=await new Promise(resolve=>{const s=app.listen(0,"127.0.0.1",()=>resolve(s));});const base="http://127.0.0.1:"+server.address().port;
 const args={client_id:"fixture",redirect_uri:redirect,response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource};
 const page=cookie=>fetch(base+"/authorize?"+new URLSearchParams(args),{headers:cookie?{Cookie:cookie}:{}});
 const submit=(request,cookie)=>fetch(base+"/authorize",{method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded",...(cookie?{Cookie:cookie}:{})},body:new URLSearchParams({request,decision:"approve"})});
 const nonce=async cookie=>(await (await page(cookie)).text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
 try{
  const anonymous=await page();assert.equal(anonymous.status,401);
  const guide=await anonymous.text(),token=guide.match(/href="\/native-login\/member\/\?resume=([A-Za-z0-9_-]{43})"/)[1];
  assert.match(anonymous.headers.get("content-type"),/html/);
  assert.doesNotMatch(guide,/fixture|code_challenge/);
  const cookie=anonymous.headers.get("set-cookie");
  assert.match(cookie,/^__Host-isoc_oauth_return=[A-Za-z0-9_-]{43}; Path=\/; Secure; HttpOnly; SameSite=Strict;/);
  const resume=(token,cookie,params="")=>fetch(base+"/authorize?resume="+token+params,{headers:{Cookie:cookie}});
  const clientCookie=cookie.split(";")[0];
  assert.equal((await resume(token,"member=alice")).status,403);
  assert.equal((await resume(token,clientCookie)).status,403);
  assert.equal((await resume(token,clientCookie+"; member=alice","&client_id=other")).status,403);
  const resumed=await resume(token,clientCookie+"; member=alice");
  assert.equal(resumed.status,200);
  const resumedNonce=(await resumed.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  assert.equal((await resume(token,clientCookie+"; member=alice")).status,403);
  assert.equal((await submit(resumedNonce,"member=bob")).status,403);
  const expires=await page(clientCookie);
  const late=(await expires.text()).match(/resume=([A-Za-z0-9_-]{43})/)[1];
  now+=1000;
  assert.equal((await resume(late,clientCookie+"; member=alice")).status,403);
  const n=await nonce("member=alice");
  const wrong=await submit(n,"member=bob");assert.equal(wrong.status,403);await wrong.body.cancel();assert.equal(seen.length,0);
  const retry=await submit(n,"member=alice");assert.equal(retry.status,403);await retry.body.cancel();
  const m=await nonce("member=alice");const none=await submit(m);assert.equal(none.status,403);await none.body.cancel();
  const k=await nonce("member=alice");const ok=await submit(k,"member=alice");assert.equal(ok.status,204);await ok.arrayBuffer();
  assert.deepEqual(seen,[{member:"alice",approved:true}]);assert.equal(consent.member(),null);
 }finally{consent.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
});

test("gateway hands the signed-in member to approve and refuses anonymous consent",{timeout:15000},async()=>{
 const members=[];
 const g=await openRemoteGateway({resource,redirects:[redirect],browserConsent:true,
  consentIdentify:req=>/(?:^|; )m=(alice|bob)/.exec(req.headers.cookie??"")?.[1]??null,
  approve:async(_request,context)=>{members.push(context?.member);return true;},
  prepareNativeBinding:async()=>({proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{},close:async()=>{}})});
 const base=new URL(g.url).origin;
 try{
  const reg=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
  const c=await reg.json();
  const args={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:createHash("sha256").update(randomBytes(32)).digest("base64url"),code_challenge_method:"S256",resource,state:"s"};
  const anonymous=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual"});assert.equal(anonymous.status,401);await anonymous.body.cancel();
  const page=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual",headers:{Cookie:"m=alice"}});assert.equal(page.status,200);
  const nonce=(await page.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  const done=await fetch(base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:"m=alice","Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request:nonce,decision:"approve"})});
  assert.equal(done.status,302);assert.ok(new URL(done.headers.get("location")).searchParams.get("code"));await done.body.cancel();
  assert.deepEqual(members,["alice"]);
 }finally{await g.close();}
});
