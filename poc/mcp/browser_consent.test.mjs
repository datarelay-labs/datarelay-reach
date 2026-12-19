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
  const page=async()=>{const r=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual"});assert.equal(r.status,200);assert.equal(r.headers.get("cache-control"),"no-store");assert.match(r.headers.get("content-security-policy"),/frame-ancestors 'none'/);const html=await r.text();assert.match(html,/<title>DataRelay Reach<\/title>/);assert.match(html,/Approve MCP connection/);assert.doesNotMatch(html,/type="password"|enrollment_code|fixture-state|code_challenge/);return html.match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];};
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
 const consent=createBrowserConsent({resource,lookupClient:id=>id==="fixture"?{redirect_uris:[redirect]}:null,callbackAllowed:r=>r===redirect,identify,clock:()=>now,ttlMs:1000,resumeTtlMs:1000,signInPath:"/native-login/member/"});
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

test("OAuth request compatibility: unrecognized parameters and an empty scope are accepted, security rules stay strict, and rejections are diagnosed without secrets",{timeout:20000},async()=>{
 const events=[];
 const g=await openRemoteGateway({resource,redirects:[redirect,"https://chatgpt.com/connector_platform_oauth_redirect"],maxSessions:8,browserConsent:true,onDiagnostic:event=>events.push(event),
  approve:async()=>true,prepareNativeBinding:async()=>({proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{}})});
 const base=new URL(g.url).origin;
 const post=(path,body,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded",Origin:origin},body:json?JSON.stringify(body):new URLSearchParams(body)});
 try{
  const registered=await post("/register",{redirect_uris:["https://chatgpt.com/connector/oauth/AbCdEf123456"],token_endpoint_auth_method:"none"},true);
  assert.equal(registered.status,201);const client=await registered.json();
  const challenge=createHash("sha256").update(randomBytes(32)).digest("base64url");
  const secret="state-secret-9f3a",callback="https://chatgpt.com/connector/oauth/AbCdEf123456";
  const base_={client_id:client.client_id,redirect_uri:callback,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:secret};
  const open=params=>fetch(base+"/authorize?"+new URLSearchParams(params),{redirect:"manual"});
  const noncePattern=/name="request" value="([A-Za-z0-9_-]{43})"/u;

  // Tolerated: parameters this server does not use, and an empty scope (the only scope is mcp:tools).
  for(const extra of [{nonce:"n-1",prompt:"consent",access_type:"offline"},{scope:""},{scope:"mcp:tools mcp:tools"},{scope:"mcp:tools"}]){
   const page=await open({...base_,...extra});assert.equal(page.status,200,JSON.stringify(extra));
   const html=await page.text();assert.doesNotMatch(html,/nonce|offline|prompt/u);
   const granted=await post("/authorize",{request:html.match(noncePattern)[1],decision:"approve"});
   assert.equal(granted.status,302,JSON.stringify(extra));
   const location=new URL(granted.headers.get("location"));assert.ok(location.searchParams.get("code"),JSON.stringify(extra)+" "+location.search.replace(/state=[^&]*/u,""));
   assert.equal(location.searchParams.get("state"),secret);await granted.body.cancel();
  }

  // Still refused, each with a named reason.
  const refused=[
   ["resource_mismatch",{...base_,resource:"https://fixture.invalid/other"}],
   ["scope_not_supported",{...base_,scope:"mcp:tools admin"}],
   ["response_type_not_code",{...base_,response_type:"token"}],
   ["code_challenge_method_not_s256",{...base_,code_challenge_method:"plain"}],
   ["code_challenge_format",{...base_,code_challenge:"short"}],
   ["client_unknown",{...base_,client_id:"c_unknown_client"}],
   ["redirect_uri_not_allowed",{...base_,redirect_uri:"https://chatgpt.com/connector/oauth/Other999999"}],
   ["parameter_invalid",{...base_,state:"x".repeat(2049)}]
  ];
  for(const [reason,params] of refused){
   const before=events.filter(event=>event.kind==="consent_rejected").length;
   const answer=await open(params);assert.equal(answer.status,400,reason);await answer.body.cancel();
   const rejected=events.filter(event=>event.kind==="consent_rejected");
   assert.equal(rejected.length,before+1,reason);assert.equal(rejected.at(-1).reason,reason);
  }
  const redirectEvent=events.filter(event=>event.kind==="consent_rejected").find(event=>event.reason==="redirect_uri_not_allowed");
  assert.deepEqual([redirectEvent.detail.origin,redirectEvent.detail.path,redirectEvent.detail.requested_is_registered,redirectEvent.detail.redirect_kind],["https://chatgpt.com",undefined,false,"https_known_origin"]);
  assert.equal(events.find(event=>event.reason==="client_unknown").detail.client_id_kind,"opaque");
  // Diagnostics never carry the state, PKCE challenge, client id, or the callback's identifier.
  const logged=JSON.stringify(events);
  for(const forbidden of [secret,challenge,client.client_id,"AbCdEf123456","Other999999"])assert.ok(!logged.includes(forbidden),forbidden);
 }finally{await g.close();}
});

async function harness(options){
 const {createBrowserConsent}=await import("./browser_consent.mjs");const {default:express}=await import("express");
 const identify=req=>{const m=/(?:^|; )member=([a-z]+)/.exec(req.headers.cookie??"");return m?m[1]:null;};
 const clock={now:1};
 const consent=createBrowserConsent({resource,lookupClient:id=>id==="fixture"?{redirect_uris:[redirect]}:null,callbackAllowed:r=>r===redirect,identify,clock:()=>clock.now,signInPath:"/native-login/member/",...options});
 const app=express();app.use("/authorize",consent.router);app.post("/authorize",(_req,res)=>res.status(204).end());
 const server=await new Promise(resolve=>{const s=app.listen(0,"127.0.0.1",()=>resolve(s));});const base="http://127.0.0.1:"+server.address().port;
 const args={client_id:"fixture",redirect_uri:redirect,response_type:"code",code_challenge:randomBytes(32).toString("base64url"),code_challenge_method:"S256",resource};
 return {clock,consent,base,page:cookie=>fetch(base+"/authorize?"+new URLSearchParams(args),{headers:cookie?{Cookie:cookie}:{}}),
  resume:(token,cookie)=>fetch(base+"/authorize?resume="+token,{headers:{Cookie:cookie}}),
  submit:(request,cookie)=>fetch(base+"/authorize",{method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded",...(cookie?{Cookie:cookie}:{})},body:new URLSearchParams({request,decision:"approve"})}),
  close:async()=>{consent.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}};
}
test("the sign-in return window covers a human sign-in while the approval click stays short",{timeout:10000},async()=>{
 const h=await harness({});
 try{
  const anonymous=await h.page();assert.equal(anonymous.status,401);
  assert.match(anonymous.headers.get("set-cookie"),/Max-Age=600(;|$)/u);
  const token=(await anonymous.text()).match(/resume=([A-Za-z0-9_-]{43})/)[1],cookie=anonymous.headers.get("set-cookie").split(";")[0];
  h.clock.now+=5*60*1000;
  const resumed=await h.resume(token,cookie+"; member=alice");
  assert.equal(resumed.status,200,"typing an invitation and a DP address may take minutes");
  const nonce=(await resumed.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  h.clock.now+=121*1000;
  const late=await h.submit(nonce,"member=alice");assert.equal(late.status,403,"the approval click keeps its own short lifetime");await late.body.cancel();
  const again=await h.page();const second=(await again.text()).match(/resume=([A-Za-z0-9_-]{43})/)[1];
  h.clock.now+=601*1000;
  const expired=await h.resume(second,cookie+"; member=alice");assert.equal(expired.status,403,"the return window is still bounded");await expired.body.cancel();
 }finally{await h.close();}
});
test("return windows are validated, bounded and swept independently of approval capacity",{timeout:10000},async()=>{
 const {createBrowserConsent}=await import("./browser_consent.mjs");
 const base={resource,lookupClient:()=>null,callbackAllowed:()=>false};
 for(const resumeTtlMs of [999,900001,1.5,"600000"])assert.throws(()=>createBrowserConsent({...base,resumeTtlMs}),/Invalid trusted consent configuration/u,String(resumeTtlMs));
 assert.throws(()=>createBrowserConsent({...base,ttlMs:60000,resumeTtlMs:30000}),/Invalid trusted consent configuration/u);
 const h=await harness({resumeCapacity:2,capacity:1,ttlMs:1000,resumeTtlMs:5000});
 try{
  for(let i=0;i<2;i++){const r=await h.page();assert.equal(r.status,401);await r.body.cancel();}
  const full=await h.page();assert.equal(full.status,429);await full.body.cancel();
  h.clock.now+=5001;
  const recovered=await h.page();assert.equal(recovered.status,401,"expired return entries free their capacity");await recovered.body.cancel();
 }finally{await h.close();}
});

test("diagnostics never echo values an attacker chose; they carry fixed categories only",{timeout:20000},async()=>{
 const events=[];
 const g=await openRemoteGateway({resource,redirects:[redirect],maxSessions:4,browserConsent:true,onDiagnostic:event=>events.push(event),
  approve:async()=>true,prepareNativeBinding:async()=>({proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{}})});
 const base=new URL(g.url).origin,MARK="ZZ-ATTACKER";
 try{
  const registered=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
  const client=await registered.json();
  const good={client_id:client.client_id,redirect_uri:redirect,response_type:"code",code_challenge:createHash("sha256").update(randomBytes(32)).digest("base64url"),code_challenge_method:"S256",resource};
  const open=params=>fetch(base+"/authorize?"+new URLSearchParams(params),{redirect:"manual"});
  const cases={
   resource_mismatch:[{...good,resource:"https://fixture.invalid/"+MARK},{...good,resource:"https://"+MARK+".invalid/mcp"},{...good,resource:"not a url "+MARK}],
   scope_not_supported:[{...good,scope:"mcp:tools "+MARK}],
   response_type_not_code:[{...good,response_type:MARK}],
   code_challenge_method_not_s256:[{...good,code_challenge_method:MARK}],
   redirect_uri_not_allowed:[{...good,redirect_uri:"https://"+MARK.toLowerCase()+".invalid/"+MARK+"/cb"},{...good,redirect_uri:"http://"+MARK.toLowerCase()+".invalid/cb"},{...good,redirect_uri:"javascript:"+MARK}],
   client_unknown:[{...good,client_id:"https://"+MARK.toLowerCase()+".invalid/"+MARK+".json"}],
  };
  for(const [reason,list] of Object.entries(cases))for(const params of list){
   const answer=await open({...params,[MARK+"-param"]:MARK});assert.equal(answer.status,400,reason);await answer.body.cancel();
  }
  const open2=await open({...good,[MARK+"-param"]:MARK,nonce:"n",prompt:"consent"});assert.equal(open2.status,200);await open2.body.cancel();
  const forged=await fetch(base+"/authorize",{method:"POST",headers:{Origin:"https://"+MARK.toLowerCase()+".invalid","Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request:"x",decision:"approve"})});
  assert.equal(forged.status,403);await forged.body.cancel();
  const logged=JSON.stringify(events);
  assert.ok(events.some(event=>event.kind==="consent_rejected"));
  assert.equal(logged.toLowerCase().includes(MARK.toLowerCase()),false,"no attacker-chosen text in diagnostics");
  const by=reason=>events.filter(event=>event.reason===reason).map(event=>event.detail);
  assert.deepEqual(by("resource_mismatch").map(detail=>detail.resource_kind),["same_origin_other_path","other_origin","invalid"]);
  assert.deepEqual(by("scope_not_supported").map(detail=>[detail.scope_count,detail.includes_mcp_tools]),[[2,true]]);
  assert.deepEqual(by("response_type_not_code").map(detail=>detail.response_type_kind),["other"]);
  assert.deepEqual(by("code_challenge_method_not_s256").map(detail=>detail.method_kind),["other"]);
  assert.deepEqual(by("redirect_uri_not_allowed").map(detail=>detail.redirect_kind),["https_other_origin","http_other","invalid"]);
  assert.ok(by("client_unknown").every(detail=>detail.client_id_kind==="https_url"&&detail.ignored_count===1));
  const fixed=JSON.stringify(events.filter(event=>event.kind==="consent_rejected").map(event=>event.detail));
  assert.ok(!/"ignored":/u.test(fixed),"parameter names are counted, not echoed");
 }finally{await g.close();}
});

test("a rejected consent POST logs only the kind of Origin it carried",{timeout:10000},async()=>{
 const events=[];
 const h=await harness({onDiagnostic:event=>events.push(event)});
 try{
  for(const [origin_,kind] of [["https://zz-attacker.invalid/ZZ-ATTACKER","other"],["null","null"],[undefined,"absent"]]){
   const response=await fetch(h.base+"/authorize",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded",...(origin_===undefined?{}:{Origin:origin_})},body:new URLSearchParams({request:"x",decision:"approve"})});
   assert.equal(response.status,403);await response.body.cancel();
   assert.equal(events.at(-1).reason,"post_origin");assert.equal(events.at(-1).detail.origin_kind,kind);
  }
  assert.equal(JSON.stringify(events).toLowerCase().includes("zz-attacker"),false);
 }finally{await h.close();}
});
