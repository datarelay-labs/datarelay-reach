// After "Continue" the browser tab moves on at once: a waiting page, then the member's own trusted DP
// sign-in in the SAME tab, then back to the client. No request is held open while a human signs in.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {openRemoteGateway} from "./remote_gateway.mjs";
const resource="https://fixture.invalid/mcp",origin=new URL(resource).origin,redirect="https://client.invalid/callback";
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

async function harness(options={}){
 const state={link:null,authenticated:false,approvals:0,allocations:0,disposed:0,disposeMs:0,statusMs:0,allow:true,members:[]};
 const gateway=await openRemoteGateway({resource,redirects:[redirect],browserConsent:true,maxSessions:3,nativeLoginWaitMs:15000,nativeLoginPollMs:20,
  consentIdentify:req=>/(?:^|; )m=(alice|bob)/.exec(req.headers.cookie??"")?.[1]??null,
  consentSignInPath:"/native-login/member/",
  consentLoginLink:member=>member==="alice"?state.link:null,
  approve:async(_request,context)=>{state.approvals++;state.members.push(context?.member);return state.allow;},
  prepareNativeBinding:async()=>{state.allocations++;return {proof:{status:async()=>{if(state.statusMs)await pause(state.statusMs);return {authenticated:state.authenticated,current_user_read:state.authenticated};}},dispose:async()=>{await pause(state.disposeMs);state.disposed++;},close:async()=>{}};},
  ...options});
 const base=new URL(gateway.url).origin;
 const reg=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
 const client=await reg.json();
 const verifier=randomBytes(32).toString("base64url");
 const args={client_id:client.client_id,redirect_uri:redirect,response_type:"code",code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource,state:"tab-state"};
 const consentPage=async member=>{
  const page=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual",headers:{Cookie:"m="+member}});
  assert.equal(page.status,200);
  return (await page.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
 };
 const submit=async(member,decision="approve")=>{
  const request=await consentPage(member);
  return fetch(base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:"m="+member,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision})});
 };
 const flightCookie=response=>{
  const raw=response.headers.getSetCookie().find(value=>value.startsWith("__Host-isoc_oauth_return="));
  return raw?raw.split(";")[0]:null;
 };
 const proceed=(member,cookie)=>fetch(base+"/authorize?continue=1",{redirect:"manual",headers:{Cookie:["m="+member,cookie].filter(Boolean).join("; ")}});
 return {gateway,state,base,client,verifier,args,submit,flightCookie,proceed};
}

test("Continue returns at once, the same tab reaches the member's DP sign-in, and returns to the client with a code",{timeout:20000},async()=>{
 const h=await harness();
 try{
  const started=Date.now();
  const post=await h.submit("alice");
  assert.equal(post.status,303);
  assert.equal(post.headers.get("location"),"/authorize?continue=1");
  assert.ok(Date.now()-started<3000,"the approval must not be held open");
  const cookie=h.flightCookie(post);
  assert.ok(cookie&&/HttpOnly/u.test(post.headers.getSetCookie().join()),"flight is bound to this browser");
  await post.body.cancel();

  // Waiting for the trusted sign-in: a self-refreshing page, no secret, no redirect yet.
  for(let attempt=0;attempt<100&&h.state.allocations===0;attempt++)await pause(20);
  const waiting=await h.proceed("alice",cookie);
  assert.equal(waiting.status,200);
  assert.match(await waiting.text(),/http-equiv="refresh"/);

  // Only a link on this Gateway's own trusted login path is ever followed.
  h.state.link="https://evil.invalid/native-login/abc/";
  const foreign=await h.proceed("alice",cookie);
  assert.equal(foreign.status,200);await foreign.body.cancel();

  // The trusted sign-in is published: the same tab is sent to it.
  h.state.link=origin+"/native-login/abc/";
  const toLogin=await h.proceed("alice",cookie);
  assert.equal(toLogin.status,302);
  assert.equal(toLogin.headers.get("location"),origin+"/native-login/abc/");
  await toLogin.body.cancel();

  // Coming back from the viewer after a hand-back, the tab waits for the result: it is never sent back to the closed viewer.
  const back=await fetch(h.base+"/authorize?continue=1&returned=1",{redirect:"manual",headers:{Cookie:["m=alice",cookie].join("; ")}});
  assert.equal(back.status,200);
  const backPage=await back.text();
  assert.match(backPage,/http-equiv="refresh"/);
  assert.match(backPage,/Sign-in complete/,"after the hand-back the tab says the sign-in is done");
  assert.doesNotMatch(backPage,/Preparing your DP sign-in/);
  const odd=await fetch(h.base+"/authorize?continue=1&returned=2",{redirect:"manual",headers:{Cookie:["m=alice",cookie].join("; ")}});
  assert.equal(odd.status,403);await odd.body.cancel();

  // Another member, or another browser, cannot take this connection over.
  const otherMember=await h.proceed("bob",cookie);assert.equal(otherMember.status,403);await otherMember.body.cancel();
  const otherBrowser=await h.proceed("alice",null);assert.equal(otherBrowser.status,403);await otherBrowser.body.cancel();

  // Product login + MFA + Return control happen in the viewer; then the tab comes back here.
  h.state.authenticated=true;
  let done;
  for(let attempt=0;attempt<100;attempt++){
   const next=await fetch(h.base+"/authorize?continue=1&returned=1",{redirect:"manual",headers:{Cookie:["m=alice",cookie].join("; ")}});
   if(next.status===302&&next.headers.get("location").startsWith(redirect)){done=next;break;}
   await next.body.cancel();
   await pause(30);
  }
  assert.ok(done,"the connection completes after the sign-in");
  const location=new URL(done.headers.get("location"));
  assert.ok(location.searchParams.get("code"));
  assert.equal(location.searchParams.get("state"),"tab-state");
  assert.equal(location.searchParams.get("iss"),origin);
  await done.body.cancel();
  assert.deepEqual(h.state.members,["alice"]);

  // The hand-off is single use.
  const again=await h.proceed("alice",cookie);assert.equal(again.status,403);await again.body.cancel();

  const token=await fetch(h.base+"/token",{method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:h.client.client_id,code:location.searchParams.get("code"),code_verifier:h.verifier,redirect_uri:redirect,resource})});
  assert.equal(token.status,200);await token.body.cancel();
 }finally{await h.gateway.close();}
});

test("a refused or failed approval returns the tab to the client with a plain error, never a code",{timeout:20000},async()=>{
 const h=await harness();
 try{
  h.state.allow=false;
  const post=await h.submit("alice");
  assert.equal(post.status,303);const cookie=h.flightCookie(post);await post.body.cancel();
  let result;
  for(let attempt=0;attempt<100;attempt++){
   const next=await h.proceed("alice",cookie);
   if(next.status===302){result=next;break;}
   await next.body.cancel();await pause(20);
  }
  assert.ok(result);
  const location=new URL(result.headers.get("location"));
  assert.equal(location.origin+location.pathname,redirect);
  assert.equal(location.searchParams.get("error"),"access_denied");
  assert.equal(location.searchParams.has("code"),false);
  assert.equal(location.searchParams.get("state"),"tab-state");
  assert.equal(location.searchParams.get("iss"),origin);
  await result.body.cancel();
 }finally{await h.gateway.close();}
});

test("Cancel answers the client immediately and starts nothing",{timeout:15000},async()=>{
 const h=await harness();
 try{
  const post=await h.submit("alice","deny");
  assert.equal(post.status,302);
  const location=new URL(post.headers.get("location"));
  assert.equal(location.searchParams.get("error"),"access_denied");
  assert.equal(location.searchParams.get("iss"),origin);
  await post.body.cancel();
  assert.equal(h.state.approvals,0);assert.equal(h.state.allocations,0);
 }finally{await h.gateway.close();}
});

test("a new Continue replaces the member's earlier attempt and frees its DP slot",{timeout:20000},async()=>{
 // One slot only: the replacement can start only after the replaced attempt has released it.
 const h=await harness({maxSessions:1});
 h.state.disposeMs=200;
 try{
  const first=await h.submit("alice");const firstCookie=h.flightCookie(first);await first.body.cancel();
  for(let attempt=0;attempt<100&&h.state.allocations<1;attempt++)await pause(20);
  assert.equal(h.state.allocations,1);
  const second=await h.submit("alice");assert.equal(second.status,303);await second.body.cancel();
  for(let attempt=0;attempt<150&&h.state.allocations<2;attempt++)await pause(20);
  assert.equal(h.state.allocations,2);
  assert.equal(h.state.disposed,1,"the replaced attempt released its binding");
  // The old browser binding no longer matches a live attempt for another browser.
  const stale=await h.proceed("alice","__Host-isoc_oauth_return="+"A".repeat(43));
  assert.equal(stale.status,403);await stale.body.cancel();
  assert.ok(firstCookie);
 }finally{await h.gateway.close();}
});

test("the flight needs a signed-in member and never exposes its parameters",{timeout:10000},async()=>{
 const h=await harness();
 try{
  const anonymous=await fetch(h.base+"/authorize?continue=1",{redirect:"manual"});
  assert.equal(anonymous.status,403);await anonymous.body.cancel();
  const noFlight=await h.proceed("alice",null);assert.equal(noFlight.status,403);await noFlight.body.cancel();
  const extra=await fetch(h.base+"/authorize?continue=1&state=x",{redirect:"manual",headers:{Cookie:"m=alice"}});
  assert.equal(extra.status,403);await extra.body.cancel();
 }finally{await h.gateway.close();}
});

test("closing the Gateway during a pending sign-in returns only after the DP binding is released",{timeout:20000},async()=>{
 const h=await harness();
 h.state.disposeMs=400;
 const first=await h.submit("alice");await first.body.cancel();
 for(let attempt=0;attempt<100&&h.state.allocations<1;attempt++)await pause(20);
 assert.equal(h.state.allocations,1);
 await h.gateway.close();
 assert.equal(h.state.disposed,h.state.allocations,"close() must not return while a detached attempt still holds its binding");
});

test("close() returns only when no approval is still preparing, even if the DP status check is slow",{timeout:20000},async()=>{
 const h=await harness();
 h.state.statusMs=500;
 const first=await h.submit("alice");await first.body.cancel();
 for(let attempt=0;attempt<100&&h.state.allocations<1;attempt++)await pause(20);
 assert.equal(h.state.allocations,1);
 await pause(100); // the approval is now inside a slow DP status check
 await h.gateway.close();
 assert.deepEqual(h.gateway.cleanupStatus(),{...h.gateway.cleanupStatus(),native_reservations:0,pending_native_preparation:0,complete:true});
});

test("close() waits for a slow binding disposal to really finish instead of returning after the per-call deadline",{timeout:20000},async()=>{
 const h=await harness({cleanupTimeoutMs:100});
 h.state.disposeMs=600;
 const first=await h.submit("alice");await first.body.cancel();
 for(let attempt=0;attempt<100&&h.state.allocations<1;attempt++)await pause(20);
 assert.equal(h.state.allocations,1);
 await h.gateway.close();
 assert.equal(h.state.disposed,1,"the binding is released before close() returns");
 assert.equal(h.gateway.cleanupStatus().native_reservations,0);
 assert.equal(h.gateway.cleanupStatus().complete,true);
});
