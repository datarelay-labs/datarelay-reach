import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:net";
import {openNativeRuntime} from "./runtime_service.mjs";
const resource="https://fixture.invalid/mcp",redirects=["https://client.invalid/callback"];
async function freePort(){const s=createServer();await new Promise(r=>s.listen(0,"127.0.0.1",r));const p=s.address().port;await new Promise(r=>s.close(r));return p;}
async function canBind(port){const s=createServer();await new Promise((resolve,reject)=>{s.once("error",reject);s.listen(port,"127.0.0.1",resolve);});await new Promise(r=>s.close(r));}
test("missing or unavailable trusted controller never starts listener or binding",{timeout:10000},async()=>{
 const port=await freePort();await assert.rejects(openNativeRuntime({resource,redirects,port}),{code:"TRUSTED_LOGIN_CONTROLLER_REQUIRED"});await canBind(port);
 let closed=0,preparations=0;
 await assert.rejects(openNativeRuntime({resource,redirects,port,controller:{ready:async()=>false,approve:async()=>true,prepareNativeBinding:async()=>{preparations++;},close:async()=>{closed++;}}}),{code:"TRUSTED_LOGIN_CONTROLLER_NOT_READY"});
 assert.equal(closed,1);assert.equal(preparations,0);await canBind(port);
});
test("private runtime metadata and bearer denial; controller close exactly once",{timeout:10000},async()=>{
 let closed=0,preparations=0;
 const service=await openNativeRuntime({resource,redirects,controller:{ready:async()=>true,approve:async()=>false,prepareNativeBinding:async()=>{preparations++;},close:async()=>{closed++;}}});
 try{const url=new URL(service.url);assert.equal(url.hostname,"127.0.0.1");
  const m=await fetch(url.origin+"/.well-known/oauth-protected-resource/mcp");assert.equal(m.status,200);assert.equal((await m.json()).resource,resource);
  const denied=await fetch(url);assert.equal(denied.status,401);await denied.body.cancel();assert.equal(preparations,0);assert.equal(service.stats().runtimeStarts,0);
 }finally{const a=service.close(),b=service.close();assert.equal(a,b);await a;}
 assert.equal(closed,1);
});

test("a service controller makes consent member-bound and its approval sees the member",{timeout:15000},async()=>{
 const seen=[];
 const controller={ready:async()=>true,prepareNativeBinding:async()=>{throw Error("not reached");},close:async()=>{},
  consentIdentify:req=>/(?:^|; )m=(alice)/.exec(req.headers.cookie??"")?.[1]??null,consentSignInPath:"/native-login/member/",
  approve:async(_request,context)=>{seen.push(context);return false;}};
 const service=await openNativeRuntime({resource,redirects,controller,browserConsent:true});
 try{
  const base=new URL(service.url).origin;const origin=new URL(resource).origin;
  const reg=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},body:JSON.stringify({redirect_uris:redirects,token_endpoint_auth_method:"none"})});
  const client=await reg.json();
  const args=new URLSearchParams({client_id:client.client_id,redirect_uri:redirects[0],response_type:"code",code_challenge:"A".repeat(43),code_challenge_method:"S256",resource,state:"s"});
  const anonymous=await fetch(base+"/authorize?"+args,{redirect:"manual"});assert.equal(anonymous.status,401);assert.match(await anonymous.text(),/href="\/native-login\/member\/\?resume=[A-Za-z0-9_-]{43}"/);
  const page=await fetch(base+"/authorize?"+args,{redirect:"manual",headers:{Cookie:"m=alice"}});assert.equal(page.status,200);
  const nonce=(await page.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  const done=await fetch(base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:"m=alice","Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request:nonce,decision:"approve"})});
  assert.equal(done.status,302);assert.equal(new URL(done.headers.get("location")).searchParams.get("error"),"access_denied");await done.body.cancel();
  assert.equal(seen.length,1);
  assert.deepEqual(Object.keys(seen[0]).sort(),["current","member"]);
  assert.equal(seen[0].member,"alice");
  assert.equal(seen[0].current(),false);
 }finally{await service.close();}
 await assert.rejects(openNativeRuntime({resource,redirects,controller:{...controller,consentIdentify:"x"}}),error=>error.code==="TRUSTED_LOGIN_CONTROLLER_REQUIRED");
});
