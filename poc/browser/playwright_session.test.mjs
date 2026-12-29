import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter,once} from "node:events";
import {bindPlaywrightSession,readOriginalDownload} from "./playwright_session.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {createDpSessionAuth} from "./dp_session_auth.mjs";
import {createDpAdapter} from "./dp_adapter.mjs";
import {browserRead,buildDigest} from "./read_catalog.mjs";
import {browserLogout} from "./native_logout.mjs";
import {createEffectGate} from "./effect_gate.mjs";

const origin="https://fixture.invalid",fingerprint="a".repeat(64);
function fixture(overrides={}){
 const page=new EventEmitter();
 const state={auth:true,identity:true,binding:fingerprint,origin,closed:0,evaluations:[],notifications:new EventEmitter()};
 page.url=()=>state.origin;
 page.evaluate=async(fn,args)=>{
   state.evaluations.push(fn===browserLogout?"logout":args.op.id);
   if(fn===browserLogout){state.auth=false;return "HTTP_SUCCESS";}
   assert.equal(fn,browserRead);
   if(args.op.id==="auth.status")return {authenticated:state.auth};
   if(args.denial)return {denied:!state.auth};
   assert.equal(args.op.id,"user.current");
   return {authenticated:state.auth,current_user_read:state.auth,identity_match:state.identity,
     ...(args.binding===null?{binding:state.binding}:{})};
 };
 const binding=bindPlaywrightSession({page,origin,account:"fixture",createSessionAuth:createDpSessionAuth,createAdapter:createDpAdapter,
   revokeHuman:async()=>true,closeBrowser:async()=>{state.closed++;state.notifications.emit("cleanup");},
   onClosed:()=>state.notifications.emit("revoked"),loginTtlMs:30000,sessionTtlMs:30000,...overrides});
 return {binding,page,state};
}

test("Playwright proof stays dark until one human revocation is acknowledged",async()=>{
 let release,calls=0;
 const {binding,state}=fixture({revokeHuman:()=>{calls++;return new Promise(resolve=>{release=resolve;});}});
 assert.deepEqual(await binding.proof.status(),{authenticated:false});
 assert.equal(binding.evaluate,undefined);
 assert.equal(binding.proof.evaluate,undefined);
 assert.equal(binding.ui.evaluate,undefined);
 assert.deepEqual(await binding.ui.search_events({start:0,end:1,limit:1,offset:0}),{status:"AUTH_REQUIRED"});
 const first=binding.returnControl(),second=binding.returnControl();
 assert.equal(first,second);
 await Promise.resolve();
 assert.equal(calls,1);
 assert.deepEqual(await binding.proof.status(),{authenticated:false});
 assert.deepEqual(state.evaluations,[]);
 release(true);
 assert.equal(await first,true);
 assert.deepEqual(await binding.proof.status(),{authenticated:true,current_user_read:true});
 assert.deepEqual(await binding.logoutCurrent(),{native_logout_verified:true,post_logout_read_denied:true,logout_check:"PASS"});
 assert.deepEqual(await binding.proof.status(),{authenticated:false,binding_invalid:true});
 assert.equal(state.evaluations.filter(item=>item==="logout").length,1);
 await binding.dispose();
 assert.equal(state.closed,1);
});

test("identity mismatch, failed hand-back and unexpected page origin deny or revoke authority",async()=>{
 const failed=fixture({revokeHuman:async()=>false});
 assert.equal(await failed.binding.returnControl(),false);
 await failed.binding.dispose();
 assert.deepEqual(failed.state.evaluations,[]);
 const changed=fixture();
 assert.equal(await changed.binding.returnControl(),true);
 changed.state.identity=false;
 assert.deepEqual(await changed.binding.proof.status(),{authenticated:false,binding_invalid:true});
 await changed.binding.dispose();
 assert.ok(!changed.state.evaluations.includes("logout"));
 const foreign=fixture();
 assert.equal(await foreign.binding.returnControl(),true);
 foreign.state.origin="https://other.invalid";
 assert.deepEqual(await foreign.binding.proof.status(),{authenticated:false,binding_invalid:true});
 await foreign.binding.dispose();
 assert.ok(!foreign.state.evaluations.includes("logout"));
});

test("trusted sign-in readiness checks the approved identity and is invalidated by cancellation",async()=>{
 const {binding,state}=fixture();
 state.auth=false;
 assert.equal(await binding.humanReady(),false);
 state.auth=true;
 state.identity=false;
 assert.equal(await binding.humanReady(),false);
 state.identity=true;
 state.origin="https://other.invalid";
 assert.equal(await binding.humanReady(),false);
 state.origin=origin;
 assert.equal(await binding.humanReady(),true);
 assert.deepEqual(await binding.proof.status(),{authenticated:false});
 const pending=binding.humanReady();
 await binding.cancelHuman();
 assert.equal(await pending,false);
 assert.equal(await binding.returnControl(),false);
 assert.equal(state.closed,1);
 assert.equal(state.evaluations.filter(call=>call==="logout").length,1);
 assert.equal(state.auth,false);
});

test("cancelling a verified human login never logs out a replacement native account",async()=>{
 const {binding,state}=fixture();
 assert.equal(await binding.humanReady(),true);
 state.identity=false;
 await binding.cancelHuman();
 assert.ok(!state.evaluations.includes("logout"));
 assert.equal(state.closed,1);
});

test("login and session expiration close the private browser and reject late hand-back",async()=>{
 let release;
 const ends=[],onClosed=reason=>ends.push(reason);
 const login=fixture({loginTtlMs:10,sessionTtlMs:1000,onClosed,revokeHuman:()=>new Promise(resolve=>{release=resolve;})});
 const returned=login.binding.returnControl();
 const loginCleanup=once(login.state.notifications,"cleanup");
 const keepAlive=setTimeout(()=>{},1000);
 try{
   await loginCleanup;
   release(true);
   assert.equal(await returned,false);
   assert.deepEqual(login.state.evaluations,[]);
   const session=fixture({loginTtlMs:1000,sessionTtlMs:10,onClosed});
   const sessionCleanup=once(session.state.notifications,"cleanup");
   assert.equal(await session.binding.returnControl(),true);
   await sessionCleanup;
   assert.deepEqual(await session.binding.proof.status(),{authenticated:false,binding_invalid:true});
   assert.ok(session.state.evaluations.includes("logout"));
   assert.deepEqual(ends,["login_wait_expired","session_limit"],"the member reads what ended it, not an error");
 }finally{clearTimeout(keepAlive);}
});

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));

test("idle expiry: background status polling never extends a session, real tool use does, native expiry still caps it",async()=>{
 const keepAlive=setTimeout(()=>{},5000);
 try{
  // 1. only background polling: closes at the idle limit
  const ends=[];
  const polled=fixture({sessionTtlMs:5000,idleTtlMs:150,onClosed:reason=>ends.push(reason)});
  assert.equal(await polled.binding.returnControl(),true);
  const started=Date.now(),cleanup=once(polled.state.notifications,"cleanup");
  const poll=setInterval(()=>{
   void polled.binding.proof.status();
   void polled.binding.ui.inspect_object({kind:"unsupported"});
   void polled.binding.readArtifact("00112233-4455-6677-8899-aabbccddeeff");
  },30);
  await cleanup;clearInterval(poll);
  assert.ok(Date.now()-started<450,"polling or rejected tool use kept the session alive");
  assert.equal(polled.state.closed,1);
  assert.deepEqual(ends,["idle"]);
  // 2. real activity inside the idle window keeps it open; silence then closes it
  const used=fixture({sessionTtlMs:null,idleTtlMs:150});
  assert.equal(await used.binding.returnControl(),true);
  const begin=Date.now();
  while(Date.now()-begin<500){
   const result=await used.binding.proof.compareVisibleIdentifier();
   assert.equal(result.authenticated,true);
   await sleep(60);
  }
  assert.equal(used.state.closed,0);
  await once(used.state.notifications,"cleanup");
  assert.equal(used.state.closed,1);
  // 3. the absolute session limit (native expiry) still wins over activity
  const capped=fixture({sessionTtlMs:350,idleTtlMs:300});
  assert.equal(await capped.binding.returnControl(),true);
  const t0=Date.now(),done=once(capped.state.notifications,"cleanup");
  const busy=setInterval(()=>{void capped.binding.proof.compareVisibleIdentifier().catch(()=>{});},50);
  await done;clearInterval(busy);
  assert.ok(Date.now()-t0<700,"activity extended past the native expiry");
 }finally{clearTimeout(keepAlive);}
});

test("idle expiry never closes the browser under a tool call that outlasts the idle limit",async()=>{
 const keepAlive=setTimeout(()=>{},5000);
 try{
  const slowCall=fixture({sessionTtlMs:null,idleTtlMs:150});
  assert.equal(await slowCall.binding.returnControl(),true);
  const read=slowCall.page.evaluate;
  let delay=0;
  slowCall.page.evaluate=async(fn,args)=>{if(delay&&args?.op?.id==="user.current")await sleep(delay);return read(fn,args);};
  delay=450;
  const result=await slowCall.binding.proof.compareVisibleIdentifier();
  assert.equal(result.authenticated,true,"the call finished on a live browser");
  assert.equal(slowCall.state.closed,0,"the idle limit did not end the session during the call");
  delay=0;
  const t0=Date.now();
  await once(slowCall.state.notifications,"cleanup");
  assert.ok(Date.now()-t0<450,"silence after the call still closes the session at the idle limit");
  assert.equal(slowCall.state.closed,1);
 }finally{clearTimeout(keepAlive);}
});

// UB14: the idle limit fell due, the sign-in was being saved, and the call that came in meanwhile lost its browser and was told to
// sign in again. The save is held open here, so the order of events is fixed and no clock decides the outcome.
test("a call that arrives while an idle session is being saved keeps the session",async()=>{
 const keepAlive=setTimeout(()=>{},10000);
 try{
  const saving=Promise.withResolvers(),release=Promise.withResolvers(),ends=[];
  let saves=0;
  const {binding,state,page}=fixture({sessionTtlMs:null,idleTtlMs:150,onClosed:reason=>ends.push(reason),
    beforeIdleClose:async()=>{if(saves++)return true;saving.resolve();await release.promise;return true;}});
  assert.equal(await binding.returnControl(),true);
  await saving.promise;
  const entered=Promise.withResolvers(),answer=Promise.withResolvers(),read=page.evaluate;
  let held=true;
  page.evaluate=async(fn,args)=>{if(held&&args?.op?.id==="user.current"){held=false;entered.resolve();await answer.promise;}return read(fn,args);};
  const call=binding.proof.compareVisibleIdentifier();
  await entered.promise;
  release.resolve();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(state.closed,0,"the browser stays under the call");
  answer.resolve();
  assert.equal((await call).authenticated,true);
  assert.deepEqual(ends,[]);
  // Silence after the call still ends the session at the idle limit, saved again.
  await once(state.notifications,"cleanup");
  assert.equal(saves,2);
  assert.deepEqual(ends,["idle"]);
 }finally{clearTimeout(keepAlive);}
});

// G04 and a write cut in half: the end of the session waits for the call that is running and lets no other one in.
test("the absolute end of a session takes effect when the running call has answered, and admits no new call",async()=>{
 const keepAlive=setTimeout(()=>{},10000);
 try{
  const ends=[],{binding,state,page}=fixture({sessionTtlMs:200,onClosed:reason=>ends.push(reason)});
  assert.equal(await binding.returnControl(),true);
  const entered=Promise.withResolvers(),answer=Promise.withResolvers(),read=page.evaluate;
  let held=true;
  page.evaluate=async(fn,args)=>{if(held&&args?.op?.id==="user.current"){held=false;entered.resolve();await answer.promise;}return read(fn,args);};
  const call=binding.proof.compareVisibleIdentifier();
  await entered.promise;
  await sleep(400);
  assert.equal(state.closed,0,"the running call is not cut off");
  const cleanup=once(state.notifications,"cleanup");
  assert.notEqual((await binding.proof.compareVisibleIdentifier()).authenticated,true,"no new call past the end");
  assert.equal(state.closed,0);
  answer.resolve();
  assert.equal((await call).authenticated,true);
  await cleanup;
  assert.equal(ends.length,1);
 }finally{clearTimeout(keepAlive);}
});

for(const renewed of [true,false])test("a login cookie that runs out during a call is judged after it: "+(renewed?"renewed by the call, the session goes on":"not renewed, the session ends"),async t=>{
 const hour=3600000,start=Date.now();
 t.mock.timers.enable({apis:["Date","setTimeout"],now:start});
 const cookie=end=>({name:"login",value:"signed-in",expires:end/1000,domain:"fixture.invalid",path:"/"});
 let cookies=[];
 const ends=[],settle=async()=>{for(let i=0;i<5;i++)await new Promise(resolve=>setImmediate(resolve));};
 const {binding,state,page}=fixture({registeredSite:true,sessionTtlMs:null,context:{cookies:async()=>cookies},onClosed:reason=>ends.push(reason)});
 await binding.captureLoginBaseline();
 cookies=[cookie(start+hour)];
 assert.equal(await binding.returnControl(),true);
 const entered=Promise.withResolvers(),answer=Promise.withResolvers(),read=page.evaluate;
 let held=true;
 page.evaluate=async(fn,args)=>{if(held&&args?.op?.id==="user.current"){held=false;entered.resolve();await answer.promise;}return read(fn,args);};
 const call=binding.proof.compareVisibleIdentifier();
 await entered.promise;
 t.mock.timers.tick(hour);
 await settle();
 assert.deepEqual(ends,[]);assert.equal(state.closed,0);
 if(renewed)cookies=[cookie(start+3*hour)];
 answer.resolve();
 assert.equal((await call).authenticated,true);
 await settle();
 assert.deepEqual(ends,renewed?[]:["UPSTREAM_EXPIRED"]);
 await binding.dispose();
});

test("idle limit configuration is validated",()=>{
 assert.throws(()=>fixture({sessionTtlMs:null}),/Invalid trusted Playwright binding/);
 for(const idleTtlMs of [0,-1,1.5,"1",2**31])assert.throws(()=>fixture({idleTtlMs}),/Invalid trusted Playwright binding/);
});

test("native authenticated flag alone cannot activate verified phase or AI control",async()=>{
 const calls=[];
 const {binding,state}=fixture({onHumanAuthentication:(auth,verified)=>calls.push([auth,verified]),onControlVerified:()=>calls.push("AI")});
 try{
   state.identity=false;
   assert.equal(await binding.humanReady(),false);
   assert.deepEqual(calls,[[true,false]]);
   state.identity=true;
   assert.equal(await binding.humanReady(),true);
   assert.deepEqual(calls,[[true,false],[true,true]]);
   assert.equal(await binding.returnControl(),true);
   assert.deepEqual(calls,[[true,false],[true,true],"AI"]);
 }finally{await binding.dispose();}
});

test("a failed native proof revokes the prior verified initialization state",async()=>{
 const states=[];
 const {binding,page}=fixture({onHumanAuthentication:(auth,verified,tenant)=>states.push([auth,verified,tenant])});
 try{
   assert.equal(await binding.humanReady(),true);
   const evaluate=page.evaluate;
   page.evaluate=async()=>{throw Error("fixture proof failure");};
   assert.equal(await binding.humanReady(),false);
   assert.deepEqual(states.map(([auth,verified])=>[auth,verified]),[[true,true],[null,false]]);
   page.evaluate=evaluate;
   assert.equal(await binding.humanReady(),true);
 }finally{await binding.dispose();}
});

test("a Universal Browser session exposes authentication proof and no Native API operation or product tool",async()=>{
 const {binding}=fixture({generic:true,account:undefined,createSessionAuth:undefined,createAdapter:null,effectGate:{clearGrants(){}}});
 try{
  assert.equal(binding.executeNativeOperation,undefined);
  assert.equal(binding.surface,"browser");
  for(const name of ["inspect_object","search_events","count_events","preview_query","post_install_audit","click","select","fill","search","keypress"])
   assert.equal(binding.ui[name],undefined,name);
 }finally{await binding.dispose();}
});

test("generic browser control waits for a loaded approved page and exclusive viewer revocation",async()=>{
 for(const revoked of [false,true]){
   let release;
   const page=new EventEmitter();
   let visibleOrigin="about:blank",loaded=false;
   page.url=()=>visibleOrigin;
   page.evaluate=async(_check,expectedOrigin)=>loaded&&new URL(visibleOrigin).origin===expectedOrigin;
   const binding=bindPlaywrightSession({page,origin,generic:true,effectGate:createEffectGate(),
     revokeHuman:()=>new Promise(resolve=>{release=resolve;}),closeBrowser:async()=>{},
     loginTtlMs:30000,sessionTtlMs:30000});
   try{
     assert.equal(await binding.humanReady(),false);
     visibleOrigin=origin;
     assert.equal(await binding.humanReady(),false);
     loaded=true;
     assert.equal(await binding.humanReady(),true);
     const returned=binding.returnControl();
     await Promise.resolve();
     assert.equal(await binding.browserControlAvailable(),false);
     assert.deepEqual(await binding.ui.snapshot(),{status:"AUTH_REQUIRED"});
     release(revoked);
     assert.equal(await returned,revoked);
     assert.equal(await binding.browserControlAvailable(),revoked);
     assert.equal((await binding.proof.status()).current_user_read,undefined);
     visibleOrigin="https://other.invalid";
     assert.equal(await binding.browserControlAvailable(),false);
   }finally{await binding.dispose();}
 }
});

test("C02 a transient DP probe failure keeps the browser and its authority; an explicit denial or another identity still ends it",async()=>{
 // Transient: the probe cannot reach the DP (network error, timeout, 502/503). Nothing is concluded about the login.
 {
  const {binding,page,state}=fixture();
  try{
   assert.equal(await binding.humanReady(),true);assert.equal(await binding.returnControl(),true);
   assert.deepEqual(await binding.proof.status(),{authenticated:true,current_user_read:true});
   const evaluate=page.evaluate;
   page.evaluate=async()=>{throw Error("page.evaluate: Error: Native upstream unavailable");};
   await assert.rejects(binding.proof.status(),error=>error?.code==="UPSTREAM_UNAVAILABLE");
   await assert.rejects(binding.proof.status(),error=>error?.code==="UPSTREAM_UNAVAILABLE");
   await sleep(30);
   assert.equal(state.closed,0,"the browser is kept");
   page.evaluate=evaluate;
   assert.deepEqual(await binding.proof.status(),{authenticated:true,current_user_read:true},"the same binding recovers");
   assert.equal(state.closed,0);
  }finally{await binding.dispose();}
 }
 // Terminal, exactly as before: explicit unauthenticated, a different identity, or an unclassified proof failure.
 for(const [label,arrange] of [
   ["explicit denial",({state})=>{state.auth=false;}],
   ["different identity",({state})=>{state.identity=false;}],
   ["unclassified failure",({page})=>{page.evaluate=async()=>{throw Error("Execution context was destroyed");};}],
 ]){
  const f=fixture();
  try{
   assert.equal(await f.binding.humanReady(),true);assert.equal(await f.binding.returnControl(),true);
   arrange(f);
   assert.equal((await f.binding.proof.status().catch(()=>({authenticated:false}))).authenticated,false,label);
   await sleep(30);
   assert.equal(f.state.closed,1,label+" ends the browser");
  }finally{await f.binding.dispose();}
 }
});

function tabFixture(){
 const context=new EventEmitter(),pages=new Set();
 context.pages=()=>[...pages];
 function open(url,parent=null){
   const page=new EventEmitter(),frame={};
   page.url=()=>url;
   page.mainFrame=()=>frame;
   page.opener=async()=>parent;
   page.isClosed=()=>!pages.has(page);
   page.evaluate=async(_fn,expected)=>new URL(url).origin===expected;
   page.commit=next=>{url=next;page.emit("framenavigated",frame);};
   page.goto=async next=>{page.commit(next);return {ok:()=>true,status:()=>200};};
   page.close=async()=>{pages.delete(page);page.emit("close");};
   pages.add(page);
   context.emit("page",page);
   parent?.emit("popup",page);
   return page;
 }
 return {context,open};
}

test("UB13 hand-back verifies the selected app tab and a surviving tab keeps the binding live",async t=>{
 const {context,open}=tabFixture();
 const initial=open(origin+"/login");
 const tabs=createNativePageRegistry(context,origin);
 const chosen=open("about:blank",initial),authentication=open("https://idp.invalid/confirm",initial);
 authentication.commit(origin+"/callback");
 const abandoned=open("about:blank",initial);
 const id=tabs.find(chosen).id;
 assert.equal(tabs.find(chosen).origin,null);
 assert.equal(tabs.find(chosen).opener,tabs.find(initial).id);
 chosen.commit(origin+"/app");
 assert.equal(tabs.find(chosen).id,id);
 assert.equal(tabs.find(chosen).origin,origin);
 let closed=0;
 const binding=bindPlaywrightSession({page:initial,origin,context,tabs,generic:true,
   effectGate:createEffectGate(),revokeHuman:async()=>true,closeBrowser:async()=>{},onClosed:()=>{closed++;},
   loginTtlMs:30000,sessionTtlMs:30000});
 t.after(()=>binding.dispose());
 assert.equal(await binding.humanReady(abandoned),false);
 await initial.close();
 assert.equal(await binding.returnControl(chosen),true);
 assert.equal(authentication.isClosed(),true);
 assert.equal(abandoned.isClosed(),true);
 assert.deepEqual(binding.listPages().map(entry=>entry.id),[id]);
 const selected=binding.listPages().find(entry=>entry.id===id);
 const external="https://other.invalid/page";
 const thirdParty=open(external,chosen);
 assert.equal(binding.navigationRecoverable(thirdParty),false);
 await thirdParty.close();
 chosen.commit(external);
 assert.equal(binding.navigationRecoverable(chosen),true);
 assert.equal(binding.browserControlAvailable(),false);
 assert.deepEqual(binding.listPages(),[]);
 assert.deepEqual(binding.recoverablePages(),[selected]);
 assert.deepEqual(await selected.ui.observe({view:"compact"}),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await selected.ui.act_ref({kind:"click",revision:"a".repeat(36),ref:"b".repeat(36)}),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await selected.ui.capture({kind:"viewport"}),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await selected.ui.navigate({surface:"page",url:external}),{status:"INVALID_INPUT",data:{field:"url",reason:"not_on_this_site"}});
 assert.equal(chosen.url(),external);
 assert.equal((await selected.ui.navigate({surface:"page",path:"/app"})).status,"OK");
 assert.equal(binding.navigationRecoverable(chosen),false);
 assert.deepEqual(binding.listPages(),[selected]);
 assert.equal(tabs.find(chosen).visitedExternal,true);
 const next=open(origin+"/next",chosen);
 chosen.emit("crash");
 assert.equal(closed,0);
 assert.equal(binding.browserControlAvailable(),true);
 assert.deepEqual(await selected.ui.snapshot(),{status:"AUTH_REQUIRED"});
 await next.close();
 assert.equal(closed,1);
 assert.deepEqual(binding.listPages(),[]);
});

test("UB14 a native session requires a fresh viewer revocation for reauthentication",async()=>{
 const page=new EventEmitter();
 page.url=()=>origin;
 page.evaluate=async()=>true;
 let viewerRevocations=0,release;
 const binding=bindPlaywrightSession({page,origin,generic:true,effectGate:createEffectGate(),
   revokeHuman:()=>++viewerRevocations===1?true:new Promise(resolve=>{release=resolve;}),
   closeBrowser:async()=>{},loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:30000});
 try{
   assert.equal(await binding.returnControl(),true);
   assert.equal(binding.beginReauthentication(),true);
   assert.equal(binding.browserControlAvailable(),false);
   assert.equal((await binding.ui.snapshot()).status,"AUTH_REQUIRED");
   assert.equal(await binding.humanReady(),true);
   const returned=binding.returnControl();
   await Promise.resolve();
   assert.equal(binding.browserControlAvailable(),false);
   release(true);
   assert.equal(await returned,true);
   assert.equal(binding.browserControlAvailable(),true);
   assert.equal(viewerRevocations,2);
 }finally{await binding.dispose();}
});

test("registered generic site detects a dominant credential form before browser observation",async()=>{
 const page=new EventEmitter();
 page.url=()=>origin;
 page.evaluate=async()=>true;
 page.locator=()=>({count:async()=>1,evaluateAll:async()=>0});
 const binding=bindPlaywrightSession({page,origin,generic:true,registeredSite:true,effectGate:createEffectGate(),
   revokeHuman:async()=>true,closeBrowser:async()=>{},loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:30000});
 try{
   assert.equal(await binding.returnControl(),true);
   assert.deepEqual(await binding.ui.observe({view:"compact"}),{status:"AUTH_REQUIRED",native_sign_in:true});
 }finally{await binding.dispose();}
});

test("a failed DP restore names the step that refused it, and a good restore names none",async()=>{
 const good={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 const cases=[
  [{...good,authenticated:false},"not_authenticated"],
  [{...good,identity_match:false},"identity_mismatch"],
  [{...good,current_user_read:false},"user_read_failed"],
  [{...good,binding:"short"},"identity_unbound"],
  [new Error("secret token abc"),"proof_error"],
  [good,null]
 ];
 for(const [answer,reason] of cases){
  const {binding}=fixture({createAdapter:null,effectGate:createEffectGate(),
   createSessionAuth:()=>({humanIdentity:async()=>{if(answer instanceof Error)throw answer;return answer;},identity:async()=>good,logout:async()=>({})})});
  try{
   assert.equal(binding.restoreFailure(),null,"nothing has failed before a restore is tried");
   assert.equal(await binding.restoreSession(),reason===null);
   assert.equal(binding.restoreFailure(),reason);
  }finally{await binding.dispose();}
 }
 const expired=fixture({restoredExpiresAt:Date.now()-1});
 try{
  assert.equal(await expired.binding.restoreSession(),false);
  assert.equal(expired.binding.restoreFailure(),"expired");
 }finally{await expired.binding.dispose();}
});

// A proof that cannot run at all said only "proof_error", which does not separate a page that drifted off the site, or one
// that is already gone, from an application answer the proof could not use. The two the product can tell apart name themselves.
test("a restore whose proof could not run names the gate that stopped it",async()=>{
 const good={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 const offSite=fixture();
 offSite.state.origin="https://elsewhere.example.test";
 try{
  assert.equal(await offSite.binding.restoreSession(),false);
  assert.equal(offSite.binding.restoreFailure(),"proof_origin","the page was not on the site the proof is for");
 }finally{await offSite.binding.dispose();}
 const gone=fixture({createAdapter:null,effectGate:createEffectGate(),
  createSessionAuth:()=>({humanIdentity:async()=>{throw new Error("secret token abc");},identity:async()=>good,logout:async()=>({})})});
 gone.page.isClosed=()=>true;
 try{
  assert.equal(await gone.binding.restoreSession(),false);
  assert.equal(gone.binding.restoreFailure(),"proof_page_closed","the page the proof needed had already gone");
 }finally{await gone.binding.dispose();}
});

// An open page whose identity read threw said only "proof_error". What the read threw, as one fixed word chosen from the
// product's own failure messages and the browser's navigation failure, tells a session the application refused from a page
// that was still loading. An unknown message stays proof_error, and no message text is ever reported.
test("a restore whose identity read threw names what kind of failure it was",async()=>{
 const good={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 const cases=[
  ["page.evaluate: SyntaxError: Unexpected token '<', \"<!DOCTYPE secret-token-abc\" is not valid JSON","proof_parse"],
  ["page.evaluate: Error: Response too large","proof_parse"],
  ["page.evaluate: Error: Invalid response type secret-token-abc","proof_response_type"],
  ["page.evaluate: Error: Invalid native auth state","proof_auth_state"],
  ["page.evaluate: Error: Native upstream unavailable","proof_upstream"],
  ["page.evaluate: Error: Build unavailable","proof_build"],
  ["page.evaluate: Error: Unsupported product build","proof_build"],
  ["page.evaluate: Error: OPERATION_UNAVAILABLE_ON_BUILD","proof_operation_unavailable"],
  ["page.evaluate: Execution context was destroyed, most likely because of a navigation","proof_navigated"],
  ["secret token abc","proof_error"]
 ];
 for(const [text,reason] of cases){
  const {binding}=fixture({createAdapter:null,effectGate:createEffectGate(),
   createSessionAuth:()=>({humanIdentity:async()=>{throw new Error(text);},identity:async()=>good,logout:async()=>({})})});
  try{
   assert.equal(await binding.restoreSession(),false);
   assert.equal(binding.restoreFailure(),reason,text);
  }finally{await binding.dispose();}
 }
});

// Measured on a real DP: the identity proof ran while the page was still navigating and threw "Execution context was
// destroyed", so a valid saved sign-in was refused as proof_navigated. The page now settles before the proof, and a proof
// that failed only because the page navigated is made again, a few times and never for any other failure. Every attempt is a
// whole proof of the same account; nothing is accepted that the proof does not confirm.
test("a restore whose page was still navigating settles and proves again, a bounded number of times, and only for that",async()=>{
 const good={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 const navigated=()=>new Error("page.evaluate: Execution context was destroyed, most likely because of a navigation");
 const run=async(failures,failure=navigated)=>{
  const order=[];let proofs=0;
  const outcomes=[];
  const {binding,page}=fixture({createAdapter:null,effectGate:createEffectGate(),
   createSessionAuth:()=>({humanIdentity:async()=>{order.push("proof");proofs++;if(proofs<=failures)throw failure();return good;},identity:async()=>good,logout:async()=>({})})});
  page.waitForLoadState=async()=>{order.push("settle");};
  try{return {ok:await binding.restoreSession(),reason:binding.restoreFailure(),order,proofs:()=>proofs};}finally{await binding.dispose();}
 };
 const twice=await run(2);
 assert.equal(twice.ok,true,"a page that stopped navigating is proved and accepted");
 assert.equal(twice.reason,null);
 assert.deepEqual(twice.order,["settle","proof","settle","proof","settle","proof","settle"],"the page settles before every proof");
 const always=await run(99);
 assert.equal(always.ok,false);
 assert.equal(always.reason,"proof_navigated");
 assert.equal(always.proofs(),3,"the proof is made three times at most");
 const other=await run(99,()=>new Error("secret token abc"));
 assert.equal(other.ok,false);
 assert.equal(other.reason,"proof_error");
 assert.equal(other.proofs(),1,"a failure that is not a navigation is not made again");
});

async function assertFailedHandback(binding,reason,closed){
 const restored=await binding.restoreSession();
 const refusal=binding.restoreFailure();
 const available=binding.surface==="browser"
  ?binding.browserControlAvailable()
  :(await binding.proof.status()).authenticated;
 const handback=await binding.returnControl();
 assert.ok(!JSON.stringify([restored,refusal,available,handback]).includes("secret token abc"));
 assert.equal(restored,false);
 assert.equal(refusal,reason);
 assert.equal(handback,false);
 assert.equal(available,false);
 assert.equal(closed(),1);
}

test("a restore whose hand-back is refused names the hand-back step",async()=>{
 const good={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 const cases=[
  [{revokeHuman:async()=>false},"revoke_refused"],
  [{identity:async()=>({authenticated:false})},"identity_unverified"],
  [{identity:async()=>({...good,binding:"b".repeat(64)})},"identity_changed"],
  [{revokeHuman:async()=>{throw new Error("secret token abc");}},"handback_revoke_error"],
  [{identity:async()=>{throw new Error("secret token abc");}},"handback_identity_error"],
  [{onControlVerified:()=>{throw new Error("secret token abc");}},"handback_activate_error"]
 ];
 for(const [override,reason] of cases){
  const {binding,state}=fixture({createAdapter:null,effectGate:createEffectGate(),
   ...(override.revokeHuman?{revokeHuman:override.revokeHuman}:{}),
   ...(override.onControlVerified?{onControlVerified:override.onControlVerified}:{}),
   createSessionAuth:()=>({humanIdentity:async()=>good,identity:override.identity??(async()=>good),logout:async()=>({})})});
  try{
   await assertFailedHandback(binding,reason,()=>state.closed);
  }finally{await binding.dispose();}
 }
});

test("a restore of a registered generic site names the generic hand-back step, and a throw closes the binding",async t=>{
 const cases=[
  [{revokeHuman:async()=>false},"revoke_refused"],
  [{revokeHuman:async()=>{throw new Error("secret token abc");}},"handback_revoke_error"],
  [{onControlVerified:()=>{throw new Error("secret token abc");}},"handback_activate_error"],
  [{},"handback_tabs_error"]
 ];
 for(const [override,reason] of cases){
  await t.test(reason,async()=>{
   const {context,open}=tabFixture();
   const page=open(origin);
   const tabs=createNativePageRegistry(context,origin);
   let closeAttempts=0;
   if(reason==="handback_tabs_error"){
    const authentication=open("https://idp.invalid/confirm",page);
    authentication.close=async()=>{closeAttempts++;throw new Error("secret token abc");};
   }
   page.evaluate=async()=>true;
   page.locator=()=>({count:async()=>0,evaluateAll:async()=>0});
   page.waitForLoadState=async()=>{};
   let closed=0;
   const binding=bindPlaywrightSession({page,origin,context,tabs,generic:true,registeredSite:true,effectGate:createEffectGate(),
    revokeHuman:async()=>true,closeBrowser:async()=>{closed++;},loginTtlMs:30000,sessionTtlMs:30000,...override});
   try{
    await assertFailedHandback(binding,reason,()=>closed);
    if(reason==="handback_tabs_error")assert.equal(closeAttempts,1);
   }finally{await binding.dispose();}
  });
 }
});

test("restored DP session keeps human control when the initial identity proof fails",async()=>{
 let revocations=0,proofs=0,ready=false;
 const identity={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 const {binding}=fixture({
  createAdapter:null,
  effectGate:createEffectGate(),
  createSessionAuth:()=>({
   humanIdentity:async()=>{proofs++;return {...identity,identity_match:ready};},
   identity:async()=>identity,
   logout:async()=>({})
  }),
  revokeHuman:async()=>{revocations++;return true;}
 });
 try{
  assert.equal(await binding.restoreSession(),false);
  assert.equal(proofs,1);
  assert.equal(revocations,0);
  assert.equal(await binding.captureState(),null);
  ready=true;
  assert.equal(await binding.humanReady(),true);
  assert.equal(await binding.returnControl(),true);
  assert.equal(revocations,1);
 }finally{await binding.dispose();}
});

test("capture reads scoped storage only in AI phase and tolerates snapshot failures",async()=>{
 let reads=0,stateError=false;
 const cookie={name:"sid",value:"synthetic",domain:"fixture.invalid",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"};
 const storage={origin,localStorage:[{name:"token",value:"synthetic"}]};
 const {binding,state}=fixture({context:{storageState:async()=>{
  reads++;
  if(stateError)throw Error("synthetic");
  return {cookies:[cookie,{...cookie,domain:"foreign.invalid"}],
   origins:[storage,{...storage,origin:"https://foreign.invalid"}]};
 }}});
 try{
  assert.equal(await binding.captureState(),null);
  assert.equal(reads,0);
  assert.equal(await binding.returnControl(),true);
  const evaluations=state.evaluations.length;
  assert.deepEqual(await binding.captureState(),{cookies:[cookie],origins:[storage]});
  stateError=true;
  assert.equal(await binding.captureState(),null);
  assert.equal(reads,2);
  assert.equal(state.evaluations.length,evaluations);
 }finally{await binding.dispose();}
 assert.equal(await binding.captureState(),null);
});

test("DP idle persistence captures before teardown and preserves the upstream login",async()=>{
 const cookie={name:"sid",value:"synthetic",domain:"fixture.invalid",path:"/",expires:-1};
 let captured;
 const {binding,state}=fixture({idleTtlMs:20,context:{storageState:async()=>({cookies:[cookie],origins:[]})},
   beforeIdleClose:async handle=>{captured=await handle.captureState();return !!captured;}});
 const cleanup=once(state.notifications,"cleanup");
 const keepAlive=setTimeout(()=>{},1000);
 try{
   assert.equal(await binding.returnControl(),true);
   await cleanup;
   assert.equal(captured.cookies.length,1);
   assert.equal(state.auth,true);
   assert.equal(state.evaluations.includes("logout"),false);
 }finally{clearTimeout(keepAlive);await binding.dispose();}
});

test("DP restore retains the earlier absolute deadline and explicit logout still reaches the native session",async()=>{
 const restoredExpiresAt=Date.now()+10000;
 const {binding,state}=fixture({restoredExpiresAt,beforeIdleClose:async()=>false});
 try{
   assert.equal(await binding.restoreSession(),true);
   assert.equal(binding.sessionExpiresAt(),restoredExpiresAt);
   binding.preserveSession();
   assert.equal((await binding.logoutCurrent()).native_logout_verified,true);
   assert.equal(state.auth,false);
 }finally{await binding.dispose();}
 const expired=fixture({restoredExpiresAt:Date.now()-1});
 try{
   assert.equal(await expired.binding.restoreSession(),false);
   assert.deepEqual(expired.state.evaluations,[]);
 }finally{await expired.binding.dispose();}
});

test("restore of a snapshot without a native expiry is not treated as expired",async()=>{
 const unlimited=fixture({restoredExpiresAt:null,beforeIdleClose:async()=>false});
 try{
   assert.equal(await unlimited.binding.restoreSession(),true);
 }finally{await unlimited.binding.dispose();}
});

test("original file streaming keeps the marked response private and refuses truncation and redirects",async()=>{
 const url=origin+"/image.png?v=opaque";
 const body=Buffer.from([0,255,42,128]);
 for(const [status,length,outcome] of [[200,4,"OK"],[200,5,"DOWNLOAD_FAILED"],
   [302,4,"DOWNLOAD_FAILED"],[401,4,"AUTH_REQUIRED"]]){
   const cdp=new EventEmitter(),calls=[];
   let request;
   cdp.send=async(method,args)=>{
     calls.push({method,args});
     if(method==="Fetch.continueRequest")queueMicrotask(()=>cdp.emit("Fetch.requestPaused",{
       requestId:"file",request,responseStatusCode:status,
       responseHeaders:[{name:"Content-Type",value:"image/png"},{name:"Content-Length",value:String(length)}]
     }));
     if(method==="Fetch.takeResponseBodyAsStream")return {stream:"response"};
     if(method==="IO.read")return {data:body.toString("base64"),base64Encoded:true,eof:true};
   };
   cdp.detach=async()=>{};
   const frame={page:()=>({}),evaluate:async(_callback,{marker})=>{
     request={url,method:"GET",headers:{Accept:marker}};
     cdp.emit("Fetch.requestPaused",{requestId:"file",request,resourceType:"XHR"});
   }};
   const got=[];let aborted=0;
   const receive=async(contract,expected)=>{
     assert.deepEqual([contract,expected],[{url,kind:"image",mime_type:"image/png"},length]);
     return {status:"OK",append:chunk=>{got.push(chunk);return {status:"OK"};},abort:()=>{aborted++;},
       finish:()=>got.reduce((sum,chunk)=>sum+chunk.length,0)===length?{status:"OK"}:{status:"DOWNLOAD_FAILED"}};
   };
   const read=await readOriginalDownload({newCDPSession:async()=>cdp},frame,{url,kind:"image"},500,async()=>null,receive);
   const result=read.finish?read.finish():read;
   assert.equal(result.status??"OK",outcome);
   const continued=calls.find(call=>call.method==="Fetch.continueRequest");
   assert.equal(continued.args.interceptResponse,true);
   assert.notEqual(continued.args.headers[0].value,request.headers.Accept);
   const fulfilled=calls.find(call=>call.method==="Fetch.fulfillRequest");
   if(outcome==="OK"){
     assert.deepEqual(Buffer.concat(got),body);
     assert.equal(aborted,0);
     assert.equal(fulfilled.args.responseCode,204);
     assert.equal(fulfilled.args.body,"");
   }else if(status!==200){
     assert.deepEqual(got,[],"nothing of another answer is taken");
     assert.equal(fulfilled,undefined);
     assert.ok(calls.some(call=>call.method==="Fetch.failRequest"));
   }
 }
});

test("C14 a four-hour idle site saves its sign-in before closing",async t=>{
 t.mock.timers.enable({apis:["setTimeout","Date"],now:Date.now()});
 const hour=60*60*1000;
 const cookie={name:"sid",value:"fixture",domain:"fixture.invalid",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"};
 let saved=null;
 const {binding,state}=fixture({sessionTtlMs:null,idleTtlMs:4*hour,
   context:{storageState:async()=>({cookies:[cookie],origins:[]})},
   beforeIdleClose:async handle=>{saved=await handle.captureState();return !!saved;}});
 try{
   assert.equal(await binding.returnControl(),true);
   t.mock.timers.tick(4*hour-60000);
   assert.equal(state.closed,0);
   assert.equal(saved,null);
   const closed=once(state.notifications,"cleanup");
   t.mock.timers.tick(60001);
   await closed;
   assert.deepEqual(saved,{cookies:[cookie],origins:[]});
   assert.equal(state.closed,1);
   assert.equal(state.auth,true);
   const restored=fixture({sessionTtlMs:null,idleTtlMs:4*hour});
   try{assert.equal(await restored.binding.restoreSession(),true);}
   finally{await restored.binding.dispose();}
 }finally{await binding.dispose();}
});

test("registered browser follows changed login cookies and sends no idle upstream requests",async t=>{
 const hour=3600000,start=Date.now();
 t.mock.timers.enable({apis:["Date","setTimeout"],now:start});
 const cookie=(name,value,expires)=>({name,value,expires,domain:"fixture.invalid",path:"/"});
 const baseline=cookie("preferences","same",start/1000+hour/1000);
 let cookies=[baseline,cookie("login","before",-1)];
 const ends=[];
 const {binding,state}=fixture({registeredSite:true,sessionTtlMs:null,context:{cookies:async()=>cookies},
   onClosed:reason=>ends.push(reason)});
 await binding.captureLoginBaseline();
 cookies=[baseline,cookie("login","after",(start+6*hour)/1000),
   {...cookie("scoped","later",(start+7*hour)/1000),path:"/app"},
   {...cookie("unrelated","other",(start+hour)/1000),domain:"foreign.invalid"}];
 assert.equal(await binding.returnControl(),true);
 state.evaluations.length=0;
 const settle=()=>new Promise(resolve=>setImmediate(resolve));
 // One of the cookies the sign-in set runs out after six hours and the other after seven: the sign-in lasts as long as any does.
 t.mock.timers.tick(6*hour);await settle();
 assert.deepEqual(ends,[]);
 t.mock.timers.tick(hour-60000);await settle();
 assert.deepEqual(ends,[]);
 t.mock.timers.tick(60000);await settle();
 await binding.dispose();
 assert.deepEqual(ends,["UPSTREAM_EXPIRED"]);
 assert.deepEqual(state.evaluations,[]);
});

test("a short-lived cookie beside the sign-in never ends it, and an unreadable jar is looked at again",async t=>{
 const hour=3600000,start=Date.now();
 t.mock.timers.enable({apis:["Date","setTimeout"],now:start});
 const cookie=(name,expires)=>({name,value:name,expires,domain:"fixture.invalid",path:"/"});
 const settle=()=>new Promise(resolve=>setImmediate(resolve));
 let cookies=[],broken=false;
 const ends=[],context={cookies:async()=>{if(broken)throw Error("fixture");return cookies;},storageState:async()=>({cookies,origins:[]})};
 const {binding}=fixture({registeredSite:true,sessionTtlMs:null,context,onClosed:reason=>ends.push(reason)});
 await binding.captureLoginBaseline();
 cookies=[cookie("sso-state",(start+240000)/1000),cookie("renewed",(start+2*hour)/1000)];
 assert.equal(await binding.returnControl(),true);
 // Four minutes after the sign-in its one-time state is gone.
 cookies=[cookie("renewed",(start+2*hour)/1000)];
 t.mock.timers.tick(300000);await settle();
 assert.deepEqual(ends,[]);
 assert.equal((await binding.captureState()).upstreamExpiresAt,start+2*hour);
 broken=true;
 t.mock.timers.tick(2*hour);await settle();
 assert.deepEqual(ends,[],"an unreadable jar is no expiry");
 broken=false;
 t.mock.timers.tick(30000);await settle();
 assert.deepEqual(ends,["UPSTREAM_EXPIRED"]);
 await binding.dispose();
 // A sign-in that is a cookie without an end is not ended by a cookie that has one.
 cookies=[];
 const other=[],second=fixture({registeredSite:true,sessionTtlMs:null,context,onClosed:reason=>other.push(reason)}).binding;
 await second.captureLoginBaseline();
 cookies=[cookie("session",-1),cookie("marker",Date.now()/1000+60)];
 assert.equal(await second.returnControl(),true);
 assert.equal((await second.captureState()).upstreamExpiresAt,null);
 t.mock.timers.tick(24*hour);await settle();
 assert.deepEqual(other,[]);
 await second.dispose();
});

for(const ending of ["expires","is removed"])test(`registered browser follows a sliding login cookie until it ${ending}`,async t=>{
 const hour=3600000,start=Date.now();
 t.mock.timers.enable({apis:["Date","setTimeout"],now:start});
 const cookie=(value,expires)=>({name:"login",value,expires,domain:"fixture.invalid",path:"/"});
 let cookies=[];
 const ends=[];
 const {binding,state}=fixture({registeredSite:true,sessionTtlMs:null,context:{cookies:async()=>cookies},
   onClosed:reason=>ends.push(reason)});
 await binding.captureLoginBaseline();
 cookies=[cookie("signed-in",(start+hour)/1000)];
 assert.equal(await binding.returnControl(),true);
 state.evaluations.length=0;
 // The site slid its own cookie while the member used it; Reach only reads the browser's cookie jar.
 cookies=[cookie("signed-in",(start+3*hour)/1000)];
 t.mock.timers.tick(hour);
 await new Promise(resolve=>setImmediate(resolve));
 assert.deepEqual(ends,[]);
 if(ending==="is removed"){
   cookies=[];
   t.mock.timers.tick(2*hour);
 }else t.mock.timers.tick(2*hour);
 await new Promise(resolve=>setImmediate(resolve));
 await binding.dispose();
 assert.deepEqual(ends,["UPSTREAM_EXPIRED"]);
 assert.deepEqual(state.evaluations,[]);
});

test("a restored sign-in follows the login cookie the site slides, and is saved with its new end",async t=>{
 const hour=3600000,start=Date.now();
 t.mock.timers.enable({apis:["Date","setTimeout"],now:start});
 const cookie=(value,end)=>({name:"login",value,expires:end/1000,domain:"fixture.invalid",path:"/",httpOnly:true,secure:true,sameSite:"Lax"});
 let cookies=[];
 const context={cookies:async()=>cookies,storageState:async()=>({cookies,origins:[]})};
 const settle=()=>new Promise(resolve=>setImmediate(resolve));
 const first=fixture({registeredSite:true,sessionTtlMs:null,context});
 await first.binding.captureLoginBaseline();
 cookies=[cookie("signed-in",start+hour)];
 assert.equal(await first.binding.returnControl(),true);
 // The person moves the mouse: the site slides its cookie, and what is saved then knows the new end.
 cookies=[cookie("signed-in",start+2*hour)];
 const saved=await first.binding.captureState();
 assert.equal(saved.upstreamExpiresAt,start+2*hour);
 await first.binding.dispose();
 const restore=state=>{
  const ends=[],made=fixture({registeredSite:true,sessionTtlMs:null,context,onClosed:reason=>ends.push(reason),
   restoredUpstreamExpiresAt:state.upstreamExpiresAt,restoredUpstreamKeys:state.upstreamKeys});
  return {...made,ends};
 };
 const again=restore(JSON.parse(JSON.stringify(saved)));
 assert.equal(await again.binding.restoreSession(),true);
 again.state.evaluations.length=0;
 cookies=[cookie("signed-in",start+3*hour)];
 t.mock.timers.tick(2*hour);await settle();
 assert.deepEqual(again.ends,[],"slid while restored");
 assert.equal((await again.binding.captureState()).upstreamExpiresAt,start+3*hour);
 t.mock.timers.tick(hour);await settle();
 assert.deepEqual(again.ends,["UPSTREAM_EXPIRED"]);
 assert.deepEqual(again.state.evaluations,[],"no request of its own");
 await again.binding.dispose();
 // Without usable cookie names the end that was saved is all there is.
 for(const upstreamKeys of [undefined,null,[],"login",[1],["x".repeat(5000)],Array(65).fill("k")]){
  cookies=[cookie("signed-in",Date.now()+5*hour)];
  const old=restore({upstreamExpiresAt:Date.now()+hour,upstreamKeys});
  assert.equal(await old.binding.restoreSession(),true);
  t.mock.timers.tick(hour);await settle();
  assert.deepEqual(old.ends,["UPSTREAM_EXPIRED"]);
  await old.binding.dispose();
 }
});

for(const signal of ["login navigation","navigation 401"])test(`session cookies stay live until ${signal}`,async t=>{
 const hour=3600000;
 t.mock.timers.enable({apis:["Date","setTimeout"],now:Date.now()});
 const page=new EventEmitter(),ends=[];
 let cookies=[],href=origin,form=false;
 page.url=()=>href;
 page.mainFrame=()=>page;
 page.evaluate=async()=>true;
 page.waitForSelector=async()=>{};
 page.locator=()=>({count:async()=>Number(form),evaluateAll:async()=>0});
 const binding=bindPlaywrightSession({page,origin,generic:true,registeredSite:true,effectGate:createEffectGate({adapter:()=>true}),context:{cookies:async()=>cookies},
   loginTtlMs:60000,sessionTtlMs:null,revokeHuman:async()=>true,closeBrowser:async()=>{},
   onClosed:reason=>ends.push(reason)});
 await binding.captureLoginBaseline();
 cookies=[{name:"login",domain:"fixture.invalid",path:"/",value:"only in browser",expires:-1}];
 assert.equal(await binding.returnControl(),true);
 t.mock.timers.tick(48*hour);
 assert.deepEqual(ends,[]);
 const nav=()=>({isNavigationRequest:()=>true}),xhr=()=>({isNavigationRequest:()=>false});
 page.emit("response",{status:()=>401,url:()=>"https://foreign.invalid/login",request:nav});
 page.emit("response",{status:()=>401,url:()=>origin+"/api/one-resource",request:xhr});
 assert.deepEqual(ends,[]);
 if(signal==="login navigation"){
   form=true;href=origin+"/signed-out";
   page.emit("framenavigated",page);
   await new Promise(resolve=>setImmediate(resolve));
 }else page.emit("response",{status:()=>401,url:()=>origin+"/private",request:nav});
 await binding.dispose();
 assert.deepEqual(ends,["UPSTREAM_SIGNED_OUT"]);
});

test("native hand-back settles and retries only a navigation-disrupted identity proof",async()=>{
 const good={authenticated:true,current_user_read:true,identity_match:true,binding:fingerprint};
 for(const [message,failures,attempts,accepted] of [
  ["Execution context was destroyed",1,2,true],
  ["Execution context was destroyed",3,3,false],
  ["Invalid response type",1,1,false]
 ]){
  const order=[];
  let proofs=0;
  const {binding,page}=fixture({createAdapter:null,createSessionAuth:()=>({
   identity:async()=>{
    order.push("proof");
    if(++proofs<=failures)throw Error(message);
    return good;
   },
   logout:async()=>({})
  })});
  page.waitForLoadState=async state=>{assert.equal(state,"networkidle");order.push("settle");};
  try{
   assert.equal(await binding.returnControl(),accepted);
   assert.deepEqual(order,Array.from({length:attempts},()=>["settle","proof"]).flat());
  }finally{await binding.dispose();}
 }
});

test("registered hand-back scopes the build diagnostic to one Work and clears it on close and restore",async t=>{
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 function session(mismatch){
  const {context,open}=tabFixture(),page=open(origin),tabs=createNativePageRegistry(context,origin);
  page.evaluate=async fn=>{
   if(fn!==browserRead)return true;
   if(mismatch)throw Error("page.evaluate: Error: Unsupported product build\n    at browserRead (fixture)");
   return {authenticated:true,current_user_read:true,identity_match:false};
  };
  page.locator=()=>({count:async()=>0,evaluateAll:async()=>0});
  page.waitForLoadState=async()=>{};
  const binding=bindPlaywrightSession({page,origin,context,tabs,generic:true,registeredSite:true,workerOwned:true,
   registeredNativeAccount:"fixture",createRegisteredReads:createRegisteredNativeReads,effectGate:createEffectGate(),
   revokeHuman:async()=>true,closeBrowser:async()=>{},loginTtlMs:30000,sessionTtlMs:30000});
  t.after(()=>binding.dispose());
  const id=tabs.find(page).id;
  return {binding,read:()=>binding.executeRegisteredNativeRead(id,{operation:"ath.query.preview",parameters:{id:"w",start:1,end:2}})};
 }
 const a=session(true);
 assert.deepEqual(await a.read(),{status:"AUTH_REQUIRED"});
 assert.equal(await a.binding.returnControl(),true);
 assert.deepEqual(await a.read(),{status:"UNSUPPORTED_BUILD"});
 assert.equal(a.binding.clearClientState(),true);
 assert.deepEqual(await a.read(),{status:"AUTH_REQUIRED"});
 assert.equal(a.binding.beginReauthentication(),true);
 assert.equal(await a.binding.returnControl(),true);
 assert.deepEqual(await a.read(),{status:"UNSUPPORTED_BUILD"});
 await a.binding.dispose();
 assert.deepEqual(await a.read(),{status:"AUTH_REQUIRED"});
 const b=session(false);
 assert.equal(await b.binding.restoreSession(),true);
 assert.deepEqual(await b.read(),{status:"AUTH_REQUIRED"});
});
