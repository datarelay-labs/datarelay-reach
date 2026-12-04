import {test} from "node:test";
import assert from "node:assert/strict";
import {createInitializationRecovery} from "./initialization_recovery.mjs";
import {reviewedInitializationRead} from "./playwright_policy.mjs";

const origin="https://fixture.invalid",doc=origin+"/home";
const req=(path="/api/system_info",extra={})=>({url:new URL(path,origin),method:"GET",fetchSite:"same-origin",
 fetchDest:"empty",body:Buffer.alloc(0),...extra});
function fixture(){
 let url=doc,protectedFields=false,calls=[],active=true;
 const page={url:()=>url,locator:()=>({count:async()=>Number(protectedFields)}),
   goto:async(target,options)=>{calls.push([target,options]);url=target;return {ok:()=>true};}};
 const recovery=createInitializationRecovery({origin,approvedDocument:url=>url.href===doc,reviewedRead:reviewedInitializationRead});
 return {page,recovery,calls,active:()=>active,setUrl:v=>{url=v;},protect:()=>{protectedFields=true;},cancel:()=>{active=false;}};
}
test("one initialization GET recovery for a verified read denial; no request replay",async()=>{
 const f=fixture();
 f.recovery.denied(req(),"HUMAN_AUTHENTICATED",doc);
 assert.equal(await f.recovery.recover(f.page,f.active),"REFRESHED");
 assert.equal(f.calls.length,1);
 assert.equal(f.calls[0][0],doc);
 assert.equal(f.calls[0][1].waitUntil,"domcontentloaded");
 assert.ok(f.calls[0][1].timeout<=4000);
 f.recovery.denied(req(),"HUMAN_VERIFIED",doc);
 assert.equal(await f.recovery.recover(f.page,f.active),"SKIPPED");
 assert.equal(f.calls.length,1);
});
test("no recovery for unknown, unsafe, stale, credential or revoked contexts",async()=>{
 const post={method:"POST",contentType:"application/json",body:Buffer.from("{}")};
 for(const [request,mode,url,mutate] of [
  [req("/api/unreviewed"),"HUMAN_AUTHENTICATED",doc],
  [req("/api/unknown",post),"HUMAN_VERIFIED",doc],
  [req("/api/system_info",{method:"DELETE"}),"HUMAN_VERIFIED",doc],
  [req("/local/login/callback",post),"HUMAN_VERIFIED",doc],
  [req("/api/system_info",{fetchSite:"cross-site"}),"HUMAN_VERIFIED",doc],
  [req("/api/system_info",{nativeEffect:"fixture"}),"HUMAN_VERIFIED",doc],
  [req(),"AI",doc],
  [req(),"HUMAN_AUTHENTICATED",origin+"/home?extra=1"],
  [req(),"HUMAN_AUTHENTICATED",doc,f=>f.setUrl(origin+"/other")],
  [req(),"HUMAN_AUTHENTICATED",doc,f=>f.recovery.documentChanged()],
  [req(),"HUMAN_AUTHENTICATED",doc,f=>f.protect()],
  [req(),"HUMAN_AUTHENTICATED",doc,f=>f.cancel()]
 ]){
   const f=fixture();
   f.recovery.denied(request,mode,url);
   mutate?.(f);
   assert.equal(await f.recovery.recover(f.page,f.active),"SKIPPED");
   assert.equal(f.calls.length,0);
 }
});
test("a known reviewed read-only POST is a recovery trigger, not a replay payload",async()=>{
 const f=fixture();
 f.recovery.denied(req("/api/dashboard/chart-data",{method:"POST",contentType:"application/json",
   body:Buffer.from('{"chart":"fixture"}')}),"HUMAN_AUTHENTICATED",doc);
 assert.equal(await f.recovery.recover(f.page,f.active),"REFRESHED");
 assert.equal(f.calls.length,1);
 assert.deepEqual(Object.keys(f.calls[0][1]).sort(),["timeout","waitUntil"]);
});

test("a same-URL document replacement during the recovery eligibility check suppresses refresh",async()=>{
 const f=fixture();
 let finish;
 f.page.locator=()=>({count:()=>new Promise(resolve=>{finish=resolve;})});
 f.recovery.denied(req(),"HUMAN_AUTHENTICATED",doc);
 const recovery=f.recovery.recover(f.page,f.active);
 f.recovery.documentChanged();
 finish(0);
 assert.equal(await recovery,"SKIPPED");
 assert.equal(f.calls.length,0);
});
