import test from "node:test";
import assert from "node:assert/strict";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";
const origin="https://fixture.invalid",pin="a".repeat(64);
function fixture(){
 let phase="VERIFYING",epoch=1,location=origin,identity=pin,reads=0,proofs=0;
 const page={url:()=>location},other={url:()=>origin};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>epoch,isPage:p=>p===page||p===other,
  makeProof:()=>({identityBinding:async(expected,prior)=>{
   proofs++;assert.equal(expected,"fixture");
   return {authenticated:true,current_user_read:true,identity_match:prior===null||prior===identity,...(prior===null?{binding:identity}:{})};
  }}),
  bindIdentity:(raw,account)=>({verify:()=>raw.identityBinding(account,null)}),
  makeDispatcher:bound=>async()=>{
   reads++;const result=await bound.verify();
   return {status:result.identity_match?"OK":"AUTH_REQUIRED"};
  }});
 return {carrier,page,other,ai:()=>phase="AI",human:()=>phase="HUMAN",next:()=>epoch++,foreign:()=>location="https://other.invalid",
  changed:()=>identity="b".repeat(64),reads:()=>reads,proofs:()=>proofs};
}
const input={operation:"ath.query.preview",parameters:{id:"w",start:1,end:2}};
test("only the exact hand-back page and epoch may use the read carrier",async()=>{
 const f=fixture();
 assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 assert.equal(await f.carrier.attach(f.page),true);
 f.ai();
 assert.equal((await f.carrier.execute(f.other,input)).status,"AUTH_REQUIRED");
 assert.equal((await f.carrier.execute(f.page,input)).status,"OK");
 f.next();
 assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 assert.equal(f.reads(),1);
});
test("unknown or write operations cannot reach the read dispatcher",async()=>{
 const f=fixture();assert.equal(await f.carrier.attach(f.page),true);f.ai();
 for(const operation of ["ath.definition.create","ath.run.manual","__proto__","system.version"])
  assert.equal((await f.carrier.execute(f.page,{...input,operation})).status,"UNVERIFIED_OPERATION");
 assert.equal((await f.carrier.execute(f.page,{...input,account:"other"})).status,"INVALID_INPUT");
 assert.equal(f.reads(),0);
});
test("human control, changed native identity and foreign origin refuse reads",async()=>{
 const f=fixture();assert.equal(await f.carrier.attach(f.page),true);f.ai();
 f.changed();assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 f.human();assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 f.ai();f.foreign();assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 assert.equal(f.reads(),1);
});

test("registered browser passes its own query compiler to the public dispatcher",async()=>{
 const page={url:()=>origin};let phase="VERIFYING";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>({status:"OK",data:{id:args.id,window_start:args.start,
   window_end:args.end,reported_total:0,match_observed:false,completeness:"unverified",minimum_hits:2,threshold_met:false}})}),
 });
 assert.equal(await carrier.attach(page),true);phase="AI";
 assert.equal((await carrier.execute(page,input)).status,"OK");
});
