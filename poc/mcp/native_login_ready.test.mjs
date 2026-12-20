import {test} from "node:test";
import assert from "node:assert/strict";
import {bindingReadiness,waitBindingReady,waitNativeReady} from "./native_login_ready.mjs";
// The deadline is generous so that a contended CI runner cannot expire the polling window before the probe is read; deadline behaviour is covered separately with an explicit tiny timeout.
const settings=signal=>({signal,timeoutMs:10000,pollMs:1});
test("waits for native proof, not just a login indicator",async()=>{
 let n=0;const signal=new AbortController().signal;
 assert.equal(await waitNativeReady(async()=>++n<3?{authenticated:false}:{authenticated:true,current_user_read:true},settings(signal)),true);assert.equal(n,3);
 for(const value of [{authenticated:true,current_user_read:false},{authenticated:false,binding_invalid:true},{authenticated:true,current_user_read:true,binding_invalid:true},null]){
  n=0;assert.equal(await waitNativeReady(async()=>{n++;return value;},settings(signal)),false);assert.equal(n,1);
 }
});
test("abort and deadline ignore late successful proof and stop polling",async()=>{
 let n=0,release,started;const c=new AbortController();const start=new Promise(r=>{started=r;});
 const waiting=waitNativeReady(()=>{n++;started();return new Promise(r=>{release=r;});},settings(c.signal));
 await start;c.abort();assert.equal(await waiting,false);release({authenticated:true,current_user_read:true});await new Promise(r=>setImmediate(r));assert.equal(n,1);
 n=0;assert.equal(await waitNativeReady(()=>{n++;return new Promise(()=>{});},{...settings(new AbortController().signal),timeoutMs:10}),false);assert.equal(n,1);
});
test("already aborted or throwing proof cannot grant",async()=>{
 const c=new AbortController();c.abort();let n=0;assert.equal(await waitNativeReady(()=>{n++;},settings(c.signal)),false);assert.equal(n,0);
 assert.equal(await waitNativeReady(()=>{throw Error("fixture failure");},settings(new AbortController().signal)),false);
});

test("native readiness accepts a five-minute login window and no more",async()=>{
 const signal=new AbortController().signal,probe=async()=>({authenticated:true,current_user_read:true});
 assert.equal(await waitNativeReady(probe,{signal,timeoutMs:300000,pollMs:1}),true);
 await assert.rejects(waitNativeReady(probe,{signal,timeoutMs:300001,pollMs:1}),/Invalid trusted readiness configuration/);
});

test("generic binding readiness polls for browser control without consulting native identity",async()=>{
 let probes=0;
 const binding={browserControlAvailable:async()=>++probes===3,proof:{status:()=>assert.fail("DP proof consulted")}};
 assert.equal(await waitBindingReady(()=>bindingReadiness(binding),settings(new AbortController().signal)),true);
 assert.equal(probes,3);
 assert.equal(await bindingReadiness({browserControlAvailable:()=>1}),null);
 assert.equal(await bindingReadiness({proof:{status:async()=>({authenticated:true,current_user_read:false})}}),null);
});
