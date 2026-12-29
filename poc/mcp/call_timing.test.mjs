import {test} from "node:test";
import assert from "node:assert/strict";
import {createCallTiming,finishCallTiming,measurePhase,runCallTiming,timedStep} from "./call_timing.mjs";

test("parallel calls keep separate correlation IDs and step measurements",async()=>{
 const entered=Promise.withResolvers();
 const first=createCallTiming(),second=createCallTiming();
 const pending=runCallTiming(first,()=>timedStep(async()=>{
   await entered.promise;
   return measurePhase("dom_read",()=>({status:"OK"}));
 }));
 await runCallTiming(second,()=>measurePhase("queue_wait",()=>entered.resolve()));
 const step=await pending;
 assert.deepEqual(Object.keys(step.phase_ms),["browser_dispatch","dom_read"]);
 const a=finishCallTiming(first),b=finishCallTiming(second);
 assert.match(a.correlation_id,/^[a-f0-9-]{36}$/);
 assert.notEqual(a.correlation_id,b.correlation_id);
 assert.deepEqual(Object.keys(a.phase_ms),["browser_dispatch","dom_read"]);
 assert.deepEqual(Object.keys(b.phase_ms),["queue_wait"]);
 assert.ok(Number.isInteger(a.phase_ms.dom_read));
});
