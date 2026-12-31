import {AsyncLocalStorage} from "node:async_hooks";
import {randomUUID} from "node:crypto";

const settlePhases=Object.freeze([
 "settle_requests","settle_request_quiet","settle_content","settle_deferred","settle_quiet","settle_witness"
]);

export const callPhases=Object.freeze([
 "http_receive","authorize","session_lookup","body_parse","route_resolve","queue_wait","browser_dispatch",
 "document_wait","page_settle","ready_wait",...settlePhases,"dom_read","observe_build","capture_encode","artifact_store","response_serialize"
]);
const storage=new AsyncLocalStorage();
const rounded=phases=>Object.fromEntries(callPhases.filter(phase=>Object.hasOwn(phases,phase))
 .map(phase=>[phase,(settlePhases.includes(phase)?Math.floor:Math.round)(phases[phase])]));

export const createCallTiming=(phases={})=>({id:randomUUID(),phases:{...phases}});
export const currentCallTiming=()=>storage.getStore()?.call;
export const runCallTiming=(call,run)=>storage.run({call},run);
export const finishCallTiming=call=>({correlation_id:call.id,phase_ms:rounded(call.phases)});

export function startPhase(phase){
 const scope=storage.getStore();
 if(!scope)return ()=>{};
 const start=performance.now();
 return ()=>{
   const ms=performance.now()-start;
   scope.call.phases[phase]=(scope.call.phases[phase]??0)+ms;
   if(scope.step)scope.step[phase]=(scope.step[phase]??0)+ms;
 };
}

// Each interval belongs to the first blocking condition at the preceding sample.
// The first blocking sample also accounts for its initial probe. Finalization closes
// the last interval. These durations are journal-only, including inside a batch.
export function trackSettleCause(){
 const call=currentCallTiming();
 if(!call)return ()=>{};
 let last=performance.now(),previous;
 return next=>{
   const now=performance.now();
   const phase=previous??next;
   if(phase)call.phases[phase]=(call.phases[phase]??0)+now-last;
   last=now;
   previous=next;
 };
}

export function measurePhase(phase,run){
 const end=startPhase(phase);
 try{
   const result=run();
   if(result instanceof Promise)return result.finally(end);
   end();
   return result;
 }catch(error){end();throw error;}
}

export async function timedStep(run){
 const scope=storage.getStore();
 const step={};
 const result=await storage.run({call:scope?.call??createCallTiming(),step},()=>measurePhase("browser_dispatch",run));
 return {...result,phase_ms:rounded(step)};
}
