// Where the time of a slow call went, in the words of the journal and as three numbers in the answer: what the page and its server took,
// what Reach took to read and to check, and the rest. A call that is quick says nothing.
import {createCallTiming,finishCallTiming,runCallTiming} from "../mcp/call_timing.mjs";

export const SLOW_MS=2000;
// The parts of a settle (`settle_*`) are inside these, and are not counted twice.
const PAGE=new Set(["document_wait","page_settle","ready_wait"]);
const READ=new Set(["dom_read","observe_build","authorize","capture_encode","artifact_store"]);
/** The document as its own browser measured it: how long its server took to begin the answer, and how long until it had loaded. */
const documentTimes=()=>{
 const entry=performance.getEntriesByType("navigation")[0];
 if(!entry)return null;
 const whole=value=>Number.isFinite(value)&&value>=0?Math.round(value):null;
 return {response:whole(entry.responseStart-entry.requestStart),loaded:entry.loadEventEnd?whole(entry.loadEventEnd-entry.startTime):null,age:Math.round(performance.now())};
};
async function ofDocument(page,since){
 let timer;
 try{
   const seen=await Promise.race([page.evaluate(documentTimes),new Promise(resolve=>{timer=setTimeout(resolve,300,null);})]);
   // Only a document that this very call brought is a part of its time.
   return seen&&seen.age<=since+50?{...(seen.response===null?{}:{document_response:seen.response}),...(seen.loaded===null?{}:{document_loaded:seen.loaded})}:{};
 }catch{return {};}finally{clearTimeout(timer);}
}
const sum=(phases,names)=>Object.entries(phases).reduce((total,[name,ms])=>names.has(name)?total+ms:total,0);

export async function watchedCall(operation,run,{page=null,note=()=>{},slowMs=SLOW_MS}={}){
 const call=createCallTiming(),began=performance.now();
 const body=await runCallTiming(call,run);
 const total=Math.round(performance.now()-began);
 if(total<slowMs||!body||typeof body!=="object")return body;
 const {phase_ms}=finishCallTiming(call),target=page?.();
 const document=target&&!target.isClosed?.()?await ofDocument(target,total):{};
 const waited=sum(phase_ms,PAGE),read=sum(phase_ms,READ);
 const timing_ms={total,waiting_for_page:Math.min(total,waited),reading:Math.min(total,read),...document};
 note({kind:"slow_call",operation,ms:total,waited:timing_ms.waiting_for_page,read:timing_ms.reading,...document});
 return {...body,data:{...body.data,timing_ms}};
}
