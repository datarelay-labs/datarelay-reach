import {AsyncLocalStorage} from "node:async_hooks";

// The end of the call that is being served: its caller cancelled it, or its time is over. The caller was told so and may already
// have gone on, so nothing of the call may reach the page after that. Every place that is about to press, type or navigate asks
// here, however deep below the call it is, and what waits inside the browser for its moment is given the signal itself.
const calls=new AsyncLocalStorage();
export const serveUnder=(signal,run,until=null,takeover)=>calls.run({signal,sends:0,until,takeover},run);
export const takingControl=()=>calls.getStore()?.takeover?.aborted===true;
export async function observeWithin(ms,run){
 const parent=calls.getStore(),timer=new AbortController();
 const signal=AbortSignal.any([timer.signal,parent?.signal,parent?.takeover].filter(Boolean));
 const alarm=Number.isFinite(ms)?setTimeout(()=>timer.abort(),ms):null;
 try{
  const result=await serveUnder(signal,run,performance.now()+ms,parent?.takeover);
  return signal.aborted||callTimeLeft()<=0?{status:takingControl()?"HUMAN_CONTROL":"DEADLINE_REACHED"}:result;
 }finally{clearTimeout(alarm);}
}
// How many milliseconds the caller still waits, on `performance.now()`. Without a deadline there is no end to it.
export const callTimeLeft=()=>{const until=calls.getStore()?.until;return until==null?Infinity:until-performance.now();};
// A person who takes control waits for the one action that runs, which ends with its own answer: they may still change their mind,
// and then nothing happened to it. What a call does in parts (the steps of a batch, the keys of a text) stops between two of them.
export function inParts(){const call=calls.getStore();if(call)call.parts=true;}
export const callEnded=()=>calls.getStore()?.signal?.aborted===true||callTimeLeft()<=0||calls.getStore()?.parts===true&&takingControl();
export function ensureCallLives(){if(callEnded())throw Error("The call has ended");noteSend();}
// How many times the call was about to send something to the page. An action that was refused before the first of them did nothing,
// and its answer can say so. `undefined` outside a call.
export function noteSend(){const call=calls.getStore();if(call)call.sends++;}
export const callSends=()=>calls.getStore()?.sends;
// The options of a browser operation, with the signal of the call it belongs to.
export function whileCallLives(options={}){
 ensureCallLives();
 const signal=calls.getStore()?.signal;
 return signal?{...options,signal}:options;
}
