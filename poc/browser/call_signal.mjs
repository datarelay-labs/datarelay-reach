import {AsyncLocalStorage} from "node:async_hooks";

// The end of the call that is being served: its caller cancelled it, or its time is over. The caller was told so and may already
// have gone on, so nothing of the call may reach the page after that. Every place that is about to press, type or navigate asks
// here, however deep below the call it is, and what waits inside the browser for its moment is given the signal itself.
const calls=new AsyncLocalStorage();
export const serveUnder=(signal,run,until=null)=>calls.run({signal,sends:0,until},run);
// How many milliseconds the caller still waits, on `performance.now()`. Without a deadline there is no end to it.
export const callTimeLeft=()=>{const until=calls.getStore()?.until;return until==null?Infinity:until-performance.now();};
export const callEnded=()=>calls.getStore()?.signal?.aborted===true;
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
