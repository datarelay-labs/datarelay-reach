import {AsyncLocalStorage} from "node:async_hooks";

// The end of the call that is being served: its caller cancelled it, or its time is over. The caller was told so and may already
// have gone on, so nothing of the call may reach the page after that. Every place that is about to press, type or navigate asks
// here, however deep below the call it is, and what waits inside the browser for its moment is given the signal itself.
const calls=new AsyncLocalStorage();
export const serveUnder=(signal,run)=>calls.run(signal,run);
export const callEnded=()=>calls.getStore()?.aborted===true;
export function ensureCallLives(){if(callEnded())throw Error("The call has ended");}
// The options of a browser operation, with the signal of the call it belongs to.
export function whileCallLives(options={}){
 ensureCallLives();
 const signal=calls.getStore();
 return signal?{...options,signal}:options;
}
