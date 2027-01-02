// null means the binding cannot become ready in this attempt.
function nativeReadiness(status){
 if(status?.binding_invalid===true)return null;
 if(status?.authenticated===true)return status.current_user_read===true?true:null;
 return status?.authenticated===false?false:null;
}
export async function bindingReadiness(binding){
 if(typeof binding.browserControlAvailable!=="function")return nativeReadiness(await binding.proof.status());
 const available=await binding.browserControlAvailable();
 return typeof available==="boolean"?available:null;
}
export function waitNativeReady(probe,options){
 return waitBindingReady(typeof probe==="function"?async()=>nativeReadiness(await probe()):probe,options);
}
export async function waitBindingReady(probe,{signal,timeoutMs,pollMs}){
 if(typeof probe!=="function"||!(signal instanceof AbortSignal)||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>300000||!Number.isSafeInteger(pollMs)||pollMs<1||pollMs>5000)throw Error("Invalid trusted readiness configuration");
 if(signal.aborted)return false;
 let stopped=false,resolveStop,pollTimer;
 const stop=new Promise(r=>{resolveStop=r;});
 const cancel=()=>{stopped=true;resolveStop(null);};
 signal.addEventListener("abort",cancel,{once:true});
 const deadline=setTimeout(cancel,timeoutMs);
 try{
   while(!stopped&&!signal.aborted){
     const status=await Promise.race([Promise.resolve().then(()=>stopped?null:probe()).catch(()=>null),stop]);
     if(stopped||signal.aborted)return false;
     if(status!==false)return status===true;
     await Promise.race([new Promise(r=>{pollTimer=setTimeout(r,pollMs);}),stop]);
     clearTimeout(pollTimer);
   }
   return false;
 }finally{cancel();clearTimeout(deadline);clearTimeout(pollTimer);signal.removeEventListener("abort",cancel);}
}
