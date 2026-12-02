// Wait for a trusted native adapter's proof only. No credential handling,
// UI automation, session export, or caller-provided authentication assertion.
export async function waitNativeReady(probe,{signal,timeoutMs,pollMs}){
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
     if(stopped||signal.aborted||status?.binding_invalid===true)return false;
     if(status?.authenticated===true)return status.current_user_read===true;
     if(status?.authenticated!==false)return false;
     await Promise.race([new Promise(r=>{pollTimer=setTimeout(r,pollMs);}),stop]);
     clearTimeout(pollTimer);
   }
   return false;
 }finally{cancel();clearTimeout(deadline);clearTimeout(pollTimer);signal.removeEventListener("abort",cancel);}
}
