// Stopping the service (systemd stop, Ctrl-C, container stop) must not leave a
// live DP session behind: runtime.close() disposes every owner-bound binding,
// which performs the native logout and removes the browser profile. A signal
// handler therefore drives that close once, within a deadline, and exits with a
// status that says whether cleanup finished. Repeated signals do not restart or
// abort the cleanup that is already running.
export function installGracefulShutdown(runtime,{signals=["SIGTERM","SIGINT"],timeoutMs=30000,
  process:target=process,onResult=()=>{}}={}){
 if(!runtime||typeof runtime.close!=="function"||typeof onResult!=="function"||
    !Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>300000||
    !Array.isArray(signals)||!signals.length||!signals.every(name=>typeof name==="string"&&/^SIG[A-Z0-9]+$/.test(name))||
    typeof target?.on!=="function"||typeof target.off!=="function"||typeof target.exit!=="function")
   throw Error("Trusted shutdown configuration required");
 let stopping=null;
 const handlers=new Map();
 function stop(signal="MANUAL"){
   stopping??=(async()=>{
     let timer,code=1,reason="CLOSE_FAILED";
     try{
       const finished=await Promise.race([
         Promise.resolve().then(()=>runtime.close()).then(()=>true),
         new Promise(resolve=>{timer=setTimeout(()=>resolve(false),timeoutMs);timer.unref?.();})
       ]);
       code=finished?0:1;reason=finished?undefined:"TIMEOUT";
     }catch(error){code=1;reason=typeof error?.code==="string"&&/^[A-Z0-9_]{1,64}$/.test(error.code)?error.code:"CLOSE_FAILED";}
     finally{clearTimeout(timer);}
     // Only the signal name, exit status and a fixed reason code are reported: never session or error detail.
     try{onResult(code===0?{signal,exit_code:code}:{signal,exit_code:code,reason});}catch{}
     target.exit(code);
     return code;
   })();
   return stopping;
 }
 for(const name of signals){
   const handler=()=>{void stop(name);};
   handlers.set(name,handler);
   target.on(name,handler);
 }
 return Object.freeze({stop,dispose:()=>{for(const [name,handler] of handlers)target.off(name,handler);handlers.clear();}});
}
