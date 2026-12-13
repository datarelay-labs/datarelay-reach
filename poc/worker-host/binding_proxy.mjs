import {BrowserWorkerSupervisor} from "./supervisor.mjs";

// Must match the operations the worker accepts for a page (worker_main.mjs).
const pageOperations=Object.freeze(["navigate","observe","ready","act_ref","act_point","batch","scroll","inspect_ref","snapshot","dialog"]);

export function workerFailure({status,dispatched}){
 if(status==="BUSY"||status==="DRAINING")return {status:"BROWSER_BUSY"};
 return {status:"OUTCOME_UNKNOWN",data:{outcome_facts:{dispatched:dispatched===false?false:"unknown"}}};
}

export async function openWorkerBinding({member,signal,onClosed=()=>{},idleTtlMs,sessionTtlMs,
  headless,locale,timezoneId,...policy},supervisor=new BrowserWorkerSupervisor(policy)){
 let pages=new Map(), disposal, retired=false, timer, active=0, idleDue=false;
 let end=Infinity;
 let idle=Infinity;
 function schedule(touch=false){
   if(retired)return;
   if(touch&&Number.isFinite(idleTtlMs))idle=Date.now()+idleTtlMs;
   clearTimeout(timer);
   const due=Math.min(idle,end);
   if(!Number.isFinite(due))return;
   timer=setTimeout(()=>{
     if(idle<end&&active){idleDue=true;return;}
     retire(idle<end?"idle":"error");
   },Math.max(1,due-Date.now()));
   timer.unref();
 }
 function dispose(){
   retired=true;
   clearTimeout(timer);
   signal?.removeEventListener("abort",abort);
   return disposal??=supervisor.close();
 }
 function retire(reason){
   if(retired)return;
   void dispose();
   // Give a completed IPC call its delivery turn before retiring the workspace route.
   setImmediate(()=>{void Promise.resolve().then(()=>onClosed(reason)).catch(()=>{});});
 }
 function abort(){retire("revoked");}
 supervisor.once("exit",()=>retire("error"));
 supervisor.once("bindingEnded",()=>retire("error"));
 signal?.addEventListener("abort",abort,{once:true});
 function update(ids){
   if(!Array.isArray(ids))return;
   pages=new Map(ids.map(id=>[id,pages.get(id)??{
     id,ui:Object.freeze(Object.fromEntries(pageOperations.map(name=>[name,(input,options)=>call(name,id,input,options)])))
   }]));
 }
 supervisor.on("pages",update);
 async function call(op,pageId,input,{signal:callSignal,deadlineMs}={}){
   if(retired)return workerFailure({status:"WORKER_LOST",dispatched:false});
   if(!pages.has(pageId))return {status:"AUTH_REQUIRED"};
   active++;
   let result;
   try{
     const response=await supervisor.request(op,{pageId,input},{signal:callSignal,deadlineMs});
     if(response.status!=="OK")return workerFailure(response);
     update(response.result.pageIds);
     result=response.result.body;
     return result;
   }finally{
     active--;
     if(result?.status==="OK"||idleDue&&!active){idleDue=false;schedule(true);}
   }
 }
 try{
   const response=await supervisor.open(member,{headless,locale,timezoneId},{signal});
   if(response.status==="WORKER_LOST"&&response.dispatched==="unknown")
     throw Object.assign(Error("Browser worker lost during allocation"),{code:"PUBLIC_WORKER_OUTCOME_UNKNOWN"});
   if(response.status!=="OK"||response.result?.status!=="OK"||signal?.aborted||retired)
     throw Error("Browser worker allocation failed");
   const {browserSettings,pageIds}=response.result;
   update(pageIds);
   const ui=pages.values().next().value?.ui;
   if(!ui)throw Error("Browser worker returned no page");
   const binding=Object.freeze({browserBackend:"worker",surface:"browser",browserSettings,ui,
     browserControlAvailable:async()=>!retired&&pages.size>0,
     listPages:()=>retired?[]:[...pages.values()],
     status:()=>({state:retired?"idle":"ready",page_ids:retired?[]:[...pages.keys()],...browserSettings}),
     navigate:ui.navigate,observe:ui.observe,
     disconnect:dispose,dispose:async()=>{if(!await dispose())throw Error("Browser worker cleanup incomplete");}});
   end=Number.isFinite(sessionTtlMs)?Date.now()+sessionTtlMs:Infinity;
   schedule(true);
   return binding;
 }catch(error){
   if(!await dispose())throw Object.assign(Error("Browser worker cleanup incomplete"),{code:"NATIVE_CLEANUP_INCOMPLETE"});
   throw error;
 }
}
