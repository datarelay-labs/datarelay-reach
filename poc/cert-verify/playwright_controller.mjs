// Trusted composition of browser control with the Universal Browser binding.
import {createBrowserController} from "./browser_controller.mjs";
import {sweepStaleFileSpools} from "../browser/file_spool.mjs";
import {openWorkerBinding} from "../worker-host/binding_proxy.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";

export function createPlaywrightController({openBinding,...options}){
 const members=new Set((process.env.ISOC_BROWSER_WORKER_MEMBERS??"").split(",").map(id=>id.trim()).filter(Boolean));
 const workers=new Set();
 async function openPublicWorker(config){
   if(workers.has(config.member))throw Error("Member browser worker already allocated");
   workers.add(config.member);
   let reserved=true;
   const release=()=>{
     if(!reserved)return;
     reserved=false;
     workers.delete(config.member);
   };
   try{
     const binding=await openWorkerBinding({...config,
       resolveDestination:config.resolveDestination??createDpTargetPolicy().resolveDestination});
     return Object.freeze({...binding,
       disconnect:async()=>{const clean=await binding.disconnect();if(clean)release();return clean;},
       dispose:async()=>{await binding.dispose();release();}
     });
   }catch(error){
     if(error.code!=="NATIVE_CLEANUP_INCOMPLETE")release();
     throw error;
   }
 }
 return createBrowserController({...options,
   ...(members.size?{selectPublicBrowserBackend:member=>members.has(member)?"worker":"inproc",openPublicWorker}:{}),
   openBinding:openBinding??(async config=>(await import("../browser/playwright_binding.mjs")).openPlaywrightBinding(config))});
}

export async function openPlaywrightRuntime({ownerChannel,...options}){
 await sweepStaleFileSpools();
 const controller=createPlaywrightController({...ownerChannel,resource:options.resource,onDiagnostic:options.onDiagnostic??undefined});
 return openNativeRuntime({...options,controller});
}
