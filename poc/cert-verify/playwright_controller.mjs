// Connect the single Gateway's enrollment to the direct Playwright runtime.
// Deployment supplies its independently authenticated owner admission and
// delivery channel. No client can select a DP, account, pin, or effect policy.
import {allowPlaywrightRequest} from "../browser/playwright_policy.mjs";
import {settings} from "../browser/target_settings.mjs";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";

export function createPlaywrightController({resource,authorizeOwner,admit,publishLogin,ownerChannelReady,
  loginTtlMs,sessionTtlMs,router:ownerRouter,close:closeOwner}){
 const url=new URL(resource);
 if(url.protocol!=="https:"||url.pathname!=="/mcp"||url.href!==resource||
    url.username||url.password||url.search||url.hash||
    ![authorizeOwner,admit,publishLogin,ownerChannelReady].every(value=>typeof value==="function")||
    ![loginTtlMs,sessionTtlMs].every(value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647)||
    (ownerRouter!==undefined&&typeof ownerRouter!=="function")||(closeOwner!==undefined&&typeof closeOwner!=="function"))
   throw Error("Trusted Playwright controller configuration required");
 const human=createNativeHumanChannel({origin:url.origin,authorizeOwner});
 const approved=new WeakMap();
 let closed=false;
 return Object.freeze({
   // The owner console (when supplied) is served first on /native-login/owner;
   // every other path reaches the human login channel unchanged.
   nativeLoginRouter:ownerRouter?(req,res,next)=>ownerRouter(req,res,error=>error?next(error):human.router(req,res,next)):human.router,
   ready:async options=>!closed&&await ownerChannelReady(options)===true&&!closed,
   approve:async request=>{
     if(closed||request?.resource!==resource||!(request.signal instanceof AbortSignal)||request.signal.aborted)
       return false;
     const target=await admit(request);
     if(closed||request.signal.aborted||typeof target?.owner!=="string"||!target.owner||
        typeof target.account!=="string"||!target.account||target.account.length>256||
        /[\s/\x00-\x1f\x7f]/u.test(target.account))return false;
     const {origin,pin,owner,account,captureSurfaces}=target;
     try{if(!settings(origin,pin).pin)return false;}catch{return false;}
     if(captureSurfaces!==undefined&&(!Array.isArray(captureSurfaces)||!captureSurfaces.every(value=>typeof value==="string")))
       return false;
     approved.set(request,{origin,pin,owner,account,captureSurfaces:new Set(captureSurfaces)});
     return true;
   },
   prepareNativeBinding:async(request,onClosed)=>{
     const target=approved.get(request);
     approved.delete(request);
     if(closed||!target||request.signal.aborted)throw Error("Native login admission unavailable");
     const {openPlaywrightBinding}=await import("../browser/playwright_binding.mjs");
     return openPlaywrightBinding({origin:target.origin,pin:target.pin,account:target.account,onClosed,
       signal:request.signal,loginTtlMs,sessionTtlMs,allowRequest:allowPlaywrightRequest,
       captureAllowed:surface=>target.captureSurfaces.has(surface),
       attachHuman:async({page,signal,returnControl})=>{
         if(closed||signal.aborted)throw Error("Native login admission unavailable");
         const lease=human.attach({page,signal,owner:target.owner,returnControl});
         try{
           const ready=await publishLogin({owner:target.owner,request_id:request.request_id,
             url:url.origin+"/native-login/"+lease.id+"/",signal});
           if(ready!==true||closed||signal.aborted)throw Error("Native login channel unavailable");
           return lease;
         }catch(error){
           await lease.close();
           throw error;
         }
       }
     });
   },
   close:async()=>{closed=true;await human.close();await closeOwner?.();}
 });
}

export async function openPlaywrightRuntime({ownerChannel,...options}){
 const controller=createPlaywrightController({...ownerChannel,resource:options.resource});
 return openNativeRuntime({...options,controller});
}
