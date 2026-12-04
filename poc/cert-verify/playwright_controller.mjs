// Connect the single Gateway's enrollment to the direct Playwright runtime.
// Deployment supplies its independently authenticated owner admission and
// delivery channel. No client can select a DP, account, pin, or effect policy.
import {isIP} from "node:net";
import {allowPlaywrightRequest,reviewedInitializationRead} from "../browser/playwright_policy.mjs";
import {classifyRequest} from "../browser/effect_gate.mjs";
import {settings} from "../browser/target_settings.mjs";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createBrowserReviewChannel} from "../mcp/browser_review_channel.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";

export function createPlaywrightController({resource,authorizeOwner,admit,publishLogin,ownerChannelReady,
  loginTtlMs,sessionTtlMs,idleTtlMs,router:ownerRouter,close:closeOwner,identify,signInPath,loginLink,profileKey,onDiagnostic,openBinding,reviewedReads=[],policyProfile=process.env.ISOC_BROWSER_POLICY||"universal"}){
 const url=new URL(resource);
 const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;
 if(url.protocol!=="https:"||url.pathname!=="/mcp"||url.href!==resource||
    url.username||url.password||url.search||url.hash||
    ![authorizeOwner,admit,publishLogin,ownerChannelReady].every(value=>typeof value==="function")||
    !duration(loginTtlMs)||(sessionTtlMs===null?!duration(idleTtlMs):!duration(sessionTtlMs))||
    (ownerRouter!==undefined&&typeof ownerRouter!=="function")||(closeOwner!==undefined&&typeof closeOwner!=="function")||
    (idleTtlMs!==undefined&&!duration(idleTtlMs))||
    (identify!==undefined&&typeof identify!=="function")||(profileKey!==undefined&&typeof profileKey!=="function")||(onDiagnostic!==undefined&&onDiagnostic!==null&&typeof onDiagnostic!=="function")||(loginLink!==undefined&&typeof loginLink!=="function")||(openBinding!==undefined&&typeof openBinding!=="function"))
   throw Error("Trusted Playwright controller configuration required");
 // Member mode: after a hand-back this same tab returns to the Gateway to finish the OAuth connection.
 const human=createNativeHumanChannel({origin:url.origin,authorizeOwner,onDiagnostic:typeof onDiagnostic==="function"?onDiagnostic:null,continueUrl:typeof loginLink==="function"?"/authorize?continue=1&returned=1":null});
 const review=createBrowserReviewChannel({origin:url.origin,authorizeOwner});
 const approved=new WeakMap(),outstanding=new Set();
 // A native path may itself carry member data or a temporary login identifier.
 const refused=new Set();
 const guardedAllow=request=>{
   const allowed=allowPlaywrightRequest(request);
   if(allowed===true||typeof onDiagnostic!=="function")return allowed;
   try{
     const mode=["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI","CLEANUP","CLOSED"].includes(request.mode)?request.mode:"UNKNOWN";
     const category=classifyRequest(request);
     const key=mode+" "+category;
     if(!refused.has(key)){
       refused.add(key);
       onDiagnostic({kind:"native_policy",reason:"denied",mode,category});
     }
   }catch{}
   return allowed;
 };
 let closed=false;
 return Object.freeze({
   // The owner console (when supplied) is served first on /native-login/owner;
   // every other path reaches the human login channel unchanged.
   nativeLoginRouter:(req,res,next)=>review.router(req,res,async error=>{
     if(error)return next(error);
     if(ownerRouter){
       // This is a display hint only; all review actions recheck owner, binding and generation.
       if(req.method==="GET"&&(req.path==="/member/"||req.path==="/member")){
         try{res.locals.browserReviewAvailable=await review.available(req);}catch{res.locals.browserReviewAvailable=false;}
       }
       return ownerRouter(req,res,ownerError=>ownerError?next(ownerError):human.router(req,res,next));
     }
     return human.router(req,res,next);
   }),
   ready:async options=>!closed&&await ownerChannelReady(options)===true&&!closed,
   approve:async(request,context)=>{
     if(closed||request?.resource!==resource||!(request.signal instanceof AbortSignal)||request.signal.aborted)
       return false;
     // Service mode: `context` carries the member who signed in on the trusted consent page.
     const target=await admit(request,context);
     // A lease taken by admission is owed back on every path that does not end in a live binding.
     let freed=false;
     const release=()=>{if(freed)return;freed=true;outstanding.delete(release);try{target?.release?.();}catch{}};
     if(typeof target?.release==="function")outstanding.add(release);
     const generic=target?.generic===true;
     if(closed||request.signal.aborted||typeof target?.owner!=="string"||!target.owner||
        (generic?(policyProfile!=="universal"||target.account!==undefined):
         (typeof target.account!=="string"||!target.account||target.account.length>256||
          /[\s/\x00-\x1f\x7f]/u.test(target.account)))){release();return false;}
     const {origin,pin,connectAddress,owner,account,captureSurfaces}=target;
     if((generic||identify!==undefined||connectAddress!==undefined)&&!isIP(connectAddress??"")){release();return false;}
     try{if(!settings(origin,pin).pin){release();return false;}}catch{release();return false;}
     if(captureSurfaces!==undefined&&(!Array.isArray(captureSurfaces)||!captureSurfaces.every(value=>typeof value==="string"))){release();return false;}
     const entry={origin,pin,connectAddress,owner,account,generic,captureSurfaces:new Set(captureSurfaces),release,
       profile:profileKey?.(owner)};
     approved.set(request,entry);
     request.signal.addEventListener("abort",()=>{if(approved.get(request)===entry){approved.delete(request);release();}},{once:true});
     return true;
   },
   prepareNativeBinding:async(request,onClosed)=>{
     const target=approved.get(request);
     approved.delete(request);
     if(closed||!target||request.signal.aborted){target?.release();throw Error("Native login admission unavailable");}
     try{
     const open=openBinding??(await import("../browser/playwright_binding.mjs")).openPlaywrightBinding;
     let detachReview=()=>{};
     const binding=await open({reviewedReads,onDiagnostic,policyProfile,...(target.generic?{generic:true}:{}),
       initializationRead:reviewedInitializationRead,origin:target.origin,pin:target.pin,connectAddress:target.connectAddress,account:target.account,
       onClosed:async(...args)=>{detachReview();return onClosed?.(...args);},idleTtlMs:idleTtlMs??null,
       signal:request.signal,loginTtlMs,sessionTtlMs,allowRequest:guardedAllow,
       captureAllowed:surface=>target.captureSurfaces.has(surface),
       attachHuman:async({page,signal,ready:checkReady,loadIssue=null,cancelSignIn,returnControl})=>{
         if(closed||signal.aborted||typeof checkReady!=="function"||typeof cancelSignIn!=="function")
           throw Error("Native login admission unavailable");
         const lease=human.attach({page,signal,owner:target.owner,ready:checkReady,loadIssue,cancelSignIn,returnControl,generic:target.generic});
         try{
           const ready=await publishLogin({owner:target.owner,request_id:request.request_id,
             url:url.origin+"/native-login/"+lease.id+"/",signal:lease.signal});
           if(ready!==true||closed||signal.aborted)throw Error("Native login channel unavailable");
           return lease;
         }catch(error){
           await lease.close();
           throw error;
         }
       }
     });
     if(!target.generic&&identify&&reviewedReads.length)detachReview=review.attach(target.owner,target.origin,binding,
       ()=>!closed&&profileKey?.(target.owner)===target.profile);
     const afterCleanup=fn=>async(...args)=>{
       detachReview();
       const result=await fn(...args);
       target.release();
       return result;
     };
     return Object.freeze({...binding,dispose:afterCleanup(binding.dispose),
       ...(typeof binding.logoutCurrent==="function"?{logoutCurrent:afterCleanup(binding.logoutCurrent)}:{})});
     }catch(error){if(error?.code!=="NATIVE_CLEANUP_INCOMPLETE")target.release();throw error;}
   },
   // Member identification for the trusted consent page (service mode); null in single-owner mode.
   consentIdentify:identify??null,
   consentSignInPath:signInPath??null,
   consentLoginLink:loginLink??null,
   consentAdoptionKey:profileKey??null,
   close:async()=>{closed=true;review.close();for(const release of [...outstanding])release();await human.close();await closeOwner?.();}
 });
}

export async function openPlaywrightRuntime({ownerChannel,...options}){
 const controller=createPlaywrightController({...ownerChannel,resource:options.resource,onDiagnostic:options.onDiagnostic??undefined});
 return openNativeRuntime({...options,controller});
}
