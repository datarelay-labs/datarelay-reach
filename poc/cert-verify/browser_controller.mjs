// Connect the single Gateway's enrollment to the direct Playwright runtime.
// Deployment supplies its independently authenticated owner admission and
// delivery channel. No client can select a DP, account, pin, or effect policy.
import {isIP} from "node:net";
import {settings} from "../browser/target_settings.mjs";
import {memberConnectionProfile} from "../mcp/browser_workspace.mjs";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";

export function createBrowserController({resource,authorizeOwner,admit,publishLogin,ownerChannelReady,
  loginTtlMs,sessionTtlMs,idleTtlMs,router:ownerRouter,close:closeOwner,identify,signInPath,loginLink,siteConsent,registry,attachWorkingSites,revokeSessionState,profileKey,matchSiteProfile,resolveDestination,onDiagnostic,openBinding,loadReviewed,reviewedReads=[],rawReviewedReads,policyProfile=process.env.ISOC_BROWSER_POLICY||"universal"}){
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
 const approved=new WeakMap(),outstanding=new Set();
 let reviewed;
 function reviewedController(){
   return reviewed??=loadReviewed({origin:url.origin,authorizeOwner,onDiagnostic,reviewedReads,rawReviewedReads});
 }
 let closed=false;
 function attachReauthentication(owner,generic,siteOrigin=null){
   return async details=>{
     if(closed)throw Error("Native reauthentication unavailable");
     const lease=human.attach({...details,owner,secondary:true,generic,origin:siteOrigin});
     return {...lease,url:url.origin+"/native-login/"+lease.id+"/"};
   };
 }
 async function openWithRestore(options,{restoreState,onRestoreResult,beforeIdleClose}={}){
   const lifecycle=beforeIdleClose?{beforeIdleClose}:{};
   if(!restoreState)return openBinding({...options,...lifecycle});
   let restored=false,restoreError;
   let binding;
   try{
     binding=await openBinding({...options,...lifecycle,restoreState,onClosed:reason=>{
       if(restored)return options.onClosed?.(reason);
     },onRestoreResult:async result=>{
       restored=result.outcome==="RESTORED";
       try{await onRestoreResult(result);}catch{restoreError=Error("Session state deletion failed");}
     }});
   }catch(error){
     if(error.code!=="SESSION_STATE_APPLY_FAILED"||options.signal?.aborted)throw error;
   }
   if(restored)return binding;
   await binding?.dispose();
   if(restoreError)throw restoreError;
   return openBinding({...options,...lifecycle});
 }
 const prepareRegistered=async({profile,signal,owner,onEnded,onViewer,verify,...restore})=>{
   if(closed||signal.aborted)throw Error("Native login admission unavailable");
   const generic=profile.generic!==false;
   return openWithRestore({origin:profile.origin,pin:profile.pin,connectAddress:profile.connectAddress,
     resolveDestination,nativeCertificateException:profile.source!=="ca",registeredSite:!!profile.site_id,generic,account:profile.account,policyProfile,signal,loginTtlMs,sessionTtlMs,
     idleTtlMs:idleTtlMs??null,onDiagnostic,onClosed:onEnded,attachReauthentication:attachReauthentication(owner,generic,profile.origin),
     attachHuman:async({page,tabs,signal,ready,loadIssue,cancelSignIn,returnControl})=>{
       if(closed||signal.aborted)throw Error("Native login admission unavailable");
       const lease=human.attach({page,tabs,signal,owner,ready,loadIssue,cancelSignIn,
         secondary:true,returnControl:candidate=>verify(()=>returnControl(candidate)),generic,origin:profile.origin});
       onViewer(url.origin+"/native-login/"+lease.id+"/");
       return lease;
     }},restore);
 };
 return Object.freeze({
   // The owner console (when supplied) is served first on /native-login/owner;
   // every other path reaches the human login channel unchanged.
   nativeLoginRouter:async(req,res,next)=>{
    const reviewedProfile=policyProfile==="reviewed"?await reviewedController():null;
    const review=reviewedProfile?.review;
    const route=async error=>{
     if(error)return next(error);
     if(ownerRouter){
       // This is a display hint only; all review actions recheck owner, binding and generation.
       if(req.method==="GET"&&(req.path==="/member/"||req.path==="/member")){
         try{if(await review?.available(req))res.locals.browserReviewPath=reviewedProfile.browserReviewPath;}catch{}
       }
       return ownerRouter(req,res,ownerError=>ownerError?next(ownerError):human.router(req,res,next));
     }
     return human.router(req,res,next);
    };
    return review?review.router(req,res,route):route();
   },
   ...(typeof siteConsent==="function"&&policyProfile==="universal"?{
     registry,attachWorkingSites,prepareRegistered,revokeSessionState,
     ...(registry?{preparePublic:({signal,registeredOrigin,onEnded})=>{
       if(closed||signal.aborted)throw Error("Native browser admission unavailable");
       return openBinding({publicContext:true,generic:true,policyProfile:"universal",signal,registeredOrigin,
         resolveDestination,loginTtlMs,sessionTtlMs,idleTtlMs:idleTtlMs??null,onDiagnostic,onClosed:onEnded});
     }}:{}),
     siteConsentRouter:sites=>siteConsent({sites,prepare:prepareRegistered})
   }:{}),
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
     if(target?.connectionOnly===true){
       if(closed||request.signal.aborted||!registry||policyProfile!=="universal"||
          typeof target.owner!=="string"||target.owner!==context?.member){release();return false;}
       const entry={connectionOnly:true,profile:memberConnectionProfile,release};
       approved.set(request,entry);
       request.signal.addEventListener("abort",()=>{if(approved.get(request)===entry){approved.delete(request);release();}},{once:true});
       return true;
     }
     const generic=target?.generic===true;
     if(closed||request.signal.aborted||typeof target?.owner!=="string"||!target.owner||
        (generic?(policyProfile!=="universal"||target.account!==undefined):
         (typeof target.account!=="string"||!target.account||target.account.length>256||
          /[\s/\x00-\x1f\x7f]/u.test(target.account)))){release();return false;}
     const {origin,pin,connectAddress,owner,account,captureSurfaces,nativeCertificateException}=target;
     if((generic||identify!==undefined||connectAddress!==undefined)&&!isIP(connectAddress??"")){release();return false;}
     try{if(!settings(origin,pin).pin){release();return false;}}catch{release();return false;}
     if(captureSurfaces!==undefined&&(!Array.isArray(captureSurfaces)||!captureSurfaces.every(value=>typeof value==="string"))){release();return false;}
     const entry={origin,pin,connectAddress,owner,account,generic,nativeCertificateException,captureSurfaces:new Set(captureSurfaces),release,
       registeredSite:!!registry,profile:target.profileKey??profileKey?.(owner)};
     approved.set(request,entry);
     request.signal.addEventListener("abort",()=>{if(approved.get(request)===entry){approved.delete(request);release();}},{once:true});
     return true;
   },
   approvedProfileKey:request=>approved.get(request)?.profile,
   prepareNativeBinding:async(request,onClosed,restore)=>{
     const target=approved.get(request);
     approved.delete(request);
     if(closed||!target||request.signal.aborted){target?.release();throw Error("Native login admission unavailable");}
     if(target.connectionOnly)return Object.freeze({
       policyProfile:"universal",browserControlAvailable:()=>false,dispose:async()=>target.release()
     });
     try{
     const {review,guardedAllow,reviewedInitializationRead,contracts=[]}=policyProfile==="reviewed"?await reviewedController():{};
     let detachReview=()=>{};
     const binding=await openWithRestore({reviewedReads:contracts,onDiagnostic,policyProfile,registeredSite:target.registeredSite,...(target.generic?{generic:true}:{}),
       initializationRead:reviewedInitializationRead,...(policyProfile==="universal"?{resolveDestination,nativeCertificateException:target.nativeCertificateException}:{}),origin:target.origin,pin:target.pin,connectAddress:target.connectAddress,account:target.account,
       onClosed:async(...args)=>{detachReview();return onClosed?.(...args);},idleTtlMs:idleTtlMs??null,
       ...(identify?{attachReauthentication:attachReauthentication(target.owner,target.generic,target.origin)}:{}),
       signal:request.signal,loginTtlMs,sessionTtlMs,allowRequest:guardedAllow??(()=>true),
       captureAllowed:surface=>target.captureSurfaces.has(surface),
       attachHuman:async({page,tabs,signal,ready:checkReady,loadIssue=null,cancelSignIn,returnControl})=>{
         if(closed||signal.aborted||typeof checkReady!=="function"||typeof cancelSignIn!=="function")
           throw Error("Native login admission unavailable");
         const lease=human.attach({page,tabs,signal,owner:target.owner,ready:checkReady,loadIssue,cancelSignIn,returnControl,generic:target.generic,origin:target.origin});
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
     },restore);
     if(review&&!target.generic&&identify&&contracts.length)detachReview=review.attach(target.owner,target.origin,binding,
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
   matchSiteProfile,
   close:async()=>{
     closed=true;
     try{(await reviewed)?.review.close();}
     finally{
       for(const release of [...outstanding])release();
       try{await human.close();}finally{await closeOwner?.();}
     }
   }
 });
}
