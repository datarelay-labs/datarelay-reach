// Connect the single Gateway's enrollment to the direct Playwright runtime.
// Deployment supplies its independently authenticated owner admission and
// delivery channel. No client can select a DP, account, pin, or effect policy.
import {isIP} from "node:net";
import {settings} from "../browser/target_settings.mjs";
import {memberConnectionProfile} from "../mcp/browser_workspace.mjs";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";

export function createBrowserController({resource,authorizeOwner,admit,publishLogin,ownerChannelReady,
  loginTtlMs,sessionTtlMs,idleTtlMs,router:ownerRouter,close:closeOwner,identify,signInPath,loginLink,siteConsent,desktopLoginRouter,registry,attachWorkingSites,revokeSessionState,profileKey,matchSiteProfile,resolveDestination,onDiagnostic,openBinding,selectPublicBrowserBackend=()=>"inproc",openPublicWorker,browserSettingsForMember=()=>({})}){
 const url=new URL(resource);
 const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;
 if(url.protocol!=="https:"||url.pathname!=="/mcp"||url.href!==resource||
    url.username||url.password||url.search||url.hash||
    ![authorizeOwner,admit,publishLogin,ownerChannelReady].every(value=>typeof value==="function")||
    !duration(loginTtlMs)||(sessionTtlMs!==null&&!duration(sessionTtlMs))||
    (ownerRouter!==undefined&&typeof ownerRouter!=="function")||(closeOwner!==undefined&&typeof closeOwner!=="function")||
    (idleTtlMs!=null&&!duration(idleTtlMs))||
    (identify!==undefined&&typeof identify!=="function")||(profileKey!==undefined&&typeof profileKey!=="function")||(onDiagnostic!==undefined&&onDiagnostic!==null&&typeof onDiagnostic!=="function")||(loginLink!==undefined&&typeof loginLink!=="function")||(openBinding!==undefined&&typeof openBinding!=="function"))
   throw Error("Trusted Playwright controller configuration required");
 // Member mode: after a hand-back this same tab returns to the Gateway to finish the OAuth connection.
 const human=createNativeHumanChannel({origin:url.origin,authorizeOwner,onDiagnostic:typeof onDiagnostic==="function"?onDiagnostic:null,continueUrl:typeof loginLink==="function"?"/authorize?continue=1&returned=1":null});
 const approved=new WeakMap(),outstanding=new Set();
 let closed=false;
 function attachReauthentication(owner,generic,siteOrigin=null){
   return async details=>{
     if(closed)throw Error("Native reauthentication unavailable");
     const lease=human.attach({...details,owner,secondary:true,generic,origin:siteOrigin});
     return {...lease,url:url.origin+"/native-login/"+lease.id+"/"};
   };
 }
 async function openWithRestore(options,{restoreState,onRestoreResult,beforeIdleClose,preserveOnDispose}={}){
   const lifecycle={...(beforeIdleClose?{beforeIdleClose}:{}),...(preserveOnDispose?{preserveOnDispose}:{})};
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
   // The Universal Browser is the only Web profile. A registry record that carries an account (kind dp) signs in through it
   // like any web application: the account stays in the registry for the product API and never reaches the browser.
   const generic=true;
   return openWithRestore({...browserSettingsForMember(owner),origin:profile.origin,pin:profile.pin,connectAddress:profile.connectAddress,
     resolveDestination,nativeCertificateException:profile.source!=="ca",registeredSite:!!profile.site_id,generic,signal,loginTtlMs,sessionTtlMs,
     idleTtlMs:idleTtlMs??null,onDiagnostic,onClosed:onEnded,attachReauthentication:attachReauthentication(owner,generic,profile.origin),
     attachHuman:async({page,tabs,signal,ready,loadIssue,cancelSignIn,returnControl})=>{
       if(closed||signal.aborted)throw Error("Native login admission unavailable");
       const lease=human.attach({page,tabs,signal,owner,ready,loadIssue,cancelSignIn,
         secondary:true,returnControl:candidate=>verify(()=>returnControl(candidate)),generic,origin:profile.origin});
       onViewer(url.origin+"/native-login/"+lease.id+"/",lease.signal);
       return lease;
     }},restore);
 };
 return Object.freeze({
   ...(desktopLoginRouter?{desktopLoginRouter}:{}),
   // The owner console (when supplied) is served first on /native-login/owner;
   // every other path reaches the human login channel unchanged.
   nativeLoginRouter:async(req,res,next)=>{
    if(ownerRouter)return ownerRouter(req,res,ownerError=>ownerError?next(ownerError):human.router(req,res,next));
    return human.router(req,res,next);
   },
   ...(typeof siteConsent==="function"?{
     registry,attachWorkingSites,prepareRegistered,revokeSessionState,
     ...(registry?{preparePublic:({member,signal,registeredOrigin,onEnded})=>{
       if(closed||signal.aborted)throw Error("Native browser admission unavailable");
       const browserBackend=selectPublicBrowserBackend(member);
       const config={...browserSettingsForMember(member),publicContext:true,generic:true,signal,registeredOrigin,
         resolveDestination,loginTtlMs,sessionTtlMs,idleTtlMs:idleTtlMs??(sessionTtlMs===null?4*60*60*1000:null),onDiagnostic,onClosed:onEnded};
       return browserBackend==="worker"?openPublicWorker({...config,member}):openBinding(config);
     }}:{}),
     siteConsentRouter:sites=>siteConsent({sites,prepare:prepareRegistered,...(typeof onDiagnostic==="function"?{diagnose:onDiagnostic}:{})})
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
       if(closed||request.signal.aborted||!registry||
          typeof target.owner!=="string"||target.owner!==context?.member){release();return false;}
       const entry={connectionOnly:true,profile:memberConnectionProfile,release};
       approved.set(request,entry);
       request.signal.addEventListener("abort",()=>{if(approved.get(request)===entry){approved.delete(request);release();}},{once:true});
       return true;
     }
     const generic=target?.generic===true;
     if(closed||request.signal.aborted||typeof target?.owner!=="string"||!target.owner||
        !generic||target.account!==undefined){release();return false;}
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
       browserControlAvailable:()=>false,dispose:async()=>target.release()
     });
     try{
     const binding=await openWithRestore({...browserSettingsForMember(target.owner),onDiagnostic,registeredSite:target.registeredSite,...(target.generic?{generic:true}:{}),
       resolveDestination,nativeCertificateException:target.nativeCertificateException,origin:target.origin,pin:target.pin,connectAddress:target.connectAddress,account:target.account,
       onClosed:async(...args)=>onClosed?.(...args),idleTtlMs:idleTtlMs??null,
       ...(identify?{attachReauthentication:attachReauthentication(target.owner,target.generic,target.origin)}:{}),
       signal:request.signal,loginTtlMs,sessionTtlMs,allowRequest:()=>true,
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
     const afterCleanup=fn=>async(...args)=>{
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
     for(const release of [...outstanding])release();
     try{await human.close();}finally{await closeOwner?.();}
   }
 });
}
