// Private assembly candidate. The user-visible trusted login controller
// remains an independent prerequisite. No default controller, synthetic
// consent fallback, credential input, dynamic module, or public listener.
import {openRemoteGateway} from "../mcp/remote_gateway.mjs";
import {checkRustExecution,openRustExecution} from "./native_execution.mjs";
function unavailable(code){const e=Error(code);e.code=code;return e;}
export async function openNativeRuntime({resource,redirects,controller,port=0,maxSessions=1,maxConnectionsPerMember,maxSitesPerConnection,maxActiveSitesPerConnection,maxActiveSitesPerService,sessionPersistence,
 approvalTimeoutMs=60000,validationTimeoutMs=15000,cleanupTimeoutMs=5000,browserOperationTimeoutMs,
 nativeLoginWaitMs=30000,nativeLoginPollMs=500,consentResumeTtlMs=600000,browserConsent=false,rustProfile="debug",onDiagnostic=null,grantStore=null,memberFingerprint=null,desktopForMember=null}={}){
 if(!controller||["ready","approve","prepareNativeBinding","close"].some(k=>typeof controller[k]!=="function")||
    (controller.consentRouter!==undefined&&typeof controller.consentRouter!=="function")||
    (controller.siteConsentRouter!==undefined&&typeof controller.siteConsentRouter!=="function")||
    (controller.nativeLoginRouter!==undefined&&typeof controller.nativeLoginRouter!=="function")||
    (controller.consentIdentify!==undefined&&controller.consentIdentify!==null&&typeof controller.consentIdentify!=="function")||
    (controller.consentAdoptionKey!==undefined&&controller.consentAdoptionKey!==null&&typeof controller.consentAdoptionKey!=="function")||
    (controller.consentLoginLink!==undefined&&controller.consentLoginLink!==null&&typeof controller.consentLoginLink!=="function"))throw unavailable("TRUSTED_LOGIN_CONTROLLER_REQUIRED");
 if(!Number.isSafeInteger(cleanupTimeoutMs)||cleanupTimeoutMs<1||cleanupTimeoutMs>120000||!Number.isSafeInteger(maxSessions)||maxSessions<1||maxSessions>20||!Number.isSafeInteger(port)||port<0||port>65535)throw unavailable("INVALID_RUNTIME_CONFIG");
 const u=new URL(resource);if(u.protocol!=="https:"||u.username||u.password||u.hash||u.search||u.pathname!=="/mcp"||u.href!==resource||!Array.isArray(redirects)||redirects.length>16)throw unavailable("INVALID_RUNTIME_CONFIG");
 let gateway,closePromise,runtimeStarts=0,state="STARTING",controllerCleanup="NOT_RUN";
 async function closeController(){
   let timer;
   controllerCleanup="PENDING";
   try{
     const closed=await Promise.race([Promise.resolve().then(()=>controller.close()).then(()=>true),
       new Promise(resolve=>{timer=setTimeout(()=>resolve(false),cleanupTimeoutMs);})]);
     if(!closed){controllerCleanup="INCOMPLETE";throw unavailable("TRUSTED_CONTROLLER_CLEANUP_INCOMPLETE");}
     controllerCleanup="ACKNOWLEDGED";
   }catch(e){if(controllerCleanup!=="INCOMPLETE")controllerCleanup="FAILED";throw e;}
   finally{clearTimeout(timer);}
 }
 try{
   if(!await checkRustExecution(rustProfile))throw unavailable("RUST_EXECUTION_UNAVAILABLE");
   const stop=new AbortController();let timer;
   try{
     const ready=await Promise.race([Promise.resolve().then(()=>controller.ready({signal:stop.signal})),new Promise(resolve=>{timer=setTimeout(()=>{stop.abort();resolve(false);},5000);})]);
     if(ready!==true||stop.signal.aborted)throw unavailable("TRUSTED_LOGIN_CONTROLLER_NOT_READY");
   }finally{clearTimeout(timer);stop.abort();}
   // ready only attests controller availability. Actual native identity is
   // independently checked before issuing a code and again before token.
   gateway=await openRemoteGateway({resource,redirects,port,maxSessions,maxConnectionsPerMember,maxSitesPerConnection,maxActiveSitesPerConnection,maxActiveSitesPerService,approvalTimeoutMs,validationTimeoutMs,cleanupTimeoutMs,browserOperationTimeoutMs,nativeLoginWaitMs,nativeLoginPollMs,consentResumeTtlMs,browserConsent,onDiagnostic,
     sessionPersistence,grantStore,memberFingerprint,desktopForMember,desktopLoginRouter:controller.desktopLoginRouter??null,preparePublic:controller.preparePublic??null,prepareRegistered:controller.prepareRegistered??null,revokeSessionState:controller.revokeSessionState,
     consentRouter:controller.consentRouter??null,nativeLoginRouter:controller.nativeLoginRouter??null,siteConsentRouter:controller.siteConsentRouter??null,registry:controller.registry??null,attachWorkingSites:controller.attachWorkingSites??null,
     consentIdentify:controller.consentIdentify??null,consentSignInPath:controller.consentSignInPath??null,consentLoginLink:controller.consentLoginLink??null,adoptionKey:controller.consentAdoptionKey??null,approvedProfileKey:controller.approvedProfileKey??null,matchSiteProfile:controller.matchSiteProfile??null,
     approve:(request,context)=>controller.approve(request,context),
     prepareNativeBinding:(request,onClosed,options)=>controller.prepareNativeBinding(request,onClosed,options),
     createExecutionBackend:(binding,options)=>{runtimeStarts++;return openRustExecution(binding,{...options,profile:rustProfile});}});
   state="RUNNING";
   return Object.freeze({url:gateway.url,audit:()=>gateway.audit(),revokeMember:member=>gateway.revokeMember(member),stats:()=>Object.freeze({runtimeStarts}),
     // Trusted operator only: running transport does not assert a DP session.
     health:()=>Object.freeze({state,transport_running:state==="RUNNING",native_login_verified:false,controller_cleanup:controllerCleanup,cleanup:gateway.cleanupStatus()}),
     close:()=>{
       if(!closePromise){
         state="STOPPING";
         closePromise=(async()=>{
           try{
             try{await gateway.close();}finally{await closeController();}
             if(!gateway.cleanupStatus().complete)throw unavailable("RUNTIME_CLEANUP_INCOMPLETE");
             state="STOPPED";
           }catch(e){state=["RUNTIME_CLEANUP_INCOMPLETE","TRUSTED_CONTROLLER_CLEANUP_INCOMPLETE"].includes(e?.code)?"STOP_INCOMPLETE":"STOP_FAILED";throw e;}
         })();
       }
       return closePromise;
     }});
 }catch(e){try{await gateway?.close();}finally{await closeController();}throw e;}
}
