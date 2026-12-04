// Private direct Playwright allocator for the existing native Gateway binding.
// The composition root supplies its authenticated human channel and effect policy.
import {addAbortListener} from "node:events";
import {chromium} from "playwright";
import {mkdtemp,rm,statfs} from "node:fs/promises";
import {join} from "node:path";
import {openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {createDpSessionAuth} from "./dp_session_auth.mjs";
import {createDpAdapter} from "./dp_adapter.mjs";
import {settings} from "./target_settings.mjs";
import {markBrowserProfile,sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createRequestPathLabel} from "./request_path_label.mjs";
import {createReviewedEffect} from "./reviewed_effect.mjs";
import {createReviewedUpload} from "./reviewed_upload.mjs";
import {createReviewedDownload} from "./reviewed_download.mjs";
import {isDownloadMarker} from "./download_format.mjs";
import {createReviewedBrowserScope} from "./reviewed_browser_reads.mjs";
import {createInitializationRecovery} from "./initialization_recovery.mjs";
import {dpBrowserSurfaces} from "./dp_browser_surfaces.mjs";
import {allowUniversalRequest,isPolicyProfile} from "./universal_policy.mjs";

export async function openPlaywrightBinding({origin,pin,connectAddress,account,generic=false,allowRequest,attachHuman,onClosed=()=>{},
  signal=null,loginTtlMs,sessionTtlMs,idleTtlMs=null,captureAllowed=()=>false,headless=true,reviewedReads=[],onDiagnostic=null,initializationRead=()=>false,policyProfile="reviewed"}){
 const target=settings(origin,pin);
 if(!target.pin||typeof allowRequest!=="function"||typeof attachHuman!=="function"||typeof headless!=="boolean"||
    typeof onClosed!=="function"||typeof initializationRead!=="function"||!isPolicyProfile(policyProfile)||
    (generic&&(policyProfile!=="universal"||account!==undefined))||(signal!==null&&!(signal instanceof AbortSignal)))
   throw Error("Trusted Playwright allocator configuration required");
 // "universal": destination-bound pass-through, no adapter. "reviewed": the previous product adapter policy.
 const universal=policyProfile==="universal";
 const memory="/dev/shm";
 if((await statfs(memory)).type!==0x01021994)throw Error("Playwright requires tmpfs");
 if(signal?.aborted)throw Error("Playwright allocation cancelled");
 // A crashed or killed earlier Gateway cannot remove its authenticated profile; do it now.
 await sweepStaleBrowserProfiles({root:memory});
 const profile=await mkdtemp(join(memory,"isoc-playwright-"));
 try{await markBrowserProfile(profile);}catch(error){
   await rm(profile,{recursive:true,force:true});
   throw error;
 }
 let proxy,context,page,binding,human,closeResult,mode="HUMAN",humanVerified=false,humanTenantDigest=null;
 const recovery=universal?null:createInitializationRecovery({origin:target.origin,reviewedRead:initializationRead,
   approvedDocument:url=>!!dpBrowserSurfaces.reviewedLink(url.href,url.href,target.origin,target.origin)});
 // The native adapter supplies reviewed AI request contracts. The gate also records what it refused during an action.
 const reviewedScope=universal?null:createReviewedBrowserScope(reviewedReads,target.origin,pin);
 const downloads=universal?null:createReviewedDownload({contractFor:reviewedScope.downloadContract});
 const uploads=universal?null:createReviewedUpload({origin:target.origin,contractFor:reviewedScope.uploadContract});
 const effects=universal?null:createReviewedEffect({origin:target.origin,contractFor:reviewedScope.effectContract});
 const labelPath=createRequestPathLabel();
 const gate=createEffectGate({labelPath,adapter:universal?()=>allowUniversalRequest({mode:"AI"}):request=>isDownloadMarker(request.nativeEffect)?downloads.allow(request):
   reviewedScope.effectTarget(request)?effects.allow(request):
   request.method==="POST"&&reviewedScope.uploadTarget(request.url.href)?uploads.allow(request):
   reviewedScope.allow(request)||allowRequest({...request,mode:"AI"})===true});
 // Keep only bounded non-secret counts, never request payloads or user URLs.
 const recentFailures=[];
 let loginResourceFailed=false;
 const noteRequest=event=>{
   // A same-target document/script server error can leave a healthy viewer
   // showing an incomplete login page. Retain only a binding-local boolean.
   if(event.kind==="browser_request"&&event.mode==="HUMAN"&&event.source==="upstream"&&
      event.status>=500&&["document","script"].includes(event.destination))loginResourceFailed=true;
   try{onDiagnostic?.(event);}catch{}
 };
 const noteFailure=event=>{
   if(["HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI"].includes(event.mode)){
     recentFailures.push(event);
     if(recentFailures.length>32)recentFailures.shift();
   }
 };
 const lifecycle=new AbortController();
 function requireActive(){
   if(signal?.aborted||lifecycle.signal.aborted)throw Error("Playwright allocation cancelled");
 }
 function closeBrowser(){
   if(closeResult)return closeResult;
   mode="CLOSED";
   recovery?.clear();
   humanTenantDigest=null;
   gate.close();
   downloads?.close();
   uploads?.close();
   effects?.close();
   reviewedScope?.clear();
   lifecycle.abort();
   closeResult=(async()=>{
     try{await human?.close?.();}
     finally{
       try{await context?.close();}
       catch(error){
         if(!universal||!/^browserContext\.close: Target page, context or browser has been closed(?:\r?\n|$)/u.test(error?.message))throw error;
       }finally{
         try{await proxy?.close();}
         finally{await rm(profile,{recursive:true,force:true});}
       }
     }
   })();
   return closeResult;
 }
 function cancel(){
   lifecycle.abort();
   if(binding)void binding.dispose().catch(()=>{});
 }
 signal?.addEventListener("abort",cancel,{once:true});
 const loginStarted=performance.now();
 const note=reason=>{
   try{onDiagnostic?.({kind:"login_render",reason,ms:Math.round(performance.now()-loginStarted)});}catch{}
 };
 try{
   requireActive();
   proxy=await openPinnedBrowserProxy({origin:target.origin,pin,connectAddress,universal,onDiagnostic:noteRequest,requestMode:()=>mode,onRequestFailure:noteFailure,labelPath,
     allowRequest:request=>{
       if(mode==="AI")return gate.allow(request);
       if(universal)return allowUniversalRequest({mode});
       const allowed=!isDownloadMarker(request.nativeEffect)&&!reviewedScope.effectTarget(request)&&
         (humanVerified&&["HUMAN_VERIFIED","VERIFYING"].includes(mode)&&reviewedScope.allowInitialization(request,humanTenantDigest)||
          allowRequest({...request,mode,humanVerified})===true);
       if(!allowed&&page&&!reviewedScope.effectTarget(request))recovery.denied(request,mode,page.url());
       return allowed;
     },
     acceptDownload:(request,response)=>mode==="AI"&&downloads?.accept(request,response)===true,
     observeUpload:(request,response)=>{if(mode==="AI"){uploads?.observe(request,response);effects?.observe(request,response);}}});
   requireActive();
   // The Gateway owns signal handling so native logout and ordered cleanup
   // can complete before Playwright terminates Chromium.
   context=await chromium.launchPersistentContext(profile,{headless,chromiumSandbox:true,proxy:proxy.proxy,
     handleSIGINT:false,handleSIGTERM:false,handleSIGHUP:false,
     args:[...proxy.args],serviceWorkers:"block",acceptDownloads:false,timeout:15000});
   requireActive();
   note("browser_started");
   page=context.pages()[0]??await context.newPage();
   page.on("framenavigated",frame=>{if(frame===page.mainFrame())recovery?.documentChanged();});
   for(const extra of context.pages())if(extra!==page)await extra.close();
   context.on("page",candidate=>{if(candidate!==page)void candidate.close().catch(()=>{});});
   binding=bindPlaywrightSession({page,origin:target.origin,account,generic,loginTtlMs,sessionTtlMs,idleTtlMs,
     captureAllowed:universal?()=>true:captureAllowed,createSessionAuth:generic?undefined:createDpSessionAuth,
     createAdapter:universal?null:createDpAdapter,onClosed,beforeLogout:()=>{mode="CLEANUP";},
     policyProfile,effectGate:gate,reviewedScope,downloads,uploads,effects,requestFailures:()=>recentFailures.splice(0),
     recoverInitialization:async()=>recovery?.recover(page,()=>mode==="VERIFYING"&&!lifecycle.signal.aborted)??"SKIPPED",
     onHumanAuthentication:(authenticated,verified,tenantDigest)=>{
       if(["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED"].includes(mode)){
         if(humanVerified&&!verified)recovery?.documentChanged();
         humanVerified=verified===true;
         humanTenantDigest=humanVerified?tenantDigest:null;
         if(authenticated===null){
           if(mode!=="HUMAN")mode="HUMAN_AUTHENTICATED";
         }else mode=authenticated?(humanVerified?"HUMAN_VERIFIED":"HUMAN_AUTHENTICATED"):"HUMAN";
       }
     },onControlVerified:()=>{mode="AI";humanVerified=false;humanTenantDigest=null;},
     revokeHuman:async()=>{
       if(typeof human?.revoke!=="function"||await human.revoke()!==true)return false;
       mode="VERIFYING";
       return true;
     },closeBrowser});
   const contentLoaded=()=>{
     if(new URL(page.url()).origin!==target.origin)return;
     page.off("domcontentloaded",contentLoaded);
     note("dom_content_loaded");
   };
   page.on("domcontentloaded",contentLoaded);
   // The trusted viewer can show progress as soon as the login document commits.
   // A slow DP script should not prevent the viewer from attaching.
   try{await page.goto(target.origin+"/",{waitUntil:"commit",timeout:15000});}
   catch(error){note(lifecycle.signal.aborted?"document_cancelled":"document_failed");throw error;}
   requireActive();
   note("document_committed");
   const attached=Promise.resolve().then(()=>attachHuman({page,signal:lifecycle.signal,
     ready:binding.humanReady,loadIssue:()=>loginResourceFailed,
     cancelSignIn:binding.cancelHuman,returnControl:async()=>{
     await attached;
     return binding.returnControl();
   }})).then(async channel=>{
     if(lifecycle.signal.aborted){
       await channel?.close?.();
       throw Error("Playwright allocation cancelled");
     }
     human=channel;
   });
   let watchdog;
   try{
     await Promise.race([attached,new Promise((_,reject)=>{
       watchdog=addAbortListener(lifecycle.signal,()=>reject(Error("Playwright allocation cancelled")));
     })]);
   }catch(error){note(lifecycle.signal.aborted?"viewer_cancelled":"viewer_attach_failed");throw error;}
   finally{watchdog?.[Symbol.dispose]();}
   requireActive();
   if(typeof human?.revoke!=="function"||typeof human.close!=="function")
     throw Error("Authenticated human control lease required");
   note("viewer_attached");
   return binding;
 }catch(error){
   try{
     if(binding)await binding.dispose();
     else await closeBrowser();
   }catch(cause){
     throw Object.assign(Error("Native Playwright cleanup incomplete",{cause}),{code:"NATIVE_CLEANUP_INCOMPLETE"});
   }
   throw error;
 }finally{
   signal?.removeEventListener("abort",cancel);
 }
}
