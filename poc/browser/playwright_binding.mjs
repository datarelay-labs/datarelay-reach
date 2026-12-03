// Private direct Playwright allocator for the existing native Gateway binding.
// The composition root supplies its authenticated human channel and effect policy.
import {addAbortListener} from "node:events";
import {chromium} from "playwright";
import {mkdtemp,rm,statfs} from "node:fs/promises";
import {join} from "node:path";
import {openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {settings} from "./target_settings.mjs";
import {markBrowserProfile,sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createReviewedEffect} from "./reviewed_effect.mjs";
import {createReviewedUpload} from "./reviewed_upload.mjs";
import {createReviewedDownload,isDownloadMarker} from "./reviewed_download.mjs";
import {createReviewedBrowserScope} from "./reviewed_browser_reads.mjs";

export async function openPlaywrightBinding({origin,pin,connectAddress,account,allowRequest,attachHuman,onClosed=()=>{},
  signal=null,loginTtlMs,sessionTtlMs,idleTtlMs=null,captureAllowed=()=>false,headless=true,reviewedReads=[],onDiagnostic=null}){
 const target=settings(origin,pin);
 if(!target.pin||typeof allowRequest!=="function"||typeof attachHuman!=="function"||typeof headless!=="boolean"||
    typeof onClosed!=="function"||(signal!==null&&!(signal instanceof AbortSignal)))
   throw Error("Trusted Playwright allocator configuration required");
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
 let proxy,context,binding,human,closeResult,mode="HUMAN";
 // The native adapter supplies reviewed AI request contracts. The gate also records what it refused during an action.
 const reviewedScope=createReviewedBrowserScope(reviewedReads,target.origin,pin);
 const downloads=createReviewedDownload({contractFor:reviewedScope.downloadContract});
 const uploads=createReviewedUpload({origin:target.origin,contractFor:reviewedScope.uploadContract});
 const effects=createReviewedEffect({origin:target.origin,contractFor:reviewedScope.effectContract});
 const gate=createEffectGate({adapter:request=>isDownloadMarker(request.nativeEffect)?downloads.allow(request):
   reviewedScope.effectTarget(request)?effects.allow(request):
   request.method==="POST"&&reviewedScope.uploadTarget(request.url.href)?uploads.allow(request):
   reviewedScope.allow(request)||allowRequest({...request,mode:"AI"})===true});
 const lifecycle=new AbortController();
 function requireActive(){
   if(signal?.aborted||lifecycle.signal.aborted)throw Error("Playwright allocation cancelled");
 }
 function closeBrowser(){
   if(closeResult)return closeResult;
   mode="CLOSED";
   gate.close();
   downloads.close();
   uploads.close();
   effects.close();
   reviewedScope.clear();
   lifecycle.abort();
   closeResult=(async()=>{
     try{await human?.close?.();}
     finally{
       try{await context?.close();}
       finally{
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
   proxy=await openPinnedBrowserProxy({origin:target.origin,pin,connectAddress,onDiagnostic,
     allowRequest:request=>mode==="AI"?gate.allow(request):!isDownloadMarker(request.nativeEffect)&&allowRequest({...request,mode}),
     acceptDownload:(request,response)=>mode==="AI"&&downloads.accept(request,response),
     observeUpload:(request,response)=>{if(mode==="AI"){uploads.observe(request,response);effects.observe(request,response);}}});
   requireActive();
   // The Gateway owns signal handling so native logout and ordered cleanup
   // can complete before Playwright terminates Chromium.
   context=await chromium.launchPersistentContext(profile,{headless,chromiumSandbox:true,proxy:proxy.proxy,
     handleSIGINT:false,handleSIGTERM:false,handleSIGHUP:false,
     args:[...proxy.args],serviceWorkers:"block",acceptDownloads:false,timeout:15000});
   requireActive();
   note("browser_started");
   const page=context.pages()[0]??await context.newPage();
   for(const extra of context.pages())if(extra!==page)await extra.close();
   context.on("page",candidate=>{if(candidate!==page)void candidate.close().catch(()=>{});});
   binding=bindPlaywrightSession({page,origin:target.origin,account,loginTtlMs,sessionTtlMs,idleTtlMs,captureAllowed,onClosed,beforeLogout:()=>{mode="CLEANUP";},
     effectGate:gate,reviewedScope,downloads,uploads,effects,onHumanAuthentication:authenticated=>{if(mode==="HUMAN"||mode==="HUMAN_VERIFIED")mode=authenticated?"HUMAN_VERIFIED":"HUMAN";},
     revokeHuman:async()=>{
       if(typeof human?.revoke!=="function"||await human.revoke()!==true)return false;
       mode="AI";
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
     ready:binding.humanReady,cancelSignIn:binding.cancelHuman,returnControl:async()=>{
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
