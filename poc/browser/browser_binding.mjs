// Private direct Playwright allocator for the existing native Gateway binding.
// The composition root supplies its authenticated human channel and effect policy.
import {createExactOriginMatcher,createSiteMatcher,publicSiteMatcher,publicWebUrl} from "./same_site.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {addAbortListener} from "node:events";
import {chromium} from "playwright";
import {mkdtemp,rm,statfs} from "node:fs/promises";
import {join} from "node:path";
import {openNativeTunnelProxy} from "./native_tunnel_proxy.mjs";
import {observeNativeBrowser,observeNativeDownloadHeaders} from "./native_browser_events.mjs";
import {openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {settings} from "./target_settings.mjs";
import {markBrowserProfile,sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createRequestPathLabel} from "./request_path_label.mjs";
import {createFileSpool} from "./file_spool.mjs";
import {createDownloadResponses} from "./file_transfer.mjs";
import {allowUniversalRequest,isPolicyProfile} from "./universal_policy.mjs";
import {prepareRestore,restoreLocalStorage} from "./session_restore.mjs";

export async function openBrowserBinding({origin,pin,connectAddress,nativeCertificateException,resolveDestination,account,generic=false,registeredSite=false,publicContext=false,registeredOrigin=()=>null,allowRequest,attachHuman,attachReauthentication,onClosed=()=>{},
  signal=null,loginTtlMs,sessionTtlMs,idleTtlMs=null,captureAllowed=()=>false,headless=true,onDiagnostic=null,policyProfile="reviewed",createSessionAuth,createReviewedBinding,reviewedOptions,
  restoreState,onRestoreResult,beforeIdleClose,loginRetryDelays=[1000,2500,5000]}){
 const target=publicContext?{origin:null}:settings(origin,pin);
 if((publicContext?(!generic||restoreState!==undefined||beforeIdleClose!==undefined||registeredSite):(!target.pin||typeof attachHuman!=="function"))||typeof allowRequest!=="function"||typeof headless!=="boolean"||
    typeof onClosed!=="function"||!isPolicyProfile(policyProfile)||
    (generic&&(policyProfile!=="universal"||account!==undefined))||(signal!==null&&!(signal instanceof AbortSignal)))
   throw Error("Trusted Playwright allocator configuration required");
 // "universal": destination-bound pass-through, no adapter. "reviewed": the previous product adapter policy.
 const universal=policyProfile==="universal";
 const reviewed=universal?null:createReviewedBinding({target,pin,...reviewedOptions});
 const memory="/dev/shm";
 if((await statfs(memory)).type!==0x01021994)throw Error("Playwright requires tmpfs");
 if(signal?.aborted)throw Error("Playwright allocation cancelled");
 // A crashed or killed earlier Gateway cannot remove its authenticated profile; do it now.
 await sweepStaleBrowserProfiles({root:memory});
 const profile=publicContext?null:await mkdtemp(join(memory,"isoc-playwright-"));
 try{if(profile)await markBrowserProfile(profile);}catch(error){
   await rm(profile,{recursive:true,force:true});
   throw error;
 }
 const downloadResponses=universal?createDownloadResponses():null;
 let spool,proxy,browser,context,page,binding,human,closeResult,mode=publicContext?"AI":"HUMAN",humanVerified=false,humanTenantDigest=null;
 const {isDownloadMarker=()=>false,validateDownload,recovery,reviewedScope,downloads,uploads,effects,createAdapter,reviewPath,projectObject,diagnosticLabels,
   labelPath=createRequestPathLabel()}=reviewed??{};
 const gate=createEffectGate({labelPath,adapter:universal?()=>allowUniversalRequest({mode:"AI"}):request=>isDownloadMarker(request.nativeEffect)?downloads.allow(request):
   reviewedScope.effectTarget(request)?effects.allow(request):
   request.method==="POST"&&reviewedScope.uploadTarget(request.url.href)?uploads.allow(request):
   reviewedScope.allow(request)||allowRequest({...request,mode:"AI"})===true});
 // Keep only bounded non-secret counts, never request payloads or user URLs.
 const recentFailures=[];
 let loginResourceFailed=false;
 // A same-target document/script 5xx (for example a transient edge 522) leaves
 // a healthy viewer on an incomplete login page. Recover with a bounded number
 // of reloads of the login page, only while no sign-in input is visible.
 const loginRetryMax=Math.min(3,loginRetryDelays.length);
 let loginRetries=0,loginRetryPending=false,loginRetryTimer=null,loginPage=null,loginNote=()=>{};
 const loginLoadIssue=()=>loginRetryPending?"retry:"+loginRetries:loginResourceFailed;
 const scheduleLoginRetry=()=>{
   if(loginRetryPending||loginRetries>=loginRetryMax||!loginPage||lifecycle.signal.aborted||mode!=="HUMAN")return;
   const attempt=++loginRetries;
   loginRetryPending=true;
   loginRetryTimer=setTimeout(async()=>{
     let again=true;
     try{
       if(lifecycle.signal.aborted||mode!=="HUMAN"||!loginPage){again=false;return;}
       const visible=await loginPage.locator("input:visible").count().catch(()=>0);
       if(visible>0){again=false;return;}
       loginResourceFailed=false;
       loginNote("login_retry");
       await loginPage.reload({waitUntil:"commit",timeout:15000});
       // Let the reloaded document's scripts settle so a repeated 5xx is seen.
       await loginPage.waitForLoadState("load",{timeout:10000}).catch(()=>{});
     }catch{loginResourceFailed=true;}
     finally{
       loginRetryPending=false;loginRetryTimer=null;
       if(again&&loginResourceFailed)scheduleLoginRetry();
     }
   },loginRetryDelays[attempt-1]);
   loginRetryTimer.unref?.();
 };
 const markLoginFailure=()=>{
   loginResourceFailed=true;
   scheduleLoginRetry();
 };
 const noteRequest=event=>{
   // Retain only binding-local state, never request payloads or user URLs.
   if(event.kind==="browser_request"&&event.mode==="HUMAN"&&event.source==="upstream"&&
      event.status>=500&&["document","script"].includes(event.destination))markLoginFailure();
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
         try{try{await browser?.close();}finally{await proxy?.close();}}
         finally{try{await spool?.close();}finally{if(profile)await rm(profile,{recursive:true,force:true});}}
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
 loginNote=note;
 try{
   requireActive();
   if(universal)spool=await createFileSpool();
   proxy=universal?await openNativeTunnelProxy({origin:target.origin,pin,connectAddress,nativeCertificateException,resolveDestination,publicContext,onDiagnostic:noteRequest}):
     await openPinnedBrowserProxy({origin:target.origin,pin,connectAddress,onDiagnostic:noteRequest,requestMode:()=>mode,onRequestFailure:noteFailure,onLoginResourceError:markLoginFailure,labelPath,diagnosticLabels,
     allowRequest:request=>{
       if(mode==="AI")return gate.allow(request);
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
   // Playwright's proxy username/password also answer origin HTTP challenges.
   // Public contexts supply the relay secret only to Chromium's proxy challenge.
   const browserProxy=publicContext?{server:proxy.proxy.server,bypass:"<-loopback>"}:proxy.proxy;
   const launchOptions={headless,chromiumSandbox:true,proxy:browserProxy,
     handleSIGINT:false,handleSIGTERM:false,handleSIGHUP:false,
     args:[...proxy.args],timeout:15000};
   const contextOptions={serviceWorkers:"block",acceptDownloads:universal};
   if(spool)launchOptions.downloadsPath=spool.downloads;
   if(publicContext){
     // The public process uses a fresh, nonpersistent Chromium context.
     browser=await chromium.launch(launchOptions);
     context=await browser.newContext({...contextOptions,proxy:browserProxy});
   }else context=await chromium.launchPersistentContext(profile,{...launchOptions,...contextOptions});
   requireActive();
   const siteMatcher=publicContext?publicSiteMatcher:generic?createSiteMatcher(target.origin):createExactOriginMatcher(target.origin);
   if(restoreState!==undefined){
     const {cookies,items}=prepareRestore(restoreState,siteMatcher,target.origin);
     try{
       if(cookies.length)await context.addCookies(cookies);
       if(items.length)await context.addInitScript(restoreLocalStorage,items);
     }catch{
       await onRestoreResult?.({outcome:"FAILED",reason:"apply_failed"});
       throw Object.assign(Error("Browser session state could not be applied"),{code:"SESSION_STATE_APPLY_FAILED"});
     }
     requireActive();
   }
   note("browser_started");
   const nativeEvents={origin:target.origin,publicContext,mode:()=>mode,labelPath,downloadResponses,
     onDiagnostic:noteRequest,onFailure:noteFailure,onLoginResourceFailure:markLoginFailure};
   if(universal)observeNativeBrowser(context,nativeEvents);
   const tabs=generic?createNativePageRegistry(context,target.origin,siteMatcher):null;
   page=context.pages()[0]??await context.newPage();
   loginPage=page;
   if(universal){
     await observeNativeDownloadHeaders(context,page,nativeEvents);
     context.on("page",candidate=>void observeNativeDownloadHeaders(context,candidate,nativeEvents).catch(()=>{}));
   }
   page.on("framenavigated",frame=>{if(frame===page.mainFrame())recovery?.documentChanged();});
   if(!tabs)for(const extra of context.pages())if(extra!==page)await extra.close();
   if(!universal)context.on("page",candidate=>{if(candidate!==page)void candidate.close().catch(()=>{});});
   const publicNavigation=new WeakMap();
   if(publicContext){
     const record=(request,outcome)=>{
       if(!request.isNavigationRequest())return;
       try{
         const frame=request.frame();
         if(frame===frame.page().mainFrame())publicNavigation.set(frame.page(),outcome);
       }catch{/* A popup can issue its first request before a frame exists. */}
     };
     context.on("request",request=>{
       const url=publicWebUrl(request.url());
       const site=url&&registeredOrigin(url.origin);
       if(site)record(request,{status:"AUTH_REQUIRED",registered_site_id:site,
         ...(request.method()==="GET"?{registered_url:url.href}:{})});
     });
     context.on("requestfailed",request=>{
       const url=publicWebUrl(request.url());
       if(url&&proxy.destinationDenied(url)&&request.failure()?.errorText==="net::ERR_TUNNEL_CONNECTION_FAILED")
         record(request,{status:"FORBIDDEN",reason:"destination_not_permitted"});
     });
     context.on("response",response=>{
       if(response.status()===403&&response.headers()["x-isoc-destination-denied"]==="1")
         record(response.request(),{status:"FORBIDDEN",reason:"destination_not_permitted"});
     });
     const installPublicAdmission=async candidate=>{
       const session=await context.newCDPSession(candidate);
       let mainFrameId=(await session.send("Page.getFrameTree")).frameTree.frame.id;
       session.on("Fetch.authRequired",({requestId,authChallenge,frameId,resourceType})=>{
         const authChallengeResponse=proxy.challengeCredentials(authChallenge);
         if(authChallenge.source==="Server"&&resourceType==="Document"&&frameId===mainFrameId)
           publicNavigation.set(candidate,{status:"AUTH_REQUIRED",reason:"site_registration_required"});
         void session.send("Fetch.continueWithAuth",{requestId,authChallengeResponse}).catch(()=>{});
       });
       session.on("Page.frameNavigated",({frame})=>{if(!frame.parentId)mainFrameId=frame.id;});
       await session.send("Page.enable");
       session.on("Fetch.requestPaused",({requestId,request,resourceType,frameId})=>{
         const url=publicWebUrl(request.url);
         const site=url&&resourceType==="Document"&&frameId===mainFrameId&&registeredOrigin(url.origin);
         const invalid=/^https?:/iu.test(request.url)&&!url;
         if(resourceType==="Document"&&frameId===mainFrameId&&(site||invalid))
           publicNavigation.set(candidate,site?{status:"AUTH_REQUIRED",registered_site_id:site,
             ...(request.method==="GET"?{registered_url:url.href}:{})}:
             {status:"INVALID_INPUT",reason:"destination_not_permitted"});
         const refuse=site||invalid;
         void session.send(refuse?"Fetch.failRequest":"Fetch.continueRequest",
           {requestId,...(refuse?{errorReason:"BlockedByClient"}:{})}).catch(()=>{});
       });
       await session.send("Fetch.enable",{patterns:[{urlPattern:"*"}],handleAuthRequests:true});
     };
     context.on("page",candidate=>void installPublicAdmission(candidate).catch(()=>{}));
     await installPublicAdmission(page);
   }
   binding=bindPlaywrightSession({page,publicContext,registeredOrigin,
     publicNavigation:candidate=>{const result=publicNavigation.get(candidate);publicNavigation.delete(candidate);return result;},origin:target.origin,account,generic,registeredSite,loginTtlMs,sessionTtlMs,idleTtlMs,siteMatcher,beforeIdleClose,restoredExpiresAt:restoreState?.nativeExpiresAt,
     captureAllowed:universal?()=>true:captureAllowed,createSessionAuth,
     createAdapter,reviewPath,projectObject,onClosed,beforeLogout:()=>{mode="CLEANUP";},
     spool,downloadResponses,validateDownload,context,tabs,policyProfile,effectGate:gate,reviewedScope,downloads,uploads,effects,requestFailures:()=>recentFailures.splice(0),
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
   if(publicContext)return binding;
   const contentLoaded=()=>{
     if(!siteMatcher.contains(page.url()))return;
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
   const attached=Promise.resolve().then(()=>attachHuman({page,tabs,signal:lifecycle.signal,
     ready:binding.humanReady,loadIssue:loginLoadIssue,
     cancelSignIn:binding.cancelHuman,returnControl:async candidate=>{
     await attached;
     return binding.returnControl(candidate);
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
   if(restoreState!==undefined){
     let restored=false,loaded=false;
     try{
       await page.waitForLoadState("domcontentloaded",{timeout:15000});
       requireActive();
       loaded=true;
       restored=await binding.restoreSession();
     }catch{}
     // A failed restore says which step refused it, as one fixed word.
     const reason=restored?undefined:!loaded?"load_failed":binding.restoreFailure?.()??"restore_error";
     try{await onRestoreResult?.(restored?{outcome:"RESTORED"}:{outcome:"FAILED",reason});}catch{}
     if(restored||signal?.aborted)requireActive();
   }
   const reauthenticate=async verify=>{
   requireActive();
   if(!binding.beginReauthentication())throw Error("Native reauthentication unavailable");
   mode="HUMAN";
   loginResourceFailed=false;
   loginRetries=0;
   clearTimeout(loginRetryTimer);loginRetryTimer=null;loginRetryPending=false;
   recentFailures.length=0;
   const candidate=tabs?.app()[0]?.page??tabs?.list()[0]?.page??page;
   loginPage=candidate;
   if(new URL(candidate.url()).origin!==target.origin)
     await candidate.goto(target.origin+"/",{waitUntil:"commit",timeout:15000});
   requireActive();
   const channel=await attachReauthentication({page:candidate,tabs,signal:lifecycle.signal,ready:binding.humanReady,
     loadIssue:loginLoadIssue,cancelSignIn:binding.cancelHuman,
     returnControl:selected=>verify(()=>binding.returnControl(selected))});
   if(lifecycle.signal.aborted){
     await channel?.close?.();
     throw Error("Native reauthentication cancelled");
   }
   human=channel;
   return channel.url;
 };
 return universal&&typeof attachReauthentication==="function"?Object.freeze({...binding,reauthenticate}):binding;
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
