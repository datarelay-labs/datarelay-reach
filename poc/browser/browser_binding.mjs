// Private direct Playwright allocator for the existing native Gateway binding.
// The composition root supplies its authenticated human channel and effect policy.
import {createExactOriginMatcher,createSiteMatcher,publicSiteMatcher,publicWebUrl} from "./same_site.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {addAbortListener} from "node:events";
import {chromium} from "playwright";
import {mkdtemp,rm,statfs} from "node:fs/promises";
import {join} from "node:path";
import {openNativeTunnelProxy} from "./native_tunnel_proxy.mjs";
import {openExternalProxy} from "./external_proxy.mjs";
import {observeNativeBrowser,observeNativeDownloadHeaders} from "./native_browser_events.mjs";
import {openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {settings} from "./target_settings.mjs";
import {markBrowserProfile,sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createRequestPathLabel} from "./request_path_label.mjs";
import {createFileSpool} from "./file_spool.mjs";
import {createDownloadResponses} from "./file_transfer.mjs";
import {allowUniversalRequest} from "./universal_policy.mjs";
import {prepareRestore} from "./session_restore.mjs";

export async function openBrowserBinding({origin,pin,connectAddress,nativeCertificateException,resolveDestination,resolveDial,checkRegisteredOrigin,externalProxy=null,workerOwned=false,onWorkerPages,account,registeredNativeAccount,createRegisteredReads,generic=false,registeredSite=false,publicContext=false,registeredOrigin=()=>null,allowRequest,attachHuman,attachReauthentication,onClosed=()=>{},
  signal=null,loginTtlMs,sessionTtlMs,idleTtlMs=null,captureAllowed=()=>false,headless=true,onDiagnostic=null,onDownload,native=null,
  restoreState,onRestoreResult,beforeIdleClose,preserveOnDispose,timezoneId="UTC",locale,loginRetryDelays=[1000,2500,5000]}){
 // A worker owns a public context, or one registered site that signs in through the generic Universal Browser.
 if(workerOwned&&!publicContext&&!(registeredSite&&generic))throw Error("Invalid browser allocation");
 const target=publicContext?{origin:null}:settings(origin,pin);
 if((publicContext?(!generic||restoreState!==undefined||beforeIdleClose!==undefined||registeredSite):(!target.pin||typeof attachHuman!=="function"))||typeof allowRequest!=="function"||typeof headless!=="boolean"||
    typeof onClosed!=="function"||
    (generic&&(native!==null||account!==undefined))||(!generic&&!publicContext&&native===null)||(native!==null&&!publicContext&&typeof native.createSessionAuth!=="function")||(signal!==null&&!(signal instanceof AbortSignal)))
   throw Error("Trusted Playwright allocator configuration required");
 if((registeredNativeAccount!==undefined)!==(typeof createRegisteredReads==="function"))throw Error("Incomplete registered native configuration");
 if(registeredNativeAccount!==undefined&&(!workerOwned||!registeredSite||!generic||publicContext||
    typeof registeredNativeAccount!=="string"||!registeredNativeAccount||registeredNativeAccount.length>256||
    /[\s/\x00-\x1f\x7f]/u.test(registeredNativeAccount)))throw Error("Invalid registered native account");
 // The Universal Browser is a destination-bound pass-through. A Native API carrier (`native`) is only the account-bound
 // transport of the product API operations; it has no Browser UI and no product web routes.
 const universal=native===null;
 const memory="/dev/shm";
 if((await statfs(memory)).type!==0x01021994)throw Error("Playwright requires tmpfs");
 if(signal?.aborted)throw Error("Playwright allocation cancelled");
 // A crashed or killed earlier Gateway cannot remove its authenticated profile; do it now. A worker's profile lives inside
 // the worker's own marked directory, which its supervisor reaps, so a worker neither sweeps nor marks.
 if(!workerOwned)await sweepStaleBrowserProfiles({root:memory});
 const profile=publicContext?null:await mkdtemp(join(workerOwned?process.env.TMPDIR:memory,"isoc-playwright-"));
 try{if(profile&&!workerOwned)await markBrowserProfile(profile);}catch(error){
   await rm(profile,{recursive:true,force:true});
   throw error;
 }
 const downloadResponses=universal?createDownloadResponses():null;
 let spool,proxy,browser,context,page,binding,human,closeResult,mode=publicContext?"AI":"HUMAN",humanVerified=false,humanTenantDigest=null;
 const {createAdapter,createSessionAuth,diagnosticLabels,labelPath=createRequestPathLabel()}=native??{};
 const gate=createEffectGate({labelPath,adapter:universal?()=>allowUniversalRequest({mode:"AI"}):request=>allowRequest({...request,mode:"AI"})===true});
 // Keep only bounded non-secret counts, never request payloads or user URLs.
 const recentFailures=[];
 let loginResourceFailed=false;
 // A same-target document/script 5xx (for example a transient edge 522) leaves
 // a healthy viewer on an incomplete login page. Recover with a bounded number
 // of reloads of the login page, only while no sign-in input is visible.
 const loginRetryMax=Math.min(3,loginRetryDelays.length);
 let loginRetries=0,loginRetryPending=false,loginRetryTimer=null,loginPage=null,loginNote=()=>{};
 // A reload repeats the request the page came from. When that was a sent form it would send what the person typed again, and
 // the product would count every repeat as another sign-in attempt: such a page is left as it is, and the person sees it failed.
 let loginSent=false;
 const loginLoadIssue=()=>loginRetryPending?"retry:"+loginRetries:loginResourceFailed;
 const scheduleLoginRetry=()=>{
   if(loginSent||loginRetryPending||loginRetries>=loginRetryMax||!loginPage||lifecycle.signal.aborted||mode!=="HUMAN")return;
   const attempt=++loginRetries;
   loginRetryPending=true;
   loginRetryTimer=setTimeout(async()=>{
     let again=true;
     try{
       if(loginSent||lifecycle.signal.aborted||mode!=="HUMAN"||!loginPage){again=false;return;}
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
   humanTenantDigest=null;
   gate.close();
   lifecycle.abort();
   closeResult=(async()=>{
     try{
       if(workerOwned)await proxy?.close();
       await human?.close?.();
     }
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
   if(universal)spool=await createFileSpool(workerOwned?process.env.TMPDIR:undefined);
   if(externalProxy&&!(universal&&workerOwned))throw Error("Trusted Playwright allocator configuration required");
   proxy=externalProxy?openExternalProxy({...externalProxy,origin:target.origin,pin,nativeCertificateException,publicContext}):
     universal?await openNativeTunnelProxy({origin:target.origin,pin,connectAddress,nativeCertificateException,resolveDestination,resolveDial,publicContext,onDiagnostic:noteRequest}):
     await openPinnedBrowserProxy({origin:target.origin,pin,connectAddress,onDiagnostic:noteRequest,requestMode:()=>mode,onRequestFailure:noteFailure,onLoginResourceError:markLoginFailure,labelPath,diagnosticLabels,
     allowRequest:request=>{
       if(mode==="AI")return gate.allow(request);
       return allowRequest({...request,mode,humanVerified})===true;
     }});
   requireActive();
   // The Gateway owns signal handling so native logout and ordered cleanup
   // can complete before Playwright terminates Chromium.
   // Playwright's proxy username/password also answer origin HTTP challenges.
   // Public contexts supply the relay secret only to Chromium's proxy challenge.
   const browserProxy=publicContext?{server:proxy.proxy.server,bypass:"<-loopback>"}:proxy.proxy;
   const launchOptions={headless,chromiumSandbox:true,proxy:browserProxy,
     handleSIGINT:false,handleSIGTERM:false,handleSIGHUP:false,
     args:[...proxy.args,...(workerOwned?["--disable-crashpad-for-testing","--disable-quic","--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]:[])],timeout:15000};
   const contextOptions={serviceWorkers:"block",acceptDownloads:universal,timezoneId,...(locale===undefined?{}:{locale})};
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
       // Put in place once, before the first document. A script that ran in every document would bring back what the
       // application removed since: a token it dropped at its own sign-out would be there again on the next page.
       if(items.length){
         const origins=Map.groupBy(items,item=>item.origin);
         await context.setStorageState({cookies:[],origins:[...origins].map(([origin,entries])=>({origin,localStorage:entries.map(({name,value})=>({name,value}))}))});
       }
       if(cookies.length)await context.addCookies(cookies);
     }catch{
       await onRestoreResult?.({outcome:"FAILED",reason:"apply_failed"});
       throw Object.assign(Error("Browser session state could not be applied"),{code:"SESSION_STATE_APPLY_FAILED"});
     }
     requireActive();
   }
   const launched=Math.round(performance.now()-loginStarted);
   note("browser_started");
   const nativeEvents={origin:target.origin,publicContext,mode:()=>mode,labelPath,downloadResponses,
     onDiagnostic:noteRequest,onFailure:noteFailure,onLoginResourceFailure:markLoginFailure,
     onDocumentRequest:(candidate,method)=>{if(candidate===loginPage)loginSent=method!=="GET";}};
   if(universal)observeNativeBrowser(context,nativeEvents);
   const tabs=generic?createNativePageRegistry(context,target.origin,siteMatcher):null;
   page=context.pages()[0]??await context.newPage();
   // Read from the page: what the browser really has, not what it was asked to have.
   const browserSettings=Object.freeze({timezone_id:await page.evaluate(()=>Intl.DateTimeFormat().resolvedOptions().timeZone),locale:locale??await page.evaluate(()=>navigator.language)});
   loginPage=page;
   if(universal){
     await observeNativeDownloadHeaders(context,page,nativeEvents);
     context.on("page",candidate=>void observeNativeDownloadHeaders(context,candidate,nativeEvents).catch(()=>{}));
   }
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
       if(!url||request.failure()?.errorText!=="net::ERR_TUNNEL_CONNECTION_FAILED")return;
       const denied=proxy.destinationDenied(url);
       if(denied===true)record(request,{status:"FORBIDDEN",reason:"destination_not_permitted"});
       // The Core's proxy answers a question on its own connection: the answer is recorded before a caller that
       // awaits `settleDenials` reads the navigation outcome, so no result is decided on a verdict still on its way.
       else if(denied&&typeof denied.then==="function")void denied.then(value=>{
         if(value===true)record(request,{status:"FORBIDDEN",reason:"destination_not_permitted"});
       });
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
       session.on("Fetch.requestPaused",async ({requestId,request,resourceType,frameId})=>{
         const url=publicWebUrl(request.url);
         const mainDocument=resourceType==="Document"&&frameId===mainFrameId;
         let site=null;
         if(url&&mainDocument){
           if(checkRegisteredOrigin)try{site=await checkRegisteredOrigin(url.origin);}catch{site=false;}
           else site=registeredOrigin(url.origin);
         }
         const unavailable=!!checkRegisteredOrigin&&site===false;
         const invalid=/^https?:/iu.test(request.url)&&!url;
         if(resourceType==="Document"&&frameId===mainFrameId&&(site||invalid||unavailable))
           publicNavigation.set(candidate,site?{status:"AUTH_REQUIRED",registered_site_id:site,
             ...(request.method==="GET"?{registered_url:url.href}:{})}:
             {status:unavailable?"FORBIDDEN":"INVALID_INPUT",reason:"destination_not_permitted"});
         const refuse=site||invalid||unavailable;
         void session.send(refuse?"Fetch.failRequest":"Fetch.continueRequest",
           {requestId,...(refuse?{errorReason:"BlockedByClient"}:{})}).catch(()=>{});
       });
       await session.send("Fetch.enable",{patterns:[{urlPattern:"*"}],handleAuthRequests:true});
     };
     context.on("page",candidate=>void installPublicAdmission(candidate).catch(()=>{}));
     await installPublicAdmission(page);
   }
   binding=bindPlaywrightSession({page,browserSettings,publicContext,registeredOrigin,checkRegisteredOrigin,workerOwned,
     publicNavigation:candidate=>{const result=publicNavigation.get(candidate);publicNavigation.delete(candidate);return result;},
     settleDenials:()=>proxy.settleDenials?.(),origin:target.origin,account,registeredNativeAccount,createRegisteredReads,generic,registeredSite,loginTtlMs,sessionTtlMs,idleTtlMs,siteMatcher,beforeIdleClose,preserveOnDispose,restoredExpiresAt:restoreState?.nativeExpiresAt,restoredUpstreamExpiresAt:restoreState?.upstreamExpiresAt,restoredUpstreamKeys:restoreState?.upstreamKeys,restoredSignIn:restoreState??null,
     onProductDiagnostic:event=>onDiagnostic?.(event),
     captureAllowed:universal?()=>true:captureAllowed,createSessionAuth,
     createAdapter,onClosed,beforeLogout:()=>{mode="CLEANUP";},
     ...(headless&&process.platform==="linux"?{frameRest:{}}:{}),
     spool,downloadResponses,context,tabs,onDiagnostic,onDownload,effectGate:gate,requestFailures:()=>recentFailures.splice(0),
     onHumanAuthentication:(authenticated,verified,tenantDigest)=>{
       if(["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED"].includes(mode)){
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
   if(publicContext){
     if(workerOwned&&onWorkerPages){
       let pending=false;
       tabs.subscribe(()=>{
         if(pending)return;
         pending=true;
         queueMicrotask(()=>{pending=false;onWorkerPages(binding.listPages().map(({id})=>id));});
       });
     }
     return binding;
   }
   const contentLoaded=()=>{
     if(!siteMatcher.contains(page.url()))return;
     page.off("domcontentloaded",contentLoaded);
     note("dom_content_loaded");
   };
   page.on("domcontentloaded",contentLoaded);
   // The trusted viewer can show progress as soon as the login document commits.
   // A slow DP script should not prevent the viewer from attaching.
   const openStart=async()=>{
     try{await page.goto(target.origin+"/",{waitUntil:"commit",timeout:15000});}
     catch(error){note(lifecycle.signal.aborted?"document_cancelled":"document_failed");throw error;}
   };
   // A saved sign-in of a site whose product can be asked who is signed in is proven first, and the web application is opened
   // only when it is used (playwright_session.mjs, `restoreIdentity`).
   let bare=restoreState!==undefined&&registeredNativeAccount!==undefined;
   if(bare)try{await binding.openBare();}catch{requireActive();bare=false;}
   if(!bare)await openStart();
   requireActive();
   note("document_committed");
   await binding.captureLoginBaseline();
   requireActive();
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
     const began=performance.now(),times={launched,committed:Math.round(began-loginStarted)-launched};
     if(bare){
       const proven=await binding.restoreIdentity(times).catch(()=>null);
       restored=proven===true;
       loaded=proven!==null;
       // Nothing was decided, or the person has to sign in: either way the application is what is shown from here on. One that does
       // not come ends the allocation, as it does for a first document: the empty one is never looked at in its place.
       if(!restored&&!lifecycle.signal.aborted){
         await openStart();
         await binding.captureLoginBaseline();
         requireActive();
       }
     }
     if(!loaded)try{
       const asked=performance.now();
       await page.waitForLoadState("domcontentloaded",{timeout:15000});
       times.loaded=Math.round(performance.now()-asked);
       requireActive();
       loaded=true;
       restored=await binding.restoreSession(times);
     }catch{}
     // How long the browser took to start and its first document to come; then the proof by the product (`identity`), or the
     // application: how long it took to come, was watched for a sign-in form and to be found ready; and the return to the AI.
     try{onDiagnostic?.({kind:"restore_timed",ms:Math.round(performance.now()-began),...times});}catch{}
     // A failed restore says which step refused it, as one fixed word.
     const reason=restored?undefined:!loaded?"load_failed":binding.restoreFailure?.()??"restore_error";
     try{await onRestoreResult?.(restored?{outcome:"RESTORED",...binding.restoreEvidence?.()}:{outcome:"FAILED",reason});}catch{}
     if(restored||signal?.aborted)requireActive();
   }
   const reauthenticate=async (verify,onViewerSignal,{keep=false,page:wanted=null}={})=>{
   requireActive();
   if(!binding.beginReauthentication({keep}))throw Error("Native reauthentication unavailable");
   mode="HUMAN";
   loginResourceFailed=false;
   loginRetries=0;
   clearTimeout(loginRetryTimer);loginRetryTimer=null;loginRetryPending=false;
   recentFailures.length=0;
   const candidate=(keep&&wanted&&tabs?.find(wanted)?wanted:null)??tabs?.app()[0]?.page??tabs?.list()[0]?.page??page;
   loginPage=candidate;
   // The person gets the application, and never the empty document of a Work that only used the Native API.
   if(!keep&&new URL(candidate.url()).origin!==target.origin||await binding.bareShown(candidate))
     await candidate.goto(target.origin+"/",{waitUntil:"commit",timeout:15000});
   requireActive();
   await binding.captureLoginBaseline();
   requireActive();
   const channel=await attachReauthentication({page:candidate,tabs,signal:lifecycle.signal,ready:binding.humanReady,
     loadIssue:loginLoadIssue,cancelSignIn:binding.cancelHuman,
     returnControl:selected=>verify(()=>binding.returnControl(selected))});
   if(lifecycle.signal.aborted){
     await channel?.close?.();
     throw Error("Native reauthentication cancelled");
   }
   human=channel;
   onViewerSignal?.(channel.signal);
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
