// Private lifecycle for a pinned Playwright page. The opener supplies transport,
// the human input channel and deployment-specific authentication hooks.
import {holdLargeFunctions} from "./held_functions.mjs";
import {createHash,randomUUID} from "node:crypto";
import {createBrowserFileTransfer} from "./file_transfer.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createDialogControl} from "./dialog_control.mjs";
import {createTabActionGate} from "./tab_action_gate.mjs";
import {createExactOriginMatcher,createSiteMatcher} from "./same_site.mjs";
import {mimeValue} from "./file_spool.mjs";
import {settings} from "./target_settings.mjs";
import {createFrameRest} from "./frame_rest.mjs";
import {createNativeLifecycle} from "../cert-verify/native_lifecycle.mjs";
import {credentialFields,identifierFields,pageBlank,protectedBrowserView} from "./playwright_protected_view.mjs";
import {prepareRestore} from "./session_restore.mjs";
import {waitUntilQuiet} from "./restore_quiet.mjs";
import {openBareDocument} from "./bare_document.mjs";
import {createProductSignIn} from "./product_sign_in.mjs";

const unavailable=()=>({authenticated:false,binding_invalid:true});
// What the service calls it too when it ends a browser nobody signed in to.
const LOGIN_ENDED="login_wait_expired";
// Operations that look at the mark with which the product tells its web application that it runs as a service (read_catalog.mjs).
const readsProductDocument=operation=>typeof operation==="string"&&/^(?:receiver\.|internal\.config\.receiver\.|organization\.ai_setting\.|system\.timezone\.)/u.test(operation);
const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;

// Runs in the page. A database that another page is upgrading does not open; it is counted without its records.
async function countStoredRecords(){
  let records=0;
  const known=await indexedDB.databases();
  const settled=request=>new Promise(resolve=>{
    request.onsuccess=()=>resolve(request.result);
    request.onerror=request.onblocked=()=>resolve(null);
  });
  for(const {name} of known){
    const opening=indexedDB.open(name);
    // It was deleted since the list was made: opening it must not bring an empty one into being.
    opening.onupgradeneeded=()=>opening.transaction.abort();
    const database=await settled(opening);
    if(!database)continue;
    try{
      const stores=[...database.objectStoreNames];
      if(stores.length){
        const reading=database.transaction(stores,"readonly");
        for(const count of await Promise.all(stores.map(store=>settled(reading.objectStore(store).count()))))records+=count??0;
      }
    }finally{database.close();}
  }
  return [known.length,records];
}

// The universal tunnel leaves HTTPS opaque. Intercept only the marked browser
// request and stream its response to the private binding via Chromium.
// `receive` takes the file: called once with its media type and, where it is known, its length, it answers with a sink
// ({status:"OK",append,finish,abort}) or with why not. The result is what `finish` answered.
export async function readOriginalDownload(context,frame,{url,kind},timeout,authorize,receive){
  const marker="application/x-isoc-"+randomUUID();
  const failed={status:"DOWNLOAD_FAILED"};
  let cdp,timer,markedRequest,requestSettled=false,finished=false,resolveResult;
  const result=new Promise(resolve=>{resolveResult=resolve;});
  function finish(value){
    if(finished)return;
    finished=true;
    resolveResult(value);
  }
  try{
    cdp=await context.newCDPSession(frame.page());
    cdp.on("Fetch.requestPaused",event=>{
      void handle(event).catch(()=>finish(failed));
    });
    async function handle({requestId,request,resourceType,responseStatusCode,responseErrorReason,responseHeaders}){
      const send=(method,fields={})=>cdp.send("Fetch."+method,{requestId,...fields});
      if(responseStatusCode===undefined&&responseErrorReason===undefined){
        const headers=Object.entries(request.headers);
        const marked=request.url===url&&request.method==="GET"&&["Fetch","XHR"].includes(resourceType)&&
          headers.some(([key,value])=>key.toLowerCase()==="accept"&&value===marker);
        if(!marked){await send("continueRequest");return;}
        if(markedRequest){await send("failRequest",{errorReason:"Aborted"});return;}
        markedRequest=requestId;
        const denial=await authorize();
        if(finished||denial){
          await send("failRequest",{errorReason:"Aborted"});
          requestSettled=true;
          finish(denial??failed);
          return;
        }
        const accept=kind==="image"?"image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8":"*/*";
        await send("continueRequest",{interceptResponse:true,headers:headers.map(([name,value])=>
          ({name,value:name.toLowerCase()==="accept"?accept:value}))});
        return;
      }
      if(finished||requestId!==markedRequest||request.url!==url){
        await send("failRequest",{errorReason:"Aborted"});
        return;
      }
      let stream,sink,value=failed;
      try{
        if(responseStatusCode===401||responseStatusCode===403){value={status:"AUTH_REQUIRED"};return;}
        if(responseStatusCode!==200)return;
        const headers=new Map((responseHeaders??[]).map(({name,value})=>[name.toLowerCase(),value]));
        const mime_type=headers.get("content-type")?.split(";")[0].trim().toLowerCase();
        if(!mimeValue(mime_type)||["text/html","application/xhtml+xml"].includes(mime_type)||
           kind==="image"&&!mime_type.startsWith("image/")||headers.has("content-range"))return;
        const encoding=headers.get("content-encoding")?.toLowerCase();
        const length=headers.get("content-length");
        const expected=length!==undefined&&(!encoding||encoding==="identity")?Number(length):null;
        if(expected!==null&&(!/^\d+$/u.test(length)||!Number.isSafeInteger(expected)))return;
        const receiving=await receive({url,kind,mime_type},expected);
        if(receiving.status!=="OK"){value=receiving;return;}
        sink=receiving;
        ({stream}=await send("takeResponseBodyAsStream"));
        while(!finished){
          const {data,base64Encoded,eof}=await cdp.send("IO.read",{handle:stream,size:64*1024});
          if(finished)break;
          const chunk=Buffer.from(data,base64Encoded?"base64":"utf8");
          const taken=sink.append(chunk);
          if(taken.status!=="OK"){value=taken;return;}
          if(eof){value={status:"OK",finish:sink.finish,abort:sink.abort};sink=null;return;}
        }
      }finally{
        sink?.abort();
        if(stream)await cdp.send("IO.close",{handle:stream}).catch(()=>{});
        if(value.finish)await send("fulfillRequest",{responseCode:204,responseHeaders:[],body:""});
        else await send("failRequest",{errorReason:"Aborted"}).catch(()=>{});
        requestSettled=true;
        finish(value);
      }
    }
    const pattern=url.replace(/[\\*?]/gu,character=>"\\"+character);
    await cdp.send("Fetch.enable",{patterns:[{urlPattern:pattern,resourceType:"Fetch",requestStage:"Request"}]});
    timer=setTimeout(()=>finish(failed),timeout);
    void frame.evaluate(async({url,marker,timeout})=>{
      try{
        await fetch(url,{method:"GET",credentials:"include",redirect:"error",cache:"no-store",referrerPolicy:"no-referrer",
          headers:{accept:marker},signal:AbortSignal.timeout(timeout)});
      }catch{/* The private stream settles the result, including intercepted denials. */}
    },{url,marker,timeout}).catch(()=>finish(failed));
    const outcome=await result;
    return outcome;
  }catch{
    finish(failed);
    return failed;
  }finally{
    clearTimeout(timer);
    if(markedRequest&&!requestSettled)await cdp.send("Fetch.failRequest",{requestId:markedRequest,errorReason:"Aborted"}).catch(()=>{});
    await cdp?.detach().catch(()=>{});
  }
}

export function bindPlaywrightSession({page,origin,account,registeredNativeAccount,createRegisteredReads,generic=false,registeredSite=false,publicContext=false,registeredOrigin=()=>null,checkRegisteredOrigin,workerOwned=false,publicNavigation=()=>null,settleDenials=async()=>{},revokeHuman,closeBrowser,loginTtlMs,sessionTtlMs,
  frameRest=null,beforeIdleClose,preserveOnDispose=()=>false,browserSettings,restoredExpiresAt,restoredUpstreamExpiresAt=null,restoredUpstreamKeys=null,restoredSignIn=null,onProductDiagnostic=()=>{},captureAllowed=()=>false,beforeLogout=()=>{},onClosed=()=>{},idleTtlMs=null,onHumanAuthentication=()=>{},onControlVerified=()=>{},requestFailures=()=>[],onDiagnostic=null,onDownload,effectGate=null,createSessionAuth,createAdapter=null,spool=null,downloadResponses=null,context=null,tabs=null,siteMatcher=generic?createSiteMatcher(origin):createExactOriginMatcher(origin)}){
  if(!publicContext)origin=settings(origin).origin;
  if(!page||!["url","evaluate","once","off"].every(key=>typeof page[key]==="function")||
     (generic?(account!==undefined||createSessionAuth!==undefined||createAdapter!==null):
       (typeof account!=="string"||!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account)||typeof createSessionAuth!=="function"))||
     ![revokeHuman,closeBrowser,captureAllowed,beforeLogout,onClosed,onHumanAuthentication,onControlVerified,requestFailures].every(fn=>typeof fn==="function")||
     !duration(loginTtlMs)||(sessionTtlMs===null?(!registeredSite&&!workerOwned&&!duration(idleTtlMs)):!duration(sessionTtlMs))||
     (idleTtlMs!==null&&!duration(idleTtlMs)))throw Error("Invalid trusted Playwright binding");

  if((registeredNativeAccount!==undefined)!==(typeof createRegisteredReads==="function"))throw Error("Incomplete registered native configuration");
  if(registeredNativeAccount!==undefined&&(!workerOwned||!registeredSite||!generic||publicContext||
     typeof registeredNativeAccount!=="string"||!registeredNativeAccount||registeredNativeAccount.length>256||
     /[\s/\x00-\x1f\x7f]/u.test(registeredNativeAccount)))throw Error("Invalid registered native account");
  let registeredReads=null;
  let phase=publicContext?"AI":"HUMAN",timer,handBack,fingerprint=null,humanFingerprint=null,logoutResult,absoluteEnd=0;
  let preserve=false,loginBaseline=null,upstreamExpiresAt=restoredUpstreamExpiresAt;
  // Which cookies are the sign-in. A restored session gets them back from what was saved: without them it could not see that the
  // site has slid its cookie since, and would close a sign-in that is still good. Anything but a short list of names is ignored.
  let upstreamTimer,upstreamKeys=Array.isArray(restoredUpstreamKeys)&&restoredUpstreamKeys.length>0&&restoredUpstreamKeys.length<=64&&
    restoredUpstreamKeys.every(key=>typeof key==="string"&&key.length<=4096)?[...restoredUpstreamKeys]:null;
  // When the person signed in, as it goes with the saved sign-in from browser to browser: an older one never takes its place.
  let signedInAt=Number.isSafeInteger(restoredSignIn?.signedInAt)?restoredSignIn.signedInAt:null,takenOver=false;
  // A registered product can be asked about its sign-in, and is told that it is being used (product_sign_in.mjs).
  const product=registeredNativeAccount!==undefined&&context?createProductSignIn({context,origin,onDiagnostic:event=>onProductDiagnostic(event),
    onIdle:()=>{if(phase!=="AI"||aiCalls>0)return false;preserve=true;browserClosed("idle");return true;}}):null;
  const renewedByPage=value=>{
    try{if(value.status()===200&&new URL(value.url()).pathname===product.path&&onApprovedSite(value.frame().page()))product.renewed();}catch{}
  };
  if(product)context.on("response",renewedByPage);
  const cookieKey=({name,domain,path,partitionKey})=>JSON.stringify([name,domain,path,partitionKey]);
  // While an AI call is in progress, a sign-in page or 401 it meets is answered in-band (AUTH_REQUIRED with a native
  // sign-in in the same view). Only what happens with no AI call running closes the view as signed out.
  let aiCalls=0,idleDeferred=false;
  // An end that fell due while a call was running. It takes effect the moment the last call has answered: a call is never cut off
  // half way (a write would be left with an unknown outcome), and `final` ends admit no further call in the meantime.
  let endDeferred=null;
  function endAfterCalls(run,final){
    if(aiCalls===0||phase!=="AI")return false;
    if(!endDeferred?.final)endDeferred={run,final};
    return true;
  }
  const observedPages=new Map(),approvedPages=new WeakSet();
  async function loginCookies(){
    const {hostname}=new URL(origin);
    const cookies=(await context.cookies()).filter(({domain})=>domain===hostname||
      domain.startsWith(".")&&(hostname===domain.slice(1)||hostname.endsWith(domain)));
    return new Map(cookies.map(cookie=>{
      const {value,expires,httpOnly,secure,sameSite}=cookie;
      return [cookieKey(cookie),
        {digest:createHash("sha256").update(JSON.stringify([value,expires,httpOnly,secure,sameSite])).digest("hex"),expires}];
    }));
  }
  // A sign-in sets several cookies, and which of them is the sign-in is the application's own business: beside it stand a one-time
  // state, a load balancer's mark, a token that is renewed every few minutes. That one of them runs out says nothing about the
  // others, so the sign-in lasts for as long as any of them does. An application that ends it earlier says so itself, with its
  // sign-in page or a refusal (observePage). A cookie without an end (`-1`) lasts as long as the browser.
  function loginEnds(cookies){
    if(!upstreamKeys)return null;
    const now=Date.now(),ends=upstreamKeys.map(key=>cookies.get(key)?.expires).filter(expires=>expires===-1||expires*1000>now);
    return ends.includes(-1)?{last:Infinity}:ends.length?{last:Math.max(...ends)*1000}:{last:0};
  }
  async function captureLoginBaseline(){
    if(!registeredSite)return;
    try{loginBaseline=await loginCookies();}catch{loginBaseline=null;}
  }
  function upstreamEnded(reason){
    preserve=true; // Closing a dead session must not issue a native logout or identity request.
    browserClosed(reason);
  }
  function watchUpstreamDeadline(){
    clearTimeout(upstreamTimer);
    if(!Number.isFinite(upstreamExpiresAt))return;
    const remaining=upstreamExpiresAt-Date.now();
    if(remaining<=0){void recheckUpstreamExpiry();return;}
    upstreamTimer=setTimeout(watchUpstreamDeadline,Math.min(remaining,2147483647));
    upstreamTimer.unref?.();
  }
  // Upstreams that slide their cookie expiry on use keep the session alive past the expiry seen at hand-back.
  // Re-read the browser's own cookie jar (no network request) and end only when a login cookie is gone or expired.
  async function recheckUpstreamExpiry(){
    if(phase==="CLOSED")return;
    // The running call may itself make the site renew its cookie, so the jar is judged once it has answered.
    if(endAfterCalls(()=>void recheckUpstreamExpiry(),false))return;
    if(!upstreamKeys){upstreamEnded("UPSTREAM_EXPIRED");return;}
    let current;
    // A jar that cannot be read says nothing about the sign-in: it is looked at again. A browser that is gone ends on its own.
    try{current=await loginCookies();}catch{upstreamTimer=setTimeout(watchUpstreamDeadline,30000);upstreamTimer.unref?.();return;}
    if(phase==="CLOSED"||endAfterCalls(()=>void recheckUpstreamExpiry(),false))return;
    const {last}=loginEnds(current);
    if(last===0){upstreamEnded("UPSTREAM_EXPIRED");return;}
    upstreamExpiresAt=last===Infinity?null:last;
    watchUpstreamDeadline();
  }
  function observePage(candidate){
    if(!registeredSite||observedPages.has(candidate))return;
    let revision=0;
    const scan=async(waitForForm=false,duringCall=aiCalls>0)=>{
      if(phase!=="AI"||duringCall)return;
      if(siteMatcher.contains(candidate.url()))approvedPages.add(candidate);
      if(!approvedPages.has(candidate)&&tabs?.find(candidate)?.visitedApproved!==true)return;
      const current=revision,epoch=clientEpoch;
      if(waitForForm){
        // SPA routing can commit before the sign-in form is rendered. Wait in the DOM only. A page that has drawn nothing by then
        // has not answered: it is waited for until it does, or for as long as a restore waits.
        const form=timeout=>candidate.waitForSelector(credentialFields+", "+identifierFields,{state:"attached",timeout}).then(()=>true,()=>false);
        let found=await form(2500);
        for(let more=0;!found&&more<5&&phase==="AI"&&current===revision&&!candidate.isClosed?.()&&await pageBlank(candidate);more++)found=await form(2500);
        // What was drawn last may be the form itself.
        if(!found&&!await form(500))return;
      }
      if(phase!=="AI"||current!==revision||epoch!==clientEpoch)return;
      const {loginPage}=await protectedBrowserView(candidate,{identifierFirst:true});
      if(loginPage&&phase==="AI"&&aiCalls===0&&current===revision&&epoch===clientEpoch&&!candidate.isClosed?.())
        upstreamEnded("UPSTREAM_SIGNED_OUT");
    };
    const documentLoaded=()=>void scan();
    const navigate=frame=>{if(frame===candidate.mainFrame()){revision++;void scan(true);}};
    const response=value=>{
      // Only a document navigation refused with 401 means signed out; a single API call can return 401 for one
      // resource while the session is alive, and closing on it would force a needless human sign-in.
      if(phase==="AI"&&aiCalls===0&&value.status()===401&&siteMatcher.contains(value.url())&&
         value.request?.().isNavigationRequest?.()===true)
        upstreamEnded("UPSTREAM_SIGNED_OUT");
    };
    const remove=()=>{
      candidate.off("framenavigated",navigate);
      candidate.off("domcontentloaded",documentLoaded);
      candidate.off("load",documentLoaded);
      candidate.off("response",response);
      candidate.off("close",remove);
      observedPages.delete(candidate);
    };
    candidate.on("framenavigated",navigate);
    candidate.on("domcontentloaded",documentLoaded);
    candidate.on("load",documentLoaded);
    candidate.on("response",response);
    candidate.once("close",remove);
    observedPages.set(candidate,remove);
  }
  let clientEpoch=0;
  let stopTracking;
  // While nobody uses the browser it draws nothing (frame_rest.mjs). Only the AI's own browser rests: a person looks at theirs.
  const frames=frameRest&&context?createFrameRest({...frameRest,context,mayRest:()=>phase==="AI"}):null;
  const quietly=fn=>(...args)=>frames?frames.quietly(()=>fn(...args)):fn(...args);
  const lifecycle=createNativeLifecycle({onClosed,cleanup:async()=>{
    phase="CLOSED";
    frames?.close();
    clearTimeout(timer);
    clearTimeout(upstreamTimer);
    for(const remove of observedPages.values())remove();
    stopTracking?.();
    product?.close();
    if(product)context.off("response",renewedByPage);
    if(tabs)context.off("close",browserClosed);
    page.off("close",browserClosed);
    page.off("crash",browserClosed);
    // A verified human sign-in can also be logged out when the member
    // cancels before hand-back. A late proof cannot publish a binding.
    try{
      if(!preserve&&(fingerprint||humanFingerprint)&&!preserveOnDispose())await logoutOnce();
    }finally{
      await closeBrowser();
    }
  }});
  function endBrowserScope(){
    phase="CLOSED";
    frames?.close();
    registeredReads?.clear();
    transfer?.clear();
    artifacts.close();
    clearTimeout(timer);
    clearTimeout(upstreamTimer);
    product?.close();
  }
  function browserClosed(reason="error"){
    endBrowserScope();
    void lifecycle.nativeClosed(typeof reason==="string"?reason:"error").catch(()=>{});
  }
  function deadline(ms,reason="error"){
    clearTimeout(timer);
    if(ms===Infinity){timer=undefined;return;}
    const scheduled=setTimeout(async()=>{
      // A session is not idle while a tool call is running: the inactivity limit restarts when the call ends.
      if(reason==="idle"&&aiCalls>0&&phase==="AI"){idleDeferred=true;return;}
      if(reason==="idle"&&beforeIdleClose&&phase==="AI"){
        let saved=false;
        try{saved=await beforeIdleClose({captureState,storageUsage,sessionExpiresAt});}catch{}
        if(timer!==scheduled||phase!=="AI")return;
        // A call that arrived while the sign-in was being saved: the session is in use again and is not idle.
        if(aiCalls>0){idleDeferred=true;return;}
        preserve=saved===true&&absoluteEnd>Date.now();
      }else if(endAfterCalls(()=>browserClosed(reason),true))return;
      browserClosed(reason);
    },ms);
    timer=scheduled;
    timer.unref?.();
  }
  // The word the member reads as the reason when the session reaches its own limit.
  const expiryReason=beforeIdleClose?"expired":"session_limit";
  // Inactivity limit (service mode): only real tool use counts. Background proof
  // polling (`status`) never extends a session. Optional absolute limits and
  // native/OAuth revocation still end the binding.
  function touch(){
    if(idleTtlMs===null||phase!=="AI")return;
    const remaining=absoluteEnd-Date.now();
    deadline(Math.max(1,Math.min(idleTtlMs,remaining)),idleTtlMs<remaining?"idle":expiryReason);
  }
  const markActivity=fn=>async(...args)=>{
    if(endDeferred?.final)return {status:"AUTH_REQUIRED"};
    aiCalls++;
    const rested=frames?.resting(),release=frames?.hold();
    let result;
    try{
      if(rested)await frames.drawn();
      result=await fn(...args);
    }finally{
      release?.();
      // The answer leaves first: what ends the session also withholds every answer that is still on its way.
      if(--aiCalls===0&&endDeferred){
        const due=endDeferred;
        setImmediate(()=>{if(endDeferred===due&&aiCalls===0){endDeferred=null;due.run();}});
      }
    }
    if(result?.status==="OK"||result?.authenticated===true||idleDeferred&&aiCalls===0){idleDeferred=false;touch();}
    return result;
  };
  const auth=generic?null:createSessionAuth({page,origin,account,phase:()=>phase,binding:()=>fingerprint??humanFingerprint,beforeLogout});
  const adapter=!generic?createAdapter?.({account,effectGate,createProof:auth.createProof,
    active:()=>phase==="AI",generation:()=>phase==="AI"?clientEpoch:null,binding:()=>fingerprint,
    verifyAI,markActivity,wrapProof:proof=>lifecycle.wrapProof(proof)}):null;
  const verifiedIdentity=result=>result.authenticated===true&&result.identity_match===true&&
    result.current_user_read===true&&typeof result.binding==="string"&&/^[a-f0-9]{64}$/.test(result.binding);
  function onApprovedSite(candidate=page){
    try{return !candidate.isClosed?.()&&(!tabs||!!tabs.find(candidate))&&siteMatcher.contains(candidate.url());}catch{return false;}
  }
  async function genericReady(candidate=page){
    if(!onApprovedSite(candidate))return false;
    try{
      const expected=new URL(candidate.url()).origin;
      if(!siteMatcher.contains(expected))return false;
      return await candidate.evaluate(origin=>location.origin===origin&&document.readyState!=="loading",expected)===true&&onApprovedSite(candidate);
    }catch{return false;}
  }
  // Return control is one-shot, so a page that is still loading (or between two documents) must not end the hand-back:
  // wait a bounded time for the approved document to settle, but refuse at once when the page left the approved site.
  async function genericSettled(candidate=page,waitMs=5000){
    const end=Date.now()+waitMs;
    for(;;){
      if(!onApprovedSite(candidate))return false;
      if(await genericReady(candidate))return true;
      if(phase!=="VERIFYING"||Date.now()>=end)return false;
      await new Promise(resolve=>setTimeout(resolve,100));
    }
  }
  function browserControlAvailable(){
    if(phase!=="AI")return false;
    if(publicContext)return tabs.list().length>0;
    if(tabs?tabs.app().length>0:onApprovedSite())return true;
    return false;
  }
  function navigationRecoverable(candidate=page){
    if(!generic||phase!=="AI")return false;
    const entry=tabs?.find(candidate);
    return entry?.visitedExternal===true&&entry.visitedApproved===true&&
      !candidate.isClosed()&&!siteMatcher.contains(candidate.url());
  }
  // What an identity read that threw was, as one fixed word. Only the product's own failure messages and the browser's
  // navigation failure are recognised; the message itself is never kept, and anything else stays proof_error.
  function proofFailureWord(error){
    const text=typeof error?.message==="string"?error.message:"";
    return /^(?:page\.evaluate: )?(?:Error: )?OPERATION_UNAVAILABLE_ON_BUILD(?:\n|$)/u.test(text)?"proof_operation_unavailable":
      /Invalid response type/u.test(text)?"proof_response_type":
      /Invalid native auth state/u.test(text)?"proof_auth_state":/Native upstream unavailable/u.test(text)?"proof_upstream":
      /Build unavailable|Unsupported product build/u.test(text)?"proof_build":
      /Execution context was destroyed/u.test(text)?"proof_navigated":/not valid JSON|Unexpected (token|end of JSON)|Response too large/u.test(text)?"proof_parse":"proof_error";
  }
  const settleNativeProof=candidate=>Promise.resolve()
    .then(()=>candidate.waitForLoadState("networkidle",{timeout:3000})).catch(()=>{});
  // refuse, when given, is told which step said no, as a fixed word; it never sees a value.
  // Where the AI goes on after a take-over: the tab the person looks at, or else one that is on the approved site.
  const landing=candidate=>kept&&!onApprovedSite(candidate)?tabs?.app()[0]?.page??candidate:candidate;
  async function humanReady(candidate,refuse=()=>{}){
    if(phase!=="HUMAN"){refuse("not_human_phase");return false;}
    if(generic){
      const ready=await genericReady(landing(candidate??page))&&phase==="HUMAN";
      if(!ready)refuse("not_ready");
      return ready;
    }
    try{
      const result=await auth.humanIdentity();
      // Native authentication alone is not proof of the approved account.
      const verified=verifiedIdentity(result)&&(humanFingerprint===null||humanFingerprint===result.binding);
      if(phase==="HUMAN"&&typeof result?.authenticated==="boolean")try{onHumanAuthentication(result.authenticated,verified,verified?result.tenant_digest:null);}catch{}
      if(phase!=="HUMAN"||!verified){
        refuse(phase!=="HUMAN"?"not_human_phase":result.authenticated!==true?"not_authenticated":result.identity_match!==true?"identity_mismatch":
          result.current_user_read!==true?"user_read_failed":typeof result.binding!=="string"||!/^[a-f0-9]{64}$/.test(result.binding)?"identity_unbound":"binding_mismatch");
        return false;
      }
      humanFingerprint=result.binding;
      return true;
    }catch(error){
      // A failed proof cannot preserve the previously verified initialization authority.
      if(phase==="HUMAN")try{onHumanAuthentication(null,false,null);}catch{}
      // One fixed word, never the error text. proof_origin: the page was not on the site the proof is for. proof_page_closed:
      // the page reported itself closed when the proof failed (it does not say why it closed). Otherwise the throw is
      // named by proofFailureWord, and proof_error is a throw on an open page that none of those words describe.
      let gone=false;
      try{gone=candidate.isClosed?.()===true;}catch{}
      refuse(error?.proofReason==="proof_origin"?"proof_origin":gone?"proof_page_closed":proofFailureWord(error));
      return false;
    }
  }
  const unknown=()=>({native_logout_verified:false,post_logout_read_denied:false});
  function logoutOnce(){
    logoutResult??=auth.logout().catch(unknown);
    return logoutResult;
  }
  function verifyAI(){return proveAI();}
  const proveAI=quietly(async()=>{
    if(phase!=="AI")return phase==="CLOSED"?unavailable():{authenticated:false};
    if(generic)return browserControlAvailable()?{authenticated:true}:unavailable();
    try{
      const value=await (adapter?.status??auth.status)();
      if(phase==="AI"&&value.authenticated===true)return value;
    }catch(error){
      // A probe that could not reach the DP (network failure, timeout, 502/5xx) says nothing about the login: the browser
      // and its authority are kept and the caller gets a retryable failure. Explicit 401/403, a different identity and
      // any other proof failure stay terminal below.
      if(phase==="AI"&&/Native upstream unavailable/u.test(String(error?.message)))
        throw Object.assign(Error("Upstream unavailable"),{code:"UPSTREAM_UNAVAILABLE"});
    }
    if(phase==="AI")browserClosed(registeredSite?"expired":"error");
    return unavailable();
  });
  const artifacts=createSessionArtifacts({origin,verify:verifyAI,evictDelivered:generic,spool});
  // The existing transport proof protocol also requests an identifier-free current-user check.
  const guarded=adapter?.proof??lifecycle.wrapProof(generic?{status:unavailable,compareVisibleIdentifier:unavailable}:{
    status:verifyAI,compareVisibleIdentifier:markActivity(expected=>expected==null?verifyAI():unavailable())});
  const transfer=spool?createBrowserFileTransfer(artifacts,downloadResponses,spool,()=>phase==="AI",onDownload):null;
  transfer?.listen(context);
  async function downloadBrowserOriginal(target,frame,checkSource,surface,timeout,checkSignIn){
    const epoch=clientEpoch;
    const authorize=async()=>{
      if(epoch!==clientEpoch||(await verifyAI()).authenticated!==true)return {status:"AUTH_REQUIRED"};
      return await checkSource()??checkSignIn();
    };
    const denial=await authorize();
    if(denial)return denial;
    const result=await readOriginalDownload(context,frame,target,timeout,authorize,
      (contract,expected)=>artifacts.receiveOriginal(contract,surface,expected));
    if(!result.finish)return result;
    const refused=await authorize();
    if(refused){result.abort();return refused;}
    return result.finish();
  }
  const navigation=new Map();
  // The page of a Work whose sign-in was proven without the web application (bare_document.mjs), for as long as nothing else was
  // opened in it. The Native API works on it as it is. Whoever uses it as a page gets the application first.
  let bare=null,openingApplication=null;
  async function bareShown(candidate){
    const held=bare;
    if(held===null||held.page!==candidate)return false;
    if(await held.present())return true;
    if(bare===held)bare=null;
    return false;
  }
  // One call at a time leaves the empty document, and the others wait for what becomes of it.
  const leaveBare=leaving=>{
    const mine=openingApplication=Promise.resolve().then(leaving).finally(()=>{if(openingApplication===mine)openingApplication=null;});
    return mine;
  };
  const applicationOpened=async()=>{while(openingApplication)await openingApplication.catch(()=>{});};
  // The same step as browser_navigate to the address the application starts at, with everything that watches over it. A call that was
  // cancelled or refused on its way there leaves the empty document to the next one.
  async function openApplication(candidate){
    for(;;){
      await applicationOpened();
      if(!await bareShown(candidate))return {status:"OK"};
      // Renewed first: an application that finds its marks run out signs out on the server.
      if(!openingApplication)return leaveBare(async()=>{await product?.used(candidate);return navigation.get(candidate).open();});
    }
  }
  // A person looks on. The AI's own call goes first; one that comes meanwhile waits for the application like for any other page.
  async function openForPerson(){
    while(phase==="AI"&&bare&&await bareShown(bare.page)){
      const candidate=bare.page,answer=await tabGate.exclusive(()=>openApplication(candidate)).catch(()=>null);
      if(answer?.status!=="BROWSER_BUSY")return;
      await new Promise(resolve=>setTimeout(resolve,200));
    }
  }
  const tabGate=createTabActionGate();
  // See tab_action_gate.mjs: overlapping actions in different tabs are refused, reads are not.
  const tabAction=(candidate,name,fn)=>!tabs||["artifact_list","file_put"].includes(name)?fn:tabGate.wrap(candidate,name,fn);
  function pageUi(candidate){
    if(navigation.has(candidate))return navigation.get(candidate).ui;
    // A Native API carrier has no Browser UI: only the product API helpers of its adapter.
    if(!generic){
      const ui=Object.freeze(Object.fromEntries(Object.entries(adapter?.ui??{}).map(([name,fn])=>[name,markActivity(fn)])));
      navigation.set(candidate,{ui,clearClientState:()=>{}});
      return ui;
    }
    const pageId=tabs?.find(candidate)?.id;
    // Tab closure ends page access. The binding still authorizes reporting the in-flight result.
    const verify=tabs?async()=>({authenticated:phase==="AI"&&
      (candidate.isClosed()||publicContext||onApprovedSite(candidate))}):verifyAI;
    const {clearClientState,...browser}=createBrowserNavigation(candidate,origin,verify,
     {dialogs:createDialogControl(candidate,{holdBeforeUnload:()=>phase==="AI"}),captureAllowed,artifacts,transfer,browserSettings,registeredSite,publicContext,registeredOrigin,checkRegisteredOrigin,publicNavigation:()=>publicNavigation(candidate),settleDenials,effectGate,requestFailures,onDiagnostic,siteMatcher,
     navigationRecoverable:()=>navigationRecoverable(candidate),
     downloadBrowserOriginal:spool&&context?downloadBrowserOriginal:null,
     openedPages:tabs?()=>(publicContext?tabs.list():tabs.app()).filter(entry=>entry.opener===pageId):null});
    // A call that goes to an address of its own opens the application there, and not at its start before.
    const goesItself=(name,input)=>name==="navigate"||name==="batch"&&input?.steps?.[0]?.op==="navigate";
    const onApplication=(name,fn)=>["artifact_list","file_put"].includes(name)?fn:async(...args)=>{
      if(bare?.page===candidate){
        if(goesItself(name,args[0])){
          await applicationOpened();
          return leaveBare(async()=>{await product?.used(candidate);return fn(...args);});
        }
        const opened=await openApplication(candidate);
        if(opened.status!=="OK")return opened;
      }
      const renewed=product?.used(candidate);
      try{return await fn(...args);}finally{await renewed;}
    };
    // Waited for before the call takes its turn among the tabs: what opens the application may hold that turn.
    const inTurn=fn=>async(...args)=>{
      if(openingApplication)await applicationOpened();
      return fn(...args);
    };
    const ui=Object.freeze(Object.fromEntries(Object.entries(browser)
      .map(([name,fn])=>[name,markActivity(inTurn(tabAction(candidate,name,onApplication(name,fn))))])));
    navigation.set(candidate,{ui,clearClientState,open:()=>browser.navigate({surface:"page",path:"/"})});
    return ui;
  }
  const ui=pageUi(page);
  const clearBrowserOutput=()=>{for(const entry of navigation.values())entry.clearClientState();};
  const listPages=()=>phase==="AI"?(publicContext?tabs.list():tabs.app()).map(({id,page})=>({id,ui:pageUi(page)})):[];
  const recoverablePages=()=>tabs.list().filter(({page})=>navigationRecoverable(page))
    .map(({id,page})=>({id,ui:pageUi(page)}));
  // Which step of the last hand-back said no, as one fixed word (never a value); the first refusal stays.
  let handbackRefusal=null;
  const decline=reason=>{handbackRefusal??=reason;return false;};
  // The product itself says who is signed in, on a build that is approved for it, and the page is bound to that answer.
  let proving=false;
  async function bindNativeIdentity(candidate){
    try{
      registeredReads??=createRegisteredReads({origin,account:registeredNativeAccount,
        phase:()=>proving&&phase==="HUMAN"?"VERIFYING":phase,epoch:()=>clientEpoch,isPage:onApprovedSite});
      if(await registeredReads.attach(holdLargeFunctions(candidate))===true)return true;
    }catch{registeredReads?.clear();}
    return false;
  }
  // `proven`: the identity was bound on this page a moment ago, and is not asked for a second time.
  function returnControl(candidate=page,restoring=false,proven=false){
    if(handBack)return handBack;
    if(phase!=="HUMAN")return Promise.resolve(false);
    candidate=landing(candidate);
    handBack=(async()=>{
      // The step in progress, as the fixed word a throw from it is reported as; the message is never kept.
      let thrownAs="handback_revoke_error";
      try{
        if(await Promise.resolve().then(revokeHuman)!==true)return decline("revoke_refused");
        if(phase!=="HUMAN")return decline("phase_changed");
        phase="VERIFYING";
        thrownAs="handback_error";
        if(generic){
          if(!await genericSettled(candidate)||phase!=="VERIFYING")return decline("not_settled");
          if(tabs){
            thrownAs="handback_tabs_error";
            const authenticationOnly=other=>!kept?.has(other)&&(!onApprovedSite(other)||
              other!==candidate&&tabs.find(other)?.visitedExternal);
            await Promise.all(context.pages().filter(authenticationOnly).map(other=>other.close()));
            thrownAs="handback_error";
            if(!await genericSettled(candidate)||phase!=="VERIFYING")return decline("not_settled");
            thrownAs="handback_tabs_error";
            if(context.pages().some(authenticationOnly))return decline("not_settled");
          }
        }else{
          thrownAs="handback_identity_error";
          let result;
          for(let attempt=1;attempt<=3;attempt++){
            await settleNativeProof(candidate);
            if(phase!=="VERIFYING")return decline("phase_changed");
            try{
              result=await auth.identity();
              break;
            }catch(error){
              if(phase!=="VERIFYING")return decline("phase_changed");
              if(attempt===3||proofFailureWord(error)!=="proof_navigated")throw error;
            }
          }
          if(phase!=="VERIFYING")return decline("phase_changed");
          if(!verifiedIdentity(result))return decline("identity_unverified");
          if(humanFingerprint!==null&&humanFingerprint!==result.binding)return decline("identity_changed");
          fingerprint=result.binding;
          humanFingerprint=null;
        }
        // Optional DP read proof on this exact returned page. Failure must
        // not make a generic browser sign-in fail or grant native authority.
        if(generic&&registeredNativeAccount!==undefined&&!proven){
          await bindNativeIdentity(candidate);
          if(phase!=="VERIFYING")return decline("phase_changed");
        }
        thrownAs="handback_error";
        if(Number.isFinite(restoredExpiresAt)&&restoredExpiresAt<=Date.now())return decline("expired");
        if(!restoring&&loginBaseline){
          const before=loginBaseline;
          loginBaseline=null;
          const after=await loginCookies().catch(()=>new Map());
          if(phase!=="VERIFYING")return decline("phase_changed");
          const changed=[...after].filter(([key,cookie])=>before.get(key)?.digest!==cookie.digest);
          if(changed.length){
            const expiring=changed.filter(([,cookie])=>Number.isFinite(cookie.expires*1000)&&cookie.expires>0);
            // A changed cookie without an end may be the sign-in itself, so no other one's end is taken for its end.
            const lasting=changed.some(([,cookie])=>cookie.expires===-1);
            upstreamKeys=expiring.length?changed.map(([key])=>key):null;
            upstreamExpiresAt=expiring.length&&!lasting?Math.max(...expiring.map(([,cookie])=>cookie.expires*1000)):null;
          }
        }
        loginBaseline=null;
        thrownAs="handback_activate_error";
        onControlVerified();
        thrownAs="handback_error";
        page.off("response",failedAnswer);
        page.off("requestfailed",failedRequest);
        if(!restoring&&!takenOver)signedInAt=Date.now();
        takenOver=false;
        phase="AI";
        frames?.start();
        void product?.look();
        if(!absoluteEnd)absoluteEnd=Math.min(restoredExpiresAt??Infinity,sessionTtlMs===null?Infinity:Date.now()+sessionTtlMs);
        const remaining=absoluteEnd-Date.now();
        deadline(Math.max(1,Math.min(idleTtlMs??Infinity,remaining)),(idleTtlMs??Infinity)<remaining?"idle":expiryReason);
        for(const observed of observedPages.keys()){
          if(siteMatcher.contains(observed.url()))approvedPages.add(observed);
        }
        watchUpstreamDeadline();
        return phase==="AI";
      }catch{return decline(thrownAs);}
      finally{if(phase!=="AI"&&phase!=="CLOSED")browserClosed();}
    })();
    return handBack;
  }
  // Which step refused the last restore, as one fixed word; null when none has failed. It is the only trace a failed restore leaves,
  // because the stored state is deleted when the restore fails.
  let restoreRefusal=null;
  const restoreFailure=()=>restoreRefusal;
  // What the restored page showed. That a page came up is no proof of a sign-in, and an empty one not even of the page.
  let restoredPage=null;
  const restoreEvidence=()=>restoredPage===null?{}:{page:restoredPage};
  const expired=()=>Number.isFinite(restoredExpiresAt)&&restoredExpiresAt<=Date.now();
  async function openBare(){
    bare=await openBareDocument(page,origin);
  }
  // A saved sign-in of a site whose product can be asked who is signed in. Its answer is the proof, and the web application is not
  // needed for it: true or false as `restoreSession`, or null when the product did not confirm the registered account (signed out,
  // another account, a build that is not approved, no answer). Nothing is decided then, and the application is looked at as before.
  const PROOF_MS=10000;
  async function restoreIdentity(times={}){
    restoreRefusal=null;
    const refuse=reason=>{restoreRefusal=reason;return false;};
    if(expired())return refuse("expired");
    const since=performance.now();
    let proven=false,timer;
    proving=true;
    try{
      proven=await Promise.race([bindNativeIdentity(page),new Promise(resolve=>{timer=setTimeout(resolve,PROOF_MS,false);})]);
    }finally{
      clearTimeout(timer);
      proving=false;
    }
    times.identity=Math.round(performance.now()-since);
    if(phase!=="HUMAN")return refuse("not_human_phase");
    if(!proven){
      registeredReads?.clear();
      const said=await product?.standing(page);
      if(phase!=="HUMAN")return refuse("not_human_phase");
      if(said==="out")return refuse("not_authenticated");
      // Signed in, on a build without the Native API or as somebody else: the browser may still be used. The call that opens it is
      // a use of the product, and the application must not find its marks run out.
      if(said==="in")await product.used(page);
      return null;
    }
    restoredPage="not_opened";
    const returned=await returnControl(page,true,true);
    times.handback=Math.round(performance.now()-since)-times.identity;
    return returned||refuse(handbackRefusal??"handback_refused");
  }
  // While a saved sign-in is tried: whether the site's own server failed an answer. A product that can be asked is asked instead.
  let siteFailed=false;
  const failedAnswer=response=>{
    try{if(response.status()>=500&&siteMatcher.contains(response.url())&&["document","xhr","fetch"].includes(response.request().resourceType()))siteFailed=true;}catch{}
  };
  const failedRequest=request=>{
    try{if(!/ERR_ABORTED/u.test(request.failure()?.errorText??"ERR_ABORTED")&&siteMatcher.contains(request.url())&&["document","xhr","fetch"].includes(request.resourceType()))siteFailed=true;}catch{}
  };
  if(restoredSignIn&&generic){page.on("response",failedAnswer);page.on("requestfailed",failedRequest);}
  const signInRefused=async()=>product?await product.standing(page)==="out":!siteFailed;
  async function restoreSession(times={}){
    const since=performance.now();
    restoreRefusal=null;
    const refuse=reason=>{restoreRefusal=reason;return false;};
    if(expired())return refuse("expired");
    if(generic){
      // Restored cookies are not proof that the application still accepts them. A single-page application draws its
      // sign-in form after the document has loaded, so the page must stay free of credential fields for a short window.
      // A scan that cannot conclude because the page is changing is retried, not treated as a login form.
      const quiet=await waitUntilQuiet({
        scan:async()=>{
          const seen=await protectedBrowserView(page,{identifierFirst:true});
          return seen.denial||seen.count?seen:{...seen,blank:await pageBlank(page)};
        },
        settle:()=>page.waitForLoadState("networkidle",{timeout:3000}).catch(()=>{}),
        sleep:ms=>new Promise(resolve=>setTimeout(resolve,ms))});
      times.watched=Math.round(performance.now()-since);
      // Only a sign-in form that was seen ends what was saved. A page that was too busy to be looked at says nothing about it.
      // Nor does a form that an application shows because its own server gave no answer.
      if(!quiet)return refuse(quiet===null?"not_settled":await signInRefused()?"sign_in_form":product?"product_unavailable":"site_unavailable");
      restoredPage=quiet==="blank"?"blank":"shown";
    }
    // A native page can still be navigating when the proof first runs (an application redirect after load), which destroys the
    // proof's execution context. The page settles before each proof, and a proof that failed only for that reason is made
    // again, at most three times; any other failure ends the restore at once. Each attempt is a whole proof of the account.
    let ready=false;
    for(let attempt=1;attempt<=3;attempt++){
      restoreRefusal=null;
      if(!generic)await settleNativeProof(page);
      ready=await humanReady(page,reason=>{restoreRefusal=reason;});
      if(ready||restoreRefusal!=="proof_navigated")break;
    }
    times.proven=Math.round(performance.now()-since)-(times.watched??0);
    if(!ready)return restoreRefusal===null?refuse("not_ready"):false;
    const returning=performance.now();
    const returned=await returnControl(page,true);
    times.handback=Math.round(performance.now()-returning);
    return returned||refuse(handbackRefusal??"handback_refused");
  }
  const sessionExpiresAt=()=>absoluteEnd;
  // The saved sign-in is cookies and localStorage. Cookies belong to the browser process and are always readable; localStorage is read
  // through the pages, so a page whose main thread is busy cannot hand it over. Waiting for such a page is no answer (the Core's own
  // deadline ends first and says nothing), so the read has a deadline of its own, and when it passes the cookies are still taken and
  // the capture says `origins_unreadable`: the caller keeps what it saved before for the origins rather than losing the sign-in.
  const STATE_READ_MS=5000,COOKIE_READ_MS=3000;
  const within=(promise,ms)=>{
    let timer;
    return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),ms);})]).finally(()=>clearTimeout(timer));
  };
  const productSaysSignedOut=async candidate=>product!==null&&await bareShown(candidate)&&await product.standing(candidate)==="out";
  async function signInShown(){
    const open=(tabs?tabs.app().map(entry=>entry.page):[page]).filter(candidate=>onApprovedSite(candidate));
    if(!open.length)return false;
    // Without the application there is no sign-in page to see: the product is asked whether it still knows the person.
    if(open.length===1&&await bareShown(open[0]))return productSaysSignedOut(open[0]);
    // One page of the application that is not a sign-in is enough: another tab may show a sign-in of its own.
    const views=await Promise.all(open.map(candidate=>protectedBrowserView(candidate,{identifierFirst:true,overview:true,budgetMs:1500}).catch(()=>null)));
    return views.every(view=>view?.loginPage===true);
  }
  // `{state}` or `{state:null,reason}`; `partial` is set when the origins could not be read. Reasons are fixed words.
  // Whether the browser still holds exactly the sign-in it was opened with. It has nothing newer to save then, whatever became of the
  // saved one meanwhile.
  function sameSignIn(cookies,origins){
    if(!restoredSignIn)return false;
    const held=(cookies,entries)=>JSON.stringify([cookies.map(({name,domain,path,value,expires})=>[name,domain,path,value,Math.round(expires??-1)]).sort(),
      entries.map(([origin,name,value])=>[origin,name,value]).sort()]);
    const was=prepareRestore(restoredSignIn,siteMatcher,origin);
    return held(cookies,[...origins].flatMap(([origin,items])=>items.map(({name,value})=>[origin,name,value])))===
      held(was.cookies,was.items.map(({origin,name,value})=>[origin,name,value]));
  }
  const captureStateExplained=quietly(async()=>{
    if(phase!=="AI")return {state:null,reason:"not_ai_phase"};
    const epoch=clientEpoch;
    // A browser that shows the application's sign-in page holds no sign-in, whatever its cookies say. What was saved before is not
    // replaced by it. A page that is too busy to be looked at in time is saved as before.
    const signedOut=generic&&registeredSite?signInShown():false;
    let state,partial=null;
    try{state=await within(context.storageState(),STATE_READ_MS);}
    catch(error){
      if(error?.message!=="timeout")return {state:null,reason:"state_error"};
      try{
        state={cookies:await within(context.cookies(),COOKIE_READ_MS),origins:[]};
        partial="origins_unreadable";
      }catch{return {state:null,reason:"state_timeout"};}
    }
    const ended=await signedOut;
    if(phase!=="AI"||epoch!==clientEpoch)return {state:null,reason:"superseded"};
    if(ended)return {state:null,reason:"signed_out"};
    try{
      const {cookies,items,dropped}=prepareRestore(state,siteMatcher,origin);
      if(dropped.cookies||dropped.items)partial??="limit_exceeded";
      const origins=new Map();
      for(const {origin,name,value} of items){
        if(!origins.has(origin))origins.set(origin,[]);
        origins.get(origin).push({name,value});
      }
      // Saved with the end the cookies have now, not the one seen at hand-back: a slid sign-in is otherwise thrown away as expired.
      const last=loginEnds(new Map(state.cookies.map(cookie=>[cookieKey(cookie),cookie])))?.last;
      const end=last===undefined?upstreamExpiresAt:last===Infinity?null:last||upstreamExpiresAt;
      const renewedUntil=product?.endOf(state.cookies)??null;
      return {...(sameSignIn(cookies,origins)?{unchanged:true}:{}),
        state:{cookies,...(registeredSite&&signedInAt!==null?{signedInAt}:{}),...(renewedUntil===null?{}:{renewedUntil}),
        ...(registeredSite?{upstreamExpiresAt:end,...(upstreamKeys?{upstreamKeys}:{})}:{}),origins:[...origins].map(([origin,localStorage])=>({origin,localStorage}))},
        ...(partial?{partial}:{}),...(dropped.cookies||dropped.items?{dropped}:{})};
    }catch{return {state:null,reason:"state_error"};}
  });
  async function captureState(){return (await captureStateExplained()).state;}
  // What the browser holds that a restore cannot bring back: the saved state carries cookies and localStorage, not sessionStorage or
  // IndexedDB. Counts only; no name, key or value leaves this function. Null when the page cannot be read in time.
  const storageUsage=quietly(async()=>{
    if(phase!=="AI")return null;
    const epoch=clientEpoch;
    const within=(promise,ms)=>{
      let timer;
      return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),ms);})]).finally(()=>clearTimeout(timer));
    };
    try{
      let indexeddbDatabases=0,indexeddbRecords=0,sessionStorageKeys=0;
      const open=(tabs?tabs.app().map(item=>item.page):[page]).filter(candidate=>!candidate.isClosed()&&onApprovedSite(candidate));
      // Counted inside the page, one page for each origin: the records themselves, which may be very many, never leave it.
      const origins=new Map(open.map(candidate=>[new URL(candidate.url()).origin,candidate]));
      for(const candidate of origins.values()){
        const [databases,records]=await within(candidate.evaluate(countStoredRecords),3000);
        indexeddbDatabases+=databases;
        indexeddbRecords+=records;
      }
      for(const candidate of open)sessionStorageKeys+=await within(candidate.evaluate(()=>sessionStorage.length),1500).catch(()=>0);
      if(phase!=="AI"||epoch!==clientEpoch)return null;
      return {session_storage_keys:sessionStorageKeys,indexeddb_databases:indexeddbDatabases,indexeddb_records:indexeddbRecords};
    }catch{return null;}
  });
  function clearClientState(){
    if(phase!=="AI")return false;
    clientEpoch++;
    registeredReads?.clear();
    effectGate?.clearGrants();
    clearBrowserOutput();
    transfer?.clear();
    artifacts.clear();
    return true;
  }
  // `keep`: the person takes over in the middle of the AI's work, and the tabs that are open belong to it.
  let kept=null;
  function beginReauthentication({keep=false}={}){
    takenOver=keep;
    if(!generic||phase!=="AI"||tabGate.active()||!clearClientState())return false;
    phase="HUMAN";
    kept=keep&&generic&&context?new Set(context.pages()):null;
    frames?.wake();
    handBack=null;
    humanFingerprint=null;
    deadline(Math.max(1,Math.min(loginTtlMs,absoluteEnd-Date.now())),loginTtlMs<absoluteEnd-Date.now()?LOGIN_ENDED:expiryReason);
    return true;
  }
  function dispose(){
    endBrowserScope();
    return lifecycle.dispose();
  }
  observePage(page);
  if(tabs){
    for(const entry of tabs.list())observePage(entry.page);
    context.once("close",browserClosed);
    stopTracking=tabs.subscribe((entry,removed)=>{
      if(!removed){observePage(entry.page);return;}
      observedPages.get(entry.page)?.();
      // A closed tab cannot be reused. Let its current call return the dispatch evidence.
      if(!entry.page.isClosed())navigation.get(entry.page)?.clearClientState();
      navigation.delete(entry.page);
      const remaining=phase==="HUMAN"||publicContext?tabs.list():tabs.app();
      if(phase!=="CLOSED"&&!remaining.length&&!tabs.list().some(({page})=>navigationRecoverable(page)))browserClosed();
    });
  }else{
    page.once("close",browserClosed);
    page.once("crash",browserClosed);
  }
  if(publicContext&&!workerOwned){
    absoluteEnd=sessionTtlMs===null?Infinity:Date.now()+sessionTtlMs;
    if(idleTtlMs===null)deadline(sessionTtlMs??Infinity,expiryReason);
    else touch();
  }else if(!publicContext)deadline(loginTtlMs,LOGIN_ENDED);
  if(publicContext)frames?.start();
  // The few Native operations that read a mark of the product's own document. An answer other than null is why it could not be opened.
  async function applicationFor(candidate,input){
    if(!readsProductDocument(input?.operation)||bare?.page!==candidate)return null;
    const opened=await openApplication(candidate);
    return opened.status==="OK"?null:{status:opened.status==="AUTH_REQUIRED"?"AUTH_REQUIRED":"UPSTREAM_ERROR"};
  }
  // The web application goes to its sign-in page when the product ended the sign-in, and that ends the browser (observePage). Without
  // the application the product is asked, when a call was refused for want of a sign-in. The answer of the call leaves first.
  async function endWhenSignedOut(candidate,result){
    if(result?.status==="AUTH_REQUIRED"&&phase==="AI"&&await productSaysSignedOut(candidate))
      endAfterCalls(()=>upstreamEnded("UPSTREAM_SIGNED_OUT"),true);
  }
  const executeRegisteredNativeRead=markActivity(async(pageId,input,signal,until)=>{
    if(!registeredReads||phase!=="AI"||signal?.aborted)return {status:"AUTH_REQUIRED"};
    const candidate=tabs?.app().find(entry=>entry.id===pageId)?.page;
    if(!candidate)return {status:"AUTH_REQUIRED"};
    if(openingApplication)await applicationOpened();
    const renewed=product?.used(candidate);
    const result=await tabGate.exclusive(async()=>await applicationFor(candidate,input)??registeredReads.execute(candidate,input,signal,until));
    await renewed;
    await endWhenSignedOut(candidate,result);
    // A read cut off because the session ended says so. Any other failure of the browser keeps its own answer.
    return result?.status==="UPSTREAM_ERROR"&&phase!=="AI"?{status:"AUTH_REQUIRED"}:result;
  });
  const executeRegisteredNativeEffect=markActivity(async(pageId,input,signal)=>{
    if(!registeredReads||phase!=="AI"||signal?.aborted)return {status:"AUTH_REQUIRED"};
    const candidate=tabs?.app().find(entry=>entry.id===pageId)?.page;
    if(!candidate)return {status:"AUTH_REQUIRED"};
    if(openingApplication)await applicationOpened();
    const renewed=product?.used(candidate);
    const result=await tabGate.exclusive(async()=>await applicationFor(candidate,input)??registeredReads.executeEffect(candidate,input,signal));
    await renewed;
    await endWhenSignedOut(candidate,result);
    return result;
  });
  return Object.freeze({surface:generic?"browser":"native_api",...(registeredNativeAccount!==undefined?{executeRegisteredNativeRead,executeRegisteredNativeEffect}:{}),proof:guarded,ui,browserSettings,...(tabs?{listPages,recoverablePages}:{}),...(generic?{browserControlAvailable,navigationRecoverable}:{}),...(adapter?{executeNativeOperation:adapter.executeNativeOperation}:{}),readArtifact:markActivity(artifacts.read),exportArtifact:markActivity(artifacts.exportEntry),importArtifact:markActivity(artifacts.importEntry),dropArtifact:artifacts.dropEntry,humanReady,
    clearClientState,beginReauthentication,
    // What a person may look at while the AI has the browser. Nothing here acts on a page.
    ...(registeredSite&&tabs?{watched:Object.freeze({
      pages:()=>phase==="AI"?tabs.list().map(({id,page,origin})=>({id,page,origin})):[],
      page:id=>tabs.get(id)?.page??tabs.app()[0]?.page??null,
      subscribe:notify=>tabs.subscribe(()=>notify()),
      // A browser at rest draws nothing. It draws for as long as somebody looks.
      hold:()=>{
        const release=frames?.hold()??(()=>{});
        void openForPerson();
        return release;
      }
    })}:{}),
    cancelHuman:()=>{
      if(phase!=="HUMAN")return Promise.resolve();
      endBrowserScope();
      return lifecycle.nativeClosed("revoked");
    },
    ...(!publicContext?{returnControl,...(registeredNativeAccount!==undefined?{openBare,restoreIdentity}:{}),bareShown,restoreSession,restoreFailure,restoreEvidence,captureLoginBaseline,captureState,captureStateExplained,storageUsage}:{}),dispose,
    ...(!publicContext?{sessionExpiresAt,preserveSession:()=>{if(phase==="AI")preserve=true;}}:{}),
    logoutCurrent:async()=>{
    preserve=false;
    await dispose();
    return logoutResult??unknown();
  }});
}
