// Private lifecycle for a pinned Playwright page. The opener supplies transport,
// the human input channel and deployment-specific authentication hooks.
import {createHash,randomUUID} from "node:crypto";
import {createBrowserFileTransfer} from "./file_transfer.mjs";
import {createSessionArtifacts,originalDownloadLimit} from "./session_artifacts.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createDialogControl} from "./dialog_control.mjs";
import {createExactOriginMatcher,createSiteMatcher} from "./same_site.mjs";
import {mimeValue} from "./file_spool.mjs";
import {settings} from "./target_settings.mjs";
import {createNativeLifecycle} from "../cert-verify/native_lifecycle.mjs";
import {protectedBrowserView} from "./playwright_protected_view.mjs";
import {prepareRestore} from "./session_restore.mjs";
import {waitUntilQuiet} from "./restore_quiet.mjs";

const unavailable=()=>({authenticated:false,binding_invalid:true});
const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;

// The universal tunnel leaves HTTPS opaque. Intercept only the marked browser
// request and stream its response to the private binding via Chromium.
export async function readOriginalDownload(context,frame,{url,kind},timeout,authorize){
  const marker="application/x-isoc-"+randomUUID();
  const chunks=[],hash=createHash("sha256");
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
      let stream,value=failed;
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
        const limit=originalDownloadLimit(kind);
        if(expected!==null&&(!/^\d+$/u.test(length)||!Number.isSafeInteger(expected)))return;
        if(expected>limit){value={status:"FILE_TOO_LARGE"};return;}
        ({stream}=await send("takeResponseBodyAsStream"));
        let bytes=0;
        while(!finished){
          const {data,base64Encoded,eof}=await cdp.send("IO.read",{handle:stream,size:64*1024});
          if(finished)break;
          const chunk=Buffer.from(data,base64Encoded?"base64":"utf8");
          chunks.push(chunk);
          bytes+=chunk.length;
          if(bytes>limit){value={status:"FILE_TOO_LARGE"};return;}
          if(expected!==null&&bytes>expected)return;
          hash.update(chunk);
          if(eof){
            if(expected===null||bytes===expected)
              value={chunks,contract:{url,kind,mime_type,bytes,sha256:hash.digest("hex")}};
            return;
          }
        }
      }finally{
        if(stream)await cdp.send("IO.close",{handle:stream}).catch(()=>{});
        if(value.contract)await send("fulfillRequest",{responseCode:204,responseHeaders:[],body:""});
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
    if(!outcome.contract)for(const chunk of chunks)chunk.fill(0);
    return outcome;
  }catch{
    finish(failed);
    for(const chunk of chunks)chunk.fill(0);
    return failed;
  }finally{
    clearTimeout(timer);
    if(markedRequest&&!requestSettled)await cdp.send("Fetch.failRequest",{requestId:markedRequest,errorReason:"Aborted"}).catch(()=>{});
    await cdp?.detach().catch(()=>{});
  }
}

export function bindPlaywrightSession({page,origin,account,generic=false,registeredSite=false,publicContext=false,registeredOrigin=()=>null,publicNavigation=()=>null,revokeHuman,closeBrowser,loginTtlMs,sessionTtlMs,
  beforeIdleClose,restoredExpiresAt,captureAllowed=()=>false,beforeLogout=()=>{},onClosed=()=>{},idleTtlMs=null,onHumanAuthentication=()=>{},onControlVerified=()=>{},requestFailures=()=>[],recoverInitialization=async()=>"SKIPPED",effectGate=null,reviewedScope=null,downloads=null,uploads=null,effects=null,reviewPath=null,projectObject,createSessionAuth,createAdapter=null,spool=null,downloadResponses=null,validateDownload,context=null,tabs=null,policyProfile="reviewed",siteMatcher=generic?createSiteMatcher(origin):createExactOriginMatcher(origin)}){
  if(!publicContext)origin=settings(origin).origin;
  if(!page||!["url","evaluate","once","off"].every(key=>typeof page[key]==="function")||
     (generic?(policyProfile!=="universal"||account!==undefined||createSessionAuth!==undefined):
       (typeof account!=="string"||!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account)||typeof createSessionAuth!=="function"))||
     ![revokeHuman,closeBrowser,captureAllowed,beforeLogout,onClosed,onHumanAuthentication,onControlVerified,requestFailures,recoverInitialization].every(fn=>typeof fn==="function")||
     !duration(loginTtlMs)||(sessionTtlMs===null?!duration(idleTtlMs):!duration(sessionTtlMs))||
     (idleTtlMs!==null&&!duration(idleTtlMs)))throw Error("Invalid trusted Playwright binding");

  let phase=publicContext?"AI":"HUMAN",timer,handBack,fingerprint=null,humanFingerprint=null,logoutResult,absoluteEnd=0;
  let preserve=false;
  let reviewGeneration=randomUUID();
  let clientEpoch=0,initializationRecovery="SKIPPED";
  let stopTracking;
  const lifecycle=createNativeLifecycle({onClosed,cleanup:async()=>{
    phase="CLOSED";
    clearTimeout(timer);
    stopTracking?.();
    if(tabs)context.off("close",browserClosed);
    page.off("close",browserClosed);
    page.off("crash",browserClosed);
    // A verified human sign-in can also be logged out when the member
    // cancels before hand-back. A late proof cannot publish a binding.
    try{
      if(!preserve&&(fingerprint||humanFingerprint))await logoutOnce();
    }finally{
      await closeBrowser();
    }
  }});
  function endBrowserScope(){
    phase="CLOSED";
    reviewedScope?.close();
    downloads?.close();
    uploads?.close();
    effects?.close();
    transfer?.clear();
    artifacts.close();
    clearTimeout(timer);
  }
  function browserClosed(reason="error"){
    endBrowserScope();
    void lifecycle.nativeClosed(typeof reason==="string"?reason:"error").catch(()=>{});
  }
  function deadline(ms,reason="error"){
    clearTimeout(timer);
    const scheduled=setTimeout(async()=>{
      if(reason==="idle"&&beforeIdleClose&&phase==="AI"){
        let saved=false;
        try{saved=await beforeIdleClose({captureState,storageUsage,sessionExpiresAt});}catch{}
        if(timer!==scheduled||phase!=="AI")return;
        preserve=saved===true&&absoluteEnd>Date.now();
      }
      browserClosed(reason);
    },ms);
    timer=scheduled;
    timer.unref?.();
  }
  // Inactivity limit (service mode): only real tool use counts. Background proof
  // polling (`status`) never extends a session. Optional absolute limits and
  // native/OAuth revocation still end the binding.
  const expiryReason=beforeIdleClose?"expired":"error";
  function touch(){
    if(idleTtlMs===null||phase!=="AI")return;
    const remaining=absoluteEnd-Date.now();
    deadline(Math.max(1,Math.min(idleTtlMs,remaining)),idleTtlMs<remaining?"idle":expiryReason);
  }
  const markActivity=fn=>async(...args)=>{
    const result=await fn(...args);
    if(result?.status==="OK"||result?.authenticated===true)touch();
    return result;
  };
  const auth=generic?null:createSessionAuth({page,origin,account,phase:()=>phase,binding:()=>fingerprint??humanFingerprint,beforeLogout});
  const adapter=policyProfile==="reviewed"?createAdapter?.({account,effectGate,createProof:auth.createProof,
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
    return /Invalid response type/u.test(text)?"proof_response_type":
      /Invalid native auth state/u.test(text)?"proof_auth_state":/Native upstream unavailable/u.test(text)?"proof_upstream":
      /Build unavailable|Unsupported product build/u.test(text)?"proof_build":
      /Execution context was destroyed/u.test(text)?"proof_navigated":/not valid JSON|Unexpected (token|end of JSON)|Response too large/u.test(text)?"proof_parse":"proof_error";
  }
  // refuse, when given, is told which step said no, as a fixed word; it never sees a value.
  async function humanReady(candidate,refuse=()=>{}){
    if(phase!=="HUMAN"){refuse("not_human_phase");return false;}
    if(generic){
      const ready=await genericReady(candidate)&&phase==="HUMAN";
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
  async function verifyAI(){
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
  }
  const artifacts=createSessionArtifacts({origin,verify:verifyAI,evictDelivered:policyProfile==="universal",projectObject,validateDownload,spool});
  // The existing transport proof protocol also requests an identifier-free current-user check.
  const guarded=adapter?.proof??lifecycle.wrapProof(generic?{status:unavailable,compareVisibleIdentifier:unavailable}:{
    status:verifyAI,compareVisibleIdentifier:markActivity(expected=>expected==null?verifyAI():unavailable())});
  const transfer=spool?createBrowserFileTransfer(artifacts,downloadResponses,spool,()=>phase==="AI"):null;
  transfer?.listen(context);
  async function downloadBrowserLink(url,frame,stillCurrent,shown,timeout){
    if(!downloads||!await stillCurrent()||(await verifyAI()).authenticated!==true)return {status:"FILE_TRANSFER_UNAVAILABLE"};
    const epoch=clientEpoch,permit=downloads.begin(url);
    if(!permit)return {status:"FILE_TRANSFER_UNAVAILABLE"};
    try{
      if(!await stillCurrent()||epoch!==clientEpoch)return {status:"STALE_REFERENCE"};
      // The request uses the live native browser context. Only the private
      // relay sees the file bytes; page code receives a status with no body.
      const status=await frame.evaluate(async({url,marker,timeout})=>{
        const response=await fetch(url,{method:"GET",credentials:"same-origin",cache:"no-store",redirect:"error",
          headers:{"x-isoc-native-effect":marker},signal:AbortSignal.timeout(timeout)});
        return response.status;
      },{url,marker:permit.marker,timeout});
      if(status!==204)return {status:"DOWNLOAD_FAILED"};
      if(epoch!==clientEpoch||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"AUTH_REQUIRED"};
      const result=permit.take();
      if(!result)return {status:"DOWNLOAD_FAILED"};
      try{return artifacts.storeDownload(result.bytes,result.contract,shown.surface);}
      finally{result.bytes.fill(0);}
    }catch{return {status:"DOWNLOAD_FAILED"};}
    finally{permit.close();}
  }
  async function downloadBrowserOriginal(target,frame,stillCurrent,surface,timeout,checkSignIn){
    const epoch=clientEpoch;
    const authorize=async()=>{
      if(epoch!==clientEpoch||(await verifyAI()).authenticated!==true)return {status:"AUTH_REQUIRED"};
      if(!await stillCurrent())return {status:"STALE_REFERENCE"};
      return checkSignIn();
    };
    const denial=await authorize();
    if(denial)return denial;
    const result=await readOriginalDownload(context,frame,target,timeout,authorize);
    if(!result.contract)return result;
    try{
      return await authorize()??artifacts.storeDownload(result.chunks,result.contract,surface,{original:true});
    }finally{for(const chunk of result.chunks)chunk.fill(0);}
  }
  async function requestBrowserUpload(target,stillCurrent){
    if(!uploads||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"FILE_TRANSFER_UNAVAILABLE"};
    const pending=uploads.request({...target,account:fingerprint});
    return pending?{status:"CONFIRMATION_REQUIRED",data:{confirmation_id:pending.id,filename:pending.filename,
      review_path:reviewPath,expires_at:pending.expires_at}}:{status:"FILE_TRANSFER_UNAVAILABLE"};
  }
  async function executeBrowserUpload(target,element,stillCurrent,timeout){
    if(!uploads||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"FILE_TRANSFER_UNAVAILABLE"};
    const epoch=clientEpoch,permit=uploads.begin({...target,account:fingerprint});
    if(!permit)return {status:"CONFIRMATION_REQUIRED"};
    // A native form submission can replace the execution context while the
    // MCP call is awaiting it. One deadline covers selection, dispatch,
    // response and redirect settling; never wait on the detached input.
    const until=performance.now()+timeout;
    let committed=false,loaded=false,expired=false,timer;
    const onNavigate=frame=>{if(frame===page.mainFrame()){committed=true;loaded=false;}};
    const onLoaded=()=>{if(committed)loaded=true;};
    page.on("framenavigated",onNavigate);
    page.on("domcontentloaded",onLoaded);
    const remaining=()=>Math.max(1,Math.ceil(until-performance.now()));
    const deadline=new Promise(resolve=>{timer=setTimeout(()=>{
      expired=true;
      permit.close();
      resolve({status:"OUTCOME_UNKNOWN"});
    },remaining());});
    const work=(async()=>{
      if(!permit.active()||!await stillCurrent()||expired||epoch!==clientEpoch)return {status:"STALE_REFERENCE"};
      await element.setInputFiles({name:permit.name,mimeType:permit.mimeType,buffer:permit.bytes},{timeout:remaining()});
      if(!permit.started()){
        if(!permit.active()||!await stillCurrent()||expired||epoch!==clientEpoch)return {status:"OUTCOME_UNKNOWN"};
        // Schedule the one native submission after the evaluation returns,
        // rather than holding an evaluation open across document replacement.
        await element.evaluate((node,expected)=>{
          const form=node.form;
          if(!node.isConnected||!form||location.href!==expected.document||form.action!==expected.action||
             node.name!==expected.field||form.method!=="post"||form.enctype!=="multipart/form-data"||
             !["","_self"].includes(form.target)||[...form.elements].some(control=>control!==node&&
               !(["submit","button"].includes(control.type)&&!control.name)))return false;
          setTimeout(()=>{if(node.isConnected&&node.form===form&&location.href===expected.document&&
            form.action===expected.action&&node.name===expected.field)form.requestSubmit();},0);
          return true;
        },{document:target.document,action:target.action,field:target.field});
      }
      while(!expired&&permit.active()&&performance.now()<until){
        const response=permit.response();
        if(response!==null&&(!(response>=300&&response<400)||committed&&loaded))break;
        await new Promise(resolve=>setTimeout(resolve,25));
      }
      if(expired||epoch!==clientEpoch||!permit.active())return {status:"OUTCOME_UNKNOWN"};
      const status=permit.response();
      if(status===null||status>=300&&status<400&&(!committed||!loaded))return {status:"OUTCOME_UNKNOWN"};
      if((await verifyAI()).authenticated!==true||expired||epoch!==clientEpoch)return {status:"OUTCOME_UNKNOWN"};
      if(status===401||status===403)return {status:"FORBIDDEN"};
      if(status<200||status>=400)return {status:"UPLOAD_FAILED"};
      return {status:"OK",data:{outcome:"SUBMITTED",http_status:status,verification:"REQUIRES_UI_READBACK"}};
    })().catch(()=>({status:"OUTCOME_UNKNOWN"}));
    try{
      const result=await Promise.race([work,deadline]);
      // A stuck browser operation must not remain eligible to send a later
      // request or leave staged files accessible. Close only this binding.
      if(expired)browserClosed();
      return result;
    }finally{
      clearTimeout(timer);
      permit.close();
      page.off("framenavigated",onNavigate);
      page.off("domcontentloaded",onLoaded);
      if(!expired&&!committed&&epoch===clientEpoch){
        // No old-document cleanup on a committed redirect. If the context is
        // stalled, revoke the binding instead of blocking the tool indefinitely.
        let cleanupTimer;
        try{
          const cleaned=await Promise.race([(async()=>{
            if(await stillCurrent())await element.setInputFiles([],{timeout:1000});
            return true;
          })().catch(()=>false),new Promise(resolve=>{cleanupTimer=setTimeout(()=>resolve(false),1000);})]);
          if(!cleaned)browserClosed();
        }finally{clearTimeout(cleanupTimer);}
      }
    }
  }
  async function requestBrowserEffect(target,stillCurrent){
    if(!effects||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"EFFECT_NOT_REVIEWED"};
    const pending=effects.request({...target,account:fingerprint});
    return pending?{status:"CONFIRMATION_REQUIRED",data:{confirmation_id:pending.id,summary:pending.summary,
      review_path:reviewPath,expires_at:pending.expires_at}}:{status:"EFFECT_NOT_REVIEWED"};
  }
  async function executeBrowserEffect(target,element,stillCurrent,timeout){
    if(!effects||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"EFFECT_NOT_REVIEWED"};
    const epoch=clientEpoch,permit=effects.begin({...target,account:fingerprint});
    if(!permit)return {status:"CONFIRMATION_REQUIRED"};
    const until=performance.now()+timeout;
    try{
      if(!permit.active()||!await stillCurrent()||epoch!==clientEpoch)return {status:"STALE_REFERENCE"};
      await element.click({timeout:Math.max(1,Math.floor(until-performance.now()))});
      while(permit.active()&&permit.response()===null&&performance.now()<until)
        await new Promise(resolve=>setTimeout(resolve,50));
      const status=permit.response();
      if(epoch!==clientEpoch||(await verifyAI()).authenticated!==true||status===null)return {status:"OUTCOME_UNKNOWN"};
      if(status===401||status===403)return {status:"FORBIDDEN"};
      if(status<200||status>=400)return {status:"OUTCOME_UNKNOWN"};
      return {status:"OK",data:{outcome:"SUBMITTED",http_status:status,verification:"REQUIRES_UI_READBACK"}};
    }catch{return {status:"OUTCOME_UNKNOWN"};}
    finally{permit.close();}
  }
  const navigation=new Map();
  let actionPage,activeActions=0;
  // Native download accounting is context-wide. Keep overlapping page actions
  // from associating another tab's completed download with their result.
  const tabAction=(candidate,name,fn)=>!tabs||["artifact_list","file_put"].includes(name)?fn:async(...args)=>{
    if(actionPage&&actionPage!==candidate)return {status:"BROWSER_BUSY"};
    actionPage=candidate;
    activeActions++;
    try{return await fn(...args);}
    finally{if(--activeActions===0)actionPage=null;}
  };
  function pageUi(candidate){
    if(navigation.has(candidate))return navigation.get(candidate).ui;
    const verify=tabs?async()=>({authenticated:phase==="AI"&&(publicContext?!candidate.isClosed():onApprovedSite(candidate))}):verifyAI;
    const {clearClientState,...browser}=createBrowserNavigation(candidate,origin,verify,
     {dialogs:policyProfile==="universal"?createDialogControl(candidate,{holdBeforeUnload:()=>phase==="AI"}):null,captureAllowed,artifacts,transfer,registeredSite,publicContext,registeredOrigin,publicNavigation:()=>publicNavigation(candidate),readVisibleObject:adapter?.readVisibleObject,effectGate,requestFailures,initializationRecovery:()=>initializationRecovery,product:adapter?.product,policyProfile,siteMatcher,
     ...(generic?{navigationRecoverable:()=>navigationRecoverable(candidate)}:{}),
     approvedPage:path=>reviewedScope?.document(path)===true,approvedFrame:reviewedScope?.frame??null,approvedFrameCapture:reviewedScope?.captureFrame??null,downloadBrowserLink:downloads?downloadBrowserLink:null,
     downloadBrowserOriginal:policyProfile==="universal"&&spool&&context?downloadBrowserOriginal:null,
     requestBrowserUpload:uploads?requestBrowserUpload:null,executeBrowserUpload:uploads?executeBrowserUpload:null,
     openedPages:tabs?()=>(publicContext?tabs.list():tabs.app()).filter(entry=>entry.opener===tabs.find(candidate)?.id):null,
     reviewedEffects:reviewedScope?.effectsFor??null,requestBrowserEffect:effects?requestBrowserEffect:null,executeBrowserEffect:effects?executeBrowserEffect:null});
    const ui=Object.freeze(Object.fromEntries(Object.entries({...browser,...adapter?.ui})
      .map(([name,fn])=>[name,markActivity(tabAction(candidate,name,fn))])));
    navigation.set(candidate,{ui,clearClientState});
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
  function returnControl(candidate=page){
    if(handBack)return handBack;
    if(phase!=="HUMAN")return Promise.resolve(false);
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
            const authenticationOnly=other=>!onApprovedSite(other)||
              other!==candidate&&tabs.find(other)?.visitedExternal;
            await Promise.all(context.pages().filter(authenticationOnly).map(other=>other.close()));
            if(!await genericSettled(candidate)||phase!=="VERIFYING"||context.pages().some(authenticationOnly))return decline("not_settled");
          }
        }else{
          thrownAs="handback_identity_error";
          const result=await auth.identity();
          if(phase!=="VERIFYING")return decline("phase_changed");
          if(!verifiedIdentity(result))return decline("identity_unverified");
          if(humanFingerprint!==null&&humanFingerprint!==result.binding)return decline("identity_changed");
          fingerprint=result.binding;
          humanFingerprint=null;
          thrownAs="handback_recovery_error";
          initializationRecovery=await recoverInitialization();
          if(phase!=="VERIFYING")return decline("phase_changed");
          if(initializationRecovery!=="SKIPPED"){
            // A refreshed document is not proof of authentication or data readiness.
            thrownAs="handback_recheck_error";
            const fresh=await auth.identity();
            if(phase!=="VERIFYING")return decline("phase_changed");
            if(!verifiedIdentity(fresh))return decline("recheck_unverified");
            if(fresh.binding!==fingerprint||fresh.tenant_digest!==result.tenant_digest)return decline("recheck_changed");
          }
          thrownAs="handback_error";
          reviewedScope?.enableOrdinary(result.tenant_digest);
        }
        if(Number.isFinite(restoredExpiresAt)&&restoredExpiresAt<=Date.now())return decline("expired");
        onControlVerified();
        phase="AI";
        if(!absoluteEnd)absoluteEnd=Math.min(restoredExpiresAt??Infinity,sessionTtlMs===null?Infinity:Date.now()+sessionTtlMs);
        const remaining=absoluteEnd-Date.now();
        deadline(Math.max(1,Math.min(idleTtlMs??Infinity,remaining)),(idleTtlMs??Infinity)<remaining?"idle":expiryReason);
        return true;
      }catch{return decline(thrownAs);}
      finally{if(phase!=="AI"&&phase!=="CLOSED")browserClosed();}
    })();
    return handBack;
  }
  // Which step refused the last restore, as one fixed word; null when none has failed. It is the only trace a failed restore leaves,
  // because the stored state is deleted when the restore fails.
  let restoreRefusal=null;
  const restoreFailure=()=>restoreRefusal;
  async function restoreSession(){
    restoreRefusal=null;
    const refuse=reason=>{restoreRefusal=reason;return false;};
    if(Number.isFinite(restoredExpiresAt)&&restoredExpiresAt<=Date.now())return refuse("expired");
    if(generic){
      // Restored cookies are not proof that the application still accepts them. A single-page application draws its
      // sign-in form after the document has loaded, so the page must stay free of credential fields for a short window.
      // A scan that cannot conclude because the page is changing is retried, not treated as a login form.
      const quiet=await waitUntilQuiet({
        scan:()=>protectedBrowserView(page,{universal:true}),
        settle:()=>page.waitForLoadState("networkidle",{timeout:3000}).catch(()=>{}),
        sleep:ms=>new Promise(resolve=>setTimeout(resolve,ms))});
      if(!quiet)return refuse("sign_in_form");
    }
    // A native page can still be navigating when the proof first runs (an application redirect after load), which destroys the
    // proof's execution context. The page settles before each proof, and a proof that failed only for that reason is made
    // again, at most three times; any other failure ends the restore at once. Each attempt is a whole proof of the account.
    const settle=()=>Promise.resolve().then(()=>page.waitForLoadState("networkidle",{timeout:3000})).catch(()=>{});
    let ready=false;
    for(let attempt=1;attempt<=3;attempt++){
      restoreRefusal=null;
      if(!generic)await settle();
      ready=await humanReady(page,reason=>{restoreRefusal=reason;});
      if(ready||restoreRefusal!=="proof_navigated")break;
    }
    if(!ready)return restoreRefusal===null?refuse("not_ready"):false;
    return await returnControl(page)||refuse(handbackRefusal??"handback_refused");
  }
  const sessionExpiresAt=()=>absoluteEnd;
  async function captureState(){
    if(phase!=="AI")return null;
    const epoch=clientEpoch;
    try{
      const state=await context.storageState();
      if(phase!=="AI"||epoch!==clientEpoch)return null;
      const {cookies,items}=prepareRestore(state,siteMatcher,origin);
      const origins=new Map();
      for(const {origin,name,value} of items){
        if(!origins.has(origin))origins.set(origin,[]);
        origins.get(origin).push({name,value});
      }
      return {cookies,origins:[...origins].map(([origin,localStorage])=>({origin,localStorage}))};
    }catch{return null;}
  }
  // What the browser holds that a restore cannot bring back: the saved state carries cookies and localStorage, not sessionStorage or
  // IndexedDB. Counts only; no name, key or value leaves this function. Null when the page cannot be read in time.
  async function storageUsage(){
    if(phase!=="AI")return null;
    const epoch=clientEpoch;
    const within=(promise,ms)=>{
      let timer;
      return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),ms);})]).finally(()=>clearTimeout(timer));
    };
    try{
      let indexeddbDatabases=0,indexeddbRecords=0,sessionStorageKeys=0;
      const state=await within(context.storageState({indexedDB:true}),3000);
      for(const entry of state.origins??[]){
        if(!siteMatcher.contains(entry.origin))continue;
        for(const database of entry.indexedDB??[]){
          indexeddbDatabases++;
          for(const store of database.stores??[])indexeddbRecords+=Array.isArray(store.records)?store.records.length:0;
        }
      }
      const open=(tabs?tabs.app().map(item=>item.page):[page]).filter(candidate=>!candidate.isClosed()&&onApprovedSite(candidate));
      for(const candidate of open)sessionStorageKeys+=await within(candidate.evaluate(()=>sessionStorage.length),1500).catch(()=>0);
      if(phase!=="AI"||epoch!==clientEpoch)return null;
      return {session_storage_keys:sessionStorageKeys,indexeddb_databases:indexeddbDatabases,indexeddb_records:indexeddbRecords};
    }catch{return null;}
  }
  function clearClientState(){
    if(phase!=="AI")return false;
    clientEpoch++;
    reviewGeneration=randomUUID();
    reviewedScope?.clear();
    effectGate?.clearGrants();
    clearBrowserOutput();
    downloads?.clear();
    uploads?.clear();
    effects?.clear();
    transfer?.clear();
    artifacts.clear();
    return true;
  }
  function beginReauthentication(){
    if(policyProfile!=="universal"||phase!=="AI"||activeActions||!clearClientState())return false;
    phase="HUMAN";
    handBack=null;
    humanFingerprint=null;
    deadline(Math.max(1,Math.min(loginTtlMs,absoluteEnd-Date.now())));
    return true;
  }
  function dispose(){
    endBrowserScope();
    return lifecycle.dispose();
  }
  if(tabs){
    context.once("close",browserClosed);
    stopTracking=tabs.subscribe((entry,removed)=>{
      if(!removed)return;
      navigation.get(entry.page)?.clearClientState();
      navigation.delete(entry.page);
      const remaining=phase==="HUMAN"||publicContext?tabs.list():tabs.app();
      if(phase!=="CLOSED"&&!remaining.length&&!tabs.list().some(({page})=>navigationRecoverable(page)))browserClosed();
    });
  }else{
    page.once("close",browserClosed);
    page.once("crash",browserClosed);
  }
  if(publicContext){
    absoluteEnd=sessionTtlMs===null?Infinity:Date.now()+sessionTtlMs;
    if(idleTtlMs===null)deadline(sessionTtlMs);
    else touch();
  }else deadline(loginTtlMs);
  return Object.freeze({policyProfile,proof:guarded,ui,...(tabs?{listPages,recoverablePages}:{}),...(generic?{browserControlAvailable,navigationRecoverable}:{}),...(adapter?{executeNativeOperation:adapter.executeNativeOperation,inspectVisibleCase:()=>ui.inspect_object({kind:"case"}),
    inspectVisibleAlert:()=>ui.inspect_object({kind:"alert"}),inspectVisibleDashboard:()=>ui.inspect_object({kind:"dashboard"}),
    inspectPostInstall:ui.post_install_audit}:{}),readArtifact:markActivity(artifacts.read),humanReady,
    // Trusted in-process authority only (exact confirmations, read scopes); never exposed as an MCP tool.
    reviewedEffect:async()=>effects&&(await verifyAI()).authenticated===true?effects.view():null,
    decideReviewedEffect:async(id,generation,decision,stillOwner)=>{
      if(!effects||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillOwner()||phase!=="AI"||generation!==reviewGeneration)return false;
      return effects.decide(id,decision);
    },
    reviewedUpload:async()=>uploads&&(await verifyAI()).authenticated===true?uploads.view():null,
    selectReviewedUpload:async(id,generation,name,bytes,stillOwner)=>{
      if(!uploads||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillOwner()||phase!=="AI"||generation!==reviewGeneration)return false;
      return uploads.select(id,name,bytes);
    },
    decideReviewedUpload:async(id,generation,decision,stillOwner)=>{
      if(!uploads||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillOwner()||phase!=="AI"||generation!==reviewGeneration)return false;
      return uploads.decide(id,decision);
    },
    reviewAvailable:()=>phase==="AI"&&!!reviewedScope?.choices().length,
    reviewedBrowserReads:async()=>reviewedScope&&(await verifyAI()).authenticated===true?
      {generation:reviewGeneration,choices:reviewedScope.choices(),active:reviewedScope.activeId()}:null,
    approveBrowserReads:async(id,generation,stillCurrent)=>{
      if(!reviewedScope||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillCurrent()||phase!=="AI"||generation!==reviewGeneration)return false;
      if(id===null)reviewedScope.clear();
      else if(!reviewedScope.activate(id))return false;
      reviewGeneration=randomUUID();
      clearBrowserOutput();
      downloads?.clear();
      uploads?.clear();
      effects?.clear();
      transfer?.clear();
      artifacts.clear();
      return true;
    },
    clearClientState,beginReauthentication,
    cancelHuman:()=>{
      if(phase!=="HUMAN")return Promise.resolve();
      endBrowserScope();
      return lifecycle.nativeClosed("revoked");
    },
    ...(!publicContext?{returnControl,restoreSession,restoreFailure,captureState,storageUsage}:{}),dispose,
    ...(beforeIdleClose?{sessionExpiresAt,preserveSession:()=>{if(phase==="AI")preserve=true;}}:{}),
    logoutCurrent:async()=>{
    preserve=false;
    await dispose();
    return logoutResult??unknown();
  }});
}
