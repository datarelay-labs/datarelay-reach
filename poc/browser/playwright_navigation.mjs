import {credentialFields,protectedBrowserView} from "./playwright_protected_view.mjs";
import {createOutcomeTracker} from "./outcome_tracker.mjs";
import {createSemanticObserver,recordBrowserDiagnostic} from "./playwright_semantics.mjs";
import {refPressKeys,refPressModifiers,refTypeMaxLength,universalBoundKinds,universalPointActions,universalRefActions} from "./universal_policy.mjs";
import {rowLimits} from "./page_extract.mjs";
import {createExactOriginMatcher,publicWebUrl} from "./same_site.mjs";
import {fileId} from "./file_spool.mjs";
import {renderOriginalPng,validCapture} from "./playwright_capture.mjs";
import {parseDialogInput} from "./dialog_control.mjs";
const exact=(value,fields)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key));
const text=value=>typeof value==="string"&&value.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
const opaque=value=>typeof value==="string"&&/^[a-f0-9-]{36}$/u.test(value);
// Generic Browser Core actions on any observed in-scope page. Nothing here names a product page, route or label:
// the target is a current document-bound reference, the action uses native Playwright actionability, and the effect it
// can cause is judged by the request boundary (effect gate / adapter policy), never by the control's label.
const genericRefActions=new Set([...universalRefActions,"request_upload","upload","request_effect","execute_effect"]);
function validPress({key,modifiers=[]}){
  if(!Array.isArray(modifiers)||modifiers.length>3||new Set(modifiers).size!==modifiers.length||
     !Array.from(modifiers).every(modifier=>refPressModifiers.includes(modifier)))return false;
  if(refPressKeys.includes(key))return true;
  return modifiers.length>0&&typeof key==="string"&&key.length===1&&/[a-z0-9]/u.test(key);
}
const witnessRoles=new Set(["heading","tab","region","status","columnheader","rowheader","cell","button","link","textbox","searchbox","checkbox","radio","switch","combobox","listitem","row","menuitem","menuitemcheckbox","menuitemradio",
  "treeitem","dialog","alertdialog","option","alert","navigation","main","table"]);
const timeout=5000;
const batchMaxSteps=4,batchDeadlineMs=30000;
// H03/H04: a batch step may name its target by role, name and frame instead of a reference known in advance. The step
// binds to the latest observe step of the same batch and only when exactly one observed control matches; anything else
// refuses before dispatch and lists what was seen. A bound step is not a new kind of action: the reference it resolves
// to goes through the same revision, scope, stale-reference and outcome checks as browser_act_ref.
const boundKinds=universalBoundKinds;
const boundPlaceholder="00000000-0000-4000-8000-000000000000";
const validFramePath=value=>Array.isArray(value)&&value.length<=8&&value.every(index=>Number.isInteger(index)&&index>=0&&index<=1023);
const validWithin=value=>exact(value,["role","name"])&&witnessRoles.has(value.role)&&text(value.name)&&!!value.name.trim();
const validBoundTarget=value=>exact(value,["role","name",...(Object.hasOwn(value??{},"frame")?["frame"]:[]),
    ...(Object.hasOwn(value??{},"within")?["within"]:[])])&&
  witnessRoles.has(value.role)&&text(value.name)&&!!value.name.trim()&&(!Object.hasOwn(value,"frame")||validFramePath(value.frame))&&
  (!Object.hasOwn(value,"within")||validWithin(value.within));
const candidateLimit=8;
const summarize=item=>({role:item.role,...(item.name?{name:item.name}:{}),...(item.frame?{frame:item.frame}:{}),
  ...(item.disabled===true?{disabled:true}:{}),ref:item.ref});
const frameKey=value=>JSON.stringify(value??[]);
function bindTarget({target,results,complete}){
  const refuse=(status,reason,revision,matches,candidates)=>({status,data:{reason,...(revision?{revision}:{}),matches,
    candidates:candidates.slice(0,candidateLimit).map(summarize)}});
  const observed=[...results].reverse().find(entry=>entry.op==="observe");
  const data=observed?.data;
  if(observed?.status!=="OK"||typeof data?.revision!=="string"||!Array.isArray(data.items))
    return refuse("TARGET_NOT_FOUND","no_observation",null,0,[]);
  // A continuation page lists only part of the page, so uniqueness cannot be proven from it.
  if(!complete.has(observed))return refuse("TARGET_NOT_FOUND","partial_observation",data.revision,0,[]);
  if(data.format!==undefined&&data.format!=="full")return refuse("TARGET_NOT_FOUND","partial_observation",data.revision,0,[]);
  const usable=data.items.filter(item=>typeof item.ref==="string"&&item.credential!==true&&item.capture_only!==true);
  const named=usable.filter(item=>item.role===target.role&&item.name===target.name);
  // The top document is the default scope; a control inside a frame is named with its frame path.
  const wanted=frameKey(target.frame);
  const matches=named.filter(item=>frameKey(item.frame)===wanted);
  // A cut-off observation cannot prove that the match is the only one, so it never binds.
  if(data.truncated===true)
    return refuse(matches.length?"TARGET_AMBIGUOUS":"TARGET_NOT_FOUND","observation_truncated",data.revision,matches.length,
      matches.length?matches:usable.filter(item=>item.role===target.role));
  if(matches.length===1)return {revision:data.revision,ref:matches[0].ref};
  if(matches.length>1)return refuse("TARGET_AMBIGUOUS","multiple_matches",data.revision,matches.length,matches);
  return refuse("TARGET_NOT_FOUND",named.length?"frame_required":"no_match",data.revision,0,
    named.length?named:usable.filter(item=>item.role===target.role));
}
// An observation that cannot prove the answer (none, a continuation page, a cut-off page) is not the end of the road
// for a named target: the scope is searched directly instead.
const observationUndecided=new Set(["no_observation","partial_observation","observation_truncated"]);
const dispatchingOps=new Set(["navigate","act_ref","act_point","act_target"]);
const refusedBeforeDispatch=new Set(["INVALID_INPUT","TARGET_NOT_FOUND","TARGET_AMBIGUOUS","DIALOG_PENDING"]);
// true only when the step is known to have dispatched, false only when it is known not to have, otherwise unknown, so
// that nobody repeats a write that may have happened.
function dispatchMarker(op,result){
  if(!dispatchingOps.has(op))return {};
  if(result.data?.outcome_facts?.dispatched===true||result.status==="OK")return {dispatched:true};
  // A reported false from a step that ended unverified can follow a partial dispatch (a drag that pressed and failed).
  return {dispatched:refusedBeforeDispatch.has(result.status)?false:"unknown"};
}
export {dispatchMarker};
function recoveryHint(op,reason,dispatched){
  if(reason==="DIALOG_PENDING")return "A page dialog is waiting. Answer it with browser_dialog (accept or dismiss, by dialog_id) before any other call."+
    (dispatched===true?" The step that opened it was dispatched; its outcome is known once the dialog is answered.":" The step was not dispatched.");
  if(!dispatchingOps.has(op))return "No change was made by the failed step. Observe again or wait longer, then retry the remaining steps.";
  if(reason==="TARGET_AMBIGUOUS"||reason==="TARGET_NOT_FOUND")
    return "Nothing was dispatched for the failed step. Pick a candidate and call browser_act_ref with the revision and ref shown, or observe again and name the control more exactly.";
  if(dispatched===false)return "The failed step was refused before it was dispatched. Observe again and retry with current input.";
  if(dispatched===true)return "The failed step was dispatched but its outcome is not confirmed. Observe the page before deciding; do not repeat the step blindly.";
  return "The failed step may or may not have taken effect. Observe the page before deciding; do not repeat the step blindly.";
}
const complexRefActions=new Set(["dblclick","contextclick","drag","slide"]);
const actionFields={drag:["target_ref"],slide:["value"],type:["text"],fill:["text"],choose:["text"],press:["key"],check:["checked"],request_effect:["effect_id"],execute_effect:["effect_id"]};
const validAction=input=>typeof input?.kind==="string"&&genericRefActions.has(input.kind)&&
  exact(input,["kind","revision","ref",...(actionFields[input.kind]??[]),
    ...(input.kind==="press"&&Object.hasOwn(input,"modifiers")?["modifiers"]:[])])&&
  opaque(input.revision)&&opaque(input.ref)&&(!["request_effect","execute_effect"].includes(input.kind)||typeof input.effect_id==="string"&&/^[a-z][a-z0-9_-]{0,47}$/u.test(input.effect_id))&&((input.kind!=="fill"&&input.kind!=="choose")||text(input.text))&&
  (input.kind!=="type"||typeof input.text==="string"&&input.text.length>0&&
    input.text.length<=2*refTypeMaxLength&&Array.from(input.text).length<=refTypeMaxLength)&&
  (input.kind!=="drag"||opaque(input.target_ref))&&(input.kind!=="slide"||Number.isFinite(input.value))&&
  (input.kind!=="press"||validPress(input))&&(input.kind!=="check"||typeof input.checked==="boolean");
const pointCoordinates=({x,y})=>Number.isSafeInteger(x)&&Number.isSafeInteger(y);
const validPointAction=input=>universalPointActions.includes(input?.kind)&&
  exact(input,["kind","revision","x","y",...(input.kind==="drag"?["to"]:[])])&&
  opaque(input.revision)&&pointCoordinates(input)&&
  (input.kind!=="drag"||exact(input.to,["x","y"])&&pointCoordinates(input.to));
// An approved document addressed without a product-specific surface name. An explicit path must be reviewed.
const pagePath=/^\/[^\s#\\]{0,512}$/u;
const pageTarget=input=>input&&Object.getPrototypeOf(input)===Object.prototype&&input.surface==="page"&&
  (exact(input,["surface"])||(exact(input,["surface","path"])&&typeof input.path==="string"&&pagePath.test(input.path)&&!input.path.startsWith("//")));
const validObserve=input=>exact(input,["view",...(Object.hasOwn(input??{},"since")?["since"]:[])])&&
  ["compact","interactive"].includes(input.view)&&(!Object.hasOwn(input,"since")||opaque(input.since));
const index=value=>Number.isSafeInteger(value)&&value>=0;
const observeFields={
  compact:{since:opaque,cursor:opaque},interactive:{since:opaque,cursor:opaque},overview:{},
  content:{offset:index,revision:opaque,links:value=>typeof value==="boolean"},
  rows:{table:index,row_cursor:opaque,limit:value=>index(value)&&value>=1&&value<=rowLimits.max},
  region:{revision:opaque,ref:opaque},
  target:{target:validBoundTarget}
};
const validUniversalObserve=input=>{
  if(typeof input?.view!=="string"||!Object.hasOwn(observeFields,input.view))return false;
  const fields=observeFields[input.view];
  const supplied=Object.keys(fields).filter(key=>Object.hasOwn(input,key));
  if(!exact(input,["view",...supplied])||!supplied.every(key=>fields[key](input[key])))return false;
  if(input.view==="interactive"||input.view==="compact")return supplied.length<2;
  if(input.view==="content")return !Object.hasOwn(input,"offset")||Object.hasOwn(input,"revision");
  if(input.view==="target")return supplied.length===1;
  return input.view!=="region"||supplied.length===2;
};
const validReady=(input,isTarget)=>exact(input,["target","witnesses","wait_ms",...(Object.hasOwn(input??{},"quiet_ms")?["quiet_ms"]:[])])&&isTarget(input.target)&&
  Number.isInteger(input.wait_ms)&&input.wait_ms>=0&&input.wait_ms<=timeout&&
  (!Object.hasOwn(input,"quiet_ms")||Number.isInteger(input.quiet_ms)&&input.quiet_ms>=0&&input.quiet_ms<=2000)&&
  Array.isArray(input.witnesses)&&input.witnesses.length>=1&&input.witnesses.length<=3&&
  input.witnesses.every(witness=>exact(witness,["role","name",...(Object.hasOwn(witness??{},"selected")?["selected"]:[])])&&
    witnessRoles.has(witness.role)&&text(witness.name)&&!!witness.name.trim()&&
    (!Object.hasOwn(witness,"selected")||(witness.role==="tab"&&typeof witness.selected==="boolean")));
const invalid=()=>Promise.resolve({status:"INVALID_INPUT"});

// Registration binds the browser to one exact origin. Navigation to same-site
// siblings and the tunnel's subresource admission do not confer file access.
export function originalDownloadTarget(value,kind,approvedOrigin,documentOrigin){
  const unavailable={status:"FILE_TRANSFER_UNAVAILABLE"};
  let url;
  try{url=new URL(value);}catch{return unavailable;}
  if(kind==="image"&&["blob:","data:"].includes(url.protocol))
    return {...unavailable,data:{source_kind:url.protocol.slice(0,-1)}};
  if(!["https:","http:"].includes(url.protocol)||url.username||url.password||url.href.includes("#")||
     kind==="link"&&url.href.includes("?"))return unavailable;
  if(url.origin!==approvedOrigin)return {...unavailable,data:{reason:"origin_not_approved"}};
  if(kind==="link"&&url.origin!==documentOrigin)return unavailable;
  return {url:url.href,kind};
}

export function createBrowserNavigation(page,origin,verify,{captureAllowed=()=>false,artifacts=null,transfer=null,registeredSite=false,publicContext=false,registeredOrigin=()=>null,publicNavigation=()=>null,deviceScaleFactor=1,readVisibleObject=null,effectGate=null,requestFailures=()=>[],initializationRecovery=()=>"SKIPPED",product=null,approvedPage=()=>false,approvedFrame=null,approvedFrameCapture=null,downloadBrowserLink=null,downloadBrowserOriginal=null,requestBrowserUpload=null,executeBrowserUpload=null,reviewedEffects=null,requestBrowserEffect=null,executeBrowserEffect=null,openedPages=null,policyProfile="reviewed",siteMatcher=createExactOriginMatcher(origin),navigationRecoverable=()=>false,snapshotBudgetMs=8000,compactBudgetMs=4000,denseNodeThreshold=6000,resolveMode="auto",loginDominanceK=3,readConcurrency=12,dialogs=null}={}){
  const universal=policyProfile==="universal";
  // `dialogs` is the page's dialog control (dialog_control.mjs), supplied by the session that owns the page: confirm and prompt
  // wait for the caller, as does beforeunload while the AI holds the page; alert is accepted and reported. Without one the browser's own default applies.
  const reviewedProduct=!universal&&!!product;
  const unsupportedAction=()=>({status:universal?"INVALID_INPUT":"EFFECT_NOT_REVIEWED"});
  if(!product&&!effectGate)throw Error("Generic browser effect gate required");
  const controls=product?.controls??{};
  // The generic interface may also address a canonical, already reviewed
  // product route. Resolve the adapter's existing contract instead of requiring
  // the client to translate a discovered URL into a product-specific tool target.
  function genericPathAllowed(path){
    if(!product||approvedPage(path))return true;
    try{
      const url=new URL(path,origin);
      if(!siteMatcher.contains(url)||url.hash||url.pathname+url.search!==path)return false;
      const reviewed=product.reviewedLink?.(path,url.href,origin,origin);
      return !!reviewed&&product.navigationTarget(reviewed)===path;
    }catch{return false;}
  }
  const genericPath=input=>pageTarget(input)&&typeof input.path==="string"&&genericPathAllowed(input.path)?input.path:null;
  function absoluteTarget(input){
    if(publicContext)return exact(input,["surface","url"])&&input.surface==="page"&&input.url?.length<=2048?publicWebUrl(input.url)?.href:null;
    if(!universal||!exact(input,["surface","url"])||input.surface!=="page"||typeof input.url!=="string"||
       input.url.length>2048||/[\s#\\]/u.test(input.url))return null;
    try{
      const url=new URL(input.url);
      return url.protocol==="https:"&&siteMatcher.contains(url)?url.href:null;
    }catch{return null;}
  }
  const navigationTarget=input=>publicContext?absoluteTarget(input):product?.navigationTarget(input)??genericPath(input)??absoluteTarget(input);
  const isTarget=input=>!!navigationTarget(input)||pageTarget(input)&&(!product||input.path===undefined);
  const validBrowserCapture=input=>validCapture(input)&&(input.kind!=="element"||
    (Object.hasOwn(input,"control")?Object.hasOwn(controls,input.control):opaque(input.revision)&&opaque(input.ref)));
  const validProfileAction=input=>universal&&input?.kind==="upload"?
    exact(input,["kind","revision","ref","file_ids",...(Object.hasOwn(input,"drop")?["drop"]:[])])&&
      (!Object.hasOwn(input,"drop")||input.drop===true)&&opaque(input.revision)&&opaque(input.ref)&&
      Array.isArray(input.file_ids)&&input.file_ids.length>0&&input.file_ids.length<=16&&input.file_ids.every(fileId):
    validAction(input)&&(universal?universalRefActions.includes(input.kind):!complexRefActions.has(input.kind));
  const validateObserve=universal?validUniversalObserve:validObserve;
  const validBoundAction=input=>{
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||!Object.hasOwn(input,"target")||!validBoundTarget(input.target))return false;
    const {target,...rest}=input;
    // The reference comes from the observation, never from the step.
    return !Object.hasOwn(rest,"revision")&&!Object.hasOwn(rest,"ref")&&boundKinds.includes(rest.kind)&&
      validAction({...rest,revision:boundPlaceholder,ref:boundPlaceholder});
  };
  const batchValidators={navigate:navigationTarget,ready:input=>validReady(input,isTarget),act_ref:validProfileAction,act_point:validPointAction,act_target:validBoundAction,
    observe:validateObserve,capture:validBrowserCapture,inspect_object:product?.validObject};
  if(![1,2].includes(deviceScaleFactor))throw Error("Unsupported browser device scale factor");
  if(!Number.isInteger(loginDominanceK)||loginDominanceK<0||loginDominanceK>50)
    throw Error("Invalid loginDominanceK");
  if(!Number.isInteger(readConcurrency)||readConcurrency<1||readConcurrency>32)
    throw Error("Invalid readConcurrency");
  let busy=false,batchReservation=null,clientGeneration=0,mainDocumentStatus;
  let responseSequence=0;
  // The navigation timing URL survives same-document route changes. Match it to the response.
  const documentResponses=new Map();
  const documentAddress=url=>url.split("#")[0];
  function mainDocumentResponse(url){
    return url===undefined?{sequence:responseSequence}:documentResponses.get(documentAddress(url));
  }
  if(universal)page.on?.("response",response=>{
    try{
      const request=response.request();
      if(request.isNavigationRequest()&&request.resourceType()==="document"&&request.frame()===page.mainFrame()){
        const status=response.status();
        mainDocumentStatus=status;
        if([204,205].includes(status)||[301,302,303,307,308].includes(status)&&response.headers()["location"])return;
        const address=documentAddress(response.url());
        documentResponses.delete(address);
        documentResponses.set(address,{sequence:++responseSequence,status});
        if(documentResponses.size>8)documentResponses.delete(documentResponses.keys().next().value);
      }
    }catch{/* Playwright may not have a frame for an early navigation request. */}
  });
  const mainStatus=()=>mainDocumentStatus;
  const semantics=createSemanticObserver(page,approvedFrame,universal,!!transfer,
    {snapshotBudgetMs,compactBudgetMs,denseNodeThreshold,resolveMode,loginDominanceK,readConcurrency,mainStatus});
  const tracker=typeof page.on==="function"?createOutcomeTracker(page,{mainDocumentResponse}):null;
  if(tracker)page.once?.("close",tracker.dispose);
  const protectedView=()=>protectedBrowserView(page,{approvedFrame,universal});
  async function nativeSignIn(){
    const {loginPage,denial}=await protectedBrowserView(page,{approvedFrame,universal,loginDominanceK,mainStatus,
      overview:true,onLoginDominance:counts=>recordBrowserDiagnostic(page,{login_dominance:counts})});
    return denial??(loginPage?publicContext?{status:"AUTH_REQUIRED",reason:"site_registration_required"}:{status:"AUTH_REQUIRED",native_sign_in:true}:null);
  }
  function clearClientState(){
    clientGeneration++;
    semantics.invalidate();
    effectGate?.drainBlocked?.();
    requestFailures();
  }
  // The generic core observes in-scope pages. A product may require a reviewed surface before exposing data.
  function scope(){
    const url=new URL(page.url());
    if(!siteMatcher.contains(url)||publicContext&&registeredOrigin(url.origin))return null;
    const described=product?.describeSurface(url);
    if(described)return described;
    return !product||approvedPage(url.pathname+url.search)?{surface:"page"}:null;
  }
  const location=()=>scope()?.surface??null;
  // Two addresses name the same document when only the order of the query parameters differs.
  function sameAddress(left,right){
    try{
      const a=new URL(left),b=new URL(right);
      const key=url=>[...url.searchParams].map(([name,value])=>name+"="+value).sort().join("&");
      return a.origin===b.origin&&a.pathname===b.pathname&&a.hash===b.hash&&key(a)===key(b);
    }catch{return false;}
  }
  function targetIsCurrent(target){
    const shown=scope();
    if(!shown)return false;
    if(target.surface==="page"){
      // An unspecified generic page means the currently authorized document.
      // An explicit path still requires the exact reviewed address.
      if(Object.hasOwn(target,"url"))return absoluteTarget(target)===page.url();
      if(target.path===undefined)return true;
      const current=new URL(page.url());
      return current.origin===origin&&current.pathname+current.search===target.path&&genericPathAllowed(target.path);
    }
    if(shown.surface!==target.surface)return false;
    return product?.matchesTarget(shown,target)===true;
  }
  function budget(limit,reservation){
    return reservation===null?limit:Math.max(1,Math.min(limit,Math.ceil(reservation.expires-performance.now())));
  }
  async function run(action,reservation=null,trackFiles=false,allowNavigationRecovery=false,overview=false){
    if(busy||batchReservation!==reservation)return {status:"BROWSER_BUSY"};
    const generation=reservation?.generation??clientGeneration;
    const authorized=async()=>(await verify()).authenticated===true&&generation===clientGeneration;
    busy=true;
    try{
      const ready=await authorized();
      // A waiting dialog stops the page, so every command says so at once instead of hanging behind it.
      if(dialogs&&ready){
        const waiting=dialogs.current();
        if(waiting)return {status:"DIALOG_PENDING",data:{dialog:waiting}};
        await dialogs.quiesce();
      }
      if(publicContext){
        const current=publicWebUrl(page.url()),site=current&&registeredOrigin(current.origin);
        if(site&&!allowNavigationRecovery)return {status:"AUTH_REQUIRED",registered_site_id:site};
        publicNavigation();
      }
      if(!ready&&!(allowNavigationRecovery&&generation===clientGeneration&&navigationRecoverable()))return {status:"AUTH_REQUIRED"};
      if((registeredSite&&universal&&ready&&!overview)||(publicContext&&!allowNavigationRecovery&&!overview&&scope())){
        const denial=await nativeSignIn();
        if(denial)return denial;
      }
      if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
      if(reservation?.expect&&!targetIsCurrent(reservation.expect))return {status:"PRECONDITION_FAILED"};
      const mark=trackFiles?transfer?.mark():undefined;
      const prior=trackFiles&&openedPages?new Set(openedPages().map(entry=>entry.id)):null;
      let result;
      if(dialogs){
        // The action stalls behind a dialog it opened; the dialog ends the wait and is returned to the caller.
        const raced=await dialogs.guard(action());
        result=raced.dialog?{status:"OK",data:{outcome:"DISPATCHED",dialog:raced.dialog,outcome_facts:{dialog_pending:true}}}:raced.value;
        const told=dialogs.take();
        if(told.length)result={...result,data:{...result.data,dialogs:told}};
      }else result=await action();
      if(publicContext){
        const outcome=publicNavigation();
        if(outcome)return outcome;
      }
      // The page is stopped behind the dialog: reading it for downloads, new pages or a sign-in form would only stall, and
      // a check that cannot read the page closes the call. Only the dialog's own text is returned; the session was checked
      // before the action, and the next command, once the dialog is answered, runs every check.
      if(result.data?.dialog)return await authorized()?result:{status:"AUTH_REQUIRED"};
      if(mark!==undefined){
        if(result.status!=="OK")await settleNetwork(budget(3000,reservation));
        const {downloads,failures}=await transfer.settle(mark,budget(3000,reservation));
        if(failures.length||downloads.length)result={...result,
          status:result.status==="UPLOAD_FAILED"?result.status:failures[0]??"OK",data:{...result.data,...(downloads.length?{downloads}:{}),
            ...(failures.length?{download_failures:failures}:{})}};
      }
      if(prior&&result.status==="OK"){
        const opened=await confirmedPages(openedPages().filter(entry=>!prior.has(entry.id)),reservation);
        if(opened.length)result={...result,data:{...result.data,page_ids:opened.map(entry=>entry.page_id),opened_pages:opened}};
      }
      if(registeredSite&&universal&&!overview||publicContext&&(allowNavigationRecovery||!overview)&&scope()){
        const denial=await nativeSignIn();
        if(denial)return publicContext&&allowNavigationRecovery&&result.data?.http_status!==undefined?
          {...denial,data:publicResponseFacts(result.data.http_status)}:denial;
      }
      return await authorized()?result:{status:"AUTH_REQUIRED"};
    }catch{
      return await authorized()?{status:"BROWSER_UNAVAILABLE"}:{status:"AUTH_REQUIRED"};
    }finally{busy=false;}
  }
  // Pages the action opened. Only what is known is reported: a page that has not started loading has no address
  // or title yet and is reported as loading, never guessed; a page that closed again is not reported. The wait for a
  // new page is short and bounded so a slow page never holds the action.
  async function confirmedPages(fresh,reservation){
    const entries=await Promise.all(fresh.map(async({id,page:opened})=>{
      try{await opened.waitForLoadState("domcontentloaded",{timeout:budget(1200,reservation)});}catch{}
      if(opened.isClosed())return null;
      let readable=false;
      try{
        let timer;
        const state=await Promise.race([opened.evaluate(()=>document.readyState),new Promise((_,reject)=>{timer=setTimeout(reject,500);})])
          .finally(()=>clearTimeout(timer));
        readable=state==="interactive"||state==="complete";
      }catch{}
      if(!readable)return {page_id:id,loading:true};
      const {url,url_redacted,title}=await pageSource(opened,500);
      return {page_id:id,...(url?{url}:{}),...(url_redacted?{url_redacted:true}:{}),...(title?{title}:{}),loading:false};
    }));
    return entries.filter(Boolean);
  }
  function reportedUrl(address,redaction){
    const url=new URL(address);
    if(!["https:","http:"].includes(url.protocol))return null;
    const original=url.href;
    url.username="";
    url.password="";
    if(publicContext||!siteMatcher.contains(url)){
      url.search="";
      url.hash="";
    }
    if(redaction&&url.href!==original)redaction.url_redacted=true;
    return url.href;
  }
  function publicResponseFacts(status){
    const redaction={};
    const url_after=reportedUrl(page.url(),redaction);
    return {http_status:status,url_after,...redaction};
  }
  // A refused or failed navigation never reloads a page that is still inside the permitted destination set (client
  // state is kept). The previously authorized document is revisited only when the page left that set (for example a
  // blocked document request), and the reviewed product profile keeps its original recovery contract.
  async function navigationResult(perform,reservation,{unapprovedOnly=false,document=false}={}){
    if(publicContext)return perform();
    const previous=scope()?new URL(page.url()):null,generation=clientGeneration;
    let success=false;
    let landed,blockedDocument=false;
    try{
      const result=await perform();
      success=result.status==="OK";
      if(success||reviewedProduct)return result;
      blockedDocument=document&&result.status==="EFFECT_BLOCKED"&&Array.isArray(result.data?.blocked)&&
        result.data.blocked.some(request=>request.class==="navigation");
      landed=reportedUrl(page.url());
      // A document address that the policy blocked may carry data; only the path is reported for it.
      if(landed&&blockedDocument){const bare=new URL(landed);bare.search="";bare.hash="";landed=bare.href;}
      return {...result,data:{...result.data,url_after:landed}};
    }finally{
      const left=!scope();
      if(!success&&previous&&!previous.username&&!previous.password&&!previous.hash&&page.url()!==previous.href&&
         (reviewedProduct?(!unapprovedOnly||left):(left||blockedDocument))&&(!reservation||performance.now()<reservation.expires)&&generation===clientGeneration){
        try{
          if((await verify()).authenticated===true&&generation===clientGeneration&&
             (!reservation||performance.now()<reservation.expires))
            await page.goto(previous.href,{waitUntil:"domcontentloaded",timeout:budget(8000,reservation)});
        }catch{}
      }
    }
  }
  async function settleOutcome(mark,reservation){
    if(!tracker)return {};
    const {dispatched,...facts}=await tracker.settle(mark,{maxMs:budget(3000,reservation),requestQuiet:universal});
    const redaction={};
    const url_before=reportedUrl(facts.url_before,redaction),url_after=reportedUrl(facts.url_after,redaction);
    return {...facts,url_before,url_after,...redaction};
  }
  function action(parameters,fields,validate,perform){
    if(!exact(parameters,["control",...fields])||typeof parameters.control!=="string"||
       !Object.hasOwn(controls,parameters.control)||!validate(parameters))return Promise.resolve({status:"INVALID_INPUT"});
    const input={...parameters},control=controls[input.control];
    return run(async()=>{
      const surface=location();
      if(!control.surfaces.includes(surface))return {status:"SURFACE_NOT_OBSERVED"};
      const locator=control.locator(page);
      if(await locator.count()!==1)return {status:"CONTROL_NOT_OBSERVED"};
      const dispatch=async()=>{
        await perform(locator,input);
        const updated=location();
        return updated?{status:"OK",data:{surface:updated,control:input.control}}:{status:"SURFACE_NOT_OBSERVED"};
      };
      return effectGate?leased(dispatch,{surface,control:input.control}):dispatch();
    });
  }
  // In-flight browser requests, to know when an interaction has settled.
  const inflight=new Set();
  if(typeof page.on==="function"){
    page.on("request",request=>{inflight.add(request);});
    for(const event of ["requestfinished","requestfailed"])page.on(event,request=>{inflight.delete(request);});
  }
  async function settleNetwork(limitMs){
    const end=performance.now()+limitMs;
    let quiet=0;
    while(performance.now()<end){
      quiet=inflight.size===0?quiet+50:0;
      if(quiet>=300)return true;
      await new Promise(resolve=>setTimeout(resolve,50));
    }
    return false;
  }
  const clickable=new Set(["button","link","tab","menuitem","menuitemcheckbox","menuitemradio","treeitem","checkbox","radio","switch","option","combobox","listbox","slider"]);
  const fillable=new Set(["textbox","searchbox","spinbutton","combobox"]);
  const togglable=new Set(["checkbox","switch","radio","menuitemcheckbox","menuitemradio"]);
  // Run one interaction inside an effect lease and report what the request boundary refused during it.
  // The status string stays EFFECT_BLOCKED for any gateway-refused request. This says what was refused: only reads
  // (the action may have been delivered and a document may have loaded) or an effect. Counts only; no request detail.
  function denialSummary(blocked){
    const counts={effect:0,read:0,render:0,navigation:0};
    for(const item of blocked)if(Object.hasOwn(counts,item.class))counts[item.class]++;
    const kind=counts.effect===0?"READ_DENIED":counts.read+counts.render+counts.navigation===0?"EFFECT_BLOCKED":"MIXED";
    return {kind,source:"GATEWAY_POLICY",counts};
  }
  function blockedRequests(armedOnly=false){
    return (effectGate?.drainBlocked?.()??[]).filter(item=>!armedOnly||item.armed).slice(0,8)
      .map(({id,method,path,class:kind,destination})=>({id,method,path,class:kind,destination}));
  }
  async function leased(operation,describe,reservation=null,keepNavigation=false){
    if(universal){
      requestFailures();
      const result=await operation();
      if(result.status!=="OK")return result;
      // A result that carries tracker outcome facts was already settled on DOM and request quiet by the same wait.
      if(typeof result.data?.outcome_facts?.waited_ms!=="number"&&(!reservation||performance.now()<reservation.expires))
        await settleNetwork(budget(3000,reservation));
      const documentFailure=result.data?.request_failures?.[0];
      const recent=requestFailures();
      const failures=recent.filter(item=>
        !(documentFailure&&item.category==="navigation"&&item.status===documentFailure.status)).slice(documentFailure?-7:-8);
      if(documentFailure)failures.push(documentFailure);
      return failures.length?{...result,data:{...result.data,request_failures:failures,diagnostic_scope:"this_request"}}:result;
    }
    if(!effectGate)return operation();
    effectGate.drainBlocked();
    const release=effectGate.arm();
    let outcome,failure;
    try{
      outcome=await operation();
      if(!reservation||performance.now()<reservation.expires)
        await settleNetwork(budget(3000,reservation));
    }catch(error){failure=error;}
    finally{release();}
    const blocked=blockedRequests(true);
    // A permitted document may render while a separate data/resource request is
    // denied. Keep the verified document available for observation/readiness.
    if(blocked.length){
      if(keepNavigation&&outcome?.status==="OK")
        return {...outcome,data:{...outcome.data,diagnostic_status:"EFFECT_BLOCKED",denial:denialSummary(blocked),blocked}};
      return {status:"EFFECT_BLOCKED",data:{...describe,denial:denialSummary(blocked),blocked}};
    }
    if(failure)throw failure;
    return outcome;
  }
  // An explicit Select All chord permits replacement only on its same observed target.
  let selectAllTarget=null;
  // Recheck focus after native focus events and between keystrokes. A handler may move focus
  // away from the pinned node or turn it into a protected field.
  const hasKeyboardFocus=element=>element.evaluate((node,selector)=>
    node.isConnected&&!node.closest(selector)&&node.getRootNode().activeElement===node&&node.ownerDocument.hasFocus(),
    credentialFields);
  async function pressChord(input,element,stillCurrent,actionTimeout){
    const deadline=performance.now()+actionTimeout();
    await element.focus();
    if(!await stillCurrent()||!await hasKeyboardFocus(element))throw Error("Keyboard target changed");
    const held=[];
    try{
      for(const modifier of input.modifiers){
        if(!await hasKeyboardFocus(element)||performance.now()>=deadline)throw Error("Keyboard target unavailable");
        held.push(modifier);
        await page.keyboard.down(modifier);
      }
      if(!await stillCurrent()||!await hasKeyboardFocus(element)||performance.now()>=deadline)
        throw Error("Keyboard target unavailable");
      await page.keyboard.press(input.key==="Space"?" ":input.key);
    }finally{
      let releaseError;
      for(const modifier of held.reverse()){
        try{await page.keyboard.up(modifier);}catch(error){releaseError=error;}
      }
      if(releaseError)throw releaseError;
    }
  }
  async function typeAtCaret(input,element,stillCurrent,actionTimeout,replaceSelection){
    const deadline=performance.now()+actionTimeout();
    await element.focus();
    if(!await stillCurrent())return null;
    const before=await element.evaluate((node,{selector,replaceSelection})=>{
      if(node.closest(selector)||node.getRootNode().activeElement!==node)return null;
      if(node instanceof HTMLInputElement||node instanceof HTMLTextAreaElement){
        if(node.selectionStart===null)return null;
        const value=node.value;
        if(replaceSelection&&node.selectionStart===0&&node.selectionEnd===value.length)return "";
        node.setSelectionRange(value.length,value.length);
        return value;
      }
      if(!node.isContentEditable)return null;
      const range=node.ownerDocument.createRange();
      range.selectNodeContents(node);
      range.collapse(false);
      const selection=node.ownerDocument.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      return false;
    },{selector:credentialFields,replaceSelection});
    if(before===null)return null;
    for(const character of input.text){
      if(!await hasKeyboardFocus(element)||performance.now()>=deadline)throw Error("Keyboard target unavailable");
      await page.keyboard.type(character,{delay:0});
    }
    return {expected:before===false?null:before+input.text};
  }
  const disposeHandles=handles=>Promise.allSettled(handles.map(handle=>handle.dispose()));
  const visibleMenus=frame=>frame.getByRole("menu").or(frame.getByRole("dialog"))
    .or(frame.getByRole("alertdialog")).filter({visible:true});
  async function menuAppeared(frame,menus,before,documentChanged){
    let after=[];
    try{
      after=await menus.elementHandles();
      return documentChanged?after.length>0:
        await frame.evaluate(({before,after})=>after.some(node=>!before.includes(node)),{before,after});
    }catch{return "unknown";}
    finally{await disposeHandles(after);}
  }
  async function contextClick(frame,element,stillCurrent,actionTimeout,reservation){
    const menus=visibleMenus(frame);
    const before=await menus.elementHandles();
    try{
      const mark=await tracker?.begin();
      if(!await stillCurrent())return null;
      await element.click({button:"right",timeout:actionTimeout()});
      const facts=await settleOutcome(mark,reservation);
      facts.dispatched=true;
      facts.menu_or_dialog_appeared=await menuAppeared(frame,menus,before,facts.document_changed);
      return facts;
    }finally{await disposeHandles(before);}
  }
  async function actPoint(input,reservation=null){
    if(!validPointAction(input))return invalid();
    if(!universal&&!effectGate)return unsupportedAction();
    const {x,y,kind,to}=input;
    return run(()=>semantics.resolvePoint(input,scope,async({hits,inspect,stalePoint})=>{
      const [source,destination]=hits;
      const shown={...scope(),in_frame:source.in_frame||destination?.in_frame===true,
        ...(source.role?{role:source.role}:{}),...(source.name?{name:source.name}:{})};
      const generation=clientGeneration;
      const deadline=performance.now()+budget(timeout,reservation);
      const check=async(point,hit)=>{
        const result=await inspect(point,hit?.target);
        if(generation!==clientGeneration)return stalePoint();
        if(result.status)return result;
        if(kind!=="hover"&&result.enabled===false)return {status:"CONTROL_NOT_READY"};
        return performance.now()>=deadline?{status:"DEADLINE_REACHED"}:null;
      };
      const move=point=>page.mouse.move(point.x,point.y);
      const unverified=()=>({status:"OUTCOME_UNVERIFIED"});
      const press=async(options,whilePressed)=>{
        try{
          await page.mouse.down(options);
          await whilePressed?.();
        }finally{await page.mouse.up(options);}
      };
      return leased(async()=>{
        selectAllTarget=null;
        let menus,frame,before=[];
        try{
          if(kind==="contextclick"){
            const node=await source.target.getProperty("node");
            try{
              frame=await node.ownerFrame?.();
              // Opaque frames expose only their owner element.
              if(frame&&(!source.in_frame||frame!==page.mainFrame())){
                menus=visibleMenus(frame);
                before=await menus.elementHandles();
              }
            }finally{await node.dispose();}
          }
          const mark=await tracker?.begin();
          const denied=await check(input,source)??(to?await check(to,destination):null);
          if(denied)return denied;
          await move(input);
          if(kind!=="hover"){
            // Moving can open a menu or displace the target before the first
            // button event. Check the point again with the pointer in place.
            const changed=await check(input,source)??(to?await check(to,destination):null);
            if(changed)return changed;
            if(kind==="drag"){
              await press(undefined,async()=>{
                for(let step=1;step<=8;step++){
                  const point={x:x+(to.x-x)*step/8,y:y+(to.y-y)*step/8};
                  if(await check(point,step===8?destination:null))throw Error("Drag point changed");
                  await move(point);
                }
                if(await check(to,destination))throw Error("Drag destination changed");
              });
            }else{
              await press({button:kind==="contextclick"?"right":"left",clickCount:1});
              if(kind==="dblclick"){
                if(await check(input,source))return unverified();
                await press({button:"left",clickCount:2});
              }
            }
          }
          const facts={...await settleOutcome(mark,reservation),dispatched:true};
          if(kind==="contextclick")facts.menu_or_dialog_appeared=menus?
            await menuAppeared(frame,menus,before,facts.document_changed):"unknown";
          const after=scope();
          if(!after)return unverified();
          return {status:"OK",data:{...shown,...after,outcome:"DISPATCHED",
            ...(facts.document_changed?{document_changed:true}:{}),outcome_facts:facts}};
        }catch{return unverified();}
        finally{await disposeHandles(before);}
      },shown,reservation);
    }),reservation);
  }
  const readSlider=element=>element.evaluate((node,selector)=>{
    if(!node.isConnected||node.closest(selector))return null;
    const number=(attribute,fallback)=>{
      const value=node.getAttribute(attribute);
      return value?.trim()?Number(value):fallback;
    };
    const native=node instanceof HTMLInputElement&&node.type==="range";
    if(!native&&node.getAttribute("role")?.trim().split(/\s+/u)[0]!=="slider")return null;
    let min=number(native?"min":"aria-valuemin",0),max=number(native?"max":"aria-valuemax",100);
    if(native){
      if(!Number.isFinite(min))min=0;
      if(!Number.isFinite(max))max=100;
      max=Math.max(min,max);
    }
    const now=native?node.valueAsNumber:number("aria-valuenow",NaN);
    return [min,max,now].every(Number.isFinite)&&min<=max&&now>=min&&now<=max?{native,min,max,now}:null;
  },credentialFields);
  async function slideTo(value,initial,element,stillCurrent,actionTimeout){
    const result={dispatched:false,tolerance:0,eventsConfirmed:true};
    if(initial.native){
      await element.focus({timeout:actionTimeout()});
      if(!await stillCurrent()||!await hasKeyboardFocus(element))return {...result,eventsConfirmed:false};
      const watch=await element.evaluateHandle(node=>{
        const events={input:false,change:false};
        const record=event=>{events[event.type]=true;};
        for(const type of ["input","change"])node.addEventListener(type,record,true);
        return {stop(){
          for(const type of ["input","change"])node.removeEventListener(type,record,true);
          return events.input&&events.change;
        }};
      });
      try{
        if(!await stillCurrent()||!await hasKeyboardFocus(element))return {...result,eventsConfirmed:false};
        await element.fill(String(value),{timeout:actionTimeout()});
        result.dispatched=true;
      }finally{
        result.eventsConfirmed=await watch.evaluate(state=>state.stop()).catch(()=>false);
        await disposeHandles([watch]);
      }
      return result;
    }
    if(initial.now===value)return result;
    const deadline=performance.now()+actionTimeout();
    await element.focus({timeout:actionTimeout()});
    let current=initial.now;
    for(let step=0;step<64&&performance.now()<deadline;step++){
      if(!await stillCurrent()||!await hasKeyboardFocus(element)||performance.now()>=deadline)break;
      const increasing=value>current;
      const key=value===initial.min?"Home":value===initial.max?"End":increasing?"ArrowRight":"ArrowLeft";
      await page.keyboard.press(key);
      result.dispatched=true;
      const actual=await readSlider(element);
      if(!actual||actual.native||actual.min!==initial.min||actual.max!==initial.max)break;
      if(actual.now===value)break;
      if(increasing?actual.now<=current:actual.now>=current)break;
      if((increasing?actual.now>value:actual.now<value)&&key.startsWith("Arrow")){
        result.tolerance=Math.abs(actual.now-current);
        break;
      }
      current=actual.now;
    }
    return result;
  }
  // The handles stay pinned under the same observation while both centres are measured.
  async function dragRef(source,target,actionTimeout,reservation){
    const shown={surface:source.data.surface,ref:source.data.ref};
    const current=async()=>await source.stillCurrent()&&await target.stillCurrent();
    if(source.frame!==target.frame||!await current())return {status:"STALE_REFERENCE"};
    if([source,target].some(entry=>!entry.locator||entry.data.role==="file"||!entry.data.enabled))
      return {status:"CONTROL_NOT_READY"};
    return leased(async()=>{
      let watch,dispatched=false,mark;
      let requested=false;
      const onRequest=()=>{requested=true;};
      const pointerDeadline=performance.now()+actionTimeout();
      const expired=()=>performance.now()>=pointerDeadline;
      const centre=box=>({x:box.x+box.width/2,y:box.y+box.height/2});
      const hittable=entry=>entry.element.evaluate(node=>{
        const box=node.getBoundingClientRect();
        const hit=node.getRootNode().elementFromPoint(box.x+box.width/2,box.y+box.height/2);
        return hit&&node.contains(hit);
      });
      try{
        await source.element.scrollIntoViewIfNeeded({timeout:actionTimeout()});
        if(!await current())return {status:"STALE_REFERENCE"};
        const [fromBox,toBox]=await Promise.all([source,target].map(entry=>
          entry.element.boundingBox({timeout:actionTimeout()})));
        if(!fromBox||!toBox||!await hittable(source)||!await hittable(target))
          return {status:"CONTROL_NOT_READY"};
        const from=centre(fromBox),to=centre(toBox);
        await page.mouse.move(from.x,from.y);
        if(!await current())return {status:"STALE_REFERENCE"};
        watch=await source.element.evaluateHandle((node,destination)=>{
          const doc=node.ownerDocument;
          const state={started:false,dropped:false,targetDropped:false,changed:false};
          const isSource=event=>event.composedPath().includes(node);
          const start=event=>{if(isSource(event))state.started=true;};
          const drop=event=>{
            state.dropped=true;
            if(event.composedPath().includes(destination))state.targetDropped=true;
          };
          const observer=new MutationObserver(()=>{state.changed=true;});
          for(const root of new Set([doc,node.getRootNode(),destination.getRootNode()]))
            observer.observe(root,{subtree:true,childList:true,attributes:true,characterData:true});
          doc.addEventListener("dragstart",start,true);
          doc.addEventListener("drop",drop,true);
          return {
            read(){
              if(observer.takeRecords().length)state.changed=true;
              return {...state,draggable:node.draggable===true&&destination.isConnected};
            },
            stop(){
              observer.disconnect();
              doc.removeEventListener("dragstart",start,true);
              doc.removeEventListener("drop",drop,true);
            }
          };
        },target.element);
        page.on("request",onRequest);
        mark=await tracker?.begin();
        if(!await current())return {status:"STALE_REFERENCE"};
        const sameCentre=async(entry,point)=>{
          const box=await entry.element.boundingBox({timeout:actionTimeout()});
          if(!box)return false;
          const next=centre(box);
          return next.x===point.x&&next.y===point.y&&await hittable(entry);
        };
        if(!await sameCentre(source,from)||!await sameCentre(target,to))return {status:"CONTROL_NOT_READY"};
        if(!await current())return {status:"STALE_REFERENCE"};
        if(expired())return {status:"DEADLINE_REACHED"};
        try{
          await page.mouse.down();
          for(let i=1;i<=8;i++){
            if(expired())throw Error("Drag deadline reached");
            await page.mouse.move(from.x+(to.x-from.x)*i/8,from.y+(to.y-from.y)*i/8);
          }
          await new Promise(resolve=>setTimeout(resolve,50));
        }finally{await page.mouse.up();}
        dispatched=true;
        let facts={...await settleOutcome(mark,reservation),dispatched};
        const read=()=>watch.evaluate(state=>state.read()).catch(()=>null);
        let events=await read();
        const observedDocumentChange=()=>facts.document_changed&&page.evaluate(()=>performance.timeOrigin)
          .then(epoch=>mark.origin!==null&&epoch!==mark.origin).catch(()=>false);
        let documentChanged=await observedDocumentChange();
        const changed=()=>events?.changed||events?.targetDropped||facts.dom_changed||facts.route_changed||documentChanged;
        // A completed pointer sequence that started native DnD without a drop can use
        // one native fallback, provided there was no other evidence of an effect.
        const canFallBack=()=>events?.started&&!events.dropped&&events.draggable&&!changed()&&
          !facts.document_changed&&!facts.loading&&!requested&&!expired();
        if(canFallBack()&&await current()){
          events=await read();
          if(canFallBack()){
            try{
              await source.locator.dragTo(target.locator,{timeout:actionTimeout(),steps:8});
            }catch(error){
              await page.mouse.up();
              throw error;
            }
            facts={...await settleOutcome(mark,reservation),dispatched};
            documentChanged=await observedDocumentChange();
            events=await read();
          }
        }
        const outcome_facts={...facts,drag_started:events?.started??"unknown",drop_observed:events?.targetDropped??"unknown"};
        return changed()?{status:"OK",data:{...shown,outcome:"DISPATCHED",outcome_facts}}:
          {status:"OUTCOME_UNVERIFIED",data:{outcome_facts}};
      }catch{
        return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{dispatched}}};
      }finally{
        page.off("request",onRequest);
        if(watch){
          await watch.evaluate(state=>state.stop()).catch(()=>{});
          await disposeHandles([watch]);
        }
      }
    },shown,reservation);
  }
  async function genericAct(input,data,element,stillCurrent,actionTimeout,reservation,frame){
    const role=data.role,kind=input.kind;
    const replaceSelection=selectAllTarget?.revision===input.revision&&selectAllTarget.ref===input.ref;
    selectAllTarget=null;
    const applicable=["hover","scroll"].includes(kind)||(
      ["click","dblclick","contextclick"].includes(kind)?clickable.has(role)||data.clickable===true:
      kind==="slide"?role==="slider":kind==="fill"?fillable.has(role):
      kind==="type"?["textbox","searchbox","combobox"].includes(role):kind==="check"?togglable.has(role):
      kind==="choose"?role==="combobox":kind==="press"?clickable.has(role)||fillable.has(role):kind==="select"?["tab","option","menuitem","menuitemradio","menuitemcheckbox"].includes(role):false);
    if(!applicable)return unsupportedAction();
    if(!["hover","scroll"].includes(kind)&&(!data.enabled||!await element.isEnabled()))return {status:"CONTROL_NOT_READY"};
    if(!await stillCurrent())return {status:"STALE_REFERENCE"};
    if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
    const shown={surface:data.surface,...(data.object?{object:data.object}:{}),ref:data.ref};
    return leased(async()=>{
      try{
        const tab=kind==="select"&&role==="tab";
        const selection=kind==="select"&&role!=="menuitem";
        const readSelection=()=>element.evaluate((node,controlRole)=>node.isConnected&&
          (node instanceof HTMLOptionElement?node.selected:
            node.getAttribute(controlRole==="menuitemradio"||controlRole==="menuitemcheckbox"?"aria-checked":"aria-selected")==="true"),role);
        if(selection&&await readSelection())
          return await stillCurrent()?{status:"OK",data:{...shown,outcome:"ALREADY_SELECTED",
            outcome_facts:{selected_confirmed:true}}}:{status:"STALE_REFERENCE"};
        if((kind==="fill"||kind==="type")&&!await element.isEditable())return {status:"CONTROL_NOT_READY"};
        const slider=kind==="slide"?await readSlider(element):null;
        if(kind==="slide"){
          if(!slider)return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{value_confirmed:"unknown"}}};
          if(input.value<slider.min||input.value>slider.max)return {status:"INVALID_INPUT"};
        }
        const mark=kind==="contextclick"?null:await tracker?.begin();
        let chosen,typed,slide,contextFacts;
        if(complexRefActions.has(kind)&&!await stillCurrent())return {status:"STALE_REFERENCE"};
        if(kind==="click"||kind==="select")await element.click({timeout:actionTimeout()});
        else if(kind==="dblclick")await element.dblclick({timeout:actionTimeout()});
        else if(kind==="contextclick"){
          contextFacts=await contextClick(frame,element,stillCurrent,actionTimeout,reservation);
          if(!contextFacts)return {status:"STALE_REFERENCE"};
        }
        else if(kind==="slide")slide=await slideTo(input.value,slider,element,stillCurrent,actionTimeout);
        else if(kind==="hover")await element.hover({timeout:actionTimeout()});
        else if(kind==="scroll")await element.scrollIntoViewIfNeeded({timeout:actionTimeout()});
        else if(kind==="fill")await element.fill(input.text,{timeout:actionTimeout()});
        else if(kind==="type"){
          typed=await typeAtCaret(input,element,stillCurrent,actionTimeout,replaceSelection);
          if(!typed)return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{value_confirmed:"unknown"}}};
        }else if(kind==="check")await element.setChecked(input.checked,{timeout:actionTimeout()});
        else if(kind==="choose")chosen=await element.selectOption({label:input.text},{timeout:actionTimeout()});
        else if(kind==="press"&&input.modifiers?.length)await pressChord(input,element,stillCurrent,actionTimeout);
        else if(kind==="press")await element.press(input.key==="Space"?" ":input.key,{timeout:actionTimeout()});
        const facts=contextFacts??await settleOutcome(mark,reservation);
        if(kind==="press"&&input.modifiers?.length||kind==="dblclick")facts.dispatched=true;
        if(!scope())return {status:"SURFACE_NOT_OBSERVED"};
        if(kind==="slide"){
          const actual=await stillCurrent()?await readSlider(element).catch(()=>null):null;
          facts.dispatched=slide.dispatched;
          facts.value_confirmed=actual&&actual.native===slider.native?
            slide.eventsConfirmed&&Math.abs(actual.now-input.value)<=slide.tolerance:"unknown";
          if(facts.value_confirmed!==true)return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:facts}};
        }
        if(kind==="type"){
          const confirmed=typed.expected===null||!await stillCurrent()?"unknown":
            await element.evaluate((node,{selector,expected})=>
              !node.isConnected||node.closest(selector)?"unknown":node.value===expected,
            {selector:credentialFields,expected:typed.expected}).catch(()=>"unknown");
          facts.value_confirmed=confirmed;
          if(confirmed!==true)return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:facts}};
        }
        if(selection||kind==="choose"){
          const confirmed=selection?await readSelection().catch(()=>false):
            chosen.length===1&&await element.evaluate((node,label)=>node.isConnected&&node.selectedOptions.length===1&&
              node.selectedOptions[0].label===label,input.text).catch(()=>false);
          facts.selected_confirmed=confirmed;
          if(!confirmed)return {status:"OUTCOME_UNVERIFIED",...(!reviewedProduct?{data:{outcome_facts:facts}}:{})};
        }
        if(kind==="scroll"&&(!await stillCurrent()||!await element.evaluate(node=>{
          const box=node.getBoundingClientRect();
          return box.width>0&&box.height>0&&box.left<innerWidth&&box.right>0&&box.top<innerHeight&&box.bottom>0;
        })))return {status:"OUTCOME_UNVERIFIED"};
        if(kind==="fill"){
          // A rich-text field stores a typed space as a no-break space, so a trailing or doubled space never reads back
          // as typed. Compare the characters, not that substitution. The facts carry no field content.
          const filled=await element.evaluate((node,expected)=>{
            const plain=text=>text.replace(/\u00a0/g," ");
            // `state` says what the field holds now without saying its content: the page may have consumed the value (a recipient
            // chip empties the input) or rewritten it.
            if(node.isContentEditable){
              const now=plain(node.textContent);
              return {rich:true,match:now===plain(expected),state:now===plain(expected)?"same":now.trim()===""?"emptied":"changed"};
            }
            const isInput=node instanceof HTMLInputElement||node instanceof HTMLTextAreaElement;
            return {rich:false,match:isInput&&node.value===expected,state:!isInput?"changed":node.value===expected?"same":node.value===""?"emptied":"changed"};
          },input.text).catch(()=>null);
          if(!filled?.match||!await stillCurrent())return {status:"OUTCOME_UNVERIFIED",
            ...(filled&&!reviewedProduct?{data:{outcome_facts:{value_confirmed:false,field_kind:filled.rich?"rich_text":"form_field",field_state:filled.state}}}:{})};
        }
        if(kind==="check"&&await element.isChecked()!==input.checked)return {status:"OUTCOME_UNVERIFIED"};
        const outcome=(["click","dblclick","contextclick","press","hover"].includes(kind)||kind==="select"&&!selection)?"DISPATCHED":
          kind==="scroll"?"IN_VIEW":(["fill","type","slide"].includes(kind))?"VALUE_CONFIRMED":kind==="check"?"STATE_CONFIRMED":
          kind==="choose"?"OPTION_CONFIRMED":tab?"TAB_SELECTED":"SELECTED";
        const shownAfter=scope();
        if(!shownAfter)return {status:"SURFACE_NOT_OBSERVED"};
        const changed=facts.document_changed||facts.route_changed;
        if(!changed&&kind==="press"&&input.key==="a"&&input.modifiers?.length===1&&
           ["Control","Meta"].includes(input.modifiers[0]))
          selectAllTarget={revision:input.revision,ref:input.ref};
        return {status:"OK",data:{...shown,...(universal&&changed?shownAfter:{}),
          outcome,
          ...(facts.document_changed?{document_changed:true}:{}),outcome_facts:facts}};
      }catch{
        return {status:"OUTCOME_UNVERIFIED",...(["type","slide"].includes(kind)?{data:{outcome_facts:{value_confirmed:"unknown"}}}:{})};
      }
    },shown,reservation);
  }
  async function actRef(input,reservation=null,binding=null){
    if(!validProfileAction(input))return invalid();
    const actionTimeout=()=>budget(timeout,reservation);
    return run(async()=>{
    if(!location())return {status:"SURFACE_NOT_OBSERVED"};
    if(binding){
      // Runs after authorization and before anything is resolved, so a refusal here dispatches nothing.
      // A named container is only known to the target lookup, so it never binds from an observation.
      let bound=Object.hasOwn(binding.target,"within")?{status:"TARGET_NOT_FOUND",data:{reason:"no_observation"}}:bindTarget(binding);
      if(bound.status&&observationUndecided.has(bound.data?.reason)){
        const located=await semantics.locate(binding.target,scope);
        bound=located.status==="OK"?{revision:located.data.revision,ref:located.data.items[0].ref}:
          located.data?.candidates?{...located,data:{...located.data,candidates:located.data.candidates.map(summarize)}}:located;
      }
      if(bound.status)return bound;
      input={...input,revision:bound.revision,ref:bound.ref};
    }
    return semantics.resolve(input,scope,async({data,element,locator,frame,stillCurrent,matchesLink})=>{
      if(universal&&input.kind==="download"){
        if(!downloadBrowserOriginal||!["img","figure","link"].includes(data.role)||!data.enabled||
           !await element.isEnabled())return {status:"FILE_TRANSFER_UNAVAILABLE"};
        const readSource=()=>element.evaluate((node,role)=>{
          if(role==="link")return node instanceof HTMLAnchorElement&&node.getAttribute("href")?
            {href:node.getAttribute("href"),url:node.href}:null;
          const images=role==="figure"?node.querySelectorAll("img"):null;
          const image=node instanceof HTMLImageElement?node:images?.length===1?images[0]:null;
          return image&&(image.currentSrc||image.src)?{url:image.currentSrc||image.src}:null;
        },data.role);
        const source=await readSource();
        const kind=data.role==="link"?"link":"image";
        if(!source)return {status:"FILE_TRANSFER_UNAVAILABLE"};
        if(kind==="link"&&!matchesLink(source.href))return {status:"STALE_REFERENCE"};
        const checked=originalDownloadTarget(source.url,kind,publicContext?new URL(frame.url()).origin:origin,new URL(frame.url()).origin);
        if(checked.status)return checked;
        const current=async()=>{
          if(!await stillCurrent())return false;
          const latest=await readSource().catch(()=>null);
          return latest?.url===source.url&&latest.href===source.href&&await stillCurrent();
        };
        if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
        return downloadBrowserOriginal(checked,frame,current,data.surface,actionTimeout(),
          registeredSite||publicContext?nativeSignIn:async()=>null);
      }
      if(input.kind==="drag"){
        selectAllTarget=null;
        const source={data,element,locator,frame,stillCurrent};
        return semantics.resolve({revision:input.revision,ref:input.target_ref},scope,target=>
          navigationResult(()=>dragRef(source,target,actionTimeout,reservation),reservation,{unapprovedOnly:true}));
      }
      if(data.clickable&&!["click","hover","dblclick","contextclick"].includes(input.kind))return unsupportedAction();
      if(input.kind==="upload"&&universal){
        if(!transfer||(input.drop?!locator:data.capture_only))return {status:"UPLOAD_TARGET_UNSUPPORTED"};
        if(!data.enabled)return {status:"CONTROL_NOT_READY"};
        return leased(()=>transfer.attach(page,element,input.file_ids,stillCurrent,reservation?.expires,input.drop?locator:null),data,reservation);
      }
      if(data.capture_only||data.role==="file")return unsupportedAction();
      if(input.kind==="wait"){
        try{await element.waitForElementState("stable",{timeout:actionTimeout()});}catch{return {status:"CONTROL_NOT_READY"};}
        return await stillCurrent()?{status:"OK",data:{...data,outcome:"VISIBLE_STABLE"}}:{status:"STALE_REFERENCE"};
      }
      if(["request_effect","execute_effect"].includes(input.kind)){
        if(!requestBrowserEffect||!executeBrowserEffect||frame!==page.mainFrame()||data.role!=="button"||
           !data.enabled||!await element.isEnabled()||!await stillCurrent())return unsupportedAction();
        const target={document:page.url(),effect_id:input.effect_id,control:data.name,revision:input.revision,ref:input.ref};
        if(input.kind==="request_effect")return requestBrowserEffect(target,stillCurrent);
        return executeBrowserEffect(target,element,stillCurrent,actionTimeout());
      }
      if(["request_upload","upload"].includes(input.kind)){
        if(!requestBrowserUpload||!executeBrowserUpload||frame!==page.mainFrame()||!data.enabled||!await element.isEnabled())
          return {status:"FILE_TRANSFER_UNAVAILABLE"};
        const form=await element.evaluate(node=>{
          if(!(node instanceof HTMLInputElement)||node.type!=="file"||node.multiple||!node.name||!node.form)return null;
          const f=node.form;
          if(f.method!=="post"||f.enctype!=="multipart/form-data"||!["","_self"].includes(f.target)||
             [...f.elements].some(control=>control!==node&&!(["submit","button"].includes(control.type)&&!control.name)))
            return null;
          return {document:location.href,action:f.action,field:node.name};
        });
        if(!form||!await stillCurrent())return {status:"FILE_TRANSFER_UNAVAILABLE"};
        const target={...form,revision:input.revision,ref:input.ref};
        if(input.kind==="request_upload")return requestBrowserUpload(target,stillCurrent);
        if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
        return executeBrowserUpload(target,element,stillCurrent,actionTimeout());
      }
      if(input.kind==="download"){
        if(!downloadBrowserLink||data.role!=="link"||!data.enabled||!await element.isEnabled())return {status:"FILE_TRANSFER_UNAVAILABLE"};
        const link=await element.evaluate(node=>node instanceof HTMLAnchorElement&&node.hasAttribute("download")?
          {href:node.getAttribute("href"),resolved:node.href}:null);
        if(!link||!matchesLink(link.href))return {status:"STALE_REFERENCE"};
        let destination;
        try{destination=new URL(link.resolved);}catch{return {status:"FILE_TRANSFER_UNAVAILABLE"};}
        if(destination.origin!==origin||destination.username||destination.password||destination.search||destination.hash)
          return {status:"FILE_TRANSFER_UNAVAILABLE"};
        if(!await stillCurrent())return {status:"STALE_REFERENCE"};
        if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
        return downloadBrowserLink(destination.href,frame,stillCurrent,data,actionTimeout());
      }
      if(!universal&&["click","fill","type","open","press","select"].includes(input.kind)&&await element.evaluate(node=>
        node.matches('input[type="file"], a[download], area[download]')))
        return {status:"FILE_TRANSFER_UNAVAILABLE"};
      if(universal&&input.kind==="open"&&data.role==="link"&&await element.evaluate(node=>node.hasAttribute("download")))
        return navigationResult(()=>genericAct({...input,kind:"click"},data,element,stillCurrent,actionTimeout,reservation),reservation);
      if(input.kind==="open"){
        if(data.role!=="link"||frame!==page.mainFrame())return unsupportedAction();
        if(!data.enabled||!await element.isEnabled())return {status:"CONTROL_NOT_READY"};
        const link=await element.evaluate(node=>{
          if(!(node instanceof HTMLAnchorElement)||node.hasAttribute("download"))return null;
          const href=node.getAttribute("href");
          const local=typeof href==="string"&&/^#[A-Za-z][A-Za-z0-9_.:-]{0,127}$/u.test(href)&&
            document.getElementById(href.slice(1))!==null;
          return {href,resolved:node.href,local};
        });
        if(link?.local&&effectGate){
          const destination=new URL(link.resolved),current=new URL(page.url());
          if(destination.href===current.href.split("#")[0]+link.href){
            if(!matchesLink(link.href)||!await stillCurrent())return {status:"STALE_REFERENCE"};
            if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
            return navigationResult(async()=>{
              const result=await leased(async()=>{
                try{
                  const mark=await tracker?.begin();
                  const response=await page.goto(destination.href,{waitUntil:"commit",timeout:actionTimeout()});
                  const facts=await settleOutcome(mark,reservation);
                  if(response!==null)return {status:"OUTCOME_UNVERIFIED"};
                  return {status:"OK",...(reviewedProduct?{}:{data:{outcome_facts:facts}})};
                }catch{return {status:"OUTCOME_UNVERIFIED"};}
              // Same-document anchors can run hashchange handlers. An effect
              // blocked by that interaction must still fail the action.
              },{surface:data.surface},reservation);
              if(result.status!=="OK")return result;
              const shown=scope();
              const {denial}=await protectedView();
              if(denial?.data?.credential_isolation)return denial;
              return shown&&!denial&&page.url()===destination.href?
                {status:"OK",data:{...shown,...result.data,outcome:"OPENED"}}:{status:"OUTCOME_UNVERIFIED"};
            },reservation);
          }
        }
        const target=link&&product?.reviewedLink(link.href,link.resolved,page.url(),origin);
        if(!target&&link){
          // Generic page: follow the observed in-scope link target as an explicit navigation inside an effect lease.
          let destination;
          try{destination=new URL(link.resolved);}catch{return unsupportedAction();}
          if(!siteMatcher.contains(destination)||(!publicContext&&destination.hash)||
             !genericPathAllowed(destination.pathname+destination.search))return unsupportedAction();
          if(!matchesLink(link.href))return {status:"STALE_REFERENCE"};
          if(!await stillCurrent())return {status:"STALE_REFERENCE"};
          if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
          const path=destination.pathname+destination.search;
          const linkTarget=universal?{surface:"page",url:destination.href}:{surface:"page",path};
          return navigationResult(()=>leased(async()=>{
            const result=await followTarget(linkTarget,universal?destination.href:path,reservation,!publicContext);
            return result.status==="OK"?{...result,data:{...result.data,outcome:"OPENED"}}:result;
          },{surface:data.surface},reservation,true),reservation,{document:true});
        }
        if(!target)return unsupportedAction();
        if(!matchesLink(link.href))return {status:"STALE_REFERENCE"};
        if(!await stillCurrent())return {status:"STALE_REFERENCE"};
        if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
        // Navigate the reviewed GET target directly. A page's click handler
        // may run unrelated effects even when the href is otherwise allowed.
        const path=navigationTarget(target);
        return navigationResult(()=>leased(()=>followTarget(target,path,reservation,true),
          {surface:data.surface},reservation,true),reservation,{document:true});
      }
      if(!universal&&!effectGate)return unsupportedAction();
      return navigationResult(()=>genericAct(input,data,element,stillCurrent,actionTimeout,reservation,frame),reservation,{unapprovedOnly:true});
    });
    },reservation,!universal||!["download","drag","slide"].includes(input.kind));
  }
  function actTarget(input,reservation=null,observations={results:[],complete:new WeakSet()}){
    if(!validBoundAction(input))return invalid();
    const {target,...rest}=input;
    return actRef({...rest,revision:boundPlaceholder,ref:boundPlaceholder},reservation,{target,...observations});
  }
  function ready(input,reservation=null){
    if(!validReady(input,isTarget))return invalid();
    return run(async()=>{
      if(!targetIsCurrent(input.target))return {status:"SURFACE_NOT_OBSERVED"};
      let navigated=false;
      const documentChanged=()=>{navigated=true;};
      const frameEvents=["framenavigated","frameattached","framedetached"];
      for(const event of frameEvents)page.on?.(event,documentChanged);
      const quietMs=universal&&tracker?input.quiet_ms??400:0;
      let quietSince=null;
      const onRequest=()=>{if(tracker.inFlight())quietSince=null;};
      if(quietMs>0)page.on("request",onRequest);
      try{
        const initial=await protectedView();
        if(initial.denial)return initial.denial;
        const documents=approvedFrame?[page,...page.mainFrame().childFrames()]:[page];
        const candidates=input.witnesses.map(({role,name,selected})=>documents.map(document=>{
          const idle=document.locator(':not([aria-busy="true"], [aria-busy="true"] *)');
          const visible=document.getByRole(role,{name,exact:true,...(selected===undefined?{}:{selected})}).filter({visible:true});
          return {visible,ready:visible.and(idle)};
        }));
        const measure=()=>Promise.all(candidates.map(async matches=>{
          const counts=await Promise.all(matches.map(async({visible,ready})=>[await visible.count(),await ready.count()]));
          const count=counts.reduce((total,[visible])=>total+visible,0);
          const ready=counts.reduce((total,[,confirmed])=>total+confirmed,0);
          return {available:count===1,ready:count===1&&ready===1};
        }));
        const busyRegions=()=>universal?page.locator('[aria-busy="true"]:visible').evaluateAll((nodes,selector)=>
          nodes.filter(node=>!node.closest?.(selector)).slice(0,8).map(node=>({
            role:(node.getAttribute("role")||node.localName==="section"&&node.hasAttribute("aria-label")&&"region"||node.localName).slice(0,40),
            name:(node.getAttribute("aria-label")??"").replace(/[\x00-\x1f\x7f-\x9f]/gu," ").trim().slice(0,120)
          })),credentialFields):[];
        const started=performance.now(),until=started+budget(input.wait_ms,reservation);
        const mark=universal?await tracker?.begin():null;
        let results,regions,witnessesReady,quiet;
        for(;;){
          results=await measure();
          regions=await busyRegions();
          witnessesReady=!regions.length&&results.every(result=>result.ready);
          if(mark&&witnessesReady){
            if(tracker.inFlight())quietSince=null;
            else quietSince??=performance.now();
            const facts=await tracker.settle(mark,{quietMs,maxMs:0});
            quiet=!facts.loading&&!facts.document_changed&&!facts.route_changed&&
              quietSince!==null&&performance.now()-quietSince>=quietMs;
          }else quiet=!mark;
          const remaining=until-performance.now();
          if(navigated||(witnessesReady&&quiet)||remaining<=0)break;
          await new Promise(resolve=>setTimeout(resolve,Math.min(50,remaining)));
        }
        const final=await protectedView();
        if(final.denial)return final.denial;
        if(navigated||!targetIsCurrent(input.target))return {status:"SURFACE_NOT_OBSERVED"};
        const confirmed=results.filter(result=>result.ready).length;
        const state=witnessesReady?(quiet?"READY":"STILL_LOADING"):
          !universal&&results.some(result=>result.available&&!result.ready)?"LOADING":"PARTIAL";
        const recovery=initializationRecovery();
        const data={...scope(),state,witnesses_confirmed:confirmed,witnesses_required:results.length,
          ...(universal?{busy_regions:regions,elapsed_ms:Math.ceil(performance.now()-started),
            witnesses_matched:input.witnesses.filter((_,index)=>results[index].available)}:{}),
          ...(["REFRESHED","FAILED","DOCUMENT_CHANGED"].includes(recovery)?{initialization_recovery:recovery}:{})};
        // Keep reviewed readiness diagnostics compatible with background requests between calls.
        if(state!=="READY"){
          const blocked=blockedRequests();
          const failures=requestFailures();
          // Readiness keeps failures from background requests that finished after the previous operation.
          const diagnostic_scope=universal?"since_previous_operation":"recent_session";
          const diagnostic=failures.length?{request_failures:failures.slice(-8),diagnostic_scope}:{};
          if(blocked.length)return {status:"EFFECT_BLOCKED",data:{...data,...diagnostic,diagnostic_scope,denial:denialSummary(blocked),blocked}};
          if(failures.length)return {status:"OK",data:{...data,...diagnostic}};

        }
        return {status:"OK",data};
      }finally{
        if(quietMs>0)page.off?.("request",onRequest);
        for(const event of frameEvents)page.off?.(event,documentChanged);
      }
    },reservation);
  }
  // D6: URL and title of the top-level page, sampled just before the screenshot is taken.
  async function pageSource(shown=page,titleWaitMs=1000){
    const redaction={};
    let url=null,title=null,timer;
    try{url=reportedUrl(shown.url(),redaction);}catch{}
    try{
      const raw=await Promise.race([shown.title(),new Promise((_,reject)=>{timer=setTimeout(reject,titleWaitMs);})]);
      if(typeof raw==="string")title=raw.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\s]+/gu," ").trim().slice(0,200)||null;
    }catch{}finally{clearTimeout(timer);}
    return {url,...(redaction.url_redacted?{url_redacted:true}:{}),title};
  }
  function captureSurface(control,reservation,render){
    return run(async()=>{
      const shown=scope(),surface=shown?.surface;
      if(!surface||control&&!control.surfaces.includes(surface))return {status:"SURFACE_NOT_OBSERVED"};
      if(!artifacts||captureAllowed(surface)!==true)return {status:"FORBIDDEN"};
      let navigated=false;
      const navigation=()=>{navigated=true;};
      const frameEvents=["framenavigated","frameattached","framedetached"];
      const stillCurrent=async()=>!navigated&&captureAllowed(surface)===true&&JSON.stringify(scope())===JSON.stringify(shown);
      for(const event of frameEvents)page.on?.(event,navigation);
      try{
        if(!await stillCurrent())return {status:"FORBIDDEN"};
        const source=await pageSource();
        const output=await render({locator:control?.locator(page),dpr:deviceScaleFactor,
          timeout:budget(timeout,reservation),stillCurrent});
        return await stillCurrent()?{...output,shown,source}:{status:"FORBIDDEN"};
      }finally{for(const event of frameEvents)page.off?.(event,navigation);}
    },reservation);
  }
  // Targeted frame element capture still requires the exact frame capture contract.
  async function captureFrameElement(frame,element,options,stillCurrent){
    const url=frame.url();
    if(!approvedFrameCapture?.(url)||frame.parentFrame()!==page.mainFrame()||!await stillCurrent())
      return {status:"FORBIDDEN"};
    const owner=await frame.frameElement();
    try{
      const selector=await owner.evaluate(node=>{
        const src=node.getAttribute("src");
        return node instanceof HTMLIFrameElement&&src&&!node.hasAttribute("srcdoc")?
          "iframe[src="+CSS.escape(src)+"]":null;
      });
      if(!selector)return {status:"FORBIDDEN"};
      const locator=page.locator(selector);
      const viewport=page.viewportSize(),bounds=await element.boundingBox(),outer=await owner.boundingBox();
      if(!viewport||!bounds||!outer)return {status:"CAPTURE_LIMIT"};
      const rect={x:Math.ceil(bounds.x),y:Math.ceil(bounds.y),
        width:Math.floor(bounds.x+bounds.width)-Math.ceil(bounds.x),
        height:Math.floor(bounds.y+bounds.height)-Math.ceil(bounds.y)};
      const inside=(box,area)=>box.x>=area.x&&box.y>=area.y&&
        box.x+box.width<=area.x+area.width&&box.y+box.height<=area.y+area.height;
      if(rect.width<1||rect.height<1||!inside(bounds,{x:0,y:0,...viewport})||!inside(bounds,outer))
        return {status:"CAPTURE_LIMIT"};
      const sameBox=async(handle,box)=>JSON.stringify(await handle.boundingBox())===JSON.stringify(box);
      const sameFrame=async()=>await stillCurrent()&&frame.url()===url&&approvedFrameCapture(url)&&
        frame.parentFrame()===page.mainFrame()&&await locator.count()===1&&
        await locator.evaluate((node,expected)=>node===expected,owner)&&
        await sameBox(owner,outer)&&await sameBox(element,bounds)&&await stillCurrent();
      if(!await sameFrame())return {status:"FORBIDDEN"};
      const result=await renderOriginalPng(page,{kind:"region",rect},{...options,stillCurrent:sameFrame});
      return await sameFrame()?result:{status:"FORBIDDEN"};
    }finally{await owner.dispose();}
  }
  async function capture(input,reservation=null){
    if(!validBrowserCapture(input))return invalid();
    const control=input.kind==="element"?controls[input.control]:null;
    const generation=clientGeneration;
    const output=await captureSurface(control,reservation,options=>{
      if(!Object.hasOwn(input,"ref"))return renderOriginalPng(page,input,options);
      return semantics.resolve(input,scope,async({data,element,frame,stillCurrent})=>{
        if(data.clickable)return unsupportedAction();
        const sameTarget=async()=>await options.stillCurrent()&&await stillCurrent();
        if(frame!==page.mainFrame())return captureFrameElement(frame,element,options,sameTarget);
        const captured=await renderOriginalPng(page,input,{...options,element,stillCurrent:sameTarget});
        return await sameTarget()?captured:{status:"STALE_REFERENCE"};
      });
    });
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    if(output.status!=="OK")return {status:output.status,...(output.data?{data:output.data}:{}),...(publicContext&&output.reason?{reason:output.reason}:{})};
    const {surface,object}=output.shown;
    const expected=size=>size&&{width:size.width*output.dpr,height:size.height*output.dpr};
    if(output.captures)return artifacts.storeCaptures(output.captures.map(capture=>
      ({...capture,expected:expected(capture.expected)})),surface,object,output.render,output.source);
    return artifacts.store(output.bytes,surface,object,output.expectedPixels??expected(output.expected),output.render,output.tile,output.source);
  }
  async function preview(input){
    if(!exact(input,[]))return invalid();
    const generation=clientGeneration;
    const output=await captureSurface(null,null,async({timeout:limit})=>{
      const size=page.viewportSize();
      if(!size||size.width>1280||size.height>720)return {status:"PREVIEW_TOO_LARGE"};
      const image=await page.screenshot({type:"jpeg",quality:65,scale:"css",animations:"disabled",timeout:limit});
      if(image.length>512*1024)return {status:"PREVIEW_TOO_LARGE"};
      return {status:"OK",image,size};
    });
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    return output.status==="OK"?{status:"OK",image:output.image,data:{...output.shown,...output.size}}:{status:output.status,...(output.data?{data:output.data}:{}),...(publicContext&&output.reason?{reason:output.reason}:{})};
  }
  function inspectObject(input,reservation=null){
    if(!product?.validObject(input))return invalid();
    return run(async()=>{
      const shown=scope(),object=shown?.object;
      if(object?.kind!==input.kind)return {status:"SURFACE_NOT_OBSERVED"};
      let navigated=false;
      const onNavigate=frame=>{if(page.mainFrame()===frame)navigated=true;};
      page.on("framenavigated",onNavigate);
      try{
        const initial=await protectedView();
        if(initial.denial)return initial.denial;
        if(navigated)return {status:"SURFACE_NOT_OBSERVED"};
        const result=await readVisibleObject(object,input);
        const final=await protectedView();
        if(final.denial)return final.denial;
        if(navigated||JSON.stringify(scope())!==JSON.stringify(shown))return {status:"SURFACE_NOT_OBSERVED"};
        if(result.status==="OK"&&!product.matchesReadback(object,result.data))
          return {status:"SURFACE_NOT_OBSERVED"};
        return result;
      }finally{page.off("framenavigated",onNavigate);}
    },reservation);
  }
  function observe(input,reservation=null){
    if(!validateObserve(input))return invalid();
    return run(async()=>{
      if(!location())return {status:"SURFACE_NOT_OBSERVED"};
      const result=await (universal?semantics.observe(input,scope,tracker?.begin):semantics.snapshot(input,scope));
      if(result.status!=="OK")return result;
      const effects=reviewedEffects?.(page.url())??[];
      return effects.length?{...result,data:{...result.data,reviewed_effects:effects}}:result;
    },reservation,false,false,input.view==="overview");
  }
  function navigate(parameters,reservation=null){
    const path=navigationTarget(parameters);
    if(!path)return invalid();
    return run(()=>navigationResult(()=>leased(()=>followTarget(parameters,path,reservation),
      {surface:parameters.surface},reservation,true),reservation,{document:true}),reservation,true,publicContext||universal&&reservation===null);
  }
  async function followTarget(parameters,path,reservation,exactAddress=false){
    try{
      const destination=publicContext?publicWebUrl(path):new URL(path,origin);
      if(!destination||!siteMatcher.contains(destination))return {status:"INVALID_INPUT"};
      const registered=publicContext&&registeredOrigin(destination.origin);
      if(registered)return {status:"AUTH_REQUIRED",registered_site_id:registered,registered_url:destination.href};
      const mark=reviewedProduct?null:await tracker?.begin();
      const response=await page.goto(destination.href,{waitUntil:"domcontentloaded",timeout:budget(15000,reservation)});
      const failureFacts=publicContext&&response?{data:publicResponseFacts(response.status())}:{};
      if(publicContext){
        const denied=publicNavigation();
        if(denied)return {...denied,...failureFacts};
        const landed=publicWebUrl(page.url()),site=landed&&registeredOrigin(landed.origin);
        if(site)return {status:"AUTH_REQUIRED",registered_site_id:site,...failureFacts};
        if(response?.status()===401)return {status:"AUTH_REQUIRED",reason:"site_registration_required",...failureFacts};
        if(response&&!response.ok())return {status:response.status()===403?"FORBIDDEN":"UPSTREAM_ERROR",
          ...failureFacts};
        if(!landed||response&&response.url().split("#")[0]!==landed.href.split("#")[0])
          return {status:"SURFACE_NOT_OBSERVED",...failureFacts};
      }
      const outcomeFacts=tracker&&!reviewedProduct?{outcome_facts:await settleOutcome(mark,reservation)}:{};
      if(universal&&response&&!response.ok()&&scope()&&response.url()===page.url()){
        const shown=scope(),failure={source:"upstream",status:response.status(),category:"navigation"};
        try{
          const observed=await semantics.snapshot({view:"compact"},scope);
          const fragments=observed.data?.items.map(item=>item.text||item.name).filter(Boolean);
          const message=[...new Set(fragments)].join(" ").slice(0,512);
          if(message)failure.message=message;
        }catch{/* Preserve the committed target response if its visible text cannot be projected. */}
        return {status:"OK",data:{...shown,...outcomeFacts,request_failures:[failure]}};
      }
      if([401,403].includes(response?.status()))return {status:"FORBIDDEN"};
      if(response&&response.status()>=500)return {status:"UPSTREAM_ERROR"};
      const fragmentNavigation=publicContext&&response===null&&page.url()===destination.href&&!!destination.hash;
      // A web application may normalise the query or redirect the document it was asked for. The page it
      // landed on is still inside the authorized site, so the committed document is reported together with
      // its actual address; the caller decides whether that is the page it wanted.
      const followed=!publicContext&&!exactAddress&&pageTarget(parameters)&&response?.ok()===true&&!!scope();
      if(response?.ok()!==true&&!fragmentNavigation||!(publicContext?scope():followed||targetIsCurrent(parameters))||(exactAddress&&page.url()!==destination.href))
        return {status:"SURFACE_NOT_OBSERVED",...failureFacts};
      const redirected=followed&&!sameAddress(page.url(),destination.href);
      return {status:"OK",data:{...scope(),...outcomeFacts,...(redirected?{redirected:true,url_after:reportedUrl(page.url())}:{}),...(publicContext&&response?{http_status:response.status()}:{})}};
    }catch(error){
      if(publicContext){
        const nativeError=/net::(ERR_CERT[A-Z_0-9]+|ERR_SSL_[A-Z_0-9]+|ERR_UNSAFE_PORT)\b/u.exec(String(error?.message));
        if(nativeError)return {status:"UPSTREAM_ERROR",reason:nativeError[1]};
      }
      return {status:"UPSTREAM_ERROR"};
    }
  }
  const objectTool=product&&typeof readVisibleObject==="function"?{inspect_object:inspectObject}:{};
  const batchOperations=Object.freeze({navigate,ready,act_ref:actRef,...(universal?{act_point:actPoint,act_target:actTarget}:{}),observe,capture,...objectTool});
  async function batch(input){
    if(!exact(input,["steps"])||!Array.isArray(input.steps)||input.steps.length<1||input.steps.length>batchMaxSteps||
       !input.steps.every(step=>exact(step,["op","args",...(Object.hasOwn(step??{},"expect")?["expect"]:[])])&&
         typeof step.op==="string"&&Object.hasOwn(batchOperations,step.op)&&batchValidators[step.op](step.args)&&
         (!Object.hasOwn(step,"expect")||isTarget(step.expect))))
      return invalid();
    if(busy||batchReservation)return {status:"BROWSER_BUSY"};
    const reservation={expires:performance.now()+batchDeadlineMs,expect:null,generation:clientGeneration};
    batchReservation=reservation;
    const results=[],complete=new WeakSet();
    try{
      for(const step of input.steps){
        reservation.expect=step.expect??null;
        const result=await batchOperations[step.op](step.args,reservation,step.op==="act_target"?{results,complete}:undefined);
        if(result.status==="AUTH_REQUIRED"){
          if(!universal||!results.some(entry=>entry.dispatched===true||entry.dispatched==="unknown"))return result;
          // Earlier steps already acted; report them so the caller does not replay the batch after signing in again.
          results.push({op:step.op,...result,executed:true,...(dispatchingOps.has(step.op)?{dispatched:"unknown"}:{})});
          return {...result,data:{complete:false,stopped_at:results.length-1,stop_reason:"AUTH_REQUIRED",
            not_executed:input.steps.length-results.length,
            recovery:"Earlier steps of this batch were already dispatched. Sign in again, observe the page, and do not replay the batch blindly.",results}};
        }
        // The execution markers belong to the universal profile; the reviewed profile keeps its earlier result shape.
        const marker=universal?dispatchMarker(step.op,result):{};
        const entry=universal?{op:step.op,...result,executed:true,...marker}:{op:step.op,...result};
        results.push(entry);
        if(step.op==="observe"&&!Object.hasOwn(step.args,"cursor")&&step.args.view!=="target")complete.add(entry);
        const reason=result.status!=="OK"?result.status:result.data?.dialog?"DIALOG_PENDING":step.op==="ready"&&result.data.state!=="READY"?result.data.state:null;
        if(reason)return {status:"OK",data:{complete:false,stopped_at:results.length-1,stop_reason:reason,
          ...(universal?{not_executed:input.steps.length-results.length,recovery:recoveryHint(step.op,reason,marker.dispatched)}:{}),results}};
      }
      return {status:"OK",data:{complete:true,results}};
    }finally{batchReservation=null;}
  }
  // Answers or reads the dialogs of this page. The dialog_id is only known to this page's session.
  async function dialogTool(input){
    const request=parseDialogInput(input);
    if(!request)return {status:"INVALID_INPUT"};
    const generation=clientGeneration;
    try{if((await verify()).authenticated!==true||generation!==clientGeneration)return {status:"AUTH_REQUIRED"};}
    catch{return {status:"AUTH_REQUIRED"};}
    if(!dialogs)return {status:"DIALOG_UNAVAILABLE"};
    if(request.action==="status")return {status:"OK",data:dialogs.status()};
    return dialogs.respond(request.action,request.dialog_id,request.text);
  }
  return Object.freeze({
    ...(universal?{dialog:dialogTool}:{}),
    ...(transfer?{artifact_list:input=>exact(input,[])?artifacts.list():invalid(),file_put:artifacts.put}:{}),capture,preview,act_ref:actRef,act_point:actPoint,ready,observe,navigate,batch,clearClientState,...objectTool,
    inspect_ref:input=>{
      if(!exact(input,["revision","ref"])||!opaque(input.revision)||!opaque(input.ref))
        return Promise.resolve({status:"INVALID_INPUT"});
      return run(async()=>location()?semantics.resolve(input,scope):{status:"SURFACE_NOT_OBSERVED"});
    },
    snapshot:(parameters=null)=>parameters!==null?invalid():universal?observe({view:"compact"}):run(async()=>{
      const shown=scope(),surface=shown?.surface;
      // The reviewed control catalog describes reviewed surfaces only; generic pages are observed through observe.
      if(!surface||surface==="page")return {status:"SURFACE_NOT_OBSERVED"};
      const available=[];
      for(const [id,control] of Object.entries(controls)){
        if(!control.surfaces.includes(surface))continue;
        const locator=control.locator(page);
        if(await locator.count()===1&&await locator.isVisible())available.push(id);
      }
      if(JSON.stringify(scope())!==JSON.stringify(shown))return {status:"SURFACE_NOT_OBSERVED"};
      return {status:"OK",data:{...shown,controls:available}};
    }),
    ...(!universal?{click:input=>action(input,[],({control})=>!controls[control].editable,locator=>locator.click({timeout})),
    select:input=>action(input,[],({control})=>controls[control].selectable,locator=>locator.click({timeout})),
    hover:input=>action(input,[],()=>true,locator=>locator.hover({timeout})),
    wait:input=>action(input,[],()=>true,locator=>locator.waitFor({state:"visible",timeout})),
    fill:input=>action(input,["text"],({control,text:value})=>controls[control].editable===true&&text(value),
      (locator,input)=>locator.fill(input.text,{timeout})),
    search:input=>action(input,["text"],({control,text:value})=>controls[control].searchable&&text(value)&&!!value.trim(),
      async(locator,input)=>{await locator.fill(input.text,{timeout});await locator.press("Enter",{timeout});}),
    keypress:input=>action(input,["key"],({control,key})=>key==="Escape"||(controls[control].searchable&&key==="Enter"),
      (locator,input)=>locator.press(input.key,{timeout}))}:{}),
    scroll:input=>{
      if(!exact(input,["pixels"])||!Number.isSafeInteger(input.pixels)||input.pixels===0||Math.abs(input.pixels)>2000)
        return Promise.resolve({status:"INVALID_INPUT"});
      const {pixels}=input;
      return run(async()=>{
        const surface=location();
        if(!surface)return {status:"SURFACE_NOT_OBSERVED"};
        await page.mouse.wheel(0,pixels);
        return location()===surface?{status:"OK",data:{surface}}:{status:"SURFACE_NOT_OBSERVED"};
      });
    }
  });
}
