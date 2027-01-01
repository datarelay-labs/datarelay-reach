import {withStanding} from "./standing.mjs";
import {textParts} from "./text_parts.mjs";
import {relateAddresses} from "./address_relation.mjs";
import {measurePhase,startPhase,timedStep,trackSettleCause} from "../mcp/call_timing.mjs";
import {observeWithin,takingControl,inParts,callEnded,callTimeLeft,ensureCallLives,whileCallLives,callSends,noteSend} from "./call_signal.mjs";
import {baselineMainDocument,frameVersion,credentialFields,isDocumentReplacementError,protectedBrowserView,restatedMainDocument,setIsolationReporter,setNavigationProbe,askedOf,pageBusy,pageFree,pageUnresponsive} from "./playwright_protected_view.mjs";
import {createOutcomeTracker,nextFrame} from "./outcome_tracker.mjs";
import {defaultDenseNodeThreshold,createSemanticObserver,recordBrowserDiagnostic,staleReference,renderBasis,renderSignals} from "./playwright_semantics.mjs";
import {refPressKeys,refPressModifiers,refTypeMaxLength,refFillMaxLength,universalBoundKinds,universalPointActions,universalRefActions} from "./universal_policy.mjs";
import {textDocumentLimits,textDocumentMediaType} from "./text_document.mjs";
import {rowLimits} from "./page_extract.mjs";
import {createExactOriginMatcher,publicWebUrl} from "./same_site.mjs";
import {fileId} from "./file_spool.mjs";
import {stillFilling} from "./table_extent.mjs";
import {renderOriginalPng,validCapture} from "./playwright_capture.mjs";
import {parseDialogInput} from "./dialog_control.mjs";
const exact=(value,fields)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key));
const text=value=>typeof value==="string"&&value.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
const fillText=value=>typeof value==="string"&&Array.from(value).length<=refFillMaxLength&&!/\p{Surrogate}/u.test(value)&&!/[\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(value);
// The longest text that is typed key by key, and the size of the parts of a longer one: 512 code points take some milliseconds, so
// that nobody waits for control, and a text of the full length makes twenty of them.
const keyedTextLength=1000,insertedPart=512;
const opaque=value=>typeof value==="string"&&/^[a-f0-9-]{36}$/u.test(value);
// Generic Browser Core actions on any observed in-scope page. Nothing here names a product page, route or label:
// the target is a current document-bound reference, the action uses native Playwright actionability, and the effect it
// can cause is judged by the request boundary (effect gate / adapter policy), never by the control's label.
const genericRefActions=new Set([...universalRefActions,"upload"]);
function validPress({key,modifiers=[]}){
  if(!Array.isArray(modifiers)||modifiers.length>3||new Set(modifiers).size!==modifiers.length||
     !Array.from(modifiers).every(modifier=>refPressModifiers.includes(modifier)))return false;
  if(refPressKeys.includes(key))return true;
  return modifiers.length>0&&typeof key==="string"&&key.length===1&&/[a-z0-9]/u.test(key);
}
const witnessRoles=new Set(["heading","tab","region","status","columnheader","rowheader","cell","button","link","textbox","searchbox","checkbox","radio","switch","combobox","listitem","row","menuitem","menuitemcheckbox","menuitemradio",
  "treeitem","dialog","alertdialog","option","alert","navigation","main","table"]);
const timeout=5000;
const batchMaxSteps=12,batchDeadlineMs=30000;
// Kept back from the time of a call for its answer.
const lookMarginMs=1000;
// The look that comes back with an action. It is an observation like any other; what it takes is what the next step needs.
const thenFields={interactive:["since"],compact:["since"],content:[],rows:["limit","table_name","match","controls"]};
// After these there is nothing to look at, or no right to.
const unseenAfter=new Set(["AUTH_REQUIRED","BROWSER_BUSY","INVALID_INPUT","FORBIDDEN","BROWSER_UNAVAILABLE","DIALOG_PENDING","CANCELLED","ROUTE_UNAVAILABLE"]);
// A select has options, and "select" with the text of one is what many a client says for picking it: choose, and nothing else. Without a
// text it presses a tab, an option or a menu item.
const picksOption=input=>input?.kind==="select"&&Object.getPrototypeOf(input)===Object.prototype&&Object.hasOwn(input,"text")?{...input,kind:"choose"}:input;
// Steps that put a value into a field and read it back. Several of them in a row are one thing a person does: fill in a form.
const fieldKinds=new Set(["fill","type","choose","check"]);
const fieldStep=step=>["act_ref","act_target"].includes(step?.op)&&fieldKinds.has(step.args?.kind)&&!Object.hasOwn(step.args,"expect");
const otherField=(left,right)=>left.op===right.op&&
  (left.op==="act_ref"?left.args.ref!==right.args.ref:JSON.stringify(left.args.target)!==JSON.stringify(right.args.target));
// Refusals that waiting for the page can undo. Nothing was sent for them.
const maySettle=new Set(["STALE_REFERENCE","TARGET_NOT_FOUND","TARGET_AMBIGUOUS","ELEMENT_NOT_ACTIONABLE"]);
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
const dispatchingOps=new Set(["navigate","act_ref","act_point","act_target","scroll"]);
const clickable=new Set(["button","link","tab","menuitem","menuitemcheckbox","menuitemradio","treeitem","checkbox","radio","switch","option","combobox","listbox","slider"]);
const fillable=new Set(["textbox","searchbox","spinbutton","combobox"]);
const togglable=new Set(["checkbox","switch","radio","menuitemcheckbox","menuitemradio"]);
/** Whether the page itself stands still and a large part of it holds more than it shows. */
function innerScroll(skip){
  const root=document.scrollingElement??document.documentElement;
  if(root.scrollHeight>root.clientHeight+4)return null;
  for(const node of document.querySelectorAll("*")){
    if(node.scrollHeight<=node.clientHeight+40||!/(auto|scroll)/u.test(getComputedStyle(node).overflowY)||node.closest(skip))continue;
    const box=node.getBoundingClientRect();
    if(box.width*box.height>innerWidth*innerHeight*0.3)return true;
  }
  return null;
}
/** Which kinds of action a control of this role takes. */
const fitsRole=(kind,role)=>["click","dblclick","contextclick"].includes(kind)?clickable.has(role)||fillable.has(role):
  kind==="slide"?role==="slider":kind==="fill"?fillable.has(role):
  kind==="type"?["textbox","searchbox","combobox"].includes(role):kind==="check"?togglable.has(role):
  kind==="choose"?role==="combobox":kind==="press"?clickable.has(role)||fillable.has(role):kind==="select"?["tab","option","menuitem","menuitemradio","menuitemcheckbox"].includes(role):false;
const refusedBeforeDispatch=new Set(["BROWSER_BUSY","INVALID_INPUT","TARGET_NOT_FOUND","TARGET_AMBIGUOUS","DIALOG_PENDING"]);
// true only when the step is known to have dispatched, false only when it is known not to have, otherwise unknown, so
// that nobody repeats a write that may have happened.
function dispatchMarker(op,result){
  if(!dispatchingOps.has(op))return {};
  if(result.data?.outcome_facts?.dispatched===true||result.status==="OK")return {dispatched:true};
  // The action itself says that nothing left for the page (it counts what the call sent), whatever it was refused for.
  if(result.data?.effect==="none")return {dispatched:false};
  // A reported false from a step that ended unverified can follow a partial dispatch (a drag that pressed and failed).
  return {dispatched:refusedBeforeDispatch.has(result.status)?false:"unknown"};
}
export {dispatchMarker};
function recoveryHint(op,reason,dispatched,requestFailures){
  if(op==="ready"&&(reason==="STILL_LOADING"||reason==="PARTIAL")&&
     Array.isArray(requestFailures)&&requestFailures.some(failure=>failure?.source==="upstream"&&
       Number.isInteger(failure.status)&&failure.status>=400&&failure.status<=599)){
    return "This readiness result includes an upstream request failure. Check the target once for an explicit error. "+
      "If the error affects the requested data, report the retrieval failure and stop instead of waiting or retrying. "+
      "An unrelated background failure does not prove the target failed. Do not replay earlier steps.";
  }
  if(reason==="DIALOG_PENDING")return "A page dialog is waiting. Answer it with browser_dialog (accept or dismiss, by dialog_id) before any other call."+
    (dispatched===true?" The step that opened it was dispatched; its outcome is known once the dialog is answered.":" The step was not dispatched.");
  if(!dispatchingOps.has(op))return "No change was made by the failed step. Observe again or wait longer, then retry the remaining steps.";
  if(reason==="TARGET_AMBIGUOUS"||reason==="TARGET_NOT_FOUND")
    return "Nothing was dispatched for the failed step. Pick a candidate and call browser_act_ref with the revision and ref shown, or observe again and name the control more exactly.";
  if(dispatched===false)return "The failed step was refused before it was dispatched. Observe again and retry with current input.";
  if(dispatched===true)return "The failed step was dispatched but its outcome is not confirmed. Observe the page before deciding; do not repeat the step blindly.";
  return "The failed step may or may not have taken effect. Observe the page before deciding; do not repeat the step blindly.";
}
// Playwright waits until a control can take the pointer, and writes down each step. While the step that presses is not among
// them, nothing reached the page, and the last thing it waited for is the reason.
function neverPressed(error){
  const log=String(error?.message??"");
  if(!log.includes("Call log:")||/ performing /u.test(log))return null;
  const seen=[...log.matchAll(/intercepts pointer events|outside of the viewport|element is not (?:visible|stable|enabled)/gu)].at(-1)?.[0];
  return seen===undefined?null:seen.endsWith("stable")?"not_stable":seen.endsWith("enabled")?"disabled":"covered_or_off_screen";
}
// Playwright scrolls a control it cannot press from one edge of the view to the other, also in a page that nobody can scroll by
// hand. When it is given up the page goes back to where it was: nothing was done, and nothing is to look otherwise.
// A record only: an action goes on without it.
const scrolledAround=async element=>{try{return await element.evaluateHandle(node=>{
  const held=[];
  for(let at=node;at;at=at.parentElement??at.getRootNode().host??null)
    if(at.scrollHeight>at.clientHeight||at.scrollWidth>at.clientWidth)held.push({at,left:at.scrollLeft,top:at.scrollTop});
  return held;
});}catch{return null;}};
const scrollBack=held=>held.evaluate(list=>{
  for(const {at,left,top} of list)if(at.scrollLeft!==left||at.scrollTop!==top)at.scrollTo({left,top,behavior:"instant"});
}).catch(()=>{});
const complexRefActions=new Set(["dblclick","contextclick","drag","slide"]);
const actionFields={drag:["target_ref"],slide:["value"],type:["text"],fill:["text"],choose:["text"],press:["key"],check:["checked"],request_effect:["effect_id"],execute_effect:["effect_id"]};
const validAction=input=>typeof input?.kind==="string"&&genericRefActions.has(input.kind)&&
  exact(input,["kind","revision","ref",...(actionFields[input.kind]??[]),
    ...(input.kind==="press"&&Object.hasOwn(input,"modifiers")?["modifiers"]:[])])&&
  opaque(input.revision)&&opaque(input.ref)&&(!["request_effect","execute_effect"].includes(input.kind)||typeof input.effect_id==="string"&&/^[a-z][a-z0-9_-]{0,47}$/u.test(input.effect_id))&&
  (input.kind!=="fill"||fillText(input.text))&&(input.kind!=="choose"||text(input.text))&&
  (input.kind!=="type"||typeof input.text==="string"&&input.text.length>0&&
    fillText(input.text))&&
  (input.kind!=="drag"||opaque(input.target_ref))&&(input.kind!=="slide"||Number.isFinite(input.value))&&
  (input.kind!=="press"||validPress(input))&&(input.kind!=="check"||typeof input.checked==="boolean");
const pointCoordinates=({x,y})=>Number.isSafeInteger(x)&&Number.isSafeInteger(y);
const validPointAction=input=>universalPointActions.includes(input?.kind)&&
  exact(input,["kind","revision","x","y",...(input.kind==="drag"?["to"]:[])])&&
  opaque(input.revision)&&pointCoordinates(input)&&
  (input.kind!=="drag"||exact(input.to,["x","y"])&&pointCoordinates(input.to));
// A page of the approved site, addressed by an absolute-path or the current document.
const pagePath=/^\/[^\s#\\]{0,512}$/u;
const pageTarget=input=>input&&Object.getPrototypeOf(input)===Object.prototype&&input.surface==="page"&&
  (exact(input,["surface"])||(exact(input,["surface","path"])&&typeof input.path==="string"&&pagePath.test(input.path)&&!input.path.startsWith("//")));
const index=value=>Number.isSafeInteger(value)&&value>=0;
const observeFields={
  compact:{since:opaque,cursor:opaque},interactive:{since:opaque,cursor:opaque},overview:{},
  text:{offset:index,revision:opaque,page_size:value=>index(value)&&value>=1&&value<=textDocumentLimits.max},
  content:{offset:index,revision:opaque,links:value=>typeof value==="boolean"},
  rows:{table:index,row_cursor:opaque,limit:value=>index(value)&&value>=1&&value<=rowLimits.max,
    controls:value=>typeof value==="boolean",table_name:value=>text(value)&&!!value.trim(),match:value=>exact(value,["column","value"])&&text(value.column)&&text(value.value)&&!!value.value.trim()},
  region:{revision:opaque,ref:opaque},
  target:{target:validBoundTarget}
};
const validUniversalObserve=input=>{
  if(typeof input?.view!=="string"||!Object.hasOwn(observeFields,input.view))return false;
  const fields=observeFields[input.view];
  const supplied=Object.keys(fields).filter(key=>Object.hasOwn(input,key));
  if(!exact(input,["view",...supplied])||!supplied.every(key=>fields[key](input[key])))return false;
  if(input.view==="interactive"||input.view==="compact")return supplied.length<2;
  if(input.view==="content"||input.view==="text")return !Object.hasOwn(input,"offset")||Object.hasOwn(input,"revision");
  if(input.view==="target")return supplied.length===1;
  // A table is meant by its number or by its name, and a lookup by value has no pages.
  if(input.view==="rows"&&(Object.hasOwn(input,"table_name")||Object.hasOwn(input,"match")))
    return !Object.hasOwn(input,"row_cursor")&&!(Object.hasOwn(input,"table_name")&&Object.hasOwn(input,"table"));
  return input.view!=="region"||supplied.length===2;
};
// The longest single wait a caller can ask of `ready`; a page that computes for minutes is waited for with a few calls, not dozens.
const readyWaitMs=20000;
const readinessLevels=["document","rendering","app_data","task_semantic"];
const readyOptional=["quiet_ms","level","semantic_witness","frame"];
const framePath=value=>Array.isArray(value)&&value.length>=1&&value.length<=8&&value.every(index=>Number.isInteger(index)&&index>=0&&index<=63);
const validWitnesses=(witnesses,max)=>Array.isArray(witnesses)&&witnesses.length>=1&&witnesses.length<=max&&
  witnesses.every(witness=>exact(witness,["role","name",...(Object.hasOwn(witness??{},"selected")?["selected"]:[])])&&
    witnessRoles.has(witness.role)&&text(witness.name)&&!!witness.name.trim()&&
    (!Object.hasOwn(witness,"selected")||(witness.role==="tab"&&typeof witness.selected==="boolean")));
const validReady=(input,isTarget)=>exact(input,["target","witnesses","wait_ms",...readyOptional.filter(key=>Object.hasOwn(input??{},key))])&&isTarget(input.target)&&
  (!Object.hasOwn(input,"level")||readinessLevels.includes(input.level))&&
  (!Object.hasOwn(input,"frame")||framePath(input.frame))&&
  (!Object.hasOwn(input,"semantic_witness")||text(input.semantic_witness)&&!!input.semantic_witness.trim())&&
  Number.isInteger(input.wait_ms)&&input.wait_ms>=0&&input.wait_ms<=readyWaitMs&&
  (!Object.hasOwn(input,"quiet_ms")||Number.isInteger(input.quiet_ms)&&input.quiet_ms>=0&&input.quiet_ms<=2000)&&
  validWitnesses(input.witnesses,3);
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

export function createBrowserNavigation(page,origin,verify,{captureAllowed=()=>false,artifacts=null,transfer=null,browserSettings,registeredSite=false,publicContext=false,registeredOrigin=()=>null,checkRegisteredOrigin,publicNavigation=()=>null,settleDenials=async()=>{},deviceScaleFactor=1,effectGate=null,requestFailures=()=>[],downloadBrowserOriginal=null,openedPages=null,siteMatcher=createExactOriginMatcher(origin),navigationRecoverable=()=>false,snapshotBudgetMs=8000,compactBudgetMs=4000,denseNodeThreshold=defaultDenseNodeThreshold,resolveMode="auto",loginDominanceK=3,readConcurrency=12,dialogs=null,onDiagnostic=null}={}){
  const mainPage=page;
  // `dialogs` is the page's dialog control (dialog_control.mjs), supplied by the session that owns the page: confirm and prompt
  // wait for the caller, as does beforeunload while the AI holds the page; alert is accepted and reported. Without one the browser's own default applies.
  const unsupportedAction=()=>({status:"INVALID_INPUT"});
  const notForRole=(role,generic=false)=>({status:"INVALID_INPUT",data:{reason:"action_not_for_role",...(typeof role==="string"?{role,
    allowed:generic?["click","dblclick","contextclick","hover","scroll"]:universalRefActions.filter(kind=>["hover","scroll"].includes(kind)||fitsRole(kind,role))}:{})}});
  if(!effectGate)throw Error("Generic browser effect gate required");
  const genericPath=input=>pageTarget(input)&&typeof input.path==="string"?input.path:null;
  function absoluteTarget(input){
    if(publicContext)return exact(input,["surface","url"])&&input.surface==="page"&&input.url?.length<=2048?publicWebUrl(input.url)?.href:null;
    if(!exact(input,["surface","url"])||input.surface!=="page"||typeof input.url!=="string"||
       input.url.length>2048||/[\s#\\]/u.test(input.url))return null;
    try{
      const url=new URL(input.url);
      return url.protocol==="https:"&&siteMatcher.contains(url)?url.href:null;
    }catch{return null;}
  }
  const navigationTarget=input=>publicContext?absoluteTarget(input):genericPath(input)??absoluteTarget(input);
  const isTarget=input=>!!navigationTarget(input)||pageTarget(input);
  const validExpectation=expect=>exact(expect,["witnesses",...["target","path","wait_ms"].filter(key=>Object.hasOwn(expect??{},key))])&&
    validWitnesses(expect.witnesses,4)&&
    (!Object.hasOwn(expect,"wait_ms")||Number.isInteger(expect.wait_ms)&&expect.wait_ms>=100&&expect.wait_ms<=3000)&&
    (!Object.hasOwn(expect,"target")||!Object.hasOwn(expect,"path")&&isTarget(expect.target))&&
    (!Object.hasOwn(expect,"path")||pageTarget({surface:"page",path:expect.path}));
  const withExpectation=validate=>input=>{
    if(!Object.hasOwn(input??{},"expect"))return validate(input);
    if(Object.getPrototypeOf(input)!==Object.prototype||!validExpectation(input.expect))return false;
    const {expect,...args}=input;
    return validate(args);
  };
  // An address always means the page. The listed schema has always called `surface` optional, so a call without it is complete.
  const addressed=input=>input&&Object.getPrototypeOf(input)===Object.prototype&&!Object.hasOwn(input,"surface")&&
    (Object.hasOwn(input,"path")||Object.hasOwn(input,"url"))?{surface:"page",...input}:input;
  const validNavigate=withExpectation(input=>navigationTarget(addressed(input)));
  // Which part of a refused address was wrong, where that can be told.
  const refusedNavigation=input=>{
    const url=!publicContext&&typeof input?.url==="string"&&!Object.hasOwn(input,"path")&&URL.canParse(input.url)?new URL(input.url):null;
    if(url&&/^https?:$/u.test(url.protocol)&&!url.username&&!url.password&&!siteMatcher.contains(url))
      return Promise.resolve({status:"INVALID_INPUT",data:{field:"url",reason:"not_on_this_site"}});
    const told=(field,reason)=>Promise.resolve({status:"INVALID_INPUT",data:{effect:"none",field,reason}});
    if(input&&Object.getPrototypeOf(input)===Object.prototype){
      if(Object.hasOwn(input,"path")&&Object.hasOwn(input,"url"))return told("url","either_path_or_url");
      for(const field of ["path","url"])if(typeof input[field]==="string"&&input[field].includes("#"))return told(field,"the_part_after_the_hash_is_not_taken");
      if(!publicContext&&url&&url.protocol==="http:")return told("url","only_https");
    }
    return invalid();
  };
  const validPoint=withExpectation(validPointAction);
  // Down by `pixels` (or `y`), sideways by `x`, or to the `edge` start or end; of the part `ref` names, or of what scrolls on the screen.
  const validScroll=input=>{
    const ways=["pixels","x","y","edge"].filter(key=>Object.hasOwn(input??{},key));
    return ways.length===1&&exact(input,[...ways,...(Object.hasOwn(input,"ref")||Object.hasOwn(input,"revision")?["ref","revision"]:[])])&&
      (!Object.hasOwn(input,"ref")||opaque(input.ref)&&opaque(input.revision))&&
      (ways[0]==="edge"?["start","end"].includes(input.edge):Number.isSafeInteger(input[ways[0]])&&input[ways[0]]!==0&&Math.abs(input[ways[0]])<=20000);
  };
  const validThen=input=>typeof input?.view==="string"&&Object.hasOwn(thenFields,input.view)&&
    Object.keys(input).every(key=>key==="view"||thenFields[input.view].includes(key))&&validateObserve(input);
  const validBrowserCapture=input=>validCapture(input)&&(input.kind!=="element"||
    (!Object.hasOwn(input,"control")&&opaque(input.revision)&&opaque(input.ref)));
  const validProfileAction=withExpectation(input=>input?.kind==="upload"?
    exact(input,["kind","revision","ref","file_ids",...(Object.hasOwn(input,"drop")?["drop"]:[])])&&
      (!Object.hasOwn(input,"drop")||input.drop===true)&&opaque(input.revision)&&opaque(input.ref)&&
      Array.isArray(input.file_ids)&&input.file_ids.length>0&&input.file_ids.length<=16&&input.file_ids.every(fileId):
    validAction(input)&&universalRefActions.includes(input.kind));
  const validateObserve=validUniversalObserve;
  const validBoundAction=withExpectation(input=>{
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||!Object.hasOwn(input,"target")||!validBoundTarget(input.target))return false;
    const {target,...rest}=input;
    // The reference comes from the observation, never from the step.
    return !Object.hasOwn(rest,"revision")&&!Object.hasOwn(rest,"ref")&&boundKinds.includes(rest.kind)&&
      validAction({...rest,revision:boundPlaceholder,ref:boundPlaceholder});
  });
  const batchValidators={navigate:validNavigate,ready:input=>validReady(input,isTarget),act_ref:validProfileAction,act_point:validPoint,act_target:validBoundAction,
    observe:validateObserve,capture:validBrowserCapture,scroll:validScroll};
  if(![1,2].includes(deviceScaleFactor))throw Error("Unsupported browser device scale factor");
  if(!Number.isInteger(loginDominanceK)||loginDominanceK<0||loginDominanceK>50)
    throw Error("Invalid loginDominanceK");
  if(!Number.isInteger(readConcurrency)||readConcurrency<1||readConcurrency>32)
    throw Error("Invalid readConcurrency");
  let busy=null,batchReservation=null,clientGeneration=0,mainDocumentStatus;
  // What holds the page and for how long, said in a refusal so that a held operation can be told from short overlapping calls.
  let busySince=null,busyKind=null,batchSince=null;
  let responseSequence=0,textResponseCandidate=null,textResponse=null,documentResponded=false;
  // The navigation timing URL survives same-document route changes. Match it to the response.
  const documentResponses=new Map();
  const documentAddress=url=>url.split("#")[0];
  function mainDocumentResponse(url){
    return url===undefined?{sequence:responseSequence}:documentResponses.get(documentAddress(url));
  }
  page.on?.("response",response=>{
    try{
      const request=response.request();
      if(request.isNavigationRequest()&&request.resourceType()==="document"&&request.frame()===page.mainFrame()){
        const status=response.status();
        mainDocumentStatus=status;
        if([204,205].includes(status)||[301,302,303,307,308].includes(status)&&response.headers()["location"])return;
        const address=documentAddress(response.url());
        documentResponses.delete(address);
        documentResponses.set(address,{sequence:++responseSequence,status});
        documentResponded=true;
        if(documentResponses.size>8)documentResponses.delete(documentResponses.keys().next().value);
        const headers=response.headers?.()??{};
        const mediaType=textDocumentMediaType(headers["content-type"]);
        textResponseCandidate=mediaType&&!/^\s*attachment(?:\s*;|\s*$)/iu.test(headers["content-disposition"]??"")?
          {address,response,headers,mediaType}:null;
      }
    }catch{/* Playwright may not have a frame for an early navigation request. */}
  });
  const mainStatus=()=>mainDocumentStatus;
  const semantics=createSemanticObserver(page,!!transfer,
    {snapshotBudgetMs,compactBudgetMs,denseNodeThreshold,resolveMode,loginDominanceK,readConcurrency,mainStatus,textResponse:()=>textResponse,readRender:()=>renderState()});
  page.on?.("framenavigated",frame=>{
    if(frame!==page.mainFrame?.()||typeof frame?.url!=="function")return;
    // A same-document navigation (History API) has no new response: keep what the current document has.
    if(!documentResponded)return;
    documentResponded=false;
    textResponse=textResponseCandidate?.address===documentAddress(frame.url())?textResponseCandidate:null;
    textResponseCandidate=null;
  });
  const diagnostic=event=>{
    recordBrowserDiagnostic(page,event);
    try{onDiagnostic?.(event);}catch{}
  };
  setIsolationReporter(page,diagnostic);
  const networkTracker=createOutcomeTracker(page,{mainDocumentResponse,onDiagnostic:diagnostic});
  setNavigationProbe(page,networkTracker.mainNavigation);
  const tracker=typeof page.on==="function"?networkTracker:null;
  const pageClosed=()=>({status:"BROWSER_UNAVAILABLE",data:{reason:"page_closed"}});
  // Set by an activation whose HTML target is another browsing context; read and cleared by the action wrapper.
  let expectNewPage=false;
  // What this call was to open can be a file: a download that came with it is then how it ends well, not something beside a failure.
  let becameDownload=false,fileMark;
  // Set when an operation that acts on the page (an effect lease) has started in the current call; reads never set it.
  let effectStarted=false;
  // This call had to wait for a page that was computing.
  let heldUp=false;
  if(tracker)page.once?.("close",tracker.dispose);
  const protectedView=()=>protectedBrowserView(page);
  async function nativeSignIn(waitMs){
    const {loginPage,denial}=await protectedBrowserView(page,{loginDominanceK,mainStatus,waitMs,identifierFirst:registeredSite&&!publicContext,
      overview:true,onLoginDominance:counts=>recordBrowserDiagnostic(page,{login_dominance:counts})});
    return denial??(loginPage?publicContext?{status:"AUTH_REQUIRED",reason:"site_registration_required"}:{status:"AUTH_REQUIRED",native_sign_in:true}:null);
  }
  function clearClientState(){
    clientGeneration++;
    semantics.invalidate();
    tracker?.invalidate();
    effectGate?.drainBlocked?.();
    requestFailures();
  }
  // The Browser observes every page of the approved site.
  function scope(){
    const url=new URL(page.url());
    if(!siteMatcher.contains(url)||publicContext&&registeredOrigin(url.origin))return null;
    return {surface:"page"};
  }
  const location=()=>scope()?.surface??null;
  // Two addresses name the same document when only the order of the query parameters differs.
  function sameAddress(left,right){
    try{
      const a=new URL(left),b=new URL(right);
      const key=url=>JSON.stringify([...url.searchParams].map(pair=>JSON.stringify(pair)).sort());
      return a.origin===b.origin&&a.pathname===b.pathname&&a.hash===b.hash&&key(a)===key(b);
    }catch{return false;}
  }
  // How a landed address relates to the one asked for (C32); see address_relation.mjs.
  const addressRelation=relateAddresses;
  const reachedAddress=(landed,target)=>["same","extended","child"].includes(addressRelation(landed,target));
  const rewrittenAddress=(landed,target)=>addressRelation(landed,target)==="rewritten";
  function targetIsCurrent(target,pathnameOnly=false,allowPublicPath=false){
    const shown=scope();
    if(!shown)return false;
    if(target.surface==="page"){
      // An unspecified page means the currently authorized document.
      if(Object.hasOwn(target,"url"))return absoluteTarget(target)===page.url();
      if(target.path===undefined)return true;
      const current=new URL(page.url());
      return (allowPublicPath&&publicContext||current.origin===origin)&&(pathnameOnly&&!target.path.includes("?")?current.pathname:current.pathname+current.search)===target.path;
    }
    return false;
  }
  function budget(limit,reservation){
    return reservation===null?limit:Math.max(1,Math.min(limit,Math.ceil(reservation.expires-performance.now())));
  }
  const browserBusy=()=>{
    const holder=batchReservation?{since:batchSince,kind:"batch"}:busy?{since:busySince,kind:busyKind}:null;
    return {status:"BROWSER_BUSY",data:{hint:"Wait for the current operation, then reobserve the page before acting.",
      ...(holder&&holder.since!==null?{busy_ms:Math.max(0,Math.round(performance.now()-holder.since)),busy_by:holder.kind}:{})}};
  };
  async function run(action,reservation=null,trackFiles=false,allowNavigationRecovery=false,overview=false,readOnly=false,scanWaitMs=undefined){
    const generation=reservation?.generation??clientGeneration;
    const deadline=performance.now()+timeout;
    while(busy||batchReservation!==reservation){
      if(!readOnly||reservation!==null)return browserBusy();
      const left=deadline-performance.now();
      if(left<=0)return browserBusy();
      let timer;
      const endWait=startPhase("queue_wait");
      try{
        await Promise.race([(batchReservation?.done??busy).promise,
          new Promise(resolve=>{timer=setTimeout(resolve,left);})]);
      }finally{clearTimeout(timer);endWait();}
    }
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    const authorized=async()=>(await verify()).authenticated===true&&generation===clientGeneration;
    busy=Promise.withResolvers();busySince=performance.now();busyKind=readOnly?"read":"action";expectNewPage=false;becameDownload=false;effectStarted=false;heldUp=false;
    const scanUntil=busySince+(scanWaitMs??0);
    let stopWatchingPopups,result,prior;
    const freshPages=()=>openedPages().filter(entry=>!prior.has(entry.id));
    const includeOpened=async(fresh)=>{
      const opened=await confirmedPages(fresh,reservation);
      if(opened.length)result={...result,data:{...result.data,page_ids:opened.map(entry=>entry.page_id),opened_pages:opened}};
    };
    const onClosed=async()=>{
      const data=result?.data;
      // A close while the input is being delivered may already have acted (a submit handler that posts and closes its
      // window), so an unknown dispatch is reported as one that may have acted, never as an unavailable browser.
      const dispatched=data?.outcome_facts?.dispatched;
      if(dispatched!==true&&dispatched!=="unknown"&&!["DISPATCHED","VALUE_CONFIRMED","STATE_CONFIRMED",
        "OPTION_CONFIRMED","TAB_SELECTED","SELECTED","IN_VIEW","OPENED"].includes(data?.outcome))
        return await authorized()?pageClosed():{status:"AUTH_REQUIRED"};
      if(prior&&!data.page_ids)await includeOpened(freshPages());
      if(!await authorized())return {status:"AUTH_REQUIRED"};
      return {status:"OUTCOME_UNVERIFIED",data:{...result.data,reason:"page_closed",
        outcome:"OUTCOME_UNVERIFIED",outcome_detail:"outcome_unverified",effect:"unknown",
        outcome_facts:{...data.outcome_facts,dispatched:dispatched==="unknown"?"unknown":true,page_closed:true,loading:null}}};
    };
    try{
      const ready=await measurePhase("authorize",authorized);
      // A page that was already gone before the call keeps the established answer: its handle is retired and the site
      // has to be opened again. page_closed is reserved for a page that closes while this call is running.
      if(page.isClosed?.())return {status:"AUTH_REQUIRED"};
      // A waiting dialog stops the page, so every command says so at once instead of hanging behind it.
      if(dialogs&&ready){
        const waiting=dialogs.current();
        if(waiting)return {status:"DIALOG_PENDING",data:{dialog:waiting}};
        await dialogs.quiesce();
        if(!readOnly&&dialogs.settled?.()===false)return browserBusy();
      }
      if(publicContext){
        const current=publicWebUrl(page.url());
        const site=current&&(checkRegisteredOrigin&&!allowNavigationRecovery?
          await checkRegisteredOrigin(current.origin):registeredOrigin(current.origin));
        if(current&&site===false&&checkRegisteredOrigin&&!allowNavigationRecovery)
          return {status:"FORBIDDEN",reason:"destination_not_permitted"};
        if(site&&!allowNavigationRecovery)return {status:"AUTH_REQUIRED",registered_site_id:site};
        await settleDenials();
        publicNavigation();
      }
      if(!ready&&!(allowNavigationRecovery&&generation===clientGeneration&&navigationRecoverable()))return {status:"AUTH_REQUIRED"};
      if((registeredSite&&ready&&!overview)||(publicContext&&!allowNavigationRecovery&&!overview&&scope())){
        const denial=await (scanWaitMs===undefined?nativeSignIn():whenFree(nativeSignIn,scanUntil));
        if(page.isClosed?.())return await onClosed();
        if(denial)return denial;
      }
      if(callEnded()||reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
      if(reservation?.expect&&!targetIsCurrent(reservation.expect))return {status:"PRECONDITION_FAILED"};
      const mark=fileMark=trackFiles?transfer?.mark(page):undefined;
      const others=mark===undefined?undefined:new Set((page.context?.().pages?.()??[]).filter(other=>other!==page));
      prior=trackFiles&&openedPages?new Set(openedPages().map(entry=>entry.id)):null;
      if(prior)stopWatchingPopups=tracker?.watchPopupNavigations();
      if(dialogs){
        // The action stalls behind a dialog it opened; the dialog ends the wait and is returned to the caller.
        const raced=await dialogs.guard(reservation?action():measurePhase("browser_dispatch",action));
        result=raced.dialog?{status:"OK",data:{outcome:"DISPATCHED",dialog:raced.dialog,outcome_facts:{dialog_pending:true}}}:raced.value;
        const told=dialogs.take();
        if(told.length)result={...result,data:{...result.data,dialogs:told}};
      }else result=await (reservation?action():measurePhase("browser_dispatch",action));
      if(page.isClosed?.())return await onClosed();
      if(publicContext){
        await settleDenials();
        const outcome=publicNavigation();
        if(outcome)return outcome;
        if(checkRegisteredOrigin&&!allowNavigationRecovery){
          const current=publicWebUrl(page.url());
          if(current){
            const site=await checkRegisteredOrigin(current.origin);
            if(site===false)return {status:"FORBIDDEN",reason:"destination_not_permitted"};
            if(site)return {status:"AUTH_REQUIRED",registered_site_id:site};
          }
        }
      }
      // The page is stopped behind the dialog: reading it for downloads, new pages or a sign-in form would only stall, and
      // a check that cannot read the page closes the call. Only the dialog's own text is returned; the session was checked
      // before the action, and the next command, once the dialog is answered, runs every check.
      if(result.data?.dialog)return await authorized()?result:{status:"AUTH_REQUIRED"};
      if(mark!==undefined){
        if(result.status!=="OK")await tracker?.settleNetwork(budget(3000,reservation));
        const {downloads,failures,pending}=await transfer.settle(mark,budget(3000,reservation),others);
        // An action that did not succeed stays what it is, whatever was downloaded beside it.
        if(failures.length||downloads.length||pending)result={...result,
          status:result.status==="OK"||becameDownload?failures[0]??"OK":result.status,data:{...result.data,...(downloads.length?{downloads}:{}),
            ...(pending?{downloads_pending:pending}:{}),...(failures.length?{download_failures:failures}:{})}};
      }
      if(prior&&result.status==="OK"){
        let fresh=freshPages();
        if(expectNewPage&&!fresh.length){
          const until=performance.now()+budget(2000,reservation);
          while(tracker&&!page.isClosed?.()&&!fresh.length&&performance.now()<until){
            await tracker.waitForChange(tracker.eventRevision(),until-performance.now());
            fresh=freshPages();
          }
        }
        expectNewPage=false;
        await includeOpened(fresh);
      }
      if(page.isClosed?.())return await onClosed();
      // Nothing was read of a page that is still computing, so there is nothing to check, and checking could only wait for it again.
      const nothingRead=result.status==="STILL_LOADING"&&result.data?.reason==="page_busy";
      if(!nothingRead&&(registeredSite&&!overview||publicContext&&(allowNavigationRecovery||!overview)&&scope())){
        const denial=await nativeSignIn(scanWaitMs);
        if(page.isClosed?.())return await onClosed();
        // The action already reached the page; only the check that keeps a sign-in form out of what is read could not
        // finish. Say that the input went in and nothing is read, instead of a refusal that reads as if nothing happened.
        // The next read runs the check again before it shows anything.
        const publicFacts=publicContext&&allowNavigationRecovery&&result.data?.http_status!==undefined;
        // A page whose main thread does not answer after the action was delivered is the same fact: the input reached the page,
        // nothing could be read back. It is told as such, never as a browser failure that reads as if nothing happened.
        const stalled=["page_busy","page_unresponsive"].includes(denial?.data?.reason);
        if((denial?.data?.credential_isolation||stalled)&&effectStarted&&result.status==="OK"&&!publicFacts){
          // Only what the call produced outside the page is kept: files it delivered and pages it opened.
          const {downloads,downloads_pending,download_failures,page_ids,opened_pages}=result.data??{};
          // A document that is still being waited for, and a page that does not answer, are told apart from a check that could not finish.
          return {status:"OUTCOME_UNVERIFIED",data:{reason:stalled?denial.data.reason:denial.data.reason==="document_loading"?"document_loading":"credential_isolation_unavailable",
            ...(stalled?{...(denial.data.busy_ms===undefined?{}:{busy_ms:denial.data.busy_ms})}:{credential_isolation:"unavailable"}),
            effect:"dispatched",outcome_facts:{...(stalled?stalledFacts(result.data?.outcome_facts):{}),dispatched:true},...(downloads?{downloads}:{}),...(downloads_pending?{downloads_pending}:{}),...(download_failures?{download_failures}:{}),
            ...(page_ids?{page_ids,opened_pages}:{})}};
        }
        if(denial)return publicFacts?
          {...denial,data:publicResponseFacts(result.data.http_status)}:denial;
      }
      if(!await authorized()){
        if(result.status==="PARTIAL"||result.status==="OUTCOME_UNKNOWN"){
          const {characters,delivered,delivered_at_least,delivered_at_most,message}=result.data??{};
          if(characters!==undefined)return {status:result.status,data:{characters,delivered,delivered_at_least,delivered_at_most,message}};
        }
        return {status:"AUTH_REQUIRED"};
      }
      return page.isClosed?.()?await onClosed():result;
    }catch(error){
      if(page.isClosed?.())return await onClosed();
      // Once the input may have reached the page, a failure to read what came of it is an unknown outcome, never an
      // answer that reads as if nothing happened.
      if(!readOnly&&effectStarted&&await authorized())return {status:"OUTCOME_UNVERIFIED",data:{reason:"result_unreadable",effect:"unknown"}};
      // The page is there and one read of it did not finish in its time: a busy page, not a lost browser. Nothing was sent.
      if((error?.name==="TimeoutError"||error?.message==="timeout")&&await authorized())
        return {status:"OBSERVATION_FAILED",data:{reason:"read_timeout",effect:"none"}};
      return await authorized()?{status:"BROWSER_UNAVAILABLE"}:{status:"AUTH_REQUIRED"};
    }finally{transfer?.finish?.(fileMark);fileMark=undefined;stopWatchingPopups?.();busy.resolve();busy=null;busySince=null;busyKind=null;}
  }
  // A page that stops answering after the action does not make what the call itself established unknown. Only two booleans of
  // it are kept, and only for a page that does not answer: that the address moved and that the document is still loading,
  // both read from the browser's own events. No address, title or text leaves with them: a refusal because the sign-in check
  // could not finish (credential_isolation) keeps its exact body, {dispatched:true} and nothing else, as before.
  const stalledFacts=facts=>({...(typeof facts?.url_before==="string"&&typeof facts?.url_after==="string"&&facts.url_before!==facts.url_after?{address_changed:true}:{}),
    ...(facts?.loading===true?{loading:true}:{})});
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
  // blocked document request).
  async function navigationResult(perform,reservation,{document=false}={}){
    if(publicContext)return perform();
    const previous=scope()?new URL(page.url()):null,generation=clientGeneration;
    let success=false;
    let landed,blockedDocument=false;
    try{
      const result=await perform();
      success=result.status==="OK";
      if(success)return result;
      blockedDocument=document&&result.status==="EFFECT_BLOCKED"&&Array.isArray(result.data?.blocked)&&
        result.data.blocked.some(request=>request.class==="navigation");
      landed=reportedUrl(page.url());
      // A document address that the policy blocked may carry data; only the path is reported for it.
      if(landed&&blockedDocument){const bare=new URL(landed);bare.search="";bare.hash="";landed=bare.href;}
      return {...result,data:{...result.data,url_after:landed}};
    }finally{
      const left=!scope();
      if(!success&&!page.isClosed?.()&&previous&&!previous.username&&!previous.password&&!previous.hash&&page.url()!==previous.href&&
         (left||blockedDocument)&&(!reservation||performance.now()<reservation.expires)&&generation===clientGeneration){
        try{
          if((await verify()).authenticated===true&&generation===clientGeneration&&
             (!reservation||performance.now()<reservation.expires))
            await page.goto(previous.href,whileCallLives({waitUntil:"domcontentloaded",timeout:budget(8000,reservation)}));
        }catch{}
      }
    }
  }
  function witnessMeasure(witnesses,page=mainPage){
    const candidates=witnesses.map(({role,name,selected})=>
      page.getByRole(role,{name,exact:true,...(selected===undefined?{}:{selected})}).filter({visible:true}));
    // Whether it lies in a busy part is asked of the one that was found. Asked as a selector, every element of the document was tried.
    const busyAround=nodes=>nodes.length===1?!nodes.some(node=>{
      for(let at=node;at;at=at.parentElement??at.getRootNode().host)if(at.getAttribute("aria-busy")==="true")return true;
      return false;
    }):false;
    return ()=>Promise.all(candidates.map(async visible=>{
      const count=await visible.count();
      return {absent:count===0,available:count===1,ready:count===1&&await visible.evaluateAll(busyAround)===true};
    }));
  }
  function beginOutcome(expect){
    if(!expect)return tracker?.begin();
    const measure=witnessMeasure(expect.witnesses);
    const target=expect.target??{surface:"page",...(expect.path!==undefined?{path:expect.path}:{})};
    return tracker?.begin({witnesses:expect.witnesses,wait_ms:expect.wait_ms,measure,inScope:()=>targetIsCurrent(target,true,true)});
  }
  function startOutcomeDispatch(mark){
    if(mark?.expect?.wait_ms!==undefined)mark.dispatchAt=performance.now();
  }
  const expectedDetail=facts=>facts.expected===true?{outcome_detail:"expected_result"}:{};
  const unobservedExpectation=expect=>expect?{expected:false,unmet_witnesses:expect.witnesses}:{};
  // Actions that dispatch no input of their own (wait, download, upload) still let the client name a result to watch for:
  // the witnesses must be absent when the call starts and the page must change before one counts. The page is then
  // watched with the same settle windows as a click, so a result a page timer shows a little later counts for both.
  async function settleExpected(expect,reservation,perform){
    if(!expect)return perform();
    if(!tracker){
      const result=await perform();
      return result.status==="OK"?{...result,data:{...result.data,outcome_facts:{...result.data?.outcome_facts,...unobservedExpectation(expect)}}}:result;
    }
    const mark=await beginOutcome(expect);
    if(callEnded()||reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
    const result=await perform();
    if(result.status!=="OK")return result;
    const facts=await settleOutcome(mark,reservation);
    return {...result,data:{...result.data,...expectedDetail(facts),outcome_facts:{...result.data?.outcome_facts,...facts}}};
  }
  function outcomeBudget(limit,reservation,deadline,waitMs){
    const until=waitMs===undefined?deadline:Math.min(deadline,reservation?.expires??Infinity);
    return Math.max(0,Math.min(limit,until-performance.now()));
  }
  async function settleOutcome(mark,reservation,{deadline=Infinity,...options}={}){
    if(!tracker)return {};
    const maxMs=mark.expect?.wait_ms===undefined?budget(3000,reservation):
      outcomeBudget(3000,reservation,deadline,mark.expect.wait_ms);
    return redactOutcome(await measurePhase("page_settle",()=>tracker.settle(mark,{maxMs,requestQuiet:true,...options})));
  }
  function redactOutcome({dispatched,...facts}){
    const redaction={};
    const url_before=reportedUrl(facts.url_before,redaction),url_after=reportedUrl(facts.url_after,redaction);
    return {...facts,url_before,url_after,...redaction};
  }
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
    requestFailures();
    effectStarted=true;
    const result=await operation();
    if(result.status!=="OK")return result;
    // A result that carries tracker outcome facts was already waited for DOM and request evidence.
    if(typeof result.data?.outcome_facts?.waited_ms!=="number"&&(!reservation||performance.now()<reservation.expires))
      await networkTracker.settleNetwork(budget(3000,reservation));
    const documentFailure=result.data?.request_failures?.[0];
    const recent=requestFailures();
    const failures=recent.filter(item=>
      !(documentFailure&&item.category==="navigation"&&item.status===documentFailure.status)).slice(documentFailure?-7:-8);
    if(documentFailure)failures.push(documentFailure);
    return failures.length?{...result,data:{...result.data,request_failures:failures,diagnostic_scope:"this_request"}}:result;
  }
  // An explicit Select All chord permits replacement only on its same observed target.
  let selectAllTarget=null;
  // Whether the last thing done to the page put the caret somewhere: a key pressed in an editor, or a click at a point.
  let caretPlaced=false;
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
        ensureCallLives();await page.keyboard.down(modifier);
      }
      if(!await stillCurrent()||!await hasKeyboardFocus(element)||performance.now()>=deadline)
        throw Error("Keyboard target unavailable");
      ensureCallLives();await page.keyboard.press(input.key==="Space"?" ":input.key);
    }finally{
      let releaseError;
      for(const modifier of held.reverse()){
        try{await page.keyboard.up(modifier);}catch(error){releaseError=error;}
      }
      if(releaseError)throw releaseError;
    }
  }
  // Where a text goes in a rich-text editor. Its end is the rule, but a person who moves in it with a key or clicks into it has
  // said where they are, and the next text belongs there: before a signature, between two paragraphs, in the middle of a line.
  async function typeAtCaret(input,element,stillCurrent,replaceSelection,expires,placed,progress){
    const holds=placed&&await element.evaluate(node=>{
      const selection=node.ownerDocument.getSelection();
      return node.isContentEditable&&node.getRootNode().activeElement===node&&selection.rangeCount>0&&
        node.contains(selection.anchorNode)&&node.contains(selection.focusNode);
    }).catch(()=>false)===true;
    // A caret says something only in the field that had it. A field that gets the focus now has whatever the page left there.
    const wasFocused=placed&&await hasKeyboardFocus(element).catch(()=>false)===true;
    await element.focus();
    if(!await stillCurrent())return null;
    const before=await element.evaluate((node,{selector,replaceSelection,holds,placed})=>{
      if(node.closest(selector)||node.getRootNode().activeElement!==node)return null;
      if(node instanceof HTMLInputElement||node instanceof HTMLTextAreaElement){
        if(node.selectionStart===null)return null;
        const value=node.value;
        if(replaceSelection&&node.selectionStart===0&&node.selectionEnd===value.length)return {start:"",end:""};
        // Typing never takes away what is marked: it goes on behind it. Where nobody moved the caret, the text is added at the end.
        const at=placed?node.selectionEnd:value.length;
        node.setSelectionRange(at,at);
        return {start:value.slice(0,at),end:value.slice(at)};
      }
      if(!node.isContentEditable)return null;
      const selection=node.ownerDocument.getSelection();
      if(holds&&selection.rangeCount>0){
        // Typing never takes away what is marked: it goes on behind it.
        if(!selection.isCollapsed)selection.collapseToEnd();
        return false;
      }
      const range=node.ownerDocument.createRange();
      range.selectNodeContents(node);
      range.collapse(false);
      selection.removeAllRanges();
      selection.addRange(range);
      return false;
    },{selector:credentialFields,replaceSelection,holds,placed:placed&&wasFocused});
    if(before===null)return null;
    // Every character is a key press of its own, and a page can move the focus with any of them (a code field that jumps to the
    // next box) or turn the field into a protected one. Asking before each one took longer than the typing, and a text of the
    // length that is allowed did not fit into the time of one action. So the page itself holds back every key that is not for
    // this field any more, and it is asked after a few of them. A second frame could take the focus out of its reach: there, and
    // wherever the guard cannot be set, it is asked before every single key.
    const guarded=(page.frames?.().length??0)===1&&await element.evaluate((node,selector)=>{
      const view=node.ownerDocument?.defaultView;
      if(!view?.addEventListener)return false;
      // What went through is counted: keys, and what was put in. A character has a key or, as from the clipboard, only the second.
      const state={left:false,keys:0,put:0},kinds=["keydown","keypress","beforeinput"];
      let key=false;
      const hold=event=>{
        if(!event.isTrusted)return;
        if(!state.left&&node.getRootNode().activeElement===node&&!node.closest(selector)){
          if(event.type==="keydown"){state.keys++;key=true;}
          if(event.type==="beforeinput"){state.put++;if(!key)state.keys++;key=false;}
          return;
        }
        state.left=true;
        event.preventDefault();
        event.stopImmediatePropagation();
      };
      for(const kind of kinds)view.addEventListener(kind,hold,true);
      state.end=()=>{for(const kind of kinds)view.removeEventListener(kind,hold,true);delete view.__isocTyping;return state;};
      view.__isocTyping?.end();
      view.__isocTyping=state;
      return true;
    },credentialFields).catch(()=>false)===true;
    // Up to a length each character is a key of its own (Enter for a line feed), as from a keyboard. A longer text is put in as
    // from the clipboard, in parts: control, sign-in, focus and time are looked at before each one.
    const inserted=progress.characters>keyedTextLength;
    const characters=Array.from(input.text),size=guarded?16:1;
    const parts=inserted?textParts(input.text,insertedPart)??Array.from(new Intl.Segmenter().segment(input.text),({segment})=>segment):
      Array.from({length:Math.ceil(characters.length/size)},(_,at)=>characters.slice(at*size,(at+1)*size).join(""));
    const generation=clientGeneration;
    inParts();
    try{
      for(const part of parts){
        if(generation!==clientGeneration||inserted&&progress.delivered&&!(await verify()).authenticated)return null;
        // A text takes as long as it has keys, so what is bounded is the call and not the text: `ensureCallLives` ends it.
        if(!await hasKeyboardFocus(element)||performance.now()>=expires||callEnded())return null;
        ensureCallLives();
        progress.pending=progress.last=Array.from(part).length;
        if(inserted)await page.keyboard.insertText(part);else await page.keyboard.type(part,{delay:0});
        progress.delivered+=progress.pending;
        delete progress.pending;
      }
    }finally{
      const held=guarded?await element.evaluate(node=>{
        const state=node.ownerDocument.defaultView.__isocTyping?.end();
        return state?{left:state.left,keys:state.keys,put:state.put}:null;
      }).catch(()=>null):null;
      if(held?.left===true&&progress.pending===undefined&&progress.last){
        // The field lost the last part somewhere in it. The page counted what it let through, which mostly says where.
        const sent=progress.delivered,before=sent-progress.last;
        const most=Math.min(sent,Math.max(before,held.keys)),least=held.put>held.keys?before:Math.min(most,Math.max(before,held.put));
        progress.delivered=least;
        if(least===most)progress.stopped=true;else progress.pending=most-least;
      }
    }
    if(progress.pending!==undefined||progress.stopped)return null;
    return {expected:before===false?null:before.start+input.text+before.end};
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
  async function contextClick(frame,element,stillCurrent,actionTimeout,reservation,expect,deadline){
    const menus=visibleMenus(frame);
    const before=await menus.elementHandles();
    try{
      const mark=await beginOutcome(expect);
      if(!await stillCurrent())return null;
      startOutcomeDispatch(mark);
      await element.click(whileCallLives({button:"right",timeout:actionTimeout()}));
      const facts=await settleOutcome(mark,reservation,{deadline});
      facts.dispatched=true;
      facts.menu_or_dialog_appeared=await menuAppeared(frame,menus,before,facts.document_changed);
      return facts;
    }finally{await disposeHandles(before);}
  }
  async function performPoint(input,reservation=null){
    if(!validPoint(input))return invalid();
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
        if(kind!=="hover"&&result.enabled===false)return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"disabled"}};
        return performance.now()>=deadline||callEnded()?{status:"DEADLINE_REACHED"}:null;
      };
      const move=point=>page.mouse.move(point.x,point.y);
      const unverified=()=>({status:"OUTCOME_UNVERIFIED"});
      let interrupted=false;
      const press=async(options,whilePressed)=>{
        ensureCallLives();
        let complete=false;
        try{
          await page.mouse.down(options);
          await whilePressed?.();
          complete=true;
        }finally{
          // A drag that stops on its way goes back to where it began before the button is released: whatever lies under it now
          // must not take the drop.
          if(!complete&&whilePressed){interrupted=true;await move(input).catch(()=>{});}
          await page.mouse.up(options);
        }
      };
      return leased(async()=>{
        selectAllTarget=null;
        if(kind!=="hover")caretPlaced=kind==="click"||kind==="dblclick";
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
          const mark=await beginOutcome(input.expect);
          const denied=await check(input,source)??(to?await check(to,destination):null);
          if(denied)return denied;
          if(kind==="hover")startOutcomeDispatch(mark);
          await move(input);
          if(kind!=="hover"){
            // Moving can open a menu or displace the target before the first
            // button event. Check the point again with the pointer in place.
            const changed=await check(input,source)??(to?await check(to,destination):null);
            if(changed)return changed;
            startOutcomeDispatch(mark);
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
          const facts={...await settleOutcome(mark,reservation,{deadline}),dispatched:true};
          if(kind==="contextclick")facts.menu_or_dialog_appeared=menus?
            await menuAppeared(frame,menus,before,facts.document_changed):"unknown";
          const after=scope();
          if(!after)return unverified();
          return {status:"OK",data:{...shown,...after,outcome:"DISPATCHED",
            ...(facts.document_changed?{document_changed:true}:{}),...expectedDetail(facts),outcome_facts:facts}};
        }catch{return interrupted?{status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{dispatched:"unknown",drag_interrupted:true}}}:unverified();}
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
      const watch=await element.evaluateHandle((node,wanted)=>{
        const events={input:false,change:false,reached:false,told:NaN};
        const record=event=>{events[event.type]=true;events.told=node.valueAsNumber;events.reached=events.told===wanted;};
        for(const type of ["input","change"])node.addEventListener(type,record,true);
        // `reached` is what the slider held when it told the page. A page that then puts another value back has decided so, and
        // is not asked a second time.
        return {reached:()=>events.input&&events.change&&events.reached,
          overruled:()=>events.change&&node.valueAsNumber!==events.told,stop(){
          for(const type of ["input","change"])node.removeEventListener(type,record,true);
          return events.input&&events.change;
        }};
      },value);
      try{
        // The mouse goes first, to the place of the value: a panel may stay open only while it is used with the mouse, and closes
        // when the focus arrives any other way. The exact value is then set on the slider that has the focus.
        // A press that lands beside the value is corrected by how far off it was.
        const place=missed=>element.evaluate((node,[wanted,missed])=>{
          node.scrollIntoView({block:"nearest",inline:"nearest"});
          const box=node.getBoundingClientRect(),min=Number(node.min||0),max=Number(node.max||100);
          const inset=Math.min(8,box.width/2),track=box.width-2*inset,part=max>min?(wanted-min)/(max-min):0;
          const rtl=getComputedStyle(node).direction==="rtl",y=box.height/2;
          let x=inset+track*(rtl?1-part:part);
          if(missed){
            const off=(wanted-node.valueAsNumber)/(max-min)*track;
            x=Math.min(box.width-1,Math.max(1,missed.x+(rtl?-off:off)));
            if(!Number.isFinite(x)||Math.abs(x-missed.x)<.25)return null;
          }
          return node.getRootNode().elementFromPoint(box.x+x,box.y+y)===node?{x,y}:null;
        },[value,missed]);
        const reached=()=>watch.evaluate(state=>state.reached());
        let position=await place(null),done=false;
        if(!position){
          if(!await stillCurrent())return result;
          await element.focus({timeout:actionTimeout()});
        }
        for(let press=0;position&&!done&&press<4;press++){
          if(!await stillCurrent())return result;
          result.dispatched=true;
          await element.click(whileCallLives({position,timeout:actionTimeout()}));
          // The slider told the page the value that was asked for. Where the page then puts the focus is its own business: a panel
          // that takes it back after every change is no reason to doubt the value.
          done=await reached();
          if(!done){
            if(await watch.evaluate(state=>state.overruled()))return result;
            position=await place(position);
          }
        }
        if(!done){
          // The rest needs the slider to have the focus. A page that has moved it elsewhere is not overruled.
          if(!await stillCurrent()||!await hasKeyboardFocus(element))return result;
          await element.fill(String(value),{timeout:actionTimeout()});
          result.dispatched=true;
        }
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
      ensureCallLives();await page.keyboard.press(key);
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
  async function dragRef(source,target,actionTimeout,reservation,expect){
    const shown={surface:source.data.surface,ref:source.data.ref};
    const current=async()=>await source.stillCurrent()&&await target.stillCurrent();
    if(source.frame!==target.frame)return staleReference("frame_changed");
    if(!await current())return staleReference();
    if([source,target].some(entry=>!entry.locator||entry.data.role==="file"||!entry.data.enabled))
      return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"disabled"}};
    return leased(async()=>{
      let watch,dispatched=false,held=false,mark;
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
        if(!await current())return staleReference();
        const [fromBox,toBox]=await Promise.all([source,target].map(entry=>
          entry.element.boundingBox({timeout:actionTimeout()})));
        if(!fromBox||!toBox||!await hittable(source)||!await hittable(target))
          return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"covered_or_off_screen"}};
        const from=centre(fromBox),to=centre(toBox);
        await page.mouse.move(from.x,from.y);
        if(!await current())return staleReference();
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
        mark=await beginOutcome(expect);
        if(!await current())return staleReference();
        const sameCentre=async(entry,point)=>{
          const box=await entry.element.boundingBox({timeout:actionTimeout()});
          if(!box)return false;
          const next=centre(box);
          return next.x===point.x&&next.y===point.y&&await hittable(entry);
        };
        if(!await sameCentre(source,from)||!await sameCentre(target,to))return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"not_stable"}};
        if(!await current())return staleReference();
        if(expired())return {status:"DEADLINE_REACHED"};
        startOutcomeDispatch(mark);
        let reached=false;
        try{
          ensureCallLives();
          held=true;
          await page.mouse.down();
          for(let i=1;i<=8;i++){
            if(expired()||callEnded())throw Error("Drag deadline reached");
            await page.mouse.move(from.x+(to.x-from.x)*i/8,from.y+(to.y-from.y)*i/8);
          }
          // Let the target render its dragenter/pointerenter state before delivering dragover and mouseup.
          if(!expired())await page.evaluate(nextFrame);
          if(expired()||callEnded())throw Error("Drag deadline reached");
          await page.mouse.move(to.x,to.y);
          reached=true;
        }finally{
          // A drag that stops on its way must not let go wherever it happens to be: whatever lies there would take the drop. A
          // native drag is called off, any other one goes back to where it began, and only then is the button released.
          if(!reached){
            if((await watch.evaluate(state=>state.read()).catch(()=>null))?.started)await page.keyboard.press("Escape").catch(()=>{});
            await page.mouse.move(from.x,from.y).catch(()=>{});
          }
          await page.mouse.up();
        }
        dispatched=true;
        const allowExpected=signals=>signals.activity&&(signals.activity.count>mark.count||page.url()!==mark.url||
          mark.origin!==null&&signals.activity.origin!==mark.origin);
        let facts={...await settleOutcome(mark,reservation,{allowExpected,deadline:pointerDeadline}),dispatched};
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
            facts={...await settleOutcome(mark,reservation,{deadline:pointerDeadline}),dispatched};
            documentChanged=await observedDocumentChange();
            events=await read();
          }
        }
        const outcome_facts={...facts,drag_started:events?.started??"unknown",drop_observed:events?.targetDropped??"unknown"};
        return changed()?{status:"OK",data:{...shown,outcome:"DISPATCHED",...expectedDetail(facts),outcome_facts}}:
          {status:"OUTCOME_UNVERIFIED",data:{outcome_facts}};
      }catch{
        // The button was down: the page saw a drag begin, whether or not it did anything with it.
        return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{dispatched:dispatched||(held?"unknown":false),...(held&&!dispatched?{drag_interrupted:true}:{})}}};
      }finally{
        page.off("request",onRequest);
        if(watch){
          await watch.evaluate(state=>state.stop()).catch(()=>{});
          await disposeHandles([watch]);
        }
      }
    },shown,reservation);
  }
  // What a field holds now, held against what was put into it.
  const fieldContent=(node,expected)=>{
      // `state` says what the field holds now without saying its content: the page may have consumed the value (a recipient
      // chip empties the input) or rewritten it.
      if(node.isContentEditable){
        const spaces=text=>text.replace(/\u00a0/g," ");
        const plain=text=>spaces(text).replace(/\r\n/g,"\n");
        let hiddenNodes=0,childBlocks=0;
        function lines(root){
          const out=[];
          let cur=null;
          const open=()=>{if(cur===null)cur="";};
          const close=()=>{if(cur!==null){out.push(cur);cur=null;}};
          function walk(node){
            for(const child of node.childNodes){
              if(child.nodeType===3&&child.data!==""){
                open();
                cur+=child.data;
              }else if(child.nodeType===1){
                const style=getComputedStyle(child);
                if(child.hidden||style.display==="none"||style.visibility==="hidden"){
                  hiddenNodes++;
                  continue;
                }
                if(child.nodeName==="BR"){open();close();continue;}
                const block=!style.display.startsWith("inline");
                if(block&&node===root)childBlocks++;
                if(block)close();
                walk(child);
                if(block)close();
              }
            }
          }
          walk(root);
          close();
          return out;
        }
        const exactText=spaces(node.textContent)===spaces(expected);
        const readLines=lines(node);
        const rendered=plain(readLines.join("\n")),wanted=plain(expected);
        const now=wanted.endsWith("\n")?rendered:rendered.replace(/\n+$/u,"");
        const blank=rendered.trim()==="";
        // Hidden-only text cannot confirm a visible fill.
        const match=now===wanted||exactText&&(!blank||wanted==="");
        const result={rich:true,match,state:match?"same":blank?"emptied":"changed"};
        if(match)return result;
        try{
          const read=readLines.length?rendered.split("\n"):[],asked=wanted.split("\n");
          let first=0;
          while(first<read.length&&first<asked.length&&read[first]===asked[first])first++;
          const actual=read[first],desired=asked[first];
          let kind="other";
          if(actual===undefined&&desired!==undefined)kind="missing";
          else if(desired===undefined&&actual!==undefined)kind="extra";
          else if(actual!==undefined&&desired!==undefined){
            if(actual.replace(/[ \t]/gu,"")===desired.replace(/[ \t]/gu,""))kind="spaces";
            else if(actual.toLowerCase()===desired.toLowerCase())kind="case";
          }
          const clampDelta=delta=>Math.max(-999,Math.min(999,delta));
          const content=node.textContent;
          return {...result,shape:{
            lines_read:read.length,lines_asked:asked.length,
            leading_blank:read[0]===""&&asked[0]!=="",trailing_blank:read.at(-1)===""&&asked.at(-1)!=="",
            blank_lines_read:read.filter(line=>line==="").length,blank_lines_asked:asked.filter(line=>line==="").length,
            hidden_nodes:Math.min(99,hiddenNodes),zero_width:Math.min(99,(content.match(/[\u200B\u200C\u200D\u2060\uFEFF]/gu)??[]).length),
            nbsp:Math.min(999,(content.match(/\u00A0/gu)??[]).length),
            text_content_length_delta:clampDelta(plain(content).length-wanted.length),
            lines_length_delta:clampDelta(rendered.length-wanted.length),
            first_diff_line:actual===undefined&&desired===undefined?-1:Math.min(999,first),first_diff_kind:kind,
            child_blocks:Math.min(99,childBlocks),br_count:Math.min(99,node.querySelectorAll?.("br").length??0)
          }};
        }catch{return result;}
      }
      const isInput=node instanceof HTMLInputElement||node instanceof HTMLTextAreaElement;
      return {rich:false,length:isInput?Array.from(node.value).length:null,match:isInput&&node.value===expected,state:!isInput?"changed":node.value===expected?"same":node.value===""?"emptied":"changed"};
    };
  // A field that was not watched for long after it was filled is read once more when the page has come to rest.
  async function heldField(element,input,typed){
    const held=await element.evaluateHandle(node=>node);
    const holds=async()=>input.kind==="fill"?(await held.evaluate(fieldContent,input.text))?.match===true:
      input.kind==="check"?await held.isChecked()===input.checked:
      input.kind==="choose"?await held.evaluate((node,label)=>node.selectedOptions.length===1&&node.selectedOptions[0].label===label,input.text):
      typed?.expected==null||await held.evaluate((node,expected)=>node.value===expected,typed.expected);
    return {holds:()=>holds().catch(()=>false),is:node=>held.evaluate((own,other)=>own===other,node).catch(()=>false),letGo:()=>held.dispose().catch(()=>{})};
  }
  async function genericAct(input,data,element,stillCurrent,actionTimeout,reservation,frame,documentCurrent=stillCurrent){
    const role=data.role,kind=input.kind;
    const replaceSelection=selectAllTarget?.revision===input.revision&&selectAllTarget.ref===input.ref;
    selectAllTarget=null;
    const placed=caretPlaced;
    if(!["hover","scroll","type"].includes(kind))caretPlaced=false;
    const applicable=["hover","scroll"].includes(kind)||fitsRole(kind,role)||["click","dblclick","contextclick"].includes(kind)&&data.clickable===true;
    if(!applicable)return notForRole(role,data.clickable===true);
    if(!["hover","scroll"].includes(kind)&&(!data.enabled||!await element.isEnabled()))return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"disabled"}};
    // Only a select has options that can be chosen by their label; what a page draws as one is opened and its option is clicked.
    if(kind==="choose"&&await element.evaluate(node=>node.localName!=="select"))
      return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"not_a_select",effect:"none",hint:"The page draws this list itself. Click the control to open it, then click the option by its name."}};
    if(!await stillCurrent())return staleReference();
    if(callEnded()||reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
    const shown={surface:data.surface,...(data.object?{object:data.object}:{}),ref:data.ref};
    return leased(async()=>{
      let dispatched=false,dispatchAttempted=false,mark,link=null,scrolled=null;
      const deadline=performance.now()+actionTimeout();
      const remaining=()=>Math.max(1,Math.min(actionTimeout(),Math.ceil(deadline-performance.now())));
      let detail={};
      const progress=["type","fill"].includes(kind)?{characters:Array.from(input.text).length,delivered:0}:null;
      const interrupted=()=>{
        const {characters,delivered,pending}=progress;
        return {status:pending!==undefined?"OUTCOME_UNKNOWN":delivered?"PARTIAL":"OUTCOME_UNVERIFIED",
          data:{characters,...(pending!==undefined?{delivered_at_least:delivered,delivered_at_most:delivered+pending}:{delivered}),
            message:"Look at the field first. Continue from the first missing character. Do not repeat the text.",
            outcome_facts:{dispatched:pending!==undefined?"unknown":delivered>0,value_confirmed:"unknown"}}};
      };
      const unverified=(facts={},timing={})=>({status:"OUTCOME_UNVERIFIED",data:{...progress,outcome_detail:"outcome_unverified",...timing,
        ...(dispatched?{reason:"dispatched_but_unverified",message:"The action was dispatched but its effect could not be verified."}:{}),outcome_facts:{...(dispatchAttempted?unobservedExpectation(input.expect):{}),...facts,dispatched:dispatched||(!dispatchAttempted?false:"unknown")}}});
      try{
        const tab=kind==="select"&&role==="tab";
        const selection=kind==="select"&&role!=="menuitem";
        const readSelection=()=>element.evaluate((node,controlRole)=>node.isConnected&&
          (node instanceof HTMLOptionElement?node.selected:
            node.getAttribute(controlRole==="menuitemradio"||controlRole==="menuitemcheckbox"?"aria-checked":"aria-selected")==="true"),role);
        if(selection&&await readSelection())
          return await stillCurrent()?{status:"OK",data:{...shown,outcome:"ALREADY_SELECTED",
            outcome_facts:{selected_confirmed:true,...unobservedExpectation(input.expect)}}}:staleReference();
        // A field that says it is read only is left as it is, also where its element would take the keys.
        if((kind==="fill"||kind==="type")&&(!await element.isEditable()||await element.evaluate(node=>node.getAttribute("aria-readonly")==="true").catch(()=>false)))return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"not_editable",
          // A date or time that can only be picked is shown in a field that takes no typing.
          ...(await element.evaluate(node=>(node.readOnly===true||node.getAttribute("aria-readonly")==="true")&&node.disabled!==true).catch(()=>false)?
            {read_only:true,hint:"This field takes no typing. Click it: it usually opens a picker (a calendar, sliders, a list). Set the value there, confirm it, and read the field again."}:{})}};
        const slider=kind==="slide"?await readSlider(element):null;
        if(kind==="slide"){
          if(!slider)return {status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{value_confirmed:"unknown"}}};
          if(input.value<slider.min||input.value>slider.max)return {status:"INVALID_INPUT"};
        }
        if(kind==="click"&&frame===page.mainFrame?.())
          link=await element.evaluate(node=>{
            if(!node.matches?.("a[href],area[href]")||node.hasAttribute("download"))return null;
            const target=node.target||node.ownerDocument.querySelector("base[target]")?.target;
            return !target||["_self","_top","_parent"].includes(target.toLowerCase())?node.href:null;
          }).catch(()=>null);
        if(link&&!siteMatcher.contains(link))link=null;
        // A link to the document already shown proves nothing by matching the address: its effect is settled as a plain dispatch.
        if(link&&sameAddress(page.url(),link))link=null;
        let chosen,typed,slide,contextFacts;
        if((link||complexRefActions.has(kind))&&!await stillCurrent())return staleReference();
        mark=kind==="contextclick"?null:await beginOutcome(input.expect);
        if(input.expect&&mark&&!await stillCurrent())return staleReference();
        if(["click","select","dblclick","contextclick","hover"].includes(kind))scrolled=await scrolledAround(element);
        if(performance.now()>=deadline||callEnded())return {status:"DEADLINE_REACHED"};
        startOutcomeDispatch(mark);
        dispatchAttempted=true;
        if(kind==="click"||kind==="select")await element.click(whileCallLives({timeout:remaining(),...(link?{noWaitAfter:true}:{})}));
        else if(kind==="dblclick")await element.dblclick(whileCallLives({timeout:actionTimeout()}));
        else if(kind==="contextclick"){
          contextFacts=await contextClick(frame,element,stillCurrent,actionTimeout,reservation,input.expect,deadline);
          if(!contextFacts)return staleReference();
        }
        else if(kind==="slide")slide=await slideTo(input.value,slider,element,stillCurrent,actionTimeout);
        else if(kind==="hover")await element.hover(whileCallLives({timeout:actionTimeout()}));
        else if(kind==="scroll")await element.scrollIntoViewIfNeeded(whileCallLives({timeout:actionTimeout()}));
        else if(kind==="fill"){
          // The whole text is put in at once: there is no half of it.
          progress.pending=progress.characters;
          await element.fill(input.text,whileCallLives({timeout:actionTimeout()}));
          progress.delivered=progress.characters;delete progress.pending;
        }else if(kind==="type"){
          typed=await typeAtCaret(input,element,stillCurrent,replaceSelection,reservation?.expires??Infinity,placed,progress);
          delete progress.last;
          if(!typed)return interrupted();
        }else if(kind==="check")await element.setChecked(input.checked,whileCallLives({timeout:actionTimeout()}));
        else if(kind==="choose")chosen=await element.selectOption({label:input.text},whileCallLives({timeout:actionTimeout()}));
        else if(kind==="press"&&input.modifiers?.length)await pressChord(input,element,stillCurrent,actionTimeout);
        else if(kind==="press")await element.press(input.key==="Space"?" ":input.key,whileCallLives({timeout:actionTimeout()}));
        if(kind==="press")caretPlaced=true;
        dispatched=true;
        tracker?.dispatched(mark);
        let facts;
        if(link&&mark){
          const settled=await measurePhase("page_settle",()=>tracker.settleDestination(mark,{
            maxMs:outcomeBudget(Infinity,reservation,deadline,mark.expect?.wait_ms),
            dispatchMs:Date.now()-mark.startedAt,matches:url=>reachedAddress(url,link),rewritten:url=>rewrittenAddress(url,link)}));
          facts=redactOutcome(settled.facts);
          detail={outcome_detail:settled.outcome,phase_ms:settled.phase_ms};
        }else{
          facts=contextFacts??await settleOutcome(mark,reservation,{deadline:kind==="type"?performance.now()+actionTimeout():deadline,
            ...(reservation?.brief?{quietMs:0}:{})});
          detail={outcome_detail:"dispatched"};
        }
        if(facts.page_closed||detail.outcome_detail==="outcome_unverified"){
          // A link that leads to a file leaves the page where it was. The file, if one came, is what was asked for.
          becameDownload=!facts.page_closed&&!facts.document_changed&&!facts.address_rewritten&&facts.expected!==false;
          return unverified(facts,detail);
        }
        if(kind==="press"&&input.modifiers?.length||kind==="dblclick")facts.dispatched=true;
        if(!scope())return {status:"SURFACE_NOT_OBSERVED"};
        if(kind==="slide"){
          const actual=await stillCurrent()?await readSlider(element).catch(()=>null):null;
          facts.dispatched=slide.dispatched;
          facts.value_confirmed=actual&&actual.native===slider.native?
            slide.eventsConfirmed&&Math.abs(actual.now-input.value)<=slide.tolerance:"unknown";
          if(facts.value_confirmed!==true)return unverified(facts);
        }
        if(kind==="type"){
          const read=await documentCurrent()?await element.evaluate((node,{selector,expected})=>{
            if(!node.isConnected||node.closest(selector)||expected===null)return null;
            return {match:node.value===expected,length:Array.from(node.value).length};
          },{selector:credentialFields,expected:typed.expected}).catch(()=>null):null;
          facts.value_confirmed=read?.match??"unknown";
          progress.field_characters=read?.length??null;
          progress.field_state=!read?"unreadable":read.match?"same":read.length<Array.from(typed.expected).length?"shorter":"changed";
          if(!read?.match)return unverified(facts);
        }
        if(selection||kind==="choose"){
          const confirmed=selection?await readSelection().catch(()=>false):
            chosen.length===1&&await element.evaluate((node,label)=>node.isConnected&&node.selectedOptions.length===1&&
              node.selectedOptions[0].label===label,input.text).catch(()=>false);
          facts.selected_confirmed=confirmed;
          if(!confirmed)return unverified(facts);
        }
        if(kind==="scroll"&&(!await stillCurrent()||!await element.evaluate(node=>{
          const box=node.getBoundingClientRect();
          return box.width>0&&box.height>0&&box.left<innerWidth&&box.right>0&&box.top<innerHeight&&box.bottom>0;
        })))return unverified(facts);
        if(kind==="fill"){
          const filled=await element.evaluate(fieldContent,input.text).catch(()=>null);
          progress.field_characters=filled?.length??null;
          progress.field_state=filled?.match?"same":!filled?"unreadable":filled.length<progress.characters?"shorter":"changed";
          if(filled?.rich&&filled.match===false&&filled.shape)diagnostic({...filled.shape,kind:"fill_rich_mismatch"});
          // The value is confirmed against the element that was filled; a page that moved its own address meanwhile has not
          // replaced it. Anything that did replace the document or the element is still refused.
          if(!filled?.match||!await documentCurrent())return unverified({...input.expect&&facts,...(filled?
            {value_confirmed:false,field_kind:filled.rich?"rich_text":"form_field",field_state:filled.state}:{value_confirmed:"unknown"})});
        }
        if(kind==="check"&&await element.isChecked()!==input.checked)return unverified(facts);
        const outcome=(["click","dblclick","contextclick","press","hover"].includes(kind)||kind==="select"&&!selection)?"DISPATCHED":
          kind==="scroll"?"IN_VIEW":(["fill","type","slide"].includes(kind))?"VALUE_CONFIRMED":kind==="check"?"STATE_CONFIRMED":
          kind==="choose"?"OPTION_CONFIRMED":tab?"TAB_SELECTED":"SELECTED";
        const shownAfter=scope();
        if(!shownAfter)return {status:"SURFACE_NOT_OBSERVED"};
        const changed=facts.document_changed||facts.route_changed;
        if(!changed&&kind==="press"&&input.key==="a"&&input.modifiers?.length===1&&
           ["Control","Meta"].includes(input.modifiers[0]))
          selectAllTarget={revision:input.revision,ref:input.ref};
        // A field that is set a second time holds what it was given last.
        for(const field of [...(reservation?.unwatched??[])])if(await field.is(element)){
          reservation.unwatched.splice(reservation.unwatched.indexOf(field),1);
          void field.letGo();
        }
        if(reservation?.brief)reservation.unwatched.push(await heldField(element,input,typed));
        return {status:"OK",data:{...shown,...(changed?shownAfter:{}),
          outcome,...progress,...detail,...expectedDetail(facts),
          ...(facts.document_changed?{document_changed:true}:{}),outcome_facts:facts}};
      }catch(error){
        if(progress&&(progress.pending!==undefined||progress.delivered<progress.characters))return interrupted();
        const reason=["click","select","dblclick","contextclick","hover"].includes(kind)&&!dispatched&&dispatchAttempted?neverPressed(error):null;
        if(reason){
          if(scrolled)await askedOf(page,scrollBack(scrolled),1000);
          return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason,effect:"none"}};
        }
        if(link&&dispatchAttempted&&mark&&scope()&&page.url()!==mark.url&&sameAddress(page.url(),link)){
          return {status:"OK",data:{...shown,...scope(),outcome:"DISPATCHED",outcome_detail:"destination_reached",
            phase_ms:{dispatch:null,url_change:Date.now()-mark.startedAt,ready:null},outcome_facts:{dispatched:true,...unobservedExpectation(input.expect)}}};
        }
        return unverified(["type","slide"].includes(kind)?{value_confirmed:"unknown"}:{});
      }finally{void scrolled?.dispose?.().catch(()=>{});}
    },shown,reservation);
  }
  // An action that was refused before anything went to the page says so: the caller may correct it and try again without first
  // finding out whether the first try did something.
  async function saysNothingSent(perform){
    const before=callSends(),result=await perform();
    // The sign-in ended in the same moment: what the action did is nobody's to see now, and it may have been done.
    if(result.status==="AUTH_REQUIRED"&&(before===undefined?effectStarted:callSends()!==before))
      return {status:"AUTH_REQUIRED",data:{effect:"unknown",recovery:"Sign in and look at the page before the action is repeated."}};
    if(before===undefined||result.status==="OK"||callSends()!==before||result.data?.effect!==undefined||
       ![undefined,false].includes(result.data?.outcome_facts?.dispatched)||result.status==="AUTH_REQUIRED")return result;
    return {...result,data:{...result.data,effect:"none"}};
  }
  const actRef=(input,...rest)=>saysNothingSent(()=>performRef(picksOption(input),...rest));
  const actPoint=(...args)=>saysNothingSent(()=>performPoint(...args));
  const textCount=input=>["type","fill"].includes(input?.kind)&&typeof input.text==="string"?Array.from(input.text).length:0;
  const tooLong=characters=>({status:"INVALID_INPUT",data:{characters,delivered:0,most:refTypeMaxLength,effect:"none"}});
  async function performRef(input,reservation=null,binding=null){
    if(textCount(input)>refTypeMaxLength)return tooLong(textCount(input));
    if(!validProfileAction(input))return invalid();
    const actionTimeout=()=>budget(timeout,reservation);
    return run(async()=>{
    if(!location())return {status:"SURFACE_NOT_OBSERVED"};
    if(binding){
      // Runs after authorization and before anything is resolved, so a refusal here dispatches nothing.
      // A named container is only known to the target lookup, so it never binds from an observation.
      let bound=Object.hasOwn(binding.target,"within")?{status:"TARGET_NOT_FOUND",data:{reason:"no_observation"}}:bindTarget(binding);
      if(bound.status&&observationUndecided.has(bound.data?.reason)){
        const located=await measurePhase("dom_read",()=>semantics.locate(binding.target,scope));
        bound=located.status==="OK"?{revision:located.data.revision,ref:located.data.items[0].ref}:
          located.data?.candidates?{...located,data:{...located.data,candidates:located.data.candidates.map(summarize)}}:located;
      }
      if(bound.status)return bound;
      input={...input,revision:bound.revision,ref:bound.ref};
    }
    return semantics.resolve(input,scope,async({data,element,locator,frame,stillCurrent,documentCurrent,matchesLink,checkLink})=>{
      if(input.kind==="download"){
        // `download` fetches what an image or a link points to. What a menu or a button makes the page send is had by clicking it.
        if(downloadBrowserOriginal&&!["img","figure","link"].includes(data.role))
          return {status:"FILE_TRANSFER_UNAVAILABLE",data:{reason:"not_an_image_or_file_link",effect:"none",
            hint:"Use click on this control. A file the page then sends is kept and reported with the result."}};
        if(!downloadBrowserOriginal||!data.enabled||
           !await element.isEnabled())return {status:"FILE_TRANSFER_UNAVAILABLE"};
        const readSource=()=>element.evaluate((node,role)=>{
          if(role==="link")return node instanceof HTMLAnchorElement&&node.getAttribute("href")?
            {url:node.href}:null;
          const images=role==="figure"?node.querySelectorAll("img"):null;
          const image=node instanceof HTMLImageElement?node:images?.length===1?images[0]:null;
          return image&&(image.currentSrc||image.src)?{url:image.currentSrc||image.src}:null;
        },data.role);
        const kind=data.role==="link"?"link":"image";
        const source=await readSource().catch(()=>null);
        if(!source)return (checkLink?await checkLink():null)??{status:"FILE_TRANSFER_UNAVAILABLE"};
        if(kind==="link"&&!matchesLink(source.url))return staleReference("link_changed");
        const checked=originalDownloadTarget(source.url,kind,publicContext?new URL(frame.url()).origin:origin,new URL(frame.url()).origin);
        if(checked.status)return checked;
        const checkReference=checkLink??(async()=>await stillCurrent()?null:staleReference("download_source_changed"));
        const checkSource=async()=>{
          const before=await checkReference();
          if(before)return before;
          const latest=await readSource().catch(()=>null);
          if(latest?.url!==source.url)return staleReference("download_source_changed");
          return checkReference();
        };
        if(callEnded()||reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
        noteSend();
        return settleExpected(input.expect,reservation,()=>downloadBrowserOriginal(checked,frame,checkSource,data.surface,actionTimeout(),
          registeredSite||publicContext?nativeSignIn:async()=>null));
      }
      if(input.kind==="drag"){
        selectAllTarget=null;
        const source={data,element,locator,frame,stillCurrent};
        return semantics.resolve({revision:input.revision,ref:input.target_ref},scope,target=>
          navigationResult(()=>dragRef(source,target,actionTimeout,reservation,input.expect),reservation));
      }
      if(data.clickable&&!["click","hover","dblclick","contextclick"].includes(input.kind))return notForRole(data.role,true);
      if(input.kind==="upload"){
        if(!transfer||(input.drop?!locator:data.capture_only))return {status:"UPLOAD_TARGET_UNSUPPORTED"};
        if(!data.enabled)return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"disabled"}};
        noteSend();
        return leased(()=>settleExpected(input.expect,reservation,()=>
          transfer.attach(page,element,input.file_ids,stillCurrent,reservation?.expires,input.drop?locator:null)),data,reservation);
      }
      // What is only read and captured can still be brought into view.
      if((data.capture_only&&input.kind!=="scroll")||data.role==="file")return unsupportedAction();
      if(input.kind==="wait"){
        return settleExpected(input.expect,reservation,async()=>{
          try{await element.waitForElementState("stable",{timeout:actionTimeout()});}catch{return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"not_stable"}};}
          return await stillCurrent()?{status:"OK",data:{...data,outcome:"VISIBLE_STABLE"}}:staleReference();
        });
      }
      if(input.kind==="open"&&data.role==="link"&&await element.evaluate(node=>node.hasAttribute("download")))
        return navigationResult(()=>genericAct({...input,kind:"click"},data,element,stillCurrent,actionTimeout,reservation),reservation);
      if(input.kind==="open"){
        if(data.role!=="link"||frame!==page.mainFrame())return unsupportedAction();
        if(!data.enabled||!await element.isEnabled())return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"disabled"}};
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
            if(!matchesLink(link.resolved))return staleReference("link_changed");
            if(!await stillCurrent())return staleReference();
            if(callEnded()||reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
            return navigationResult(async()=>{
              const result=await leased(async()=>{
                try{
                  const mark=await beginOutcome(input.expect);
                  if(input.expect&&!await stillCurrent())return staleReference();
                  if(input.expect&&reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
                  startOutcomeDispatch(mark);
                  const timeoutMs=actionTimeout(),deadline=performance.now()+timeoutMs;
                  const response=await page.goto(destination.href,whileCallLives({waitUntil:"commit",timeout:timeoutMs}));
                  const facts=await settleOutcome(mark,reservation,{deadline});
                  if(response!==null)return {status:"OUTCOME_UNVERIFIED"};
                  return {status:"OK",data:{...expectedDetail(facts),outcome_facts:facts}};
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
        if(link){
          // Follow the observed in-scope link target as an explicit navigation inside an effect lease.
          let destination;
          try{destination=new URL(link.resolved);}catch{return unsupportedAction();}
          if(!siteMatcher.contains(destination)||(!publicContext&&destination.hash))return unsupportedAction();
          if(!matchesLink(link.resolved))return staleReference("link_changed");
          if(!await stillCurrent())return staleReference();
          if(callEnded()||reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
          const linkTarget={surface:"page",url:destination.href};
          return navigationResult(()=>leased(async()=>{
            const result=await followTarget(linkTarget,destination.href,reservation,!publicContext,input.expect);
            return result.status==="OK"?{...result,data:{...result.data,outcome:"OPENED"}}:result;
          },{surface:data.surface},reservation,true),reservation,{document:true});
        }
        return unsupportedAction();
      }
      // HTML itself says when an activation leads to another browsing context: a link or form whose target is not the page
      // itself. Such an action may open a tab that is not reported until its first document commits, so the call waits a
      // bounded time for it. Nothing else waits.
      if(["click","dblclick"].includes(input.kind))
        expectNewPage=await element.evaluate(node=>{
          const target=node.closest("a[target],area[target],form[target]")?.getAttribute("target")?.trim().toLowerCase();
          return !!target&&!["_self","_parent","_top"].includes(target);
        }).catch(()=>false);
      return navigationResult(()=>genericAct(input,data,element,stillCurrent,actionTimeout,reservation,frame,documentCurrent),reservation);
    },reservation?.revision===input.revision?tracker?.begin:null);
    },reservation,!["download","drag","slide"].includes(input.kind));
  }
  function actTarget(input,reservation=null,observations={results:[],complete:new WeakSet()}){
    input=picksOption(input);
    if(!validBoundAction(input))return invalid();
    const {target,...rest}=input;
    return actRef({...rest,revision:boundPlaceholder,ref:boundPlaceholder},reservation,{target,...observations});
  }
  // Runs a check of the page. One that is still computing is waited for until the given moment, and is not checked before: the
  // check could only run into it.
  async function whenFree(check,until){
    const left=()=>Math.max(0,until-performance.now());
    for(let first=true;;first=false){
      const owed=pageBusy(page);
      if(owed)heldUp=true;
      if(owed&&!await pageFree(page,left()))return pageBusy(page)??owed;
      const denial=await check(left());
      if(denial?.data?.reason!=="page_busy"||!first&&left()===0)return denial;
    }
  }
  function ready(input,reservation=null){
    if(!validReady(input,isTarget))return invalid();
    const asked=performance.now();
    return run(()=>measurePhase("ready_wait",async()=>{
      if(!targetIsCurrent(input.target,true))return {status:"SURFACE_NOT_OBSERVED",data:{reason:"target_mismatch"}};
      baselineMainDocument(page);
      const addressed=input.target.path!==undefined||input.target.url!==undefined;
      const startingOrigin=new URL(page.url()).origin;
      const atPath=()=>input.frame?.reduce((parent,index)=>parent?.childFrames()[index],page.mainFrame?.());
      const witnessFrame=atPath();
      const approved=frame=>{
        if(!frame||frame!==witnessFrame||frame.isDetached())return false;
        while(frame&&["about:blank","about:srcdoc"].includes(frame.url()))frame=frame.parentFrame();
        try{
          const url=new URL(frame.url());
          return publicContext?url.origin===startingOrigin:siteMatcher.contains(url);
        }catch{return false;}
      };
      let navigation=0,leftTarget=false;
      // Inside a batch the next step observes whatever document is there, so a page that replaces its own document at the same
      // origin (an application shell that reloads itself) is still the page this step was asked to wait for. Alone, the call
      // reports the replacement and leaves the caller to look again.
      const followsReplacement=addressed||reservation!==null;
      const recordNavigation=()=>{
        navigation++;
        if(!followsReplacement||new URL(page.url()).origin!==startingOrigin||!targetIsCurrent(input.target,true))leftTarget=true;
      };
      const documentChanged=frame=>{
        if(frame!==page.mainFrame?.()||!addressed&&restatedMainDocument(page,frame))return;
        recordNavigation();
      };
      page.on?.("framenavigated",documentChanged);
      let trackCause;

      try{
        const mark=await tracker?.begin();
        // A page whose own code holds its main thread is waited for here, for as long as the caller asked and no longer: this is
        // the call to wait with. A page that is already known to be busy is not scanned first, the scan could only run into it.
        const patience=heldUp?asked+input.wait_ms:performance.now()+budget(input.wait_ms,reservation);
        const denial=await whenFree(async waitMs=>(await protectedBrowserView(page,{waitMs})).denial,patience);
        if(denial)return denial;
        const requested=input.level??(input.semantic_witness?"task_semantic":"app_data");
        const protectedText=credentialFields+",input,textarea,[contenteditable],[role=textbox],[data-secret]";
        // The text is found first and only what was found is asked whether it lies in or around a protected field. Asked of the
        // whole document in the same selector, a nested grid took longer than the wait.
        // What is asked for is looked for in the page itself or, where the application lives in a frame, in the frame that is named.
        // That frame has to be one whose content may be read, and is looked up anew each time: a frame that got another document
        // is judged by what it shows then. Other frames, busy or not, are none of this call's business.
        const place=async()=>{
          if(!input.frame)return page;
          const {entries,denial}=await protectedBrowserView(page,{waitMs:Math.max(250,Math.min(1000,until-performance.now()))});
          const found=denial?null:entries?.find(entry=>JSON.stringify(entry.path)===JSON.stringify(input.frame));
          return found&&!found.count&&approved(found.frame)?found.frame:null;
        };
        const semanticShown=where=>where.getByText(input.semantic_witness,{exact:true}).filter({visible:true}).evaluateAll((nodes,selector)=>{
          const holds=root=>!!root.querySelector(selector)||[...root.querySelectorAll("*")].some(node=>node.shadowRoot&&holds(node.shadowRoot));
          const inside=node=>{for(let at=node;at;at=at.parentElement??at.getRootNode().host)if(at.matches(selector))return true;return false;};
          return nodes.filter(node=>!inside(node)&&!holds(node)&&!(node.shadowRoot&&holds(node.shadowRoot))).length;
        },protectedText);
        const busyRegions=where=>where.locator('[aria-busy="true"]:visible').evaluateAll((nodes,selector)=>
          nodes.filter(node=>!node.closest?.(selector)).slice(0,8).map(node=>({
            role:(node.getAttribute("role")||node.localName==="section"&&node.hasAttribute("aria-label")&&"region"||node.localName).slice(0,40),
            name:(node.getAttribute("aria-label")??"").replace(/[\x00-\x1f\x7f-\x9f]/gu," ").trim().slice(0,120)
          })),credentialFields);
        // The time the page was busy counts; a page that has just become free still gets a moment to show what was asked for.
        const started=performance.now(),until=heldUp?Math.max(patience,started+Math.min(1000,budget(input.wait_ms,reservation))):
          started+budget(input.wait_ms,reservation);
        const changed={status:"SURFACE_NOT_OBSERVED",data:{reason:"document_changed"}};
        let results,regions,witnessesReady,reached,rendering,appData,pending,hitCeiling=false,ceilingActivity,seen=null;
        trackCause=trackSettleCause();
        for(;;){
          if(page.isClosed?.())return pageClosed();
          const sampledNavigation=navigation;
          try{
            const budgetLeft=Math.max(0,until-performance.now());
            let signals=await tracker?.readiness({since:-Infinity,frames:budgetLeft>0&&requested!=="document",
              maxMs:budgetLeft>0?budgetLeft:undefined});
            // A sample that the end of the wait cut short says nothing about the document. The one before it still does.
            if(signals?.activity)seen={signals,navigation};
            else if(seen?.navigation===navigation&&performance.now()>=until)signals={...seen.signals,navigation:signals.navigation};
            if(page.isClosed?.())return pageClosed();
            if(leftTarget)return changed;
            const surface=signals?.surface;
            const documentReady=(!tracker||!signals.navigation&&
              (signals.activity?.domLoaded??signals.activity?.loading===false));
            const where=await place();
            const version=input.frame&&where?frameVersion(page,where):null;
            const sampled=where===null?[input.witnesses.map(()=>({absent:true,available:false,ready:false})),[],false]:
              await askedOf(page,Promise.all([witnessMeasure(input.witnesses,where)(),busyRegions(where),
                input.frame?where.evaluate(()=>document.readyState!=="loading").catch(()=>false):true]),Math.max(250,until-performance.now()));
            if(sampled===null)return pageBusy(page)??pageUnresponsive();
            let frameLoaded;
            [results,regions,frameLoaded]=sampled;
            witnessesReady=frameLoaded&&!regions.length&&results.every(result=>result.ready)&&(!input.semantic_witness||await semanticShown(where)===1);
            // A hand-back or other untracked page has no dispatch evidence. Keep observing it
            // for the original quiet period, including mutation bursts with gaps between frames.
            const quietMs=tracker?(surface?.framesAvailable===false?Math.max(400,input.quiet_ms??0):
              input.quiet_ms??(signals.confirmedEffect?0:400)):0;
            // Time this tracker already observed counts only for the document it watched settle, or end on the caller's
            // expected result while no request of any origin has started since, with no mutation since and frames to
            // sample. Explicit quiet_ms always waits within this call.
            const priorQuiet=input.quiet_ms===undefined&&surface?.framesAvailable!==false&&
              (signals?.settledQuiet||signals?.expectedQuiet&&signals.quietFor>=quietMs);
            const observationAge=priorQuiet?Infinity:performance.now()-started;
            const quietLeft=Math.max(0,quietMs-Math.min(signals?.activity?.idle??0,
              signals?.readinessQuietFor??0,observationAge));
            const stable=!tracker||signals.stable&&quietLeft===0&&await tracker.stillCurrent(signals);
            rendering=documentReady&&stable&&!surface?.images&&!surface?.fonts&&signals?.activity?.loading!==true;
            appData=rendering&&!regions.length&&!surface?.indicator&&!signals?.requests&&!signals?.navigation;
            reached=appData&&witnessesReady?"task_semantic":appData?"app_data":rendering?"rendering":documentReady?"document":null;
            pending=[
              ...(!documentReady||signals?.navigation?["document"]:[]),...(!stable?["layout"]:[]),
              ...(surface?.fonts?["fonts"]:[]),...(surface?.images?["images"]:[]),
              ...(signals?.requests?["app_requests"]:[]),...(regions.length||surface?.indicator?["loading_indicators"]:[]),
              ...(quietLeft>0?["quiet_window"]:[]),
              ...(!witnessesReady?["semantic_witness"]:[])
            ];
            const remaining=until-performance.now();
            // The time ran out just after a sample that was cut short: the next round goes by the one before it.
            if(remaining<=0&&tracker&&!signals.activity&&seen?.navigation===navigation)continue;
            const met=readinessLevels.indexOf(reached)>=readinessLevels.indexOf(requested);
            const needsWitness=input.level===undefined||requested==="task_semantic";
            if(leftTarget)return changed;
            if(sampledNavigation!==navigation||met&&(!needsWitness||witnessesReady)||remaining<=0){
              const final=await protectedBrowserView(page,{waitMs:Math.max(0,until-performance.now())});
              if(final.denial)return final.denial;
              if(input.frame&&where){
                if(atPath()!==where||!approved(where))return changed;
                if(frameVersion(page,where)!==version){
                  if(performance.now()>=until)return changed;
                  continue;
                }
              }
              if(leftTarget||navigation&&!targetIsCurrent(input.target,true)||
                 !followsReplacement&&mark?.origin!=null&&signals?.activity&&signals.activity.origin!==mark.origin)return changed;
              if(!targetIsCurrent(input.target,true))return {status:"SURFACE_NOT_OBSERVED",data:{reason:"target_mismatch"}};
              // A replacement at the same requested address needs its own readiness and witness sample.
              if(sampledNavigation===navigation){
                hitCeiling=remaining<=0&&!(met&&(!needsWitness||witnessesReady));
                ceilingActivity=signals?.activity;
                break;
              }
              trackCause("settle_content");
              if(performance.now()>=until){
                // A step of a batch that ran out of time while the page it was asked to wait for kept replacing its document has
                // not seen the page go elsewhere: it answers "not ready yet" like any other wait that ended, so the caller waits again.
                if(reservation===null)return changed;
                hitCeiling=true;ceilingActivity=signals?.activity;
                break;
              }
              continue;
            }
            const needsRendering=requested!=="document";
            const needsAppData=needsRendering&&requested!=="rendering";
            const requestQuiet=needsRendering&&quietLeft>0&&signals?.readinessQuietFor<quietMs;
            const contentPending=!documentReady||needsRendering&&
              (!signals?.stable&&tracker||surface?.images||surface?.fonts||signals?.activity?.loading||
               quietLeft===0&&!stable)||needsAppData&&(regions.length||surface?.indicator)||needsWitness&&regions.length;
            trackCause(needsAppData&&signals?.requests?"settle_requests":requestQuiet?"settle_request_quiet":
              contentPending?"settle_content":needsRendering&&quietLeft>0?"settle_quiet":"settle_witness");
            if(surface?.framesAvailable===false)await tracker.waitForProbe(signals.revision,remaining);
            else if(tracker&&!surface)await tracker.waitForChange(signals.revision,remaining);
            else if(!tracker)await new Promise(resolve=>setTimeout(resolve,remaining));
          }catch(error){
            if(page.isClosed?.())return pageClosed();
            if(!isDocumentReplacementError(error))throw error;
            // A child can replace its document while a witness is being counted. Sample it afresh.
            if(input.frame&&witnessFrame&&atPath()===witnessFrame&&approved(witnessFrame)&&
               !leftTarget&&performance.now()<until)continue;
            // The context can disappear before Playwright reports the main frame navigation.
            recordNavigation();
            trackCause("settle_content");
            if(leftTarget||reservation===null&&performance.now()>=until)return changed;
            if(performance.now()>=until){
              // Out of time in the middle of a replacement: nothing was measured for the new document, so nothing is confirmed.
              results=input.witnesses.map(()=>({absent:true,available:false,ready:false}));
              regions=[];witnessesReady=false;reached=null;pending=["document"];hitCeiling=true;ceilingActivity=undefined;
              break;
            }
          }
        }
        trackCause();
        if(page.isClosed?.())return pageClosed();
        const confirmed=results.filter(result=>result.ready).length;
        const met=readinessLevels.indexOf(reached)>=readinessLevels.indexOf(requested);
        const needsWitness=input.level===undefined||requested==="task_semantic";
        const state=met&&(!needsWitness||witnessesReady)?"READY":witnessesReady?"STILL_LOADING":"PARTIAL";
        const busyWitness=regions.length||results.some(result=>result.available&&!result.ready);
        const reason=busyWitness?"busy_region":!witnessesReady?"witness_not_unique_or_missing":"quiet_window_missing";
        const data={...scope(),state,reached_level:reached,pending,witnesses_confirmed:confirmed,witnesses_required:results.length,
          busy_regions:regions,...(state==="READY"?{}:{reason}),elapsed_ms:Math.ceil(performance.now()-started),
          witnesses_matched:input.witnesses.filter((_,index)=>results[index].available)};
        if(hitCeiling)tracker?.recordCeilingPending(until-started,ceilingActivity);
        if(state!=="READY"){
          // A request that takes long is waited for. The caller hears how many there are and since when, and can judge.
          const long=pending.includes("app_requests")?tracker?.longRunning():null;
          if(long)data.long_requests=long;
          const blocked=blockedRequests();
          const failures=requestFailures();
          // Readiness keeps failures from background requests that finished after the previous operation.
          const diagnostic_scope="since_previous_operation";
          const diagnostic=failures.length?{request_failures:failures.slice(-8),diagnostic_scope}:{};
          if(blocked.length)return {status:"EFFECT_BLOCKED",data:{...data,...diagnostic,diagnostic_scope,denial:denialSummary(blocked),blocked}};
          if(failures.length)return {status:"OK",data:{...data,...diagnostic}};

        }
        return {status:"OK",data};
      }finally{
        trackCause?.();
        page.off?.("framenavigated",documentChanged);
      }
    }),reservation,false,false,false,false,input.wait_ms);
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
  function captureSurface(reservation,render){
    return run(async()=>{
      const shown=scope(),surface=shown?.surface;
      if(!surface)return {status:"SURFACE_NOT_OBSERVED"};
      if(!artifacts||captureAllowed(surface)!==true)return {status:"FORBIDDEN"};
      let navigated=false;
      const navigation=()=>{navigated=true;};
      const frameEvents=["framenavigated","frameattached","framedetached"];
      const stillCurrent=async()=>!navigated&&captureAllowed(surface)===true&&JSON.stringify(scope())===JSON.stringify(shown);
      // A page that went on to another view while it was looked at is not a page that may not be shown. Only one that left
      // what is allowed is refused; the other can be captured once it has settled.
      const changed=()=>{
        const now=scope()?.surface;
        return now&&captureAllowed(surface)===true&&captureAllowed(now)===true?
          {status:"STILL_LOADING",data:{reason:"document_changed"}}:{status:"FORBIDDEN"};
      };
      for(const event of frameEvents)page.on?.(event,navigation);
      try{
        if(!await stillCurrent())return changed();
        const source=await pageSource();
        const output=await measurePhase("capture_encode",()=>render({locator:undefined,dpr:deviceScaleFactor,
          timeout:budget(timeout,reservation),stillCurrent}));
        return await stillCurrent()?{...output,shown,source}:changed();
      }finally{for(const event of frameEvents)page.off?.(event,navigation);}
    },reservation,false,false,false,true);
  }
  async function capture(input,reservation=null){
    if(!validBrowserCapture(input))return invalid();
    const generation=clientGeneration;
    const output=await captureSurface(reservation,options=>{
      if(!Object.hasOwn(input,"ref"))return renderOriginalPng(page,input,options);
      return semantics.resolve(input,scope,async({data,element,frame,stillCurrent})=>{
        if(data.clickable)return unsupportedAction();
        const sameTarget=async()=>await options.stillCurrent()&&await stillCurrent();
        if(frame!==page.mainFrame())return {status:"FORBIDDEN"};
        const captured=await renderOriginalPng(page,input,{...options,element,stillCurrent:sameTarget});
        return await sameTarget()?captured:staleReference();
      },reservation?.revision===input.revision?tracker?.begin:null);
    });
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    if(output.status!=="OK")return {status:output.status,...(output.data?{data:output.data}:{}),...(publicContext&&output.reason?{reason:output.reason}:{})};
    const {surface}=output.shown;
    const expected=size=>size&&{width:size.width*output.dpr,height:size.height*output.dpr};
    // A page that only shows a window of its content says how the rest is reached.
    const inner=input.kind==="full_page"&&!output.captures?await page.evaluate(innerScroll,credentialFields).catch(()=>null):null;
    const further={...(output.plan?{plan:output.plan,...(output.plan.next===null?{}:{next_step:`the same call with from_tile ${output.plan.next} gives the next tiles`})}:{}),
      ...(inner?{scrolls_inside:true,next_step:"this page scrolls inside a part of itself: take that part with kind element, its ref from scroll_containers (browser_observe overview) and whole: true"}:{})};
    const kept=await measurePhase("artifact_store",()=>output.captures?
      artifacts.storeCaptures(output.captures.map(capture=>({...capture,expected:expected(capture.expected)})),
        surface,output.render,output.source,browserSettings):
      artifacts.store(output.bytes,surface,output.expectedPixels??expected(output.expected),output.render,output.tile,output.source,browserSettings));
    return kept.status==="OK"&&Object.keys(further).length?{...kept,data:{...kept.data,...further}}:kept;
  }
  async function smallerPicture(scale,{width,height},limit){
    const session=await page.context().newCDPSession(page);
    let timer;
    try{
      const at=await page.evaluate(()=>({x:window.scrollX,y:window.scrollY}));
      const {data}=await Promise.race([session.send("Page.captureScreenshot",{format:"jpeg",quality:65,fromSurface:true,captureBeyondViewport:false,clip:{...at,width,height,scale}}),
        new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),limit);})]);
      return Buffer.from(data,"base64");
    }finally{clearTimeout(timer);await session.detach().catch(()=>{});}
  }
  async function preview(input){
    if(!exact(input,[]))return invalid();
    const generation=clientGeneration;
    const output=await captureSurface(null,async({timeout:limit})=>{
      const size=page.viewportSize();
      if(!size)return {status:"PREVIEW_TOO_LARGE"};
      // A larger page is shown smaller, and the answer says by how much: a place in the picture is that place on the page times `picture_to_page`.
      const scale=Math.min(1,1280/size.width,720/size.height);
      const image=scale===1?await page.screenshot({type:"jpeg",quality:65,scale:"css",animations:"disabled",timeout:limit}):await smallerPicture(scale,size,limit);
      if(image.length>512*1024)return {status:"PREVIEW_TOO_LARGE"};
      return {status:"OK",image,size:{...size,...(scale===1?{}:{picture_width:Math.round(size.width*scale),picture_height:Math.round(size.height*scale),
        picture_to_page:Math.round(1e4/scale)/1e4})}};
    });
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    return output.status==="OK"?{status:"OK",image:output.image,data:{...output.shown,...output.size,...browserSettings}}:{status:output.status,...(output.data?{data:output.data}:{}),...(publicContext&&output.reason?{reason:output.reason}:{})};
  }
  // Whether what an observation returned can still change because the page is still loading. This is separate from
  // pagination: `complete` says every part of the content was returned, `render.state` says the page had settled when it
  // was read. A page that finished loading with nothing to show is READY and empty; the same read of a page that is still
  // loading is LOADING, so an empty result is never mistaken for the final content.
  // What READY rests on. Application content readiness cannot be proven by anything generic, so READY is the absence of
  // every loading signal below and says so (`certainty`); a page that draws its content late after all of them are quiet is
  // outside what can be known without a witness (`browser_ready` with witnesses).
  // Visible, unfinished progress indicators in a frame: an element with the progressbar role (not at its maximum) or a
  // native indeterminate <progress>. Read in the page, so only what a person would see counts.
  const progressInFrame=()=>{
    const visible=element=>{
      const box=element.getBoundingClientRect();
      if(box.width<1||box.height<1)return false;
      const style=getComputedStyle(element);
      return style.visibility!=="hidden"&&style.display!=="none"&&Number(style.opacity)!==0;
    };
    const finished=element=>{
      const now=element.getAttribute("aria-valuenow");
      if(now===null)return false;
      const max=element.getAttribute("aria-valuemax");
      return Number(now)>=Number(max===null?100:max);
    };
    return [...document.querySelectorAll('[role="progressbar"],progress:not([value])')]
      .some(element=>visible(element)&&!finished(element));
  };
  async function renderState(){
    const signals=tracker?await tracker.loadingSignals():[];
    try{if(await page.locator('[aria-busy="true"]:visible').count()>0)signals.push("busy_region");}catch{}
    try{if(tracker?.mainNavigation?.())signals.push("navigation_pending");}catch{}
    const frames=(()=>{try{return page.frames?.()??[];}catch{return [];}})();
    // Reads are bounded: a frame that cannot answer quickly is itself a sign that it is busy.
    const bounded=(frame,read)=>Promise.race([frame.evaluate(read),new Promise(resolve=>setTimeout(resolve,400,"timeout"))]).catch(()=>null);
    try{if(await bounded(page.mainFrame?.()??page,progressInFrame)===true)signals.push("progress_indicator");}catch{}
    try{
      const children=frames.filter(frame=>frame!==page.mainFrame?.()&&frame.url()!=="about:blank"&&!frame.isDetached?.()).slice(0,8);
      const states=await Promise.all(children.map(frame=>bounded(frame,()=>document.readyState)));
      if(states.some(state=>state==="loading"||state==="timeout"))signals.push("frame_loading");
    }catch{}
    const unique=[...new Set(signals)];
    return unique.length?{state:"LOADING",signals:unique,basis:renderBasis}:{state:"READY",basis:renderBasis,certainty:"no_loading_signal"};
  }
  async function observe(input,reservation=null){
    if(!validateObserve(input))return invalid();
    if(input.view==="text"){
      let current;
      const result=await run(async()=>{
        if(!location())return {status:"SURFACE_NOT_OBSERVED"};
        current=semantics.textDocumentGuard(scope);
        return measurePhase("dom_read",()=>semantics.observe(input,scope,tracker?.begin));
      },reservation,false,false,false,true);
      return result.status==="OK"&&!current?.()?staleReference("observation_changed"):result;
    }
    return run(async()=>{
      if(!location())return {status:"SURFACE_NOT_OBSERVED"};
      const began=performance.now();
      try{
        const phase_ms={};
        const read=async()=>{const from=performance.now(),answer=await measurePhase("dom_read",()=>semantics.observe(input,scope,tracker?.begin));phase_ms.read=(phase_ms.read??0)+Math.round(performance.now()-from);return answer;};
        const answered=input.view!=="rows"||Object.hasOwn(input,"row_cursor")||!tracker?.actionAnswered?true:
          await tracker.actionAnswered(Math.max(0,Math.min(3000,callTimeLeft()-2500,reservation?reservation.expires-began-1500:Infinity)),callEnded);
        if(!location())return {status:"SURFACE_NOT_OBSERVED"};
        let result=await read();
        // A page that changed while it was read is read again: nobody's reference is stale when nobody gave one. A page that goes on
        // changing is told as that.
        if(!["since","cursor","row_cursor","revision","ref"].some(key=>Object.hasOwn(input,key))){
          const until=began+Math.min(4000,callTimeLeft()-1500,reservation?reservation.expires-began-500:Infinity);
          for(let pause=120;result.status==="STALE_REFERENCE"&&!callEnded()&&performance.now()+pause<until;pause=Math.min(600,pause*2)){
            await new Promise(resolve=>setTimeout(resolve,pause));
            if(!location())return {status:"SURFACE_NOT_OBSERVED"};
            result=await read();
          }
          if(result.status==="STALE_REFERENCE")result={status:"STILL_LOADING",data:{reason:"page_changing",waited_ms:Math.round(performance.now()-began),next_step:"wait with browser_ready, then observe again"}};
        }
        if(callEnded())return {status:"DEADLINE_REACHED"};
        // No table yet, or an empty one, says nothing while the page is still being filled, and no table does while the page still asks
        // for what an action just brought.
        if(input.view==="rows"&&(!answered||result.status==="NOT_FOUND"||result.data?.reason==="table_not_found"||result.status==="OK"&&result.data?.rows?.length===0)){
          const render=await measurePhase("dom_read",renderState);
          if(!answered&&result.status==="OK"||render.state==="LOADING"){
            if(result.status!=="OK")return {status:"STILL_LOADING",data:{reason:"page_loading",tables:result.tables??result.data?.tables??0,rows_final:false,render,
              next_step:"wait with browser_ready for a word of the table, then read the rows again"}};
            result={...result,data:{...result.data,...stillFilling(result.data),rows_final:false,next_step:"wait with browser_ready for a word of the table, then read the rows again"}};
          }
        }
        if(result.status==="OK"&&result.data&&["rows","overview","content","region","target"].includes(input.view))result={...result,data:{...result.data,...(phase_ms.read>=100?{phase_ms}:{})}};
        if(result.status!=="OK"||!result.data||typeof result.data!=="object")return result;
        // Paged projections measure the actual render metadata before selecting
        // items; do not append another field after the byte budget is applied.
        if(Object.hasOwn(result.data,"render"))return result;
        const render=await measurePhase("dom_read",renderState);
        return measurePhase("observe_build",()=>({...result,data:{...result.data,render}}));
      }catch(error){
        if(page.isClosed?.())return {status:"BROWSER_UNAVAILABLE"};
        // One element that did not answer in its time is a page that is busy, and no page that cannot be read: asked again it
        // answers. Told as a failed projection it looked like a defect of the page.
        const late=error?.name==="TimeoutError"||error?.message==="timeout";
        const reason=late?"page_busy":"projection_failed";
        recordBrowserDiagnostic(page,{reason});
        return late?{status:"STILL_LOADING",data:{reason,busy_ms:Math.round(performance.now()-began)}}:{status:"OBSERVATION_FAILED",data:{reason}};
      }
    },reservation,false,false,input.view==="overview",true);
  }
  function navigate(parameters,reservation=null){
    const path=validNavigate(parameters);
    if(!path)return refusedNavigation(parameters);
    const {expect,...target}=addressed(parameters);
    return run(()=>navigationResult(()=>leased(()=>followTarget(target,path,reservation,false,expect),
      {surface:target.surface},reservation,true),reservation,{document:true}),reservation,true,publicContext||reservation===null);
  }
  async function followTarget(parameters,path,reservation,exactAddress=false,expect){
    const navigationMark=fileMark;
    try{
      const destination=publicContext?publicWebUrl(path):new URL(path,origin);
      if(!destination||!siteMatcher.contains(destination))return {status:"INVALID_INPUT"};
      const registered=publicContext&&(checkRegisteredOrigin?
        await checkRegisteredOrigin(destination.origin):registeredOrigin(destination.origin));
      if(checkRegisteredOrigin&&registered===false)return {status:"FORBIDDEN",reason:"destination_not_permitted"};
      if(registered)return {status:"AUTH_REQUIRED",registered_site_id:registered,registered_url:destination.href};
      const start=expect?performance.now():null;
      const mark=await beginOutcome(expect);
      const deadline=(start??performance.now())+budget(15000,reservation);
      if(expect&&(performance.now()>=deadline||reservation&&performance.now()>=reservation.expires))return {status:"DEADLINE_REACHED"};
      startOutcomeDispatch(mark);
      const response=await measurePhase("document_wait",()=>page.goto(destination.href,whileCallLives({waitUntil:"domcontentloaded",
        timeout:expect?Math.max(1,Math.min(budget(15000,reservation),Math.ceil(deadline-performance.now()))):budget(15000,reservation)})));
      tracker?.dispatched(mark);
      const failureFacts=publicContext&&response?{data:publicResponseFacts(response.status())}:{};
      if(publicContext){
        await settleDenials();
        const denied=publicNavigation();
        if(denied)return {...denied,...failureFacts};
        const landed=publicWebUrl(page.url()),site=landed&&(checkRegisteredOrigin?
          await checkRegisteredOrigin(landed.origin):registeredOrigin(landed.origin));
        if(landed&&checkRegisteredOrigin&&site===false)return {status:"FORBIDDEN",reason:"destination_not_permitted",...failureFacts};
        if(site)return {status:"AUTH_REQUIRED",registered_site_id:site,...failureFacts};
        if(response?.status()===401)return {status:"AUTH_REQUIRED",reason:"site_registration_required",...failureFacts};
        if(response&&!response.ok())return {status:response.status()===403?"FORBIDDEN":"UPSTREAM_ERROR",
          ...failureFacts};
        if(!landed||response&&response.url().split("#")[0]!==landed.href.split("#")[0])
          return {status:"SURFACE_NOT_OBSERVED",...failureFacts};
      }
      const matchDestination=url=>{
        if(exactAddress)return url===destination.href;
        return reachedAddress(url,destination.href);
      };
      const settled=tracker?await measurePhase("page_settle",()=>tracker.settleDestination(mark,{
        matches:matchDestination,rewritten:url=>!exactAddress&&rewrittenAddress(url,destination.href),waitForReady:true,
        dispatchMs:Date.now()-mark.startedAt,
        maxMs:outcomeBudget(budget(3000,reservation),reservation,deadline,expect?.wait_ms)
      })):null;
      const outcomeFacts=settled?{outcome_facts:redactOutcome(settled.facts),
        outcome_detail:response&&response.status()>=400?"failed":settled.outcome,phase_ms:settled.phase_ms}:{};
      if(response&&!response.ok()&&scope()&&response.url()===page.url()){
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
      const followed=!publicContext&&!exactAddress&&(pageTarget(parameters)||!!absoluteTarget(parameters))&&response?.ok()===true&&!!scope();
      if(response?.ok()!==true&&!fragmentNavigation||!(publicContext?scope():followed||targetIsCurrent(parameters))||(exactAddress&&page.url()!==destination.href))
        return {status:"SURFACE_NOT_OBSERVED",...(settled?{data:{...failureFacts.data,...outcomeFacts}}:failureFacts)};
      const redirected=followed&&!sameAddress(page.url(),destination.href);
      return {status:"OK",data:{...scope(),...outcomeFacts,...(redirected?{redirected:true,url_after:reportedUrl(page.url())}:{}),...(publicContext&&response?{http_status:response.status()}:{})}};
    }catch(error){
      // The browser reports a download on a different channel than the failed navigation, so the announcement can
      // still be on its way: wait for it, so that the download is settled with the call that started it.
      if(navigationMark!==undefined&&/Download is starting/u.test(String(error?.message))){
        becameDownload=true;
        if(!await transfer.arrival(navigationMark,budget(3000,reservation)))transfer.expect(navigationMark,page);
      }
      if(publicContext){
        const nativeError=/net::(ERR_CERT[A-Z_0-9]+|ERR_SSL_[A-Z_0-9]+|ERR_UNSAFE_PORT)\b/u.exec(String(error?.message));
        if(nativeError)return {status:"UPSTREAM_ERROR",reason:nativeError[1]};
      }
      return {status:"UPSTREAM_ERROR"};
    }
  }
  function scroll(input,reservation=null){
    if(!validScroll(input))return invalid();
    const {pixels,x=0,y=pixels??0,edge:to=null,ref,revision}=input;
    return run(async()=>{
      const surface=location();
      if(!surface)return {status:"SURFACE_NOT_OBSERVED"};
      ensureCallLives();effectStarted=true;
      const result=await semantics.scroll({x,y,to,...(ref===undefined?{}:{ref,revision})},scope);
      if(result.status!=="OK")return result;
      const {canvas,...data}=result.data;
      // A map or a drawing scrolls by itself and has no place that can be read: the wheel is turned over it, and the answer says that much.
      if(["not_scrollable","everything_is_in_view"].includes(data.reason)&&canvas&&ref===undefined&&!to){
        await page.mouse.wheel(x,y);
        return {status:"OUTCOME_UNVERIFIED",data:{surface,moved:"unknown",reason:"wheel_over_a_drawing",effect:"unknown",next_step:"look with browser_preview"}};
      }
      if(location()!==surface)return {status:"SURFACE_NOT_OBSERVED"};
      if(!data.moved&&!["at_end","at_start","everything_is_in_view"].includes(data.reason))return {status:"ELEMENT_NOT_ACTIONABLE",data:{surface,effect:"none",...data,
        ...(ref===undefined?{next_step:"browser_observe view overview lists scroll_containers with a ref each"}:{})}};
      return {status:"OK",data:{surface,...data}};
    },reservation,false,false,false,true);
  }
  const batchOperations=Object.freeze({navigate,ready,act_ref:actRef,act_point:actPoint,act_target:actTarget,observe,capture,scroll});
  // Does what the call says and then looks, so that the answer to an action is also the start of the next one. The look is a call of
  // its own in every respect but the way: the same checks run before anything is shown, and what it says is not mixed with what the
  // action says. It is taken after an action that failed as well, because that is when the caller has to look.
  const followed=perform=>async input=>{
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||!Object.hasOwn(input,"then_observe"))return perform(input);
    const {then_observe:then,...args}=input;
    if(["preview","changes"].includes(then?.view))
      return {status:"INVALID_INPUT",data:{effect:"none",field:"then_observe.view",reason:"this_is_a_page",allowed:Object.keys(thenFields)}};
    if(!validThen(then))return invalid();
    const until=perform===batch?performance.now()+batchDeadlineMs:Infinity;
    const result=await perform(args,until);
    if(takingControl()||result.data?.stop_reason==="AUTH_REQUIRED")return result;
    if(unseenAfter.has(result.status)||result.data?.dialog||result.data?.reason==="page_closed"||page.isClosed?.())return result;
    // What became of the action is never lost to the look: when the caller's time runs out first, it gets the answer without it.
    const left=Math.min(callTimeLeft(),until-performance.now())-lookMarginMs;
    if(left<=0)return {...result,observation:{status:"DEADLINE_REACHED"}};
    if(callEnded())return result;
    const {status,data}=await observeWithin(left,()=>observe(then).catch(()=>({status:"UPSTREAM_ERROR"})));
    return {...result,observation:{status,...(data?{data}:{})}};
  };
  // A step that names no revision takes the one that the step before it named. It is checked for each step all the same.
  function withRevisions(steps){
    let given;
    return steps.map(step=>{
      const args=["act_ref","act_target"].includes(step?.op)?picksOption(step.args):step?.args;
      if(args!==step?.args)step={...step,args};
      if(!["act_ref","act_point"].includes(step?.op)||!step.args||Object.getPrototypeOf(step.args)!==Object.prototype)return step;
      if(Object.hasOwn(step.args,"revision")){given=step.args.revision;return step;}
      return given===undefined?step:{...step,args:{revision:given,...step.args}};
    });
  }
  async function batch(input,until=performance.now()+batchDeadlineMs){
    if(Array.isArray(input?.steps)&&input.steps.length<=batchMaxSteps){
      const count=input.steps.reduce((n,step)=>n+textCount(step?.args),0);
      if(count>refTypeMaxLength)return tooLong(count);
      if(exact(input,["steps"])){
        input={steps:withRevisions(input.steps)};
        // A schema cannot say that somebody has to name the revision first, so the answer does.
        const unnamed=input.steps.findIndex(step=>["act_ref","act_point"].includes(step?.op)&&step.args&&!Object.hasOwn(step.args,"revision"));
        if(unnamed>=0)return {status:"INVALID_INPUT",data:{effect:"none",step:unnamed,field:`steps[${unnamed}].args.revision`,
          reason:"the_first_step_that_acts_names_the_revision"}};
        const nameless=input.steps.findIndex(step=>step?.op==="act_ref"&&step.args&&!Object.hasOwn(step.args,"ref"));
        if(nameless>=0)return {status:"INVALID_INPUT",data:{effect:"none",step:nameless,field:`steps[${nameless}].args.ref`,
          reason:"a_step_on_a_page_names_its_control"}};
      }
    }
    if(!exact(input,["steps"])||!Array.isArray(input.steps)||input.steps.length<1||input.steps.length>batchMaxSteps||
       !input.steps.every(step=>exact(step,["op","args",...(Object.hasOwn(step??{},"expect")?["expect"]:[])])&&
         typeof step.op==="string"&&Object.hasOwn(batchOperations,step.op)&&batchValidators[step.op](step.args)&&
         (!Object.hasOwn(step,"expect")||isTarget(step.expect))))
      return invalid();
    if(busy||batchReservation)return browserBusy();
    const reservation={expires:Math.min(until,performance.now()+callTimeLeft()),expect:null,generation:clientGeneration,done:Promise.withResolvers(),brief:false,unwatched:[]};
    batchReservation=reservation;batchSince=performance.now();
    inParts();
    const results=[],complete=new WeakSet();
    try{
      let hurried=false;
      for(const [at,step] of input.steps.entries()){
        if(callEnded()||performance.now()>=reservation.expires){
          const reason=takingControl()?"HUMAN_CONTROL":"DEADLINE_REACHED";
          return {status:"PARTIAL",data:{complete:false,stopped_at:at,stop_reason:reason,not_executed:input.steps.length-at,
            recovery:"Check the completed steps before continuing. Do not repeat the batch.",results}};
        }
        reservation.expect=step.expect??null;
        // A page may do something of its own some time after a field was filled (a delayed search, a check of the value). One field is
        // watched for that long; of several in a row the last one is, and that covers what the ones before it set off.
        const next=input.steps[at+1];
        reservation.brief=fieldStep(step)&&fieldStep(next)&&otherField(step,next);
        const perform=()=>timedStep(()=>batchOperations[step.op](step.args,reservation,step.op==="act_target"?{results,complete}:undefined));
        let result=await perform();
        // The field before this one was left early, and the page may still have been busy with it. Nothing was sent for this step,
        // so it is tried once more on the page at rest.
        if(hurried&&maySettle.has(result.status)&&dispatchMarker(step.op,result).dispatched===false&&tracker&&!callEnded()&&performance.now()<reservation.expires){
          await tracker.settle(await tracker.begin(),{maxMs:budget(3000,reservation),requestQuiet:true});
          result=await perform();
        }
        if(reservation.brief&&result.status==="OK"&&reservation.unwatched.length)reservation.unwatched.at(-1).step=at;
        hurried=reservation.brief&&result.status==="OK";
        if(!reservation.brief&&reservation.unwatched.length&&result.status!=="AUTH_REQUIRED"){
          const fields=reservation.unwatched.splice(0);
          const held=await Promise.all(fields.map(field=>field.holds()));
          await Promise.all(fields.map(field=>field.letGo()));
          // What a field was given is no longer in it now that the page has come to rest: that step did not do what it said.
          const lost=fields.filter((_,i)=>!held[i]).map(field=>field.step);
          for(const index of lost){
            const {data}=results[index];
            Object.assign(results[index],{status:"OUTCOME_UNVERIFIED",data:{...data,outcome:"OUTCOME_UNVERIFIED",outcome_detail:"outcome_unverified",
              outcome_facts:{...data?.outcome_facts,value_confirmed:false}}});
          }
          // Where this step failed itself, that is what the batch ends with, below.
          if(lost.length&&result.status==="OK"){
            results.push({op:step.op,...result,executed:true,...dispatchMarker(step.op,result)});
            return {status:"PARTIAL",data:{complete:false,stopped_at:lost[0],stop_reason:"OUTCOME_UNVERIFIED",not_executed:input.steps.length-results.length,
              recovery:"The page changed the value of an earlier field after it was filled. The steps up to here were dispatched. Observe the page before deciding; do not repeat the batch blindly.",results}};
          }
        }
        if(result.status==="AUTH_REQUIRED"){
          const sent=result.data?.effect==="unknown";
          if(!sent&&!results.some(entry=>entry.dispatched===true||entry.dispatched==="unknown"))return {status:"AUTH_REQUIRED"};
          const safe=results.map(({op,status,executed,dispatched})=>({op,status,executed,dispatched}));
          safe.push({op:step.op,status:"AUTH_REQUIRED",executed:sent,...(dispatchingOps.has(step.op)?{dispatched:sent?"unknown":false}:{})});
          return {status:"PARTIAL",data:{complete:false,stopped_at:at,stop_reason:"AUTH_REQUIRED",
            not_executed:input.steps.length-at-Number(sent),
            recovery:"An action may have reached the page. Sign in and check before repeating it.",results:safe}};
        }
        // A step that gave up because a person asked for control says so, and not that its time was over.
        if(result.status==="DEADLINE_REACHED"&&takingControl()&&callTimeLeft()>0&&performance.now()<reservation.expires)
          result={...result,status:"HUMAN_CONTROL"};
        result=withStanding(step.op,result);
        const marker=dispatchMarker(step.op,result);
        const entry={op:step.op,...result,executed:true,...marker};
        results.push(entry);
        if(step.op==="observe"){
          reservation.revision=result.status==="OK"?result.data?.revision:undefined;
          if(!Object.hasOwn(step.args,"cursor")&&step.args.view!=="target")complete.add(entry);
        }
        const reason=result.status!=="OK"?result.status:result.data?.dialog?"DIALOG_PENDING":step.op==="ready"&&result.data.state!=="READY"?result.data.state:null;
        if(reason)return {status:"PARTIAL",data:{complete:false,stopped_at:results.length-1,stop_reason:reason,
          not_executed:input.steps.length-results.length,recovery:recoveryHint(step.op,reason,marker.dispatched,result.data?.request_failures),results}};
      }
      return {status:"OK",data:{complete:true,results}};
    }finally{await Promise.allSettled(reservation.unwatched.map(field=>field.letGo()));batchReservation=null;batchSince=null;reservation.done.resolve();}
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
  const told=(op,perform)=>async input=>withStanding(op,await perform(input));
  return Object.freeze({
    dialog:dialogTool,
    ...(transfer?{artifact_list:input=>exact(input,[])?artifacts.list():invalid(),
    // Keeping evidence beyond a session is the Rust Core's evidence store; this reference worker keeps nothing beyond its session.
    artifact_retain:input=>exact(input,["id"])&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(input.id)?{status:"NOT_IMPLEMENTED"}:invalid(),
    file_put:artifacts.put}:{}),capture,preview,act_ref:followed(told("act_ref",actRef)),act_point:followed(told("act_point",actPoint)),
    ready:told("ready",ready),observe:told("observe",observe),navigate:followed(told("navigate",navigate)),batch:followed(batch),clearClientState,
    inspect_ref:input=>{
      if(!exact(input,["revision","ref"])||!opaque(input.revision)||!opaque(input.ref))
        return Promise.resolve({status:"INVALID_INPUT"});
      return run(async()=>location()?semantics.resolve(input,scope):{status:"SURFACE_NOT_OBSERVED"},null,false,false,false,true);
    },
    snapshot:(parameters=null)=>parameters!==null?invalid():observe({view:"compact"}),
    scroll:followed(input=>scroll(input))
  });
}
