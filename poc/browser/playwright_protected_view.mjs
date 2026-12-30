import {selectors} from "playwright";
import {credentialSelector} from "./page_extract.mjs";

const frames="iframe, frame";
// Playwright's answer when the document it was reading was replaced by a navigation.
export function isDocumentReplacementError(error){
 const message=error?.message;
 if(typeof message!=="string")return false;
 return /^(?:[A-Za-z]+\.[A-Za-z]+: )?(?:Execution context was destroyed(?:, most likely because of a navigation)?|Target closed during navigation)\.?$/
   .test(message.split("\n",1)[0]);
}
export const credentialFields=credentialSelector;
// Playwright's own CSS engine walks through the whole document once for every part of a list like the one above. This one walks once
// for the list. It sees the same: the document and every open shadow tree in it, from the world of the browser's own scripts, which
// the page cannot reach. It only answers whether there is anything at all; what there is, is asked for with the ordinary engine. Of a
// document that is not loaded yet “nothing” says nothing: it answers that there may be something, and the old question is asked.
const anyOf="reach_any_of=";
await selectors.register("reach_any_of",()=>({
 queryAll(root,list){
  const found=[...root.querySelectorAll(list)];
  if(!found.length&&(root.ownerDocument??root).readyState!=="complete")return [root.documentElement??root];
  const walk=from=>{for(const element of from.querySelectorAll("*"))if(element.shadowRoot){found.push(...element.shadowRoot.querySelectorAll(list));walk(element.shadowRoot);}};
  walk(root);
  return found;
 },
 query(root,list){return this.queryAll(root,list)[0]??null;}
}),{contentScript:true});

export const isolationUnavailable=()=>({status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});
// The page's main document could not be asked at all: its renderer is gone. Nothing was proven or refused about its credentials,
// which is a different fact from "isolation could not be shown", so it is reported as such.
export const pageUnresponsive=()=>({status:"BROWSER_UNAVAILABLE",data:{reason:"page_unresponsive"}});
// The page is there and its own code keeps the main thread: it was asked and has not answered yet. A large console can compute for
// minutes when it opens a view. That is not a lost browser: it goes on by itself, and opening or reloading the page starts the same
// work again, so the answer says that it is busy and for how long.
//
// One question is left with the page. It is answered the moment the page is free again, however long that takes, so nothing has to
// be asked again and again to know it.
const unanswered=new WeakMap();
// A long computation lets go of the page for a moment between two parts of it. What it was asked then is not the end of the wait:
// a question that follows an answer this closely counts from where the wait began.
const RESUMED_MS=2000;
const lastBusy=new WeakMap();
function leaveQuestion(page,since){
 const open=unanswered.get(page);
 if(open)return open;
 const last=lastBusy.get(page);
 const resumed=last&&since-last.until<RESUMED_MS&&(mainChanges.get(page)??-Infinity)<=last.since;
 const entry={since:resumed?last.since:since};
 const main=page.mainFrame?.()??page;
 entry.answered=Promise.resolve().then(()=>main.evaluate(()=>true)).then(()=>{},()=>{}).then(()=>{
  lastBusy.set(page,{since:entry.since,until:performance.now()});
  if(unanswered.get(page)===entry)unanswered.delete(page);
 });
 unanswered.set(page,entry);
 return entry;
}
const busySince=since=>({status:"STILL_LOADING",data:{reason:"page_busy",busy_ms:Math.max(0,Math.round(performance.now()-since))}});
// What was read of the page, or null when it did not answer in time: it became busy after it was looked at.
export async function askedOf(page,read,ms){
 const since=performance.now();
 let timer;
 read.catch(()=>{});
 try{
   const result=await Promise.race([read.then(value=>({value})),new Promise(resolve=>{timer=setTimeout(()=>resolve(null),ms);})]);
   if(result)return result.value;
   leaveQuestion(page,since);
   return null;
 }finally{clearTimeout(timer);}
}
// How the page is described while it still owes an answer, or null.
export function pageBusy(page){
 const open=unanswered.get(page);
 return open?busySince(open.since):null;
}
// Waits for the page to be free for at most `ms`; true when it is.
export async function pageFree(page,ms){
 const open=unanswered.get(page);
 if(!open)return true;
 let timer;
 try{return await Promise.race([open.answered.then(()=>true),new Promise(resolve=>{timer=setTimeout(()=>resolve(false),Math.max(0,ms));})]);}
 finally{clearTimeout(timer);}
}

// Which check ended a refused scan. The refusal itself is unchanged; the reporter receives one content-free event
// (a cause word, the stage the scan was in and a few counts) so a refusal can be explained from the journal.
const reporters=new WeakMap();
export function setIsolationReporter(page,report){
 if(page&&typeof page==="object"&&typeof report==="function")reporters.set(page,report);
}
// A diagnostic from another part of the browser runtime goes through the page's reporter too; true when one is set.
export function forwardDiagnostic(page,event){
 const report=reporters.get(page);
 if(!report)return false;
 try{report(event);}catch{/* a diagnostic never changes the answer */}
 return true;
}
// What state the main document is in when a scan ran out of time: still loading, parsed, or not answering at all.
const READY_STATES=["loading","interactive","complete"];
async function mainDocumentState(page){
 let timer;
 try{
   const main=page.mainFrame?.()??page;
   if(typeof main.evaluate!=="function")return "unknown";
   const state=await Promise.race([main.evaluate(()=>document.readyState),
     new Promise(resolve=>{timer=setTimeout(()=>resolve("busy"),250);})]);
   return state==="busy"||READY_STATES.includes(state)?state:"unknown";
 }catch{return "unresponsive";}finally{clearTimeout(timer);}
}
// The scan ended because the page could not be read in time. When the main frame is waiting for the response of its next
// document that is the reason, and it is told as such: nothing is read, the answer is a retryable "document is loading".
// Only a read that never answered counts: a page that keeps reloading or changing ends in another cause and keeps the
// plain refusal, because waiting longer would not have helped it.
const loadingCauses=new Set(["scan_deadline"]);
export const documentLoading=()=>({status:"STILL_LOADING",data:{reason:"document_loading",credential_isolation:"unavailable"}});
// The navigations the main frame waited for while the scan ran. One navigation that never answered is a slow document;
// several different ones are a page that keeps reloading, which waiting longer would not have helped.
function noteNavigation(page,trace){
 const token=mainNavigation(page);
 if(token!==undefined)trace.navigations.add(token);
}
// A document that has just replaced another has not had its time to answer yet. Only a document that was left alone for as long as
// any frame is given, and still did not answer, is a page that is not answering.
function mainDocumentAge(page){
 const at=mainChanges.get(page);
 return at===undefined?Infinity:performance.now()-at;
}
function deny(page,trace,cause,main){
 noteNavigation(page,trace);
 // The journal keeps one word for a main document that gave no answer; the caller is told whether it is busy or gone.
 const busy=main==="busy";
 if(busy)main="unresponsive";
 const unresponsive=cause==="scan_deadline"&&main==="unresponsive"&&trace.navigations.size===0&&mainDocumentAge(page)>=FRAME_SCAN_MS;
 const loading=loadingCauses.has(cause)&&trace.navigations.size===1;
 if(loading)cause="navigation_pending";
 if(!trace.reported){
   trace.reported=true;
   const report=reporters.get(page);
   if(report){
     let frames=0;
     try{frames=page.frames?.().length??1;}catch{/* a closing page has no frames to count */}
     try{report({kind:"isolation_denied",cause,stage:trace.stage,...(main===undefined?{}:{main}),rounds:trace.rounds,attempts:trace.attempts,frames,
       ms:Math.max(0,Math.round(performance.now()-trace.started))});}catch{/* a diagnostic never changes the answer */}
   }
 }
 return {denial:loading?documentLoading():unresponsive?busy?busySince(leaveQuestion(page,trace.started).since):pageUnresponsive():isolationUnavailable()};
}

// Counts the controls that belong to no credential, up to `enough`: more of them say nothing new, and a document can have a
// hundred thousand.
function outsideControls(fields,[selector,enough]){
 // Only a document with a credential field can be a sign-in page. Walking every other one as well held a page of 300,000 nodes
 // for seconds on every read, and the page was then reported as not answering.
 if(!fields.length)return 0;
 const credentials=new Set(fields);
 const forms=new Set(fields.map(field=>field.form).filter(Boolean));
 const controls='a[href], area[href], button, input:not([type=hidden]), select, textarea, summary, '+
   '[contenteditable]:not([contenteditable=false]), [role~=button], [role~=link], [role~=tab], [role~=menuitem], '+
   '[role~=menuitemcheckbox], [role~=menuitemradio], [role~=treeitem], [role~=checkbox], [role~=radio], '+
   '[role~=combobox], [role~=listbox], [role~=option], [role~=textbox], [role~=searchbox], [role~=switch], '+
   '[role~=slider], [role~=spinbutton]';
 function excluded(node){
   for(let current=node;current;current=current.parentElement??current.getRootNode().host){
     if(credentials.has(current)||current.matches(selector)||forms.has(current)||forms.has(current.form))return true;
   }
   return false;
 }
 let seen=0;
 function find(root){
   for(const node of root.querySelectorAll("*")){
     if(seen>=enough)break;
     if(node.matches(controls)&&!excluded(node)&&
        (node.checkVisibility?.({visibilityProperty:true})??
         (node.getClientRects().length>0&&getComputedStyle(node).visibility==="visible")))seen++;
     if(node.shadowRoot)find(node.shadowRoot);
   }
 }
 find(document);
 return seen;
}
const ENOUGH_CONTROLS=64;

// A sign-in often asks who the person is first and for the password on the next step. That first step has no credential field, so
// it is known by what it is made of: the page's one text field is the one that names the person, there is a button to go on, and
// next to nothing else to do. An application page with such a field has its navigation around it. Only a registered site is asked:
// there a sign-in page means that the site no longer accepts the session, whereas a public page may ask anyone for an address.
const identifierNames=["username","user_name","user","userid","user_id","login","loginid","login_id","loginname","identifier",
  "email","e-mail","email_address","emailaddress"];
export const identifierFields=['input[type="email"]','input[autocomplete~="username" i]','input[autocomplete~="email" i]',
  ...identifierNames.flatMap(name=>[`input[name="${name}" i]`,`input[id="${name}" i]`])].join(", ");
const OUTSIDE_IDENTIFIER=3;
function identifierStep([identifiers,limit]){
  const shown=node=>node.getClientRects().length>0&&(node.checkVisibility?.({visibilityProperty:true})??true);
  const entry='input:not([type=hidden],[type=checkbox],[type=radio],[type=button],[type=submit],[type=reset],[type=image],[type=range],'+
    '[type=color],[type=file]), textarea, [contenteditable]:not([contenteditable=false])';
  let field=null;
  for(const node of document.querySelectorAll(entry)){
    if(!shown(node))continue;
    if(field||!node.matches(identifiers)||node.disabled||node.readOnly)return false;
    field=node;
  }
  if(!field)return false;
  const controls='a[href], area[href], button, input[type=button], input[type=submit], input[type=image], input[type=checkbox], '+
    'input[type=radio], input[type=range], input[type=file], select, summary, [role=button], [role=link], [role=tab], [role=menuitem], '+
    '[role=combobox], [role=checkbox], [role=switch], [role=option], [role=treeitem]';
  let outside=0,goOn=false;
  for(const node of document.querySelectorAll(controls)){
    if(!shown(node))continue;
    goOn||=node.matches("button, input[type=button], input[type=submit], input[type=image], [role=button]");
    if((!field.form||node.form!==field.form&&!field.form.contains(node))&&++outside>limit)return false;
  }
  return goOn&&"identifier_step";
}
// Whether the page has shown anything yet: text, or a control. A page that is still empty says nothing about the sign-in.
const drawn=()=>{
  const body=document.body;
  if(!body)return false;
  if(body.innerText?.trim())return true;
  for(const node of body.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, canvas, iframe"))
    if(node.getClientRects().length>0&&(node.checkVisibility?.({visibilityProperty:true})??true))return true;
  return false;
};
export async function pageBlank(page,ms=1500){
  let timer;
  // A page that does not answer is busy, and a busy page is not an empty one.
  try{return await Promise.race([page.evaluate(drawn),new Promise(resolve=>{timer=setTimeout(resolve,ms,true);})])===false;}
  catch{return true;}
  finally{clearTimeout(timer);}
}

const frameVersions=new WeakMap();
// When the main frame last changed its document or address.
const mainChanges=new WeakMap();
const mainDocuments=new WeakMap();

// Follows the main frame's documents. The page is not read at construction. An event is "restated" when it
// loaded no document and left the address as it was, which is what a History API call that restates the
// current address does. A document load, a reload and every address change are never restated.
function mainDocument(page){
 let state=mainDocuments.get(page);
 if(!state){
   state={loads:0,address:undefined,baselineLoads:undefined,restated:false,loaded:false};
   mainDocuments.set(page,state);
   page.on?.("response",response=>{
     try{
       const request=response.request();
       if(request.isNavigationRequest()&&request.resourceType()==="document"&&request.frame()===page.mainFrame())state.loads++;
     }catch{/* Playwright may not have a frame for an early navigation request. */}
   });
   page.on?.("framenavigated",frame=>{
     if(!frame||frame!==page.mainFrame?.()||typeof frame.url!=="function")return;
     const address=frame.url();
     state.loaded=state.baselineLoads!==undefined&&state.loads!==state.baselineLoads;
     state.restated=state.address!==undefined&&address===state.address&&!state.loaded;
     state.address=address;state.baselineLoads=state.loads;
   });
 }
 return state;
}

// Records the document an observation is made against, so the first later event can be judged.
export function baselineMainDocument(page){
 const state=mainDocument(page),main=page.mainFrame?.();
 if(state.address===undefined&&typeof main?.url==="function"){state.address=main.url();state.baselineLoads=state.loads;}
}

// Which navigation the main frame is waiting for (a number that is new for every navigation request, undefined when there
// is none). The page's network tracker already follows every navigation request until it commits, so it is asked, and no
// second request listener is added to the page.
const navigationProbes=new WeakMap();
export function setNavigationProbe(page,probe){
 if(page&&typeof page==="object"&&typeof probe==="function")navigationProbes.set(page,probe);
}
export function mainNavigation(page){
 try{const token=navigationProbes.get(page)?.();return Number.isSafeInteger(token)?token:undefined;}catch{return undefined;}
}

export const loadedMainDocument=(page,frame)=>
 !!frame&&frame===page.mainFrame?.()&&mainDocument(page).loaded;

export const restatedMainDocument=(page,frame)=>{
 const state=mainDocument(page);
 return !!frame&&frame===page.mainFrame?.()&&state.restated;
};

export function frameVersion(page,frame){
 let versions=frameVersions.get(page);
 if(!versions){
   versions=new WeakMap();
   frameVersions.set(page,versions);
   mainDocument(page);
   const changed=frame=>{
     if(!frame||restatedMainDocument(page,frame))return;
     versions.set(frame,(versions.get(frame)??0)+1);
     if(frame===page.mainFrame?.())mainChanges.set(page,performance.now());
     for(const child of frame.childFrames?.()??[])changed(child);
   };
   for(const event of ["frameattached","framenavigated","framedetached"])page.on?.(event,changed);
 }
 return versions.get(frame)??0;
}

const sameFrames=(left,right)=>left.length===right.length&&left.every((frame,index)=>frame===right[index]);

// A frame that does not answer in time is left out of what is read; it never holds the page.
const FRAME_SCAN_MS=1500;
function within(promise,ms){
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("Frame scan stalled")),ms);})])
   .finally(()=>clearTimeout(timer));
}

function enumerate(page,main){
 const topology=new Map();
 function visit(frame,path){
   const children=page.frames?[...frame.childFrames()]:[];
   topology.set(frame,{frame,path,children,version:frameVersion(page,frame)});
   for(const [index,child] of children.entries())visit(child,[...path,index]);
 }
 visit(main,[]);
 return topology;
}

function scanMatches(page,main,entries){
 const current=enumerate(page,main);
 const live=page.frames?.();
 return current.size===entries.length&&(!live||live.length===current.size&&live.every(frame=>current.has(frame)))&&
   entries.every(({frame,children,version})=>{
     const entry=current.get(frame);
     return entry?.version===version&&sameFrames(entry.children,children);
   });
}

async function scanUniversal(page,main,deadline,trace={}){
 const cache=new Map(),stalled=new Map(),loose=new Map();
 let mainWaits=0,mainReplaced=false;
 for(let attempt=0;attempt<12&&performance.now()<deadline;attempt++){
   trace.attempts=(trace.attempts??0)+1;
   if(trace.navigations)noteNavigation(page,trace);
   const topology=enumerate(page,main);
   for(const frame of cache.keys())if(!topology.has(frame))cache.delete(frame);
   const pending=[...topology.values()].filter(({frame,children,version})=>{
     const previous=cache.get(frame);
     return stalled.get(frame)!==version&&(previous?.version!==version||!sameFrames(previous.children,children));
   });
   for(let start=0;start<pending.length&&performance.now()<deadline;start+=16){
     await Promise.all(pending.slice(start,start+16).map(async entry=>{
       const {frame,children,version}=entry;
       cache.delete(frame);
       if(frame.isDetached?.()||frameVersion(page,frame)!==version){if(frame===main)mainReplaced=true;return;}
       try{
         const document=frame===main?page:frame;
         const locator=document.locator(credentialFields);
         // Most documents have neither a credential field nor a frame, and one walk through the document shows both. Only where
         // there is something of either is each counted by itself.
         // A document that is about to be replaced is asked as before too.
         const read=page.frames&&!children.length&&mainNavigation(page)===undefined?document.locator(anyOf+credentialFields+", "+frames).count().then(any=>any===0?[0,0,true]:
           Promise.all([locator.count(),document.locator(frames).count()])):
           Promise.all([locator.count(),page.frames?document.locator(frames).count():0]);
         // Only a child frame is given up on. A main document that does not answer is a wedged renderer: the call stays
         // pending so the operation timeout reports it and disposes the binding, instead of a misleading isolation refusal.
         const [count,owners,nothing]=await (frame===main?read:within(read,FRAME_SCAN_MS));
         if(frame===main&&frameVersion(page,frame)!==version)mainReplaced=true;
         if(frameVersion(page,frame)===version){
           if(owners===children.length)cache.set(frame,{...entry,locator,count,nothing});
           // The document's own credential count is valid even while its child frames keep changing.
           else loose.set(frame,{...entry,locator,count});
         }
       }catch(error){
         if(frame===main&&(isDocumentReplacementError(error)||frameVersion(page,frame)!==version))mainReplaced=true;
         // A detached frame drops out of the next enumeration. A live frame that stalls is not asked again
         // for the same document; an unreadable one is retried and, if it stays unreadable, left out.
         if(error?.message==="Frame scan stalled")stalled.set(frame,version);
       }
     }));
   }
   const final=enumerate(page,main);
   const entries=[...final.values()].flatMap(entry=>{
     const proof=cache.get(entry.frame);
     return proof?.version===entry.version&&sameFrames(proof.children,entry.children)?
       [{...proof,path:entry.path}]:[];
   });
   if(entries.length===final.size&&scanMatches(page,main,entries))return {entries,omitted:0};
   // A main document that could not be read, or was replaced while it was read, is being loaded again (a console that
   // reloads itself into its final address after a click). Wait for the new document within the same deadline instead
   // of spending the attempts meant for frames that keep changing; a page that never settles still ends at the deadline.
   const replaced=mainReplaced;mainReplaced=false;
   if(replaced&&cache.get(main)?.version!==final.get(main)?.version&&mainWaits<40&&performance.now()<deadline){
     mainWaits++;attempt--;
     await new Promise(resolve=>setTimeout(resolve,Math.min(100,Math.max(0,deadline-performance.now()))));
     const left=deadline-performance.now();
     if(left>0)await main.waitForLoadState?.("domcontentloaded",{timeout:Math.min(2000,left)})?.catch(()=>{});
     continue;
   }
   if(attempt<11&&performance.now()<deadline)await new Promise(resolve=>setTimeout(resolve,25));
 }
 // The tree did not settle or some frames never answered. Keep every frame that is proven for its current
 // document and leave the others out; only an unproven main document leaves nothing to read.
 const final=enumerate(page,main);
 const entries=[...final.values()].flatMap(entry=>{
   const proof=cache.get(entry.frame);
   if(proof?.version===entry.version&&sameFrames(proof.children,entry.children))return [{...proof,path:entry.path}];
   const own=loose.get(entry.frame);
   return own?.version===entry.version?[{...own,children:entry.children,path:entry.path}]:[];
 });
 return entries[0]?.frame===main?{entries,omitted:final.size-entries.length}:undefined;
}

export async function protectedBrowserView(page,options={}){
 const {budgetMs=8000,waitMs}=options;
 const trace={stage:"scan",rounds:0,attempts:0,started:performance.now(),reported:false,navigations:new Set()};
 noteNavigation(page,trace);
 const deadline=trace.started+budgetMs;
 let timer,soft;
 try{
   return await Promise.race([scanProtectedView(page,options,deadline,trace),new Promise(resolve=>{
     const refuse=()=>mainDocumentState(page).then(state=>resolve(deny(page,trace,"scan_deadline",state)));
     timer=setTimeout(refuse,budgetMs);
     // A caller that only waits so long (browser_ready wait_ms) is answered at its own wait while the main frame is still
     // awaiting the next document: nothing can be read from it yet, and the answer carries no page data. A scan that is
     // merely slow on a document that has arrived keeps the full budget.
     if(Number.isFinite(waitMs)&&waitMs<budgetMs)soft=setTimeout(()=>{if(mainNavigation(page)!==undefined)refuse();},Math.max(0,waitMs));
   })]);
 }finally{clearTimeout(timer);clearTimeout(soft);}
}

async function scanProtectedView(page,options,deadline,trace){
 const {overview=false,loginDominanceK=0,mainStatus,onLoginDominance,identifierFirst=false}=options;
 try{
   const main=page.mainFrame?.()??page;
   trace.stage="scan";
   const scanned=await scanUniversal(page,main,deadline,trace);
   if(!scanned)return deny(page,trace,"scan_unsettled");
   let {entries,omitted}=scanned;
   let count=entries.reduce((total,entry)=>total+entry.count,0);
   let [top]=entries;
   let loginPage=false;
   {
     const status=mainStatus?.();
     let outside=0,proven=false;
     // Frames can change while the dominance check runs. Rescan (unchanged
     // frames keep their proof) until the final tree matches or the bound is hit.
     for(let round=0;round<6&&performance.now()<deadline;round++){
       trace.rounds=round+1;
       if(round){
         trace.stage="rescan";
         const again=await scanUniversal(page,main,deadline,trace);
         if(!again)return deny(page,trace,"rescan_unsettled");
         ({entries,omitted}=again);
         count=entries.reduce((total,entry)=>total+entry.count,0);
         [top]=entries;
       }
       trace.stage="dominance";
       noteNavigation(page,trace);
       try{
         // Without a credential field there is nothing it could stand beside. Of a loaded document that has none that is known;
         // it is only asked whether it is still there.
         if(top.nothing){outside=0;if(await (top.frame===main?page:top.frame).locator(anyOf+credentialFields).count())continue;}
         else outside=(top.count||onLoginDominance)&&top.locator.evaluateAll?
           await top.locator.evaluateAll(outsideControls,[credentialFields,ENOUGH_CONTROLS]):0;
       }catch(error){
         // The document was replaced while it was read (its context is gone before the navigation event arrives):
         // scan the new one. Any other failure refuses.
         if(frameVersion(page,top.frame)!==top.version||isDocumentReplacementError(error)){
           // Let the new document parse before it is scanned, so a static sign-in form in it is already there.
           const left=deadline-performance.now();
           if(left>0)await main.waitForLoadState?.("domcontentloaded",{timeout:Math.min(2000,left)})?.catch(()=>{});
           continue;
         }
         throw error;
       }
       if((top.count&&!top.locator.evaluateAll)||!Number.isSafeInteger(outside)||outside<0)return deny(page,trace,"outside_invalid");
       if(omitted||scanMatches(page,main,entries)){proven=true;break;}
     }
     if(!proven||performance.now()>=deadline)return deny(page,trace,"tree_unproven");
     onLoginDominance?.({credential_fields:top.count,outside_controls:outside});
     loginPage=status===401||top.count>0&&outside<=loginDominanceK;
     // A document that is replaced while it is asked answers nothing; the next look sees the new one.
     if(!loginPage&&identifierFirst&&!top.count)
       loginPage=await Promise.resolve().then(()=>page.evaluate(identifierStep,[identifierFields,OUTSIDE_IDENTIFIER])).catch(()=>false)==="identifier_step";
   }
   const result={entries,count,loginPage,omitted};
   return loginPage&&!overview?{...result,denial:{status:"FORBIDDEN"}}:result;
 }catch{return deny(page,trace,"scan_error");}
}
