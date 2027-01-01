import {trackSettleCause} from "../mcp/call_timing.mjs";
import {credentialSelector} from "./page_extract.mjs";
// Action outcome facts for one page. Reports what was observed after a native dispatch; it never decides that
// an action "succeeded". Facts: document_changed (new document), route_changed (new address, including document loads for destination reports),
// dom_changed (mutations were seen), loading (settle evidence is still pending).
// A same-document History API change fires framenavigated but does not change performance.timeOrigin, so the
// time origin identifies a document change independently of the address.
const diagnosticTypes=new Set(["document","xhr","fetch","script","stylesheet","image","font"]);
const ignoredTypes=new Set(["websocket","eventsource","media","ping"]);
// A clock, a ticker or a chart that redraws itself keeps changing the same places whether or not anybody acts. What was already
// doing so at the dispatch (three changes in a row, none more than a moment after the one before) goes on being counted apart, as
// `background`: waiting for it to stop would hold every action on such a page until its limit.
const observer=`(()=>{const key="__isocOutcome";if(window[key])return window[key].count;
const state={count:0,background:0,markedAt:null,lastNew:performance.now(),last:performance.now(),lastOfAll:performance.now(),kinds:{childList:0,attributes:0,characterData:0},attributes:{}};
const places=new WeakMap(),gap=1500;
const background=(record,at)=>{
 const place=record.type==="characterData"?record.target.parentNode??record.target:record.target;
 let seen=places.get(place);
 if(!seen)places.set(place,seen={at:-Infinity,row:0,since:null});
 if(state.markedAt!==null&&seen.at<=state.markedAt)
  seen.since=seen.row>=3&&state.markedAt-seen.at<=gap?state.markedAt:null;
 if(seen.at!==at){seen.row=at-seen.at<=gap?seen.row+1:1;seen.at=at;}
 // Something new is a place that has not changed over and over before, or one that grows: a list that is being filled.
 if(seen.row<3||record.type==="childList"&&record.addedNodes.length>record.removedNodes.length)state.lastNew=at;
 return seen.since!==null&&seen.since===state.markedAt;
};
// Attribute names come from the page: only a fixed vocabulary is counted, everything else is "other".
const known=new Set(["class","style","hidden","disabled","href","src","title","role","id","tabindex","open","checked","selected","value"]);
const bucket=name=>known.has(name)?name:name.startsWith("aria-")?"aria":name.startsWith("data-")?"data":"other";
const stamp=records=>{const at=performance.now();let ours=false;state.lastOfAll=at;
 for(const record of records){
  if(background(record,at))continue;
  ours=true;state.kinds[record.type]+=1;
  if(record.type==="attributes"){const name=bucket(record.attributeName??"");state.attributes[name]=(state.attributes[name]??0)+1;}}
 if(ours){state.count+=1;state.last=at;}else state.background+=1;};
new MutationObserver(stamp).observe(document,{subtree:true,childList:true,attributes:true,characterData:true});
window[key]=state;return 0;})()`;
// `all` counts what moves by itself too: a question about the page and not about an action has no "by itself".
const readActivity=`all=>{const s=window.__isocOutcome,last=s?(all?s.lastOfAll:s.last):null;return {origin:performance.timeOrigin,address:window.location?.href,documentUrl:performance.getEntriesByType("navigation")[0]?.name,count:s?s.count+(all?s.background:0):-1,background:s?s.background:0,total:s?s.count+s.background:-1,kinds:s?{...s.kinds}:null,attributes:s?{...s.attributes}:null,lastMutation:s?performance.timeOrigin+last:null,sampledAt:performance.now(),idle:s?performance.now()-last:-1,repeats:s?performance.now()-s.lastNew:-1,domLoaded:document.readyState!=="loading",loading:document.readyState!=="complete"};}`;
const read=`(${readActivity})(false)`,readAll=`(${readActivity})(true)`;
// The page as it is right before a dispatch.
const readMark=`(()=>{const s=window.__isocOutcome;if(s)s.markedAt=performance.now();return ${read};})()`;

// Fixed vocabulary shared by explicit navigation and reference activation.
export function navigationOutcome({matched,changed,pending,ready,dispatched,failed,rewritten=false}){
 if(failed)return "failed";
 if(matched)return ready?"content_ready":"destination_reached";
 // The site rewrote the address inside the same page path (renamed parameters): neither proof of the destination nor of a
 // wrong one, so the caller checks the page (C32).
 if(changed)return rewritten?"outcome_unverified":"wrong_destination";
 if(pending)return "in_progress";
 return dispatched?"outcome_unverified":"failed";
}

// Whether the action changed the page. Where only what moved by itself anyway went on moving, that cannot be told.
const domChanged=(mark,activity)=>activity.count>mark.count||(activity.background>(mark.background??0)?"unknown":false);

// An animation without an end is what a loader without a name looks like, and what an ornament looks like that never stops. A
// loader stands for work, and work shows: a request is open, the page changes, its thread is held. Where nothing of that has
// happened for this long, on a document that has loaded, what goes on moving is an ornament.
const endlessRestMs=2000;
const readSurface=`(ignoreInfiniteBefore)=>{
 const visible=(node,inViewport=false,opacity=true)=>{
  const box=node.getBoundingClientRect();
  return box.width>0&&box.height>0&&node.checkVisibility({visibilityProperty:true,opacityProperty:opacity})&&
   (!inViewport||box.right>0&&box.bottom>0&&box.top<innerHeight&&box.left<innerWidth);
 };
 const images=[...document.images].some(image=>!image.complete&&visible(image,true));
 const indicator=[...document.querySelectorAll('[aria-busy="true"],[role="progressbar"],progress:not([value]),[class*="spinner" i],[class*="skeleton" i]')]
   .some(node=>!node.closest('[aria-hidden="true"],[hidden]')&&!node.closest(${JSON.stringify(credentialSelector)})&&visible(node));
 const root=document.documentElement,body=document.body;
 const bounds=body?.getBoundingClientRect();
 // Those without an end are told apart from those that will come to rest, and only once they have gone on for a while.
 let endless=true;
 const moving=document.getAnimations().filter(animation=>{
  const {effect,startTime}=animation;
  if(animation.playState!=="running"||!effect?.target)return false;
  if(ignoreInfiniteBefore!==null&&Number.isFinite(startTime)&&startTime<ignoreInfiniteBefore&&
     !Number.isFinite(effect.getComputedTiming().endTime))return false;
  const keys=effect.getKeyframes?.().flatMap(Object.keys)??[];
  const opacityAnimation=keys.includes("opacity");
  const counts=visible(effect.target,true,!opacityAnimation)&&(opacityAnimation||keys.some(key=>
   /^(width|height|margin|padding|top|left|right|bottom|inset|transform|translate|scale|rotate|flex|grid)/u.test(key)));
  if(counts&&(Number.isFinite(effect.getComputedTiming().endTime)||!Number.isFinite(startTime)||performance.now()-startTime<${endlessRestMs}))endless=false;
  return counts;
 }).length>0;
 return {moving,endless:moving&&endless,document:document.readyState!=="loading",images,fonts:document.fonts?.status==="loading",indicator,
  layout:[root?.scrollWidth,root?.scrollHeight,bounds?.x,bounds?.y,bounds?.width,bounds?.height].join(",")};
}`;
// Background or stalled renderers cannot be required to produce a frame.
export function nextFrame(){
 if(document.visibilityState==="hidden")return Promise.resolve(false);
 return new Promise(resolve=>{
  const frame=requestAnimationFrame(()=>{clearTimeout(timer);resolve(true);});
  const timer=setTimeout(()=>{cancelAnimationFrame(frame);resolve(false);},50);
 });
}
const readReadiness=(mark,all)=>`(async()=>{
 ${observer};
 const activity=()=>(${readActivity})(${all}),surface=${readSurface},frame=${nextFrame.toString()};
 const before=activity();
 const ignoreInfiniteBefore=before.origin===${JSON.stringify(mark?.origin??null)}?${JSON.stringify(mark?.sampledAt??null)}:null;
 const firstFrame=await frame();
 const first=surface(ignoreInfiniteBefore);
 const framesAvailable=firstFrame&&await frame();
 const last=framesAvailable?surface(ignoreInfiniteBefore):first,end=activity();
 return {...end,surface:{...last,framesAvailable,stable:!first.moving&&!last.moving&&first.layout===last.layout&&
   before.count===end.count,
  endless:(!first.moving||first.endless)&&(!last.moving||last.endless)&&first.layout===last.layout&&before.count===end.count}};
})()`;

// A request of the application that is older than this is still what the page waits for, however long it takes: a report of a
// minute is a report. Only what is known to stay open is left out: an event stream, and a long poll (the same address that was
// open for long before, asked again without anybody having acted). Something that was never told to be over ends the waiting
// after `forgottenMs`.
const longPollMs=10_000,actedMs=2_000;

export function createOutcomeTracker(page,{staleRequestMs=15000,forgottenMs=600_000,now=()=>Date.now(),mainDocumentResponse=()=>null,onDiagnostic=null}={}){
 const pending=new Map();
 let lastAppCompletion=null;
 // Preserve the explicit quiet override and the fallback for dispatches whose effects have yet to appear.
 const fallbackQuietMs=400;
 // A click or input can schedule work beyond the original quiet period. Keep sampling
 // through the supported debounce interval within the caller's existing deadline.
 const deferredEffectMs=700;
 // A request that such work makes has begun by then.
 const deferredRequestMs=1200;
 let lastRequestAt=now(),lastRoute=null,lastActionAt=null,lastDownloadAt=-Infinity,downloads=0,revision=0;
 let confirmed=null,settledQuiet=null,expectedQuiet=null,lastReadinessRequestAt=lastRequestAt;
 const listeners=new Set();
 const changed=()=>{revision++;for(const listener of listeners)listener();};
 const waitForChange=(since,limitMs)=>new Promise(resolve=>{
  if(revision!==since||limitMs<=0){resolve();return;}
  const done=()=>{
   clearTimeout(timer);
   listeners.delete(done);
   resolve();
  };
  const timer=setTimeout(done,limitMs);
  listeners.add(done);
 });
 // A surface without frames can still change without a browser lifecycle event.
 const waitForProbe=(revision,remaining)=>waitForChange(revision,Math.min(50,remaining));
 // A proof covers everything that moves on the page.
 const total=activity=>activity?.total??activity?.count;
 const sameProof=(proof,address,activity)=>proof!==null&&proof.url===address&&
  proof.origin===activity?.origin&&proof.total===total(activity);
 const standing=new WeakSet(),pollers=new Map();
 const endpoint=request=>{
  try{const url=new URL(request.url());return request.method()+" "+url.origin+url.pathname;}catch{return null;}
 };
 // Whether the page may be waiting for this request.
 const awaited=(request,started,at=now())=>!standing.has(request)&&
  (started>=at-staleRequestMs||(isAppRequest(request)||request.resourceType()==="document")&&started>=at-forgottenMs);
 const isAppRequest=request=>["xhr","fetch"].includes(request.resourceType());
 const requestOrigin=request=>{
  try{return typeof request.url==="function"?new URL(request.url()).origin:null;}catch{return undefined;}
 };
 const readinessRequest=(request,address)=>{
  const origin=requestOrigin(request);
  return request.resourceType()==="document"||
   isAppRequest(request)&&(origin===null||origin===new URL(address).origin);
 };
 const appPending=(since,address)=>{
  for(const [request,started] of pending)
   if(started>=since&&awaited(request,started)&&readinessRequest(request,address))return true;
  return false;
 };
 // The application's requests that have been running for long, for the caller to know what it waits for.
 const longRunning=()=>{
  const at=now(),old=[...pending].filter(([request,started])=>at-started>=staleRequestMs&&awaited(request,started,at)&&readinessRequest(request,page.url()));
  return old.length?{requests:old.length,oldest_ms:Math.round(Math.max(...old.map(([,started])=>at-started)))}:null;
 };
 const sample=async(task,limitMs)=>{
  let timer,onClose;
  try{
   return await Promise.race([task,new Promise(resolve=>{
    onClose=()=>resolve(null);
    page.once?.("close",onClose);
    timer=setTimeout(onClose,limitMs);
   })]);
  }finally{clearTimeout(timer);page.off?.("close",onClose);}
 };
 const readiness=async({since=lastActionAt??-Infinity,maxMs,frames=true,mark,all=!mark}={})=>{
  const sampledRevision=revision,address=page.url();
  const task=frames?page.evaluate(readReadiness(mark,all)).catch(()=>null):probe(all);
  const activity=maxMs===undefined?await task:await sample(task,maxMs);
  let surface=activity?.surface;
  if(surface?.endless&&!surface.stable&&activity.loading===false&&inFlight()===0&&
     Math.min(activity.idle,now()-lastRequestAt)>=endlessRestMs)surface={...surface,moving:false,stable:true};
  const navigation=navigating.has(page.mainFrame?.())||address!==page.url();
  return {all,surface,activity,requests:appPending(since,page.url()),navigation,
   stable:surface?.stable===true&&sampledRevision===revision&&!navigation,
   revision:sampledRevision,quietFor:now()-lastRequestAt,
   readinessQuietFor:now()-lastReadinessRequestAt,
   confirmedEffect:surface?.framesAvailable!==false&&sameProof(confirmed,address,activity),
   settledQuiet:sameProof(settledQuiet,address,activity),
   expectedQuiet:sameProof(expectedQuiet,address,activity)};
 };
 // Frames that asked for a new document and have not committed it yet. framenavigated also fires for History API and
 // hash changes, which keep the document and its requests, so only a frame in this set abandons its requests.
 const navigating=new WeakMap(),order=new WeakMap();
 let sequence=0,lastDispatchSequence;
 const navigationFrame=request=>{
  try{if(request.isNavigationRequest?.()===true)return request.frame();}catch{}
  return null;
 };
 const onRequest=request=>{
  if(ignoredTypes.has(request.resourceType()))return;
  pending.set(request,now());lastRequestAt=now();
  const poller=isAppRequest(request)?endpoint(request):null;
  if(poller&&pollers.get(poller)>=longPollMs&&now()-(lastActionAt??-Infinity)>=actedMs)standing.add(request);
  if(readinessRequest(request,page.url()))lastReadinessRequestAt=lastRequestAt;
  // Order, not the clock, says which requests a navigation abandons: several can start in the same millisecond.
  order.set(request,++sequence);
  const frame=navigationFrame(request);
  if(frame!==null&&typeof frame==="object")navigating.set(frame,sequence);
  changed();
 };
 const onResponse=response=>{
  // An event stream has answered with its first byte and stays open by design.
  if(!/^text\/event-stream\b/iu.test(response.headers?.()["content-type"]??""))return;
  standing.add(response.request());
  changed();
 };
 const finishRequest=request=>{
  const started=pending.get(request),poller=started!==undefined&&isAppRequest(request)?endpoint(request):null;
  if(poller){
   pollers.delete(poller);
   pollers.set(poller,now()-started);
   if(pollers.size>256)pollers.delete(pollers.keys().next().value);
  }
  if(!pending.delete(request))return;
  lastRequestAt=now();
  if(readinessRequest(request,page.url()))lastReadinessRequestAt=lastRequestAt;
  changed();
 };
 const clearNavigation=(request,frame)=>{
  if(frame!==null&&navigating.get(frame)===order.get(request)){
   navigating.delete(frame);
   changed();
  }
 };
 const onFailed=request=>{
  clearNavigation(request,navigationFrame(request));
  finishRequest(request);
 };
 const onFinished=request=>{
  if(pending.has(request)&&isAppRequest(request)&&readinessRequest(request,page.url())){
   const origin=requestOrigin(request);
   // Compare request completion and mutation in epoch milliseconds. Prefer the
   // browser's completion time when available because events may reach Node later.
   const timing=request.timing?.();
   const completedAt=timing?.startTime>0&&timing.responseEnd>=0?timing.startTime+timing.responseEnd:now();
   if(lastAppCompletion?.origin!==origin||completedAt>=lastAppCompletion.completedAt)
    lastAppCompletion={origin,completedAt,sequence:order.get(request)};
  }
  finishRequest(request);
  const frame=navigationFrame(request);
  // A successful document keeps its marker until commit, even if the body finished first.
  if(frame!==null&&navigating.get(frame)===order.get(request))
   return request.response?.().then(response=>{
    if([204,205].includes(response?.status()))clearNavigation(request,frame);
   }).catch(()=>{});
 };
 // A navigating frame abandons its own subresource requests; Chromium does not always report them as finished or
 // failed, so they would otherwise count as in flight until the stale cutoff. That goes for everything up to the commit: the old
 // document goes on asking while the new one is on its way, and the new one asks for nothing before it has taken its place.
 const onNavigated=frame=>{
  // Playwright emits this for committed documents and same-document pushState,
  // replaceState, history traversal and fragment changes.
  if(frame===page.mainFrame?.()){lastRoute={url:page.url(),at:now()};changed();}
  if(!navigating.has(frame))return;
  navigating.delete(frame);
  for(const request of pending.keys()){
   if(request.resourceType()==="document")continue;
   let owner=null;
   try{owner=request.frame();}catch{}
   if(owner===null||owner===frame)pending.delete(request);
  }
 };
 const onDownload=()=>{lastDownloadAt=now();downloads++;changed();};
 page.on?.("request",onRequest);page.on?.("requestfinished",onFinished);page.on?.("response",onResponse);page.on?.("requestfailed",onFailed);page.on?.("framenavigated",onNavigated);
 page.on?.("download",onDownload);
 for(const event of ["load","domcontentloaded","popup","close","crash"])page.on?.(event,changed);
 const inFlight=()=>{
  let count=0;
  for(const [request,started] of pending)if(awaited(request,started))count++;
  return count;
 };
 // The diagnostic names what is young enough to be the doing of this call, and never waits for another sample.
 function recordCeilingPending(maxMs,activity,dispatchSequence=lastDispatchSequence){
  if(!onDiagnostic||page.isClosed?.())return;
  const at=now(),cutoff=at-staleRequestMs;
  const origin=requestOrigin(page);
  const quiet=activity?.idle>=0?at-(activity.lastMutation??at-activity.idle):-1;
  const event={kind:"settle_ceiling_pending",total:0,document:0,xhr:0,fetch:0,script:0,stylesheet:0,image:0,font:0,other:0,
   age_lt_1s:0,age_1_5s:0,age_5_15s:0,same_origin:0,cross_origin:0,
   started_after_dispatch:0,started_before_dispatch:0,ceiling_ms:Math.round(maxMs),
   page_quiet_ms:quiet>=0?Math.floor(quiet):-1};
  for(const [request,started] of pending){
   if(started<cutoff)continue;
   const type=request.resourceType(),age=at-started;
   event.total++;
   event[diagnosticTypes.has(type)?type:"other"]++;
   event[age<1000?"age_lt_1s":age<5000?"age_1_5s":"age_5_15s"]++;
   event[origin&&origin!=="null"&&requestOrigin(request)===origin?"same_origin":"cross_origin"]++;
   event[(order.get(request)??0)>dispatchSequence?"started_after_dispatch":"started_before_dispatch"]++;
  }
  if(event.total)try{onDiagnostic(event);}catch{}
 }
 const probe=async(all=false)=>{
  try{return await page.evaluate(all?readAll:read);}catch{return null;}
 };

 // Call immediately before the native dispatch.
 async function begin(expect){
  let origin=null,count=0,background=0,sampledAt=null,kinds=null,attributes=null;
  try{await page.evaluate(observer);const value=await page.evaluate(readMark);origin=value.origin;count=value.count;background=value.background??0;sampledAt=value.sampledAt;kinds=value.kinds;attributes=value.attributes;}catch{}
  const mark={url:page.url(),origin,count,background,kinds,attributes,sampledAt,startedAt:now(),downloads,requestSequence:sequence,responseSequence:mainDocumentResponse()?.sequence??0};
  if(expect){
   const before=await expect.measure().catch(()=>null);
   const current=await probe();
   const sameSample=origin!==null&&current?.origin===origin&&current.count===count&&page.url()===mark.url&&
    !navigating.has(page.mainFrame?.());
   mark.expect={...expect,absent:sameSample?before?.map(result=>result.absent):null};
   Object.assign(mark,{url:page.url(),origin:current?.origin??null,count:current?.count??0,background:current?.background??0,
    kinds:current?.kinds??null,attributes:current?.attributes??null,sampledAt:current?.sampledAt??null,startedAt:now(),downloads,dispatchAt:performance.now(),requestSequence:sequence,
    responseSequence:mainDocumentResponse()?.sequence??0});
  }
  return mark;
 }

 const stillCurrent=async signals=>{
  const value=await probe(signals.all);
  return value!==null&&value.origin===signals.activity?.origin&&value.count===signals.activity?.count&&
    revision===signals.revision&&!navigating.has(page.mainFrame?.());
 };
 const proof=activity=>({url:page.url(),origin:activity.origin,total:total(activity)});
 const invalidate=()=>{confirmed=null;settledQuiet=null;expectedQuiet=null;};
 const rendered=signals=>Boolean(signals.stable&&signals.activity?.loading===false&&
   !signals.surface?.images&&!signals.surface?.fonts);
 const contentReady=signals=>rendered(signals)&&!signals.surface?.indicator&&!signals.requests;

 // Check the witness and the frame sample against the same document and mutation revision.
 // Failed or interrupted samples supply no evidence.
 const unmetAtDispatch=mark=>mark.expect?.witnesses;
 // Only witnesses proven absent at dispatch can ever verify this action.
 const canMeetExpectation=mark=>mark.expect?.absent?.every(Boolean)===true;
 // A witness only ends a wait once the page itself changed after the dispatch: a witness that a style rule reveals on
 // focus or hover can appear before a debounced handler has run, and its later work would go unreported.
 const changedSince=(mark,signals)=>Boolean(signals?.activity&&(signals.activity.count>mark.count||signals.activity.background>(mark.background??0)||page.url()!==mark.url||
  mark.origin!==null&&signals.activity.origin!==mark.origin));
 async function unmetExpected(mark,signals,deadline){
  const expect=mark.expect;
  if(!canMeetExpectation(mark)||!signals.activity||signals.navigation||!expect.inScope())
   return unmetAtDispatch(mark);
  if(performance.now()>=deadline)return expect.witnesses;
  const address=page.url();
  const results=await sample(expect.measure().catch(()=>null),deadline-performance.now());
  if(!results||page.isClosed?.()||performance.now()>=deadline||
     !await sample(stillCurrent(signals),deadline-performance.now())||performance.now()>=deadline||
     address!==page.url()||!expect.inScope())return expect.witnesses;
  return expect.witnesses.filter((_,i)=>!expect.absent[i]||!results[i]?.ready);
 }
 // The explicit witness window includes time spent dispatching and can only shorten the applicable deadline.
 const watchesExpected=mark=>mark.expect?.wait_ms!==undefined;
 const settleDeadline=(mark,start,maxMs)=>watchesExpected(mark)?
  Math.min(start+maxMs,mark.dispatchAt+mark.expect.wait_ms):start+maxMs;
 const expectationFacts=(expected,unmet)=>unmet===undefined?{}:expected?
  {expected:true}:{expected:false,unmet_witnesses:unmet};
 function expectedStable(signals){
  if(!signals.stable||!signals.activity?.domLoaded)return false;
  return signals.surface.framesAvailable||
   Math.min(signals.activity.idle,signals.readinessQuietFor)>=fallbackQuietMs;
 }

 // Settle early on corroborated frame and request evidence. Keep observing ambiguous
 // activity for a deferred dispatch, such as a debounced input or click.
 async function settle(mark,{quietMs,maxMs=3000,requestQuiet=false,allowExpected=signals=>changedSince(mark,signals)}={}){
  if(maxMs>0)invalidate();
  const began=now(),observationStart=performance.now(),deadline=settleDeadline(mark,observationStart,maxMs);
  const trackCause=trackSettleCause();
  const watchExpected=watchesExpected(mark);
  let ceiling=false,value=null,stillBusy=true,quietSince=null,unmet=unmetAtDispatch(mark),expected=false;
  try{
   for(;;){
    const sampleStart=performance.now();
    const remaining=deadline-sampleStart;
    if(page.isClosed?.()||(ceiling=(watchExpected||maxMs>0)&&remaining<=0))break;
    const signals=await readiness({since:mark.startedAt,mark,frames:maxMs>0,maxMs:maxMs>0?remaining:undefined});
    if(watchExpected&&!signals.activity&&(ceiling=performance.now()>=deadline))break;
    if(signals.activity)value=signals.activity;
    const changedDocument=signals.activity&&mark.origin!==null&&value.origin!==mark.origin;
    const changedRoute=page.url()!==mark.url;
    const completedAppRequest=lastAppCompletion?.sequence>mark.requestSequence&&
     signals.activity?.lastMutation>lastAppCompletion.completedAt&&
     (lastAppCompletion.origin===null||lastAppCompletion.origin===new URL(page.url()).origin);
    // A mutation alone may be focus, input reflection or other immediate dispatch feedback.
    // A file that has begun to arrive is the effect itself: nothing deferred is left to be waited for. What the page still does is.
    const downloaded=mark.downloads!==undefined&&downloads>mark.downloads;
    const conclusive=changedDocument||signals.activity&&value.count>mark.count&&(changedRoute||completedAppRequest);
    const hasFrames=signals.surface?.framesAvailable!==false;
    const fallback=hasFrames?(quietMs??(conclusive?0:fallbackQuietMs)):Math.max(quietMs??0,fallbackQuietMs);
    const mutationQuietLeft=fallback-(value?.idle??0);
    const requestQuietLeft=requestQuiet||!hasFrames?fallback-(now()-Math.max(lastRequestAt,began)):0;
    const quietLeft=Math.max(0,mutationQuietLeft,requestQuietLeft);
    const deferredLeft=quietMs===undefined&&!conclusive&&!downloaded?
     Math.max(0,observationStart+deferredEffectMs-sampleStart):0;
    const stable=signals.surface?contentReady(signals):
     Boolean(signals.activity?.loading===false&&quietMs!==undefined);
    const requests=inFlight()>0;
    stillBusy=!stable||signals.navigation||requests||quietLeft>0||deferredLeft>0;
    quietSince=stillBusy?null:quietSince??now();
    const confirmLeft=!signals.surface&&!requestQuiet&&quietMs>0&&quietSince!==null?
     Math.max(0,Math.min(quietMs,150)-(now()-quietSince)):0;
    const settled=!stillBusy&&confirmLeft===0;
    if(settled&&signals.surface&&!page.isClosed?.()){
     if(conclusive&&hasFrames)confirmed=proof(value);
     if(quietMs===undefined&&fallback===fallbackQuietMs&&requestQuiet)settledQuiet=proof(value);
    }
    if(mark.expect){
     unmet=await unmetExpected(mark,signals,deadline);
     expected=unmet.length===0&&expectedStable(signals)&&allowExpected(signals);
    }
    if(settled&&!watchExpected)break;
    if(expected){
     stillBusy=signals.activity.loading||inFlight()>0||!!(signals.surface?.indicator||signals.surface?.images||signals.surface?.fonts);
     // This tracker watched the document from dispatch until the caller's result appeared with nothing in flight. Unlike
     // settledQuiet this is one sample, not an observed quiet period: a later readiness check of the same unchanged
     // document counts earlier quiet only while every request clock, not just the same-origin one, has also been quiet.
     if(!stillBusy&&signals.surface&&hasFrames&&!page.isClosed?.())expectedQuiet=proof(value);
     break;
    }
    // Requests, request quiet, rendering, deferred effects, mutation quiet, then witnesses.
    trackCause(requests?"settle_requests":requestQuietLeft>0?"settle_request_quiet":
     !stable||signals.navigation?"settle_content":deferredLeft>0?"settle_deferred":
     mutationQuietLeft>0||confirmLeft>0?"settle_quiet":"settle_witness");
    if(page.isClosed?.()||!maxMs||(ceiling=performance.now()>=deadline))break;
    // A live renderer supplies the next frame pair. During a context replacement,
    // resume at the next lifecycle event. Explicit quiet checks can also wake at expiry.
    if(!hasFrames||watchExpected&&!signals.surface)await waitForProbe(signals.revision,deadline-performance.now());
    else if(!signals.surface)await waitForChange(signals.revision,
     Math.min(deadline-performance.now(),Math.max(quietLeft,deferredLeft,confirmLeft)||maxMs));
   }
  }finally{trackCause();}
  const url=page.url();
  const unreadable=value===null;
  const documentChanged=!unreadable&&mark.origin!==null&&value.origin!==mark.origin;
  const sameDocument=!unreadable&&mark.origin!==null&&value.origin===mark.origin;
  const response=mainDocumentResponse(value?.documentUrl);
  const facts={
   dispatched:true,
   ...expectationFacts(expected&&!page.isClosed?.(),unmet),
   document_changed:documentChanged,
   http_status:documentChanged&&response?.sequence>mark.responseSequence?response.status??null:null,
   // Also while the document cannot be read (a page that is busy): the address is known all the same.
   route_changed:!documentChanged&&url!==mark.url,
   dom_changed:!documentChanged&&value!==null&&domChanged(mark,value),
   loading:page.isClosed?.()?null:stillBusy,
   ...(page.isClosed?.()?{page_closed:true}:{}),
   url_before:mark.url,
   url_after:url,
   waited_ms:now()-mark.startedAt
  };
  if(ceiling)recordCeilingPending(maxMs,value,mark.requestSequence);
  return facts;
 }

 const onlyRepeats=({activity,surface,requests,navigation,readinessQuietFor})=>activity?.loading===false&&activity.repeats>=deferredEffectMs&&
  surface&&surface.framesAvailable&&(!surface.moving||surface.endless)&&!surface.images&&!surface.fonts&&!surface.indicator&&!requests&&!navigation&&
  readinessQuietFor>=fallbackQuietMs&&inFlight()===0;
 async function settleDestination(mark,{matches,rewritten=()=>false,maxMs,dispatchMs,waitForReady=false}){
  const deadline=settleDeadline(mark,performance.now(),maxMs);
  const trackCause=trackSettleCause();
  const watchExpected=watchesExpected(mark);
  let ceiling=false,url,readinessState,activity,activityAddress,activityRoute,ready=false,urlMs=null,unmet=unmetAtDispatch(mark),expected=false;
  const recordUrl=address=>{
   if(address!==mark.url&&urlMs===null)urlMs=Math.max(0,(lastRoute?.url===address?lastRoute.at:now())-mark.startedAt);
  };
  try{
   do{
    url=page.url();
    recordUrl(url);
    const remaining=Math.max(0,deadline-performance.now());
    if(page.isClosed?.())break;
    if(!watchExpected&&lastDownloadAt>=mark.startedAt&&url===mark.url&&!navigating.has(page.mainFrame?.()))break;
    const sampledRoute=lastRoute;
    const sampled=remaining?await readiness({since:-Infinity,maxMs:remaining,all:false}):null;
    if(watchExpected&&!sampled?.activity&&(ceiling=performance.now()>=deadline))break;
    readinessState=sampled;
    if(!readinessState){ceiling=remaining===0;break;}
    if(readinessState.activity){
     activity=readinessState.activity;
     activityAddress=activity.address??url;
     activityRoute=sampledRoute;
    }
    const routeAt=lastRoute?.url===url?lastRoute.at:mark.startedAt;
    const quietLeft=Math.max(0,fallbackQuietMs-Math.min(readinessState.readinessQuietFor,
      activity?.idle??0,now()-Math.max(mark.startedAt,routeAt)));
    ready=!page.isClosed?.()&&page.url()===url&&contentReady(readinessState)&&quietLeft===0;
    if(ready&&matches(url)){
     settledQuiet=proof(activity);
     if(readinessState.surface?.framesAvailable!==false)confirmed=settledQuiet;
    }
    if(mark.expect){
     unmet=await unmetExpected(mark,readinessState,deadline);
     expected=unmet.length===0&&page.url()===url&&matches(url)&&expectedStable(readinessState)&&
      !(mainDocumentResponse(activity?.documentUrl)?.status>=400);
     if(expected){
      // Same proof as an action that ended on its expected result, with every request settled, cross-origin included.
      if(activity&&contentReady(readinessState)&&readinessState.surface?.framesAvailable!==false&&activity.loading===false&&
         inFlight()===0&&!navigating.has(page.mainFrame?.())&&!page.isClosed?.())expectedQuiet=proof(activity);
      break;
     }
    }
    // A matched route is already conclusive. Report readiness if available without
    // holding the action behind unrelated resources or a slow application fetch.
    const matched=matches(url);
    // All that still moves is what has been changing in the same places over and over, on a document that has loaded and asks for
    // nothing. More waiting would run into the limit and say what can be said now: the page is there, and it is not at rest.
    if(!watchExpected&&!mark.expect&&waitForReady&&!ready&&page.url()===url&&matched&&onlyRepeats(readinessState))break;
    const destinationSettled=(page.url()===url&&matched&&!readinessState.navigation&&(!waitForReady||ready))||
     (!matched&&url!==mark.url&&ready);
    if(!watchExpected&&destinationSettled)break;
    // A link answered with a file starts a download in place of a document: once that navigation has ended and the page
    // kept its address, nothing will arrive and waiting only runs out the budget. The destination stays unverified; the
    // file transfer reports what was received.
    if(!watchExpected&&lastDownloadAt>=mark.startedAt&&url===mark.url&&!navigating.has(page.mainFrame?.()))break;
    const left=deadline-performance.now();
    const waitingForAddress=page.url()!==url||!matched&&url===mark.url;
    const contentPending=!contentReady(readinessState)||readinessState.navigation||waitingForAddress;
    const requestQuiet=readinessState.readinessQuietFor<fallbackQuietMs;
    trackCause(destinationSettled?"settle_witness":readinessState.requests?"settle_requests":
     requestQuiet?"settle_request_quiet":contentPending?"settle_content":quietLeft>0?"settle_quiet":"settle_witness");
    if(page.isClosed?.()||(ceiling=left<=0))break;
    // During the remaining quiet window, lifecycle and request events can invalidate the sample.
    if(!watchExpected&&!canMeetExpectation(mark)&&contentReady(readinessState)&&quietLeft>0&&(matched||url!==mark.url))
     await waitForChange(readinessState.revision,Math.min(left,quietLeft));
    // While the original address is still shown, wait for a navigation event.
    else if(watchExpected&&!readinessState.surface&&!waitingForAddress&&!readinessState.navigation)
     await waitForProbe(readinessState.revision,left);
    else if(page.url()===url&&(!matched&&url===mark.url||!readinessState.surface||readinessState.navigation))
     await waitForChange(readinessState.revision,left);
    else if(readinessState.surface?.framesAvailable===false)
     await waitForProbe(readinessState.revision,left);
    ceiling=!(performance.now()<deadline);
   }while(!ceiling);
  }finally{trackCause();}
  let lastUrl=page.url();
  if(!activity||activityAddress!==lastUrl||activityRoute!==lastRoute){
   // A frame sample can straddle a commit, even when the URL is restated by a reload.
   ready=expected=false;
   if(!page.isClosed?.()&&performance.now()<deadline){
    activityRoute=lastRoute;
    activity=await sample(probe(),deadline-performance.now());
    activityAddress=activity?.address??lastUrl;
    lastUrl=page.url();
   }
  }
  recordUrl(lastUrl);
  if(lastUrl!==url)ready=expected=false;
  if(activityAddress!==lastUrl||activityRoute!==lastRoute||page.isClosed?.())activity=null;
  const documentChanged=activity!=null&&mark.origin!==null&&activity.origin!==mark.origin;
  const response=mainDocumentResponse(activity?.documentUrl);
  const navigationPending=navigating.has(page.mainFrame?.());
  const pending=navigationPending||readinessState?.requests||readinessState?.surface?.indicator;
  const facts={
   ...expectationFacts(expected&&!page.isClosed?.(),unmet),
   document_changed:documentChanged,
   http_status:documentChanged&&response?.sequence>mark.responseSequence?response.status??null:null,
   route_changed:lastUrl!==mark.url,
   ...(!matches(lastUrl)&&rewritten(lastUrl)?{address_rewritten:true}:{}),
   dom_changed:!documentChanged&&activity!=null&&domChanged(mark,activity),
   loading:page.isClosed?.()?null:expected?!!(pending||activity?.loading||readinessState.surface.images||readinessState.surface.fonts):!ready,
   ...(page.isClosed?.()?{page_closed:true}:{}),
   url_before:mark.url,url_after:lastUrl,waited_ms:now()-mark.startedAt
  };
  const result={facts,outcome:facts.page_closed?"outcome_unverified":expected&&!(facts.http_status>=400)?"expected_result":navigationOutcome({matched:matches(lastUrl),changed:!navigationPending&&(lastUrl!==mark.url||documentChanged),
    pending,ready,dispatched:true,failed:facts.http_status>=400,rewritten:rewritten(lastUrl)}),
   phase_ms:{dispatch:dispatchMs,url_change:urlMs,ready:ready&&matches(lastUrl)?now()-mark.startedAt:null}};
  if(ceiling)recordCeilingPending(maxMs,activity,mark.requestSequence);
  return result;
 }

 function dispose(){
  page.off("request",onRequest);page.off("requestfinished",onFinished);page.off("requestfailed",onFailed);page.off("framenavigated",onNavigated);
  page.off("download",onDownload);
  for(const event of ["load","domcontentloaded","popup","close","crash"])page.off(event,changed);
  pending.clear();changed();
 }
 // What the page is doing right now, for a reader that wants to know whether what it just read can still change:
 // the document has not finished loading, or requests it started are still in flight. It never waits and never decides.
 async function loadingSignals(){
  const value=await probe();
  const signals=[];
  if(value!==null&&value.loading)signals.push("document_loading");
  if(inFlight()>0)signals.push("requests_in_flight");
  return signals;
 }
 // What an action brings can begin a while after it: a filter waits for more input before it asks, and until the answer is there the page
 // goes on showing what it had. Whoever reads a table then waits for that moment and for what was asked in it. The answer is whether the
 // page is still waiting for some of it.
 async function actionAnswered(maxMs,ended=()=>false){
  if(lastActionAt===null)return true;
  const acted=lastActionAt,deadline=performance.now()+maxMs;
  let until=acted+deferredRequestMs,asked=false;
  for(;;){
   const since=revision,at=now(),asks=[...pending].some(([request,started])=>started>=acted&&started<=until&&awaited(request,started,at)&&readinessRequest(request,page.url()));
   // What came with an answer is drawn a moment after it, or brings the next question.
   if(asked&&!asks)until=Math.max(until,at+150);
   asked=asks;
   if(!asks&&at>=until)return true;
   const left=deadline-performance.now();
   if(left<=0||ended()||page.isClosed?.())return !asks;
   await waitForChange(since,Math.min(left,200,asks?200:until-at));
  }
 }
 async function settleNetwork(maxMs,mark){
  const deadline=performance.now()+maxMs;
  const began=now();
  let unmet=mark?.expect?.witnesses,activity;
  const result=(quiet,expected=false)=>mark?{...expectationFacts(expected,unmet),waited_ms:now()-mark.startedAt}:quiet;
  for(;;){
   // This diagnostic wait has no effect evidence. Keep its original request-quiet interval.
   const quietLeft=300-(now()-Math.max(lastRequestAt,began));
   const busy=inFlight()>0;
   if(!mark&&!busy&&quietLeft<=0)return true;
   const remaining=deadline-performance.now();
   if(page.isClosed?.()||remaining<=0){
    const ended=result(false);
    if(remaining<=0)recordCeilingPending(maxMs,activity,mark?.requestSequence);
    return ended;
   }
   if(mark?.expect?.absent?.every(Boolean)){
    const signals=await readiness({since:mark.startedAt,mark,maxMs:remaining});
    activity=signals.activity??activity;
    unmet=await unmetExpected(mark,signals,deadline);
    if(unmet.length===0&&expectedStable(signals)&&changedSince(mark,signals))return result(false,true);
    if(!busy&&quietLeft<=0)return result(true);
    if(signals.surface?.framesAvailable===false||!signals.surface)
     await waitForProbe(signals.revision,deadline-performance.now());
   }else{
    if(!busy&&quietLeft<=0)return result(true);
    await waitForChange(revision,busy?remaining:Math.min(quietLeft,remaining));
   }
  }
 }
 function watchPopupNavigations(){
  const children=new Set();
  const onPopup=child=>{
   children.add(child);
   child.on("framenavigated",changed);
  };
  page.on("popup",onPopup);
  return ()=>{
   page.off("popup",onPopup);
   for(const child of children)child.off("framenavigated",changed);
  };
 }
 return Object.freeze({longRunning,actionAnswered,mainNavigation:()=>navigating.get(page.mainFrame?.()),watchPopupNavigations,begin,settle,settleDestination,settleNetwork,recordCeilingPending,inFlight,loadingSignals,readiness,stillCurrent,waitForChange,
  eventRevision:()=>revision,
  waitForProbe,invalidate,
  dispatched:mark=>{if(mark){lastActionAt=mark.startedAt;lastDispatchSequence=mark.requestSequence;invalidate();}},dispose});
}
