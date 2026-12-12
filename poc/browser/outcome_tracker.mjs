// Action outcome facts for one page. Reports what was observed after a native dispatch; it never decides that
// an action "succeeded". Facts: document_changed (new document), route_changed (same document, new URL),
// dom_changed (mutations were seen), loading (requests in flight or mutations inside the quiet period).
// A same-document History API change fires framenavigated but does not change performance.timeOrigin, so the
// time origin, not the navigation event, separates a route change from a document change.
const ignoredTypes=new Set(["websocket","eventsource","media","ping"]);
const observer=`(()=>{const key="__isocOutcome";if(window[key])return window[key].count;
const state={count:0,last:performance.now()};const stamp=()=>{state.count+=1;state.last=performance.now();};
new MutationObserver(stamp).observe(document,{subtree:true,childList:true,attributes:true,characterData:true});
window[key]=state;return 0;})()`;
const read=`(()=>{const s=window.__isocOutcome;return {origin:performance.timeOrigin,documentUrl:performance.getEntriesByType("navigation")[0]?.name,count:s?s.count:-1,idle:s?performance.now()-s.last:-1,loading:document.readyState!=="complete"};})()`;

export function createOutcomeTracker(page,{staleRequestMs=15000,now=()=>Date.now(),mainDocumentResponse=()=>null}={}){
 const pending=new Map();
 // When a request the tracker counts last started or ended. An action that asks for request quiet is settled only
 // after quietMs without any, so a request an event handler or a debounce timer starts a moment after the dispatch is
 // still seen; the window is the tracker's own quiet period, not a second wait after it.
 let lastRequestAt=now();
 // Frames that asked for a new document and have not committed it yet. framenavigated also fires for History API and
 // hash changes, which keep the document and its requests, so only a frame in this set abandons its requests.
 const navigating=new WeakSet();
 const navigationFrame=request=>{
  try{if(request.isNavigationRequest?.()===true)return request.frame();}catch{}
  return null;
 };
 const onRequest=request=>{
  if(ignoredTypes.has(request.resourceType()))return;
  pending.set(request,now());lastRequestAt=now();
  const frame=navigationFrame(request);
  if(frame!==null&&typeof frame==="object")navigating.add(frame);
 };
 const onDone=request=>{if(pending.delete(request))lastRequestAt=now();};
 const onFailed=request=>{
  // A cancelled or failed navigation commits nothing, so it must not mark the frame for a later same-document change.
  const frame=navigationFrame(request);
  if(frame!==null&&typeof frame==="object")navigating.delete(frame);
  onDone(request);
 };
 // A navigating frame abandons its own subresource requests; Chromium does not always report them as finished or
 // failed, so they would otherwise count as in flight until the stale cutoff.
 const onNavigated=frame=>{
  if(!navigating.has(frame))return;
  navigating.delete(frame);
  for(const request of [...pending.keys()]){
   if(request.resourceType()==="document")continue;
   let owner=null;
   try{owner=request.frame();}catch{}
   if(owner===null||owner===frame)pending.delete(request);
  }
 };
 page.on("request",onRequest);page.on("requestfinished",onDone);page.on("requestfailed",onFailed);page.on("framenavigated",onNavigated);
 const inFlight=()=>{
  const cutoff=now()-staleRequestMs;
  let count=0;
  for(const [request,started] of pending){
   if(started<cutoff)continue;
   count+=1;void request;
  }
  return count;
 };
 const probe=async()=>{
  try{return await page.evaluate(read);}catch{return null;}
 };

 // Call immediately before the native dispatch.
 async function begin(){
  let origin=null,count=0;
  try{await page.evaluate(observer);const value=await page.evaluate(read);origin=value.origin;count=value.count;}catch{}
  return {url:page.url(),origin,count,startedAt:now(),responseSequence:mainDocumentResponse()?.sequence??0};
 }

 // Call after the dispatch. Waits for a quiet period (no request in flight, no mutation) or maxMs.
 async function settle(mark,{quietMs=400,maxMs=3000,requestQuiet=false}={}){
  const began=now(),deadline=began+maxMs;
  const requestsQuiet=()=>!requestQuiet||now()-Math.max(lastRequestAt,began)>=quietMs;
  let value=null,quietSince=null;
  for(;;){
   value=await probe();
   const busy=inFlight()>0||!requestsQuiet()||(value!==null&&(value.loading||(value.idle>=0&&value.idle<quietMs)));
   if(busy)quietSince=null;else{
    quietSince??=now();
    // With request quiet both clocks already measure a duration of quietMs, so no further confirmation is added.
    if(requestQuiet||now()-quietSince>=Math.min(quietMs,150))break;
   }
   if(now()>=deadline)break;
   await new Promise(resolve=>setTimeout(resolve,50));
  }
  const url=page.url();
  const unreadable=value===null;
  const documentChanged=mark.origin===null?url!==mark.url:(unreadable||value.origin!==mark.origin);
  const sameDocument=!documentChanged;
  const stillBusy=inFlight()>0||!requestsQuiet()||(value!==null&&(value.loading||(value.idle>=0&&value.idle<quietMs)));
  const response=mainDocumentResponse(value?.documentUrl);
  return {
   dispatched:true,
   document_changed:documentChanged,
   http_status:documentChanged&&response?.sequence>mark.responseSequence?response.status??null:null,
   route_changed:sameDocument&&url!==mark.url,
   dom_changed:!documentChanged&&value!==null&&value.count>mark.count,
   loading:stillBusy,
   url_before:mark.url,
   url_after:url,
   waited_ms:now()-mark.startedAt
  };
 }

 function dispose(){
  page.off("request",onRequest);page.off("requestfinished",onDone);page.off("requestfailed",onFailed);page.off("framenavigated",onNavigated);
  pending.clear();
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
 return Object.freeze({begin,settle,inFlight,loadingSignals,dispose});
}
