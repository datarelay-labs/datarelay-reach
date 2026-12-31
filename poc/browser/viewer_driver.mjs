// The page-facing half of a human viewer lease: screencast, input injection, IME composition, tab list and switch, viewport
// resize and restore, readiness, return-control verification. It owns no HTTP and no owner identity. The Gateway half
// (mcp/native_human_channel.mjs) authenticates the person, frames the stream and maps these answers to HTTP; A1-2c moves
// this file into the Browser Worker so frames and input never pass the Node Core. Every method answers with the HTTP status
// number the Gateway forwards, so the mapping is identical in process and across the worker boundary.
import {randomUUID} from "node:crypto";
import {nearly,sharedViewport} from "./shared_viewport.mjs";

const idPattern=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const refusedInput=Symbol("refused viewer input");
// The click was aimed at a picture that is no longer the current one. It is refused for good: the viewer must show the
// person the new picture and let them aim again, never replay it.
const staleInput=Symbol("stale viewer input");
// The page the input was aimed at has gone meanwhile (it went on to another site, or its window closed). It was not carried out, and
// there is nothing left to carry it out on.
const goneInput=Symbol("viewer input for a page that went on");
const closedInput=Symbol("viewer input whose window closed while it was sent");
const frameLimit=4*1024*1024, inputLimit=32;
const allowedKey=new Set(["Tab","Shift+Tab","Enter","Escape","Backspace","Delete","ArrowLeft","ArrowRight",
  "ArrowUp","ArrowDown","Home","End","Space","Control+a","Shift+ArrowLeft","Shift+ArrowRight","Shift+Home","Shift+End"]);
const cursorStyle=new Set(["text","pointer","wait","not-allowed","crosshair","grab"]);
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
// A half-built syllable of the person's input method (IME) is shown at the product as a real composition, so a
// Korean word appears while it is typed instead of one syllable behind. One session per page; a failed attempt is retried next time.
const compositionLimit=512;
const inputMethods=new WeakMap();
// Pages that hold a preview right now. Typed text that arrives then is the commit of that composition and replaces it; typed as
// key events it would sit next to the preview (a Latin commit such as pinyin or romaji would appear twice).
const composing=new WeakSet();
function inputMethod(page){
  let session=inputMethods.get(page);
  if(!session){
    session=Promise.resolve().then(()=>page.context().newCDPSession(page));
    inputMethods.set(page,session);
    session.catch(()=>{if(inputMethods.get(page)===session)inputMethods.delete(page);});
  }
  return session;
}
// A session that has died is dropped, so the next preview makes a new one instead of failing for the rest of the page's life.
async function inputMethodSend(page,method,params){
  const session=inputMethod(page);
  try{return await (await session).send(method,params);}
  catch(error){if(inputMethods.get(page)===session)inputMethods.delete(page);throw error;}
}

export function createViewerDriverHost({note=()=>{}}={}){
 const active=new Set();
 // One person at a time controls a page: a second lease would let two viewers (or a viewer and a stale one) drive and
 // resize the same browser, and restore each other's viewport.
 const pagesOf=target=>new Set([target.page,...(target.tabs?.list?.()??[]).map(tab=>tab.page)]);

 function attach({page,tabs=null,signal,returnControl,ready=null,loadIssue=null,cancelSignIn=null,onEnded=null}){
   if(!page||!(signal instanceof AbortSignal)||signal.aborted||typeof returnControl!=="function"||
      (ready!==null&&typeof ready!=="function")||(loadIssue!==null&&typeof loadIssue!=="function")||
      (cancelSignIn!==null&&typeof cancelSignIn!=="function"))throw Error("Trusted human lease required");
   const wanted=pagesOf({page,tabs});
   for(const other of active)
     if(other.enabled&&[...pagesOf(other)].some(candidate=>wanted.has(candidate)))throw Error("Trusted human lease required");
   const entry={page,tabs,selected:tabs?.find(page)??tabs?.list()[0],epoch:0,navigation:0,signal,returnControl,ready,loadIssue,cancelSignIn,
     availability:new AbortController(),enabled:true,returning:false,inputTail:Promise.resolve(),pendingInputs:0,stream:null,cancel:null,
     resized:new Map(),viewportFailure:false,streams:new Map()};
   entry.untrack=tabs?.subscribe((changed,removed)=>{
     if(changed!==entry.selected)return;
     entry.navigation++;
     entry.nextReadiness=0;
     // A navigation that stays on the origin the person is looking at (a sign-in moving from the name step to the
     // password step) keeps the picture, the stream and input already on its way: the origin they aimed at is unchanged.
     // Readiness is still asked again. Leaving that origin, or losing the tab, starts over with a new picture, and only
     // an open stream of this very tab is kept.
     const kept=entry.stream;
     if(!removed&&kept?.open()&&kept.tab===changed&&changed.origin!==null&&changed.origin===kept.origin)return;
     entry.epoch++;
     if(removed)entry.selected=tabs.get(changed.opener)??tabs.list()[0];
     void entry.stream?.stop().catch(()=>{});
   });
   active.add(entry);
   entry.cancel=()=>{void end(entry);};
   signal.addEventListener("abort",entry.cancel,{once:true});

   function end(target){
     if(target.closing)return target.closing;
     target.enabled=false;
     active.delete(target);
     try{onEnded?.();}catch{}
     target.signal.removeEventListener("abort",target.cancel);
     target.availability.abort();
     target.untrack?.();
     let deadline;
     // The AI gets its viewport back even when the stream could not be stopped cleanly; hand-back then still reports the failure.
     // A syllable still being composed when the person leaves must not stay in the product's field, and the next person's
     // first text must be typed, not inserted as if it replaced a composition.
     const clearCompositions=async()=>{
       for(const candidate of new Set([target.page,...(target.tabs?.list?.()??[]).map(tab=>tab.page)])){
         if(!composing.delete(candidate))continue;
         try{await inputMethodSend(candidate,"Input.imeSetComposition",{text:"",selectionStart:0,selectionEnd:0});}catch{}
       }
     };
     const drained=target.inputTail.then(clearCompositions).then(()=>target.stream?.stop()).then(()=>true,()=>false)
       .then(async stopped=>{await restoreViewports(target,stopped&&!target.streamFailure);return stopped&&!target.streamFailure&&!target.viewportFailure;})
       .catch(()=>false);
     target.closing=Promise.race([drained,new Promise(resolve=>{
       deadline=setTimeout(()=>resolve(false),5000);
       deadline.unref?.();
     })]).finally(()=>clearTimeout(deadline));
     return target.closing;
   }
   // After a clean hand-back the AI goes on at the size the person saw, so that the page does not move under either of them. A lease that
   // ends in any other way leaves the page as it was found.
   async function restoreViewports(target,clean){
     if(clean&&target.keepViewport){target.resized.clear();return;}
     for(const [candidate,original] of target.resized){
       target.resized.delete(candidate);
       try{
         const current=candidate.viewportSize?.();
         if(current?.width!==original.width||current?.height!==original.height)await candidate.setViewportSize(original);
       }catch{if(!candidate.isClosed?.())target.viewportFailure=true;}
     }
   }
   function queueInput(operation){
     if(!entry.enabled||entry.returning||entry.pendingInputs>=inputLimit)return null;
     entry.pendingInputs++;
     const task=entry.inputTail.then(()=>entry.enabled?operation():undefined);
     entry.inputTail=task.then(()=>{},()=>{}).finally(()=>{entry.pendingInputs--;});
     return task;
   }
   function readiness({fresh=false}={}){
     if(!entry.ready)return Promise.resolve(true);
     if(entry.readinessPending){
       if(!fresh)return entry.readinessPending;
       return entry.readinessPending.then(()=>readiness({fresh:true}));
     }
     if(!fresh&&Date.now()<entry.nextReadiness)return Promise.resolve(entry.lastReadiness);
     let overtaken=false;
     entry.readinessPending=entry.inputTail.then(async()=>{
       const selected=entry.selected,epoch=entry.epoch,navigation=entry.navigation;
       const ready=entry.enabled&&!entry.signal.aborted&&(!entry.tabs||!!selected)&&
         await entry.ready(selected?.page)===true;
       overtaken=entry.epoch!==epoch||entry.navigation!==navigation;
       return ready&&entry.enabled&&!entry.signal.aborted&&!overtaken;
     }).catch(()=>false).then(ready=>{
       entry.lastReadiness=ready;
       // An answer that a navigation overtook is not kept: the next poll asks the page again.
       entry.nextReadiness=overtaken?0:Date.now()+1000;
       entry.readinessPending=null;
       return ready;
     });
     return entry.readinessPending;
   }

   // Starts the screencast of the selected tab. `onFrame({data,width,height})` receives each valid JPEG frame and `onStopped()`
   // is called once when the stream ends for any reason. The Gateway counts what it wrote and tells the driver with `wrote`.
   function openStream({onFrame,onStopped}){
     if(entry.returning||entry.switching||entry.tabs&&!entry.selected)return {status:409};
     if(entry.streamFailure)return {status:502};
     if(entry.stream){note("stream_busy");return {status:409};}
     const page=entry.selected?.page??entry.page;
     if(typeof page.screencast?.start!=="function"||typeof page.screencast?.stop!=="function")return {status:502};
     const streamId=randomUUID(),selected=entry.selected,epoch=entry.epoch;
     const current=()=>entry.epoch===epoch&&entry.selected===selected;
     let closed=false,sequence=0,painted=false,cleanup;
     const began=Date.now();
     const stop=()=>{
       if(cleanup)return cleanup;
       closed=true;
       // The Gateway ends its response now, before the engine finishes stopping.
       try{onStopped?.();}catch{}
       cleanup=started.catch(()=>{}).then(()=>page.screencast.stop()).catch(error=>{
         if(selected&&entry.tabs.get(selected.id)!==selected)return;
         entry.streamFailure=true;
         throw error;
       }).finally(()=>{
         if(entry.stream===stream)entry.stream=null;
       });
       return cleanup;
     };
     const offer=({data,viewportWidth:width,viewportHeight:height})=>{
       if(closed||!current()||!entry.enabled||!Buffer.isBuffer(data)||data.length<2||data.length>frameLimit||
          data.readUInt16BE()!==0xffd8||![width,height].every(n=>Number.isInteger(n)&&n>0&&n<=65535))return;
       onFrame({data,width,height});
     };
     const stream={stop,tab:selected,origin:selected?selected.origin??null:undefined,open:()=>!closed,current,
       // `sequence` is the number of frames the Gateway has written; a painted acknowledgement may not run ahead of it.
       wrote:count=>{sequence=count;},
       accept:id=>!closed&&current()&&painted&&id===streamId,
       paint:(id,frame)=>{
         if(closed||!current()||id!==streamId||frame>sequence)return false;
         if(!painted){painted=true;note("first_painted",{ms:Date.now()-began,frames:frame});}
         return true;
       }};
     entry.stream=stream;
     entry.streams.set(streamId,epoch);
     if(entry.streams.size>16)entry.streams.delete(entry.streams.keys().next().value);
     // The engine's default frame is 800 px wide whatever the viewport, which the viewer then stretches. Ask for the
     // viewport's own pixels so the human sees the sign-in page sharply.
     const view=typeof page.viewportSize==="function"?page.viewportSize():null;
     const size=Number.isInteger(view?.width)&&Number.isInteger(view?.height)&&view.width>0&&view.height>0?{width:view.width,height:view.height}:null;
     const started=Promise.resolve().then(()=>page.screencast.start({onFrame:offer,...(size?{size}:{})}));
     void started.catch(()=>{void stop().catch(()=>{});});
     return {status:200,streamId,stream,tabId:entry.tabs?selected.id:undefined,tabOrigin:entry.tabs?selected.origin??"":undefined};
   }
   function paint(input){
     if(!entry.enabled||entry.signal.aborted)return 404;
     if(!exact(input,["stream","sequence"])||typeof input.stream!=="string"||!idPattern.test(input.stream)||
        !Number.isInteger(input.sequence)||input.sequence<1||input.sequence>0xffffffff)return 422;
     return entry.stream?.paint(input.stream,input.sequence)?204:409;
   }
   async function switchTab(input){
     if(!entry.enabled||!entry.tabs)return 404;
     if(!exact(input,["id"])||typeof input.id!=="string"||!idPattern.test(input.id))return 422;
     const selected=entry.tabs.get(input.id);
     if(!selected)return 409;
     const task=queueInput(async()=>{
       if(entry.tabs.get(input.id)!==selected)return false;
       if(entry.selected===selected)return true;
       entry.switching=true;
       try{
         await entry.stream?.stop();
         if(!entry.enabled||entry.tabs.get(input.id)!==selected)return false;
         entry.selected=selected;
         entry.epoch++;
         entry.nextReadiness=0;
         return true;
       }finally{entry.switching=false;}
     });
     try{return task&&await task?204:409;}
     catch{return 502;}
   }
   async function viewport(input){
     if(!entry.enabled||entry.signal.aborted)return 404;
     if(!exact(input,["width","height"])||![input.width,input.height].every(Number.isSafeInteger)||input.width<1||input.height<1)return 422;
     const target=sharedViewport(input);
     try{
       const task=queueInput(async()=>{
         const page=entry.selected?.page??entry.page,current=page.viewportSize?.();
         if(!current||typeof page.setViewportSize!=="function")return false;
         if(nearly(current,target))return true;
         if(!entry.resized.has(page))entry.resized.set(page,{width:current.width,height:current.height});
         await page.setViewportSize(target);
         note("viewport_resized",target);
         // The running stream was sized for the old viewport; the viewer reconnects to one that carries the new pixels.
         await entry.stream?.stop();
         return true;
       });
       if(!task)return 409;
       const applied=await task;
       if(!entry.enabled||entry.signal.aborted)return 404;
       return applied?204:422;
     }catch{return 502;}
   }
   async function input(body,acknowledged){
     if(!entry.enabled||entry.signal.aborted)return {status:404};
     const selected=entry.selected,epoch=entry.epoch,stream=entry.stream;
     const page=selected?.page??entry.page,view=page.viewportSize();
     if(!view)return {status:422};
     let invoke;
     // A point may carry the picture size the person clicked on; a picture taken before a resize must not land elsewhere.
     const sized=exact(body,["kind","x","y","w","h"])&&[body.w,body.h].every(Number.isSafeInteger);
     const point=(exact(body,["kind","x","y"])||sized)&&[body.x,body.y].every(Number.isSafeInteger)&&
        body.x>=0&&body.y>=0&&body.x<view.width&&body.y<view.height;
     const stale=()=>{
       if(!sized)return false;
       const now=page.viewportSize();
       return now?.width!==body.w||now?.height!==body.h;
     };
     if(point&&body.kind==="click")invoke=()=>stale()?staleInput:page.mouse.click(body.x,body.y);
     if(point&&body.kind==="move")invoke=async()=>{
       if(stale())return staleInput;
       await page.mouse.move(body.x,body.y);
       const cursor=await page.evaluate(({x,y})=>{
         const element=document.elementFromPoint(x,y);
         return element?getComputedStyle(element).cursor:null;
       },{x:body.x,y:body.y});
       return cursorStyle.has(cursor)?cursor:"default";
     };
     if(exact(body,["kind","key"])&&body.kind==="key"&&allowedKey.has(body.key))invoke=()=>page.keyboard.press(body.key);
     if(exact(body,["kind","text"])&&body.kind==="text"&&typeof body.text==="string"&&body.text.length<=2048&&
        !/[\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(body.text))invoke=async()=>{
         // Lines and tabs of a pasted text are text: the keys of these names would send a form or leave the field.
         if(!composing.has(page))return /[\t\n]/u.test(body.text)?page.keyboard.insertText(body.text):page.keyboard.type(body.text);
         composing.delete(page);
         await inputMethodSend(page,"Input.insertText",{text:body.text});
       };
     if(exact(body,["kind","text"])&&body.kind==="compose"&&typeof body.text==="string"&&body.text.length<=compositionLimit&&
        !/[\x00-\x1f\x7f-\x9f]/u.test(body.text))
       invoke=async()=>{
         await inputMethodSend(page,"Input.imeSetComposition",{text:body.text,selectionStart:body.text.length,selectionEnd:body.text.length});
         if(body.text)composing.add(page);else composing.delete(page);
       };
     if(exact(body,["kind","pixels"])&&body.kind==="scroll"&&Number.isSafeInteger(body.pixels)&&Math.abs(body.pixels)<=1600)
       invoke=()=>page.mouse.wheel(0,body.pixels);
     if(!invoke)return {status:422};
     try{
       const current=()=>!entry.tabs||entry.epoch===epoch&&entry.selected===selected&&
         stream===entry.stream&&stream?.accept(acknowledged);
       const over=()=>entry.streams.has(acknowledged)&&entry.streams.get(acknowledged)!==entry.epoch;
       if(!current())return {status:over()?410:409};
       const task=queueInput(async()=>{
         if(!current())return over()?goneInput:refusedInput;
         try{return await invoke();}
         // A sign-in window that closes itself on Enter took the Enter as a rule. Whether it did cannot be proven, so the person is told
         // that the window closed; there is nothing left to send it to again.
         catch(error){if(["click","key"].includes(body.kind)&&page.isClosed?.()&&!entry.signal.aborted)return closedInput;throw error;}
       });
       if(!task)return {status:409};
       const output=await task;
       if(!entry.enabled||entry.signal.aborted)return {status:404};
       if(output===staleInput)return {status:412};
       if(output===closedInput)return {status:202};
       if(output===goneInput)return {status:410};
       if(output===refusedInput)return {status:409};
       if(body.kind==="move")return {status:200,cursor:output};
       return {status:204};
     }catch{return {status:502};}
   }
   async function giveBack(){
     if(!entry.enabled||entry.signal.aborted)return 404;
     if(entry.returning)return 409;
     entry.returning=true;
     let original=null,clean=false;
     const selected=entry.selected,epoch=entry.epoch,navigation=entry.navigation;
     try{
       const ready=await readiness({fresh:true});
       if(!entry.enabled||entry.signal.aborted)return 404;
       if(!ready||entry.epoch!==epoch||entry.navigation!==navigation)return 425;
       original=new Map(entry.resized);
       entry.keepViewport=true;
       const complete=await end(entry);
       const verified=await entry.returnControl(selected?.page);
       clean=complete&&verified===true;
       return clean?204:409;
     }catch{return 409;}
     finally{
       // The size the person saw stays only when the page is the AI's again. After any other end the page is as it was found.
       if(original&&!clean){
         entry.keepViewport=false;
         for(const [candidate,size] of original)if(!entry.resized.has(candidate))entry.resized.set(candidate,size);
         await restoreViewports(entry,false).catch(()=>{});
       }
       entry.returning=false;
     }
   }
   async function cancel(){
     if(!entry.enabled||entry.signal.aborted||!entry.cancelSignIn)return 404;
     const drained=end(entry);
     try{
       await entry.cancelSignIn();
       await drained;
       return 204;
     }catch{return 409;}
   }
   return Object.freeze({
     live:()=>entry.enabled&&!entry.signal.aborted,
     // Aborted when the lease ends, so a route that waits on it stops waiting.
     signal:entry.availability.signal,
     hasTabs:()=>!!entry.tabs,
     tabs:()=>entry.tabs?{selected:entry.selected?.id??null,tabs:entry.tabs.list().map(({id,origin})=>({id,origin}))}:null,
     loadIssue:()=>entry.loadIssue?.(),
     readiness,openStream,paint,switchTab,viewport,input,giveBack,cancel,
     end:()=>end(entry),
     streamFailed:()=>entry.streamFailure===true
   });
 }
 return Object.freeze({attach,activeCount:()=>active.size});
}
