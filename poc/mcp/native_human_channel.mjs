// Same Gateway HTTP surface, independently authenticated by the trusted
// deployment. Login frames and input are never attached to an MCP binding.
import express from "express";
import {genericLoginHtml,loginCss,loginHtml,loginScriptFor,viewerHeartbeatMs} from "./native_login_view.mjs";
import {randomUUID} from "node:crypto";

const idPattern=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const refusedInput=Symbol("refused viewer input");
// The click was aimed at a picture that is no longer the current one. It is refused for good: the viewer must show the
// person the new picture and let them aim again, never replay it.
const staleInput=Symbol("stale viewer input");
const frameLimit=4*1024*1024, inputLimit=32;
// The person's window sets the browser viewport while they hold control; never smaller than a desktop layout, never beyond QHD.
const viewportMin={width:1024,height:576}, viewportMax={width:2560,height:1440};
// The engine encodes frames in even pixels; an even viewport keeps every frame exactly as large as the viewport.
const between=(value,low,high)=>{const bounded=Math.min(high,Math.max(low,value));return bounded-bounded%2;};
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

export function createNativeHumanChannel({origin,authorizeOwner,continueUrl=null,onDiagnostic=null}){
 const browserOrigin=new URL(origin);
 if(browserOrigin.protocol!=="https:"||browserOrigin.origin!==origin||typeof authorizeOwner!=="function")
   throw Error("Trusted human origin and authenticator required");
 const loginScript=loginScriptFor(continueUrl);
 const genericLoginScript=loginScriptFor(continueUrl,true);
 const secondaryLoginScript=loginScriptFor(null,true);
 const router=express.Router(),active=new Map();
 let missNotes=0;const leaseShape=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
 let closed=false;
 // Secret-free viewer lifecycle (names and counters only), so a stuck sign-in can be explained from the service log.
 const note=(reason,fields={})=>{
   if(typeof onDiagnostic!=="function")return;
   const safe={};
   for(const [key,value] of Object.entries(fields))if(Number.isSafeInteger(value)&&value>=0)safe[key]=value;
   try{onDiagnostic({kind:"viewer",reason,...safe});}catch{}
 };
 router.use((_req,res,next)=>{
   res.set({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff",
     "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});
   next();
 });
 function end(entry){
   if(entry.closing)return entry.closing;
   entry.enabled=false;
   if(active.get(entry.id)===entry)active.delete(entry.id);
   entry.signal.removeEventListener("abort",entry.cancel);
   entry.availability.abort();
   entry.untrack?.();
   let deadline;
   // The AI gets its viewport back even when the stream could not be stopped cleanly; hand-back then still reports the failure.
   // A syllable still being composed when the person leaves must not stay in the product's field, and the next person's
   // first text must be typed, not inserted as if it replaced a composition.
   const clearCompositions=async()=>{
     for(const page of new Set([entry.page,...(entry.tabs?.list?.()??[]).map(tab=>tab.page)])){
       if(!composing.delete(page))continue;
       try{await inputMethodSend(page,"Input.imeSetComposition",{text:"",selectionStart:0,selectionEnd:0});}catch{}
     }
   };
   const drained=entry.inputTail.then(clearCompositions).then(()=>entry.stream?.stop()).then(()=>true,()=>false)
     .then(async stopped=>{await restoreViewports(entry);return stopped&&!entry.streamFailure&&!entry.viewportFailure;})
     .catch(()=>false);
   entry.closing=Promise.race([drained,new Promise(resolve=>{
     deadline=setTimeout(()=>resolve(false),5000);
     deadline.unref?.();
   })]).finally(()=>clearTimeout(deadline));
   return entry.closing;
 }
 // The AI works at the viewport it had before the person's window resized it; give that back before hand-back is verified.
 async function restoreViewports(entry){
   for(const [page,original] of entry.resized){
     entry.resized.delete(page);
     try{
       const current=page.viewportSize?.();
       if(current?.width!==original.width||current?.height!==original.height)await page.setViewportSize(original);
     }catch{if(!page.isClosed?.())entry.viewportFailure=true;}
   }
 }
 function attach({page,tabs=null,signal,owner,returnControl,ready=null,loadIssue=null,cancelSignIn=null,secondary=false,generic=false,origin:siteOrigin=null}){
   if(closed||!page||!(signal instanceof AbortSignal)||signal.aborted||typeof owner!=="string"||!owner||
      typeof returnControl!=="function"||(ready!==null&&typeof ready!=="function")||
      (loadIssue!==null&&typeof loadIssue!=="function")||
      (cancelSignIn!==null&&typeof cancelSignIn!=="function")||
      (siteOrigin!==null&&!(typeof siteOrigin==="string"&&/^https:\/\/[A-Za-z0-9.:\[\]-]{1,255}$/u.test(siteOrigin))))throw Error("Trusted human lease required");
   // One person at a time controls a page: a second lease would let two viewers (or a viewer and a stale one) drive and
   // resize the same browser, and restore each other's viewport.
   const pagesOf=target=>new Set([target.page,...(target.tabs?.list?.()??[]).map(tab=>tab.page)]);
   const wanted=pagesOf({page,tabs});
   for(const other of active.values())
     if(other.enabled&&[...pagesOf(other)].some(candidate=>wanted.has(candidate)))throw Error("Trusted human lease required");
   const id=randomUUID(),entry={id,page,tabs,selected:tabs?.find(page)??tabs?.list()[0],epoch:0,navigation:0,signal,owner,returnControl,ready,loadIssue,cancelSignIn,secondary,generic,siteOrigin,
     availability:new AbortController(),created:Date.now(),enabled:true,returning:false,inputTail:Promise.resolve(),pendingInputs:0,stream:null,cancel:null,resized:new Map(),viewportFailure:false};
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
   entry.cancel=()=>{void end(entry);};
   active.set(id,entry);
   signal.addEventListener("abort",entry.cancel,{once:true});
   return Object.freeze({id,signal:entry.availability.signal,revoke:()=>end(entry),close:()=>end(entry)});
 }
 async function admitted(req){
   const id=req.params.id;
   if(closed||typeof id!=="string"||!idPattern.test(id))return null;
   const entry=active.get(id);
   if(!entry?.enabled||entry.signal.aborted)return null;
   try{
     if(await authorizeOwner(req)!==entry.owner||closed||active.get(id)!==entry||!entry.enabled||entry.signal.aborted)return null;
     return entry;
   }catch{return null;}
 }
 function queueInput(entry,operation){
   if(!entry.enabled||entry.returning||entry.pendingInputs>=inputLimit)return null;
   entry.pendingInputs++;
   const task=entry.inputTail.then(()=>entry.enabled?operation():undefined);
   entry.inputTail=task.then(()=>{},()=>{}).finally(()=>{entry.pendingInputs--;});
   return task;
 }
 function readiness(entry,{fresh=false}={}){
   if(!entry.ready)return Promise.resolve(true);
   if(entry.readinessPending){
     if(!fresh)return entry.readinessPending;
     return entry.readinessPending.then(()=>readiness(entry,{fresh:true}));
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

 function streamFrames(entry,req,res){
   const streamId=randomUUID(),selected=entry.selected,epoch=entry.epoch,page=selected?.page??entry.page;
   const current=()=>entry.epoch===epoch&&entry.selected===selected;
   let latest,waiting=false,closed=false,sequence=0,cleanup,bytes=0,offered=0,drains=0;
   const began=Date.now();
   note("stream_started");
   const stop=()=>{
     if(cleanup)return cleanup;
     note("stream_closed",{frames:sequence,offered,bytes,drains,ms:Date.now()-began});
     closed=true;
     latest=null;
     clearInterval(heartbeat);
     res.off("drain",flush);
     cleanup=started.catch(()=>{}).then(()=>page.screencast.stop()).catch(error=>{
       if(selected&&entry.tabs.get(selected.id)!==selected)return;
       entry.streamFailure=true;
       throw error;
     }).finally(()=>{
       if(entry.stream===stream)entry.stream=null;
     });
     res.destroy();
     return cleanup;
   };
   const fail=()=>{void stop().catch(()=>{});};
   async function flush(){
     if(waiting||closed||!latest||res.writableNeedDrain)return;
     waiting=true;
     try{
       if(await admitted(req)!==entry||closed||!current()||res.destroyed)return fail();
       const {data,width,height}=latest;
       latest=null;
       const frame=Buffer.allocUnsafe(12+data.length);
       frame.writeUInt32BE(data.length,0);
       frame.writeUInt32BE(data.length?++sequence:sequence,4);
       frame.writeUInt16BE(width,8);
       frame.writeUInt16BE(height,10);
       data.copy(frame,12);
       res.write(frame);
       bytes+=frame.length;
       if(data.length&&sequence===1)note("first_frame",{ms:Date.now()-began,bytes:frame.length,width,height});
     }catch{fail();}
     finally{
       waiting=false;
       if(latest&&!closed&&!res.writableNeedDrain)void flush();
     }
   }
   const offer=({data,viewportWidth:width,viewportHeight:height})=>{
     if(closed||!current()||!entry.enabled||!Buffer.isBuffer(data)||data.length<2||data.length>frameLimit||
        data.readUInt16BE()!==0xffd8||![width,height].every(n=>Number.isInteger(n)&&n>0&&n<=65535))return;
     latest={data,width,height};
     offered++;
     void flush();
   };
   let painted=false;
   const stream={stop,tab:selected,origin:selected?selected.origin??null:undefined,open:()=>!closed,accept:id=>!closed&&current()&&painted&&id===streamId,paint:(id,frame)=>{
     if(closed||!current()||id!==streamId||frame>sequence)return false;
     if(!painted){painted=true;note("first_painted",{ms:Date.now()-began,frames:frame});}
     return true;
   }};
   entry.stream=stream;
   res.status(200).set({"Content-Type":"application/octet-stream","X-Accel-Buffering":"no","X-ISOC-Viewer-Stream":streamId,
     ...(entry.tabs?{"X-ISOC-Viewer-Tab":selected.id,"X-ISOC-Viewer-Origin":selected.origin??""}:entry.siteOrigin?{"X-ISOC-Viewer-Origin":entry.siteOrigin}:{})});
   res.flushHeaders();
   res.on("drain",()=>{drains++;void flush();});
   res.once("close",fail);
   const heartbeat=setInterval(()=>{
     if(!latest)latest={data:Buffer.alloc(0),width:0,height:0};
     void flush();
   },viewerHeartbeatMs);
   heartbeat.unref?.();
   // The engine's default frame is 800 px wide whatever the viewport, which the viewer then stretches. Ask for the
   // viewport's own pixels so the human sees the sign-in page sharply.
   const view=typeof page.viewportSize==="function"?page.viewportSize():null;
   const size=Number.isInteger(view?.width)&&Number.isInteger(view?.height)&&view.width>0&&view.height>0?{width:view.width,height:view.height}:null;
   const started=Promise.resolve().then(()=>page.screencast.start({onFrame:offer,...(size?{size}:{})}));
   void started.catch(fail);
 }
 router.get("/:id/",async(req,res)=>{
   const entry=await admitted(req);
   if(!entry){
     // Both causes answer the same 404; a bounded, identifier-free note tells them apart in the journal.
     // Only ids shaped like a lease count, so scanners and typos cannot use up the budget.
     if(leaseShape.test(req.params.id)&&missNotes<32){missNotes++;note(active.has(req.params.id)?"lease_not_admitted":"lease_unknown");}
     return res.sendStatus(404);
   }
   if(!req.path.endsWith("/"))return res.redirect(308,req.baseUrl+"/"+req.params.id+"/");
   res.set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+
     "connect-src 'self'; img-src blob:; script-src 'self'; style-src 'self'; form-action 'none'");
   return res.type("html").send(entry.generic?genericLoginHtml:loginHtml);
 });
 router.get("/:id/view.js",async(req,res)=>{
   const entry=await admitted(req);
   return entry?res.type("js").send(entry.secondary?secondaryLoginScript:entry.generic?genericLoginScript:loginScript):res.sendStatus(404);
 });
 router.get("/:id/view.css",async(req,res)=>await admitted(req)?res.type("css").send(loginCss):res.sendStatus(404));
 router.get("/:id/ready",async(req,res)=>{
   if(req.get("sec-fetch-site")&&req.get("sec-fetch-site")!=="same-origin")return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   const ready=await readiness(entry);
   if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
   if(entry.reportedReady!==ready){entry.reportedReady=ready;note(ready?"ready_true":"ready_false",{ms:Date.now()-entry.created});}
   // Never weaken the native identity readiness check. Only the owner sees
   // this advisory, and only while authentication is still unverified.
   if(!ready)try{
     const issue=entry.loadIssue?.();
     if(issue===true)res.set("X-ISOC-Login-Load","upstream-error");
     else if(typeof issue==="string"&&/^retry:[1-9]$/u.test(issue)){
       res.set("X-ISOC-Login-Load","upstream-retrying");res.set("X-ISOC-Login-Retry",issue.slice(6));
     }
   }catch{}
   return res.sendStatus(ready?204:425);
 });
 router.get("/:id/tabs",async(req,res)=>{
   if(req.get("sec-fetch-site")&&req.get("sec-fetch-site")!=="same-origin")return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry?.tabs)return res.sendStatus(404);
   return res.json({selected:entry.selected?.id??null,
     tabs:entry.tabs.list().map(({id,origin})=>({id,origin}))});
 });
 router.get("/:id/stream",async(req,res)=>{
   if((req.get("origin")&&req.get("origin")!==origin)||
      (req.get("sec-fetch-site")&&req.get("sec-fetch-site")!=="same-origin"))return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   if(entry.returning||entry.switching||entry.tabs&&!entry.selected)return res.sendStatus(409);
   if(entry.streamFailure)return res.sendStatus(502);
   if(entry.stream){note("stream_busy");return res.sendStatus(409);}
   const page=entry.selected?.page??entry.page;
   if(typeof page.screencast?.start!=="function"||typeof page.screencast?.stop!=="function")
     return res.sendStatus(502);
   streamFrames(entry,req,res);
 });
 router.use("/:id",async(req,res,next)=>{
   if(req.method!=="POST")return next();
   if(req.get("origin")!==origin)return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   res.locals.human=entry;
   next();
 },express.json({limit:"12kb",strict:true}));
 router.post("/:id/painted",(req,res)=>{
   const entry=res.locals.human,input=req.body;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   if(!exact(input,["stream","sequence"])||typeof input.stream!=="string"||!idPattern.test(input.stream)||
      !Number.isInteger(input.sequence)||input.sequence<1||input.sequence>0xffffffff)return res.sendStatus(422);
   return res.sendStatus(entry.stream?.paint(input.stream,input.sequence)?204:409);
 });
 router.post("/:id/switch",async(req,res)=>{
   const entry=res.locals.human,input=req.body;
   if(!entry?.enabled||!entry.tabs)return res.sendStatus(404);
   if(!exact(input,["id"])||typeof input.id!=="string"||!idPattern.test(input.id))return res.sendStatus(422);
   const selected=entry.tabs.get(input.id);
   if(!selected)return res.sendStatus(409);
   const task=queueInput(entry,async()=>{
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
   try{return res.sendStatus(task&&await task?204:409);}
   catch{return res.sendStatus(502);}
 });
 router.post("/:id/viewport",async(req,res)=>{
   const entry=res.locals.human,input=req.body;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   if(!exact(input,["width","height"])||![input.width,input.height].every(Number.isSafeInteger)||input.width<1||input.height<1)
     return res.sendStatus(422);
   const target={width:between(input.width,viewportMin.width,viewportMax.width),height:between(input.height,viewportMin.height,viewportMax.height)};
   try{
     const task=queueInput(entry,async()=>{
       const page=entry.selected?.page??entry.page,current=page.viewportSize?.();
       if(!current||typeof page.setViewportSize!=="function")return false;
       if(current.width===target.width&&current.height===target.height)return true;
       if(!entry.resized.has(page))entry.resized.set(page,{width:current.width,height:current.height});
       await page.setViewportSize(target);
       note("viewport_resized",target);
       // The running stream was sized for the old viewport; the viewer reconnects to one that carries the new pixels.
       await entry.stream?.stop();
       return true;
     });
     if(!task)return res.sendStatus(409);
     const applied=await task;
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     return res.sendStatus(applied?204:422);
   }catch{return res.sendStatus(502);}
 });
 router.post("/:id/input",async(req,res)=>{
   const entry=res.locals.human,input=req.body;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   const selected=entry.selected,epoch=entry.epoch,stream=entry.stream;
   const page=selected?.page??entry.page,view=page.viewportSize();
   if(!view)return res.sendStatus(422);
   let invoke;
   // A point may carry the picture size the person clicked on; a picture taken before a resize must not land elsewhere.
   const sized=exact(input,["kind","x","y","w","h"])&&[input.w,input.h].every(Number.isSafeInteger);
   const point=(exact(input,["kind","x","y"])||sized)&&[input.x,input.y].every(Number.isSafeInteger)&&
      input.x>=0&&input.y>=0&&input.x<view.width&&input.y<view.height;
   const stale=()=>{
     if(!sized)return false;
     const now=page.viewportSize();
     return now?.width!==input.w||now?.height!==input.h;
   };
   if(point&&input.kind==="click")invoke=()=>stale()?staleInput:page.mouse.click(input.x,input.y);
   if(point&&input.kind==="move")invoke=async()=>{
     if(stale())return staleInput;
     await page.mouse.move(input.x,input.y);
     const cursor=await page.evaluate(({x,y})=>{
       const element=document.elementFromPoint(x,y);
       return element?getComputedStyle(element).cursor:null;
     },{x:input.x,y:input.y});
     return cursorStyle.has(cursor)?cursor:"default";
   };
   if(exact(input,["kind","key"])&&input.kind==="key"&&allowedKey.has(input.key))invoke=()=>page.keyboard.press(input.key);
   if(exact(input,["kind","text"])&&input.kind==="text"&&typeof input.text==="string"&&input.text.length<=2048&&
      !/[\x00-\x1f\x7f-\x9f]/u.test(input.text))invoke=async()=>{
       if(!composing.has(page))return page.keyboard.type(input.text);
       composing.delete(page);
       await inputMethodSend(page,"Input.insertText",{text:input.text});
     };
   if(exact(input,["kind","text"])&&input.kind==="compose"&&typeof input.text==="string"&&input.text.length<=compositionLimit&&
      !/[\x00-\x1f\x7f-\x9f]/u.test(input.text))
     invoke=async()=>{
       await inputMethodSend(page,"Input.imeSetComposition",{text:input.text,selectionStart:input.text.length,selectionEnd:input.text.length});
       if(input.text)composing.add(page);else composing.delete(page);
     };
   if(exact(input,["kind","pixels"])&&input.kind==="scroll"&&Number.isSafeInteger(input.pixels)&&Math.abs(input.pixels)<=1600)
     invoke=()=>page.mouse.wheel(0,input.pixels);
   if(!invoke)return res.sendStatus(422);
   try{
     const acknowledged=req.get("x-isoc-viewer-stream");
     const current=()=>!entry.tabs||entry.epoch===epoch&&entry.selected===selected&&
       stream===entry.stream&&stream?.accept(acknowledged);
     if(!current())return res.sendStatus(409);
     const task=queueInput(entry,()=>current()?invoke():refusedInput);
     if(!task)return res.sendStatus(409);
     const output=await task;
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     if(output===staleInput)return res.sendStatus(412);
     if(output===refusedInput)return res.sendStatus(409);
     if(input.kind==="move")return res.json({cursor:output});
     return res.sendStatus(204);
   }catch{return res.sendStatus(502);}
 });
 router.post("/:id/return",async(_req,res)=>{
   const entry=res.locals.human;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   if(entry.returning)return res.sendStatus(409);
   entry.returning=true;
   const selected=entry.selected,epoch=entry.epoch,navigation=entry.navigation;
   try{
     const ready=await readiness(entry,{fresh:true});
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     if(!ready||entry.epoch!==epoch||entry.navigation!==navigation)return res.sendStatus(425);
     const complete=await end(entry);
     const verified=await entry.returnControl(selected?.page);
     return res.sendStatus(complete&&verified===true?204:409);
   }catch{return res.sendStatus(409);}
   finally{entry.returning=false;}
 });
 router.post("/:id/cancel",async(_req,res)=>{
   const entry=res.locals.human;
   if(!entry?.enabled||entry.signal.aborted||!entry.cancelSignIn)return res.sendStatus(404);
   const drained=end(entry);
   try{
     await entry.cancelSignIn();
     await drained;
     return res.sendStatus(204);
   }catch{return res.sendStatus(409);}
 });
 // Parser errors can carry raw login input. Discard error objects entirely.
 router.use((_error,_req,res,_next)=>res.sendStatus(400));
 async function close(){
   closed=true;
   await Promise.all(Array.from(active.values(),end));
 }
 return Object.freeze({router,attach,close});
}
