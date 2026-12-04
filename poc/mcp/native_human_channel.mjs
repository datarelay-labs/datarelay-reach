// Same Gateway HTTP surface, independently authenticated by the trusted
// deployment. Login frames and input are never attached to an MCP binding.
import express from "express";
import {genericLoginHtml,loginCss,loginHtml,loginScriptFor,viewerHeartbeatMs} from "./native_login_view.mjs";
import {randomUUID} from "node:crypto";

const idPattern=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const frameLimit=4*1024*1024, inputLimit=32;
const allowedKey=new Set(["Tab","Shift+Tab","Enter","Escape","Backspace","Delete","ArrowLeft","ArrowRight",
  "ArrowUp","ArrowDown","Home","End","Space","Control+a","Shift+ArrowLeft","Shift+ArrowRight","Shift+Home","Shift+End"]);
const cursorStyle=new Set(["text","pointer","wait","not-allowed","crosshair","grab"]);
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));

export function createNativeHumanChannel({origin,authorizeOwner,continueUrl=null,onDiagnostic=null}){
 const browserOrigin=new URL(origin);
 if(browserOrigin.protocol!=="https:"||browserOrigin.origin!==origin||typeof authorizeOwner!=="function")
   throw Error("Trusted human origin and authenticator required");
 const loginScript=loginScriptFor(continueUrl);
 const genericLoginScript=loginScriptFor(continueUrl,true);
 const router=express.Router(),active=new Map();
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
   let deadline;
   const drained=Promise.allSettled([entry.inputTail,entry.stream?.stop()]).then(results=>
     results.every(result=>result.status==="fulfilled"));
   entry.closing=Promise.race([drained,new Promise(resolve=>{
     deadline=setTimeout(()=>resolve(false),5000);
     deadline.unref?.();
   })]).finally(()=>clearTimeout(deadline));
   return entry.closing;
 }
 function attach({page,signal,owner,returnControl,ready=null,loadIssue=null,cancelSignIn=null,generic=false}){
   if(closed||!page||!(signal instanceof AbortSignal)||signal.aborted||typeof owner!=="string"||!owner||
      typeof returnControl!=="function"||(ready!==null&&typeof ready!=="function")||
      (loadIssue!==null&&typeof loadIssue!=="function")||
      (cancelSignIn!==null&&typeof cancelSignIn!=="function"))throw Error("Trusted human lease required");
   const id=randomUUID(),entry={id,page,signal,owner,returnControl,ready,loadIssue,cancelSignIn,generic,
     availability:new AbortController(),created:Date.now(),enabled:true,returning:false,inputTail:Promise.resolve(),pendingInputs:0,stream:null,cancel:null};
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
   if(entry.readinessPending)return entry.readinessPending;
   if(!fresh&&Date.now()<entry.nextReadiness)return Promise.resolve(entry.lastReadiness);
   entry.readinessPending=entry.inputTail.then(async()=>{
     const ready=entry.enabled&&!entry.signal.aborted&&await entry.ready()===true;
     return ready&&entry.enabled&&!entry.signal.aborted;
   }).catch(()=>false).then(ready=>{
     entry.lastReadiness=ready;
     entry.nextReadiness=Date.now()+1000;
     entry.readinessPending=null;
     return ready;
   });
   return entry.readinessPending;
 }

 function streamFrames(entry,req,res){
   const streamId=randomUUID();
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
     cleanup=started.then(()=>entry.page.screencast.stop()).finally(()=>{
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
       if(await admitted(req)!==entry||closed||res.destroyed)return fail();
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
     if(closed||!entry.enabled||!Buffer.isBuffer(data)||data.length<2||data.length>frameLimit||
        data.readUInt16BE()!==0xffd8||![width,height].every(n=>Number.isInteger(n)&&n>0&&n<=65535))return;
     latest={data,width,height};
     offered++;
     void flush();
   };
   let painted=false;
   const stream={stop,paint:(id,frame)=>{
     if(closed||id!==streamId||frame>sequence)return false;
     if(!painted){painted=true;note("first_painted",{ms:Date.now()-began,frames:frame});}
     return true;
   }};
   entry.stream=stream;
   res.status(200).set({"Content-Type":"application/octet-stream","X-Accel-Buffering":"no","X-ISOC-Viewer-Stream":streamId});
   res.flushHeaders();
   res.on("drain",()=>{drains++;void flush();});
   res.once("close",fail);
   const heartbeat=setInterval(()=>{
     if(!latest)latest={data:Buffer.alloc(0),width:0,height:0};
     void flush();
   },viewerHeartbeatMs);
   heartbeat.unref?.();
   const started=Promise.resolve().then(()=>entry.page.screencast.start({onFrame:offer}));
   void started.catch(fail);
 }
 router.get("/:id/",async(req,res)=>{
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   if(!req.path.endsWith("/"))return res.redirect(308,req.baseUrl+"/"+req.params.id+"/");
   res.set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+
     "connect-src 'self'; img-src blob:; script-src 'self'; style-src 'self'; form-action 'none'");
   return res.type("html").send(entry.generic?genericLoginHtml:loginHtml);
 });
 router.get("/:id/view.js",async(req,res)=>{
   const entry=await admitted(req);
   return entry?res.type("js").send(entry.generic?genericLoginScript:loginScript):res.sendStatus(404);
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
     if(entry.loadIssue?.()===true)res.set("X-ISOC-Login-Load","upstream-error");
   }catch{}
   return res.sendStatus(ready?204:425);
 });
 router.get("/:id/stream",async(req,res)=>{
   if((req.get("origin")&&req.get("origin")!==origin)||
      (req.get("sec-fetch-site")&&req.get("sec-fetch-site")!=="same-origin"))return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   if(entry.stream){note("stream_busy");return res.sendStatus(409);}
   if(typeof entry.page.screencast?.start!=="function"||typeof entry.page.screencast?.stop!=="function")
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
 router.post("/:id/input",async(req,res)=>{
   const entry=res.locals.human,input=req.body;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   const page=entry.page,view=page.viewportSize();
   if(!view)return res.sendStatus(422);
   let invoke;
   const point=exact(input,["kind","x","y"])&&[input.x,input.y].every(Number.isSafeInteger)&&
      input.x>=0&&input.y>=0&&input.x<view.width&&input.y<view.height;
   if(point&&input.kind==="click")invoke=()=>page.mouse.click(input.x,input.y);
   if(point&&input.kind==="move")invoke=async()=>{
     await page.mouse.move(input.x,input.y);
     const cursor=await page.evaluate(({x,y})=>{
       const element=document.elementFromPoint(x,y);
       return element?getComputedStyle(element).cursor:null;
     },{x:input.x,y:input.y});
     return cursorStyle.has(cursor)?cursor:"default";
   };
   if(exact(input,["kind","key"])&&input.kind==="key"&&allowedKey.has(input.key))invoke=()=>page.keyboard.press(input.key);
   if(exact(input,["kind","text"])&&input.kind==="text"&&typeof input.text==="string"&&input.text.length<=2048&&
      !/[\x00-\x1f\x7f-\x9f]/u.test(input.text))invoke=()=>page.keyboard.type(input.text);
   if(exact(input,["kind","pixels"])&&input.kind==="scroll"&&Number.isSafeInteger(input.pixels)&&Math.abs(input.pixels)<=1600)
     invoke=()=>page.mouse.wheel(0,input.pixels);
   if(!invoke)return res.sendStatus(422);
   try{
     const task=queueInput(entry,invoke);
     if(!task)return res.sendStatus(409);
     const output=await task;
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     if(input.kind==="move")return res.json({cursor:output});
     return res.sendStatus(204);
   }catch{return res.sendStatus(502);}
 });
 router.post("/:id/return",async(_req,res)=>{
   const entry=res.locals.human;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   if(entry.returning)return res.sendStatus(409);
   entry.returning=true;
   try{
     const ready=await readiness(entry,{fresh:true});
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     if(!ready)return res.sendStatus(425);
     const complete=await end(entry);
     const verified=await entry.returnControl();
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
