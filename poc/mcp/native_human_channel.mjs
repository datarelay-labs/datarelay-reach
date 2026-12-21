// Same Gateway HTTP surface, independently authenticated by the trusted
// deployment. Login frames and input are never attached to an MCP binding.
// This file is the Gateway half: owner authentication, the lease table, response framing and the HTTP mapping. The page-facing
// half (screencast, input, tabs, viewport, readiness, return) is the viewer driver (browser/viewer_driver.mjs), which A1-2c runs
// inside the Browser Worker.
import express from "express";
import {favicon,expiredHtml,genericLoginHtml,loginCss,loginHtml,loginScriptFor,viewerHeartbeatMs} from "./native_login_view.mjs";
import {createViewerDriverHost} from "../browser/viewer_driver.mjs";
import {randomUUID} from "node:crypto";

const idPattern=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;

export function createNativeHumanChannel({origin,authorizeOwner,continueUrl=null,onDiagnostic=null,driverHost=null}){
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
 const host=driverHost??createViewerDriverHost({note});
 router.use((_req,res,next)=>{
   res.set({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff",
     "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});
   next();
 });
 function end(entry){
   if(active.get(entry.id)===entry)active.delete(entry.id);
   return entry.driver.end();
 }
 function attach({page,tabs=null,signal,owner,returnControl,ready=null,loadIssue=null,cancelSignIn=null,secondary=false,generic=false,origin:siteOrigin=null,driver=null}){
   if(closed||typeof owner!=="string"||!owner||
      (siteOrigin!==null&&!(typeof siteOrigin==="string"&&/^https:\/\/[A-Za-z0-9.:\[\]-]{1,255}$/u.test(siteOrigin))))throw Error("Trusted human lease required");
   const id=randomUUID(),entry={id,owner,secondary,generic,siteOrigin,created:Date.now(),driver:null};
   // A worker-owned lease arrives as a connected driver (viewer_socket.mjs); an in-process lease is built here.
   entry.driver=driver??host.attach({page,tabs,signal,returnControl,ready,loadIssue,cancelSignIn,
     onEnded:()=>{if(active.get(id)===entry)active.delete(id);}});
   if(driver)driver.signal.addEventListener("abort",()=>{if(active.get(id)===entry)active.delete(id);},{once:true});
   active.set(id,entry);
   return Object.freeze({id,signal:entry.driver.signal,revoke:()=>end(entry),close:()=>end(entry)});
 }
 async function admitted(req){
   const id=req.params.id;
   if(closed||typeof id!=="string"||!idPattern.test(id))return null;
   const entry=active.get(id);
   if(!entry||!entry.driver.live())return null;
   try{
     if(await authorizeOwner(req)!==entry.owner||closed||active.get(id)!==entry||!entry.driver.live())return null;
     return entry;
   }catch{return null;}
 }

 async function streamFrames(entry,req,res){
   const {driver}=entry;
   let latest,waiting=false,closedStream=false,sequence=0,bytes=0,offered=0,drains=0,stream;
   const began=Date.now();
   const stopped=()=>{
     note("stream_closed",{frames:sequence,offered,bytes,drains,ms:Date.now()-began});
     closedStream=true;
     latest=null;
     clearInterval(heartbeat);
     res.off("drain",flush);
     res.destroy();
   };
   const opened=await driver.openStream({onFrame:({data,width,height})=>{
     if(closedStream)return;
     latest={data,width,height};
     offered++;
     void flush();
   },onStopped:stopped});
   if(opened.status!==200)return res.sendStatus(opened.status);
   note("stream_started");
   stream=opened.stream;
   const fail=()=>{void stream.stop().catch(()=>{});};
   async function flush(){
     if(waiting||closedStream||!latest||res.writableNeedDrain)return;
     waiting=true;
     try{
       if(await admitted(req)!==entry||closedStream||!stream.current()||res.destroyed)return fail();
       const {data,width,height}=latest;
       latest=null;
       const frame=Buffer.allocUnsafe(12+data.length);
       frame.writeUInt32BE(data.length,0);
       frame.writeUInt32BE(data.length?++sequence:sequence,4);
       frame.writeUInt16BE(width,8);
       frame.writeUInt16BE(height,10);
       data.copy(frame,12);
       res.write(frame);
       stream.wrote(sequence);
       bytes+=frame.length;
       if(data.length&&sequence===1)note("first_frame",{ms:Date.now()-began,bytes:frame.length,width,height});
     }catch{fail();}
     finally{
       waiting=false;
       if(latest&&!closedStream&&!res.writableNeedDrain)void flush();
     }
   }
   res.status(200).set({"Content-Type":"application/octet-stream","X-Accel-Buffering":"no","X-ISOC-Viewer-Stream":opened.streamId,
     ...(opened.tabId!==undefined?{"X-ISOC-Viewer-Tab":opened.tabId,"X-ISOC-Viewer-Origin":opened.tabOrigin}:entry.siteOrigin?{"X-ISOC-Viewer-Origin":entry.siteOrigin}:{})});
   res.flushHeaders();
   res.on("drain",()=>{drains++;void flush();});
   res.once("close",fail);
   const heartbeat=setInterval(()=>{
     if(!latest)latest={data:Buffer.alloc(0),width:0,height:0};
     void flush();
   },viewerHeartbeatMs);
   heartbeat.unref?.();
 }
 router.get("/:id/",async(req,res)=>{
   const entry=await admitted(req);
   if(!entry){
     // Both causes answer the same 404; a bounded, identifier-free note tells them apart in the journal.
     // Only ids shaped like a lease count, so scanners and typos cannot use up the budget.
     if(leaseShape.test(req.params.id)&&missNotes<32){missNotes++;note(active.has(req.params.id)?"lease_not_admitted":"lease_unknown");}
     return res.status(404).type("html").send(expiredHtml.replace("REACH_HOST",browserOrigin.host));
   }
   if(!req.path.endsWith("/"))return res.redirect(308,req.baseUrl+"/"+req.params.id+"/");
   res.set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+
     "connect-src 'self'; img-src 'self' blob:; script-src 'self'; style-src 'self'; form-action 'none'");
   return res.type("html").send(entry.generic?genericLoginHtml:loginHtml);
 });
 router.get("/:id/view.js",async(req,res)=>{
   const entry=await admitted(req);
   return entry?res.type("js").send(entry.secondary?secondaryLoginScript:entry.generic?genericLoginScript:loginScript):res.sendStatus(404);
 });
 router.get("/:id/favicon.svg",async(req,res)=>await admitted(req)?res.type("image/svg+xml").send(favicon):res.sendStatus(404));
 router.get("/:id/view.css",async(req,res)=>await admitted(req)?res.type("css").send(loginCss):res.sendStatus(404));
 router.get("/:id/ready",async(req,res)=>{
   if(req.get("sec-fetch-site")&&req.get("sec-fetch-site")!=="same-origin")return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   const ready=await entry.driver.readiness();
   if(!entry.driver.live())return res.sendStatus(404);
   if(entry.reportedReady!==ready){entry.reportedReady=ready;note(ready?"ready_true":"ready_false",{ms:Date.now()-entry.created});}
   // Never weaken the native identity readiness check. Only the owner sees
   // this advisory, and only while authentication is still unverified.
   if(!ready)try{
     const issue=entry.driver.loadIssue();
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
   const tabs=await entry?.driver.tabs();
   if(!tabs)return res.sendStatus(404);
   return res.json(tabs);
 });
 router.get("/:id/stream",async(req,res)=>{
   if((req.get("origin")&&req.get("origin")!==origin)||
      (req.get("sec-fetch-site")&&req.get("sec-fetch-site")!=="same-origin"))return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   await streamFrames(entry,req,res);
 });
 router.use("/:id",async(req,res,next)=>{
   if(req.method!=="POST")return next();
   if(req.get("origin")!==origin)return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   res.locals.human=entry;
   next();
 },express.json({limit:"12kb",strict:true}));
 router.post("/:id/painted",async(req,res)=>{
   const entry=res.locals.human;
   return res.sendStatus(entry?await entry.driver.paint(req.body):404);
 });
 router.post("/:id/switch",async(req,res)=>{
   const entry=res.locals.human;
   return res.sendStatus(entry?await entry.driver.switchTab(req.body):404);
 });
 router.post("/:id/viewport",async(req,res)=>{
   const entry=res.locals.human;
   return res.sendStatus(entry?await entry.driver.viewport(req.body):404);
 });
 router.post("/:id/input",async(req,res)=>{
   const entry=res.locals.human;
   if(!entry)return res.sendStatus(404);
   const answer=await entry.driver.input(req.body,req.get("x-isoc-viewer-stream"));
   if(answer.cursor!==undefined)return res.json({cursor:answer.cursor});
   return res.sendStatus(answer.status);
 });
 router.post("/:id/return",async(_req,res)=>{
   const entry=res.locals.human;
   return res.sendStatus(entry?await entry.driver.giveBack():404);
 });
 router.post("/:id/cancel",async(_req,res)=>{
   const entry=res.locals.human;
   return res.sendStatus(entry?await entry.driver.cancel():404);
 });
 // Parser errors can carry raw login input. Discard error objects entirely.
 router.use((_error,_req,res,_next)=>res.sendStatus(400));
 async function close(){
   closed=true;
   await Promise.all(Array.from(active.values(),end));
 }
 return Object.freeze({router,attach,close});
}
