// Same Gateway HTTP surface, independently authenticated by the trusted
// deployment. Login frames and input are never attached to an MCP binding.
import express from "express";
import {loginCss,loginHtml,loginScriptFor} from "./native_login_view.mjs";
import {randomUUID} from "node:crypto";

const idPattern=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const allowedKey=new Set(["Tab","Shift+Tab","Enter","Escape","Backspace","Delete","ArrowLeft","ArrowRight",
  "ArrowUp","ArrowDown","Home","End","Space"]);
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));

export function createNativeHumanChannel({origin,authorizeOwner,continueUrl=null}){
 const browserOrigin=new URL(origin);
 if(browserOrigin.protocol!=="https:"||browserOrigin.origin!==origin||typeof authorizeOwner!=="function")
   throw Error("Trusted human origin and authenticator required");
 const loginScript=loginScriptFor(continueUrl);
 const router=express.Router(),active=new Map();
 let closed=false;
 router.use((_req,res,next)=>{
   res.set({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff",
     "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});
   next();
 });
 function end(entry){
   entry.enabled=false;
   if(active.get(entry.id)===entry)active.delete(entry.id);
   entry.signal.removeEventListener("abort",entry.cancel);
   const pending=entry.flight;
   return pending?pending.then(()=>true,()=>true):Promise.resolve(true);
 }
 function attach({page,signal,owner,returnControl}){
   if(closed||!page||!(signal instanceof AbortSignal)||signal.aborted||typeof owner!=="string"||!owner||
      typeof returnControl!=="function")throw Error("Trusted human lease required");
   const id=randomUUID(),entry={id,page,signal,owner,returnControl,enabled:true,flight:null,cancel:null};
   entry.cancel=()=>{void end(entry);};
   active.set(id,entry);
   signal.addEventListener("abort",entry.cancel,{once:true});
   return Object.freeze({id,revoke:()=>end(entry),close:()=>end(entry)});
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
 async function action(entry,operation,{wait=false}={}){
   if(!entry.enabled)return {busy:true};
   if(entry.flight){
     // A screen refresh is routinely in flight. Typing and clicking wait their turn instead of being dropped;
     // a refresh simply skips. The queue is bounded: the viewer sends one input at a time.
     if(!wait)return {busy:true};
     for(let turn=0;entry.flight&&entry.enabled&&turn<8;turn++)await entry.flight.catch(()=>{});
     if(!entry.enabled||entry.flight)return {busy:true};
   }
   const pending=Promise.resolve().then(()=>entry.enabled?operation():undefined);
   entry.flight=pending;
   try{return {value:await pending};}
   finally{if(entry.flight===pending)entry.flight=null;}
 }
 router.get("/:id/",async(req,res)=>{
   if(!await admitted(req))return res.sendStatus(404);
   if(!req.path.endsWith("/"))return res.redirect(308,req.baseUrl+"/"+req.params.id+"/");
   res.set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "+
     "connect-src 'self'; img-src blob:; script-src 'self'; style-src 'self'; form-action 'none'");
   return res.type("html").send(loginHtml);
 });
 router.get("/:id/view.js",async(req,res)=>await admitted(req)?res.type("js").send(loginScript):res.sendStatus(404));
 router.get("/:id/view.css",async(req,res)=>await admitted(req)?res.type("css").send(loginCss):res.sendStatus(404));
 router.get("/:id/frame",async(req,res)=>{
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   try{
     const result=await action(entry,()=>entry.page.screenshot({type:"png",scale:"css",timeout:5000}));
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     if(result.busy)return res.sendStatus(409);
     if(!Buffer.isBuffer(result.value)||result.value.length>4*1024*1024)return res.sendStatus(502);
     return res.type("image/png").send(result.value);
   }catch{return res.sendStatus(502);}
 });
 router.use("/:id",async(req,res,next)=>{
   if(req.method!=="POST")return next();
   if(req.get("origin")!==origin)return res.sendStatus(403);
   const entry=await admitted(req);
   if(!entry)return res.sendStatus(404);
   res.locals.human=entry;
   next();
 },express.json({limit:"12kb",strict:true}));
 router.post("/:id/input",async(req,res)=>{
   const entry=res.locals.human,input=req.body;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   const page=entry.page,view=page.viewportSize();
   if(!view)return res.sendStatus(422);
   let invoke;
   if(exact(input,["kind","x","y"])&&input.kind==="click"&&[input.x,input.y].every(Number.isSafeInteger)&&
      input.x>=0&&input.y>=0&&input.x<view.width&&input.y<view.height)invoke=()=>page.mouse.click(input.x,input.y);
   if(exact(input,["kind","key"])&&input.kind==="key"&&allowedKey.has(input.key))invoke=()=>page.keyboard.press(input.key);
   if(exact(input,["kind","text"])&&input.kind==="text"&&typeof input.text==="string"&&input.text.length<=2048&&
      !/[\x00-\x1f\x7f-\x9f]/u.test(input.text))invoke=()=>page.keyboard.insertText(input.text);
   if(exact(input,["kind","pixels"])&&input.kind==="scroll"&&Number.isSafeInteger(input.pixels)&&Math.abs(input.pixels)<=1600)
     invoke=()=>page.mouse.wheel(0,input.pixels);
   if(!invoke)return res.sendStatus(422);
   try{
     const result=await action(entry,invoke,{wait:true});
     if(!entry.enabled||entry.signal.aborted)return res.sendStatus(404);
     return res.sendStatus(result.busy?409:204);
   }catch{return res.sendStatus(502);}
 });
 router.post("/:id/return",async(_req,res)=>{
   const entry=res.locals.human;
   if(!entry?.enabled||entry.signal.aborted)return res.sendStatus(404);
   // Close input admission before informing the binding. Its revoke callback
   // also drains any frame or input started before admission was closed.
   const drained=end(entry);
   try{
     await drained;
     return res.sendStatus(await entry.returnControl()===true?204:409);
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
