// Operator-deployed owner channel for the Playwright controller.
// The owner proves possession of an operator-held secret once on a Gateway
// page, receives a short-lived HttpOnly session and then sees the one-time
// trusted login links of their own pending connection requests. The secret is
// never part of an MCP/OAuth exchange and never reaches the model client.
import express from "express";
import {randomBytes,createHash,timingSafeEqual} from "node:crypto";
import {settings} from "../browser/target_settings.mjs";

const COOKIE="__Host-isoc_owner";
const PREFIX="/native-login/owner";
const digest=value=>createHash("sha256").update(value).digest();
const esc=value=>String(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const bad=()=>Error("Trusted owner channel configuration required");

export function createOwnerChannel({origin,secret,target,loginTtlMs,sessionTtlMs,owner="owner",
  consoleTtlMs=15*60*1000,maxConsoles=4,maxPending=4,maxFailures=5,lockoutMs=60*1000,clock=Date.now}={}){
 if(typeof origin!=="string"||typeof secret!=="string"||secret.length<32||secret.length>256||/[\x00-\x1f\x7f]/u.test(secret)||
    typeof owner!=="string"||!/^[A-Za-z0-9._-]{1,64}$/u.test(owner)||
    ![loginTtlMs,sessionTtlMs,consoleTtlMs,lockoutMs].every(value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647)||
    ![maxConsoles,maxPending,maxFailures].every(value=>Number.isSafeInteger(value)&&value>0&&value<=64)||
    typeof clock!=="function"||!target||typeof target.account!=="string"||!/^[^\s/\x00-\x1f\x7f]{1,256}$/u.test(target.account))throw bad();
 let base,pin;
 try{
   base=new URL(origin);
   if(base.protocol!=="https:"||base.origin!==origin)throw bad();
   pin=settings(target.origin,target.pin).pin;
   if(!pin)throw bad();
 }catch{throw bad();}
 const surfaces=target.captureSurfaces===undefined?[]:target.captureSurfaces;
 if(!Array.isArray(surfaces)||surfaces.length>16||!surfaces.every(value=>typeof value==="string"&&/^[a-z_]{1,32}$/u.test(value)))throw bad();
 const targetOrigin=settings(target.origin,target.pin).origin;
 const secretDigest=digest(secret);
 const consoles=new Map(),pending=new Map();
 let failures=0,lockedUntil=0,closed=false;

 const sweep=()=>{
   const now=clock();
   for(const [key,expires] of consoles)if(expires<=now)consoles.delete(key);
   for(const [key,entry] of pending)if(entry.expires<=now)remove(key);
 };
 function remove(key){const entry=pending.get(key);if(!entry)return;pending.delete(key);entry.signal.removeEventListener("abort",entry.cancel);}
 function cookieValue(req){
   for(const part of String(req.headers.cookie??"").split(";")){
     const [name,...rest]=part.trim().split("=");
     if(name===COOKIE)return rest.join("=");
   }
   return null;
 }
 function session(req){
   sweep();
   const value=cookieValue(req);
   if(closed||typeof value!=="string"||!/^[A-Za-z0-9_-]{43}$/u.test(value))return null;
   const key=digest(value).toString("hex");
   return consoles.has(key)?key:null;
 }
 function headers(res){
   // same-origin, not no-referrer: browsers send "Origin: null" on form POSTs under no-referrer,
   // which the Origin check would reject. No referrer ever leaves this origin.
   res.set({"Cache-Control":"no-store","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff",
     "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
 }
 function page(res,body,status=200){
   headers(res);
   return res.status(status).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8">'+
     '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Stellar Cyber ISOC MCP owner</title>'+body);
 }
 const router=express.Router();
 const outer=express.Router();
 outer.use("/owner",router);
 router.get("/",(req,res)=>{
   if(closed)return res.sendStatus(503);
   if(!session(req)){
     return page(res,"<h1>Owner sign-in</h1><p>Gateway: <strong>"+esc(origin)+"</strong></p>"+
       '<form method="post" action="'+PREFIX+'/session"><label>Owner secret <input name="secret" type="password" autocomplete="off" required></label> <button>Sign in</button></form>'+
       "<p>Use this page only for the owner secret of this deployment. Never enter your product password here.</p>");
   }
   const links=[...pending.values()].map((entry,index)=>'<li><a href="'+esc(entry.url)+'">Open trusted login '+(index+1)+"</a> (expires "+esc(new Date(entry.expires).toISOString())+")</li>").join("");
   const refresh=links?"":'<meta http-equiv="refresh" content="3">';
   return page(res,refresh+"<h1>Pending trusted logins</h1>"+(links?"<ul>"+links+"</ul>":"<p>No pending login. Approve a connection in your assistant, then this page lists the link.</p>")+
     '<form method="post" action="'+PREFIX+'/logout"><button>Sign out</button></form>');
 });
 router.use((req,res,next)=>{
   if(req.method!=="POST")return next();
   if(closed)return res.sendStatus(503);
   if(req.get("origin")!==origin)return res.sendStatus(403);
   return next();
 });
 router.post("/session",express.urlencoded({extended:false,limit:"1kb",parameterLimit:1}),(req,res)=>{
   sweep();
   if(clock()<lockedUntil)return res.sendStatus(429);
   const submitted=req.body?.secret;
   if(!req.body||Object.keys(req.body).length!==1||typeof submitted!=="string"||submitted.length>256||
      !timingSafeEqual(digest(submitted),secretDigest)){
     if(++failures>=maxFailures){failures=0;lockedUntil=clock()+lockoutMs;}
     return res.sendStatus(403);
   }
   failures=0;
   if(consoles.size>=maxConsoles)return res.sendStatus(429);
   const token=randomBytes(32).toString("base64url");
   consoles.set(digest(token).toString("hex"),clock()+consoleTtlMs);
   headers(res);
   res.append("Set-Cookie",COOKIE+"="+token+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+Math.floor(consoleTtlMs/1000));
   return res.redirect(303,PREFIX+"/");
 });
 router.post("/logout",(req,res)=>{
   const key=session(req);
   if(key)consoles.delete(key);
   headers(res);
   res.append("Set-Cookie",COOKIE+"=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
   return res.redirect(303,PREFIX+"/");
 });
 // Parser errors can echo submitted secrets. Discard them entirely.
 router.use((_error,_req,res,_next)=>res.sendStatus(400));

 return Object.freeze({
   router:outer,loginTtlMs,sessionTtlMs,
   authorizeOwner:async req=>session(req)?owner:null,
   ownerChannelReady:async()=>!closed,
   // A connection can only be admitted while the owner is signed in, and the
   // target is the operator's fixed deployment target; clients select nothing.
   admit:async request=>{
     sweep();
     if(closed||!request||typeof request!=="object"||consoles.size===0)return null;
     return {origin:targetOrigin,pin:target.pin,owner,account:target.account,captureSurfaces:surfaces};
   },
   publishLogin:async({owner:loginOwner,url,signal})=>{
     sweep();
     if(closed||loginOwner!==owner||consoles.size===0||!(signal instanceof AbortSignal)||signal.aborted||pending.size>=maxPending)return false;
     let parsed;
     try{parsed=new URL(url);}catch{return false;}
     if(parsed.origin!==origin||!parsed.pathname.startsWith("/native-login/")||parsed.search||parsed.hash)return false;
     const key=randomBytes(8).toString("hex");
     const entry={url:parsed.href,expires:clock()+loginTtlMs,signal,cancel:()=>remove(key)};
     pending.set(key,entry);
     signal.addEventListener("abort",entry.cancel,{once:true});
     return true;
   },
   close:()=>{closed=true;consoles.clear();for(const key of [...pending.keys()])remove(key);}
 });
}
