// Browser-only connection approval. Never a DP login or authentication
// substitute: the existing trusted controller and native proof remain mandatory.
import express from "express";
import {AsyncLocalStorage} from "node:async_hooks";
import {randomBytes,createHash} from "node:crypto";
const keys=new Set(["client_id","redirect_uri","response_type","code_challenge","code_challenge_method","resource","scope","state"]);
const opaque=s=>typeof s==="string"&&/^[A-Za-z0-9_-]{43}$/.test(s);
const resumeCookie="__Host-isoc_oauth_return";
const hash=s=>createHash("sha256").update(s).digest("hex");
const esc=s=>s.replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;", "'":"&#39;"}[c]));
export function createBrowserConsent({resource,lookupClient,callbackAllowed,registeredCallbackAllowed=(registered,requested)=>registered.includes(requested)&&callbackAllowed(requested),clock=()=>Date.now(),ttlMs=120000,capacity=32,identify=null,signInPath=null}){
 const target=new URL(resource),origin=target.origin;
 if(target.protocol!=="https:"||target.href!==resource||target.pathname!=="/mcp"||target.username||target.password||target.search||target.hash||typeof lookupClient!=="function"||typeof callbackAllowed!=="function"||typeof registeredCallbackAllowed!=="function"||typeof clock!=="function"||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>120000||!Number.isSafeInteger(capacity)||capacity<1||capacity>64)throw Error("Invalid trusted consent configuration");
 if((identify!==null&&typeof identify!=="function")||(signInPath!==null&&!/^\/[A-Za-z0-9\/_.-]{0,128}$/u.test(signInPath)))throw Error("Invalid trusted consent configuration");
 const pending=new Map(),returns=new Map(),local=new AsyncLocalStorage();let closed=false;
 function sweep(){
   const now=clock();
   for(const entries of [pending,returns])for(const [key,entry] of entries)if(entry.expires<=now)entries.delete(key);
 }
 function browserKey(req){
   const cookie=(req.get("cookie")??"").split(";").map(part=>part.trim()).find(part=>part.startsWith(resumeCookie+"="));
   const value=cookie?.slice(resumeCookie.length+1);
   return opaque(value)?value:null;
 }
 function headers(res,callbackOrigin){res.set({"Cache-Control":"no-store","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"+(callbackOrigin?" "+callbackOrigin:"")});}
 function signInRequired(req,res,params){
   headers(res);
   if(returns.size>=capacity)return reject(res,429);
   const token=randomBytes(32).toString("base64url"),key=browserKey(req)??randomBytes(32).toString("base64url");
   returns.set(hash(token),{params,browser:hash(key),expires:clock()+ttlMs});
   res.append("Set-Cookie",resumeCookie+"="+key+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+Math.ceil(ttlMs/1000));
   return res.status(401).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Stellar Cyber ISOC MCP</title><h1>Sign in first</h1><p>Open <a href="'+esc(signInPath)+'?resume='+token+'">the team sign-in page</a> and sign in with your own invitation to continue this connection.</p>');
 }
 function reject(res,status=400){headers(res);return res.status(status).type("text").send("Connection approval unavailable.");}
 const router=express.Router();
 router.use((req,res,next)=>["GET","POST"].includes(req.method)?next():reject(res,405));
 router.get("/",async(req,res)=>{
   sweep();if(closed)return reject(res,503);if(pending.size>=capacity)return reject(res,429);
   // The return token is single-use and tied to the browser that began the
   // validated OAuth request. Consent is minted only after member sign-in.
   const member=identify?identify(req):null;
   let q=req.query,returnKey;
   if(Object.hasOwn(q,"resume")){
     if(!member||Object.keys(q).length!==1||!opaque(q.resume))return reject(res,403);
     returnKey=hash(q.resume);
     const entry=returns.get(returnKey),key=browserKey(req);
     if(!entry||!key||entry.browser!==hash(key))return reject(res,403);
     q=entry.params;
   }
   if(Object.keys(q).some(k=>!keys.has(k)||typeof q[k]!=="string"||q[k].length>2048)||typeof q.client_id!=="string"||!q.client_id||q.response_type!=="code"||q.code_challenge_method!=="S256"||!opaque(q.code_challenge)||(q.resource!==undefined&&q.resource!==resource)||(q.scope!==undefined&&q.scope!=="mcp:tools")||(q.state?.length??0)>512)return reject(res);
   let client;try{client=await lookupClient(q.client_id);}catch{return reject(res);}
   const redirect=q.redirect_uri??(client?.redirect_uris?.length===1?client.redirect_uris[0]:null);
   if(!client||!redirect||!registeredCallbackAllowed(client.redirect_uris,redirect))return reject(res);
   if(closed)return reject(res,503);
   const params=Object.freeze({...q,redirect_uri:redirect});
   if(identify&&!member)return signInPath?signInRequired(req,res,params):reject(res,401);
   sweep();if(pending.size>=capacity)return reject(res,429);
   if(returnKey&&!returns.delete(returnKey))return reject(res,403);
   const nonce=randomBytes(32).toString("base64url");
   pending.set(hash(nonce),{params,member,expires:clock()+ttlMs});
   headers(res,new URL(redirect).origin);
   res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Stellar Cyber ISOC MCP</title><h1>Approve MCP connection</h1><p>Gateway: <strong>'+esc(origin)+'</strong><br>Client callback: <strong>'+esc(new URL(redirect).origin)+'</strong></p>'+(member?'<p>Signed in as <strong>'+esc(member)+'</strong></p>':'')+'<p>This permits the requested connection to proceed to normal product authentication. It does not grant Stellar Cyber permissions.</p><p>Never enter your product password or verification code on this page.</p><form method="post" action="/authorize"><input type="hidden" name="request" value="'+nonce+'"><button type="submit" name="decision" value="approve">Continue</button> <button type="submit" name="decision" value="deny">Cancel</button></form></html>');
 });
 router.post("/",express.urlencoded({extended:false,limit:"1kb",parameterLimit:2}),(req,res,next)=>{
   sweep();if(closed)return reject(res,503);
   if(req.get("origin")!==origin)return reject(res,403);
   const b=req.body;if(!b||Object.keys(b).length!==2||!opaque(b.request)||!["approve","deny"].includes(b.decision))return reject(res);
   const key=hash(b.request),entry=pending.get(key);if(!entry)return reject(res,403);
   pending.delete(key);headers(res,new URL(entry.params.redirect_uri).origin);
   if(identify){const current=identify(req);if(!current||current!==entry.member)return reject(res,403);}
   req.body={...entry.params};
   // Only the exact registered request gets a one-time consent context.
   local.run({params:entry.params,approved:b.decision==="approve",used:false,member:entry.member??null},next);
 });
 // Body-parser errors can contain submitted content: never log them.
 router.use((_error,_req,res,_next)=>reject(res,400));
 function approved(request){const a=local.getStore();if(closed||!a||a.used)return false;a.used=true;return a.approved&&a.params.client_id===request.client_id&&a.params.redirect_uri===request.redirect_uri&&request.resource===resource&&request.scope==="mcp:tools";}
 return Object.freeze({router,approved,member:()=>local.getStore()?.member??null,close:()=>{closed=true;pending.clear();returns.clear();}});
}
