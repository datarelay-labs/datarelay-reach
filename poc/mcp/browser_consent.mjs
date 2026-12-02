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
export function createBrowserConsent({resource,lookupClient,callbackAllowed,registeredCallbackAllowed=(registered,requested)=>registered.includes(requested)&&callbackAllowed(requested),clock=()=>Date.now(),ttlMs=120000,capacity=32,identify=null,signInPath=null,onDiagnostic=null}){
 const target=new URL(resource),origin=target.origin;
 if(target.protocol!=="https:"||target.href!==resource||target.pathname!=="/mcp"||target.username||target.password||target.search||target.hash||typeof lookupClient!=="function"||typeof callbackAllowed!=="function"||typeof registeredCallbackAllowed!=="function"||typeof clock!=="function"||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>120000||!Number.isSafeInteger(capacity)||capacity<1||capacity>64)throw Error("Invalid trusted consent configuration");

 if(onDiagnostic!==null&&typeof onDiagnostic!=="function")throw Error("Invalid trusted consent configuration");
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
   if(returns.size>=capacity)return reject(res,429,"sign_in_capacity");
   const token=randomBytes(32).toString("base64url"),key=browserKey(req)??randomBytes(32).toString("base64url");
   returns.set(hash(token),{params,browser:hash(key),expires:clock()+ttlMs});
   res.append("Set-Cookie",resumeCookie+"="+key+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+Math.ceil(ttlMs/1000));
   return res.status(401).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Stellar Cyber ISOC MCP</title><h1>Sign in first</h1><p>Open <a href="'+esc(signInPath)+'?resume='+token+'">the team sign-in page</a> and sign in with your own invitation to continue this connection.</p>');
 }
 // Diagnostics name the rejected rule and a few non-secret facts. Never the state, PKCE challenge, nonce,
 // cookies, client id, authorization code, or any parameter value except the public resource and scope names.
 const printable=(value,limit=120)=>typeof value==="string"?value.slice(0,limit).replace(/[^A-Za-z0-9:\/._ ,=<>-]/gu,"?"):undefined;
 function reject(res,status=400,reason="unspecified",detail={}){
   headers(res);
   if(onDiagnostic)try{
     const safe={};
     for(const [key,value] of Object.entries(detail))safe[key]=typeof value==="string"?printable(value):(typeof value==="number"||typeof value==="boolean")?value:Array.isArray(value)?value.slice(0,8).map(item=>printable(String(item),48)):undefined;
     onDiagnostic({kind:"consent_rejected",reason,status,detail:safe});
   }catch{}
   return res.status(status).type("text").send("Connection approval unavailable.");
 }
 const shape=value=>{try{const u=new URL(value);return {origin:u.origin,path:u.pathname.split("/").map(part=>/\d/u.test(part)&&part.length>=6||part.length>=16?"<id>":part).join("/")};}catch{return {origin:"invalid",path:""};}};
 const router=express.Router();
 router.use((req,res,next)=>["GET","POST"].includes(req.method)?next():reject(res,405,"method",{method:req.method}));
 router.get("/",async(req,res)=>{
   sweep();if(closed)return reject(res,503,"closed");if(pending.size>=capacity)return reject(res,429,"approval_capacity");
   // The return token is single-use and tied to the browser that began the
   // validated OAuth request. Consent is minted only after member sign-in.
   const member=identify?identify(req):null;
   let q=req.query,returnKey;
   if(Object.hasOwn(q,"resume")){
     if(!member||Object.keys(q).length!==1||!opaque(q.resume))return reject(res,403,"resume_invalid",{member_signed_in:!!member});
     returnKey=hash(q.resume);
     const entry=returns.get(returnKey),key=browserKey(req);
     if(!entry||!key||entry.browser!==hash(key))return reject(res,403,"resume_unknown_or_other_browser",{cookie_present:!!key,entry_present:!!entry});
     q=entry.params;
   }
   // RFC 6749 section 3.1: unrecognized request parameters are ignored and never carried forward.
   const ignored=Object.keys(q).filter(key=>!keys.has(key));
   if(ignored.length>32)return reject(res,400,"too_many_parameters",{count:ignored.length});
   const known={};
   for(const key of keys)if(Object.hasOwn(q,key)){
     if(typeof q[key]!=="string"||q[key].length>2048)return reject(res,400,"parameter_invalid",{parameter:key,repeated:Array.isArray(q[key]),length:typeof q[key]==="string"?q[key].length:-1});
     known[key]=q[key];
   }
   q=known;
   const note={ignored};
   if(!q.client_id)return reject(res,400,"client_id_missing",note);
   if(q.response_type!=="code")return reject(res,400,"response_type_not_code",{...note,response_type:q.response_type??"absent"});
   if(q.code_challenge_method!=="S256")return reject(res,400,"code_challenge_method_not_s256",{...note,method:q.code_challenge_method??"absent"});
   if(!opaque(q.code_challenge))return reject(res,400,"code_challenge_format",{...note,present:q.code_challenge!==undefined,length:q.code_challenge?.length??0});
   if(q.resource!==undefined&&q.resource!==resource)return reject(res,400,"resource_mismatch",{...note,resource:q.resource});
   // The only scope is mcp:tools; an empty or repeated list names no other scope and means that scope.
   const scopes=q.scope===undefined?[]:q.scope.split(/\s+/u).filter(Boolean);
   if(scopes.some(name=>name!=="mcp:tools"))return reject(res,400,"scope_not_supported",{...note,scope:q.scope});
   if(q.scope!==undefined)q.scope="mcp:tools";
   if((q.state?.length??0)>512)return reject(res,400,"state_too_long",{...note,length:q.state.length});
   let client;try{client=await lookupClient(q.client_id);}catch{return reject(res,400,"client_lookup_error",note);}
   const idKind=/^https:\/\//u.test(q.client_id)?"https_url":"opaque";
   if(!client)return reject(res,400,"client_unknown",{...note,client_id_kind:idKind});
   const redirect=q.redirect_uri??(client.redirect_uris?.length===1?client.redirect_uris[0]:null);
   if(!redirect)return reject(res,400,"redirect_uri_missing",{...note,registered_count:client.redirect_uris?.length??0});
   if(!registeredCallbackAllowed(client.redirect_uris,redirect)){
     const registered=Array.isArray(client.redirect_uris)&&client.redirect_uris.includes(redirect);
     return reject(res,400,"redirect_uri_not_allowed",{...note,...shape(redirect),requested_is_registered:registered,policy_allows_requested:callbackAllowed(redirect),registered_count:client.redirect_uris?.length??0,registered_origins:(client.redirect_uris??[]).map(value=>shape(value).origin)});
   }
   if(closed)return reject(res,503,"closed");
   const params=Object.freeze({...q,redirect_uri:redirect});
   if(identify&&!member)return signInPath?signInRequired(req,res,params):reject(res,401,"member_required");
   sweep();if(pending.size>=capacity)return reject(res,429,"approval_capacity");
   if(returnKey&&!returns.delete(returnKey))return reject(res,403,"resume_already_used");
   const nonce=randomBytes(32).toString("base64url");
   pending.set(hash(nonce),{params,member,expires:clock()+ttlMs});
   headers(res,new URL(redirect).origin);
   res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Stellar Cyber ISOC MCP</title><h1>Approve MCP connection</h1><p>Gateway: <strong>'+esc(origin)+'</strong><br>Client callback: <strong>'+esc(new URL(redirect).origin)+'</strong></p>'+(member?'<p>Signed in as <strong>'+esc(member)+'</strong></p>':'')+'<p>This permits the requested connection to proceed to normal product authentication. It does not grant Stellar Cyber permissions.</p><p>Never enter your product password or verification code on this page.</p><form method="post" action="/authorize"><input type="hidden" name="request" value="'+nonce+'"><button type="submit" name="decision" value="approve">Continue</button> <button type="submit" name="decision" value="deny">Cancel</button></form></html>');
 });
 router.post("/",express.urlencoded({extended:false,limit:"1kb",parameterLimit:2}),(req,res,next)=>{
   sweep();if(closed)return reject(res,503,"closed");
   if(req.get("origin")!==origin)return reject(res,403,"post_origin",{origin:req.get("origin")===undefined?"absent":shape(req.get("origin")).origin});
   const b=req.body;if(!b||Object.keys(b).length!==2||!opaque(b.request)||!["approve","deny"].includes(b.decision))return reject(res,400,"post_body",{fields:b?Object.keys(b).length:-1});
   const key=hash(b.request),entry=pending.get(key);if(!entry)return reject(res,403,"post_request_unknown_or_expired");
   pending.delete(key);headers(res,new URL(entry.params.redirect_uri).origin);
   if(identify){const current=identify(req);if(!current||current!==entry.member)return reject(res,403,"post_member_mismatch",{member_signed_in:!!current});}
   req.body={...entry.params};
   // Only the exact registered request gets a one-time consent context.
   local.run({params:entry.params,approved:b.decision==="approve",used:false,member:entry.member??null},next);
 });
 // Body-parser errors can contain submitted content: never log them.
 router.use((_error,_req,res,_next)=>reject(res,400,"body_parse"));
 function approved(request){const a=local.getStore();if(closed||!a||a.used)return false;a.used=true;return a.approved&&a.params.client_id===request.client_id&&a.params.redirect_uri===request.redirect_uri&&request.resource===resource&&request.scope==="mcp:tools";}
 return Object.freeze({router,approved,member:()=>local.getStore()?.member??null,close:()=>{closed=true;pending.clear();returns.clear();}});
}
