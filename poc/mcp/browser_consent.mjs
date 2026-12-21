import {brand} from "./native_login_view.mjs";
// Browser-only connection approval. Never a DP login or authentication
// substitute: the existing trusted controller and native proof remain mandatory.
import express from "express";
import {AsyncLocalStorage} from "node:async_hooks";
import {randomBytes,createHash} from "node:crypto";
import {EventEmitter} from "node:events";
const keys=new Set(["client_id","redirect_uri","response_type","code_challenge","code_challenge_method","resource","scope","state"]);
const opaque=s=>typeof s==="string"&&/^[A-Za-z0-9_-]{43}$/.test(s);
const resumeCookie="__Host-isoc_oauth_return";
const hash=s=>createHash("sha256").update(s).digest("hex");
const esc=s=>s.replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;", "'":"&#39;"}[c]));
export function createBrowserConsent({resource,lookupClient,callbackAllowed,registeredCallbackAllowed=(registered,requested)=>registered.includes(requested)&&callbackAllowed(requested),clock=()=>Date.now(),ttlMs=120000,capacity=32,resumeTtlMs=600000,resumeCapacity=256,knownOrigins=[],identify=null,signInPath=null,loginLink=null,startAuthorization=null,issuer=null,flightTtlMs=330000,flightCapacity=64,onDiagnostic=null}){
 const target=new URL(resource),origin=target.origin;
 if(target.protocol!=="https:"||target.href!==resource||target.pathname!=="/mcp"||target.username||target.password||target.search||target.hash||typeof lookupClient!=="function"||typeof callbackAllowed!=="function"||typeof registeredCallbackAllowed!=="function"||typeof clock!=="function"||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>120000||!Number.isSafeInteger(capacity)||capacity<1||capacity>64)throw Error("Invalid trusted consent configuration");

 // The return window covers a human member sign-in and DP address entry (minutes);
 // the approval click (ttlMs) stays short. Both are bounded and independent.
 if(!Number.isSafeInteger(resumeTtlMs)||resumeTtlMs<Math.max(1000,ttlMs)||resumeTtlMs>900000||!Number.isSafeInteger(resumeCapacity)||resumeCapacity<1||resumeCapacity>1024)throw Error("Invalid trusted consent configuration");
 if(!Array.isArray(knownOrigins)||knownOrigins.length>64||!knownOrigins.every(value=>typeof value==="string"&&/^https:\/\/[a-z0-9.-]{1,253}$/u.test(value)))throw Error("Invalid trusted consent configuration");
 if(onDiagnostic!==null&&typeof onDiagnostic!=="function")throw Error("Invalid trusted consent configuration");
 // Same-tab continuation: after "Continue" the approval runs inside the Gateway while this browser tab is
 // sent to the member's own trusted DP login and back, instead of a request held open for minutes.
 const flightMode=loginLink!==null||startAuthorization!==null||issuer!==null;
 if(flightMode&&(typeof loginLink!=="function"||typeof startAuthorization!=="function"||typeof issuer!=="string"||issuer!==origin||typeof identify!=="function"||
    !Number.isSafeInteger(flightTtlMs)||flightTtlMs<1000||flightTtlMs>600000||!Number.isSafeInteger(flightCapacity)||flightCapacity<1||flightCapacity>64))throw Error("Invalid trusted consent configuration");
 if((identify!==null&&typeof identify!=="function")||(signInPath!==null&&!/^\/[A-Za-z0-9\/_.-]{0,128}$/u.test(signInPath)))throw Error("Invalid trusted consent configuration");
 const pending=new Map(),returns=new Map(),flights=new Map(),local=new AsyncLocalStorage();let closed=false;
 function sweep(){
   const now=clock();
   for(const entries of [pending,returns])for(const [key,entry] of entries)if(entry.expires<=now)entries.delete(key);
   for(const [member,flight] of flights)if(flight.expires<=now){flight.cancel();flights.delete(member);}
 }
 function browserKey(req){
   const cookie=(req.get("cookie")??"").split(";").map(part=>part.trim()).find(part=>part.startsWith(resumeCookie+"="));
   const value=cookie?.slice(resumeCookie.length+1);
   return opaque(value)?value:null;
 }
 function headers(res,callbackOrigin){res.set({"Cache-Control":"no-store","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"+(callbackOrigin?" "+callbackOrigin:"")});}
 function signInRequired(req,res,params){
   headers(res);
   if(returns.size>=resumeCapacity)return reject(res,429,"sign_in_capacity");
   const token=randomBytes(32).toString("base64url"),key=browserKey(req)??randomBytes(32).toString("base64url");
   returns.set(hash(token),{params,browser:hash(key),expires:clock()+resumeTtlMs});
   res.append("Set-Cookie",resumeCookie+"="+key+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+Math.ceil(resumeTtlMs/1000));
   return res.status(401).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>DataRelay Reach</title><h1>Sign in first</h1><p>Open <a href="'+esc(signInPath)+'?resume='+token+'">the team sign-in page</a> and sign in with your own invitation to continue this connection.</p>');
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
 // Diagnostics are built from fixed categories. A value the requester chose (resource, scope, redirect,
 // Origin, parameter names) is never copied; only server-configured origins and fixed vocabularies are named.
 const known=new Set(knownOrigins),commonExtras=new Set(["nonce","prompt","access_type","login_hint","audience","display","max_age","ui_locales","id_token_hint","acr_values","claims","response_mode","include_granted_scopes","request","request_uri"]);
 const originOf=value=>{try{return new URL(value).origin;}catch{return null;}};
 const knownOrigin=value=>{const found=originOf(value);return found&&known.has(found)?found:undefined;};
 const resourceKind=value=>{const found=originOf(value);return found===null||found==="null"?"invalid":found===origin?"same_origin_other_path":"other_origin";};
 const redirectKind=value=>{
   let u;try{u=new URL(value);}catch{return "invalid";}
   if(u.protocol==="https:")return known.has(u.origin)?"https_known_origin":"https_other_origin";
   if(u.protocol==="http:")return ["127.0.0.1","[::1]","localhost"].includes(u.hostname)?"loopback":"http_other";
   return "invalid";
 };
 const vocabulary=(value,allowed)=>value===undefined?"absent":allowed.includes(value)?value:"other";
 const ignoredNote=names=>({ignored_count:names.length,ignored_known:names.filter(name=>commonExtras.has(name)).slice(0,8)});
 // The final redirect is sealed here exactly as the Gateway seals every authorization redirect:
 // a registered callback, either code or error, and the RFC 9207 issuer.
 function seal(location){
   const to=new URL(location),base=new URL(to);base.search="";
   if(to.hash||!callbackAllowed(base.href)||!(to.searchParams.has("code")!==to.searchParams.has("error")))throw Error("Invalid redirect");
   to.searchParams.set("iss",issuer);
   return to.href;
 }
 const ERROR_CODES=new Set(["access_denied","temporarily_unavailable","invalid_request","invalid_scope","server_error"]);
 function errorLocation(params,code){
   const u=new URL(params.redirect_uri);
   u.searchParams.set("error",ERROR_CODES.has(code)?code:"server_error");
   if(params.state!==undefined)u.searchParams.set("state",params.state);
   return seal(u.href);
 }
 async function startFlight(req,res,entry){
   try{
     const member=entry.member;
     let client=null;
     try{client=await lookupClient(entry.params.client_id);}catch{client=null;}
     if(!client||!registeredCallbackAllowed(client.redirect_uris,entry.params.redirect_uri))return reject(res,400,"flight_client");
     if(closed)return reject(res,503,"closed");
     sweep();
     if(!flights.has(member)&&flights.size>=flightCapacity)return reject(res,429,"flight_capacity");
     // A member has one connection attempt at a time; a new Continue replaces the previous one.
     const previous=flights.get(member);
     if(previous){
       previous.cancel();
       // Let the replaced attempt release its capacity and its DP slot before the new one asks for them.
       let timer;
       await Promise.race([previous.settled,new Promise(resolve=>{timer=setTimeout(resolve,5000);})]);
       clearTimeout(timer);
       if(closed)return reject(res,503,"closed");
     }
     const key=browserKey(req)??randomBytes(32).toString("base64url");
     const sealed=new EventEmitter();sealed.destroyed=false;sealed.writableFinished=false;
     const flight={browser:hash(key),expires:clock()+flightTtlMs,location:null,ended:false,cancel:null,settled:Promise.resolve()};
     sealed.redirect=(status,location)=>{
       if(flight.ended||flight.location)return;
       try{if(status!==302||typeof location!=="string")throw Error("Invalid redirect");flight.location=seal(location);}
       catch{flight.location=errorLocation(entry.params,"server_error");}
       sealed.writableFinished=true;
       // The authorization code lives 120 seconds; so does its hand-off.
       flight.expires=Math.min(flight.expires,clock()+120000);
     };
     flight.cancel=()=>{
       if(flight.ended)return;
       flight.ended=true;
       if(!sealed.writableFinished){sealed.destroyed=true;sealed.emit("close");}
     };
     flights.set(member,flight);
     const params={redirectUri:entry.params.redirect_uri,codeChallenge:entry.params.code_challenge,state:entry.params.state,
       scopes:entry.params.scope===undefined?[]:["mcp:tools"],resource:new URL(resource)};
     // Only this exact registered request gets a one-time consent context, as before.
     local.run({params:entry.params,approved:true,used:false,member},()=>{
       flight.settled=Promise.resolve().then(()=>startAuthorization(client,params,sealed)).then(()=>{},error=>{
         if(flight.ended||flight.location)return;
         const code=typeof error?.errorCode==="string"?error.errorCode:"server_error";
         try{flight.location=errorLocation(entry.params,code);}catch{flight.ended=true;}
         if(onDiagnostic)try{onDiagnostic({kind:"consent_flight",reason:"failed",code:ERROR_CODES.has(code)?code:"server_error"});}catch{}
       });
     });
     res.append("Set-Cookie",resumeCookie+"="+key+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+Math.ceil(flightTtlMs/1000));
     return res.status(303).set("Location","/authorize?continue=1").end();
   }catch{return reject(res,500,"flight_start");}
 }
 function continueFlight(req,res,member){
   sweep();headers(res);
   if(closed)return reject(res,503,"closed");
   // `returned=1` is added only by the trusted viewer after a hand-back: the sign-in is over, so this tab
   // must never be sent back to the (now closed) viewer and only waits for the connection to complete.
   const returned=req.query.returned==="1";
   if(!member||req.query.continue!=="1"||(Object.hasOwn(req.query,"returned")&&!returned)||Object.keys(req.query).length!==(returned?2:1))return reject(res,403,"flight_invalid",{member_signed_in:!!member});
   const flight=flights.get(member),key=browserKey(req);
   if(!flight||!key||flight.browser!==hash(key))return reject(res,403,"flight_unknown",{cookie_present:!!key,flight_present:!!flight});
   if(flight.location){
     flights.delete(member);
     return res.status(302).set("Location",flight.location).end();
   }
   if(flight.ended){flights.delete(member);return reject(res,409,"flight_ended");}
   let link=null;
   try{link=returned?null:loginLink(member);}catch{link=null;}
   if(typeof link==="string"&&link.startsWith(origin+"/native-login/"))return res.status(302).set("Location",link).end();
   const head='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="refresh" content="1"><title>DataRelay Reach</title>';
   if(returned)res.set("Content-Security-Policy",res.get("Content-Security-Policy")+"; img-src 'self'");
   return res.status(200).type("html").send(returned?head+brand+"<h1>Sign-in complete</h1><p>Finishing the connection to your assistant. This page continues automatically; keep this tab open.</p>"
     :head+"<h1>Preparing your DP sign-in</h1><p>This page continues automatically to your DP sign-in. Keep this tab open.</p>");
 }
 const router=express.Router();
 router.use((req,res,next)=>["GET","POST"].includes(req.method)?next():reject(res,405,"method",{method:req.method}));
 router.get("/",async(req,res)=>{
   if(flightMode&&Object.hasOwn(req.query,"continue"))return continueFlight(req,res,identify(req));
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
   const note=ignoredNote(ignored);
   if(!q.client_id)return reject(res,400,"client_id_missing",note);
   if(q.response_type!=="code")return reject(res,400,"response_type_not_code",{...note,response_type_kind:vocabulary(q.response_type,["token","id_token","none"])});
   if(q.code_challenge_method!=="S256")return reject(res,400,"code_challenge_method_not_s256",{...note,method_kind:vocabulary(q.code_challenge_method,["plain"])});
   if(!opaque(q.code_challenge))return reject(res,400,"code_challenge_format",{...note,present:q.code_challenge!==undefined,length:q.code_challenge?.length??0});
   if(q.resource!==undefined&&q.resource!==resource)return reject(res,400,"resource_mismatch",{...note,resource_kind:resourceKind(q.resource)});
   // The only scope is mcp:tools; an empty or repeated list names no other scope and means that scope.
   const scopes=q.scope===undefined?[]:q.scope.split(/\s+/u).filter(Boolean);
   if(scopes.some(name=>name!=="mcp:tools"))return reject(res,400,"scope_not_supported",{...note,scope_count:scopes.length,includes_mcp_tools:scopes.includes("mcp:tools")});
   if(q.scope!==undefined)q.scope="mcp:tools";
   if((q.state?.length??0)>512)return reject(res,400,"state_too_long",{...note,length:q.state.length});
   let client;try{client=await lookupClient(q.client_id);}catch{return reject(res,400,"client_lookup_error",note);}
   const idKind=/^https:\/\//u.test(q.client_id)?"https_url":"opaque";
   if(!client)return reject(res,400,"client_unknown",{...note,client_id_kind:idKind});
   const redirect=q.redirect_uri??(client.redirect_uris?.length===1?client.redirect_uris[0]:null);
   if(!redirect)return reject(res,400,"redirect_uri_missing",{...note,registered_count:client.redirect_uris?.length??0});
   if(!registeredCallbackAllowed(client.redirect_uris,redirect)){
     const registered=Array.isArray(client.redirect_uris)&&client.redirect_uris.includes(redirect);
     return reject(res,400,"redirect_uri_not_allowed",{...note,redirect_kind:redirectKind(redirect),origin:knownOrigin(redirect),requested_is_registered:registered,policy_allows_requested:callbackAllowed(redirect),registered_count:client.redirect_uris?.length??0,registered_origins:(client.redirect_uris??[]).map(value=>knownOrigin(value)??"other")});
   }
   if(closed)return reject(res,503,"closed");
   const params=Object.freeze({...q,redirect_uri:redirect});
   if(identify&&!member)return signInPath?signInRequired(req,res,params):reject(res,401,"member_required");
   sweep();if(pending.size>=capacity)return reject(res,429,"approval_capacity");
   if(returnKey&&!returns.delete(returnKey))return reject(res,403,"resume_already_used");
   const nonce=randomBytes(32).toString("base64url");
   pending.set(hash(nonce),{params,member,expires:clock()+ttlMs});
   headers(res,new URL(redirect).origin);
   res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>DataRelay Reach</title><h1>Approve MCP connection</h1><p>Gateway: <strong>'+esc(origin)+'</strong><br>Client callback: <strong>'+esc(new URL(redirect).origin)+'</strong></p>'+(member?'<p>Signed in as <strong>'+esc(member)+'</strong></p>':'')+'<p>This permits the requested connection to proceed to normal product authentication. It does not grant Stellar Cyber permissions.</p><p>Never enter your product password or verification code on this page.</p><form method="post" action="/authorize"><input type="hidden" name="request" value="'+nonce+'"><button type="submit" name="decision" value="approve">Continue</button> <button type="submit" name="decision" value="deny">Cancel</button></form></html>');
 });
 router.post("/",express.urlencoded({extended:false,limit:"1kb",parameterLimit:2}),(req,res,next)=>{
   sweep();if(closed)return reject(res,503,"closed");
   if(req.get("origin")!==origin)return reject(res,403,"post_origin",{origin_kind:req.get("origin")===undefined?"absent":req.get("origin")==="null"?"null":"other"});
   const b=req.body;if(!b||Object.keys(b).length!==2||!opaque(b.request)||!["approve","deny"].includes(b.decision))return reject(res,400,"post_body",{fields:b?Object.keys(b).length:-1});
   const key=hash(b.request),entry=pending.get(key);if(!entry)return reject(res,403,"post_request_unknown_or_expired");
   pending.delete(key);headers(res,new URL(entry.params.redirect_uri).origin);
   if(identify){const current=identify(req);if(!current||current!==entry.member)return reject(res,403,"post_member_mismatch",{member_signed_in:!!current});}
   if(flightMode){
     if(b.decision!=="approve"){
       try{return res.status(302).set("Location",errorLocation(entry.params,"access_denied")).end();}catch{return reject(res,400,"flight_redirect");}
     }
     return void startFlight(req,res,entry);
   }
   req.body={...entry.params};
   // Only the exact registered request gets a one-time consent context.
   local.run({params:entry.params,approved:b.decision==="approve",used:false,member:entry.member??null},next);
 });
 // Body-parser errors can contain submitted content: never log them.
 router.use((_error,_req,res,_next)=>reject(res,400,"body_parse"));
 function approved(request){const a=local.getStore();if(closed||!a||a.used)return false;a.used=true;return a.approved&&a.params.client_id===request.client_id&&a.params.redirect_uri===request.redirect_uri&&request.resource===resource&&request.scope==="mcp:tools";}
 return Object.freeze({router,approved,member:()=>local.getStore()?.member??null,close:()=>{closed=true;pending.clear();returns.clear();for(const flight of flights.values())flight.cancel();flights.clear();}});
}
