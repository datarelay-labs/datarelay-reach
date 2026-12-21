import {favicon} from "./native_login_view.mjs";
import {isDesktopLoginPath} from "./desktop_login.mjs";
// Service-type member channel for the central Gateway (D09).
// Every team member holds an independent invitation code. On a Gateway page the
// member signs in, enters their own DP address and DP-visible account, and sees
// only their own one-time trusted login links. There is no shared owner secret
// and no fixed DP: admission, DP target, login links and the single binding slot
// are all scoped to the signed-in member. The invitation is never part of an
// MCP/OAuth exchange and never reaches the model client; DP passwords are never
// entered here (the DP's own login happens in the trusted login viewer).
import express from "express";
import {createSiteRegistry,siteAliasLimit} from "./site_registry.mjs";
import {createSiteConsent} from "./site_consent.mjs";
import {randomBytes,createHash,timingSafeEqual} from "node:crypto";


const COOKIE="__Host-isoc_member";
const PREFIX="/native-login/member";
const PENDING_SCRIPT=`const region=document.getElementById("pending-logins");
let last;
async function poll(){
 try{
  const response=await fetch("${PREFIX}/pending",{cache:"no-store"});
  if(response.status===401||response.status===403)return;
  if(response.ok){
   const html=await response.text();
   if(html!==last){region.innerHTML=html;last=html;}
  }
 }catch{}
 setTimeout(poll,3000);
}
setTimeout(poll,3000);`;
const ID=/^[A-Za-z0-9._-]{1,64}$/u;
const validResume=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{43}$/u.test(value);
const returnQuery=resume=>validResume(resume)?"?resume="+resume:"";
const returnField=resume=>validResume(resume)?'<input type="hidden" name="resume" value="'+resume+'">':"";
// A sign-in may return to exactly one place besides the console: the direct sign-in link of a site or a pending request.
const validSiteNext=value=>typeof value==="string"&&/^\/native-login\/site-add\?(?:site_id=[0-9a-f-]{36}(?:&workspace=[0-9a-f-]{36})?|request=[0-9a-f-]{36})$/u.test(value);
const validBody=(body,fields,validNext=null)=>body&&fields.every(field=>typeof body[field]==="string"&&Object.hasOwn(body,field))&&
 Object.keys(body).length===fields.length+(Object.hasOwn(body,"resume")&&validResume(body.resume)?1:0)+
  (validNext&&Object.hasOwn(body,"next")&&validNext(body.next)?1:0);
const ACCOUNT=/^[^\s/\x00-\x1f\x7f]{1,256}$/u;
const digest=value=>createHash("sha256").update(value).digest();
const esc=value=>String(value).replace(/[&<>"']/gu,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const bad=()=>Error("Trusted member channel configuration required");
const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;

export function hashInvitation(invitation){
 if(typeof invitation!=="string"||invitation.length<32||invitation.length>256||/[\x00-\x1f\x7f]/u.test(invitation))throw bad();
 return digest(invitation).toString("hex");
}

function parseRoster(members){
 if(!Array.isArray(members)||members.length<1||members.length>64)throw bad();
 const roster=new Map(),seenHashes=new Set();
 for(const entry of members){
  if(!entry||typeof entry.id!=="string"||!ID.test(entry.id)||typeof entry.codeHash!=="string"||!/^[a-f0-9]{64}$/u.test(entry.codeHash)||
     roster.has(entry.id)||seenHashes.has(entry.codeHash))throw bad();
  roster.set(entry.id,Buffer.from(entry.codeHash,"hex"));seenHashes.add(entry.codeHash);
 }
 return roster;
}

function keyForProfile(profile){
 return profile?JSON.stringify([profile.generic===true,profile.origin,profile.pin,profile.account,...(profile.site_id?[profile.site_id,profile.connectAddress,profile.source]:[])]):null;
}

export function createMemberChannel({origin,members,dpPolicy,loginTtlMs,sessionTtlMs=null,maxSessions,idleTtlMs=null,captureSurfaces=[],
  genericEnabled=false,siteConsentEnabled=false,desktopLogin=null,registryDirectory=null,consoleTtlMs,memberIdleTtlMs=consoleTtlMs??24*60*60*1000,maxConsolesPerMember=4,maxPendingPerMember=2,maxFailures=5,lockoutMs=60*1000,clock=Date.now}={}){
 if(typeof origin!=="string"||!Array.isArray(members)||members.length<1||members.length>64||
    !dpPolicy||typeof dpPolicy.validate!=="function"||((genericEnabled||siteConsentEnabled)&&typeof dpPolicy.validateSite!=="function")||
    ![loginTtlMs,memberIdleTtlMs,lockoutMs].every(duration)||(idleTtlMs!==null&&!duration(idleTtlMs))||(sessionTtlMs!==null&&!duration(sessionTtlMs))||
    !Number.isSafeInteger(maxSessions)||maxSessions<1||maxSessions>64||
    ![maxConsolesPerMember,maxPendingPerMember,maxFailures].every(value=>Number.isSafeInteger(value)&&value>0&&value<=64)||
    typeof clock!=="function"||!Array.isArray(captureSurfaces)||captureSurfaces.length>16||
    !captureSurfaces.every(value=>typeof value==="string"&&/^[a-z_]{1,32}$/u.test(value)))throw bad();
 try{const base=new URL(origin);if(base.protocol!=="https:"||base.origin!==origin)throw bad();}catch{throw bad();}
 let roster=parseRoster(members);
 let persistence;
 const registry=registryDirectory&&createSiteRegistry({directory:registryDirectory,dpPolicy,identity:member=>roster.get(member),clock,
  removeState:(member,siteId)=>persistence?.store.remove({member,siteId})});
 let workingSites;
 const decoy=digest("not-a-member");
 const state=new Map([...roster.keys()].map(id=>[id,{profile:null,validating:false,failures:0,lockedUntil:0}]));
 const consoles=new Map();   // session key -> {member, expires}
 const pending=new Map();    // link key -> {member,url,expires,signal,cancel}
 const leases=new Map();     // admission key -> lease
 let unknownFailures=0,unknownLockedUntil=0,closed=false;

 const sweep=()=>{
  const now=clock();
  for(const [key,entry] of consoles)if(entry.expires<=now)consoles.delete(key);
  for(const [key,entry] of pending)if(entry.expires<=now)remove(key);
 };
 function remove(key){const entry=pending.get(key);if(!entry)return;pending.delete(key);entry.signal.removeEventListener("abort",entry.cancel);}
 function cookieValue(req){
  for(const part of String(req.headers?.cookie??"").split(";")){
   const [name,...rest]=part.trim().split("=");
   if(name===COOKIE)return rest.join("=");
  }
  return null;
 }
 function setConsoleCookie(res,token,ttl){
  res.append("Set-Cookie",COOKIE+"="+token+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="+Math.floor(ttl/1000));
 }
 const validNext=value=>validSiteNext(value)||!!desktopLogin&&isDesktopLoginPath(value);
 function session(req){
  sweep();
  const value=cookieValue(req);
  if(closed||typeof value!=="string"||!/^[A-Za-z0-9_-]{43}$/u.test(value))return null;
  const key=digest(value).toString("hex");
  const entry=consoles.get(key);
  if(!entry)return null;
  if(req.res&&!req.res.headersSent){
   entry.expires=clock()+memberIdleTtlMs;
   setConsoleCookie(req.res,value,memberIdleTtlMs);
  }
  return {key,member:entry.member};
 }
 function headers(res,poll=false){
  res.set({"Cache-Control":"no-store","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff",
   "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"+
    (poll?"; script-src 'self'; connect-src 'self'":"")});
 }
 function page(res,body,status=200,poll=false,withFavicon=false){
  headers(res,poll);
  if(withFavicon)res.set("Content-Security-Policy",res.get("Content-Security-Policy")+"; img-src 'self'");
  return res.status(status).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8">'+
   '<meta name="viewport" content="width=device-width, initial-scale=1"><title>DataRelay Reach</title>'+body);
 }
 // Plain-language sign-in state for the registered-site list; the raw state stays in data-auth.
 const authLabel=auth=>({ready:"Signed in",expired:"Session expired. Use Start or redo sign-in.",
  login_required:"Sign-in in progress. Open the trusted login below, or start again."}[auth]??"Not signed in");
 const router=express.Router();
 const outer=express.Router();
 outer.use("/member",router);
 function pendingLinks(member){
  const links=[...pending.values()].filter(entry=>entry.member===member)
   .map((entry,index)=>'<li><a href="'+esc(entry.url)+'">Open trusted login '+(index+1)+"</a> (expires "+esc(new Date(entry.expires).toISOString())+")</li>").join("");
  return (links?"<ul>"+links+"</ul><p>If the sign-in page stays blank or shows a server error, it reloads itself up to three times. If it still does not appear, close it and use Start or redo sign-in for a new link.</p>":"<p>None. Approve a connection in your assistant, then this page lists the link.</p>");
 }
 router.get("/assets/reach-favicon.svg",(_req,res)=>{
  headers(res);
  return res.type("image/svg+xml").send(favicon);
 });
 router.get("/pending",(req,res)=>{
  headers(res);
  const current=session(req);
  return current?res.type("html").send(pendingLinks(current.member)):res.sendStatus(401);
 });
 router.get("/pending.js",(_req,res)=>{
  headers(res);
  return res.type("js").send(PENDING_SCRIPT);
 });
 router.get("/",(req,res)=>{
  if(closed)return res.sendStatus(503);
  const current=session(req),resume=req.query.resume;
  if(!current){
   return page(res,"<h1>Team sign-in</h1><p>Gateway: <strong>"+esc(origin)+"</strong></p>"+
    '<form method="post" action="'+PREFIX+'/session">'+returnField(resume)+'<label>Member <input name="member" autocomplete="username" required></label> '+
    '<label>Invitation code <input name="code" type="password" autocomplete="off" required></label> <button>Sign in</button></form>'+
    "<p>Use your own invitation code here. Never enter your DP password on this page.</p>");
  }
  const mine=state.get(current.member);
  const profile=mine.profile;
  if((registry||profile)&&validResume(resume)){headers(res);return res.redirect(303,"/authorize"+returnQuery(resume));}
  const field=(name,value)=>'<input type="hidden" name="'+name+'" value="'+esc(value)+'">';
  const manager=registry?'<h2>Registered sites</h2><p>Settings and management. To sign in to a site, open the link your assistant gives you; you do not need this page.</p>'+registry.list(current.member).map(site=>{
   const auth=workingSites?.status(current.member,site.site_id)?.auth_state??"none";
   return '<h3 id="site-'+esc(site.site_id)+'">'+esc(site.alias)+'</h3><p>Registered \u00b7 Browser enabled \u00b7 Native API unavailable</p>'+
    '<form method="post" action="'+PREFIX+'/sites">'+field("site_id",site.site_id)+
    '<label>Alias <input name="alias" maxlength="'+siteAliasLimit+'" value="'+esc(site.alias)+'"></label> '+
    '<label>HTTPS origin <input name="origin" value="'+esc(site.origin)+'"></label> '+
    (site.kind==="dp"?'DP account '+esc(site.account)+' ':"")+
    '<span data-auth="'+esc(auth)+'">'+esc(authLabel(auth))+'</span> <button name="action" value="update">Save changes</button> '+
    '<button name="action" value="login">Start or redo sign-in</button> '+
    '<button name="action" value="close">End working session for this app across all Work</button> '+
    '<button name="action" value="remove">Delete</button></form>';
  }).join("")+
   '<form method="post" action="'+PREFIX+'/batch"><label>Web application HTTPS origins (one per line) <textarea name="origins"></textarea></label> '+
   '<label>DP address and account (one pair per line, separated by a space) <textarea name="dp"></textarea></label> <button>Add sites</button></form>':null;
  const target=manager??(profile?.generic?"<p>Your web application: <strong>"+esc(profile.origin)+"</strong></p>":
   profile?"<p>Your DP: <strong>"+esc(profile.address)+"</strong> as <strong>"+esc(profile.account)+"</strong> ("+
   (profile.source==="ca"?"certificate verified":"operator-approved key")+")</p>":"<p>Enter your DP address and your DP account name, or the HTTPS address of a web application.</p>");
  return page(res,"<h1>Signed in as "+esc(current.member)+"</h1>"+target+
   '<form method="post" action="'+PREFIX+'/target">'+returnField(resume)+'<label>DP address <input name="address" required></label> '+
   '<label>DP account <input name="account" required></label> <button>'+(registry?"Add DP":"Save")+'</button></form>'+
   (genericEnabled?'<form method="post" action="'+PREFIX+'/target">'+returnField(resume)+
    '<label>Web application HTTPS origin <input name="genericOrigin" type="url" required></label> <button>'+(registry?"Add web application":"Save web application")+'</button></form>':"")+
   (!registry&&siteConsentEnabled&&res.locals.siteConsentEnabled?'<form method="post" action="/native-login/site-add"><button name="action" value="start">Add a site</button></form>':"")+
   '<h2>Pending trusted logins</h2><div id="pending-logins">'+pendingLinks(current.member)+'</div>'+
   '<script defer src="'+PREFIX+'/pending.js"></script>'+
   '<form method="post" action="'+PREFIX+'/logout"><button>Sign out</button></form>',200,true);
 });
 router.use((req,res,next)=>{
  if(req.method!=="POST")return next();
  if(closed)return res.sendStatus(503);
  if(req.get("origin")!==origin)return res.sendStatus(403);
  return next();
 });
 router.post("/session",express.urlencoded({extended:false,limit:"2kb",parameterLimit:4}),(req,res)=>{
  sweep();
  const body=req.body,known=body&&typeof body.member==="string"&&roster.has(body.member);
  const bucket=known?state.get(body.member):null;
  const now=clock();
  if(now<(bucket?bucket.lockedUntil:unknownLockedUntil))return res.sendStatus(429);
  if(!validBody(body,["member","code"],validNext)||body.code.length>256)return res.sendStatus(403);
  const match=timingSafeEqual(digest(body.code),known?roster.get(body.member):decoy);
  if(!known||!match){
   if(bucket){if(++bucket.failures>=maxFailures){bucket.failures=0;bucket.lockedUntil=now+lockoutMs;}}
   else if(++unknownFailures>=maxFailures*4){unknownFailures=0;unknownLockedUntil=now+lockoutMs;}
   return res.sendStatus(403);
  }
  bucket.failures=0;
  const own=[...consoles.values()].filter(entry=>entry.member===body.member).length;
  if(own>=maxConsolesPerMember)return res.sendStatus(429);
  const token=randomBytes(32).toString("base64url");
  consoles.set(digest(token).toString("hex"),{member:body.member,expires:now+memberIdleTtlMs});
  headers(res);
  setConsoleCookie(res,token,memberIdleTtlMs);
  return res.redirect(303,validNext(body.next)?body.next:PREFIX+"/"+returnQuery(body.resume));
 });
 router.post("/target",express.urlencoded({extended:false,limit:"2kb",parameterLimit:4}),async(req,res)=>{
  const current=session(req);
  if(!current)return res.sendStatus(401);
  const body=req.body,mine=state.get(current.member);
  const generic=genericEnabled&&validBody(body,["genericOrigin"]);
  if(!generic&&(!validBody(body,["address","account"])||
     body.address.length>300||!ACCOUNT.test(body.account)))return page(res,"<h1>DP target not accepted</h1><p>Check the address and account name.</p>",400);
  if(mine.validating)return res.sendStatus(429);
  mine.validating=true;
  try{
   const address=generic?body.genericOrigin.trim():body.address;
   const result=registry?null:await (generic?dpPolicy.validateSite(address):dpPolicy.validate(address));
   if(closed)return res.sendStatus(503);
   if(registry){
    const registered=await registry.add(current.member,[{kind:generic?"generic":"dp",origin:address,...(!generic?{account:body.account}:{})}],()=>session(req)?.key===current.key);
    if(registered.status!=="OK")throw Error(registered.status);
   }else mine.profile=Object.freeze({address:generic?address:address.trim(),...(generic?{generic:true}:{account:body.account}),
    origin:result.origin,pin:result.pin,source:result.source});
  }catch{
   if(generic)return page(res,"<h1>Web application not accepted</h1><p>Check the HTTPS origin and its certificate.</p>",400);
   return page(res,"<h1>DP target not accepted</h1><p>This DP address cannot be used. Check the address, its HTTPS certificate and your operator's policy.</p>",400);
  }finally{mine.validating=false;}
  headers(res);
  return res.redirect(303,validResume(body.resume)?"/authorize"+returnQuery(body.resume):PREFIX+"/");
 });
 if(registry){
  const lines=value=>typeof value==="string"?value.split(/\r?\n/u).map(line=>line.trim()).filter(Boolean):[];
  router.post("/batch",express.urlencoded({extended:false,limit:"32kb",parameterLimit:2}),async(req,res)=>{
   const current=session(req);
   if(!current)return res.sendStatus(401);
   const entries=lines(req.body?.origins).map(origin=>({kind:"generic",origin}));
   for(const line of lines(req.body?.dp)){
    const [origin,account,...extra]=line.split(/\s+/u);
    if(extra.length)return res.sendStatus(400);
    entries.push({kind:"dp",origin,account});
   }
   const result=await registry.add(current.member,entries,()=>session(req)?.key===current.key);
   return result.status==="OK"?res.redirect(303,PREFIX+"/"):page(res,"<h1>Sites could not be added</h1><p>"+esc(result.status)+"</p>",400);
  });
  router.post("/sites",express.urlencoded({extended:false,limit:"2kb",parameterLimit:4}),async(req,res)=>{
   const current=session(req);
   if(!current)return res.sendStatus(401);
   const {action,site_id,alias,origin}=req.body??{};
   const member=current.member;
   const found=registry.select(member,site_id);
   if(found.status!=="OK"||site_id!==found.site.site_id)return res.sendStatus(404);
   const close=async id=>workingSites?await workingSites.close(member,id)===true:true;
   let result;
   if(action==="update"||action==="remove"){
    result=await registry.change(member,site_id,action==="remove"?null:{alias,origin},{close,current:()=>session(req)?.key===current.key});
   }else if(action==="close")result={status:await close(site_id)?"OK":"OUTCOME_UNKNOWN"};
   else if(action==="login"){
    result=await workingSites?.activate(member,site_id,"redo");
    if(result?.login_url){headers(res);return res.redirect(303,result.login_url);}
   }
   return result?.status==="OK"?res.redirect(303,PREFIX+"/"):page(res,
    '<h1>Site action unavailable</h1><p>'+esc(result?.status??"CONNECT_VIA_ASSISTANT")+'</p><a href="'+PREFIX+'/">Return to sites</a>',409);
  });
 }
 router.post("/logout",async(req,res)=>{
  const current=session({headers:req.headers});
  if(current){
   for(const [key,entry] of consoles)if(entry.member===current.member)consoles.delete(key);
   for(const [key,entry] of pending)if(entry.member===current.member)remove(key);
   try{
    await Promise.all([
      desktopLogin?.revokeMember(current.member),
      workingSites?workingSites.revokeMember(current.member):persistence?.store.removeMember(current.member)
    ]);
   }catch{return res.sendStatus(500);}
  }
  headers(res);
  res.append("Set-Cookie",COOKIE+"=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
  return res.redirect(303,PREFIX+"/");
 });
 // Parser errors can echo submitted secrets. Discard them entirely.
 router.use((_error,_req,res,_next)=>res.sendStatus(400));

 function liveConsole(member){sweep();for(const entry of consoles.values())if(entry.member===member)return true;return false;}

 // The same target: origin, certificate pin and trust source are unchanged, and the address the profile was pinned to is still one
 // the host answers with (every answer has to pass the address policy). A load-balanced host rotates the order of its addresses, so
 // the first address alone is not an identity; an address the host no longer serves is a different target.
 async function sameTarget(profile,fresh){
  if(["origin","pin","source"].some(field=>fresh[field]!==profile[field]))return false;
  if(fresh.connectAddress===profile.connectAddress)return true;
  try{
   const host=new URL(profile.origin).hostname.replace(/^\[|\]$/gu,"");
   return (await dpPolicy.resolveDestination(host,{all:true})).includes(profile.connectAddress);
  }catch{return false;}
 }
 return Object.freeze({
  ...(desktopLogin?{desktopLoginRouter:desktopLogin.router(session,esc)}:{}),
  ...(siteConsentEnabled?{siteConsent:options=>createSiteConsent({origin,session,page,escape:esc,validate:dpPolicy.validateSite,registry,...options})}:{}),
  ...(registry?{registry,registryDirectory,attachSessionPersistence:value=>{persistence=value;},
    revokeSessionState:member=>persistence?.store.removeMember(member),attachWorkingSites:sites=>{workingSites=sites;}}:{}),
  resolveDestination:dpPolicy.resolveDestination,
  router:outer,loginTtlMs,sessionTtlMs,idleTtlMs,memberIdleTtlMs,signInPath:PREFIX+"/",
  identify:req=>session(req)?.member??null,
  // The newest live trusted-login link of this member, for the same-tab continuation of an approved connection.
  loginLink:member=>{sweep();return [...pending.values()].filter(entry=>entry.member===member&&!entry.signal.aborted).at(-1)?.url??null;},
  memberIds:()=>[...roster.keys()].sort(),
  // A stable, non-secret stand-in for a member's current invitation: it changes when the invitation changes or the member is
  // removed, and reveals nothing of the stored hash. Lets a grant that was kept across a restart prove it still belongs
  // to the same invitation.
  memberFingerprint:member=>{const hash=typeof member==="string"?roster.get(member):undefined;return hash===undefined?null:createHash("sha256").update("isoc-member-fingerprint-v1\u0000").update(hash).digest("hex");},
  // Identity of the member's current DP target; a kept DP session is only taken over for the same target.
  profileKey:member=>keyForProfile(state.get(member)?.profile),
  matchSiteProfile:async(member,profile)=>{
   const identity=roster.get(member);
   if(closed||!identity||!profile)return false;
   if(registry&&profile.site_id){
    const record=registry.list(member).find(site=>site.site_id===profile.site_id);
    if(!record||record.origin!==profile.origin||record.account!==profile.account)return false;
    const fresh=await registry.prepare(record);
    return !closed&&roster.get(member)===identity&&registry.list(member).some(site=>site.site_id===record.site_id&&site.origin===record.origin)&&
     await sameTarget(profile,fresh);
   }
   const fresh=await dpPolicy.validateSite(profile.origin);
   return !closed&&roster.get(member)?.equals(identity)===true&&await sameTarget(profile,fresh);
  },
  // Roster reload without a restart: new sign-ins and new connections change at once.
  // Consoles and pending links of removed or re-keyed members are dropped here; `ended` lists
  // those members so the caller can end their running connections (gateway revokeMember).
  reload:members=>{
   if(closed)throw bad();
   const next=parseRoster(members);
   const dropSessions=id=>{
    for(const [key,entry] of consoles)if(entry.member===id)consoles.delete(key);
    for(const [key,entry] of pending)if(entry.member===id)remove(key);
   };
   let added=0,removed=0,rotated=0;const ended=[];
   for(const [id,hash] of next){
    if(!roster.has(id)){state.set(id,{profile:null,validating:false,failures:0,lockedUntil:0});added++;}
    else if(!roster.get(id).equals(hash)){dropSessions(id);rotated++;ended.push(id);}
   }
   for(const id of roster.keys())if(!next.has(id)){dropSessions(id);state.delete(id);removed++;ended.push(id);}
   roster=next;
   return Object.freeze({added,removed,rotated,ended:Object.freeze(ended)});
  },
  authorizeOwner:async req=>session(req)?.member??null,
  ownerChannelReady:async()=>!closed,
  stats:()=>{sweep();return Object.freeze({leases:leases.size,consoles:consoles.size,pending:pending.size});},
  // The member comes from the trusted consent page; a client selects nothing.
  admit:async(_request,context)=>{
   const member=context?.member;
   if(closed||typeof member!=="string"||!state.has(member))return null;
   const mine=state.get(member);
   const profile=mine.profile;
   const key=registry?Symbol(member):member;
   if((!registry&&!profile)||leases.has(key)||leases.size>=maxSessions)return null;
   let released=false;
   const lease=Object.freeze({release:()=>{if(released)return;released=true;if(leases.get(key)===lease)leases.delete(key);}});
   leases.set(key,lease);                    // reserved before any await: pending counts as capacity
   if(registry)return {connectionOnly:true,owner:member,release:lease.release};
   try{
    const fresh=await (profile.generic?dpPolicy.validateSite(profile.address):dpPolicy.validate(profile.address));
    if(closed||state.get(member)!==mine||mine.profile!==profile||fresh.pin!==profile.pin||fresh.origin!==profile.origin){lease.release();return null;}
    return {origin:profile.origin,pin:fresh.pin,connectAddress:fresh.connectAddress,nativeCertificateException:fresh.source!=="ca",owner:member,...(profile.generic?{generic:true}:{account:profile.account}),
     captureSurfaces:[...captureSurfaces],profileKey:keyForProfile(profile),release:lease.release};
   }catch{lease.release();return null;}
  },
  publishLogin:async({owner,url,signal})=>{
   sweep();
   if(closed||typeof owner!=="string"||!state.has(owner)||!liveConsole(owner)||!(signal instanceof AbortSignal)||signal.aborted)return false;
   let parsed;
   try{parsed=new URL(url);}catch{return false;}
   if(parsed.origin!==origin||!parsed.pathname.startsWith("/native-login/")||parsed.search||parsed.hash)return false;
   if([...pending.values()].filter(entry=>entry.member===owner).length>=maxPendingPerMember||pending.size>=maxSessions*maxPendingPerMember)return false;
   const key=randomBytes(8).toString("hex");
   const entry={member:owner,url:parsed.href,expires:clock()+loginTtlMs,signal,cancel:()=>remove(key)};
   pending.set(key,entry);
   signal.addEventListener("abort",entry.cancel,{once:true});
   return true;
  },
  close:async()=>{closed=true;consoles.clear();for(const key of [...pending.keys()])remove(key);for(const lease of [...leases.values()])lease.release();}
 });
}
