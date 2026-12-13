import {createHash,randomUUID} from "node:crypto";
import {bindingReadiness} from "./native_login_ready.mjs";
import {storedSessionExpiry} from "../browser/session_state.mjs";
import {canonicalSiteOrigin} from "./dp_target.mjs";
import {STATE_INDEPENDENT_FAILURES,TRANSIENT_OPEN_FAILURES,openFailureCause} from "./open_failure.mjs";

export const memberConnectionProfile="member-only";
const upstreamEnd=reason=>reason==="UPSTREAM_EXPIRED"||reason==="UPSTREAM_SIGNED_OUT";
export const nativeSiteEndState=reason=>reason==="expired"||upstreamEnd(reason)?"closed_expired":reason==="idle"?"closed_idle":reason==="revoked"?"closed_revoked":"closed_error";

// Serialize access to one saved record, including loads that may delete an expired blob.
const stateOperations=new WeakMap(),parkedSites=new WeakMap();

// The gateway retains claims across trusted replacement grants.

// A member's sign-ins were all removed (revocation): no site of theirs is kept any more.
export function forgetParkedSites(siteOwners,member){
  const parkedAll=parkedSites.get(siteOwners);
  if(parkedAll)for(const key of [...parkedAll.keys()])if(JSON.parse(key)[0]===member)parkedAll.delete(key);
}

export function createBrowserWorkspace({owner,member,resource,capacity=3,requestTtlMs=600000,waitCleanup=cleanup=>cleanup,closedTtlMs=300000,siteLifecycle=false,registry=null,sessionPersistence=null,onDiagnostic=sessionPersistence?.onDiagnostic,siteOwners=new Map(),siteCapacity=null,prepareRegistered=null,preparePublic=null,linkScope=null,isRevoking=()=>false,onNoReady=()=>{},now=Date.now,reserve=()=>true,release=()=>{}}){
 const sites=new Map(),retired=new Map(),expired=new Set(),loginReasons=new Map();
 let activating=Promise.resolve(),usage=0;
 const activity=()=>siteCapacity?++siteCapacity.usage:++usage;
 let suspended=false,adopting=false,epoch=0;
 let closed=false,qualified=false,publicSite;
 const store=registry&&sessionPersistence?.store;
 const identity=site=>({member,siteId:site.id,origin:site.profile.origin});
 const workspace=Symbol();
 const operations=stateOperations.get(siteOwners)??new Map();
 stateOperations.set(siteOwners,operations);
 // Sites of this member closed to make room after their sign-in was saved (C31). The saved sign-in belongs to the member, not to one
 // connection, so every connection of the member sees the same marks: listed as kept until a session for the site opens again or the
 // saved sign-in is removed, so a closure for room never reads as "never signed in".
 // A mark names the origin it was saved for: a registration whose origin changed has lost that sign-in, so the mark no longer holds.
 const parkedAll=parkedSites.get(siteOwners)??new Map();
 parkedSites.set(siteOwners,parkedAll);
 const parkedKey=id=>JSON.stringify([member,id]);
 const parked={add:(id,origin)=>parkedAll.set(parkedKey(id),origin),
   has:id=>{const origin=parkedAll.get(parkedKey(id));return origin!==undefined&&registry?.select(member,id).site?.origin===origin;},
   delete:id=>parkedAll.delete(parkedKey(id))};
 const claims=id=>[...siteOwners.values()].filter(claim=>claim.member===member&&claim.id===id);
 const loginInProgress=id=>claims(id).some(claim=>claim.workspace!==workspace&&claim.signingIn());
 const peerOpen=id=>claims(id).some(claim=>claim.workspace!==workspace&&claim.open());
 const ending=id=>claims(id).some(claim=>claim.ending());
 const loginBusy=id=>({status:"SITE_BUSY",site_id:id,reason:"LOGIN_IN_PROGRESS"});
 function withState(id,operation){
   const key=JSON.stringify([member,id]);
   const task=(operations.get(key)??Promise.resolve()).then(operation);
   const settled=task.catch(()=>{});
   operations.set(key,settled);
   void settled.then(()=>{if(operations.get(key)===settled)operations.delete(key);});
   return task;
 }
 function claimSite(site){
   if(!registry||!site.profile?.site_id)return;
   siteOwners.set(site,{member,id:site.id,workspace,
     ending:()=>site.memberWideEnd,
     quarantined:()=>site.quarantined===true,
     signingIn:()=>site.savingLogin||!site.handoff&&["pending","human_login","verifying"].includes(site.phase),
     open:()=>site.phase==="ai"||site.handoff&&["human_login","verifying"].includes(site.phase),
     invalidateRestore:()=>{site.loadedState=null;},
     refreshSaved:()=>site.phase==="ai"?snapshot(site,"peer_expiry"):false,
     evictable:()=>site.phase==="ai"&&!site.savingLogin&&!site.evicting&&!site.operations.size,
     lastUsed:()=>site.lastUsed,
     evict:()=>evictSite(site),
     close:(reason,cause)=>closeSite(site,reason,cause)});
 }
 function capacityPeers(){
   if(!siteCapacity)return null;
   const all=[...siteOwners.values()];
   const own=all.filter(claim=>claim.workspace===workspace);
   return own.length>=capacity?own:all.length+(siteCapacity.lingering??0)>=siteCapacity.limit?all:null;
 }
 async function evictSite(site){
   if(site.phase!=="ai"||site.evicting||site.operations.size)return false;
   site.evicting=true;
   try{
     if(site.profile?.site_id){
       if(!store&&siteCapacity)return false;
       if(store&&!await snapshot(site,"close"))return false;
     }
     const closedForRoom=site.phase==="ai"&&await waitCleanup(closeSite(site,"closed_idle","capacity"));
     // A logout or expiry that removed the saved sign-in while the site was closing sets discardState first; such a site is not kept.
     if(closedForRoom&&store&&site.profile?.site_id&&!site.discardState&&!sites.has(site.id))parked.add(site.id,site.profile.origin);
     return closedForRoom;
   }finally{site.evicting=false;}
 }
 async function makeSiteRoom(peers,id){
   const victim=peers.filter(claim=>!(claim.member===member&&claim.id===id)&&claim.evictable()).sort((a,b)=>a.lastUsed()-b.lastUsed())[0];
   if(!victim||!await victim.evict())return false;
   // Only this member's own sites are named back; another member's site ids never leave their workspace.
   return {own:victim.member===member?victim.id:null};
 }
 const registeredSiteMatches=site=>site.profile?.site_id===site.id&&
   registry?.select(member,site.id).site?.origin===site.profile.origin&&!registry.changing(member,site.id);
 const registeredSite=site=>store&&registeredSiteMatches(site);
 function note(site,outcome,reason){
   try{onDiagnostic?.({kind:"session_state",outcome,site_id:site.id,...(reason?{reason}:{})});}catch{}
 }
 // What a stored sign-in looks like, as counts only (never a name or a value). A failed restore deletes the state, so this is the
 // only record left of what was saved and loaded.
 function noteShape(site,phase,state,extra){
   try{
     const cookies=Array.isArray(state?.cookies)?state.cookies:[];
     const nowSeconds=Math.floor(now()/1000);
     const lifetimes=cookies.filter(cookie=>Number.isFinite(cookie?.expires)&&cookie.expires>0).map(cookie=>Math.round(cookie.expires-nowSeconds));
     const count=test=>cookies.filter(test).length;
     const origins=Array.isArray(state?.origins)?state.origins:[];
     sessionPersistence.onDiagnostic?.({kind:"session_state_shape",phase,site_id:site.id,...extra,
       cookies:cookies.length,session_only:cookies.length-lifetimes.length,persistent:lifetimes.length,
       http_only:count(cookie=>cookie?.httpOnly===true),secure:count(cookie=>cookie?.secure===true),
       same_site_none:count(cookie=>cookie?.sameSite==="None"),same_site_lax:count(cookie=>cookie?.sameSite==="Lax"),
       same_site_strict:count(cookie=>cookie?.sameSite==="Strict"),
       ...(lifetimes.length?{earliest_expiry_s:Math.min(...lifetimes)}:{}),
       origins:origins.length,local_storage_keys:origins.reduce((total,entry)=>total+(Array.isArray(entry?.localStorage)?entry.localStorage.length:0),0)});
   }catch{}
 }
 function snapshot(site,trigger,binding){
   if(!store||!site.profile?.site_id)return Promise.resolve(false);
   const generation=site.generation;
   const eligible=()=>!site.discardState&&!site.authRequired&&site.generation===generation&&
     (site.phase==="ai"||trigger==="close"&&site.phase==="closing")&&registeredSite(site)&&!registry.changing(member,site.id);
   const task=(site.snapshot??Promise.resolve()).then(async()=>{
     if(!eligible())return false;
     const handle=binding??await site.binding;
     const state=await handle?.captureState?.();
     if(!state||!eligible())return false;
     // An application can refresh what it keeps in local storage without touching its cookies, so both parts decide whether a
     // periodic save has anything new to write; comparing the cookies alone silently kept the older stored data. The native
     // expiry below stays out of the comparison only because it is decided once per session and never extended; if it ever
     // becomes extendable it has to join the comparison, or a periodic save would keep a stored expiry that has moved on.
     const digest=createHash("sha256").update(JSON.stringify([state.cookies,state.origins,state.upstreamExpiresAt])).digest("hex");
     if(trigger==="periodic"&&digest===site.digest)return false;
     const nativeExpiresAt=handle.sessionExpiresAt?.();
     if([nativeExpiresAt,state.upstreamExpiresAt].some(end=>Number.isFinite(end)&&end<=now()))return false;
     const saved=await withState(site.id,async()=>{
       if(!eligible())return false;
       await store.save({...identity(site),state:{...state,nativeExpiresAt}});
       for(const claim of claims(site.id))claim.invalidateRestore();
       return true;
     });
     if(!saved)return false;
     site.digest=digest;
     if(["idle","close","handback"].includes(trigger)){
       note(site,trigger==="idle"?"SAVED_IDLE":trigger==="handback"?"SAVED_HANDBACK":"SAVED_CLOSE");
       // Read after the save so that it can never hold the save back. A reading that fails adds nothing.
       let usage=null;
       try{usage=await handle.storageUsage?.();}catch{}
       const counts=Object.fromEntries(["session_storage_keys","indexeddb_databases","indexeddb_records"]
         .filter(key=>Number.isSafeInteger(usage?.[key])&&usage[key]>=0).map(key=>[key,usage[key]]));
       noteShape(site,"saved",state,{trigger,...counts});
     }
     return true;
   }).catch(()=>{note(site,"SAVE_FAILED");return false;});
   site.snapshot=task;
   return task;
 }
 async function markReady(site){
   const opening=site.phase!=="ai"&&!site.handoff;
   site.savingLogin=opening&&!!store;
   site.phase="ai";
   site.handoff=false;
   const count=!site.opened&&siteOwners.has(site)?claims(site.id).filter(claim=>claim.open()).length:0;
   site.opened=true;
   if(count>1)try{onDiagnostic?.({kind:"concurrent_site_sessions",site_id:site.id,count});}catch{}
   site.authRequired=false;
   expired.delete(site.id);
   loginReasons.delete(site.id);
   if(!store||!site.profile?.site_id)return;
   try{await snapshot(site,"handback");}finally{site.savingLogin=false;}
   if(site.phase!=="ai"||site.periodic)return;
   site.periodic=setInterval(()=>{if(!site.snapshotPending){
     site.snapshotPending=true;
     void snapshot(site,"periodic").finally(()=>{site.snapshotPending=false;});
   }},sessionPersistence.periodicMs);
   site.periodic.unref();
 }
 async function loadSnapshot(site){
   if(!registeredSite(site)||expired.has(site.id)||site.skipRestore)return null;
   try{return await withState(site.id,async()=>{
     let reason;
     const result=await store.load({...identity(site),maxAgeMs:sessionPersistence.maxAgeMs,report:value=>{reason=value;}});
     const expiry=result&&(Number.isFinite(result.state.nativeExpiresAt)&&result.state.nativeExpiresAt<=now()?
       "NATIVE_EXPIRED":storedSessionExpiry(result.state,result.savedAt,now(),sessionPersistence.maxAgeMs));
     if(expiry){
       await store.remove(identity(site));
       site.loginReason=expiry;
       note(site,"NO_STATE",site.loginReason);
       return null;
     }
     if(result?.state){
       note(site,"LOADED");
       noteShape(site,"loaded",result.state,{age_s:Math.max(0,Math.round((now()-result.savedAt)/1000)),
         ...(Number.isSafeInteger(result.expiredCookiesDropped)?{expired_cookies_dropped:result.expiredCookiesDropped}:{})});
     }else{
       site.loginReason=reason??"ABSENT";
       note(site,"NO_STATE",site.loginReason);
     }
     site.loadedState=result?.state??null;
     return site.loadedState;
   });}catch{site.loginReason="LOAD_FAILED";note(site,"LOAD_FAILED");return null;}
 }
 function bindingOptions(site,restoreState){
   if(!site.profile?.site_id)return {};
   return {
     preserveOnDispose:()=>!site.memberWideEnd&&(site.preservePeer||peerOpen(site.id)),
     ...(store?{beforeIdleClose:binding=>snapshot(site,"idle",binding)}:{}),
     ...(restoreState?{restoreState,onRestoreResult:async({outcome,reason})=>{
       if(site.phase==="closing"||site.phase==="closed")return;
       if(outcome==="RESTORED"){site.restored=true;note(site,"RESTORED");return;}
       note(site,"RESTORE_FAILED",reason);
       loginReasons.set(site.id,reason??"RESTORE_FAILED");
       site.authRequired=true;
       expired.add(site.id);
       try{await withState(site.id,async()=>{
         if(!site.controller.signal.aborted&&site.loadedState===restoreState)await store.remove(identity(site));
       });}
       catch{note(site,"DELETE_FAILED");throw Error("Session state deletion failed");}
     }}:{})
   };
 }
 async function removeSaved(site){
   if(!store)return true;
   try{await withState(site.id,async()=>{
     await store.remove({member,siteId:site.id});
     parked.delete(site.id);
     for(const claim of claims(site.id))claim.invalidateRestore();
   });return true;}
   catch{note(site,"DELETE_FAILED");return false;}
 }
 async function discard(site){
   site.discardState=true;
   await site.snapshot;
   return removeSaved(site);
 }
 function insert(profile,phase,binding,dispose){
   const site={id:profile?.site_id??randomUUID(),profile,phase,binding,dispose,generation:0,lastUsed:activity(),operations:new Set(),pages:new Map(),controller:new AbortController()};
   // Bindings without a native registry retain the original single-page route.
   if(phase!=="pending")site.pages.set(randomUUID(),null);
   sites.set(site.id,site);
   parked.delete(site.id);
   if(binding)Promise.resolve(binding).then(value=>{
     site.browserSettings=value?.browserSettings;
     site.listPages=value?.listPages;
     site.recoverablePages=value?.recoverablePages;
     if(site.phase==="ai")void markReady(site);
   },()=>{});
   return site;
 }
 const status=site=>({site_id:site.id,origin:site.profile?.origin??null,phase:site.phase,
   state:site.phase==="ai"?(site.listPages&&pages(site).size===0?"unavailable":"ready"):site.reason??site.phase,
   ...(site.quarantined?{reason:"CLEANUP_INCOMPLETE"}:{}),
   ...site.browserSettings,
   page_ids:site.phase==="ai"&&!suspended?[...pages(site).keys()]:[]});
 function sweep(){for(const [id,entry] of retired)if(entry.expires<=now())retired.delete(id);}
 // Why a working session ended, as a fixed vocabulary: the end of a session was otherwise invisible in the journal.
 const closeOutcomes={closed_by_request:"CLOSED_BY_REQUEST",closed_idle:"CLOSED_IDLE",closed_expired:"CLOSED_EXPIRED",closed_revoked:"CLOSED_REVOKED",closed_logout:"CLOSED_LOGOUT",
   closed_error:"CLOSED_ERROR",shutdown:"CLOSED_SHUTDOWN",disconnected:"CLOSED_DISCONNECTED"};
 const closeOutcome=(reason,cause)=>cause==="capacity"?"CLOSED_CAPACITY":cause==="request_ttl"?"CLOSED_REQUEST_TTL":closeOutcomes[reason]??"CLOSED_OTHER";
 const discardsState=reason=>["closed_revoked","closed_logout","closed_expired"].includes(reason);
 function closeSite(site,reason="closed_error",cause=null){
   site.reason??=reason;
   if(registry&&site.reason==="closed_expired")expired.add(site.id);
   if(site.profile?.site_id){
     if(reason==="closed_logout")loginReasons.set(site.id,"LOGOUT");
     if(reason==="closed_expired")loginReasons.set(site.id,upstreamEnd(cause)?cause:"NATIVE_EXPIRED");
     if(reason==="closed_error"&&!site.cleanup&&!site.authRequired)loginReasons.set(site.id,cause??"CLOSED_ERROR");
   }
   // Replacement can retire the browser route while the registered sign-in remains reusable.
   if(upstreamEnd(cause)||reason==="closed_logout"||reason==="closed_revoked"&&cause!=="replacement"&&cause!=="native_revoked")site.memberWideEnd=true;
   const drop=site.profile?.site_id&&discardsState(reason)&&cause!=="replacement"&&
     (site.memberWideEnd||!peerOpen(site.id));
   const deletion=drop?discard(site):null;
   if(site.cleanup)return deletion?Promise.all([site.cleanup,deletion]).then(results=>results.every(Boolean)):site.cleanup;
   // A failure end carries the failing step as a fixed word (never error text); capacity and request TTL are outcomes of their own.
   note(site,closeOutcome(reason,cause),cause==="capacity"?"EVICTED":upstreamEnd(cause)?cause:reason==="closed_error"&&typeof cause==="string"&&!["capacity","request_ttl"].includes(cause)?cause:undefined);
   const save=cause!=="capacity"&&!!store&&site.profile?.site_id&&site.phase==="ai"&&["closed_by_request","closed_idle","shutdown","disconnected"].includes(reason)&&
     !(reason==="closed_idle"&&site.idleCaptured);

   site.preservePeer=siteOwners.has(site)&&!site.memberWideEnd&&peerOpen(site.id);
   site.phase="closing";
   site.request=null;
   delete site.loginUrl;
   site.viewerReady?.resolve();
   clearTimeout(site.timer);
   clearInterval(site.periodic);
   site.pages.clear();
   // lingering: the cleanup has not finished, so the browser may still run. Its place stays counted until it does.
   const retire=(lingering=false)=>{
     if(sites.get(site.id)!==site)return;
     site.phase="closed";
     sites.delete(site.id);
     siteOwners.delete(site);
     if(site===publicSite)publicSite=undefined;
     if(!closed&&!site.publicContext){
       sweep();
       if(retired.size>=capacity*4)retired.delete(retired.keys().next().value);
       retired.set(site.id,{status:status(site),expires:now()+closedTtlMs});
     }
     if(lingering){
       if(siteCapacity)siteCapacity.lingering=(siteCapacity.lingering??0)+1;
       void site.cleanup.then(()=>{},()=>{}).then(()=>{
         if(siteCapacity)siteCapacity.lingering--;
         if(site.secondary)release();
       });
     }else if(site.secondary)release();
   };
   const quarantine=()=>{
     site.quarantined=true;
     note(site,"CLEANUP_INCOMPLETE");
     return false;
   };
   // Set the cleanup promise before aborting. A binding can report its end during abort.
   site.cleanup=Promise.resolve().then(async()=>{
     if(save)await Promise.allSettled([...site.operations]);
     const preserved=save&&await snapshot(site,"close");
     const deleted=await deletion;
     if(!drop&&site.preservePeer&&(reason==="closed_expired"||cause==="native_revoked")){
       // A saved record can still carry the ending holder's shorter native deadline.
       await Promise.all(claims(site.id).filter(claim=>claim.workspace!==workspace).map(claim=>claim.refreshSaved()));
     }
     let binding;
     try{binding=await site.binding;}
     catch(e){if(e?.code==="NATIVE_CLEANUP_INCOMPLETE")return quarantine();}
     if(binding)try{
       // An explicit close must not log out upstream if the final save failed.
       if((preserved||cause==="capacity"&&store||save&&reason==="closed_by_request")&&!site.discardState)
         binding.preserveSession?.();
       if(site.dispose)await site.dispose(binding);
       else await binding.dispose();
     }catch{return quarantine();}
     retire();
     return deleted!==false;
   });
   void site.cleanup.then(()=>{site.cleanupSettled=true;},()=>{site.cleanupSettled=true;});
   if(siteOwners.has(site)){
     // A failed or stalled disposal cannot hold the registered site's claim forever.
     const disposed=Promise.withResolvers();
     void site.cleanup.then(clean=>{if(!site.quarantined)disposed.resolve(clean);},quarantine);
     void waitCleanup(disposed.promise).then(result=>{
       if(result!==true&&sites.get(site.id)===site){
         site.quarantined=true;
         note(site,"CLEANUP_INCOMPLETE","CLEANUP_TIMEOUT");
         site.controller.abort();
         retire(!site.cleanupSettled);
       }
     });
   }
   if(!save&&cause!=="capacity")site.controller.abort();
   else void site.cleanup.finally(()=>site.controller.abort());
   if(![...sites.values()].some(candidate=>candidate.phase==="ai"))onNoReady();
   return site.cleanup;
 }
 function requestSite(profile=null,skipRestore=false,qualifyRequest=true){
   if(closed||suspended||isRevoking()||typeof member!=="string")return {status:"AUTH_REQUIRED"};
   if(registry&&!profile?.site_id)return {status:"INVALID_INPUT"};
   if(profile?.site_id&&(ending(profile.site_id)||sites.has(profile.site_id)))return {status:"SITE_BUSY",site_id:profile.site_id};
   if(profile?.site_id&&loginInProgress(profile.site_id))return loginBusy(profile.site_id);
   const shared=!!(registry&&siteCapacity);
   const secondary=!shared&&(!registry||[...sites.values()].some(site=>!site.secondary));
   if((shared?capacityPeers()!==null:sites.size>=capacity)||secondary&&!reserve())return {status:"LIMIT_EXCEEDED",
     ...(registry?{active_sites:occupiedSites()}:{})};
   if(qualifyRequest)qualified=true;
   const site=insert(profile,"pending",null,null);
   claimSite(site);
   site.secondary=secondary;
   site.skipRestore=skipRestore;
   const ticket=randomUUID();
   site.request={ticket,expires:now()+requestTtlMs};
   site.timer=setTimeout(()=>void closeSite(site,undefined,"request_ttl"),requestTtlMs);
   site.timer.unref();
   const url=new URL("/native-login/site-add",resource);
   url.searchParams.set("request",ticket);
   if(registry)site.loginUrl=url.href;
   return {status:"OK",site_id:site.id,url:url.href};
 }
 function pendingSite(confirmedMember,request){
   if(closed||suspended||confirmedMember!==member||typeof request!=="string")return null;
   const site=[...sites.values()].find(s=>s.request?.ticket===request);
   if(!site)return null;
   if(site.request.expires<=now()){void closeSite(site,undefined,"request_ttl");return null;}
   return site;
 }
 // Batch 4 calls this only after trusted member sign-in and destination approval.
 // The ticket is an intent, not authority to choose a target or to obtain browser control.
 function beginSite({connection,member:confirmedMember,request,profile,prepare,loadedState}){
   if(closed||suspended||isRevoking()||connection!==owner||confirmedMember!==member||typeof request!=="string")return null;
   const site=pendingSite(confirmedMember,request);
   if(!site)return null;
   if(registry&&(registry.changing(member,site.id)||!site.profile||site.profile.site_id!==profile.site_id||site.profile.origin!==profile.origin||site.profile.account!==profile.account||
      registry.select(member,site.id).site?.origin!==profile.origin))return null;
   const origin=new URL(profile.origin);
   if(origin.protocol!=="https:"||origin.origin!==profile.origin||typeof prepare!=="function")throw Error("Trusted site profile required");
   site.request=null;
   delete site.loginUrl;
   site.profile=Object.freeze({...profile});
   site.phase="human_login";
   site.viewerReady=Promise.withResolvers();
   site.binding=Promise.resolve().then(async()=>{
     const saved=loadedState===undefined?await loadSnapshot(site):loadedState;
     if(site.controller.signal.aborted)return null;
     return prepare({profile:site.profile,signal:site.controller.signal,onEnded:reason=>void nativeEnded(site,reason),
       ...bindingOptions(site,saved),onViewer:(url,signal)=>{
         if(site.phase!=="human_login"||site.controller.signal.aborted||signal?.aborted)return;
         site.loginUrl=url;
         site.viewerSignal=signal;
         site.viewerReady.resolve();
       },verify:handBack=>result.verify(handBack)});
   });
   site.restoration=site.binding.then(binding=>{
     site.browserSettings=binding?.browserSettings;
     return site.restored?result.verify():undefined;
   },()=>{});

   void site.binding.then(()=>site.viewerReady.resolve(),error=>{
     // Why the browser could not be prepared, as one fixed word: a restore that fails this way says nothing about the sign-in.
     site.bindingFailure=openFailureCause(error);
     site.viewerReady.resolve();
     void closeSite(site,undefined,"binding_failed");
   });
   const result=Object.freeze({site_id:site.id,binding:site.binding,signal:site.controller.signal,restoration:site.restoration,cancel:()=>closeSite(site,undefined,"cancelled"),verify:async(handBack=null)=>{
     if(closed||site.phase!=="human_login")return false;
     site.phase="verifying";
     try{
       const binding=await site.binding;
       site.listPages=binding?.listPages;
       site.recoverablePages=binding?.recoverablePages;
       if(site.phase!=="verifying")return false;
       if(!binding||typeof binding.dispose!=="function"||(typeof binding.browserControlAvailable!=="function"&&(!registry||profile.generic!==false))){
         void closeSite(site,undefined,"binding_unsupported");
         return false;
       }
       if(handBack&&await handBack()!==true){void closeSite(site,undefined,"handback_refused");return false;}
       const ready=await bindingReadiness(binding);
       if(site.phase!=="verifying")return false;
       if(ready===null){void closeSite(site,undefined,"readiness_unknown");return false;}
       if(!ready){site.phase="human_login";return false;}
       clearTimeout(site.timer);
       if(!site.pages.size)site.pages.set(randomUUID(),null);
       delete site.loginUrl;
       site.lastUsed=activity();
       await markReady(site);
       return true;
     }catch{void closeSite(site,undefined,"verify_error");return false;}
   }});
   return result;
 }
 function nativeEnded(site,reason){
   if(sites.get(site.id)!==site)return null;
   if(reason==="idle")site.idleCaptured=!!store;
   if(upstreamEnd(reason)&&site.profile?.site_id&&!site.cleanup){
     const holders=claims(site.id);
     if(holders.length)return Promise.all(holders.map(claim=>claim.close("closed_expired",reason))).then(results=>results.every(Boolean));
   }
   return closeSite(site,nativeSiteEndState(reason),upstreamEnd(reason)?reason:reason==="revoked"?"native_revoked":null);
 }
 const restoredAuthNote="Saved sign-in state was restored and no sign-in form appeared, but the application's acceptance is not confirmed. If the page shows a sign-in screen, call site_login with force.";
 function registeredStatus(record){
   const site=sites.get(record.site_id);
   const detail=authStatus(record.site_id);
   const unavailable=detail?.state==="unavailable";
   const active=!!site&&!unavailable&&!["pending","closing","closed"].includes(site.phase);
   // Three separate facts. A hand-over of an already signed-in session keeps auth_state "ready"; it only moves control.
   const handoff=site?.handoff===true&&["human_login","verifying"].includes(site.phase);
   const auth_state=unavailable?"unavailable":detail?.state==="ready"||handoff?"ready":expired.has(record.site_id)?"expired":
     detail&&["pending","human_login","verifying"].includes(detail.state)?"login_required":"none";
   const session_state=unavailable?"unavailable":active?"open":"none";
   const control=unavailable?"none":site?.phase==="ai"?"ai":["human_login","verifying"].includes(site?.phase)?"human":"none";
   const {site_id,alias,origin,kind}=record;
   // "ready" for a restored session only means saved state loaded and no sign-in form appeared. It is not the application
   // accepting the session, so say which of the two the AI is relying on.
   const evidence=auth_state!=="ready"||!site?{}:site.restored===true?{auth_evidence:"restored_unverified",auth_note:restoredAuthNote}:
     {auth_evidence:"signed_in_by_user"};
   return {site_id,alias,origin,kind,auth_state,session_state,control,active,state:auth_state,...evidence,...site?.browserSettings,page_ids:detail?.page_ids??[],
     ...(detail?.login_url?{login_url:detail.login_url}:{}),
     ...(!site&&parked.has(site_id)?{saved_sign_in:true,closed_reason:"capacity"}:{}),
     ...(claims(site_id).some(claim=>claim.quarantined())||detail?.reason==="CLEANUP_INCOMPLETE"?{reason:"CLEANUP_INCOMPLETE"}:{})};
 }
 function registeredList(){return registry.list(member).map(registeredStatus);}
 function occupiedSites(){
   return registeredList().filter(site=>sites.has(site.site_id)).map(({site_id,alias})=>({site_id,alias}));
 }
 function select(selector){
   if(selector!==undefined){
     const result=registry.select(member,selector);
     if(result.candidates)return {status:result.status,candidates:result.candidates.map(({site_id,alias,origin})=>({site_id,alias,origin}))};
     return result;
   }
   const records=registry.list(member);
   return records.length===1?{status:"OK",site:records[0]}:{status:"SITE_REQUIRED"};
 }
 // Names the site of this member that was closed to make room, and whether its sign-in is kept (C31).
 function withRoom(result,closedId){
   if(!closedId||!result||typeof result!=="object")return result;
   const record=registry.select(member,closedId).site;
   const entry={site_id:closedId,...(record?.alias!==undefined?{alias:record.alias}:{}),saved_sign_in:parked.has(closedId)};
   return {...result,closed_to_make_room:[...(result.closed_to_make_room??[]),entry]};
 }
 async function activateSite(id,reason,evict=true,{viewer=false}={}){
   if(closed||suspended)return {status:"AUTH_REQUIRED"};
   if(registry.changing(member,id))return {status:"SITE_BUSY",site_id:id};
   const record=registry.select(member,id).site;
   if(!record||record.site_id!==id)return {status:"SITE_UNAVAILABLE"};
   if(isRevoking()||ending(id))return {status:"SITE_BUSY",site_id:id};
   const requestedReason=reason==="expired"?"NATIVE_EXPIRED":reason==="redo"?"FORCE":undefined;
   const site=sites.get(id);
   if((!site||reason&&site.phase==="ai")&&loginInProgress(id))return loginBusy(id);
   const dropSaved=reason==="expired"||reason==="redo";
   if(site){
     if(viewer&&site.phase==="human_login"){
       if(!site.loginUrl&&site.viewerReady)await site.viewerReady.promise;
       if(closed||suspended||isRevoking()||registry.changing(member,id)||
          registry.select(member,id).site?.origin!==record.origin)return {status:"SITE_UNAVAILABLE"};
       if(site.phase==="human_login"&&(!site.loginUrl||site.viewerSignal?.aborted)){
         if(!await waitCleanup(closeSite(site,undefined,"viewer_unavailable")))return {status:"OUTCOME_UNKNOWN",site_id:id};
         return activateSite(id,undefined,evict,{viewer});
       }
       if(sites.get(id)!==site||site.phase==="closing")return {status:"VIEWER_UNAVAILABLE",site_id:id};
     }
     if(site.phase==="closing")return await waitCleanup(site.cleanup)?activateSite(id,reason,evict):{status:"OUTCOME_UNKNOWN",site_id:id};
     if(reason&&site.phase==="ai"){
       const auth=await reauthenticate(id,{loginReason:requestedReason,dropSaved});
       if(auth?.deletion_failed)return {status:"OUTCOME_UNKNOWN",site_id:id};
       if(auth?.status==="SITE_BUSY")return auth;
       if(auth?.reauthentication_unavailable){
         expired.delete(id);
         return {status:"REAUTH_UNAVAILABLE",site_id:id};
       }
       if(sites.get(id)?.phase==="closing"||!sites.has(id))return activateSite(id,undefined,evict);
     }
     const current=sites.get(id);
     if(current)current.lastUsed=activity();
     return {status:"OK",...registeredStatus(record)};
   }
   const peers=capacityPeers();
   if(peers){
     const room=evict&&await makeSiteRoom(peers,id);
     if(!room)return {status:"LIMIT_EXCEEDED",active_sites:occupiedSites()};
     return withRoom(await activateSite(id,reason,evict),room.own);
   }
   if(!siteCapacity&&sites.size>=capacity){
     if(!evict)return {status:"LIMIT_EXCEEDED",active_sites:occupiedSites()};
     const idle=[...sites.values()].filter(candidate=>candidate.phase==="ai"&&!candidate.operations.size)
       .sort((left,right)=>left.lastUsed-right.lastUsed)[0];
     if(!idle||!await evictSite(idle))return {status:"LIMIT_EXCEEDED",active_sites:occupiedSites()};
     return withRoom(await activateSite(id,reason,evict),idle.profile?.site_id?idle.id:null);
   }
   const requested=requestSite(record,!!reason,false);
   if(requested.status!=="OK")return requested;
   const pending=sites.get(id);
   pending.loading=true;
   if(dropSaved){
     if(!await removeSaved(pending)){
       await closeSite(pending);
       return {status:"OUTCOME_UNKNOWN",site_id:id};
     }
     if(reason==="expired")expired.add(id);
     loginReasons.set(id,requestedReason);
   }
   const saved=prepareRegistered&&store&&!reason?await loadSnapshot(pending):null;
   pending.loading=false;
   if(closed||suspended||pending.phase!=="pending")return {status:"AUTH_REQUIRED"};
   if(registry.changing(member,id)||registry.select(member,id).site?.origin!==record.origin){
     await closeSite(pending);
     return {status:"SITE_UNAVAILABLE"};
   }
   if(!saved)qualified=true;
   if(saved){
     let profile;
     try{profile=await registry.prepare(record);}catch{await closeSite(pending,undefined,"profile_unavailable");return {status:"SITE_UNAVAILABLE"};}
     const opened=beginSite({connection:owner,member,request:pending.request?.ticket,profile,loadedState:saved,
       prepare:options=>prepareRegistered({...options,owner:member})});
     if(opened){
       try{await opened.binding;await pending.restoration;}catch{}
       if(pending.phase==="ai")return {status:"OK",...registeredStatus(record)};
       // The browser never reached the site (no answer, no address, no TLS, no browser): the saved sign-in was not tested, so it is
       // kept and nobody is asked to sign in again. The caller is told the site is unavailable, why in one word, and whether a retry
       // can help. Failures the saved state itself can cause (redirect loops, a refused state, anything unrecognised) still fall
       // back to a person's sign-in, so a bad saved state can never leave the site stuck.
       if(pending.bindingFailure&&!pending.authRequired&&STATE_INDEPENDENT_FAILURES.includes(pending.bindingFailure)){
         if(closed||suspended||isRevoking())return {status:"AUTH_REQUIRED"};
         loginReasons.delete(id);
         note(pending,"RESTORE_UNAVAILABLE",pending.bindingFailure);
         return {status:"SITE_UNAVAILABLE",site_id:id,cause:pending.bindingFailure,retryable:TRANSIENT_OPEN_FAILURES.includes(pending.bindingFailure)};
       }
       if(pending.authRequired&&pending.loginUrl){
         note(pending,"LOGIN_REQUIRED",loginReasons.get(id));
         return {status:"AUTH_REQUIRED",...registeredStatus(record)};
       }
       if(!await closeSite(pending,undefined,"restore_not_ready"))return {status:"OUTCOME_UNKNOWN",site_id:id};
       const next=await activateSite(id,"restore_fallback",evict);
       return pending.authRequired&&next.status==="OK"?{...next,status:"AUTH_REQUIRED"}:next;
     }
   }
   if(!saved){
     const unavailable=pending.loginReason==="ABSENT"?undefined:pending.loginReason;
     note(pending,"LOGIN_REQUIRED",requestedReason??unavailable??loginReasons.get(id)??"ABSENT");
   }
   return {status:"OK",...registeredStatus(record)};
 }
 function findRegistration(entry){
   if(!entry||typeof entry.origin!=="string"||
      Object.keys(entry).some(key=>!["kind","origin","alias","account"].includes(key)))return null;
   const kind=entry.account!==undefined?"dp":entry.kind;
   if(entry.kind!==undefined&&entry.kind!==kind||
      kind!==undefined&&kind!=="generic"&&(kind!=="dp"||entry.account===undefined))return null;
   let origin;
   try{origin=canonicalSiteOrigin(kind==="dp"&&/^[^\s/?#@\\:]+(?::\d{1,5})?$/u.test(entry.origin)?"https://"+entry.origin:entry.origin);}catch{return null;}
   const matches=registry.list(member).filter(site=>site.origin===origin&&
     (kind===undefined||site.kind===kind&&(kind==="generic"||site.account===entry.account))&&
     (entry.alias===undefined||site.alias===entry.alias));
   if(kind!==undefined||matches.length<2)return matches[0]??null;

   // Check for a saved sign-in without loading or pruning it during lookup.
   const hasSignIn=record=>{
     const id=record.site_id;
     return registeredStatus(record).auth_state==="ready"||claims(id).some(claim=>claim.workspace!==workspace&&claim.open())||
       !expired.has(id)&&(parked.has(id)||store?.exists?.({member,siteId:id})===true);
   };
   return matches.map(record=>({record,signIn:Number(hasSignIn(record))}))
     .sort((a,b)=>b.signIn-a.signIn||(a.record.created??"").localeCompare(b.record.created??""))[0].record;
 }
 function registeredOrigin(origin){
   return findRegistration({origin})?.site_id??null;
 }
 async function openPublic(){
   if(closed||suspended)return {status:"AUTH_REQUIRED"};
   if(publicSite?.phase==="ai")return {status:"OK",id:publicSite.id};
   if(publicSite&&!await waitCleanup(publicSite.cleanup))return {status:"OUTCOME_UNKNOWN"};
   if(!siteCapacity&&sites.size>=capacity){
     const idle=[...sites.values()].filter(site=>site.phase==="ai"&&!site.operations.size)
       .sort((left,right)=>left.lastUsed-right.lastUsed)[0];
     if(!idle||!await evictSite(idle))return {status:"LIMIT_EXCEEDED",active_sites:occupiedSites()};
   }
   if(closed||suspended)return {status:"AUTH_REQUIRED"};
   const secondary=!siteCapacity&&[...sites.values()].some(site=>!site.secondary);
   if((!siteCapacity&&sites.size>=capacity)||secondary&&!reserve())return {status:"LIMIT_EXCEEDED",active_sites:occupiedSites()};
   qualified=true;
   const site=publicSite=insert(null,"opening",null,null);
   site.publicContext=true;
   site.secondary=secondary;
   site.binding=Promise.resolve().then(()=>preparePublic({member,signal:site.controller.signal,registeredOrigin,
     onEnded:reason=>void nativeEnded(site,reason)}));
   try{
     const binding=await site.binding;
     if(closed||suspended||site.phase!=="opening")return {status:"ROUTE_UNAVAILABLE"};
     site.browserSettings=binding.browserSettings;
     site.browserBackend=binding.browserBackend;
     site.listPages=binding.listPages;
     site.recoverablePages=binding.recoverablePages;
     await markReady(site);
     return {status:"OK",id:site.id};
   }catch(error){
     void closeSite(site,undefined,"open_failed");
     if(error?.code==="PUBLIC_WORKER_OUTCOME_UNKNOWN")
       return {status:"OUTCOME_UNKNOWN",data:{outcome_facts:{dispatched:"unknown"}}};
     return {status:"BROWSER_UNAVAILABLE"};
   }
 }
 function activate(id,reason,options){
   const task=activating.then(()=>activateSite(id,reason,true,options));
   activating=task.catch(()=>{});
   return task;
 }
 function pages(site){
   return site.listPages?new Map(site.listPages().map(({id,ui})=>[id,ui])):site.pages;
 }
 function suspend(){
   if(closed||suspended)return false;
   suspended=true;
   epoch++;
   for(const site of sites.values())if(site.phase!=="ai"||site.publicContext)void closeSite(site,"closed_revoked","replacement");
   return true;
 }
 async function adopt({owner:next,member:confirmedMember,matches,stillMatches=()=>true,waitCleanup=cleanup=>cleanup}){
   if(closed||!suspended||adopting||confirmedMember!==member||typeof member!=="string"||!member)return false;
   adopting=true;
   const generation=++epoch;
   owner=next;
   const current=()=>!closed&&suspended&&epoch===generation;
   const results=await Promise.all([...sites.values()].filter(site=>site.phase==="ai").map(async site=>{
     try{
       const binding=await site.binding;
       await Promise.allSettled([...site.operations]);
       const match=await matches(site);
       if(!current()||site.phase!=="ai")return false;
       if(match&&await bindingReadiness(binding)===true&&current()&&site.phase==="ai"&&stillMatches(site)&&
          (typeof binding.clearClientState!=="function"||binding.clearClientState()===true))return true;
       if(current())await waitCleanup(closeSite(site,match&&stillMatches(site)?"closed_error":"closed_revoked",match&&stillMatches(site)?"adopt_not_ready":"replacement"));
     }catch{if(current())await waitCleanup(closeSite(site,undefined,"adopt_error"));}
     return false;
   }));
   adopting=false;
   if(!current())return false;
   if(!results.some(Boolean)||![...sites.values()].some(site=>site.phase==="ai"))return false;
   suspended=false;
   return true;
 }
 function authStatus(id){
   if(closed||suspended)return null;
   sweep();
   const site=sites.get(id);
   if(!site)return retired.get(id)?.status??null;
   const state=status(site);
   return {...state,...(site.loginUrl&&!site.viewerSignal?.aborted?{login_url:site.loginUrl}:{}),
     ...(site.phase==="ai"&&state.page_ids.length===0&&site.recoverablePages?.().length?
       {browser_control_available:false,action:"NAVIGATE_TO_APPROVED_SITE"}:{})};
 }
 async function reauthenticate(id,{handoff=false,loginReason="NATIVE_EXPIRED",dropSaved=false}={}){
   const site=sites.get(id);
   if(closed||suspended||isRevoking()||site?.phase!=="ai"||site.evicting)return authStatus(id);
   if(!handoff&&loginInProgress(id))return loginBusy(id);
   site.phase="human_login";
   site.handoff=handoff;
   delete site.viewerSignal;
   const generation=++site.generation;
   const current=phase=>!closed&&!suspended&&site.generation===generation&&site.phase===phase;
   try{
     await Promise.allSettled([...site.operations,site.snapshot]);
     if(!current("human_login"))return authStatus(id);
     if(dropSaved){
       const deleted=await removeSaved(site);
       if(!current("human_login"))return authStatus(id);
       if(!deleted){site.phase="ai";return {deletion_failed:true};}
       site.authRequired=!!store;
       if(loginReason==="NATIVE_EXPIRED")expired.add(id);
       loginReasons.set(id,loginReason);
     }
     const binding=await site.binding;
     if(!current("human_login"))return authStatus(id);
     if(typeof binding.reauthenticate!=="function"){
       site.phase="ai";
       expired.delete(id);
       return {...authStatus(id),reauthentication_unavailable:true};
     }
     const link=await binding.reauthenticate(async handBack=>{
       if(!current("human_login"))return false;
       site.phase="verifying";
       delete site.loginUrl;
       try{
         if(await handBack()===true&&await bindingReadiness(binding)===true&&current("verifying")){
           // A person who signed in again replaces the restored state; handing control over and back proves no sign-in.
           if(!handoff)site.restored=false;
           await markReady(site);
           return true;
         }
       }catch{}
       if(current("verifying"))void closeSite(site,undefined,"reauth_handback_failed");
       return false;
     },signal=>{if(current("human_login"))site.viewerSignal=signal;});
     if(current("human_login")){
       const target=new URL(link);
       if(target.origin!==new URL(resource).origin||!/^\/native-login\/[a-f0-9-]{36}\/$/u.test(target.pathname)||target.search||target.hash||target.username||target.password)
         throw Error("Invalid trusted login link");
       site.loginUrl=target.href;
       if(!handoff)note(site,"LOGIN_REQUIRED",loginReason);
     }
   }catch(error){
     // A hand-over that never started (a browser action is still running) must not cost the person their session.
     if(handoff&&current("human_login")&&error?.message==="Native reauthentication unavailable"){
       site.generation++;site.handoff=false;site.phase="ai";delete site.loginUrl;
       return {...authStatus(id),handoff_unavailable:true};
     }
     if(current("human_login"))void closeSite(site,undefined,"reauth_failed");
   }
   return authStatus(id);
 }
 // The AI asks the person to take over this site's browser: the same session, page and sign-in, nothing re-created.
 async function requestControl(id){
   const record=registry.select(member,id).site;
   const site=sites.get(id);
   if(closed||suspended||record?.site_id!==id||!site||!["ai","human_login","verifying"].includes(site.phase))
     return {status:"SESSION_REQUIRED",site_id:id};
   if(site.phase==="ai"){
     const outcome=await reauthenticate(id,{handoff:true});
     if(outcome?.reauthentication_unavailable)return {status:"CONTROL_UNAVAILABLE",site_id:id};
     if(outcome?.handoff_unavailable)return {status:"BUSY",site_id:id};
     if(sites.get(id)!==site||site.phase==="ai"||site.phase==="closing")return {status:"SESSION_REQUIRED",site_id:id};
   }
   return {status:"OK",...registeredStatus(record)};
 }
 // `ended` tells whether the MCP session that made the call has closed by now. A client that reconnects supersedes its old
 // session and the call still running on it is refused as AUTH_REQUIRED when it completes; that says the session ended, not that
 // the site's sign-in did, so it must not stop the site's later saves (a stale saved state would no longer restore).
 function track(route,call,ended=()=>false){
   if(!live(route))return null;
   route.site.lastUsed=activity();
   const task=Promise.resolve().then(async()=>{
     if(!live(route))return null;
     const result=await call();
     if(store&&result?.isError&&!ended()){
       try{
         const body=JSON.parse(result.content.find(item=>item.type==="text")?.text);
         if(body.status==="AUTH_REQUIRED")
           route.site.authRequired=true;
       }catch{}
     }
     return result;
   });
   route.site.operations.add(task);
   return task.finally(()=>route.site.operations.delete(task));
 }
 function live({site,page,ui,recovering=false,generation=site.generation,ownerEpoch=epoch}){
   if(closed||suspended||site.evicting||ownerEpoch!==epoch||generation!==site.generation||sites.get(site.id)!==site||site.phase!=="ai")return false;
   if(registry&&site.profile?.site_id&&(registry.changing(member,site.id)||registry.select(member,site.id).site?.origin!==site.profile.origin))return false;
   if(page===undefined)return true;
   const available=pages(site);
   return (available.has(page)&&available.get(page)===ui)||
     recovering&&site.recoverablePages?.().some(entry=>entry.id===page&&entry.ui===ui)===true;
 }
 function resolve(siteId,pageId,pageScoped,allowRecovery=false){
   if(closed||suspended)return null;
   const eligible=[...sites.values()].filter(s=>s.phase==="ai");
   const site=siteId===undefined?(pageId!==undefined?
     eligible.find(site=>pages(site).has(pageId)||allowRecovery&&site.recoverablePages?.().some(entry=>entry.id===pageId)):
     eligible.length===1?eligible[0]:null):sites.get(siteId);
   if(site?.phase!=="ai")return null;
   const route={site,generation:site.generation,ownerEpoch:epoch};
   if(!pageScoped)return pageId===undefined?route:null;
   const available=pages(site);
   const page=pageId===undefined&&available.size===1?available.keys().next().value:pageId;
   if(available.has(page))return {...route,page,ui:available.get(page)};
   if(!allowRecovery||pageId===undefined&&available.size!==0)return null;
   const recoverable=site.recoverablePages?.()??[];
   const target=pageId===undefined&&recoverable.length===1?recoverable[0]:recoverable.find(entry=>entry.id===pageId);
   return target?{...route,page:target.id,ui:target.ui,recovering:true}:null;
 }
 function closeRegisteredSite(id,reason="closed_revoked"){
   if(!sites.has(id)&&!claims(id).length&&registry.select(member,id).site?.site_id!==id&&!registry.changing(member,id))return true;
   const wide=reason==="closed_logout"||reason==="closed_revoked";
   const close=()=>{
     expired.delete(id);
     if(reason==="closed_logout")loginReasons.set(id,"LOGOUT");
     if(wide){
       const holders=claims(id);
       if(holders.length)return Promise.all(holders.map(claim=>claim.close(reason))).then(results=>results.every(Boolean));
     }
     if(sites.has(id))return closeSite(sites.get(id),reason);
     return store&&wide?discard({id}):true;
   };
   if(!sites.get(id)?.loading)return close();
   // Order a close from this connection behind its already admitted activation.
   const task=activating.then(close);
   activating=task.catch(()=>{});
   return task;
 }
 return Object.freeze({
   markReady,nativeEnded,
   ...(registry&&preparePublic?{publicContext:Object.freeze({
     open:()=>{
       const task=activating.then(openPublic);
       activating=task.catch(()=>{});
       return task;
     },
     registeredOrigin,
     disconnect:()=>publicSite?waitCleanup(closeSite(publicSite,"disconnected")):true,
     status:()=>publicSite?{context_id:publicSite.id,...publicSite.browserSettings,state:status(publicSite).state,page_ids:status(publicSite).page_ids}:{state:"idle",page_ids:[]}
   })}:{}),
   discardBindingState:site=>store&&site.profile?.site_id?discard(site):Promise.resolve(true),
   primaryOptions:async site=>{
     if(registry&&site.profile?.site_id){
       while(!site.controller.signal.aborted){
         const peers=capacityPeers();
         if(!peers)break;
         if(!await makeSiteRoom(peers,site.id))throw Error("Site binding capacity reached");
       }
       if(site.controller.signal.aborted||isRevoking()||ending(site.id)||loginInProgress(site.id))throw Error("Site binding is busy");
       claimSite(site);
       return bindingOptions(site,await loadSnapshot(site));
     }
     return bindingOptions(site,await loadSnapshot(site));
   },
   addPrimary:(profile,binding,dispose,phase)=>insert(profile,phase,binding,dispose),
   requestSite,beginSite,resolve,
   ...(registry?{registered:Object.freeze({list:registeredList,select,activate,
     // Site registration can prepare sign-in without closing another working session.
     prepare:(id,reason)=>{
       const task=activating.then(()=>activateSite(id,reason,false));
       activating=task.catch(()=>{});
       return task;
     },status:id=>{
     const record=registry.select(member,id).site;
     return record?.site_id===id?registeredStatus(record):null;
   },add:(entries,current)=>registry.add(member,entries,current),
   requestControl,
   loginLink:id=>{
     const link=new URL("/native-login/site-add",resource);
     link.searchParams.set("site_id",id);
     if(linkScope)link.searchParams.set("workspace",linkScope);
     return link.href;
   },
   linkScope,
   find:findRegistration,
   change:async(selector,patch,options)=>{
     const result=await registry.change(member,selector,patch,options);
     if(result.status==="OK"&&patch===null){expired.delete(result.site_id);loginReasons.delete(result.site_id);}
     return result;
   },
   close:closeRegisteredSite,
   ticket:(confirmedMember,request)=>pendingSite(confirmedMember,request)?.profile})}:{}),
   hasRequest:(member,request)=>pendingSite(member,request)!==null,
   declineRequest:(member,request)=>{
     const site=pendingSite(member,request);
     return site?closeSite(site):null;
   },
   // Manual registration for bindings without a native registry.
   addPage:(id,ui)=>{
     const site=sites.get(id);
     if(closed||site?.phase!=="ai")return null;
     const page=randomUUID();
     site.pages.set(page,ui);
     return page;
   },
   removePage:(id,page)=>sites.get(id)?.pages.delete(page)??false,
   qualify:()=>{qualified=true;},qualified:()=>qualified,
   siteLifecycle,canRestore:!!store,
   access:()=>{const generation=epoch;return ()=>(!registry||!closed)&&!suspended&&epoch===generation;},
   live,track,suspend,adopt,authStatus,reauthenticate,
   hasReadySite:()=>[...sites.values()].some(site=>site.phase==="ai"),
   list:()=>{sweep();return [...sites.values()].map(status).concat([...retired.values()].map(entry=>entry.status));},
   closeBinding:(site,reason)=>sites.get(site.id)===site?
     reason==="closed_logout"&&site.profile?.site_id?closeRegisteredSite(site.id,reason):closeSite(site,reason):null,
   closeSite:(id,reason)=>{
     sweep();
     if(registry&&reason==="closed_logout"&&(sites.has(id)||claims(id).length||registry.select(member,id).site?.site_id===id))return closeRegisteredSite(id,reason);
     return sites.has(id)?closeSite(sites.get(id),reason):
       store&&["closed_logout","closed_revoked"].includes(reason)&&registry.select(member,id).site?.site_id===id?
         discard({id}):retired.has(id)?Promise.resolve(true):null;
   },
   close:(reason="shutdown")=>{
     closed=true;
     retired.clear();
     loginReasons.clear();
     const cleanup=Promise.all([...sites.values()].map(site=>reason==="closed_logout"&&site.profile?.site_id?
       closeRegisteredSite(site.id,reason):closeSite(site,!store&&(!site.profile?.site_id||reason==="shutdown")?"closed_revoked":reason)));
     return cleanup.then(results=>results.every(Boolean));
   }
 });
}
