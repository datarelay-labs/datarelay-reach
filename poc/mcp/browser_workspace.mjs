import {randomUUID} from "node:crypto";
import {bindingReadiness} from "./native_login_ready.mjs";

export const nativeSiteEndState=reason=>reason==="expired"?"closed_expired":reason==="idle"?"closed_idle":reason==="revoked"?"closed_revoked":"closed_error";

// The gateway retains this registry across trusted replacement grants.
export function createBrowserWorkspace({owner,member,resource,capacity=3,requestTtlMs=600000,waitCleanup=cleanup=>cleanup,closedTtlMs=300000,siteLifecycle=false,registry=null,onNoReady=()=>{},now=Date.now,reserve=()=>true,release=()=>{}}){
 const sites=new Map(),retired=new Map(),expired=new Set();
 let activating=Promise.resolve(),usage=0;
 let suspended=false,adopting=false,epoch=0;
 let closed=false,qualified=false;
 function insert(profile,phase,binding,dispose){
   const site={id:profile?.site_id??randomUUID(),profile,phase,binding,dispose,generation:0,lastUsed:++usage,operations:new Set(),pages:new Map(),controller:new AbortController()};
   // Bindings without a native registry retain the original single-page route.
   if(phase!=="pending")site.pages.set(randomUUID(),null);
   sites.set(site.id,site);
   if(binding)Promise.resolve(binding).then(value=>{
     site.listPages=value?.listPages;
     site.recoverablePages=value?.recoverablePages;
   },()=>{});
   return site;
 }
 const status=site=>({site_id:site.id,origin:site.profile?.origin??null,phase:site.phase,
   state:site.phase==="ai"?"ready":site.reason??site.phase,
   page_ids:site.phase==="ai"&&!suspended?[...pages(site).keys()]:[]});
 function sweep(){for(const [id,entry] of retired)if(entry.expires<=now())retired.delete(id);}
 function closeSite(site,reason="closed_error"){
   site.reason??=reason;
   if(registry&&site.reason==="closed_expired")expired.add(site.id);
   if(site.cleanup)return site.cleanup;
   site.phase="closing";
   site.request=null;
   delete site.loginUrl;
   clearTimeout(site.timer);
   site.pages.clear();
   // Set the cleanup promise before aborting. A binding can report its end during abort.
   site.cleanup=Promise.resolve().then(async()=>{
     let binding;
     try{binding=await site.binding;}
     catch(e){if(e?.code==="NATIVE_CLEANUP_INCOMPLETE")return false;}
     if(binding)try{
       if(site.dispose)await site.dispose(binding);
       else await binding.dispose();
     }catch{return false;}
     site.phase="closed";
     sites.delete(site.id);
     if(!closed){
       sweep();
       if(retired.size>=capacity*4)retired.delete(retired.keys().next().value);
       retired.set(site.id,{status:status(site),expires:now()+closedTtlMs});
     }
     if(site.secondary)release();
     return true;
   });
   site.controller.abort();
   if(![...sites.values()].some(candidate=>candidate.phase==="ai"))onNoReady();
   return site.cleanup;
 }
 function requestSite(profile=null){
   if(closed||suspended||typeof member!=="string")return {status:"AUTH_REQUIRED"};
   if(registry&&!profile?.site_id)return {status:"INVALID_INPUT"};
   const secondary=!registry||[...sites.values()].some(site=>!site.secondary);
   if(sites.size>=capacity||secondary&&!reserve())return {status:"LIMIT_EXCEEDED",
     ...(registry?{active_sites:occupiedSites()}:{})};
   qualified=true;
   const site=insert(profile,"pending",null,null);
   site.secondary=secondary;
   const ticket=randomUUID();
   site.request={ticket,expires:now()+requestTtlMs};
   site.timer=setTimeout(()=>void closeSite(site),requestTtlMs);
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
   if(site.request.expires<=now()){void closeSite(site);return null;}
   return site;
 }
 // Batch 4 calls this only after trusted member sign-in and destination approval.
 // The ticket is an intent, not authority to choose a target or to obtain browser control.
 function beginSite({connection,member:confirmedMember,request,profile,prepare}){
   if(closed||suspended||connection!==owner||confirmedMember!==member||typeof request!=="string")return null;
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
   site.binding=Promise.resolve().then(()=>{
     if(site.controller.signal.aborted)return null;
     return prepare({profile:site.profile,signal:site.controller.signal,onEnded:reason=>void closeSite(site,nativeSiteEndState(reason)),
       verify:handBack=>result.verify(handBack)});
   });
   site.binding.catch(()=>void closeSite(site));
   const result=Object.freeze({site_id:site.id,binding:site.binding,cancel:()=>closeSite(site),verify:async(handBack=null)=>{
     if(closed||site.phase!=="human_login")return false;
     site.phase="verifying";
     try{
       const binding=await site.binding;
       site.listPages=binding?.listPages;
       site.recoverablePages=binding?.recoverablePages;
       if(site.phase!=="verifying")return false;
       if(!binding||typeof binding.dispose!=="function"||(typeof binding.browserControlAvailable!=="function"&&(!registry||profile.generic!==false))||binding.policyProfile!=="universal"){
         void closeSite(site);
         return false;
       }
       if(handBack&&await handBack()!==true){void closeSite(site);return false;}
       const ready=await bindingReadiness(binding);
       if(site.phase!=="verifying")return false;
       if(ready===null){void closeSite(site);return false;}
       if(!ready){site.phase="human_login";return false;}
       clearTimeout(site.timer);
       if(!site.pages.size)site.pages.set(randomUUID(),null);
       site.phase="ai";
       site.lastUsed=++usage;
       expired.delete(site.id);
       return true;
     }catch{void closeSite(site);return false;}
   }});
   return result;
 }
 function registeredStatus(record){
   const site=sites.get(record.site_id);
   const detail=site&&authStatus(site.id);
   const active=!!site&&!["pending","closing","closed"].includes(site.phase);
   const auth_state=detail?.state==="ready"?"ready":expired.has(record.site_id)?"expired":
     detail&&["pending","human_login","verifying"].includes(detail.state)?"login_required":"none";
   const {site_id,alias,origin,kind}=record;
   return {site_id,alias,origin,kind,auth_state,active,state:auth_state,page_ids:detail?.page_ids??[],
     ...(detail?.login_url?{login_url:detail.login_url}:{})};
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
 async function activateSite(id,reason){
   if(closed||suspended)return {status:"AUTH_REQUIRED"};
   if(registry.changing(member,id))return {status:"SITE_BUSY",site_id:id};
   const record=registry.select(member,id).site;
   if(!record||record.site_id!==id)return {status:"SITE_UNAVAILABLE"};
   const site=sites.get(id);
   if(site){
     if(site.phase==="closing")return await waitCleanup(site.cleanup)?activateSite(id,reason):{status:"OUTCOME_UNKNOWN",site_id:id};
     if(reason&&site.phase==="ai"){
       if(reason==="expired")expired.add(id);
       const auth=await reauthenticate(id);
       if(auth?.reauthentication_unavailable){
         expired.delete(id);
         return {status:"REAUTH_UNAVAILABLE",site_id:id};
       }
       if(sites.get(id)?.phase==="closing"||!sites.has(id))return activateSite(id);
     }
     const current=sites.get(id);
     if(current)current.lastUsed=++usage;
     return {status:"OK",...registeredStatus(record)};
   }
   if(sites.size>=capacity){
     const idle=[...sites.values()].filter(candidate=>candidate.phase==="ai"&&!candidate.operations.size)
       .sort((left,right)=>left.lastUsed-right.lastUsed)[0];
     if(!idle||!await waitCleanup(closeSite(idle,"closed_idle")))return {status:"LIMIT_EXCEEDED",active_sites:occupiedSites()};
     return activateSite(id);
   }
   const requested=requestSite(record);
   return requested.status==="OK"?{status:"OK",...registeredStatus(record)}:requested;
 }
 function activate(id,reason){
   const task=activating.then(()=>activateSite(id,reason));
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
   for(const site of sites.values())if(site.phase!=="ai")void closeSite(site,"closed_revoked");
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
       if(current())await waitCleanup(closeSite(site,match&&stillMatches(site)?"closed_error":"closed_revoked"));
     }catch{if(current())await waitCleanup(closeSite(site));}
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
   return {...state,...(site.loginUrl?{login_url:site.loginUrl}:{}),
     ...(site.phase==="ai"&&state.page_ids.length===0&&site.recoverablePages?.().length?
       {browser_control_available:false,action:"NAVIGATE_TO_APPROVED_SITE"}:{})};
 }
 async function reauthenticate(id){
   const site=sites.get(id);
   if(closed||suspended||site?.phase!=="ai")return authStatus(id);
   site.phase="human_login";
   const generation=++site.generation;
   const current=phase=>!closed&&!suspended&&site.generation===generation&&site.phase===phase;
   try{
     await Promise.allSettled([...site.operations]);
     if(!current("human_login"))return authStatus(id);
     const binding=await site.binding;
     if(!current("human_login"))return authStatus(id);
     if(typeof binding.reauthenticate!=="function"){
       site.phase="ai";
       return {...authStatus(id),reauthentication_unavailable:true};
     }
     const link=await binding.reauthenticate(async handBack=>{
       if(!current("human_login"))return false;
       site.phase="verifying";
       delete site.loginUrl;
       try{
         if(await handBack()===true&&await bindingReadiness(binding)===true&&current("verifying")){
           site.phase="ai";
           expired.delete(site.id);
           return true;
         }
       }catch{}
       if(current("verifying"))void closeSite(site);
       return false;
     });
     if(current("human_login")){
       const target=new URL(link);
       if(target.origin!==new URL(resource).origin||!/^\/native-login\/[a-f0-9-]{36}\/$/u.test(target.pathname)||target.search||target.hash||target.username||target.password)
         throw Error("Invalid trusted login link");
       site.loginUrl=target.href;
     }
   }catch{if(current("human_login"))void closeSite(site);}
   return authStatus(id);
 }
 function track(route,call){
   if(!live(route))return null;
   route.site.lastUsed=++usage;
   const task=Promise.resolve().then(()=>live(route)?call():null);
   route.site.operations.add(task);
   return task.finally(()=>route.site.operations.delete(task));
 }
 function live({site,page,ui,recovering=false,generation=site.generation,ownerEpoch=epoch}){
   if(closed||suspended||ownerEpoch!==epoch||generation!==site.generation||sites.get(site.id)!==site||site.phase!=="ai")return false;
   if(registry&&site.profile?.site_id&&(registry.changing(member,site.id)||registry.select(member,site.id).site?.origin!==site.profile.origin))return false;
   if(page===undefined)return true;
   const available=pages(site);
   return (available.has(page)&&available.get(page)===ui)||
     recovering&&site.recoverablePages?.().some(entry=>entry.id===page&&entry.ui===ui)===true;
 }
 function resolve(siteId,pageId,pageScoped,allowRecovery=false){
   if(closed||suspended)return null;
   const eligible=[...sites.values()].filter(s=>s.phase==="ai");
   const site=siteId===undefined?(eligible.length===1?eligible[0]:null):sites.get(siteId);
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
 return Object.freeze({
   addPrimary:(profile,binding,dispose,phase)=>insert(profile,phase,binding,dispose),
   requestSite,beginSite,resolve,
   ...(registry?{registered:Object.freeze({list:registeredList,select,activate,status:id=>{
     const record=registry.select(member,id).site;
     return record?.site_id===id?registeredStatus(record):null;
   },add:(entries,current)=>registry.add(member,entries,current),
   loginLink:id=>new URL("/native-login/site-add?site_id="+encodeURIComponent(id),resource).href,
   change:async(selector,patch,options)=>{
     const result=await registry.change(member,selector,patch,options);
     if(result.status==="OK"&&patch===null)expired.delete(result.site_id);
     return result;
   },
   close:async id=>{
     expired.delete(id);
     return sites.has(id)?closeSite(sites.get(id),"closed_revoked"):true;
   },
   viewer:(id,url)=>{const site=sites.get(id);if(site?.phase==="human_login")site.loginUrl=url;},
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
   siteLifecycle,
   access:()=>{const generation=epoch;return ()=>(!registry||!closed)&&!suspended&&epoch===generation;},
   live,track,suspend,adopt,authStatus,reauthenticate,
   hasReadySite:()=>[...sites.values()].some(site=>site.phase==="ai"),
   list:()=>{sweep();return [...sites.values()].map(status).concat([...retired.values()].map(entry=>entry.status));},
   closeBinding:(site,reason)=>sites.get(site.id)===site?closeSite(site,reason):null,
   closeSite:(id,reason)=>{
     sweep();
     return sites.has(id)?closeSite(sites.get(id),reason):retired.has(id)?Promise.resolve(true):null;
   },
   close:()=>{
     closed=true;
     retired.clear();
     const cleanup=Promise.all([...sites.values()].map(site=>closeSite(site,"closed_revoked")));
     return cleanup.then(results=>results.every(Boolean));
   }
 });
}
