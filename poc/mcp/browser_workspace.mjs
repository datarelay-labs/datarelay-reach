import {randomUUID} from "node:crypto";
import {bindingReadiness} from "./native_login_ready.mjs";

// The gateway owns this registry for the lifetime of an OAuth connection.
export function createBrowserWorkspace({owner,member,resource,capacity=3,requestTtlMs=600000,now=Date.now,reserve=()=>true,release=()=>{}}){
 const sites=new Map();
 let closed=false,qualified=false;
 function insert(profile,phase,binding,dispose){
   const site={id:randomUUID(),profile,phase,binding,dispose,pages:new Map(),controller:new AbortController()};
   // Bindings without a native registry retain the original single-page route.
   if(phase!=="pending")site.pages.set(randomUUID(),null);
   sites.set(site.id,site);
   if(binding)Promise.resolve(binding).then(value=>{site.listPages=value?.listPages;},()=>{});
   return site;
 }
 function closeSite(site){
   if(site.cleanup)return site.cleanup;
   site.phase="closing";
   site.request=null;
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
     if(site.secondary)release();
     return true;
   });
   site.controller.abort();
   return site.cleanup;
 }
 function requestSite(){
   if(closed||typeof member!=="string")return {status:"AUTH_REQUIRED"};
   if(sites.size>=capacity||!reserve())return {status:"LIMIT_EXCEEDED"};
   qualified=true;
   const site=insert(null,"pending",null,null);
   site.secondary=true;
   const ticket=randomUUID();
   site.request={ticket,expires:now()+requestTtlMs};
   site.timer=setTimeout(()=>void closeSite(site),requestTtlMs);
   site.timer.unref();
   const url=new URL("/native-login/site-add",resource);
   url.searchParams.set("request",ticket);
   return {status:"OK",site_id:site.id,url:url.href};
 }
 function pendingSite(confirmedMember,request){
   if(closed||confirmedMember!==member||typeof request!=="string")return null;
   const site=[...sites.values()].find(s=>s.request?.ticket===request);
   if(!site)return null;
   if(site.request.expires<=now()){void closeSite(site);return null;}
   return site;
 }
 // Batch 4 calls this only after trusted member sign-in and destination approval.
 // The ticket is an intent, not authority to choose a target or to obtain browser control.
 function beginSite({connection,member:confirmedMember,request,profile,prepare}){
   if(closed||connection!==owner||confirmedMember!==member||typeof request!=="string")return null;
   const site=pendingSite(confirmedMember,request);
   if(!site)return null;
   const origin=new URL(profile.origin);
   if(origin.protocol!=="https:"||origin.origin!==profile.origin||typeof prepare!=="function")throw Error("Trusted site profile required");
   site.request=null;
   site.profile=Object.freeze({...profile});
   site.phase="human_login";
   site.binding=Promise.resolve().then(()=>{
     if(site.controller.signal.aborted)return null;
     return prepare({profile:site.profile,signal:site.controller.signal,onEnded:()=>void closeSite(site),
       verify:handBack=>result.verify(handBack),
       restart:async()=>site.phase==="human_login"&&await closeSite(site)?requestSite():null});
   });
   site.binding.catch(()=>void closeSite(site));
   const result=Object.freeze({site_id:site.id,binding:site.binding,cancel:()=>closeSite(site),verify:async(handBack=null)=>{
     if(closed||site.phase!=="human_login")return false;
     site.phase="verifying";
     try{
       const binding=await site.binding;
       site.listPages=binding?.listPages;
       if(site.phase!=="verifying")return false;
       if(!binding||typeof binding.dispose!=="function"||typeof binding.browserControlAvailable!=="function"||binding.policyProfile!=="universal"){
         void closeSite(site);
         return false;
       }
       if(handBack&&await handBack()!==true){void closeSite(site);return false;}
       const ready=await bindingReadiness(binding);
       if(site.phase!=="verifying")return false;
       if(ready===null){void closeSite(site);return false;}
       if(!ready){site.phase="human_login";return false;}
       clearTimeout(site.timer);
       site.pages.set(randomUUID(),null);
       site.phase="ai";
       return true;
     }catch{void closeSite(site);return false;}
   }});
   return result;
 }
 function pages(site){
   return site.listPages?new Map(site.listPages().map(({id,ui})=>[id,ui])):site.pages;
 }
 function live({site,page,ui}){
   if(closed||sites.get(site.id)!==site||site.phase!=="ai")return false;
   if(page===undefined)return true;
   const available=pages(site);
   return available.has(page)&&available.get(page)===ui;
 }
 function resolve(siteId,pageId,pageScoped){
   if(closed)return null;
   const eligible=[...sites.values()].filter(s=>s.phase==="ai");
   const site=siteId===undefined?(eligible.length===1?eligible[0]:null):sites.get(siteId);
   if(site?.phase!=="ai")return null;
   if(!pageScoped)return pageId===undefined?{site}:null;
   const available=pages(site);
   const page=pageId===undefined&&available.size===1?available.keys().next().value:pageId;
   return available.has(page)?{site,page,ui:available.get(page)}:null;
 }
 return Object.freeze({
   addPrimary:(profile,binding,dispose,phase)=>insert(profile,phase,binding,dispose),
   requestSite,beginSite,resolve,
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
   live,
   list:()=>[...sites.values()].map(site=>({site_id:site.id,origin:site.profile?.origin??null,phase:site.phase,
     page_ids:site.phase==="ai"?[...pages(site).keys()]:[]})),
   closeSite:id=>sites.has(id)?closeSite(sites.get(id)):null,
   close:()=>{
     closed=true;
     const cleanup=Promise.all([...sites.values()].map(closeSite));
     return cleanup.then(results=>results.every(Boolean));
   }
 });
}
