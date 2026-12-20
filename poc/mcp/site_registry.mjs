import {createHash,randomUUID} from "node:crypto";
import {lstatSync,mkdirSync,readFileSync,renameSync,rmSync,writeFileSync} from "node:fs";
import {join} from "node:path";

export const siteRegistryFileSuffix=".json";
export const registeredSiteLimit=50;
export const siteAliasLimit=300;
const invalid=()=>({status:"INVALID_INPUT"});

export function createSiteRegistry({directory,dpPolicy,identity,clock=Date.now,removeState}){
 mkdirSync(directory,{recursive:true,mode:0o700});
 const info=lstatSync(directory);
 if(!info.isDirectory()||(info.mode&0o077)!==0)throw Error("Invalid site registry directory permissions");
 const validating=new Set(),changing=new Map();
 const file=member=>join(directory,createHash("sha256").update(member).digest("hex")+siteRegistryFileSuffix);
 function list(member){
   if(!identity(member))return [];
   try{
     const path=file(member),info=lstatSync(path);
     if(!info.isFile()||(info.mode&0o777)!==0o600)throw Error("Invalid site registry permissions");
     return JSON.parse(readFileSync(path,"utf8")).map(Object.freeze);
   }catch(error){if(error.code==="ENOENT")return [];throw error;}
 }
 function save(member,sites){
   const path=file(member),temp=path+"."+randomUUID();
   try{
     writeFileSync(temp,JSON.stringify(sites)+"\n",{mode:0o600,flag:"wx"});
     renameSync(temp,path);
   }finally{rmSync(temp,{force:true});}
 }
 function select(member,value){
   const sites=list(member);
   const exact=sites.find(site=>site.site_id===value);
   if(exact)return {status:"OK",site:exact};
   const matches=typeof value==="string"?sites.filter(site=>site.alias.toLowerCase()===value.toLowerCase()):[];
   if(matches.length===1)return {status:"OK",site:matches[0]};
   if(matches.length>1)return {status:"AMBIGUOUS_SITE",candidates:matches};
   return {status:value===undefined?"SITE_REQUIRED":"SITE_UNAVAILABLE"};
 }
 const alias=value=>typeof value==="string"&&value.trim().length>0&&value.trim().length<=siteAliasLimit&&!/[\x00-\x1f\x7f]/u.test(value);
 async function prepare(site){
   const generic=site.kind==="generic";
   const fresh=await (generic?dpPolicy.validateSite(site.origin):dpPolicy.validate(site.origin));
   return {...fresh,site_id:site.site_id,generic,...(!generic?{account:site.account}:{})};
 }
 async function add(member,entries,current=()=>true){
   if(validating.has(member))return {status:"SITE_BUSY"};
   validating.add(member);
   try{return await addEntries(member,entries,current);}
   finally{validating.delete(member);}
 }
 async function addEntries(member,entries,current){
   const key=identity(member);
   if(!key||!current()||!Array.isArray(entries)||entries.length<1||entries.length>registeredSiteLimit)return invalid();
   if(list(member).length+entries.length>registeredSiteLimit)return {status:"LIMIT_EXCEEDED",limit:registeredSiteLimit};
   const sites=[];
   try{
     for(const given of entries){
       // A caller that names only the origin gets an ordinary web application; a DP account names a DP site.
       const entry=given&&typeof given==="object"&&!Array.isArray(given)&&given.kind===undefined?
         {...given,kind:given.account!==undefined?"dp":"generic"}:given;
       if(!entry||!["generic","dp"].includes(entry.kind)||typeof entry.origin!=="string"||
          Object.keys(entry).some(key=>!["kind","origin","alias","account"].includes(key))||
          entry.alias!==undefined&&!alias(entry.alias)||
          (entry.kind==="dp"?typeof entry.account!=="string"||!/^[^\s/\x00-\x1f\x7f]{1,256}$/u.test(entry.account):entry.account!==undefined))return invalid();
       const {origin}=await prepare(entry);
       const time=new Date(clock()).toISOString();
       sites.push({site_id:randomUUID(),alias:entry.alias?.trim()??new URL(origin).host,origin,kind:entry.kind,
         ...(entry.kind==="dp"?{account:entry.account}:{}),created:time,updated:time});
       if(identity(member)!==key||!current())return {status:"AUTH_REQUIRED"};
     }
   }catch{return invalid();}
   const previous=list(member);
   if(previous.length+sites.length>registeredSiteLimit)return {status:"LIMIT_EXCEEDED",limit:registeredSiteLimit};
   save(member,[...previous,...sites]);
   return {status:"OK",sites};
 }
 async function change(member,selector,patch,{close=async()=>true,current=()=>true}={}){
   const key=identity(member),selected=select(member,selector);
   if(selected.status!=="OK")return selected;
   const {site}=selected;
   let next;
   if(patch!==null){
     if(!patch||!Object.keys(patch).length||Object.keys(patch).some(key=>!["alias","origin"].includes(key))||
        patch.alias!==undefined&&!alias(patch.alias)||patch.origin!==undefined&&typeof patch.origin!=="string")return invalid();
     next={...site,...(patch.alias!==undefined?{alias:patch.alias.trim()}:{}),updated:new Date(clock()).toISOString()};
     if(patch.origin!==undefined)try{next.origin=(await prepare({...site,origin:patch.origin})).origin;}catch{return invalid();}
   }
   const unchanged=()=>JSON.stringify(list(member).find(row=>row.site_id===site.site_id))===JSON.stringify(site);
   if(identity(member)!==key||!current()||!unchanged())return {status:"SITE_UNAVAILABLE"};
   if(changing.has(site.site_id))return {status:"SITE_BUSY"};
   if(!next||next.origin!==site.origin)changing.set(site.site_id,member);
   try{
     if(changing.has(site.site_id)&&!await close(site.site_id))return {status:"OUTCOME_UNKNOWN"};
     if(identity(member)!==key||!current()||!unchanged())return {status:"SITE_UNAVAILABLE"};
     if(changing.has(site.site_id)&&removeState){
       try{await removeState(member,site.site_id);}catch{return {status:"OUTCOME_UNKNOWN"};}
       if(identity(member)!==key||!current()||!unchanged())return {status:"SITE_UNAVAILABLE"};
     }
     save(member,list(member).flatMap(row=>row.site_id===site.site_id?(next?[next]:[]):[row]));
     return next?{status:"OK",site:next}:{status:"OK",site_id:site.site_id};
   }finally{changing.delete(site.site_id);}
 }
 return Object.freeze({list,select,add,change,prepare,changing:(member,id)=>changing.get(id)===member});
}
