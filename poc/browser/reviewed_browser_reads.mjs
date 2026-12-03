// Private operator-reviewed contracts. The service owner may activate an exact
// contract on a live binding. Neither MCP nor page content can declare one.
import {settings} from "./target_settings.mjs";
import {buildDigest} from "./read_catalog.mjs";

const destinations=new Set(["document","iframe","empty","script","style","font","image","audio","video","track","manifest"]);
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
 Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const id=value=>typeof value==="string"&&/^[a-z][a-z0-9_-]{0,63}$/u.test(value);
const pathname=value=>typeof value==="string"&&/^\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u.test(value)&&
 !value.split("/").some(segment=>segment==="."||segment==="..");

export function reviewedBrowserReads(entries=[]){
 if(!Array.isArray(entries)||entries.length>32)throw Error("Invalid reviewed browser reads");
 const ids=new Set();
 return Object.freeze(entries.map(entry=>{
  if(!exact(entry,["id","origin","pin","build_sha256","reads"])||!id(entry.id)||ids.has(entry.id)||
     !/^[a-f0-9]{64}$/u.test(entry.build_sha256)||!Array.isArray(entry.reads)||
     entry.reads.length<1||entry.reads.length>128)throw Error("Invalid reviewed browser read contract");
  const target=settings(entry.origin,entry.pin);
  if(target.origin!==entry.origin||!target.pin)throw Error("Invalid reviewed browser target");
  ids.add(entry.id);
  const reads=entry.reads.map(read=>{
   if(!exact(read,["method","path","destination"])||!["GET","HEAD"].includes(read.method)||
      !pathname(read.path)||!destinations.has(read.destination))
    throw Error("Invalid reviewed browser request");
   return Object.freeze({...read});
  });
  if(!reads.some(read=>read.destination==="document"&&read.method==="GET"))throw Error("Reviewed browser document required");
  return Object.freeze({...entry,reads:Object.freeze(reads)});
 }));
}

export function createReviewedBrowserScope(contracts,origin,pin){
 const eligible=contracts.filter(contract=>contract.origin===origin&&contract.pin===pin&&contract.build_sha256===buildDigest);
 const reads=eligible.flatMap(contract=>contract.reads);
 let activeId=null,activeReads=[];
 const document=path=>activeReads.some(read=>read.destination==="document"&&read.method==="GET"&&read.path===path);
 return Object.freeze({
  choices:()=>eligible.map(({id,reads})=>({id,pages:reads.filter(read=>read.destination==="document").map(read=>read.path)})),
  activate:id=>{
   if(id==="*"&&eligible.length>1){
    activeReads=reads;
   }else{
    const contract=eligible.find(candidate=>candidate.id===id);
    if(!contract)return false;
    activeReads=contract.reads;
   }
   activeId=id;
   return true;
  },
  activeId:()=>activeId,
  clear:()=>{activeId=null;activeReads=[];},
  document,
  frame:value=>{
   let url;
   try{url=new URL(value);}catch{return false;}
   return url.origin===origin&&!url.username&&!url.password&&!url.search&&!url.hash&&
    activeReads.some(read=>read.destination==="iframe"&&read.method==="GET"&&read.path===url.pathname);
  },
  allow:({url,method,fetchDest,fetchSite,body})=>url.origin===origin&&!url.search&&
   ["GET","HEAD"].includes(method)&&!(body?.length>0)&&["same-origin","none"].includes(fetchSite)&&
   activeReads.some(read=>read.method===method&&read.path===url.pathname&&read.destination===fetchDest)
 });
}
