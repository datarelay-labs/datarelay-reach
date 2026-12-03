// Exact, reviewed attachment transfer. No URL or file-system access is
// provided to the model. The relay keeps the original bytes outside the page.
import {randomUUID} from "node:crypto";
const extensions=Object.freeze({"text/plain":".txt","text/csv":".csv","application/json":".json"});
const exact=(v,keys)=>v&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export function validDownloadSpec(spec){
 return exact(spec,["name","mime_type","max_bytes"])&&typeof spec.name==="string"&&
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u.test(spec.name)&&!spec.name.includes("..")&&
  typeof spec.mime_type==="string"&&Object.hasOwn(extensions,spec.mime_type)&&spec.name.endsWith(extensions[spec.mime_type])&&
  Number.isSafeInteger(spec.max_bytes)&&spec.max_bytes>0&&spec.max_bytes<=2*1024*1024;
}
export const isDownloadMarker=value=>typeof value==="string"&&value.startsWith("download-");
export function validDownloadBytes(bytes,spec){
 if(!validDownloadSpec(spec)||!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>spec.max_bytes)return false;
 try{
  const text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
  if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/u.test(text))return false;
  if(spec.mime_type==="application/json")JSON.parse(text);
  return true;
 }catch{return false;}
}
export function createReviewedDownload({contractFor}){
 let active=null,closed=false;
 const clear=()=>{
  if(active?.bytes)active.bytes.fill(0);
  active=null;
 };
 function current(entry){
  return !closed&&active===entry&&contractFor(entry.url)===entry.contract;
 }
 function begin(url){
  if(closed||active)return null;
  const contract=contractFor(url);
  if(!validDownloadSpec(contract))return null;
  const entry={url,contract,marker:"download-"+randomUUID(),started:false,bytes:null,taken:false};
  active=entry;
  return Object.freeze({marker:entry.marker,
   take(){
    if(!current(entry)||!entry.bytes||entry.taken)return null;
    const bytes=entry.bytes;entry.bytes=null;entry.taken=true;
    return {bytes,contract:entry.contract};
   },
   close(){if(active===entry)clear();}
  });
 }
 function allow(request){
  const entry=active;
  if(!entry||!current(entry)||entry.started||request.nativeEffect!==entry.marker||
     request.method!=="GET"||request.url.href!==entry.url||request.body?.length||
     request.fetchDest!=="empty"||request.fetchSite!=="same-origin")return false;
  entry.started=true;return true;
 }
 function accept(request,response){
  const entry=active;
  if(!entry||!current(entry)||!entry.started||entry.bytes||entry.taken||request.nativeEffect!==entry.marker||
     request.url.href!==entry.url||response.status!==200)return false;
  const spec=entry.contract,headers=response.headers;
  const disposition=headers["content-disposition"],type=headers["content-type"];
  if(typeof disposition!=="string"||
     ![("attachment; filename="+spec.name),('attachment; filename="'+spec.name+'"')].includes(disposition)||
     typeof type!=="string"||![spec.mime_type,spec.mime_type+"; charset=utf-8"].includes(type.toLowerCase())||
     (headers["content-encoding"]!==undefined&&headers["content-encoding"]!=="identity")||
     !validDownloadBytes(response.body,spec))return false;
  entry.bytes=Buffer.from(response.body);
  return true;
 }
 return Object.freeze({begin,allow,accept,clear,close(){closed=true;clear();}});
}
