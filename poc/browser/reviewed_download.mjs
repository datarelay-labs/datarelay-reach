// Exact, reviewed attachment transfer. No URL or file-system access is
// provided to the model. The relay keeps the original bytes outside the page.
import {randomUUID} from "node:crypto";
import {validDownloadSpec,validDownloadBytes} from "./download_format.mjs";
export {isDownloadMarker,validDownloadSpec,validDownloadBytes} from "./download_format.mjs";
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
