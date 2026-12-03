// A private, per-binding store. Artifact bytes never leave this store through
// a public path; a delivery adapter must recheck the same binding first.
import {createHash,randomUUID} from "node:crypto";
import {validDownloadBytes} from "./reviewed_download.mjs";

const signature=Buffer.from([137,80,78,71,13,10,26,10]);
const maxDimension=3840,maxPixels=3840*2160;
const maxBytes=8*1024*1024;
const maxStoredBytes=24*1024*1024;
const maxItems=8;
const artifactTtlMs=5*60*1000;

function dimensions(bytes){
 if(!Buffer.isBuffer(bytes)||bytes.length<33||bytes.length>maxBytes||!bytes.subarray(0,8).equals(signature)||
    bytes.readUInt32BE(8)!==13||bytes.toString("ascii",12,16)!=="IHDR")return null;
 const width=bytes.readUInt32BE(16),height=bytes.readUInt32BE(20);
 return width>0&&height>0&&width<=maxDimension&&height<=maxDimension&&width*height<=maxPixels?{width,height}:null;
}

export function createSessionArtifacts({origin,verify}){
  const entries=new Map();
  let closed=false,total=0,reading=false,generation=0;
  function remove(id){
    const entry=entries.get(id);
    if(!entry)return;
    clearTimeout(entry.timer);
    entries.delete(id);
    total-=entry.data.length;
    entry.data.fill(0);
  }
  function store(png,surface,masked,visibleObject,expectedSize){
    if(closed)return {status:"AUTH_REQUIRED"};
    const size=dimensions(png);
    if(!size||typeof surface!=="string"||!surface||typeof masked!=="boolean"||
       (expectedSize&&(size.width!==expectedSize.width||size.height!==expectedSize.height)))return {status:"INVALID_CAPTURE"};
    const object=visibleObject===undefined?null:visibleObject?.kind==="case"&&typeof visibleObject.id==="string"?
      {kind:"case",id:visibleObject.id}:visibleObject?.kind==="dashboard"&&typeof visibleObject.id==="string"&&
      ["hub","classic"].includes(visibleObject.view)?{kind:"dashboard",id:visibleObject.id,view:visibleObject.view}:
      visibleObject?.kind==="alert"&&typeof visibleObject.id==="string"&&
      typeof visibleObject.index==="string"?{kind:"alert",id:visibleObject.id,index:visibleObject.index}:null;
    if(visibleObject!==undefined&&!object)return {status:"INVALID_CAPTURE"};
    return save(png,"capture",{mime_type:"image/png",...size,
      scope:Object.freeze({origin,surface,...(object?{object:Object.freeze(object)}:{})}),masked});
  }
  function storeDownload(bytes,contract,surface){
    if(closed)return {status:"AUTH_REQUIRED"};
    if(typeof surface!=="string"||!surface||!validDownloadBytes(bytes,contract))return {status:"INVALID_DOWNLOAD"};
    return save(bytes,"download",{name:contract.name,mime_type:contract.mime_type,scope:Object.freeze({origin,surface})});
  }
  function save(bytes,kind,fields){
    if(entries.size>=maxItems||total+bytes.length>maxStoredBytes)return {status:"ARTIFACT_LIMIT"};
    const id=randomUUID(),capturedAt=Date.now();
    const data=Buffer.from(bytes);
    const metadata=Object.freeze({id,uri:"isoc-artifact://"+kind+"/"+id,...fields,bytes:data.length,
      sha256:createHash("sha256").update(data).digest("hex"),captured_at:new Date(capturedAt).toISOString(),
      expires_at:new Date(capturedAt+artifactTtlMs).toISOString()});
    const timer=setTimeout(()=>remove(id),artifactTtlMs);
    timer.unref?.();
    entries.set(id,{data,metadata,timer,expiresAt:capturedAt+artifactTtlMs});
    total+=data.length;
    return {status:"OK",data:metadata};
  }
  async function read(id){
    if(typeof id!=="string"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id))return {status:"INVALID_INPUT"};
    if(closed)return {status:"AUTH_REQUIRED"};
    if(reading)return {status:"BROWSER_BUSY"};
    reading=true;
    const expectedGeneration=generation;
    try{
      if((await verify()).authenticated!==true||closed)return {status:"AUTH_REQUIRED"};
      if(generation!==expectedGeneration)return {status:"NOT_OBSERVED"};
      const entry=entries.get(id);
      if(!entry||entry.expiresAt<=Date.now()){
        remove(id);
        return {status:"NOT_OBSERVED"};
      }
      return {status:"OK",data:{metadata:entry.metadata,bytes:Buffer.from(entry.data)}};
    }catch{return {status:"AUTH_REQUIRED"};}
    finally{reading=false;}
  }
  function clear(){
    generation++;
    for(const id of entries.keys())remove(id);
  }
  function close(){
    if(closed)return;
    closed=true;
    clear();
  }
  return Object.freeze({store,storeDownload,read,clear,close});
}
