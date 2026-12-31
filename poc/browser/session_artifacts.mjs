// A private, per-binding store. Artifact bytes never leave this store through
// a public path; a delivery adapter must recheck the same binding first.
import {withoutSecrets} from "./page_secrets.mjs";
import {createHash,randomUUID} from "node:crypto";
import {copyFileSync, createReadStream, closeSync, mkdirSync, openSync, readSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync} from "node:fs";
import {join} from "node:path";
import {downloadMime,fileChunk,fileId,fileLimits,mimeValue,safeLeaf} from "./file_spool.mjs";

let globalFileBytes=0,attachmentBytes=0;

const signature=Buffer.from([137,80,78,71,13,10,26,10]);
const maxDimension=3840,maxPixels=3840*2160;
const maxBytes=8*1024*1024;
const maxStoredBytes=24*1024*1024;
const maxItems=8;
export const captureArtifactLimits=Object.freeze({maxBytes,maxStoredBytes,maxItems});
const maxExpiredRecords=64;
const maxTimerDelay=2**31-1;
// A fully delivered file stays readable for this long, so a client whose response was lost can fetch it again.
const defaultRedelivery=10*60*1000;

// What a client sends up in parts. A site's own files may be larger than this (`fileLimits.file`): they are not carried in calls.
const uploadLimit=64*1024*1024;
export const originalDownloadLimit=(kind,limits=fileLimits)=>kind==="image"?Math.min(maxBytes,limits.file):limits.file;

function dimensions(bytes){
 if(!Buffer.isBuffer(bytes)||bytes.length<33||bytes.length>maxBytes||!bytes.subarray(0,8).equals(signature)||
    bytes.readUInt32BE(8)!==13||bytes.toString("ascii",12,16)!=="IHDR")return null;
 const width=bytes.readUInt32BE(16),height=bytes.readUInt32BE(20);
 return width>0&&height>0&&width<=maxDimension&&height<=maxDimension&&width*height<=maxPixels?{width,height}:null;
}

function projectRender({css_viewport,dpr,scale,method,upscaled,layout_changed}){
 const {width,height}=css_viewport??{};
 if(![width,height].every(value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647)||
    ![dpr,scale].every(value=>Number.isFinite(value)&&value>0&&value<=3840)||
    !["native","scroll_clip","C0","C2"].includes(method)||typeof upscaled!=="boolean"||
    typeof layout_changed!=="boolean")return null;
 return Object.freeze({css_viewport:Object.freeze({width,height}),dpr,scale,method,upscaled,layout_changed});
}

function readRange(path,buffer,start=0){
 const fd=openSync(path,"r");
 try{
   for(let copied=0;copied<buffer.length;){
     const size=readSync(fd,buffer,copied,buffer.length-copied,start+copied);
     if(!size)throw Error("Incomplete spool read");
     copied+=size;
   }
 }finally{closeSync(fd);}
}

export function createSessionArtifacts({origin,verify,evictDelivered=false,validateDownload=()=>false,spool=null,limits=fileLimits}){
  const entries=new Map();
  const expired=new Map();
  let accessOrder=0;
  let closed=false,total=0,fileBytes=0,fileItems=0,reading=false,generation=0;
  function remove(id,expiredAt){
    const entry=entries.get(id);
    if(!entry)return;
    clearTimeout(entry.timer);
    entries.delete(id);
    if(entry.data){
      total-=entry.data.length;
      entry.data.fill(0);
    }
    if(expiredAt!==undefined&&entry.metadata){
      expired.set(id,{kind:entry.kind,expired_at:new Date(expiredAt).toISOString()});
      if(expired.size>maxExpiredRecords)expired.delete(expired.keys().next().value);
    }
    if(!entry.uses)removeFile(entry);
  }
  // The room of a file is free when the file is gone. One that cannot be removed for the moment keeps it, and is tried again: with
  // the next file that goes, before one is refused for want of room, and at the end.
  const leftBehind=new Set();
  function erase(item){
    try{rmSync(item.directory,{recursive:true,force:true});}catch{return false;}
    globalFileBytes-=item.reserved;
    fileBytes-=item.reserved;
    fileItems-=item.items;
    return true;
  }
  function sweep(){for(const item of leftBehind)if(erase(item))leftBehind.delete(item);}
  function removeFile(entry){
    const disk=entry.path?entry:entry.attachment;
    if(!disk)return;
    const item={directory:disk.directory,reserved:disk.reserved,items:entry.path?1:0};
    if(leftBehind.size)sweep();
    if(!erase(item))leftBehind.add(item);
  }
  // D6: the source facts are only the page URL and title; any other shape is rejected, never stored.
  function projectSource(source){
    if(source===undefined)return {};
    if(!source||typeof source!=="object"||Array.isArray(source))return null;
    const {url,url_redacted:redacted,title}=source;
    const plain=value=>typeof value==="string"&&!/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(value);
    if(url!==null&&(!plain(url)||url.length>2048||!/^https?:\/\//i.test(url)))return null;
    if(redacted!==undefined&&redacted!==true)return null;
    if(title!==null&&(!plain(title)||title.length>200))return null;
    let address=url,hidden=redacted;
    const sensitive=/(?:password|passwd|secret|token|credential|one.time|magic.link|invite|invitation|verify|reset|otp|api.key|bearer|passcode|ticket|signature|[?=#@]|[\w-]{24,}|\b\d{6}\b)/iu;
    if(url)try{
      const page=new URL(withoutSecrets(url).href);
      page.search="";page.hash="";
      if(sensitive.test(decodeURIComponent(page.pathname)))page.pathname="/";
      address=page.href;
      hidden ||= address!==url;
    }catch{address=null;hidden=true;}
    return {source_url:address,...(hidden?{source_url_redacted:true}:{}),source_title:title&&sensitive.test(title)?null:title};
  }
  function captureFields({bytes,expected,tile},scope,render,source){
    const size=dimensions(bytes);
    if(!size||(expected&&(size.width!==expected.width||size.height!==expected.height)))return null;
    const fields={mime_type:"image/png",...size,scope,...(render?{render}:{}),...source};
    if(tile){
      const {index,x,y,width,height,overlap_x,overlap_y}=tile;
      if(![index,x,y,width,height,overlap_x,overlap_y].every(value=>
        Number.isSafeInteger(value)&&value>=0&&value<=2147483647)||
        index>=600||width<1||height<1||overlap_x>=width||overlap_y>=height)return null;
      const total=tile.total_tiles;
      if(total!==undefined&&(!Number.isSafeInteger(total)||total<=index||total>600))return null;
      fields.tile=Object.freeze({index,x,y,width,height,overlap_x,overlap_y,...(total?{total_tiles:total}:{})});
    }
    return fields;
  }
  function storeCaptures(captures,surface,render,source,browserSettings){
    if(closed)return {status:"AUTH_REQUIRED"};
    if(captures.length>maxItems)return {status:"ARTIFACT_LIMIT"};
    if(!captures.length||typeof surface!=="string"||!surface)return {status:"INVALID_CAPTURE"};
    const safeRender=render&&projectRender(render);
    if(render&&!safeRender)return {status:"INVALID_CAPTURE"};
    const safeSource=projectSource(source);
    if(!safeSource)return {status:"INVALID_CAPTURE"};
    const scope=Object.freeze({origin,surface});
    const fields=captures.map(capture=>captureFields(capture,scope,safeRender,{...safeSource,...browserSettings}));
    if(fields.some(value=>!value))return {status:"INVALID_CAPTURE"};
    const bytes=captures.reduce((sum,capture)=>sum+capture.bytes.length,0);
    const evicted=reserveMemory(captures.length,bytes);
    if(!evicted)return {status:"ARTIFACT_LIMIT"};
    const stored=captures.map((capture,index)=>saveMemory(capture.bytes,"capture",fields[index]).data);
    const data=stored.length===1?stored[0]:{render:safeRender,...browserSettings,tiles:stored};
    return {status:"OK",data:evicted.length?{...data,evicted_artifact_ids:evicted}:data};
  }
  function store(png,surface,expected,render,tile,source,browserSettings){
    return storeCaptures([{bytes:png,expected,tile}],surface,render,source,browserSettings);
  }
  function storeRdpEvidence(png,surface,{width,height,sha256,captured_at,region,desktop_width,desktop_height}){
    if(closed)return {status:"AUTH_REQUIRED"};
    if(typeof surface!=="string"||!surface)return {status:"INVALID_CAPTURE"};
    const scope=Object.freeze({origin,surface});
    const evidence={mime_type:"image/png",width,height,captured_at,source:"rdp",
      ...(region&&{region,desktop_width,desktop_height})};
    if(png.length<=maxBytes){
      const fields=captureFields({bytes:png,expected:evidence},scope);
      if(!fields)return {status:"INVALID_CAPTURE"};
      if(!reserveMemory(1,png.length))return {status:"ARTIFACT_LIMIT"};
      return saveMemory(png,"capture",{...fields,...evidence});
    }
    if(png.length>Math.min(limits.file,64*1024*1024))return {status:"ARTIFACT_LIMIT"};
    if(!spool)return {status:"INVALID_DOWNLOAD"};
    return storeOriginalFile([png],"rdp-frame.png",png.length,sha256,{...evidence,complete:true},scope);
  }
  function storeDownload(bytes,contract,surface){
    if(closed)return {status:"AUTH_REQUIRED"};
    if(typeof surface!=="string"||!surface||!validateDownload(bytes,contract))return {status:"INVALID_DOWNLOAD"};
    return save(bytes,"download",{name:contract.name,mime_type:contract.mime_type,scope:Object.freeze({origin,surface})});
  }
  // An original is written as it comes and never held in memory: `append` until its end, then `finish` or `abort`. Its room is
  // taken before each part is written, all at once when its length is known, so that several at a time cannot share the same room.
  // Every step answers with a status; after another one than OK nothing of the file is left.
  function receiveOriginal({url,kind,mime_type},surface,expected=null){
    if(closed)return {status:"AUTH_REQUIRED"};
    const limit=originalDownloadLimit(kind,limits);
    if(!spool||!mimeValue(mime_type)||!["image","link"].includes(kind)||typeof surface!=="string"||!surface||
       expected!==null&&(!Number.isSafeInteger(expected)||expected<0))return {status:"INVALID_DOWNLOAD"};
    if(expected>limit)return {status:"FILE_TOO_LARGE"};
    const destination=new URL(url);
    const source=destination.origin+destination.pathname;
    const leaf=destination.pathname.split("/").at(-1);
    let name=leaf;
    try{name=decodeURIComponent(leaf);}catch{}
    name=safeLeaf(name);
    let created;
    try{created=createEntry(randomUUID(),name);}
    catch(error){return {status:error?.code==="ENOSPC"?"FILE_QUOTA":"DOWNLOAD_FAILED"};}
    if(!created.entry)return created;
    const {entry}=created;
    const abort=()=>{if(entries.get(entry.id)===entry&&!entry.metadata)remove(entry.id);};
    const refuse=status=>{abort();return {status};};
    const step=work=>{
      // The store was cleared or closed meanwhile: the file is gone with it.
      if(closed||entries.get(entry.id)!==entry)return {status:"DOWNLOAD_CANCELED"};
      try{return work();}
      catch(error){return refuse(error?.code==="ENOSPC"?"FILE_QUOTA":"DOWNLOAD_FAILED");}
    };
    const room=bytes=>{
      if(bytes>limit)return "FILE_TOO_LARGE";
      if(bytes<=entry.reserved)return "OK";
      return reserve(entry,Math.min(limit,Math.max(bytes,entry.reserved+4*1024*1024))-entry.reserved);
    };
    const first=expected===null?"OK":reserve(entry,expected);
    if(first!=="OK")return refuse(first);
    return {status:"OK",abort,
      append:chunk=>step(()=>{
        const status=expected!==null&&entry.size+chunk.length>expected?"DOWNLOAD_FAILED":room(entry.size+chunk.length);
        if(status!=="OK")return refuse(status);
        append(entry,chunk);
        return {status:"OK"};
      }),
      finish:()=>step(()=>{
        if(expected!==null&&entry.size!==expected)return refuse("DOWNLOAD_FAILED");
        if(!entry.size)append(entry,Buffer.alloc(0));
        const unused=entry.reserved-entry.size;
        entry.reserved-=unused;fileBytes-=unused;globalFileBytes-=unused;
        return commit(entry,"download",name,{mime_type,mime_source:"response",source,source_kind:kind,complete:true},
          entry.hash.digest("hex"),Object.freeze({origin,surface}));
      })};
  }
  function storeOriginalFile(chunks,name,bytes,sha256,fields,scope){
    let entry;
    try{
      const created=createEntry(randomUUID(),name);
      if(!created.entry)return created;
      entry=created.entry;
      const status=reserve(entry,bytes);
      if(status!=="OK")return {status};
      if(!chunks.length)append(entry,Buffer.alloc(0));
      for(const chunk of chunks){
        if(!Buffer.isBuffer(chunk)||entry.size+chunk.length>bytes)return {status:"DOWNLOAD_FAILED"};
        append(entry,chunk);
      }
      if(entry.size!==bytes)return {status:"DOWNLOAD_FAILED"};
      const digest=entry.hash.digest("hex");
      if(digest!==sha256)return {status:"FILE_HASH_MISMATCH"};
      return commit(entry,"download",name,fields,digest,scope);
    }catch(error){return {status:error?.code==="ENOSPC"?"FILE_QUOTA":"DOWNLOAD_FAILED"};}
    finally{if(entry&&!entry.metadata)remove(entry.id);}
  }
  function reserveMemory(count,bytes){
    const now=Date.now();
    for(const [id,entry] of entries){
      if(entry.data&&entry.expiresAt<=now)remove(id,entry.expiresAt);
    }
    const memory=[...entries].filter(([,entry])=>entry.data)
      .sort(([,left],[,right])=>left.lastAccess-right.lastAccess);
    let remaining=total;
    const evictions=[];
    for(const [id,entry] of memory){
      if(memory.length-evictions.length+count<=maxItems&&remaining+bytes<=maxStoredBytes)break;
      if(!entry.delivered)continue;
      evictions.push(id);
      remaining-=entry.data.length;
    }
    if(memory.length-evictions.length+count>maxItems||remaining+bytes>maxStoredBytes)return false;
    for(const id of evictions)remove(id,now);
    return evictions;
  }
  function save(bytes,kind,fields){
    return reserveMemory(1,bytes.length)?saveMemory(bytes,kind,fields):{status:"ARTIFACT_LIMIT"};
  }
  function saveMemory(bytes,kind,fields){
    const id=randomUUID(),capturedAt=Date.now();
    const data=Buffer.from(bytes);
    const entry={id,kind,data,created:capturedAt,lastAccess:++accessOrder,delivered:false,ranges:[],
      metadata:{id,uri:"isoc-artifact://"+kind+"/"+id,...fields,bytes:data.length,
        sha256:createHash("sha256").update(data).digest("hex"),captured_at:fields.captured_at??new Date(capturedAt).toISOString()}};
    refresh(entry,capturedAt);
    entries.set(id,entry);
    total+=data.length;
    return {status:"OK",data:entry.metadata};
  }
  // Merge successful response ranges. Receiving the final chunk alone does
  // not make a capture eligible for eviction.
  // A delivered file is kept for a bounded redelivery window instead of being deleted at once: the server's
  // send is not the client's receipt, and a lost response must be retryable. Quota pressure, the window's
  // end, clear and close still remove it.
  function retainDelivered(entry){
    entry.delivered=true;
    entry.ranges=[];
    entry.deliveredAt=Date.now();
    entry.redeliverUntil=entry.deliveredAt+(limits.redelivery??defaultRedelivery);
    refresh(entry,entry.deliveredAt);
  }
  // Gives back delivered files, oldest first, only when that frees enough: a refusal keeps every retry intact.
  function reclaimDelivered(enough,wouldFit){
    if(leftBehind.size){sweep();if(enough())return true;}
    const delivered=[...entries.values()].filter(entry=>entry.path&&entry.delivered&&entry.metadata&&!entry.uses)
      .sort((left,right)=>left.deliveredAt-right.deliveredAt);
    const freeable=delivered.reduce((sum,entry)=>sum+entry.reserved,0);
    if(!wouldFit(freeable,delivered.length))return false;
    for(const entry of delivered){
      if(enough())return true;
      remove(entry.id,Date.now());
    }
    return enough();
  }
  function recordDelivery(entry,start,length){
    if(entry.path&&entry.metadata.bytes===0&&start===0&&length===0){
      if(!entry.delivered)retainDelivered(entry);
      return;
    }
    const size=entry.metadata.bytes;
    let end=start+length;
    if(entry.delivered||!Number.isSafeInteger(start)||!Number.isSafeInteger(length)||
       start<0||length<1||end>size)return;
    const ranges=[];
    for(const range of entry.ranges){
      if(range[1]<start||range[0]>end)ranges.push(range);
      else{
        start=Math.min(start,range[0]);
        end=Math.max(end,range[1]);
      }
    }
    entry.delivered=start===0&&end===size;
    entry.ranges=entry.delivered?[]:[...ranges,[start,end]].sort(([left],[right])=>left-right);
    if(entry.path&&entry.delivered)retainDelivered(entry);
  }
  async function read(id,{deferDelivery=false,offset,limit=fileChunk}={}){
    if(typeof id!=="string"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id))return {status:"INVALID_INPUT"};
    if(closed)return {status:"AUTH_REQUIRED"};
    if(reading)return {status:"BROWSER_BUSY"};
    reading=true;
    const expectedGeneration=generation;
    try{
      if((await verify()).authenticated!==true||closed)return {status:"AUTH_REQUIRED"};
      if(generation!==expectedGeneration)return {status:"NOT_OBSERVED"};
      let entry=entries.get(id);
      if(entry&&entry.expiresAt<=Date.now()){
        remove(id,entry.expiresAt);
        entry=undefined;
      }
      if(!entry){
        const record=expired.get(id);
        return record?{status:"ARTIFACT_EXPIRED",...record,
          message:record.kind==="capture"?"Capture it again.":"Create or download the file again."}:{status:"NOT_OBSERVED"};
      }
      if(!entry.metadata)return {status:"NOT_OBSERVED"};
      if(entry.path){
        const start=offset??0, size=entry.metadata.bytes;
        if(!Number.isSafeInteger(start)||start<0||(start>=size&&start!==0))return {status:"INVALID_OFFSET"};
        if(offset===undefined&&size>limit)return {status:"ARTIFACT_READ_BUSY"};
        const bytes=Buffer.alloc(Math.min(limit,size-start));
        try{readRange(entry.path,bytes,start);}catch{return {status:"ARTIFACT_UNAVAILABLE"};}
        refresh(entry,Date.now());
        const result={status:"OK",data:{metadata:entry.metadata,bytes,range_start:start}};
        if(deferDelivery)result.acknowledge=(at,length)=>{
          if(entries.get(id)===entry)recordDelivery(entry,at,length);
        };
        else recordDelivery(entry,start,bytes.length);
        return result;
      }
      if(offset===undefined||Number.isSafeInteger(offset)&&offset>=0&&offset<entry.data.length){
        entry.lastAccess=++accessOrder;
        refresh(entry,Date.now());
      }
      const result={status:"OK",data:{metadata:entry.metadata,bytes:Buffer.from(entry.data)}};
      if(evictDelivered){
        if(deferDelivery){
          result.acknowledge=(start,length)=>{
            if(entries.get(id)===entry)recordDelivery(entry,start,length);
          };
        }else recordDelivery(entry,0,entry.data.length);
      }
      return result;
    }catch{return {status:"AUTH_REQUIRED"};}
    finally{reading=false;}
  }
  function scheduleExpiry(entry){
    const remaining=entry.expiresAt-Date.now();
    entry.timer=setTimeout(()=>{
      if(entry.expiresAt<=Date.now())remove(entry.id,entry.expiresAt);
      else scheduleExpiry(entry);
    },Math.min(maxTimerDelay,Math.max(0,remaining)));
    entry.timer.unref();
  }
  function refresh(entry,now){
    const expiresAt=Math.min(entry.created+limits.maxLifetime,now+limits.ttl,entry.redeliverUntil??Infinity);
    if(entry.expiresAt===expiresAt)return;
    clearTimeout(entry.timer);
    entry.expiresAt=expiresAt;
    scheduleExpiry(entry);
    if(entry.metadata)entry.metadata=Object.freeze({...entry.metadata,expires_at:new Date(expiresAt).toISOString()});
  }
  const fileUsage=()=>({binding:fileBytes,global:globalFileBytes});
  function reserve(entry,bytes,path){
    if(bytes+entry.reserved>limits.file)return "FILE_TOO_LARGE";
    const temporary=spool?.usage(path)??{binding:0,global:0};
    const fits=()=>fileBytes+temporary.binding+bytes<=limits.binding&&globalFileBytes+temporary.global+bytes<=limits.global;
    if(!fits()&&!reclaimDelivered(fits,freed=>fileBytes-freed+temporary.binding+bytes<=limits.binding&&
       globalFileBytes-freed+temporary.global+bytes<=limits.global))return "FILE_QUOTA";
    entry.reserved+=bytes;
    fileBytes+=bytes;
    globalFileBytes+=bytes;
    return "OK";
  }
  function createEntry(id,name){
    if(fileItems>=limits.items&&!reclaimDelivered(()=>fileItems<limits.items,(bytes,items)=>fileItems-items<limits.items))
      return {status:"ARTIFACT_LIMIT"};
    const directory=join(spool.directory,id),leaf=safeLeaf(name),path=join(directory,leaf);
    mkdirSync(directory,{mode:0o700});
    const entry={id,directory,path,leaf,reserved:0,created:Date.now(),ranges:[],size:0,hash:createHash("sha256")};
    fileItems++;
    entries.set(id,entry);
    refresh(entry,entry.created);
    return {status:"OK",entry};
  }
  function append(entry,bytes){
    const fd=openSync(entry.path,"a",0o600);
    try{
      for(let written=0;written<bytes.length;){
        const size=writeSync(fd,bytes,written,bytes.length-written);
        if(!size)throw Error("Incomplete spool write");
        written+=size;
      }
    }finally{closeSync(fd);}
    entry.size+=bytes.length;
    entry.hash.update(bytes);
  }
  function commit(entry,kind,name,mime,sha256,scope=Object.freeze({origin})){
    entry.kind=kind;
    entry.metadata=Object.freeze({id:entry.id,uri:"isoc-artifact://"+kind+"/"+entry.id,kind,name,
      ...(entry.leaf!==name?{name_adjusted:true}:{}),...mime,bytes:entry.size,sha256,
      scope,captured_at:mime.captured_at??new Date(entry.created).toISOString(),
      expires_at:new Date(entry.expiresAt).toISOString()});
    return {status:"OK",data:entry.metadata};
  }
  async function authorized(expected){
    return !closed&&(await verify()).authenticated===true&&!closed&&expected===generation;
  }
  async function list(){
    const expected=generation;
    if(!await authorized(expected)||expected!==generation)return {status:"AUTH_REQUIRED"};
    return {status:"OK",data:{artifacts:[...entries.values()]
      .filter(entry=>entry.metadata&&entry.expiresAt>Date.now()).map(entry=>entry.metadata)}};
  }
  // For the Core, which takes over an artifact: the stored bytes (a capture) or the spool file's path (a file) and the
  // metadata, with no delivery bookkeeping and no change to expiry, so the artifact stays exactly as the AI last saw it
  // until the Core has it and asks for the drop.
  async function exportEntry(id){
    if(!fileId(id))return {status:"INVALID_INPUT"};
    const expected=generation;
    if(!await authorized(expected)||expected!==generation)return {status:"AUTH_REQUIRED"};
    const entry=entries.get(id);
    if(!entry||!entry.metadata||entry.expiresAt<=Date.now())return {status:"NOT_OBSERVED"};
    return {status:"OK",data:{metadata:entry.metadata,...(entry.path?{path:entry.path}:{bytes:Buffer.from(entry.data)})}};
  }
  // For the Core, which lends a file to the browser: the file it staged becomes an upload of this store, so that the browser
  // can attach it by an identity this store issued. Whatever the outcome, the staged file is consumed.
  function importDescription(value){
    const fields=["name","mime_type","bytes","sha256"];
    return value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype&&
      Object.keys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key))&&
      typeof value.name==="string"&&value.name.length>0&&value.name.length<=1024&&!/[\x00-\x1f\x7f]/u.test(value.name)&&
      mimeValue(value.mime_type)&&Number.isSafeInteger(value.bytes)&&value.bytes>=0&&
      typeof value.sha256==="string"&&/^[a-f0-9]{64}$/u.test(value.sha256);
  }
  async function importEntry(path,description){
    try{
      if(!importDescription(description))return {status:"INVALID_INPUT"};
      return await ingest(path,description.name,undefined,description);
    }finally{
      try{unlinkSync(path);}catch{}
    }
  }
  async function dropEntry(id){
    if(!fileId(id))return {status:"INVALID_INPUT"};
    const expected=generation;
    if(!await authorized(expected)||expected!==generation)return {status:"AUTH_REQUIRED"};
    const entry=entries.get(id);
    if(!entry||!entry.metadata)return {status:"NOT_OBSERVED"};
    remove(id);
    return {status:"OK"};
  }
  async function put(input){
    const expected=generation;
    if(!spool||!await authorized(expected)||expected!==generation)return {status:"AUTH_REQUIRED"};
    const {upload_id:id,name,mime_type,total_bytes,sha256,offset,data_base64}=input??{};
    if(!fileId(id))return {status:"INVALID_INPUT"};
    // Client IDs identify only a staging transaction. Artifact IDs are server generated.
    const known=[...entries.values()].find(candidate=>candidate.uploadId===id);
    let entry=known?.metadata?undefined:known;
    // What was taken stays taken: a call that does not fit says where the upload stands, and the next right part goes on from
    // there. Only a file that cannot become the one that was announced is given up.
    const refuse=status=>({status,...(entry?{data:{upload_id:id,next_offset:entry.size}}:{})});
    const reject=status=>{
      if(entry)remove(entry.id);
      return {status};
    };
    const fields=["upload_id","name","mime_type","total_bytes","sha256","offset","data_base64"];
    if(Object.getPrototypeOf(input)!==Object.prototype||Object.keys(input).length!==fields.length||
       fields.some(key=>!Object.hasOwn(input,key)))return refuse("INVALID_INPUT");
    if(typeof name!=="string"||!name||name.length>1024||/[\x00-\x1f\x7f]/u.test(name)||
       !mimeValue(mime_type)||!Number.isSafeInteger(total_bytes)||total_bytes<0||
       typeof sha256!=="string"||!/^[a-f0-9]{64}$/u.test(sha256)||typeof data_base64!=="string"||!Number.isSafeInteger(offset)||offset<0)
      return refuse("INVALID_INPUT");
    if(total_bytes>Math.min(limits.file,uploadLimit)||data_base64.length>Math.ceil(fileChunk/3)*4)return refuse("FILE_TOO_LARGE");
    const bytes=Buffer.from(data_base64,"base64");
    if(bytes.length>fileChunk||offset+bytes.length>total_bytes)return refuse("FILE_TOO_LARGE");
    if(bytes.toString("base64")!==data_base64||(!bytes.length&&total_bytes!==0))return refuse("INVALID_INPUT");
    const description=JSON.stringify([name,mime_type,total_bytes,sha256]);
    if(known&&known.description!==description)return refuse("INVALID_INPUT");
    // The answer to a part can get lost, and then the same part comes again. The same bytes at a place that is taken change nothing.
    const taken=known&&offset+bytes.length<=known.size&&(offset<known.size||!bytes.length&&known.metadata);
    if(taken){
      const there=Buffer.alloc(bytes.length);
      try{if(bytes.length)readRange(known.path,there,offset);}catch{return {status:"ARTIFACT_UNAVAILABLE"};}
      if(!there.equals(bytes))return refuse("INVALID_INPUT");
      return {status:"OK",data:known.metadata??{upload_id:id,next_offset:known.size,complete:false}};
    }
    if(known?.metadata||offset!==(entry?.size??0))return refuse("INVALID_OFFSET");
    try{
      if(!entry){
        const created=createEntry(randomUUID(),name);
        if(!created.entry)return created;
        entry=created.entry;
        const status=reserve(entry,total_bytes);
        if(status!=="OK")return reject(status);
        Object.assign(entry,{uploadId:id,description});
      }
      append(entry,bytes);
      if(entry.size<total_bytes)return {status:"OK",data:{upload_id:id,next_offset:entry.size,complete:false}};
      const digest=entry.hash.digest("hex");
      if(digest!==sha256)return reject("FILE_HASH_MISMATCH");
      return commit(entry,"upload",name,{mime_type,mime_source:"client"},digest);
    }catch(error){return reject(error?.code==="ENOSPC"?"FILE_QUOTA":"UPLOAD_FAILED");}
  }
  async function ingest(path,name,responseMime,imported){
    let entry,releaseTemporary;
    const expected=generation;
    try{
      if(!spool||!await authorized(expected)||expected!==generation)return {status:"AUTH_REQUIRED"};
      const created=createEntry(randomUUID(),name);
      if(!created.entry)return created;
      entry=created.entry;
      const size=statSync(path).size;
      if(imported&&imported.bytes!==size)return {status:"DOWNLOAD_FAILED"};
      const status=reserve(entry,size,path);
      if(status!=="OK")return {status};
      releaseTemporary=spool.reserveTemporary(path);
      for await(const bytes of createReadStream(path)){
        if(entries.get(entry.id)!==entry)return {status:"DOWNLOAD_CANCELED"};
        entry.size+=bytes.length;
        if(entry.size>size)return {status:"DOWNLOAD_FAILED"};
        entry.hash.update(bytes);
      }
      if(entry.size!==size)return {status:"DOWNLOAD_FAILED"};
      if(!await authorized(expected)||expected!==generation||entries.get(entry.id)!==entry)return {status:"AUTH_REQUIRED"};
      const digest=entry.hash.digest("hex");
      if(imported&&digest!==imported.sha256)return {status:"FILE_HASH_MISMATCH"};
      try{renameSync(path,entry.path);}
      catch(error){
        // A file staged on another filesystem is copied; the staged copy is removed by the caller.
        if(error?.code!=="EXDEV")throw error;
        copyFileSync(path,entry.path);
        unlinkSync(path);
      }
      return imported?commit(entry,"upload",name,{mime_type:imported.mime_type,mime_source:"client"},digest)
        :commit(entry,"download",name,downloadMime(name,responseMime),digest);
    }catch(error){return {status:error?.code==="ENOSPC"?"FILE_QUOTA":"DOWNLOAD_FAILED"};}
    finally{
      if(entry&&!entry.metadata)remove(entry.id);
      releaseTemporary?.();
    }
  }
  function capturePath(entry){
    if(entry.attachment)return {status:"OK",path:entry.attachment.path};
    const {id,bytes}=entry.metadata;
    const directory=join(spool.directory,id),path=join(directory,id+".png");
    const disk={directory,path,reserved:0};
    const status=reserve(disk,bytes);
    if(status!=="OK")return {status};
    entry.attachment=disk;
    try{
      mkdirSync(directory,{mode:0o700});
      writeFileSync(path,entry.data,{mode:0o600,flag:"wx"});
      return {status:"OK",path};
    }catch(error){
      removeFile(entry);
      delete entry.attachment;
      return {status:error?.code==="ENOSPC"?"FILE_QUOTA":"UPLOAD_FAILED"};
    }
  }
  async function attachments(ids){
    const expected=generation;
    if(!await authorized(expected)||expected!==generation)return {status:"AUTH_REQUIRED"};
    const selected=ids.map(id=>entries.get(id));
    if(selected.some(entry=>!entry?.metadata||entry.expiresAt<=Date.now()))return {status:"NOT_OBSERVED"};
    const size=selected.reduce((sum,entry)=>sum+entry.metadata.bytes,0);
    if(size>limits.binding)return {status:"FILE_QUOTA"};
    const fromPaths=size>=45*1024*1024;
    if(fromPaths&&!spool)return {status:"UPLOAD_TARGET_UNSUPPORTED"};
    if(!fromPaths&&attachmentBytes+size>limits.relay)return {status:"FILE_QUOTA"};
    const files=[];
    if(fromPaths)for(const entry of selected)entry.uses=(entry.uses??0)+1;
    else attachmentBytes+=size;
    let released=false;
    function release(){
      if(released)return;
      released=true;
      if(fromPaths){
        for(const entry of selected){
          entry.uses--;
          if(!entry.uses&&!entries.has(entry.id))removeFile(entry);
        }
      }else{
        for(const file of files)file.payload.buffer.fill(0);
        attachmentBytes-=size;
      }
    }
    try{
      for(const entry of selected){
        const {id,name=id+".png",mime_type,bytes,sha256}=entry.metadata;
        const path=fromPaths?(entry.path?{status:"OK",path:entry.path}:capturePath(entry)):null;
        if(path&&path.status!=="OK"){
          release();
          return path;
        }
        const payload=path?path.path:{name,mimeType:mime_type,buffer:Buffer.alloc(bytes)};
        files.push({payload,metadata:{id,name,bytes,sha256,mime_type,mime_source:fromPaths?"browser_path_inference":"artifact",
          ...(fromPaths&&entry.leaf&&name!==entry.leaf?{attached_name:entry.leaf}:{})}});
        if(fromPaths)continue;
        if(entry.path)readRange(entry.path,payload.buffer);
        else entry.data.copy(payload.buffer);
      }
      return {status:"OK",files,release};
    }catch{
      release();
      return {status:"UPLOAD_FAILED"};
    }
  }
  function clear(){
    generation++;
    expired.clear();
    for(const id of entries.keys())remove(id);
  }
  function close(){
    // What could not be deleted the first time is tried again.
    if(closed){sweep();return;}
    closed=true;
    clear();
  }
  return Object.freeze({store,storeCaptures,storeDownload,receiveOriginal,storeRdpEvidence,read,exportEntry,importEntry,dropEntry,list,put,ingest,attachments,clear,close,fileUsage});
}
