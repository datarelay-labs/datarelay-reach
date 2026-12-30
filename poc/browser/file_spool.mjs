import {mkdir, mkdtemp, readdir, rm, stat, statfs} from "node:fs/promises";
import {basename, extname, join, resolve} from "node:path";
import {markBrowserProfile, sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";

const MiB=1024*1024;
const setting=(key,fallback)=>{
 const value=Number(process.env["ISOC_FILE_"+key]??fallback);
 if(!Number.isSafeInteger(value)||value<1)throw Error("Invalid file transfer limit");
 return value;
};
// Lifetime defaults come from the workflow in artifact_lifetime_measurement.test.mjs.
const limits={
 file:setting("MAX_BYTES",320*MiB),binding:setting("BINDING_BYTES",384*MiB),
 global:setting("GLOBAL_BYTES",1536*MiB),items:setting("ITEMS",96),
 ttl:setting("TTL_MS",3600000),maxLifetime:setting("MAX_LIFETIME_MS",3600000),
 relay:setting("RELAY_BYTES",1024*MiB),
 // How long a fully delivered file stays readable for a client retry; capped by ttl and maxLifetime.
 redelivery:setting("REDELIVERY_MS",600000)
};
export const fileLimits=Object.freeze(Object.defineProperties({},Object.fromEntries(
 Object.keys(limits).map(key=>[key,{enumerable:true,get:()=>limits[key]}]))));
// Each worker owns one binding. Stores and the proxy keep a reference to the same limits.
export function applyFileLimits(values){
 const keys=["file","binding","global","items","relay"];
 if(!values||keys.some(key=>!Number.isSafeInteger(values[key])||values[key]<1)||values.file>2**31)return false;
 for(const key of keys)limits[key]=values[key];
 return true;
}
export const fileChunk=512*1024;
export const fileId=value=>typeof value==="string"&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u.test(value);
export const mimeValue=value=>typeof value==="string"&&value.length<=256&&
 /^[\w!#$&^.+*-]+\/[\w!#$&^.+*-]+(?:;[ -~]*)?$/u.test(value);

const spoolRoot=()=>resolve(process.env.ISOC_FILE_SPOOL_ROOT??"/dev/shm");
export const sweepStaleFileSpools=(root=spoolRoot())=>sweepStaleBrowserProfiles({root,filesOnly:true});
const temporaryUsage=new Map();

function temporaryBytes(files,except){
 let bytes=0;
 for(const [path,size] of files??[])if(path!==except)bytes+=size;
 return bytes;
}

export async function createFileSpool(root=spoolRoot()){
 root=resolve(root);
 if(root==="/dev/shm"&&(await statfs(root)).type!==0x01021994)throw Error("File spool requires tmpfs");
 await sweepStaleFileSpools(root);
 const directory=await mkdtemp(join(root,"isoc-files-"));
 try{
   await markBrowserProfile(directory);
   const downloads=join(directory,"browser");
   await mkdir(downloads,{mode:0o700});
   let closed=false;
   const reserved=new Set();
   const forgetTemporary=()=>temporaryUsage.delete(directory);
   function usage(except){
     let global=0;
     for(const files of temporaryUsage.values())global+=temporaryBytes(files,except);
     return {binding:temporaryBytes(temporaryUsage.get(directory),except),global};
   }
   return {directory,downloads,forgetTemporary,usage,
     reserveTemporary(path){
       reserved.add(path);
       temporaryUsage.get(directory)?.delete(path);
       return ()=>reserved.delete(path);
     },
     // `too_large` names the files that are over the limit of one file; `over` that all of them together are over a shared one;
     // `unreadable` that nobody can tell.
     async checkTemporary(fileUsage=()=>({binding:0,global:0}),limits=fileLimits){
       try{
         const files=new Map();
         for(const name of await readdir(downloads)){
           const path=join(downloads,name);
           const info=await stat(path).catch(()=>null);
           if(info?.isFile())files.set(path,info.size);
         }
         if(closed)return null;
         for(const path of reserved)files.delete(path);
         temporaryUsage.set(directory,files);
         const too_large=[...files].filter(([,size])=>size>limits.file).map(([path])=>path);
         const temporary=usage(),stored=fileUsage();
         return {too_large,over:temporary.binding+stored.binding>limits.binding||temporary.global+stored.global>limits.global};
       }catch{return closed?null:{too_large:[],over:false,unreadable:true};}
     },close(){
     closed=true;
     forgetTemporary();
     return rm(directory,{recursive:true,force:true});
   }};
 }catch(error){
   await rm(directory,{recursive:true,force:true});
   throw error;
 }
}

export function safeLeaf(name){
 const filename=basename(name.replaceAll("\\","/")).replace(/[\p{Cc}<>:"|?*]/gu,"_");
 let leaf="",length=0;
 for(const char of filename){
   length+=Buffer.byteLength(char);
   if(length>240)break;
   leaf+=char;
 }
 return !leaf||leaf==="."||leaf===".."? "file":leaf;
}
const extensionMime=new Map(Object.entries({
 ".csv":"text/csv",".txt":"text/plain",".json":"application/json",".pdf":"application/pdf",
 ".zip":"application/zip",".pcap":"application/vnd.tcpdump.pcap",".png":"image/png",
 ".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",".gif":"image/gif",
 ".xml":"application/xml",".html":"text/html"
}));
export function downloadMime(name,response,blob){
 if(mimeValue(response))return {mime_type:response,mime_source:"response"};
 if(mimeValue(blob))return {mime_type:blob,mime_source:"blob"};
 const extension=extensionMime.get(extname(name).toLowerCase());
 return extension?{mime_type:extension,mime_source:"extension"}:
   {mime_type:"application/octet-stream",mime_source:"fallback"};
}
