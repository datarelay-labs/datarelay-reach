import {mkdir, mkdtemp, readdir, rm, stat, statfs} from "node:fs/promises";
import {basename, extname, join, resolve} from "node:path";
import {markBrowserProfile, sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";

const MiB=1024*1024;
const setting=(key,fallback)=>{
 const value=Number(process.env["ISOC_FILE_"+key]??fallback);
 if(!Number.isSafeInteger(value)||value<1)throw Error("Invalid file transfer limit");
 return value;
};
export const fileLimits=Object.freeze({
 file:setting("MAX_BYTES",64*MiB),binding:setting("BINDING_BYTES",128*MiB),
 global:setting("GLOBAL_BYTES",1024*MiB),items:setting("ITEMS",16),
 ttl:setting("TTL_MS",300000),lifetime:setting("MAX_LIFETIME_MS",1800000),
 relay:setting("RELAY_BYTES",512*MiB)
});
export const fileChunk=512*1024;
export const fileId=value=>typeof value==="string"&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u.test(value);
export const mimeValue=value=>typeof value==="string"&&value.length<=256&&
 /^[\w!#$&^.+*-]+\/[\w!#$&^.+*-]+(?:;[ -~]*)?$/u.test(value);

const spoolRoot=()=>resolve(process.env.ISOC_FILE_SPOOL_ROOT??"/dev/shm");
export const sweepStaleFileSpools=(root=spoolRoot())=>sweepStaleBrowserProfiles({root,filesOnly:true});
const temporaryUsage=new Map();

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
   const forgetTemporary=()=>temporaryUsage.delete(directory);
   return {directory,downloads,forgetTemporary,async checkTemporary(){
     try{
       const names=await readdir(downloads);
       let bytes=0,tooLarge=false;
       for(const name of names){
         const info=await stat(join(downloads,name)).catch(()=>null);
         if(!info?.isFile())continue;
         bytes+=info.size;
         tooLarge||=info.size>fileLimits.file;
       }
       if(closed)return null;
       temporaryUsage.set(directory,bytes);
       if(tooLarge)return "FILE_TOO_LARGE";
       const global=[...temporaryUsage.values()].reduce((sum,value)=>sum+value,0);
       return bytes>fileLimits.binding||global>fileLimits.global?"FILE_QUOTA":null;
     }catch{return null;}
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
