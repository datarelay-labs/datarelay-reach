// An authenticated browser profile (DP cookies) lives on tmpfs only while its owner
// process lives. A normal close removes it; a crash or SIGKILL cannot, so every
// profile records its owner process and the next allocation sweeps dead ones
// (SECURITY: cleanup after expiry, logout and restart).
//
// Liveness is decided from the recorded PID plus its kernel start time, so a reused
// PID is not mistaken for the owner. This assumes one PID namespace per tmpfs, which
// holds for the Linux hosts and per-container /dev/shm this product targets.
import {lstat,readdir,readFile,rm,writeFile} from "node:fs/promises";
import {join} from "node:path";

const names=/^isoc-(?:playwright|relay|files)-[A-Za-z0-9]{6}$/;
const settleMs=2*60*1000;
export const ownerMarker=".isoc-owner";

export async function processStart(pid){
 if(!/^[1-9][0-9]{0,9}$/.test(String(pid)))return null;
 try{
   const stat=await readFile("/proc/"+pid+"/stat","utf8");
   // The command name may contain spaces or parentheses; fields follow the last ")".
   return stat.slice(stat.lastIndexOf(")")+2).split(" ")[19]??null;
 }catch{return null;}
}

export async function markBrowserProfile(directory,pid=process.pid){
 const start=await processStart(pid);
 if(start===null)throw Error("Browser profile owner unavailable");
 await writeFile(join(directory,ownerMarker),pid+" "+start+"\n",{mode:0o600,flag:"wx"});
}

export async function sweepStaleBrowserProfiles({root="/dev/shm",now=Date.now(),uid=process.getuid(),filesOnly=false}={}){
 const removed=[];
 let entries;
 try{entries=await readdir(root);}catch{return removed;}
 for(const name of entries){
   if(!names.test(name)||(filesOnly&&!name.startsWith("isoc-files-")))continue;
   const directory=join(root,name);
   try{
     const info=await lstat(directory);
     // Never follow links and never touch another account's directory.
     if(!info.isDirectory()||info.uid!==uid)continue;
     let owner=null;
     try{
       const parts=(await readFile(join(directory,ownerMarker),"utf8")).trim().split(" ");
       if(parts.length===2&&/^[1-9][0-9]{0,9}$/.test(parts[0])&&/^[0-9]+$/.test(parts[1]))owner=parts;
     }catch{}
     if(owner){
       if(await processStart(owner[0])===owner[1])continue;
     }else if(now-info.mtimeMs<settleMs)continue; // allocation still writing its marker
     await rm(directory,{recursive:true,force:true});
     removed.push(name);
   }catch{}
 }
 return removed;
}
