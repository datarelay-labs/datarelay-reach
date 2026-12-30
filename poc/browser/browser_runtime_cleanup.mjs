// An authenticated browser profile (DP cookies) lives on tmpfs only while its owner
// process lives. A normal close removes it; a crash or SIGKILL cannot, so every
// profile records its owner process and the next allocation sweeps dead ones
// (SECURITY: cleanup after expiry, logout and restart).
//
// Liveness is decided from the recorded PID plus its kernel start time, so a reused
// PID is not mistaken for the owner. This assumes one PID namespace per tmpfs, which
// holds for the Linux hosts and per-container /dev/shm this product targets.
import {lstat,readdir,readFile,readlink,rm,writeFile} from "node:fs/promises";
import {basename,join} from "node:path";

const names=/^isoc-(?:playwright|relay|files)-[A-Za-z0-9]{6}$/;
const settleMs=2*60*1000;
export const ownerMarker=".isoc-owner";

export async function processStart(pid,read=readFile){
 if(!/^[1-9][0-9]{0,9}$/.test(String(pid)))return null;
 try{
   const stat=await read("/proc/"+pid+"/stat","utf8");
   // The command name may contain spaces or parentheses; fields follow the last ")".
   const start=stat.slice(stat.lastIndexOf(")")+2).split(" ")[19];
   if(!stat.includes(")")||!/^\d+$/u.test(start))throw Error("Unreadable process start");
   return start;
 }catch(error){
   if(error.code==="ENOENT"||error.code==="ESRCH")return null;
   throw error;
 }
}

export async function markBrowserProfile(directory,pid=process.pid){
 const start=await processStart(pid);
 if(start===null)throw Error("Browser profile owner unavailable");
 await writeFile(join(directory,ownerMarker),pid+" "+start+"\n",{mode:0o600,flag:"wx"});
}

export async function sweepStaleBrowserProfiles({root="/dev/shm",now=Date.now(),uid=process.getuid(),filesOnly=false,workersOnly=false,ownerIdentity=null,reap=reapBrowserProcesses,strict=false,start=processStart}={}){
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
     const worker=workerProfileName.test(name)?await lstat(join(directory,workerProfileMarker)).catch(()=>null):null;
     const workerOwned=worker?.isFile()&&worker.uid===uid;
     if(workersOnly&&!workerOwned)continue;
     let owner=null;
     try{
       const parts=(await readFile(join(directory,ownerMarker),"utf8")).trim().split(" ");
       if(parts.length===2&&/^[1-9][0-9]{0,9}$/.test(parts[0])&&/^[0-9]+$/.test(parts[1]))owner=parts;
     }catch(error){if(error.code!=="ENOENT")throw error;}
     if(ownerIdentity&&(owner?.[0]!==String(ownerIdentity.pid)||owner?.[1]!==ownerIdentity.start))continue;
     if(owner){
       if(await start(owner[0])===owner[1])continue;
     }else if(now-info.mtimeMs<settleMs)continue; // allocation still writing its marker
     if(workerOwned)await reap(directory);
     await rm(directory,{recursive:true,force:true});
     removed.push(name);
   }catch(error){if(strict&&error.code!=="ENOENT")throw error;}
 }
 return removed;
}

export const workerProfileMarker=".isoc-worker";
export const workerProfileName=/^isoc-playwright-[A-Za-z0-9]{6}$/u;

export async function browserProcessTable(directory){
 const entries=await readdir("/proc");
 return (await Promise.all(entries.filter(name=>/^[1-9][0-9]*$/u.test(name)).map(async name=>{
   try{
     const stat=await readFile("/proc/"+name+"/stat","utf8");
     const [state,,,session,...rest]=stat.slice(stat.lastIndexOf(")")+2).split(" ");
     if(state==="Z"||state==="X")return null;
     const args=(await readFile("/proc/"+name+"/cmdline","utf8").catch(()=>"")).split("\0");
     // A helper of the browser writes its whole command line into one argument. One that is paused (frame_rest.mjs) does not end
     // with the browser either, so it is found by its directory like the browser itself.
     const cwd=directory?await readlink("/proc/"+name+"/cwd").catch(()=>null):null;
     return {pid:Number(name),session:Number(session),start:rest[15],
       args:args.filter(arg=>arg.startsWith("--user-data-dir=")),
       owned:cwd!==null&&(cwd===directory||cwd.startsWith(directory+"/"))&&
         /^(?:chrome|chromium|headless_shell|chrome-headless-shell|chrome_crashpad_handler)$/u.test(basename(args[0].split(" --")[0]))};
   }catch{return null;}
 }))).filter(Boolean);
}

export async function reapBrowserProcesses(directory,{table=browserProcessTable,start=processStart,
 kill=pid=>process.kill(pid,"SIGKILL"),pause=()=>new Promise(resolve=>setTimeout(resolve,25))}={}){
 let known=new Map();
 for(let attempt=0;attempt<40;attempt++){
   const processes=await table(directory);
   const sessions=new Set(processes.filter(row=>row.owned||known.get(row.pid)===row.start||
     row.args.some(arg=>arg.startsWith("--user-data-dir="+directory+"/"))).map(row=>row.session));
   const live=processes.filter(row=>sessions.has(row.session));
   if(!live.length)return;
   known=new Map(live.map(row=>[row.pid,row.start]));
   for(const {pid,start:identity} of live){
     if(await start(pid)!==identity)continue;
     try{kill(pid);}catch(error){if(error.code!=="ESRCH")throw error;}
   }
   await pause();
 }
 throw Error("Browser processes did not terminate");
}
