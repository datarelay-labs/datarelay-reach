import {execFileSync} from "node:child_process";
import {readFileSync,readdirSync,readlinkSync,statfsSync,statSync} from "node:fs";
import {dirname,join,resolve} from "node:path";

const MiB=1024**2;
const shmRoot="/dev/shm";
const spoolRoot=resolve(process.env.ISOC_FILE_SPOOL_ROOT??shmRoot);
const roots=[...new Set([shmRoot,spoolRoot])];
const absent=new Set(["ENOENT","ESRCH","EACCES","EPERM","ENOTDIR"]);

function optional(read,fallback=null){
  try{return read();}
  catch(error){if(absent.has(error.code))return fallback;throw error;}
}
const read=path=>optional(()=>readFileSync(path,"utf8"));
const entries=path=>optional(()=>readdirSync(path,{withFileTypes:true}),[]);
const id=entry=>entry.pid+":"+entry.start;
const numericFile=path=>{
  const value=read(path)?.trim();
  return value&&value!=="max"&&Number.isFinite(Number(value))?Number(value):null;
};

function processes(){
  const table=[];
  for(const entry of entries("/proc")){
    if(!/^\d+$/u.test(entry.name))continue;
    const stat=read("/proc/"+entry.name+"/stat");
    if(!stat)continue;
    const end=stat.lastIndexOf(")");
    const fields=stat.slice(end+2).split(" ");
    table.push({pid:Number(entry.name),ppid:Number(fields[1]),group:Number(fields[2]),start:fields[19],
      name:stat.slice(stat.indexOf("(")+1,end),ticks:Number(fields[11])+Number(fields[12]),
      state:fields[0]});
  }
  return table;
}

function cgroupPaths(pid){
  const relative=read(`/proc/${pid}/cgroup`)?.match(/^0::(\/.*)$/mu)?.[1];
  if(relative===undefined)return [];
  const mount=read("/proc/self/mountinfo")?.split("\n").find(line=>line.includes(" - cgroup2 "));
  if(!mount)return [];
  const [, , ,root,point]=mount.split(" ").map(field=>field.replace(/\\([0-7]{3})/gu,(_,octal)=>String.fromCharCode(parseInt(octal,8))));
  const suffix=relative===root?"":relative.startsWith(root==="/"?"/":root+"/")?relative.slice(root.length):null;
  // A private cgroup namespace may expose its own root as /.
  const candidate=suffix===null?point:join(point,suffix);
  let path=candidate===point||candidate.startsWith(point+"/")?candidate:point;
  const paths=[];
  for(;;){
    if(numericFile(join(path,"memory.current"))!==null)paths.push(path);
    if(path===point)break;
    path=dirname(path);
  }
  return paths;
}

function filesystem(path){
  const {blocks,bfree,bavail,bsize,files,ffree}=statfsSync(path);
  return {usedBytes:(blocks-bfree)*bsize,availableBytes:bavail*bsize,freeInodes:files?ffree:null};
}

function directoryBytes(path){
  let total=0;
  for(const entry of entries(path)){
    const child=join(path,entry.name);
    if(entry.isDirectory())total+=directoryBytes(child);
    if(entry.isFile())total+=optional(()=>statSync(child).size,0);
  }
  return total;
}

function socketInodes(pid){
  return entries(`/proc/${pid}/fd`).map(entry=>optional(()=>readlinkSync(`/proc/${pid}/fd/${entry.name}`)))
    .filter(target=>target?.startsWith("socket:["));
}

export function monitorSites(pid){
  // Validate both filesystems before starting any fixture listener.
  for(const root of roots)statfsSync(root);
  const clockTicks=Number(execFileSync("getconf",["CLK_TCK"],{encoding:"utf8"}));
  if(!(clockTicks>0))throw Error("Linux CPU clock tick rate is unavailable");
  const tracked=new Set();
  let owner,paths,previous=new Map(),cpuTicks=0,lastPss=null;
  let samples=0;
  const peaks={};
  function scan(){
    const table=processes();
    const worker=table.find(entry=>entry.pid===pid&&(!owner||owner===pid+" "+entry.start));
    if(worker&&!owner){
      owner=pid+" "+worker.start;
      paths=cgroupPaths(pid);
    }
    const parents=new Map();
    for(const entry of table){
      if(!parents.has(entry.ppid))parents.set(entry.ppid,[]);
      parents.get(entry.ppid).push(entry);
    }
    const tree=[];
    const seen=new Set();
    const known=table.filter(entry=>entry===worker||tracked.has(id(entry)));
    const groups=new Set(known.filter(entry=>entry.group===pid||tracked.has(id(entry))&&entry.group===entry.pid)
      .map(entry=>entry.group));
    const queue=[...known,...table.filter(entry=>groups.has(entry.group))];
    for(const entry of queue){
      if(seen.has(id(entry)))continue;
      seen.add(id(entry));
      tree.push(entry);
      queue.push(...(parents.get(entry.pid)??[]));
    }
    tracked.clear();
    for(const entry of tree)tracked.add(id(entry));
    return {tree,worker};
  }

  function ownedDirectories(){
    if(!owner)return [];
    return roots.flatMap(root=>entries(root).filter(entry=>entry.isDirectory()&&
      /^isoc-(?:playwright|relay|files)-[A-Za-z0-9]{6}$/u.test(entry.name))
      .map(entry=>join(root,entry.name)).filter(path=>read(join(path,".isoc-owner"))?.trim()===owner));
  }

  function sample({detail=false}={}){
    const {tree}=scan();
    const directories=ownedDirectories();
    const current=new Map();
    let rssBytes=0,pssBytes=0,pssProcesses=0,browserProcesses=0,browserRoots=0;
    for(const entry of tree){
      const base="/proc/"+entry.pid;
      const chromium=/^(?:chrome|chromium)/u.test(entry.name);
      const cmdline=chromium?read(base+"/cmdline"):null;
      if(chromium){browserProcesses++;if(cmdline?.includes("--user-data-dir=")&&!cmdline.includes("--type="))browserRoots++;}
      rssBytes+=1024*Number(read(base+"/status")?.match(/^VmRSS:\s+(\d+)/mu)?.[1]??0);
      if(detail&&entry.state!=="Z"){
        const pss=read(base+"/smaps_rollup")?.match(/^Pss:\s+(\d+)/mu)?.[1];
        if(pss!==undefined){pssBytes+=1024*Number(pss);pssProcesses++;}
      }
      current.set(id(entry),entry.ticks);
      if(samples)cpuTicks+=Math.max(0,entry.ticks-(previous.get(id(entry))??0));
    }
    previous=current;
    if(detail)lastPss=pssProcesses?pssBytes:null;
    const shm=filesystem(shmRoot);
    const spoolFs=spoolRoot===shmRoot?shm:filesystem(spoolRoot);
    const spoolBytes=directories.filter(path=>path.startsWith(join(spoolRoot,"isoc-files-"))).reduce((sum,path)=>sum+directoryBytes(path),0);
    const mem=read("/proc/meminfo")?.match(/^MemAvailable:\s+(\d+)/mu)?.[1];
    const hostAvailableBytes=mem===undefined?null:1024*Number(mem);
    const cgroups=(paths??[]).flatMap(path=>{
      const currentBytes=numericFile(join(path,"memory.current"));
      if(currentBytes===null)return [];
      const limit=numericFile(join(path,"memory.max"));
      const pidsCurrent=numericFile(join(path,"pids.current"));
      const pidsMax=numericFile(join(path,"pids.max"));
      const events=read(join(path,"memory.events"));
      return [{path,currentBytes,availableBytes:limit===null?null:limit-currentBytes,
        availableTasks:pidsMax===null||pidsCurrent===null?null:pidsMax-pidsCurrent,
        oomKills:events?Number(events.match(/^oom_kill (\d+)$/mu)?.[1]??0):null}];
    });
    const cgroupMemoryBytes=cgroups[0]?.currentBytes??null;
    const values={rssBytes,cgroupMemoryBytes,browserProcesses,browserRoots,shmUsedBytes:shm.usedBytes,spoolBytes};
    if(detail)values.pssBytes=lastPss;
    for(const [key,value] of Object.entries(values))
      if(value!==null)peaks[key]=Math.max(peaks[key]??0,value);
    samples++;
    return {...values,...(detail?{pssProcesses,pssEligibleProcesses:tree.filter(entry=>entry.state!=="Z").length}:{}),
      hostAvailableBytes,cgroups,shm,spoolFs};
  }

  function resourceFailure(sample){
    if(sample.hostAvailableBytes!==null&&sample.hostAvailableBytes<2048*MiB)return "host available RAM below 2 GiB";
    for(const group of sample.cgroups){
      if(group.availableBytes!==null&&group.availableBytes<1024*MiB)return "cgroup RAM headroom below 1 GiB at "+group.path;
      if(group.availableTasks!==null&&group.availableTasks<64)return "cgroup task headroom below 64 at "+group.path;
    }
    if(sample.shm.availableBytes<512*MiB||sample.shm.freeInodes===0)return "/dev/shm headroom below 512 MiB or no free inodes";
    if(sample.spoolFs.availableBytes<256*MiB||sample.spoolFs.freeInodes===0)return "spool filesystem headroom below 256 MiB or no free inodes";
    return null;
  }

  function residue(allowedSockets=[]){
    const {tree,worker}=scan();
    const allowed=new Set(allowedSockets);
    return {processes:tree.filter(entry=>entry!==worker).map(({pid,name,state})=>({pid,name,state})),
      directories:ownedDirectories(),
      sockets:[...new Set(tree.flatMap(entry=>socketInodes(entry.pid)))].filter(inode=>!allowed.has(inode))};
  }

  function kill(){
    const {tree}=scan();
    const killPid=target=>{
      try{process.kill(target,"SIGKILL");}
      catch(error){if(error.code!=="ESRCH")throw error;}
    };
    if(tree.some(entry=>entry.group===pid))killPid(-pid);
    // Playwright may put Chromium in separate process groups.
    for(const entry of tree.filter(entry=>entry.group!==pid&&entry.state!=="Z")){
      const current=read(`/proc/${entry.pid}/stat`);
      if(current?.slice(current.lastIndexOf(")")+2).split(" ")[19]===entry.start)killPid(entry.pid);
    }
  }

  return {sample,resourceFailure,residue,kill,summary:()=>({samples,cpuSeconds:cpuTicks/clockTicks,peaks})};
}
