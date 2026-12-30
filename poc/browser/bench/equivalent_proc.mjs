import {opendirSync,readFileSync} from "node:fs";
import {sampleProcessTree} from "../../mcp/runtime_metrics.mjs";

// Capture the stat records through the sampler's injectable reader. Reuse
// exactly the same reads for CPU identities and the published resource totals.
export function processSample(ticksPerSecond){
  const at=performance.now();
  const boot_ticks=Math.floor(Number(readFileSync("/proc/uptime","utf8").split(" ")[0])*ticksPerSecond);
  const records=new Map(),children=new Map();
  const values=sampleProcessTree((path,directory)=>{
    if(directory)return (function* (){
      const dir=opendirSync(path);
      try{
        for(let entry;(entry=dir.readSync())!==null;)yield entry.name;
      }finally{dir.closeSync();}
    })();
    const raw=readFileSync(path,"utf8");
    const match=/^\/proc\/(\d+)\/stat$/u.exec(path);
    if(match){
      const pid=Number(match[1]);
      const fields=raw.slice(raw.lastIndexOf(")") + 2).trim().split(/\s+/u);
      const parent=Number(fields[1]),ticks=Number(fields[11])+Number(fields[12]),start=Number(fields[19]);
      if([parent,ticks,start].every(Number.isSafeInteger)){
        records.set(pid,{ticks,start});
        if(!children.has(parent))children.set(parent,[]);
        children.get(parent).push(pid);
      }
    }
    return raw;
  },process.pid,{maxScanMs:5000});
  const processes=new Map(),pending=[process.pid];
  for(const pid of pending){
    const entry=records.get(pid);
    if(!entry||processes.has(pid+":"+entry.start))continue;
    processes.set(pid+":"+entry.start,entry);
    pending.push(...(children.get(pid)??[]));
  }
  return {at,boot_ticks,values,processes};
}
