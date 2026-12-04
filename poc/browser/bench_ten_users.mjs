import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {readFileSync,readdirSync} from "node:fs";
import {parseArgs} from "node:util";
import {setTimeout as delay} from "node:timers/promises";
import {latencyStats} from "./bench_stats.mjs";

const intervalMs=250;
const cleanupWaitMs=5000;
const memoryRoot="/dev/shm";
const evidence="synthetic-fixture";

function options(){
  const {values}=parseArgs({options:{
    users:{type:"string",default:"10"},
    rounds:{type:"string",default:"5"},
    mode:{type:"string",default:"same"},
    resolution:{type:"string",default:"fhd"},
    json:{type:"boolean"},
    help:{type:"boolean"}
  }});
  if(values.help)return values;
  for(const name of ["users","rounds"]){
    const value=Number(values[name]);
    if(!/^[1-9]\d*$/u.test(values[name])||!Number.isSafeInteger(value))
      throw Error("--"+name+" must be a positive integer");
    values[name]=value;
  }
  if(!["same","mixed"].includes(values.mode))throw Error("--mode must be same or mixed");
  if(!["fhd","qhd","uhd"].includes(values.resolution))throw Error("--resolution must be fhd, qhd or uhd");
  return values;
}

function readIfPresent(path){
  try{return readFileSync(path,"utf8");}
  catch(error){
    if(["ENOENT","ESRCH","EACCES","EPERM"].includes(error.code))return null;
    throw error;
  }
}

function processTable(){
  const processes=new Map();
  for(const entry of readdirSync("/proc")){
    if(!/^\d+$/u.test(entry))continue;
    const stat=readIfPresent("/proc/"+entry+"/stat");
    if(!stat)continue;
    // The command name can contain spaces and parentheses.
    const end=stat.lastIndexOf(")");
    const fields=stat.slice(end+2).split(" ");
    const pid=Number(entry);
    processes.set(pid,{pid,ppid:Number(fields[1]),start:fields[19],
      name:stat.slice(stat.indexOf("(")+1,end),
      ticks:Number(fields[11])+Number(fields[12])});
  }
  return processes;
}

function createResourceMonitor(){
  const clockTicks=Number(execFileSync("getconf",["CLK_TCK"],{encoding:"utf8"}));
  const pageBytes=Number(execFileSync("getconf",["PAGESIZE"],{encoding:"utf8"}));
  assert.ok(clockTicks>0&&pageBytes>0,"Linux CPU tick and memory page sizes are required");
  const tracked=new Set();
  const identity=({pid,start})=>pid+":"+start;

  function scan(){
    const processes=processTable();
    const children=new Map();
    for(const entry of processes.values()){
      if(!children.has(entry.ppid))children.set(entry.ppid,[]);
      children.get(entry.ppid).push(entry);
    }
    const descendants=new Set([process.pid]);
    const queue=[process.pid];
    for(const pid of queue){
      for(const child of children.get(pid)??[]){
        if(descendants.has(child.pid))continue;
        descendants.add(child.pid);
        queue.push(child.pid);
      }
    }
    const chromium=[];
    const alive=new Set();
    for(const entry of processes.values()){
      if(!/^(?:chrome|chromium)/u.test(entry.name))continue;
      const key=identity(entry);
      if(descendants.has(entry.pid)||tracked.has(key)){
        chromium.push(entry);
        alive.add(key);
      }
    }
    // Keep already seen Chromium workers visible after reparenting.
    tracked.clear();
    for(const key of alive)tracked.add(key);
    return {self:processes.get(process.pid),chromium};
  }

  function sample(){
    const {self,chromium}=scan();
    const ticks=new Map();
    let rssBytes=0;
    for(const entry of [self,...chromium]){
      const rss=readIfPresent("/proc/"+entry.pid+"/statm");
      if(rss)rssBytes+=Number(rss.split(/\s+/u)[1])*pageBytes;
      ticks.set(identity(entry),entry.ticks);
    }
    return {ticks,rssBytes};
  }

  async function measure(work){
    const baseline=sample();
    let previous=baseline.ticks;
    let samples=1,cpuTicks=0,peakRssBytes=baseline.rssBytes,totalRssBytes=baseline.rssBytes;
    let sampleError;
    function collect(){
      const current=sample();
      for(const [id,ticks] of current.ticks)cpuTicks+=Math.max(0,ticks-(previous.get(id)??0));
      previous=current.ticks;
      samples++;
      peakRssBytes=Math.max(peakRssBytes,current.rssBytes);
      totalRssBytes+=current.rssBytes;
    }
    const timer=setInterval(()=>{
      try{collect();}catch(error){sampleError??=error;}
    },intervalMs);
    try{await work();}
    finally{clearInterval(timer);}
    if(sampleError)throw sampleError;
    collect();
    return {samples,cpuSeconds:cpuTicks/clockTicks,peakRssBytes,meanRssBytes:totalRssBytes/samples};
  }
  return {measure,scan};
}

function ownedDirectories(owner){
  return readdirSync(memoryRoot).filter(name=>{
    if(!/^isoc-(?:playwright|relay)-[A-Za-z0-9]{6}$/u.test(name))return false;
    return readIfPresent(memoryRoot+"/"+name+"/.isoc-owner")?.trim()===owner;
  });
}

async function verifyCleanup(monitor){
  const start=monitor.scan().self.start;
  const owner=process.pid+" "+start;
  const deadline=performance.now()+cleanupWaitMs;
  for(;;){
    const directories=ownedDirectories(owner);
    const profileDirectories=directories.filter(name=>name.startsWith("isoc-playwright-")).length;
    const relayDirectories=directories.length-profileDirectories;
    const chromiumProcesses=monitor.scan().chromium.length;
    const ok=directories.length===0&&chromiumProcesses===0;
    if(ok||performance.now()>=deadline)return {ok,profileDirectories,relayDirectories,chromiumProcesses};
    await delay(intervalMs);
  }
}

function requireOk(result){
  assert.equal(result.status,"OK");
  return result.data;
}

async function run({users,rounds,mode,resolution}){
  const [{startApp},{openPlaywrightBinding}]=await Promise.all([
    import("./generic_fixture_app.mjs"),import("./playwright_binding.mjs")
  ]);
  const monitor=createResourceMonitor();
  const apps=[],bindings=[],captures=[],errors=[];
  const samples=Object.fromEntries(["ready","reset","observe","act","capture","navigate"]
    .map(name=>[name,{successes:[],errors:0}]));
  const phases={};
  let cleanup;
  const target=path=>({surface:"page",path});

  async function timed(operation,user,round,work){
    const started=performance.now();
    const result=samples[operation];
    try{
      const value=await work();
      result.successes.push(performance.now()-started);
      return value;
    }catch(error){
      result.errors++;
      errors.push({operation,user,round,message:error.message});
    }
  }

  try{
    phases.open=await monitor.measure(async()=>{
      apps.push(await startApp("a"));
      if(mode==="mixed")apps.push(await startApp("b"));
      await Promise.all(Array.from({length:users},(_,index)=>timed("ready",index+1,null,async()=>{
        const app=apps[index%apps.length];
        let page;
        const binding=await openPlaywrightBinding({
          origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,
          policyProfile:"universal",allowRequest:()=>false,loginTtlMs:60000,
          sessionTtlMs:null,idleTtlMs:300000,
          attachHuman:async viewer=>{
            page=viewer.page;
            return {revoke:async()=>true,close:async()=>{}};
          }
        });
        const session={binding,app,user:index+1,ready:false};
        bindings.push(session);
        await page.locator("#list li").first().waitFor({timeout:15000});
        assert.equal(await binding.humanReady(),true,"fixture page is ready for hand-back");
        assert.equal(await binding.returnControl(),true,"fixture hand-back succeeded");
        session.ready=true;
      })));
    });

    phases.rounds=await monitor.measure(async()=>{
      for(let round=1;round<=rounds;round++){
        await Promise.all(bindings.filter(session=>session.ready).map(async({binding,app,user})=>{
          const {ui}=binding;
          if(round>1)await timed("reset",user,round,async()=>requireOk(await ui.navigate(target(app.cfg.start))));
          const observed=await timed("observe",user,round,async()=>requireOk(await ui.observe({view:"compact"})));
          await timed("act",user,round,async()=>{
            const control=observed?.items.find(item=>item.role==="button"&&item.name===app.labels.refresh);
            assert.ok(control?.ref,"compact observation did not expose the fixture refresh button");
            requireOk(await ui.act_ref({kind:"click",revision:observed.revision,ref:control.ref}));
          });
          await timed("capture",user,round,async()=>{
            const capture=requireOk(await ui.capture({kind:"viewport",resolution}));
            const {bytes}=requireOk(await binding.readArtifact(capture.id));
            const sha256=createHash("sha256").update(bytes).digest("hex");
            assert.equal(bytes.length,capture.bytes,"original capture byte length");
            assert.equal(sha256,capture.sha256,"original capture SHA-256");
            captures.push({user,round,bytes:bytes.length,sha256});
          });
          await timed("navigate",user,round,async()=>requireOk(await ui.navigate(target(app.cfg.reports))));
        }));
      }
    });
  }catch(error){
    errors.push({operation:phases.open?"rounds":"open",message:error.message});
  }

  async function closeAll(resources,close,operation){
    const outcomes=await Promise.allSettled(resources.map(close));
    const failures=outcomes.filter(outcome=>outcome.status==="rejected");
    for(const failure of failures)errors.push({operation,message:failure.reason.message});
    return failures.length;
  }
  phases.close=await monitor.measure(async()=>{
    const bindingCloseErrors=await closeAll(bindings,async({binding})=>binding.dispose(),"bindingClose");
    const fixtureCloseErrors=await closeAll(apps,async app=>app.close(),"fixtureClose");
    const remaining=await verifyCleanup(monitor);
    cleanup={...remaining,bindingCloseErrors,fixtureCloseErrors,
      ok:remaining.ok&&bindingCloseErrors===0&&fixtureCloseErrors===0};
  });

  const latencyMs=Object.fromEntries(Object.entries(samples).map(([operation,{successes,errors}])=>{
    const stats=latencyStats(successes);
    return [operation,{...stats,count:stats.count+errors,errors}];
  }));
  captures.sort((a,b)=>a.round-b.round||a.user-b.user);
  return {evidence,users,rounds,mode,resolution,latencyMs,phases,cleanup,captures,errors};
}

async function main(){
  const args=options();
  if(args.help){
    console.log("Usage: npm run bench:ten-users -- [--users N] [--rounds R] [--mode same|mixed] [--resolution fhd|qhd|uhd] [--json]");
    return;
  }
  console.log("evidence: "+evidence+" (synthetic fixture only; no real DP was measured)");
  const report=await run(args);
  console.log("Latency in ms. Counts include errors; percentiles use successful attempts. Capture includes original-byte readback and verification.");
  console.table(report.latencyMs);
  console.log("RSS is summed across sampled processes. CPU seconds are sampled estimates; short-lived processes may be missed.");
  console.table(report.phases);
  console.log("Cleanup",report.cleanup);
  if(report.errors.length)console.table(report.errors);
  if(args.json)console.log(JSON.stringify(report));
  else if(report.captures.length)console.table(report.captures);
  if(!report.cleanup.ok||report.errors.length)process.exitCode=1;
}

try{await main();}
catch(error){
  console.error(error.message);
  process.exitCode=1;
}
