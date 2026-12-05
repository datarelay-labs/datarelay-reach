import {fork} from "node:child_process";
import {createHash} from "node:crypto";
import {setMaxListeners} from "node:events";
import {fileURLToPath} from "node:url";
import {parseArgs} from "node:util";
import {setTimeout as delay} from "node:timers/promises";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {monitorSites} from "./bench_site_resources.mjs";
import {latencyStats} from "./bench_stats.mjs";

const operationMs=45000;
const cleanupMs=20000;
const launchWidth=4;
const pollMs=500;
const evidence="synthetic-fixture";
const allocation="createBrowserWorkspace.requestSite/beginSite/verify/closeSite + openPlaywrightBinding";
const operations=["admit","close","reset","observe","act","capture","navigate","download","upload","downloadReadback","tabChurn"];
const digest=bytes=>createHash("sha256").update(bytes).digest("hex");
const target=path=>({surface:"page",path});
const transferSize=2*1024*1024;
const transferHash=digest(Buffer.alloc(transferSize,0xc7));

function failure(code,message){
  return Object.assign(Error(message),{code});
}

function errorRecord(error){
  const message=error?.message??String(error);
  const type=error?.code??(error?.name==="TimeoutError"?"PLAYWRIGHT_TIMEOUT":
    error?.name==="AssertionError"?"ASSERTION_FAILED":
    /(?:ENOSPC|ENOMEM|EAGAIN|EMFILE|No space left|Cannot allocate memory|Resource temporarily unavailable)/iu.test(message)?
      "RESOURCE_EXHAUSTED":"UNEXPECTED_ERROR");
  return {type,message:message.split("\n")[0]};
}

function check(condition,type,message){
  if(!condition)throw failure(type,message);
}

function ok(result){
  check(result?.status==="OK",result?.status??"INVALID_RESULT","Operation returned "+result?.status);
  return result.data;
}

function options(){
  const {values}=parseArgs({options:{
    users:{type:"string",default:"10"},sites:{type:"string",default:"1"},
    tabs:{type:"string",default:"3"},rounds:{type:"string",default:"5"},
    mode:{type:"string",default:"same"},help:{type:"boolean"}
  }});
  if(values.help)return values;
  for(const key of ["users","sites","tabs","rounds"]){
    const value=Number(values[key]);
    check(/^[1-9]\d*$/u.test(values[key])&&Number.isSafeInteger(value),"INVALID_OPTIONS","--"+key+" must be a positive integer");
    values[key]=value;
  }
  check(values.sites<=3,"INVALID_OPTIONS","--sites must be 1, 2 or 3");
  check(["same","mixed"].includes(values.mode),"INVALID_OPTIONS","--mode must be same or mixed");
  check(Number.isSafeInteger(values.users*values.sites),"INVALID_OPTIONS","Requested site count is too large");
  delete values.help;
  return values;
}

async function bounded(work,ms,signal){
  let timer,abort;
  try{
    signal?.throwIfAborted();
    const deadline=new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(failure("OPERATION_TIMEOUT","Deadline exceeded after "+ms+" ms")),ms);
      abort=()=>reject(signal.reason);
      signal?.addEventListener("abort",abort,{once:true});
    });
    return await Promise.race([Promise.resolve().then(work),deadline]);
  }finally{
    clearTimeout(timer);
    if(abort)signal?.removeEventListener("abort",abort);
  }
}

function reference(observation,role,name){
  const item=observation.items.find(item=>item.role===role&&item.name===name);
  check(item?.ref,"NOT_OBSERVED","Missing fixture control "+name);
  return {ref:item.ref,revision:observation.revision};
}

function assertClean(residue){
  check(!residue.processes.length&&!residue.directories.length&&!residue.sockets.length,
    "CLEANUP_RESIDUE","Remaining processes, directories or sockets after cleanup grace period");
}

async function work(config,signal,request){
  const apps=[],users=[],errors=[],roundCleanup=[],memory=[];
  const times=new Map(operations.map(name=>[name,[]]));
  const attempted=new Map();
  const siteBudget=config.users*config.sites;
  let reserved=0,peakReserved=0,round=null,fixtureBaseline=false;
  function record(operation,error,site){
    errors.push({operation,round,...(site?{user:site.user.number,slot:site.slot+1}:{}),...errorRecord(error)});
  }
  async function timed(operation,site,fn,{closing=false}={}){
    const start=performance.now();
    attempted.set(operation,(attempted.get(operation)??0)+1);
    try{
      const value=await bounded(fn,closing?cleanupMs:operationMs,closing?undefined:signal);
      times.get(operation).push(performance.now()-start);
      return value;
    }catch(error){
      record(operation,error,site);
      throw error;
    }
  }
  async function parallel(items,fn){
    const results=await Promise.allSettled(items.map(fn));
    const failed=results.find(result=>result.status==="rejected");
    if(failed)throw failed.reason;
    return results.map(result=>result.value);
  }
  const openTab=async(site)=>{
    const page=await site.page.context().newPage();
    await page.goto(site.app.origin+site.app.cfg.reports,{waitUntil:"domcontentloaded",timeout:15000});
    await page.getByRole("heading",{name:/ page$/u}).waitFor({timeout:15000});
    check(site.tabs.app().some(entry=>entry.page===page),"NOT_OBSERVED","New tab absent from native registry");
    return page;
  };

  async function admit(site){
    return timed("admit",site,async()=>{
      const {workspace,owner,member}=site.user;
      const intent=workspace.requestSite();
      check(intent.status==="OK",intent.status,"Workspace refused site reservation");
      site.id=intent.site_id;
      const app=site.app;
      const profile={origin:app.origin,pin:app.pin,connectAddress:new URL(app.origin).hostname};
      const admission=workspace.beginSite({connection:owner,member,
        request:new URL(intent.url).searchParams.get("request"),profile,
        prepare:({profile,signal:siteSignal,onEnded})=>openBinding({
          ...profile,generic:true,policyProfile:"universal",allowRequest:()=>false,
          loginTtlMs:60000,sessionTtlMs:null,idleTtlMs:300000,
          signal:AbortSignal.any([siteSignal,signal]),onClosed:onEnded,
          attachHuman:async({page,tabs})=>{
            site.page=page;
            site.tabs=tabs;
            return {revoke:async()=>true,close:async()=>{}};
          }
        })
      });
      check(admission,"AUTH_REQUIRED","Workspace refused trusted fixture ticket");
      site.binding=await admission.binding;
      const {page}=site;
      // A fresh same-origin binding must start signed out, even if a sibling already signed in.
      await page.getByRole("heading",{name:"Sign in",exact:true}).waitFor({timeout:15000});
      const answer=page.locator('input[name="answer"]');
      const next=page.getByRole("button",{name:"Continue"});
      await answer.fill("fixture-password",{timeout:15000});
      await next.click({timeout:15000});
      await page.getByRole("heading",{name:"Verification code",exact:true}).waitFor({timeout:15000});
      await answer.fill("314159",{timeout:15000});
      await next.click({timeout:15000});
      await page.waitForURL(app.origin+app.cfg.start,{timeout:15000});
      await page.locator("#list li").first().waitFor({timeout:15000});
      check(await admission.verify(()=>site.binding.returnControl(page)),"AUTH_REQUIRED","Fixture hand-back failed");
      site.extraTabs=[];
      for(let index=1;index<config.tabs;index++)site.extraTabs.push(await openTab(site));
      const pageId=site.tabs.app().find(entry=>entry.page===page)?.id;
      const route=workspace.resolve(site.id,pageId,true);
      check(route?.ui&&workspace.live(route),"NOT_OBSERVED","Workspace could not route the main tab");
      site.ui=route.ui;
      check(workspace.list().find(entry=>entry.site_id===site.id)?.page_ids.length===config.tabs,
        "NOT_OBSERVED","Workspace tab count does not match requested load");
    });
  }

  async function exercise(site){
    const {ui,app,binding}=site;
    await timed("reset",site,async()=>ok(await ui.navigate(target(app.cfg.start))));
    const observed=await timed("observe",site,async()=>ok(await ui.observe({view:"compact"})));
    await timed("act",site,async()=>ok(await ui.act_ref({kind:"click",...reference(observed,"button",app.labels.refresh)})));
    await timed("capture",site,async()=>{
      const capture=ok(await ui.capture({kind:"viewport",resolution:"fhd"}));
      const {bytes}=ok(await binding.readArtifact(capture.id));
      check(bytes.length===capture.bytes&&digest(bytes)===capture.sha256,"INTEGRITY_MISMATCH","Original PNG length or hash mismatch");
    });
    await timed("navigate",site,async()=>ok(await ui.navigate(target(app.cfg.reports))));
  }

  async function download(site){
    await timed("download",site,async()=>{
      const path=site.app.cfg.base+"/transfer/medium";
      const item=ok(await site.ui.navigate(target(path))).downloads?.[0];
      check(item?.bytes===transferSize&&item.sha256===transferHash,"INTEGRITY_MISMATCH","Medium fixture download metadata mismatch");
      site.file=item;
    });
  }

  async function upload(site){
    const {ui,app,page,file}=site;
    await timed("upload",site,async()=>{
      const path=app.cfg.base+"/transfer";
      ok(await ui.navigate(target(path)));
      const view=ok(await ui.observe({view:"interactive"}));
      const [response]=await Promise.all([
        page.waitForResponse(app.origin+path+"/echo",{timeout:15000}),
        ui.act_ref({kind:"upload",...reference(view,"file","Visible file"),file_ids:[file.id]}).then(ok)
      ]);
      const echoed=response.ok()?(await response.json())[0]:null;
      check(echoed?.sha256===file.sha256&&echoed.bytes===file.bytes,
        "INTEGRITY_MISMATCH","Upload echo length or hash mismatch");
    });
    await timed("downloadReadback",site,async()=>{
      const hash=createHash("sha256");
      for(let offset=0;offset<file.bytes;){
        const part=ok(await site.binding.readArtifact(file.id,{offset}));
        check(part.range_start===offset&&part.bytes.length>0&&part.bytes.length<=file.bytes-offset,
          "INTEGRITY_MISMATCH","Download range mismatch");
        hash.update(part.bytes);
        offset+=part.bytes.length;
      }
      check(hash.digest("hex")===file.sha256,"INTEGRITY_MISMATCH","Download readback hash mismatch");
    });
  }

  async function churn(site){
    await timed("tabChurn",site,async()=>{
      const {workspace}=site.user;
      const retiring=site.extraTabs.pop()??await openTab(site);
      const retiredId=site.tabs.app().find(entry=>entry.page===retiring)?.id;
      await retiring.close();
      check(retiredId&&!workspace.resolve(site.id,retiredId,true),"STALE_PAGE","Closed tab still routes");
      if(config.tabs>1){
        const replacement=await openTab(site);
        site.extraTabs.push(replacement);
        const replacementId=site.tabs.app().find(entry=>entry.page===replacement)?.id;
        const route=workspace.resolve(site.id,replacementId,true);
        check(route?.ui&&workspace.live(route),"NOT_OBSERVED","Replacement tab could not be selected");
        ok(await route.ui.observe({view:"compact"}));
      }
      check(workspace.list().find(entry=>entry.site_id===site.id)?.page_ids.length===config.tabs,
        "NOT_OBSERVED","Tab churn did not restore the requested tab count");
    });
  }

  async function drain(sites){
    await parallel(sites.filter(site=>site.id),site=>timed("close",site,async()=>{
      check(await site.user.workspace.closeSite(site.id),"NATIVE_CLEANUP_INCOMPLETE","Workspace could not close site");
      check(!site.user.workspace.resolve(site.id,undefined,false),"STALE_SITE","Closed site still routes");
      site.id=null;
    },{closing:true}));
    check(reserved===0,"CAPACITY_RESIDUE","Workspace reservations remain after close");
  }

  let openBinding,sites=[];
  async function admitAll(cycle){
    sites=[];
    const cohorts=[];
    let before=(await request("sample")).sample;
    for(let slot=0;slot<config.sites;slot++){
      const cohort=users.map((user,index)=>({user,slot,app:apps[(index+slot)%apps.length]}));
      sites.push(...cohort);
      for(let index=0;index<cohort.length;index+=launchWidth){
        await request("guard");
        await parallel(cohort.slice(index,index+launchWidth),admit);
      }
      const after=(await request("sample")).sample;
      const delta={};
      for(const key of ["rssBytes","pssBytes","cgroupMemoryBytes"]){
        const completePss=key!=="pssBytes"||
          before.pssProcesses===before.pssEligibleProcesses&&after.pssProcesses===after.pssEligibleProcesses;
        delta[key]=completePss&&before[key]!==null&&after[key]!==null?(after[key]-before[key])/cohort.length:null;
      }
      cohorts.push({sitesPerUser:slot+1,addedSites:cohort.length,before,after,deltaBytesPerSite:delta});
      before=after;
    }
    memory.push({cycle,cohorts});
  }

  try{
    const [{startApp},bindingModule]=await Promise.all([import("./generic_fixture_app.mjs"),import("./playwright_binding.mjs")]);
    openBinding=bindingModule.openPlaywrightBinding;
    apps.push(await bounded(()=>startApp("a",undefined,{signIn:true}),operationMs,signal));
    if(config.mode==="mixed")apps.push(await bounded(()=>startApp("b",undefined,{signIn:true,host:"127.0.0.2"}),operationMs,signal));
    await request("baseline");
    fixtureBaseline=true;
    for(let index=0;index<config.users;index++){
      const owner="fixture-connection-"+index,member="fixture-member-"+index;
      const workspace=createBrowserWorkspace({owner,member,resource:"https://benchmark.invalid",capacity:3,
        reserve:()=>{
          if(reserved>=siteBudget)return false;
          peakReserved=Math.max(peakReserved,++reserved);
          return true;
        },release:()=>{reserved--;}});
      users.push({owner,member,workspace,number:index+1});
    }
    await admitAll(0);
    for(round=1;round<=config.rounds;round++){
      await parallel(sites,exercise);
      await parallel(sites,download);
      await request("sample"); // all downloaded files are still resident
      await parallel(sites,upload);
      await parallel(sites,churn);
      await drain(sites);
      const {residue}=await request("roundCleanup");
      roundCleanup.push({round,...residue});
      assertClean(residue);
      await admitAll(round);
    }
  }catch(error){
    if(!errors.some(entry=>entry.round===round&&entry.type===errorRecord(error).type))record("run",error);
  }finally{
    try{await drain(sites);}catch(error){
      if(!errors.some(entry=>entry.operation==="close"&&entry.round===round))record("drain",error);
    }
    try{
      await bounded(()=>parallel(users,async user=>{
        check(await user.workspace.close(),"NATIVE_CLEANUP_INCOMPLETE","Workspace shutdown failed");
      }),cleanupMs);
    }catch(error){record("workspaceCleanup",error);}
    try{await bounded(()=>parallel(apps,app=>app.close()),cleanupMs);}
    catch(error){record("fixtureCleanup",error);}
  }
  const latencyMs=Object.fromEntries([...times].map(([operation,values])=>{
    const count=attempted.get(operation)??0;
    return [operation,{...latencyStats(values),count,successes:values.length,errors:count-values.length}];
  }));
  return {allocation,siteBudget,peakReserved,fixtureBaseline,latencyMs,memory,roundCleanup,errors};
}

async function worker(){
  const controller=new AbortController();
  setMaxListeners(0,controller.signal);
  let pending=null;
  const request=kind=>new Promise((resolve,reject)=>{
    pending={resolve,reject};
    process.send({kind});
  });
  let start;
  const configPromise=new Promise(resolve=>{start=resolve;});
  process.on("message",message=>{
    if(message.kind==="start")start(message.config);
    if(message.kind==="abort"){
      const error=failure(message.error.type,message.error.message);
      controller.abort(error);
      pending?.reject(error);
    }
    if(message.kind==="reply"){
      pending?.resolve(message);
      pending=null;
    }
  });
  process.send({kind:"ready"});
  const config=await configPromise;
  const heartbeat=setInterval(()=>process.send({kind:"heartbeat"}),1000);
  heartbeat.unref();
  const report=await work(config,controller.signal,request);
  try{
    report.finalCleanup=(await request("finalCleanup")).residue;
    assertClean(report.finalCleanup);
  }catch(error){report.errors.push({operation:"finalCleanup",...errorRecord(error)});}
  clearInterval(heartbeat);
  await new Promise(resolve=>process.send({kind:"report",report},resolve));
  process.disconnect();
}

async function supervise(config){
  const started=performance.now();
  const child=fork(fileURLToPath(import.meta.url),[],{detached:true,stdio:["ignore","ignore","inherit","ipc"]});
  let report,monitor,stop,hardTimer,terminal,initial,declaredRunning=false;
  let lastHeartbeat=started;
  let bootSockets=[],fixtureSockets=[];
  const errors=[];
  const send=message=>{
    if(child.connected)child.send(message,error=>{
      if(error&&child.exitCode===null&&child.signalCode===null)abort(error);
    });
  };
  function abort(error){
    if(stop)return;
    stop=errorRecord(error);
    errors.push({operation:"supervisor",...stop});
    if(declaredRunning)send({kind:"abort",error:stop});
    hardTimer=setTimeout(()=>{
      try{monitor?.kill();}
      catch(error){errors.push({operation:"forceCleanup",...errorRecord(error)});}
      child.kill("SIGKILL");
    },declaredRunning?cleanupMs+5000:0);
  }
  function sample(detail=false){
    const snapshot=monitor.sample({detail});
    initial??=snapshot;
    const reason=monitor.resourceFailure(snapshot);
    const oom=snapshot.cgroups.some(group=>{
      const baseline=initial.cgroups.find(entry=>entry.path===group.path);
      return baseline?.oomKills!=null&&group.oomKills>baseline.oomKills;
    });
    if(reason||oom)abort(failure("RESOURCE_EXHAUSTED",reason??"A monitored cgroup recorded an OOM kill"));
    return snapshot;
  }
  async function waitForCleanup(allowedSockets){
    const deadline=performance.now()+5000;
    for(;;){
      const residue=monitor.residue(allowedSockets);
      if(!residue.processes.length&&!residue.directories.length&&!residue.sockets.length||performance.now()>=deadline)return residue;
      await delay(pollMs);
    }
  }

  const runDeadline=Math.min(2147483647,90000+(config.rounds+1)*(
    Math.ceil(config.users/launchWidth)*config.sites*operationMs+operations.length*operationMs));
  const deadline=setTimeout(()=>abort(failure("RUN_TIMEOUT","Benchmark worker exceeded the overall deadline")),runDeadline);
  const interrupt=()=>abort(failure("INTERRUPTED","Supervisor received a termination signal"));
  process.on("SIGTERM",interrupt);
  process.on("SIGINT",interrupt);
  const timer=setInterval(()=>{
    try{
      if(performance.now()-lastHeartbeat>15000)abort(failure("WORKER_UNRESPONSIVE","Benchmark worker stopped responding"));
      if(declaredRunning)sample();
    }catch(error){abort(error);}
  },pollMs);
  const exited=new Promise(resolve=>{
    child.once("exit",(code,signal)=>resolve({code,signal}));
    child.once("error",error=>{abort(error);resolve({code:null,signal:null});});
  });

  child.on("message",async message=>{
    try{
      lastHeartbeat=performance.now();
      if(message.kind==="ready"){
        if(stop)return;
        monitor=monitorSites(child.pid);
        sample();
        bootSockets=monitor.residue().sockets;
        if(stop)return;
        declaredRunning=true;
        send({kind:"start",config});
      }
      if(message.kind==="guard"){
        sample();
        send({kind:"reply"});
      }
      if(message.kind==="baseline"){
        fixtureSockets=monitor.residue().sockets;
        send({kind:"reply"});
      }
      if(message.kind==="sample")send({kind:"reply",sample:sample(true)});
      if(message.kind==="roundCleanup")send({kind:"reply",residue:await waitForCleanup(fixtureSockets)});
      if(message.kind==="finalCleanup")send({kind:"reply",residue:await waitForCleanup(bootSockets)});
      if(message.kind==="report")report=message.report;
    }catch(error){abort(error);}
  });

  try{
    terminal=await exited;
    clearInterval(timer);
    if(!report||terminal.code!==0)
      errors.push({operation:"worker",type:"WORKER_EXIT",message:"Worker exited with "+(terminal.signal??terminal.code)+" before clean completion"});
    if(monitor){
      try{
        // Also inspect after exit to catch orphaned Chromium and its owned resources.
        const residue=await waitForCleanup([]);
        if(residue.processes.some(entry=>entry.state!=="Z"))monitor.kill();
        try{assertClean(residue);}
        catch(error){errors.push({operation:"postExitCleanup",...errorRecord(error)});}
        terminal.residue=residue;
      }catch(error){errors.push({operation:"postExitCleanup",...errorRecord(error)});}
    }
  }finally{
    clearTimeout(deadline);
    clearTimeout(hardTimer);
    clearInterval(timer);
    process.off("SIGTERM",interrupt);
    process.off("SIGINT",interrupt);
  }
  const failures=[...(report?.errors??[]),...errors];
  const failuresByType=Object.fromEntries([...new Set(failures.map(error=>error.type))]
    .map(type=>[type,failures.filter(error=>error.type===type).length]));
  const wallSeconds=(performance.now()-started)/1000;
  const resources=monitor?.summary()??null;
  if(resources)resources.meanCpuCores=resources.cpuSeconds/wallSeconds;
  return {evidence,config,allocation,...report,wallSeconds,initialResources:initial??null,
    resources,workerExit:terminal,errors:failures,failuresByType,ok:failures.length===0};
}

async function main(){
  if(process.send){
    await worker();
    return;
  }
  const config=options();
  if(config.help){
    console.log("Usage: npm run bench:ten-users-sites -- [--users N] [--sites 1|2|3] [--tabs N] [--mode same|mixed] [--rounds N]");
    return;
  }
  const report=await supervise(config);
  console.log(JSON.stringify(report));
  console.error(`Synthetic sites benchmark: ${config.users} users × ${config.sites} sites × ${config.tabs} tabs, ${config.mode}, ${config.rounds} rounds`);
  if(report.latencyMs)for(const [name,stats] of Object.entries(report.latencyMs)){
    const ms=value=>value===null?"—":value.toFixed(1);
    console.error(`${name}: p50/p95/p99 ${ms(stats.p50)}/${ms(stats.p95)}/${ms(stats.p99)} ms, ${stats.errors}/${stats.count} failed`);
  }
  console.error(report.ok?"Cleanup verified":report.errors.map(error=>error.type+" "+error.message).filter((value,index,all)=>all.indexOf(value)===index).join("\n"));
  if(!report.ok)process.exitCode=1;
}

try{await main();}
catch(error){
  const record=errorRecord(error);
  if(!process.send)console.log(JSON.stringify({evidence,ok:false,errors:[record],failuresByType:{[record.type]:1}}));
  console.error(record.type+" "+record.message);
  process.exitCode=1;
}
