import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {mkdtemp,writeFile,readFile,stat,chmod,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {startServiceLauncher,readRoster} from "./launcher.mjs";
import {addMember,removeMember,listMembers} from "./members_cli.mjs";
import {hashInvitation} from "../mcp/member_channel.mjs";

const config={version:1,mode:"central",runtime_metrics_interval_ms:0,resource:"https://gateway.example.invalid/mcp",redirects:["https://client.example.invalid/callback"],port:18547,maxSessions:10};
const code=letter=>letter.repeat(43);
const roster=(extra={})=>({version:1,members:[{id:"alice",codeHash:hashInvitation(code("a"))},{id:"bob",codeHash:hashInvitation(code("b"))}],
 dp:{allowCidrs:["10.0.0.0/8"],allowHosts:["*.example.invalid"],approvedPins:{}},captureSurfaces:["dashboard"],...extra});
const settle=()=>new Promise(resolve=>setImmediate(resolve));

async function workspace(content=roster(),mode=0o600,cfg=config){
 const dir=await mkdtemp(join(tmpdir(),"isoc-service-launcher-"));
 const paths={dir,configPath:join(dir,"deployment.json"),membersPath:join(dir,"members.json")};
 await writeFile(paths.configPath,JSON.stringify(cfg));
 await writeFile(paths.membersPath,typeof content==="string"?content:JSON.stringify(content),{mode});
 await chmod(paths.membersPath,mode);
 return paths;
}
function fakes(){
 const lines=[],proc=new EventEmitter(),exits=[];
 proc.exit=code=>{exits.push(code);};
 const state={opened:0,closed:0};
 return {lines,proc,exits,state,log:line=>lines.push(line),
  preflight:async()=>({prerequisites_ready:true}),
  openRuntime:async(raw,{ownerChannel,onDiagnostic,browserSettingsForMember})=>{
   state.opened++;state.raw=raw;state.channel=ownerChannel;state.onDiagnostic=onDiagnostic;state.browserSettingsForMember=browserSettingsForMember;
   return {url:"https://gateway.example.invalid/mcp",close:async()=>{state.closed++;}};
  }};
}
const refused=(promise,expected)=>assert.rejects(promise,error=>error.code===expected&&!/[a-f0-9]{64}/u.test(error.message));

test("service launcher builds the member channel from the roster and stops cleanly",async()=>{
 const paths=await workspace(),f=fakes();
 try{
  const started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
  assert.equal(f.state.opened,1);
  const channel=f.state.channel;
  assert.equal(channel.idleTtlMs,null);
  assert.equal(channel.memberIdleTtlMs,24*60*60*1000);
  assert.equal(channel.sessionTtlMs,null);
  assert.equal(typeof channel.identify,"function");
  assert.equal(typeof channel.router,"function");
  assert.equal(await channel.ownerChannelReady(),true);
  assert.deepEqual(JSON.parse(f.lines[0]),{event:"started",mode:"central",port:18547,max_sessions:10});
  f.proc.emit("SIGTERM");await settle();
  assert.equal(f.state.closed,1);assert.deepEqual(f.exits,[0]);
  assert.equal(await channel.ownerChannelReady(),true);   // runtime close owns the channel close via the controller
  started.shutdown.dispose();
  const output=f.lines.join("\n");
  assert.ok(!output.includes(hashInvitation(code("a")))&&!output.includes(code("a")));
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("central occupancy reports authorized local aggregate state and a validated checkout revision",async()=>{
 const paths=await workspace(),f=fakes(),revision="a".repeat(40);
 let state="RUNNING";
 try{
  const started=await startServiceLauncher({...paths,sourceRevision:revision,log:f.log,processHandle:f.proc,
   preflight:f.preflight,openRuntime:async(...args)=>({...await f.openRuntime(...args),
    health:()=>({state,cleanup:{native_reservations:1,pending_native_preparation:0,private:"fixture-secret",
     transport:{active_transports:1,pending_allocations:0,disposing:0,quarantined:0,open_sockets:0,private:"fixture-secret"}}})})});
  assert.equal(JSON.parse(f.lines[0]).source_revision,revision);
  f.proc.emit("SIGUSR2");
  assert.deepEqual(JSON.parse(f.lines[1]),{event:"occupancy",available:true,native_reservations:1,pending_native_preparation:0,
   active_transports:1,pending_allocations:0,disposing:0,quarantined:0,open_sockets:0});
  state="STOPPING";
  f.proc.emit("SIGUSR2");
  assert.deepEqual(JSON.parse(f.lines[2]),{event:"occupancy",available:false});
  f.proc.emit("SIGTERM");await settle();
  assert.equal(f.proc.listenerCount("SIGUSR2"),0);
  assert.doesNotMatch(f.lines.join("\n"),/fixture-secret/u);
  started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("service launcher refuses personal mode, loose permissions, malformed rosters and unready prerequisites",async()=>{
 const f=fakes();
 const run=paths=>startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
 const cases=[
  [await workspace(roster(),0o600,{...config,mode:"personal",maxSessions:1}),"SERVICE_MODE_REQUIRES_CENTRAL"],
  [await workspace(roster(),0o600,{...config,maxSessions:11}),"SERVICE_CAPACITY_EXCEEDS_TEN"],
  [await workspace(roster(),0o644),"ROSTER_FILE_NOT_PRIVATE"],
  [await workspace("{not json"),"INVALID_LAUNCHER_INPUT"],
  [await workspace({...roster(),extra:1}),"INVALID_LAUNCHER_INPUT"],
  [await workspace({...roster(),members:[]}),"INVALID_LAUNCHER_INPUT"],
  [await workspace({...roster(),members:[{id:"alice",codeHash:"short"}]}),"INVALID_LAUNCHER_INPUT"],
  [await workspace({...roster(),dp:{allowCidrs:["nope"]}}),"INVALID_LAUNCHER_INPUT"],
  [await workspace({...roster(),dp:{unknown:true}}),"INVALID_LAUNCHER_INPUT"],
  [await workspace({...roster(),captureSurfaces:["Bad Name"]}),"INVALID_LAUNCHER_INPUT"],
 ];
 try{
  for(const [paths,expected] of cases)await refused(run(paths),expected);
  const ok=await workspace();
  cases.push([ok]);
  await refused(startServiceLauncher({...ok,log:f.log,processHandle:f.proc,preflight:async()=>({prerequisites_ready:false}),openRuntime:f.openRuntime}),"PREREQUISITES_NOT_READY");
  assert.equal(f.state.opened,0);
  assert.equal(f.proc.listenerCount("SIGTERM"),0);
 }finally{for(const [paths] of cases)await rm(paths.dir,{recursive:true,force:true});}
});

test("a runtime start failure closes the member channel and reports only a code",async()=>{
 const paths=await workspace(),f=fakes();
 let channel;
 try{
  await refused(startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,
   openRuntime:async(_raw,{ownerChannel})=>{channel=ownerChannel;throw Object.assign(Error("token-abc"),{code:"TRUSTED_LOGIN_CONTROLLER_NOT_READY"});}}),"TRUSTED_LOGIN_CONTROLLER_NOT_READY");
  assert.equal(await channel.ownerChannelReady(),false);
  assert.equal(f.proc.listenerCount("SIGTERM"),0);
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("readRoster returns frozen, validated roster data",async()=>{
 const paths=await workspace();
 try{
  const value=await readRoster(paths.membersPath);
  assert.deepEqual(value.members.map(member=>member.id),["alice","bob"]);
  assert.deepEqual(value.dp.allowHosts,["*.example.invalid"]);
  assert.ok(Object.isFrozen(value));
  await assert.rejects(readRoster(join(paths.dir,"missing.json")),error=>error.code==="INVALID_LAUNCHER_INPUT");
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("roster admin issues per-member invitations whose plain code is shown once and never stored",async()=>{
 const dir=await mkdtemp(join(tmpdir(),"isoc-roster-admin-"));
 const path=join(dir,"members.json");
 try{
  const alice=await addMember(path,"alice");
  const bob=await addMember(path,"bob");
  assert.match(alice.invitation,/^[A-Za-z0-9_-]{43}$/u);
  assert.notEqual(alice.invitation,bob.invitation);
  assert.equal((await stat(path)).mode&0o777,0o600);
  const text=await readFile(path,"utf8");
  assert.ok(!text.includes(alice.invitation)&&!text.includes(bob.invitation));
  assert.ok(text.includes(hashInvitation(alice.invitation)));
  assert.deepEqual(await listMembers(path),["alice","bob"]);
  await assert.rejects(addMember(path,"alice"),/already exists/u);
  await assert.rejects(addMember(path,"bad id"),/Invalid member id/u);
  const rotated=await addMember(path,"alice",{rotate:true});
  assert.notEqual(rotated.invitation,alice.invitation);
  assert.equal((await readRoster(path)).members.find(member=>member.id==="alice").codeHash,hashInvitation(rotated.invitation));
  assert.equal(await removeMember(path,"bob"),true);
  assert.equal(await removeMember(path,"bob"),false);
  assert.deepEqual(await listMembers(path),["alice"]);
  // the file is loadable by the launcher without further edits
  await assert.doesNotReject(readRoster(path));
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("SIGHUP reloads the member roster in place; a bad file keeps the current roster",async()=>{
 const paths=await workspace(),f=fakes();
 const waitFor=async predicate=>{for(let attempt=0;attempt<100&&!predicate();attempt++)await new Promise(resolve=>setTimeout(resolve,20));assert.ok(predicate(),f.lines.join("\n"));};
 try{
  const started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
  const channel=f.state.channel;
  assert.deepEqual(channel.memberIds(),["alice","bob"]);
  assert.equal(f.proc.listenerCount("SIGHUP"),1);
  // operator removes bob and adds carol, then signals the Gateway
  assert.equal(await removeMember(paths.membersPath,"bob"),true);
  const carol=await addMember(paths.membersPath,"carol");
  f.proc.emit("SIGHUP");
  await waitFor(()=>f.lines.some(line=>line.includes("roster_reloaded")));
  assert.deepEqual(channel.memberIds(),["alice","carol"]);
  assert.deepEqual(JSON.parse(f.lines.find(line=>line.includes("roster_reloaded"))),{event:"roster_reloaded",members:2,added:1,removed:1,rotated:0,revoked:0});
  // a corrupt or loose file is refused and logged with a code only
  await writeFile(paths.membersPath,"{broken",{mode:0o600});
  f.proc.emit("SIGHUP");
  await waitFor(()=>f.lines.some(line=>line.includes('"code":"INVALID_LAUNCHER_INPUT"')));
  assert.deepEqual(channel.memberIds(),["alice","carol"]);
  await writeFile(paths.membersPath,JSON.stringify(roster()),{mode:0o600});await chmod(paths.membersPath,0o644);
  f.proc.emit("SIGHUP");
  await waitFor(()=>f.lines.some(line=>line.includes('"code":"ROSTER_FILE_NOT_PRIVATE"')));
  assert.deepEqual(channel.memberIds(),["alice","carol"]);
  const output=f.lines.join("\n");
  assert.ok(!output.includes(carol.invitation)&&!output.includes(hashInvitation(code("a"))));
  // overlapping signals do not stack reloads; shutdown removes the handler
  f.proc.emit("SIGTERM");await settle();
  assert.equal(f.proc.listenerCount("SIGHUP"),0);
  started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("SIGHUP applies browser settings to future allocations without restarting the runtime",async t=>{
 const paths=await workspace(),f=fakes();
 t.after(()=>rm(paths.dir,{recursive:true,force:true}));
 const started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
 t.after(()=>started.shutdown.dispose());
 const resolve=f.state.browserSettingsForMember;
 const existing=resolve("alice");
 assert.deepEqual(existing,{timezoneId:"Asia/Seoul"});
 const valid={...config,memberBrowserSettings:{alice:{timezoneId:"America/New_York",locale:"en-US"}}};
 async function reload(value,event){
   await writeFile(paths.configPath,JSON.stringify(value));
   f.proc.emit("SIGHUP");
   for(let attempt=0;attempt<100&&!f.lines.some(line=>line.includes(event));attempt++)
     await new Promise(resolve=>setTimeout(resolve,20));
   assert.ok(f.lines.some(line=>line.includes(event)),f.lines.join("\n"));
 }
 await reload(valid,"roster_reloaded");
 assert.deepEqual(resolve("alice"),{timezoneId:"America/New_York",locale:"en-US"});
 assert.deepEqual(resolve("bob"),{timezoneId:"Asia/Seoul"});
 assert.deepEqual(existing,{timezoneId:"Asia/Seoul"});
 await reload({...valid,browserLocale:"invalid_locale"},'"key":"browserLocale"');
 assert.deepEqual(resolve("alice"),{timezoneId:"America/New_York",locale:"en-US"});
 assert.equal(f.state.opened,1);
 assert.equal(f.state.closed,0);
});

test("no SIGHUP handler is left behind when startup fails",async()=>{
 const paths=await workspace(),f=fakes();
 try{
  await assert.rejects(startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,
   openRuntime:async()=>{throw Object.assign(Error("x"),{code:"RUNTIME_START_FAILED"});}}));
  assert.equal(f.proc.listenerCount("SIGHUP"),0);
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("an incomplete shutdown logs a fixed reason and aggregate cleanup counts only",async()=>{
 const paths=await workspace(),f=fakes();
 try{
  const started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,
   openRuntime:async(raw,options)=>{
    const runtime=await f.openRuntime(raw,options);
    return {...runtime,close:async()=>{throw Object.assign(Error("owner-token-abc"),{code:"RUNTIME_CLEANUP_INCOMPLETE"});},
     health:()=>({state:"STOP_INCOMPLETE",controller_cleanup:"ACKNOWLEDGED",secret:"leak",
      cleanup:{transport:{complete:true},native_reservations:0,pending_native_preparation:1,complete:false}})};
   }});
  f.proc.emit("SIGTERM");await settle();
  assert.deepEqual(f.exits,[1]);
  const shutdown=JSON.parse(f.lines.find(line=>line.includes('"event":"shutdown"')));
  assert.deepEqual(shutdown,{event:"shutdown",signal:"SIGTERM",exit_code:1,reason:"RUNTIME_CLEANUP_INCOMPLETE",
   cleanup:{transport_complete:true,native_reservations:0,pending_native_preparation:1,controller_cleanup:"ACKNOWLEDGED"}});
  const output=f.lines.join("\n");
  assert.ok(!output.includes("owner-token-abc")&&!output.includes("leak"));
  started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("private roster validates and freezes exact generic HTTPS entries",async()=>{
 const origin="https://app.example.invalid:8443",pin="sha256//"+Buffer.alloc(32).toString("base64");
 const genericTargets=[{origin,pin},{origin:"https://public.example.invalid"}];
 const paths=await workspace(roster({genericTargets}));
 try{
  const loaded=await readRoster(paths.membersPath);
  assert.deepEqual(loaded.genericTargets,genericTargets);
  assert.ok(Object.isFrozen(loaded.genericTargets[0]));
  for(const entries of [null,[{origin,extra:true}],[{origin,pin:""}],[{origin:origin+"/path"}],
    [{origin:origin.replace("https:","http:")}],[{origin},{origin,pin}]]){
   await writeFile(paths.membersPath,JSON.stringify(roster({genericTargets:entries})));
   await assert.rejects(readRoster(paths.membersPath),{code:"INVALID_LAUNCHER_INPUT"});
  }
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("C03 SIGHUP applies the roster at once, revokes every removed member concurrently and never drops a later signal",async()=>{
 const paths=await workspace(),f=fakes();
 const calls=[],gates=new Map();
 const openRuntime=async(_raw,{ownerChannel})=>{
  f.state.channel=ownerChannel;
  return {url:"https://gateway.example.invalid/mcp",close:async()=>{},
   revokeMember:id=>{calls.push(id);return new Promise(resolve=>gates.set(id,()=>resolve(1)));}};
 };
 const waitFor=async(predicate,why)=>{for(let attempt=0;attempt<100&&!predicate();attempt++)await new Promise(resolve=>setTimeout(resolve,20));assert.ok(predicate(),why+"\n"+f.lines.join("\n"));};
 try{
  await addMember(paths.membersPath,"carol");
  const started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime});
  const channel=f.state.channel;
  assert.deepEqual(channel.memberIds(),["alice","bob","carol"]);
  assert.equal(await removeMember(paths.membersPath,"alice"),true);
  assert.equal(await removeMember(paths.membersPath,"bob"),true);
  f.proc.emit("SIGHUP");
  // Both removed members are revoked without waiting for each other's cleanup.
  await waitFor(()=>calls.length===2,"every removed member must be revoked concurrently");
  assert.deepEqual([...calls].sort(),["alice","bob"]);
  assert.deepEqual(channel.memberIds(),["carol"]);
  // A second signal during the stalled cleanup is applied, not dropped.
  await addMember(paths.membersPath,"dave");
  f.proc.emit("SIGHUP");
  await waitFor(()=>channel.memberIds().includes("dave"),"a signal that arrives during a stalled cleanup must still reload the roster");
  assert.deepEqual(channel.memberIds(),["carol","dave"]);
  gates.get("alice")();gates.get("bob")();
  await waitFor(()=>f.lines.filter(line=>line.includes("roster_reloaded")).length===2,"both reloads are logged once their cleanups settle");
  const events=f.lines.filter(line=>line.includes("roster_reloaded")).map(line=>JSON.parse(line));
  assert.equal(events.reduce((sum,event)=>sum+event.revoked,0),2);
  assert.equal(events.reduce((sum,event)=>sum+event.added,0),1);
  f.proc.emit("SIGTERM");await settle();
  started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("disposing launcher signal handlers cancels an in-flight roster reload",async()=>{
 const paths=await workspace(),f=fakes();
 let started;
 try{
  started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
  await addMember(paths.membersPath,"carol");
  f.proc.emit("SIGHUP");
  f.proc.emit("SIGHUP");
  started.shutdown.dispose();
  // Wait for the in-flight filesystem work to complete.
  await new Promise(resolve=>setTimeout(resolve,100));
  assert.deepEqual(f.state.channel.memberIds(),["alice","bob"]);
  assert.equal(f.lines.filter(line=>line.includes("roster_reload")).length,0);
 }finally{started?.shutdown.dispose();await rm(paths.dir,{recursive:true,force:true});}
});

test("roster reload is disabled while runtime shutdown is still draining",async()=>{
 const paths=await workspace(),f=fakes();
 let started,release,closing;
 const entered=new Promise(resolve=>{closing=resolve;});
 try{
  started=await startServiceLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,
   openRuntime:async(...args)=>({...await f.openRuntime(...args),close:async()=>{
    closing();
    await new Promise(resolve=>{release=resolve;});
   }})});
  await addMember(paths.membersPath,"carol");
  const shutdown=started.shutdown.stop();
  await entered;
  assert.equal(f.proc.emit("SIGHUP"),false);
  release();
  await shutdown;
 }finally{release?.();await started?.shutdown.stop();await rm(paths.dir,{recursive:true,force:true});}
});

test("service journals runtime metrics after the first full interval and stops them on shutdown",async t=>{
 const paths=await workspace(roster(),0o600,{...config,runtime_metrics_interval_ms:1000}),f=fakes();
 t.after(()=>rm(paths.dir,{recursive:true,force:true}));
 let received;
 const first=new Promise(resolve=>{received=resolve;});
 const records=[];
 const started=await startServiceLauncher({...paths,processHandle:f.proc,preflight:f.preflight,
  openRuntime:f.openRuntime,log:line=>{
   const record=JSON.parse(line);
   if(record.event==="runtime_metrics"){records.push(record);received(record);}
  }});
 t.after(()=>started.shutdown.dispose());
 assert.deepEqual(records,[]);
 let timer;
 try{
  const record=await Promise.race([first,new Promise((_,reject)=>{
   timer=setTimeout(()=>reject(Error("runtime sample did not arrive")),4000);
  })]);
  assert.ok(record.wall_ms>=1000);
  assert.ok(record.scan_ms>=0);
 }finally{
  clearTimeout(timer);
  assert.equal(await started.shutdown.stop(),0);
 }
 await new Promise(resolve=>setTimeout(resolve,1050));
 assert.equal(records.length,1);
 assert.equal(f.state.closed,1);
});
