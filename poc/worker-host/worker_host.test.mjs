import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {lstat,mkdtemp,rm,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {setTimeout as delay} from "node:timers/promises";
import {fileURLToPath} from "node:url";
import {Kind,FrameDecoder,encodeFrame,MAX_PAYLOAD} from "../worker-protocol/codec.mjs";
import {ownerMarker,reapBrowserProcesses,sweepStaleBrowserProfiles,workerProfileMarker} from "../browser/browser_runtime_cleanup.mjs";
import {openWorkerBinding,workerFailure} from "./binding_proxy.mjs";
import {capability,clock,credit,now} from "./channel.mjs";
import {parkedDecisions} from "./parked_decisions.mjs";
import {publishResult,readResult} from "./result_spool.mjs";
import {BrowserWorkerSupervisor,workerEnvironment} from "./supervisor.mjs";

const fake=fileURLToPath(new URL("./fake_worker.mjs",import.meta.url));
function harness(t,mode,options={}){
 let child;
 const diagnostic=Promise.withResolvers();
 const supervisor=new BrowserWorkerSupervisor({worker:fake,sweep:async()=>[],
   spawnWorker:(file,args,settings)=>(child=spawn(file,[...args,mode??""],settings)),
   onDiagnostic:diagnostic.resolve,...options});
 t.after(()=>supervisor.close());
 return {supervisor,diagnostic:diagnostic.promise,kill:()=>child.kill("SIGKILL")};
}
const start=async supervisor=>assert.equal((await supervisor.open("member")).status,"OK");

test("handshake rejects refusal, version mismatch and clock mismatch",async t=>{
 for(const mode of ["refuse","version","clock"]){
   const {supervisor}=harness(t,mode);
   await assert.rejects(supervisor.open("member"),/WORKER_LOST/u);
   assert.deepEqual(supervisor.status(),{workers:0,pending:0,decisions:0,staleFrames:0,lateResponses:0});
 }
});

test("real child rejects incompatible negotiation without allocating a browser",async ()=>{
 for(const choice of [{versions:[2]},{clock:"wall-ms"}]){
   const worker=fileURLToPath(new URL("./worker_main.mjs",import.meta.url));
   const child=spawn(process.execPath,[worker],{stdio:["pipe","pipe","ignore"]});
   const exit=once(child,"close");
   const frames=[];
   const decoder=new FrameDecoder();
   child.stdout.on("data",bytes=>decoder.feed(bytes,frame=>frames.push(frame)));
   const payload={versions:[1],clock,workerKind:"browser",capabilities:[capability],credit,maxPayload:MAX_PAYLOAD,...choice};
   child.stdin.end(encodeFrame({version:1,kind:Kind.HELLO,flags:0,id:0n,generation:1n,deadline:0n},Buffer.from(JSON.stringify(payload))));
   await exit;
   assert.deepEqual(frames.map(frame=>frame.kind),[Kind.HELLO_ACK,Kind.GOODBYE]);
   assert.equal(frames[0].payload.accepted,false);
 }
});

test("CANCEL before a request and after its committed reply has no wire effect",async t=>{
 const worker=fileURLToPath(new URL("./worker_main.mjs",import.meta.url));
 const child=spawn(process.execPath,[worker],{stdio:["pipe","pipe","ignore"]});
 t.after(()=>{if(child.exitCode===null)child.kill("SIGKILL");});
 const exit=once(child,"close");
 const hello=Promise.withResolvers(), reply=Promise.withResolvers();
 const decoder=new FrameDecoder(), terminals=[];
 child.stdout.on("data",bytes=>decoder.feed(bytes,frame=>{
   if(frame.kind===Kind.HELLO_ACK)hello.resolve(frame.payload);
   if(frame.kind===Kind.RESPONSE){
     terminals.push([frame.id,frame.payload]);
     reply.resolve();
   }
 }));
 const frame=(kind,payload,id=0n,deadline=0n)=>encodeFrame({version:1,kind,flags:0,id,generation:1n,deadline},
   Buffer.from(JSON.stringify(payload)));
 child.stdin.write(frame(Kind.HELLO,{versions:[1],clock,workerKind:"browser",capabilities:[capability],credit,maxPayload:MAX_PAYLOAD}));
 assert.equal((await hello.promise).accepted,true);
 child.stdin.write(Buffer.concat([
   frame(Kind.CANCEL,{},1n),
   frame(Kind.REQUEST,{operation:"unsupported",args:{}},1n,now()+1000n)
 ]));
 await reply.promise;
 child.stdin.end(Buffer.concat([frame(Kind.CANCEL,{},1n),frame(Kind.GOODBYE,{})]));
 await exit;
 assert.deepEqual(terminals,[[1n,{status:"OK",result:{status:"ROUTE_UNAVAILABLE"}}]]);
});

test("a public worker hands its artifacts over like a site's once it has a browser, and takes none",async t=>{
 const worker=fileURLToPath(new URL("./worker_main.mjs",import.meta.url));
 const child=spawn(process.execPath,[worker],{stdio:["pipe","pipe","ignore"]});
 t.after(()=>{if(child.exitCode===null)child.kill("SIGKILL");});
 const exit=once(child,"close");
 const hello=Promise.withResolvers(),replies=Promise.withResolvers();
 const decoder=new FrameDecoder(),terminals=new Map(),operations=[["artifact_export",{id:"00000000-0000-4000-8000-000000000000"}],
   ["artifact_drop",{id:"00000000-0000-4000-8000-000000000000"}],["artifact_export",{id:7}],["artifact_drop",{}],
   ["artifact_import",{description:{},import:{}}],["native_read",{pageId:"public",input:{operation:"ath.query.preview",parameters:{id:"watcher",start:1,end:2}}}],
   ["native_effect",{pageId:"public",input:{operation:"ath.definition.schedule"}}]];
 child.stdout.on("data",bytes=>decoder.feed(bytes,frame=>{
   if(frame.kind===Kind.HELLO_ACK)hello.resolve(frame.payload);
   if(frame.kind===Kind.RESPONSE){
     terminals.set(frame.id,frame.payload);
     if(terminals.size===operations.length)replies.resolve();
   }
 }));
 const frame=(kind,payload,id=0n,deadline=0n)=>encodeFrame({version:1,kind,flags:0,id,generation:1n,deadline},
   Buffer.from(JSON.stringify(payload)));
 child.stdin.write(frame(Kind.HELLO,{versions:[1],clock,workerKind:"browser",capabilities:[capability],credit,maxPayload:MAX_PAYLOAD}));
 assert.equal((await hello.promise).accepted,true);
 operations.forEach(([operation,args],index)=>child.stdin.write(frame(Kind.REQUEST,{operation,args},BigInt(index+1),now()+1000n)));
 await replies.promise;
 child.stdin.end(frame(Kind.GOODBYE,{}));
 await exit;
 for(let index=1;index<=operations.length;index+=1)
   assert.deepEqual(terminals.get(BigInt(index)),{status:"OK",result:{status:
     ["artifact_export","artifact_drop"].includes(operations[index-1][0])?"AUTH_REQUIRED":"ROUTE_UNAVAILABLE"}},operations[index-1][0]);
});

test("out-of-line projected results are verified, consumed and discarded by generation",async t=>{
 const directory=await mkdtemp(join(tmpdir(),"worker-result-"));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const result={status:"OK",data:{text:"projection ".repeat(650)}};
 const first=await publishResult(directory,result,7n);
 assert.equal(first.result,undefined);
 await assert.rejects(readResult(directory,first.spool,8n,false),/Invalid result handle/u);
 assert.deepEqual(await readResult(directory,first.spool,7n,false),result);
 await assert.rejects(lstat(join(directory,first.spool.id)),{code:"ENOENT"});
 const second=await publishResult(directory,result,7n);
 await writeFile(join(directory,second.spool.id),"corrupt");
 await assert.rejects(readResult(directory,second.spool,7n,false),/Invalid result file/u);
 await assert.rejects(lstat(join(directory,second.spool.id)),{code:"ENOENT"});
});

test("deadline and cancellation resolve exactly once before and after commit",async t=>{
 const {supervisor,diagnostic}=harness(t);
 await start(supervisor);
 const cancelled=new AbortController();
 let count=0;
 const request=supervisor.request("slow",{},{signal:cancelled.signal}).then(value=>{count++;return value;});
 await diagnostic;
 cancelled.abort();
 assert.deepEqual(await request,{status:"CANCELLED",dispatched:"unknown"});
 const committed=new AbortController();
 assert.deepEqual(await supervisor.request("echo",{value:42},{signal:committed.signal}),{status:"OK",result:{value:42}});
 committed.abort();
 assert.deepEqual(await supervisor.request("block",{},{deadlineMs:40}),{status:"DEADLINE_EXCEEDED",dispatched:"unknown"});
 await delay(90);
 assert.equal(count,1);
 assert.equal(supervisor.status().pending,0);
 assert.equal(supervisor.status().lateResponses,1);
 assert.deepEqual(await supervisor.request("echo",{value:43}),{status:"OK",result:{value:43}});
});

test("send credit gates dispatch, an expired queued request was not dispatched, and grant resumes the queue",async t=>{
 const {supervisor}=harness(t,"credit");
 await start(supervisor);
 const queued=supervisor.request("echo",{value:1},{deadlineMs:30});
 const cancelled=new AbortController();
 const aborted=supervisor.request("echo",{value:2},{signal:cancelled.signal});
 cancelled.abort();
 assert.deepEqual(await aborted,{status:"CANCELLED",dispatched:false});
 assert.deepEqual(await queued,{status:"DEADLINE_EXCEEDED",dispatched:false});
 assert.deepEqual(await supervisor.request("echo",{value:3}),{status:"OK",result:{value:3}});
});

test("SIGKILL settles loss once with no partial payload and keeps a peer usable",async t=>{
 const a=harness(t),b=harness(t);
 await Promise.all([start(a.supervisor),start(b.supervisor)]);
 let settlements=0, exits=0;
 a.supervisor.on("exit",()=>exits++);
 const outstanding=a.supervisor.request("block",{}).then(value=>{settlements++;return value;});
 const other=b.supervisor.request("slow",{});
 await a.diagnostic;
 a.kill();
 assert.deepEqual(await outstanding,{status:"WORKER_LOST",dispatched:"unknown"});
 assert.deepEqual(await other,{status:"OK",result:{value:"late"}});
 assert.deepEqual(await b.supervisor.request("echo",{value:7}),{status:"OK",result:{value:7}});
 assert.equal(await a.supervisor.close(),true);
 assert.equal(exits,1);
 assert.equal(settlements,1);
 assert.deepEqual(b.supervisor.status(),{workers:1,pending:0,decisions:0,staleFrames:0,lateResponses:0});
 assert.deepEqual(await a.supervisor.request("echo",{}),{status:"WORKER_LOST",dispatched:false});
});

test("binding proxy maps possible dispatch and positive pre-dispatch evidence",async t=>{
 const {supervisor,diagnostic,kill}=harness(t);
 const binding=await openWorkerBinding({member:"fixture"},supervisor);
 const navigation=binding.navigate({crash:true});
 await diagnostic;
 kill();
 assert.deepEqual(await navigation,{status:"OUTCOME_UNKNOWN",data:{outcome_facts:{dispatched:"unknown"}}});
 assert.deepEqual(workerFailure({status:"WORKER_LOST",dispatched:false}),
   {status:"OUTCOME_UNKNOWN",data:{outcome_facts:{dispatched:false}}});
});

test("parked decisions are generation-scoped, single-use, expiring, and fail closed",async ()=>{
 let tick=1000n;
 const events=[];
 const parked=parkedDecisions({emit:event=>events.push(event),generation:2n,time:()=>tick});
 const result=parked.park("destination",{hostname:"fixture.test",port:443});
 const {correlation}=events[0];
 parked.decide(2n,{correlation:"100",value:"192.0.2.1"});
 parked.decide(1n,{correlation,value:"192.0.2.1"});
 parked.decide(2n,{correlation,value:"192.0.2.2"});
 parked.decide(2n,{correlation,value:"192.0.2.3"});
 assert.equal(await result,"192.0.2.2");
 const expired=parked.park("registered_origin",{origin:"https://fixture.test"},{deadline:1001n});
 tick=1001n;
 parked.decide(2n,{correlation:events[1].correlation,value:null});
 assert.equal(await expired,false);
 const next=parked.park("destination",{hostname:"fixture.test",port:443});
 parked.decide(2n,{correlation,value:"192.0.2.1"});
 parked.close();
 assert.equal(await next,null);
 assert.equal(await parked.park("registered_origin",{}),false);
});

test("supervisor returns the parked decision while the invoking request is in flight",async t=>{
 const {supervisor}=harness(t,undefined,{resolveDestination:(hostname,options)=>{
   assert.equal(hostname,"fixture.test");
   assert.deepEqual(options,{publicContext:true,all:true});
   return ["192.0.2.7"];
 }});
 await start(supervisor);
 assert.deepEqual(await supervisor.request("decide",{}),{status:"OK",result:{value:["192.0.2.7"]}});
});

test("processes are reaped before removal of the matching marked profile",async t=>{
 const root=await mkdtemp(join(tmpdir(),"worker-host-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const {mkdir}=await import("node:fs/promises");
 const dir=join(root,"isoc-playwright-aaaaaa");
 const unrelated=join(root,"isoc-playwright-bbbbbb");
 for(const path of [dir,unrelated]){
   await mkdir(path);
   await writeFile(join(path,workerProfileMarker),"\n");
   await writeFile(join(path,ownerMarker),(path===dir?"2147483646":"2147483647")+" 10\n");
 }
 const processes=[
   {pid:22,session:22,start:"12",args:["--user-data-dir="+dir+"/profile"]},
   {pid:23,session:22,start:"13",args:[]},
   {pid:24,session:24,start:"14",args:["--user-data-dir="+unrelated+"/profile"]}
 ];
 const killed=[];
 const reap=directory=>reapBrowserProcesses(directory,{
   table:async()=>processes.filter(row=>!killed.includes(row.pid)),
   start:async pid=>processes.find(row=>row.pid===pid)?.start,
   kill:pid=>killed.push(pid),
   pause:async()=>assert.ok((await lstat(dir)).isDirectory())
 });
 assert.deepEqual(await sweepStaleBrowserProfiles({root,workersOnly:true,ownerIdentity:{pid:2147483646,start:"10"},reap}),["isoc-playwright-aaaaaa"]);
 assert.deepEqual(killed,[22,23]);
 await assert.rejects(lstat(dir),{code:"ENOENT"});
 assert.ok((await lstat(unrelated)).isDirectory());
});

test("worker environment has only explicit runtime variables",async t=>{
 assert.deepEqual(workerEnvironment({PATH:"/usr/bin",LANG:"C",NODE_OPTIONS:"--inspect",TOKEN:"secret",
   HOME:"/credential-path",PLAYWRIGHT_BROWSERS_PATH:"/browser-path"}),
   {PATH:"/usr/bin",LANG:"C",PLAYWRIGHT_BROWSERS_PATH:"/browser-path"});
 const {supervisor}=harness(t);
 await start(supervisor);
 const response=await supervisor.request("environment",{});
 assert.deepEqual(response.result.keys,Object.keys(workerEnvironment()).sort());
});

test("hung capture and preview retire their workers while a peer keeps answering",{timeout:30000},async t=>{
 // Keep the wire, deadlines and worker intact. Only the browser is a fixture.
 const source=`export async function openBrowserBinding(){
  const hang=()=>new Promise(()=>{});
  const ui={capture:hang,preview:hang,observe:async()=>({status:"OK"})};
  return {listPages:()=>[{id:"page",ui}],dispose:async()=>{}};
 }`;
 const preload=`import {registerHooks} from "node:module";
 registerHooks({load(url,context,next){
  return url.endsWith("/browser/browser_binding.mjs")?
   {format:"module",source:${JSON.stringify(source)},shortCircuit:true}:next(url,context);
 }});`;
 const open=async()=>{
  const supervisor=new BrowserWorkerSupervisor({sweep:async()=>[],spawnWorker:(file,args,settings)=>
   spawn(file,["--import","data:text/javascript,"+encodeURIComponent(preload),...args],settings)});
  t.after(()=>supervisor.close());
  await start(supervisor);
  assert.equal((await supervisor.request("open",{})).status,"OK");
  return supervisor;
 };
 const peer=await open(),args={pageId:"page",input:{}};
 const check=async()=>assert.equal((await peer.request("observe",args)).result.body.status,"OK");
 await Promise.all(["capture","preview"].map(async operation=>{
  const stuck=await open(),ended=once(stuck,"bindingEnded");
  assert.equal((await stuck.request(operation,args,{deadlineMs:100})).status,"DEADLINE_EXCEEDED");
  await check();
  await ended;
  assert.equal((await stuck.request("observe",args)).result.status,"AUTH_REQUIRED");
 }));
 await check();
});
