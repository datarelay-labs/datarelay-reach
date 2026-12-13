import {mkdir,mkdtemp,statfs,writeFile} from "node:fs/promises";
import {basename,join} from "node:path";
import {Kind,MAX_PAYLOAD,RequestTracker,negotiate} from "../worker-protocol/codec.mjs";
import {markBrowserProfile,workerProfileMarker} from "../browser/browser_runtime_cleanup.mjs";
import {capability,channel,clock,credit,now,object,requireProtocol} from "./channel.mjs";
import {parkedDecisions} from "./parked_decisions.mjs";
import {workerStdio} from "./stdio.mjs";
import {publishResult,readResult} from "./result_spool.mjs";

const {input,output}=workerStdio();
// Page operations of a public Web page. Capture, preview and the file and artifact tools are not here: a public page
// has no artifact store, so those stay refused in process too (captureAllowed is false).
const pageOperations=new Set(["navigate","observe","ready","act_ref","act_point","batch","scroll","inspect_ref","snapshot","dialog"]);
const operations=new Map();
let tracker,decisions,binding,directory,opening,closing,hello=false,draining=false,goodbye=false;
let retired=false;

function emit(event,data){
 return wire.send(Kind.EVENT,{event,data});
}
async function dispose(){
 retired=true;
 decisions?.close();
 if(!closing)closing=(async()=>{
   await opening?.catch(()=>{});
   await binding?.dispose();
 })();
 await closing;
}
function shutdown(){
 decisions?.close();
 for(const operation of operations.values()){
   clearTimeout(operation.timer);
   operation.controller.abort();
 }
 operations.clear();
 const force=setTimeout(()=>process.exit(1),2500);
 force.unref();
 const flushed=output.writableFinished?Promise.resolve():new Promise(resolve=>{
   output.once("finish",resolve);
   output.once("error",resolve);
 });
 void Promise.all([dispose(),flushed]).then(()=>process.exit(0),()=>process.exit(1));
}
function drain(){
 if(!draining||operations.size||goodbye)return;
 goodbye=true;
 wire.send(Kind.GOODBYE);
 setImmediate(()=>wire.end());
}

function decisionContext(){
 // Playwright events and tunnel sockets can outlive the request that created
 // them. Use the currently active browser requests to bound a new decision.
 let current;
 for(const item of operations.values()){
   if(!item.browserCall&&!item.allocation)continue;
   if(!current||item.deadline&&(!current.deadline||item.deadline<current.deadline))
     current=item;
 }
 return current?{deadline:current.deadline,signal:current.controller.signal}:undefined;
}

async function operation(name,args,signal){
 if(name==="open"){
   if(opening||retired)return {status:"BROWSER_UNAVAILABLE"};
   opening=(async()=>{
     if((await statfs("/dev/shm")).type!==0x01021994)throw Error("Browser tmpfs unavailable");
     directory=await mkdtemp("/dev/shm/isoc-playwright-");
     await markBrowserProfile(directory);
     await writeFile(join(directory,workerProfileMarker),"\n",{flag:"wx",mode:0o600});
     const home=join(directory,"home");
     await mkdir(home,{mode:0o700});
     process.env.HOME=home;
     process.env.XDG_CONFIG_HOME=home;
     process.env.XDG_CACHE_HOME=home;
     process.env.TMPDIR=directory;
     process.chdir(directory);
     emit("profile",{name:basename(directory)});
     const {openBrowserBinding}=await import("../browser/browser_binding.mjs");
     binding=await openBrowserBinding({publicContext:true,generic:true,workerOwned:true,
       headless:args.headless,locale:args.locale,timezoneId:args.timezoneId,
       loginTtlMs:30000,sessionTtlMs:null,signal,allowRequest:()=>true,
       resolveDial:(hostname,port)=>decisions.park("destination",{hostname,port},decisionContext()),
       checkRegisteredOrigin:origin=>decisions.park("registered_origin",{origin},decisionContext()),
       onDiagnostic:()=>diagnostic(),
       onWorkerPages:pageIds=>{
         if(!retired)try{emit("pages",{pageIds});}catch{}
       },
       onClosed:()=>{if(!retired){retired=true;decisions.close();emit("binding_ended",{});}}
     });
   })();
   await opening;
   return {status:"OK",browserSettings:binding.browserSettings,pageIds:binding.listPages().map(({id})=>id)};
 }
 if(name==="close"){
   if(args.phase==="snapshot"){
     // Every public allocation is fresh and has no restorable state.
     return {status:"OK"};
   }
   if(args.phase==="dispose"){await dispose();return {status:"OK"};}
 }
 if(!pageOperations.has(name))return {status:"ROUTE_UNAVAILABLE"};
 if(!binding||retired)return {status:"AUTH_REQUIRED"};
 const ui=binding.listPages().find(({id})=>id===args.pageId)?.ui;
 if(!ui)return {status:"AUTH_REQUIRED"};
 // snapshot takes null for "no parameters"; JSON drops an absent input.
 const input=args.input===undefined&&name==="snapshot"?null:args.input;
 return {body:await ui[name](input),pageIds:binding.listPages().map(({id})=>id)};
}

let lastDiagnostic=0n;
function diagnostic(){
 if(now()-lastDiagnostic<1000n)return;
 lastDiagnostic=now();
 try{emit("diagnostic",{reason:"browser_diagnostic"});}catch{}
}
function finish(id,status,payload){
 const item=operations.get(id);
 if(!item)return;
 clearTimeout(item.timer);
 if(status!=="COMPLETE"){
   item.controller.abort();
   if(item.browserCall){
     // Playwright calls do not accept AbortSignal. Retire this allocation to stop
     // in-flight browser work and close its tunnel.
     void dispose().catch(()=>wire.stop());
   }
 }
 wire.send(Kind.RESPONSE,status==="COMPLETE"?payload:{status},
   id,0n,()=>{
     operations.delete(id);
     item.release();
     drain();
     if(item.browserCall&&status!=="COMPLETE")emit("binding_ended",{});
   });
}
function receive(frame,release){
 const {kind,id,generation,deadline,payload}=frame;
 if(!hello){
   requireProtocol(kind===Kind.HELLO,"BAD_HANDSHAKE");
   const version=negotiate(payload.versions);
   wire.establish(payload);
   const accepted=version.accepted&&payload.clock===clock&&payload.workerKind==="browser";
   hello=accepted;
   wire.send(Kind.HELLO_ACK,{...version,accepted,workerKind:"browser",
     capabilities:payload.capabilities.includes(capability)?[capability]:[],credit,maxPayload:MAX_PAYLOAD,clock});
   if(!accepted){wire.send(Kind.GOODBYE);wire.stop();return;}
   tracker=new RequestTracker(generation);
   decisions=parkedDecisions({emit:data=>emit("decision_required",data),generation});
   return;
 }
 if(kind===Kind.GOODBYE){tracker.goodbye();draining=true;drain();return;}
 if(kind===Kind.ERROR){wire.stop();return;}
 if(kind===Kind.CANCEL){
   if(tracker.cancel(generation,id)==="CANCELLED")finish(id,"CANCELLED");
   return;
 }
 requireProtocol(kind===Kind.REQUEST&&typeof payload.operation==="string"&&object(payload.args));
 const admission=tracker.request(generation,id,deadline,now());
 if(admission!=="DISPATCH"){
   wire.send(Kind.RESPONSE,{status:admission,result:{dispatched:false}},id,0n,release);
   return;
 }
 if(payload.operation==="decision"){
   const outcome=tracker.complete(generation,id,now());
   if(outcome==="COMPLETE")decisions.decide(generation,payload.args);
   wire.send(Kind.RESPONSE,{status:outcome==="COMPLETE"?"OK":outcome},id,0n,release);
   return;
 }
 const controller=new AbortController();
 const item={controller,deadline,timer:null,release,allocation:payload.operation==="open",
   browserCall:pageOperations.has(payload.operation)};
 operations.set(id,item);
 function armDeadline(){
   item.timer=setTimeout(()=>{
     if(now()<deadline){armDeadline();return;}
     if(tracker.complete(generation,id,now())!=="LATE")finish(id,"DEADLINE_EXCEEDED");
   },Math.min(2147483647,Math.max(1,Number(deadline-now()))));
 }
 if(deadline!==0n)armDeadline();
 void (async()=>{
   let result;
   try{
     const body=await operation(payload.operation,payload.args,controller.signal);
     result=await publishResult(directory,body,generation,wire.maxPayload);
   }catch{result={status:"FAILED"};}
   try{
     const outcome=tracker.complete(generation,id,now());
     if(outcome!=="COMPLETE"&&result.spool)
       await readResult(directory,result.spool,generation,true).catch(()=>{});
     if(outcome!=="LATE")finish(id,outcome,result);
   }catch{wire.stop();}
 })();
}
const wire=channel(input,output,{receive,loss:shutdown});
