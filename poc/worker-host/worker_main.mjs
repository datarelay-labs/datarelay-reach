import {mkdir,mkdtemp,statfs,unlink,writeFile} from "node:fs/promises";
import {isIP} from "node:net";
import {basename,join} from "node:path";
import {Kind,MAX_PAYLOAD,RequestTracker,negotiate} from "../worker-protocol/codec.mjs";
import {markBrowserProfile,workerProfileMarker} from "../browser/browser_runtime_cleanup.mjs";
import {parseProxyArguments} from "../browser/external_proxy.mjs";
import {createViewerDriverHost} from "../browser/viewer_driver.mjs";
import {serveViewerDriver} from "../browser/viewer_socket.mjs";
import {serveUnder} from "../browser/call_signal.mjs";
import {capability,channel,clock,credit,now,object,requireProtocol} from "./channel.mjs";
import {parkedDecisions} from "./parked_decisions.mjs";
import {DIAGNOSTIC_WORD,explained} from "./diagnostic_words.mjs";
import {workerStdio} from "./stdio.mjs";
import {watchedCall} from "./slow_call.mjs";
import {publishExport,publishResult,readResult,takeImport} from "./result_spool.mjs";
import {nodeProblem} from "./node_floor.mjs";

// The Node.js of the server can be replaced while the Core runs, so every worker looks at the one it was started with.
const outdated=nodeProblem(process.version);
if(outdated){process.stderr.write(outdated+"\n");process.exit(78);}

const {input,output}=workerStdio();
// Page operations of a public Web page. An input that does not fit a control frame arrives as a staged spool handle (`inputSpool`). Capture, preview and the file and artifact tools are not here: a public page
// has no artifact store, so those stay refused in process too (captureAllowed is false).
const pageOperations=new Set(["navigate","observe","ready","act_ref","act_point","batch","scroll","inspect_ref","snapshot","dialog"]);
// A registered site also has captures, previews and file transfer (step d). They are refused in a public context. Bytes never
// ride a control frame: results that carry them are base64 inside the result spool, and an upload's input is staged as well.
const siteOperations=new Set(["capture","preview","artifact_list","file_put"]);
// A public page is looked at like any other; it takes no files from the member.
const publicOperations=new Set(["capture","preview"]);
// Whatever asks the page something can meet one that does not answer any more. Each of these is watched after its deadline: one
// that never ends takes its browser with it, instead of leaving a page that is busy for good.
const pageBound=new Set([...pageOperations,...publicOperations,"native_read","native_effect"]);
const operations=new Map();
let tracker,decisions,binding,directory,opening,closing,hello=false,draining=false,goodbye=false;
let retired=false;
// One registered site per worker (A1-2c). The Core owns the idle timer and the hand-back decision; the worker owns the browser.
let registered=false,allocating=null,handBack=null,bindingReturn=null,preserveFlag=false,restoreResult=null,workerGeneration=0n;
const handBackLimitMs=120000;
const text=(value,limit)=>typeof value==="string"&&value.length>0&&value.length<=limit;
const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;
// Bytes become base64 text so a result is plain JSON for the result spool.
function jsonSafe(result){
 if(!result||typeof result!=="object")return result;
 const copy={...result};
 if(Buffer.isBuffer(copy.image)){copy.image_base64=copy.image.toString("base64");delete copy.image;}
 if(copy.data&&typeof copy.data==="object"&&Buffer.isBuffer(copy.data.bytes)){
   copy.data={...copy.data,bytes_base64:copy.data.bytes.toString("base64")};delete copy.data.bytes;
 }
 return copy;
}
function registeredArguments(args){
 const {origin,pin,connectAddress,nativeCertificateException,headless,loginTtlMs,sessionTtlMs,restore,locale,timezoneId,registeredNativeAccount,nativeBuilds,nativeDormant}=args;
 return text(origin,2048)&&text(pin,128)&&(connectAddress===undefined||connectAddress===null||typeof connectAddress==="string"&&isIP(connectAddress)!==0)&&
   typeof nativeCertificateException==="boolean"&&typeof headless==="boolean"&&duration(loginTtlMs)&&(sessionTtlMs===null||duration(sessionTtlMs))&&
   (registeredNativeAccount===undefined||text(registeredNativeAccount,256)&&!/[\s/\x00-\x1f\x7f]/u.test(registeredNativeAccount))&&
   (nativeBuilds===undefined||registeredNativeAccount!==undefined&&Array.isArray(nativeBuilds))&&
   (nativeDormant===undefined||registeredNativeAccount!==undefined&&nativeDormant===true)&&
   (restore===undefined||object(restore))&&(locale===undefined||text(locale,64))&&(timezoneId===undefined||text(timezoneId,64));
}
// The viewer for one lease: the first sign-in, or the hand-over of a signed-in session (`reauthenticate`). The socket of the
// lease before it has ended by then and gives way to the new one.
let viewerServed=null;
async function attachViewer({page,tabs,signal:lease,ready,loadIssue,cancelSignIn,returnControl}){
 bindingReturn=returnControl;
 await viewerServed?.close().catch(()=>{});
 const host=createViewerDriverHost();
 const served=await serveViewerDriver({path:join(directory,"viewer.sock"),
   attachDriver:({onEnded})=>host.attach({page,tabs,signal:lease,ready,loadIssue,cancelSignIn,returnControl:requestHandBack,onEnded})});
 viewerServed=served;
 return Object.freeze({signal:lease,revoke:()=>served.driver.end(),close:()=>served.close()});
}
// The picture for a person who looks on while the AI works: one socket for each time it is opened, gone when nobody looks.
let watchServed=null,watchNumber=0,attention=null;
async function watch(){
 await watchServed?.close().catch(()=>{});
 const {createWatchDriver}=await import("../browser/watch_driver.mjs");
 const socket=`watch-${++watchNumber}.sock`;
 watchServed=await serveViewerDriver({path:join(directory,socket),attachDriver:({onEnded})=>createWatchDriver({onEnded,
   pages:binding.watched.pages,subscribe:binding.watched.subscribe,hold:binding.watched.hold,resize:resizeWatched,shown:()=>binding.watched.page(attention)})});
 return {status:"OK",viewer:{socket}};
}
// The page takes the size of the window of whoever looks on, between two requests of the AI: one that runs is waited for, and one that
// comes meanwhile waits the moment it takes. What the AI saw before is answered by the usual word that the viewport changed.
let resizing=null;
async function resizeWatched(page,size,signal){
 const until=performance.now()+20_000,busy=()=>resizing||[...operations.values()].some(item=>item.browserCall);
 while(busy()){
   if(signal.aborted||retired||performance.now()>until)return false;
   await new Promise(resolve=>setTimeout(resolve,50));
 }
 if(signal.aborted||retired||page.isClosed())return false;
 const mine=resizing=(async()=>{await page.setViewportSize(size);return true;})();
 try{return await mine;}finally{resizing=null;}
}
// A page call that took long says where its time went, to the caller and to the journal.
async function timed(name,pageId,work){
 let outer=null;
 const body=await watchedCall(name,async()=>{outer=await work();return outer?.body??outer;},
   {note:diagnostic,page:()=>binding?.watched?.page(pageId)??null});
 return outer?.body?{...outer,body}:body;
}
// The AI acts on this page now.
function turnTo(pageId){
 watchServed?.driver.acted();
 if(attention===pageId)return;
 attention=pageId;
 watchServed?.driver.moved();
}
// The person's "return control" reaches the worker as a driver call. The Core must verify the session first, so the worker
// announces it and waits for a verdict; the Core then asks for the actual return (return_control) and delivers the verdict.
function requestHandBack(candidate){
 if(handBack||retired)return Promise.resolve(false);
 return new Promise(resolve=>{
   const entry={running:false,candidate};
   const settle=value=>{
     clearTimeout(timer);
     if(handBack===entry)handBack=null;
     resolve(value===true);
   };
   const timer=setTimeout(()=>settle(false),handBackLimitMs);
   timer.unref?.();
   entry.settle=settle;
   handBack=entry;
   try{emit("hand_back_requested",{});}catch{settle(false);}
 });
}
// The worker's private directory (marked, tmpfs, home and temporary files inside). Created once, by allocate or by the first open.
async function ensureDirectory(){
 allocating??=(async()=>{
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
 })();
 await allocating;
}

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

async function operation(name,args,signal,until,takeover){
 await resizing?.catch(()=>{});
 if(args?.fileLimits!==undefined){
   const {applyFileLimits}=await import("../browser/file_spool.mjs");
   if(!applyFileLimits(args.fileLimits))return {status:"INVALID_INPUT"};
   delete args.fileLimits;
 }
 if(name==="allocate"){
   // The Core stages a saved state into the directory before a registered open; the directory must exist first.
   if(retired||opening)return {status:"BROWSER_UNAVAILABLE"};
   await ensureDirectory();
   return {status:"OK"};
 }
 if(name==="open"){
   if(opening||retired)return {status:"BROWSER_UNAVAILABLE"};
   if(args.kind==="registered"&&!registeredArguments(args))return {status:"INVALID_INPUT"};
   const externalProxy=parseProxyArguments(args.proxy);
   if(externalProxy===false)return {status:"INVALID_INPUT"};
   opening=(async()=>{
     await ensureDirectory();
     const {openBrowserBinding}=await import("../browser/browser_binding.mjs");
     if(args.kind==="registered"){
       registered=true;
       let restoreState;
       if(args.restore!==undefined)restoreState=await readResult(directory,args.restore,workerGeneration,false);
       let nativeReads;
       if(args.registeredNativeAccount!==undefined){
         // The builds the deployment added or withdrew hold for this process from its start.
         if(args.nativeBuilds!==undefined)(await import("../browser/build_policy.mjs")).useDeployedBuilds(args.nativeBuilds);
         const {createRegisteredNativeReads}=await import("../browser/registered_native_reads.mjs");
         nativeReads=options=>createRegisteredNativeReads({...options,onBuild:nativeBuildSeen,dormant:args.nativeDormant===true});
       }
       binding=await openBrowserBinding({workerOwned:true,generic:true,registeredSite:true,createRegisteredReads:nativeReads,...(externalProxy?{externalProxy}:{}),
         origin:args.origin,pin:args.pin,connectAddress:args.connectAddress??undefined,nativeCertificateException:args.nativeCertificateException,
         headless:args.headless,locale:args.locale,timezoneId:args.timezoneId,registeredNativeAccount:args.registeredNativeAccount,
         loginTtlMs:args.loginTtlMs,sessionTtlMs:args.sessionTtlMs,idleTtlMs:null,signal,allowRequest:()=>true,
         resolveDestination:hostname=>decisions.park("site_destination",{hostname},decisionContext()),
         ...(restoreState===undefined?{}:{restoreState,onRestoreResult:result=>{restoreResult=result;}}),
         preserveOnDispose:()=>preserveFlag,
         attachHuman:attachViewer,attachReauthentication:attachViewer,
         onDiagnostic:event=>diagnostic(event),onDownload:downloaded,
         onClosed:reason=>{if(!retired){retired=true;decisions.close();emit("binding_ended",typeof reason==="string"?{reason}:{});}}
       });
       return;
     }
     binding=await openBrowserBinding({publicContext:true,generic:true,workerOwned:true,...(externalProxy?{externalProxy}:{}),
       headless:args.headless,locale:args.locale,timezoneId:args.timezoneId,
       loginTtlMs:30000,sessionTtlMs:null,signal,allowRequest:()=>true,
       resolveDial:(hostname,port)=>decisions.park("destination",{hostname,port},decisionContext()),
       checkRegisteredOrigin:origin=>decisions.park("registered_origin",{origin},decisionContext()),
       onDiagnostic:event=>diagnostic(event),onDownload:downloaded,
       onWorkerPages:pageIds=>{
         if(!retired)try{emit("pages",{pageIds});}catch{}
       },
       onClosed:()=>{if(!retired){retired=true;decisions.close();emit("binding_ended",{});}}
     });
   })();
   await opening;
   return {status:"OK",browserSettings:binding.browserSettings,pageIds:binding.listPages().map(({id})=>id),
     ...(registered?{viewer:{socket:"viewer.sock"},...(restoreResult?{restore:restoreResult}:{})}:{})};
 }
 if(name==="return_control"){
   // The Core verified the session and now asks the worker to do the return itself.
   const entry=handBack;
   if(!registered||!binding||retired||!entry||entry.running||typeof bindingReturn!=="function")return {status:"INVALID_STATE"};
   entry.running=true;
   let returned=false;
   try{returned=await bindingReturn(entry.candidate)===true;}catch{returned=false;}
   return {status:"OK",returned};
 }
 if(name==="hand_back_verdict"){
   const entry=handBack;
   if(!registered||!entry||typeof args.granted!=="boolean")return {status:"INVALID_STATE"};
   entry.settle(args.granted);
   return {status:"OK"};
 }
 if(name==="reauthenticate"){
   // The Core hands the signed-in session to the person: the same browser, page and sign-in, with a viewer for one lease.
   // The AI has no page until the person returns control, which comes back as `hand_back_requested` like a first sign-in.
   // `keep`: the person takes over in the middle of the AI's work, so the pages stay as they are.
   if(!registered||!binding||retired||typeof binding.reauthenticate!=="function"||args.keep!==undefined&&args.keep!==true)return {status:"INVALID_STATE"};
   await watchServed?.close().catch(()=>{});
   try{await binding.reauthenticate(handBack=>handBack(),()=>{},args.keep?{keep:true,page:binding.watched.page(attention)}:{});}
   catch(error){return {status:error?.message==="Native reauthentication unavailable"?"BUSY":"INVALID_STATE"};}
   return {status:"OK",viewer:{socket:"viewer.sock"}};
 }
 if(name==="watch"){
   if(!registered||!binding||retired||!binding.watched)return {status:"INVALID_STATE"};
   return watch();
 }
 if(name==="pages"){
   if(!binding||retired)return {status:"AUTH_REQUIRED"};
   return {status:"OK",pageIds:binding.listPages().map(({id})=>id)};
 }
 if(name==="close"){
   if(args.phase==="snapshot"){
     // A public allocation is fresh and has no restorable state. A registered one reports what the Core may save.
     if(!registered)return {status:"OK"};
     if(!binding||retired)return {status:"OK",state:null};
     const captured=typeof binding.captureStateExplained==="function"?await binding.captureStateExplained():{state:await binding.captureState()};
     const state=captured.state??null;
     const storage=state&&!captured.partial?await binding.storageUsage().catch(()=>null):null;
     const expires=binding.sessionExpiresAt();
     return {status:"OK",state,storage,sessionExpiresAt:Number.isFinite(expires)?expires:null,
       ...(state===null&&FIXED_WORD.test(captured.reason??"")?{reason:captured.reason}:{}),
       ...(state&&FIXED_WORD.test(captured.partial??"")?{partial:captured.partial}:{}),...(state&&captured.dropped?{dropped:captured.dropped}:{})};
   }
   if(args.phase==="dispose"){
     if(registered&&typeof args.preserve==="boolean")preserveFlag=args.preserve;
     await dispose();
     return {status:"OK"};
   }
 }
 if(name==="read_artifact"){
   if(!binding||retired)return {status:"AUTH_REQUIRED"};
   const {id,offset}=args;
   if(typeof id!=="string"||offset!==undefined&&!Number.isSafeInteger(offset))return {status:"INVALID_INPUT"};
   const read=await binding.readArtifact(id,offset===undefined?{}:{offset});
   return {body:jsonSafe({status:read.status,...(read.data?{data:read.data}:{})})};
 }
 if(name==="artifact_export"){
   if(!binding||retired)return {status:"AUTH_REQUIRED"};
   const {id}=args;
   if(typeof id!=="string")return {status:"INVALID_INPUT"};
   const exported=await binding.exportArtifact(id);
   if(exported.status!=="OK")return {body:{status:exported.status}};
   const {metadata,bytes,path}=exported.data;
   try{
     const handle=await publishExport(directory,{bytes,path,sha256:metadata.sha256,byteLength:metadata.bytes},workerGeneration);
     return {body:jsonSafe({status:"OK",data:{metadata,export:handle}})};
   }catch{return {body:{status:"ARTIFACT_UNAVAILABLE"}};}
 }
 if(registered&&name==="artifact_import"){
   if(!binding||retired)return {status:"AUTH_REQUIRED"};
   const {description,import:handle}=args;
   let path;
   try{path=await takeImport(directory,handle,workerGeneration);}catch{return {body:{status:"INVALID_INPUT"}};}
   // The description and the handle state the same file; the store checks the bytes against both while it takes the file.
   if(!object(description)||description.sha256!==handle.sha256||String(description.bytes)!==handle.byteLength){
     await unlink(path).catch(()=>{});
     return {body:{status:"INVALID_INPUT"}};
   }
   const imported=await binding.importArtifact(path,description);
   return {body:jsonSafe({status:imported.status,...(imported.status==="OK"?{data:{metadata:imported.data}}:{})})};
 }
 if(name==="artifact_drop"){
   if(!binding||retired)return {status:"AUTH_REQUIRED"};
   const {id}=args;
   if(typeof id!=="string")return {status:"INVALID_INPUT"};
   return {body:{status:(await binding.dropArtifact(id)).status}};
 }
 if(name==="native_read"||name==="native_effect"){
   if(!registered)return {status:"ROUTE_UNAVAILABLE"};
   const execute=name==="native_read"?binding?.executeRegisteredNativeRead:binding?.executeRegisteredNativeEffect;
   if(!binding||retired||typeof execute!=="function")return {status:"AUTH_REQUIRED"};
   if(!text(args.pageId,128)||Object.keys(args).length!==2)return {status:"INVALID_INPUT"};
   turnTo(args.pageId);
   // A plan or a comment with a long text comes as a file too, like any other long input.
   const input=await operationInput(args);
   if(!object(input))return {status:"INVALID_INPUT"};
   const outcome=await execute(args.pageId,input,signal,until);
   return {body:jsonSafe(outcome),pageIds:binding.listPages().map(({id})=>id)};
 }
 if((registered?siteOperations:publicOperations).has(name)){
   if(!binding||retired)return {status:"AUTH_REQUIRED"};
   const ui=binding.listPages().find(({id})=>id===args.pageId)?.ui;
   if(!ui||typeof ui[name]!=="function")return {status:"AUTH_REQUIRED"};
   turnTo(args.pageId);
   const input=await operationInput(args);
   if(input===unreadable)return {status:"INVALID_INPUT"};
   const outcome=await serveUnder(signal,()=>ui[name](input),until,takeover);
   return {body:jsonSafe(outcome),pageIds:binding.listPages().map(({id})=>id)};
 }
 if(!pageOperations.has(name))return {status:"ROUTE_UNAVAILABLE"};
 if(!binding||retired)return {status:"AUTH_REQUIRED"};
 const ui=binding.listPages().find(({id})=>id===args.pageId)?.ui;
 if(!ui)return {status:"AUTH_REQUIRED"};
 turnTo(args.pageId);
 const given=await operationInput(args);
 if(given===unreadable)return {status:"INVALID_INPUT"};
 // snapshot takes null for "no parameters"; JSON drops an absent input.
 const input=given===undefined&&name==="snapshot"?null:given;
 return {body:await serveUnder(signal,()=>ui[name](input),until,takeover),pageIds:binding.listPages().map(({id})=>id)};
}

const unreadable=Symbol("unreadable");
async function operationInput(args){
 if(args.inputSpool===undefined)return args.input;
 if(args.input!==undefined)return unreadable;
 try{return await readResult(directory,args.inputSpool,workerGeneration,false);}catch{return unreadable;}
}

// An operation that has run and whose answer cannot be handed over (too large, no room) did run: that is not a failure to act,
// and a caller that took it for one would do it again. What is known of the dispatch is kept.
function unanswered(body){
 if(!object(body?.body))return {status:"FAILED"};
 const facts=body.body.data?.outcome_facts;
 return {status:"OK",result:{body:{status:"OUTCOME_UNVERIFIED",data:{reason:"answer_not_delivered",
   ...(object(facts)&&["boolean","string"].includes(typeof facts.dispatched)?{outcome_facts:{dispatched:facts.dispatched}}:{})}},pageIds:body.pageIds??[]}};
}

// How long an operation that was answered as late or cancelled may still take to end before its browser is given up.
// Every page step has a budget of its own below this (the longest is 8 s).
const OVERDUE_GRACE_MS=10_000;
let lastDiagnostic=0n,lastExplained=0n;
// The few diagnostics that explain a refusal leave the worker with their cause: short lowercase words and counters, never
// page text, addresses or values. The Core validates the same vocabulary again before it writes a journal line.
const FIXED_WORD=DIAGNOSTIC_WORD;
let buildSeen=null;
function nativeBuildSeen({build_sha256,standing}){
 const seen=build_sha256+standing;
 if(seen===buildSeen)return;
 buildSeen=seen;
 try{emit("native_build",{build_sha256,standing});}catch{}
}
// A download the browser has, or could not have: the Core takes a finished one over whether or not a call waits for it.
function downloaded(event){
 if(!retired)try{emit("download",event);}catch{}
}
function diagnostic(event){
 const data=explained(event);
 if(data){
   if(now()-lastExplained<200n)return;
   lastExplained=now();
   try{emit("diagnostic",data);}catch{}
   return;
 }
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
   if(item.browserCall&&!item.settled){
     // The call is answered as late or cancelled, but its browser is not at fault for that: one slow or abandoned call
     // must not cost the member the page, its tabs and its sign-in. The operation is told (call_signal.mjs): it sends
     // nothing more to the page and ends within its own step budgets; the page answers the next call as busy meanwhile. Only an operation that is still running after the grace is a browser that no longer answers: then
     // this allocation is retired, which stops its work and closes its tunnel.
     item.overdue=setTimeout(()=>{
       if(item.settled)return;
       void dispose().catch(()=>wire.stop());
       try{emit("binding_ended",{});}catch{}
     },OVERDUE_GRACE_MS);
     item.overdue.unref?.();
   }
 }
 wire.send(Kind.RESPONSE,status==="COMPLETE"?payload:{status},
   id,0n,()=>{
     operations.delete(id);
     item.release();
     drain();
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
   workerGeneration=generation;
   tracker=new RequestTracker(generation);
   decisions=parkedDecisions({emit:data=>emit("decision_required",data),generation});
   return;
 }
 if(kind===Kind.GOODBYE){tracker.goodbye();draining=true;drain();return;}
 if(kind===Kind.ERROR){wire.stop();return;}
 if(kind===Kind.CANCEL){
   const item=operations.get(id);
   if(payload.reason==="HUMAN_CONTROL"){
     if(generation===workerGeneration)item?.takeover.abort();
     return;
   }
   if(item?.browserCall&&generation===workerGeneration){item.controller.abort();return;}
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
 const item={controller,takeover:new AbortController(),deadline,timer:null,release,allocation:payload.operation==="open",
   browserCall:pageBound.has(payload.operation)};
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
     // When the caller stops waiting, on the clock a long read plans with.
     const until=deadline===0n?null:performance.now()+Number(deadline-now());
     const work=()=>operation(payload.operation,payload.args,controller.signal,until,item.takeover.signal);
     const body=pageOperations.has(payload.operation)?await timed(payload.operation,payload.args?.pageId,work):await work();
     try{result=await publishResult(directory,body,generation,wire.maxPayload);}
     catch{result=unanswered(body);emit("diagnostic",{kind:"answer_not_delivered"});}
   }catch{
     // The worker is alive and its operation threw. The Core's journal learns which one; the caller gets no page text of it.
     result={status:"FAILED"};
     try{emit("diagnostic",{kind:"operation_failed",operation:String(payload.operation)});}catch{}
   }
   // The operation has ended, in time or not: its browser answers, and is kept.
   item.settled=true;
   clearTimeout(item.overdue);
   try{
     const outcome=tracker.complete(generation,id,now());
     if(outcome!=="COMPLETE"&&result.spool)
       await readResult(directory,result.spool,generation,true).catch(()=>{});
     if(outcome!=="LATE")finish(id,outcome,result);
   }catch{wire.stop();}
 })();
}
const wire=channel(input,output,{receive,loss:shutdown});
