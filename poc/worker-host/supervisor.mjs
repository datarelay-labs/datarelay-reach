import {spawn} from "node:child_process";
import {EventEmitter} from "node:events";
import {lstat,readFile} from "node:fs/promises";
import {homedir} from "node:os";
import {join,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {Kind,MAX_PAYLOAD,MAX_U64} from "../worker-protocol/codec.mjs";
import {ownerMarker,processStart,sweepStaleBrowserProfiles,workerProfileName} from "../browser/browser_runtime_cleanup.mjs";
import {capability,channel,clock,credit,decimal,now,object,requireProtocol} from "./channel.mjs";
import {decisionValue} from "./parked_decisions.mjs";
import {readResult} from "./result_spool.mjs";

let lastGeneration=0n;
const workerFile=fileURLToPath(new URL("./worker_main.mjs",import.meta.url));
const root="/dev/shm";
const appLimit=16;
const decisionLimit=32;

export function workerEnvironment(source=process.env){
 const env={};
 for(const key of ["PATH","LANG","LC_ALL","TZ","PLAYWRIGHT_BROWSERS_PATH"])
   if(typeof source[key]==="string")env[key]=source[key];
 const cache=env.PLAYWRIGHT_BROWSERS_PATH||join(source.XDG_CACHE_HOME||join(homedir(),".cache"),"ms-playwright");
 env.PLAYWRIGHT_BROWSERS_PATH=cache==="0"?"0":resolve(cache);
 return env;
}

export class BrowserWorkerSupervisor extends EventEmitter{
 #child;
 #wire;
 #generation;
 #lastId=0n;
 #pending=new Map();
 #decisionCount=0;
 #decisionAbort=new AbortController();
 #lastCorrelation=0n;
 #late=0n;
 #ready;
 #ended;
 #lost=false;
 #closing;
 #draining=false;
 #profile;
 #spoolReaders=new Set();
 #deadlineGraceMs;
 #sweep;
 #worker;
 #spawn;
 #policy;
 #diagnostic;
 #admission;

 constructor({worker=workerFile,resolveDestination,registeredOrigin,onDiagnostic,
   sweep=sweepStaleBrowserProfiles,spawnWorker=spawn,deadlineGraceMs=1000}={}){
   super();
   this.#worker=worker;
   this.#spawn=spawnWorker;
   this.#policy={resolveDestination,registeredOrigin};
   this.#diagnostic=onDiagnostic;
   this.#sweep=sweep;
   this.#deadlineGraceMs=deadlineGraceMs;
   this.#admission=Promise.resolve().then(()=>sweep({workersOnly:true}));
   void this.#admission.catch(()=>{});
 }
 status(){
   return {workers:Number(!!this.#child&&!this.#lost),pending:this.#pending.size,decisions:this.#decisionCount,
     staleFrames:Number(this.#wire?.stale??0n),lateResponses:Number(this.#late)};
 }
 async open(member,args={},options={}){
   if(this.#ready||this.#closing||typeof member!=="string"||!member)throw Error("Worker allocation unavailable");
   const ready=this.#ready=Promise.withResolvers();
   void ready.promise.catch(()=>{});
   await this.#admission;
   await this.#sweep({workersOnly:true});
   if(options.signal?.aborted||this.#closing)throw Error("Worker allocation cancelled");
   if(lastGeneration===MAX_U64)throw Error("Worker generation exhausted");
   this.#generation=++lastGeneration;
   const child=this.#child=this.#spawn(process.execPath,[this.#worker],{
     env:workerEnvironment(),stdio:["pipe","pipe","ignore"],detached:true
   });
   const owner=child.pid?processStart(child.pid):Promise.resolve(null);
   const ended=this.#ended=Promise.withResolvers();
   let exiting=false;
   const exit=async()=>{
     if(exiting)return;
     exiting=true;
     this.#lose();
     let clean=true;
     try{
       await Promise.allSettled([...this.#spoolReaders]);
       const start=await owner;
       if(!start&&this.#profile)clean=false;
       if(start){
         await this.#sweep({ownerIdentity:{pid:child.pid,start},strict:true});
         if(this.#profile&&await lstat(this.#profile).catch(error=>{
           if(error.code!=="ENOENT")throw error;
         }))clean=false;
       }
     }catch{clean=false;}
     ended.resolve(clean);
     this.emit("exit",clean);
   };
   child.once("error",exit);
   child.once("exit",exit);
   this.#wire=channel(child.stdout,child.stdin,{
     generation:this.#generation,receive:(frame,release)=>this.#receive(frame,release,owner),
     loss:()=>this.#lose(!this.#draining)
   });
   this.#wire.send(Kind.HELLO,{versions:[1],workerKind:"browser",capabilities:[capability],credit,maxPayload:MAX_PAYLOAD,clock});
   const cancel=()=>this.#lose(true);
   const timer=setTimeout(cancel,3000);
   options.signal?.addEventListener("abort",cancel,{once:true});
   try{await ready.promise;}finally{clearTimeout(timer);options.signal?.removeEventListener("abort",cancel);}
   return this.request("open",args,options);
 }
 #accepted=false;
 #receive(frame,release,owner){
   const {kind,id,payload}=frame;
   if(!this.#accepted){
     requireProtocol(kind===Kind.HELLO_ACK&&payload.accepted===true&&payload.version===1&&
       payload.workerKind==="browser"&&payload.clock===clock&&payload.capabilities?.includes?.(capability),"BAD_HANDSHAKE");
     this.#wire.establish(payload);
     this.#accepted=true;
     this.#ready.resolve();
     return;
   }
   if(kind===Kind.GOODBYE){
     if(!this.#draining)this.#wire.send(Kind.GOODBYE);
     this.#draining=true;
     this.#wire.end();
     return;
   }
   if(kind===Kind.ERROR){
     if(id===0n)this.#lose(true);
     else this.#pending.get(id)?.settle({status:"FAILED",dispatched:"unknown"});
     return;
   }
   if(kind===Kind.EVENT){
     requireProtocol(typeof payload.event==="string"&&object(payload.data));
     if(payload.event==="profile"){
       requireProtocol(!this.#profile&&typeof payload.data.name==="string"&&workerProfileName.test(payload.data.name));
       this.#profile=join(root,payload.data.name);
       this.#profileReady=this.#verifyProfile(this.#profile,owner);
     }else if(payload.event==="decision_required")this.#decide(payload.data);
     else if(payload.event==="binding_ended")this.emit("bindingEnded");
     else if(payload.event==="pages")this.emit("pages",payload.data.pageIds);
     else if(payload.event==="diagnostic")try{this.#diagnostic?.({kind:"browser_worker",reason:"browser_diagnostic"});}catch{}
     release();
     return;
   }
   requireProtocol(kind===Kind.RESPONSE&&typeof payload.status==="string"&&
     (payload.result===undefined||object(payload.result))&&(payload.spool===undefined||object(payload.spool))&&
     !(payload.result&&payload.spool));
   const item=this.#pending.get(id);
   if((!item||item.terminal)&&this.#late<MAX_U64)this.#late++;
   if(item?.terminal){release();return;}
   if(item){
     item.terminal=true;
     item.responseReceived();
   }
   if(!payload.spool){
     item?.settle(payload.status==="OK"?payload:{status:payload.status,
       dispatched:["BUSY","DRAINING"].includes(payload.status)||
         payload.status==="DEADLINE_EXCEEDED"&&payload.result?.dispatched===false?false:"unknown"});
     release();
     return;
   }
   const reader=(async()=>{
     try{
       requireProtocol(payload.status==="OK"&&await this.#profileReady);
       const result=await readResult(this.#profile,payload.spool,this.#generation,!item);
       item?.settle({status:"OK",result});
     }catch{this.#lose(true);}
     finally{release();}
   })();
   this.#spoolReaders.add(reader);
   void reader.finally(()=>this.#spoolReaders.delete(reader));
 }
 #profileReady;
 async #verifyProfile(directory,owner){
   try{
     const stat=await lstat(directory);
     const marker=await readFile(join(directory,ownerMarker),"utf8");
     return stat.isDirectory()&&stat.uid===process.getuid()&&
       marker===this.#child.pid+" "+await owner+"\n";
   }catch{return false;}
 }
 #decide({kind,target,correlation,expires}){
   if(this.#closing||this.#draining||this.#decisionCount>=decisionLimit||!decimal(correlation)||
      !decimal(expires)||BigInt(expires)<=now()||BigInt(expires)>now()+4100n||!object(target))return;
   let decide;
   if(kind==="destination"&&typeof target.hostname==="string"&&target.hostname.length<=253&&
      Number.isInteger(target.port)&&target.port>=1&&target.port<=65535)
     decide=()=>this.#policy.resolveDestination?.(target.hostname,{publicContext:true,all:true});
   else if(kind==="registered_origin"&&typeof target.origin==="string"&&target.origin.length<=2048)
     decide=()=>this.#policy.registeredOrigin?.(target.origin);
   else return;
   if(BigInt(correlation)<=this.#lastCorrelation)return;
   this.#lastCorrelation=BigInt(correlation);
   this.#decisionCount++;
   const deadline=BigInt(expires);
   const signal=this.#decisionAbort.signal;
   let timer, abort;
   void Promise.race([
     Promise.resolve().then(decide).catch(()=>undefined),
     new Promise(resolve=>{
       abort=()=>resolve(undefined);
       signal.addEventListener("abort",abort,{once:true});
       timer=setTimeout(abort,Number(deadline-now()));
     })
   ]).then(value=>{
     if(deadline<=now()||this.#lost||this.#closing)return;
     // A registry callback failure must leave the worker parked until it denies.
     if(kind==="registered_origin"&&!decisionValue(kind,value))return;
     return this.#request("decision",{correlation,value:decisionValue(kind,value)?value:null},deadline);
   }).finally(()=>{
     clearTimeout(timer);
     signal.removeEventListener("abort",abort);
     this.#decisionCount--;
   });
 }
 request(op,args,{deadlineMs=30000,signal}={}){
   if(op==="decision")throw Error("Reserved worker operation");
   if(!Number.isSafeInteger(deadlineMs)||deadlineMs<1||deadlineMs>2147482647)throw Error("Invalid worker deadline");
   return this.#request(op,args,now()+BigInt(deadlineMs),signal);
 }
 #request(operation,args,deadline,signal){
   if(this.#lost||!this.#accepted)return Promise.resolve({status:"WORKER_LOST",dispatched:false});
   if(deadline<=now())return Promise.resolve({status:"DEADLINE_EXCEEDED",dispatched:false});
   if(this.#draining||this.#closing&&operation!=="close")return Promise.resolve({status:"DRAINING",dispatched:false});
   if(signal?.aborted)return Promise.resolve({status:"CANCELLED",dispatched:false});
   if(this.#pending.size>=appLimit&&operation!=="decision"&&operation!=="close")
     return Promise.resolve({status:"BUSY",dispatched:false});
   if(this.#lastId===MAX_U64){this.#lose(true);return Promise.resolve({status:"WORKER_LOST",dispatched:false});}
   const id=++this.#lastId;
   return new Promise(resolve=>{
     let sent=false, remove, timer;
     const settle=value=>{
       if(!this.#pending.delete(id))return;
       clearTimeout(timer);
       signal?.removeEventListener("abort",cancel);
       resolve(value);
     };
     const stop=status=>{
       if(!sent)try{remove?.();}catch{this.#lose(true);}
       settle({status,dispatched:sent?"unknown":false});
       if(sent)try{this.#wire.send(Kind.CANCEL,{},id);}catch{this.#lose(true);}
     };
     const cancel=()=>stop("CANCELLED");
     timer=setTimeout(()=>stop("DEADLINE_EXCEEDED"),Math.max(1,Number(deadline-now())));
     const responseReceived=()=>{
       clearTimeout(timer);
       timer=setTimeout(()=>this.#lose(true),5000);
     };
     this.#pending.set(id,{settle,responseReceived,dispatched:()=>sent?"unknown":false});
     signal?.addEventListener("abort",cancel,{once:true});
     try{
       remove=this.#wire.send(Kind.REQUEST,{operation,args},id,deadline,()=>{
         sent=true;
         clearTimeout(timer);
         timer=setTimeout(()=>{
           stop("WORKER_LOST");
           this.#lose(true);
         },Math.max(1,Number(deadline-now())+this.#deadlineGraceMs));
       });
     }catch(error){
       settle({status:"FAILED",dispatched:sent?"unknown":false});
       if(error.code!=="PAYLOAD_TOO_LARGE")this.#lose(true);
     }
   });
 }
 #lose(kill=false){
   if(this.#lost)return;
   this.#lost=true;
   this.#decisionAbort.abort();
   this.#wire?.stop();
   this.#ready?.reject(Error("WORKER_LOST"));
   for(const item of this.#pending.values())item.settle({status:"WORKER_LOST",dispatched:item.dispatched()});
   if(kill)this.#child?.kill("SIGKILL");
 }
 close(){
   if(this.#closing)return this.#closing;
   this.#closing=Promise.resolve().then(async()=>{
     if(!this.#child)return true;
     if(!this.#lost&&this.#accepted&&!this.#draining){
       const deadline=now()+1800n;
       await this.#request("close",{phase:"snapshot"},deadline);
       await this.#request("close",{phase:"dispose"},deadline);
       this.#draining=true;
       this.#wire.send(Kind.GOODBYE);
     }
     const timer=setTimeout(()=>this.#child.kill("SIGKILL"),1000);
     try{return await this.#ended.promise;}finally{clearTimeout(timer);}
   });
   return this.#closing;
 }
}
