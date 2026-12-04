// Private per-native-binding Rust execution candidate. The existing trusted
// Electron/JS host owns all native identity and authentication state. This
// process protocol is not an HTTP endpoint or a user login interface.
import {spawn} from "node:child_process";
import {fileURLToPath} from "node:url";
import {access,lstat} from "node:fs/promises";
import {constants} from "node:fs";
const binaries=new Map(["debug","release"].map(profile=>[
 profile,fileURLToPath(new URL(`../rust-core/target/${profile}/native_execution`,import.meta.url))
]));
const MAX_FRAME=65536;
const fixed=new Set(["status","current_user","logout","dispose"]);
const tools=new Set(["auth_status","authenticate","logout","search_operations","describe_operation","execute_operation"]);
const statuses=new Set(["OK","INVALID_INPUT","UNVERIFIED_OPERATION","AUTH_REQUIRED","UPSTREAM_ERROR","UPSTREAM_TIMEOUT","LIMIT_EXCEEDED","OUTCOME_UNKNOWN"]);
const fail=status=>({status});
const decoder=new TextDecoder("utf-8",{fatal:true});
// Startup check of the fixed repository binary only, not a login check.
export async function checkRustExecution(profile="debug"){
 const binary=binaries.get(profile);
 if(!binary)return false;
 try{const st=await lstat(binary);if(!st.isFile()||st.isSymbolicLink())return false;await access(binary,constants.X_OK);return true;}catch{return false;}
}
export async function openRustExecution(binding,{initiallyAuthenticated=true,onInvalidated=()=>{},callTimeoutMs=100000,profile="debug"}={}){
 const binary=binaries.get(profile);
 if(!await checkRustExecution(profile))throw Error("Native execution unavailable");
 if(typeof initiallyAuthenticated!=="boolean"||typeof onInvalidated!=="function"||!Number.isSafeInteger(callTimeoutMs)||callTimeoutMs<1||callTimeoutMs>120000)throw Error("Invalid trusted execution configuration");
 const {createProofCommands}=await import("./proof_commands.mjs");
 const commands=createProofCommands(binding);
 const child=spawn(binary,[initiallyAuthenticated?"--verified-binding":"--anonymous-fixture"],{stdio:["pipe","pipe","ignore"],env:{LANG:"C"}});
 let started=false,terminal=false,terminating=false,closing=false,notified=false,exited=false,pending=null,next=0,closePromise,startTimer;
 let readyResolve,readyReject;const ready=new Promise((resolve,reject)=>{readyResolve=resolve;readyReject=reject;});
 let exitResolve;const exit=new Promise(resolve=>{exitResolve=resolve;});
 function kill(){if(!exited)try{child.kill("SIGKILL");}catch{}}
 function invalidate(reason){if(!notified&&!closing){notified=true;try{onInvalidated(reason);}catch{}}}
 function finish(body){if(!pending)return;const p=pending;pending=null;clearTimeout(p.timer);p.resolve(body);}
 function abort(reason){terminal=true;clearTimeout(startTimer);if(!started)readyReject(Error("Native execution unavailable"));
  finish(fail(pending?.tool==="logout"?"OUTCOME_UNKNOWN":reason==="UPSTREAM_TIMEOUT"?reason:"UPSTREAM_ERROR"));
  kill();invalidate(reason);
 }
 child.once("error",()=>abort("UPSTREAM_ERROR"));child.stdin.on("error",()=>{if(!closing&&!terminal)abort("UPSTREAM_ERROR");});
 child.once("close",code=>{exited=true;exitResolve(code);if(!terminal&&!closing)abort("UPSTREAM_ERROR");else if(pending)finish(fail(pending.tool==="logout"?"OUTCOME_UNKNOWN":"AUTH_REQUIRED"));});
 function send(text){return new Promise((resolve,reject)=>{if(exited||child.stdin.destroyed)return reject(Error("Native runtime closed"));child.stdin.write(text,e=>e?reject(e):resolve());});}
 async function frame(line){
  if(line[0]!==64){const cmd=decoder.decode(line);if(!fixed.has(cmd)||!started||(!pending&&!closing&&cmd!=="dispose"))throw Error("Invalid native proof frame");
   if((cmd==="logout"||cmd==="dispose")&&!terminating){terminating=true;if(!closing)try{onInvalidated(cmd==="logout"?"LOGOUT_START":"CLEANUP_START");}catch{}}
   const outcome=await commands.command(cmd);if(!exited)await send(outcome+"\n");return;
  }
  const v=JSON.parse(decoder.decode(line.subarray(1)));
  if(v?.type==="ready"&&!started&&!terminal&&Object.keys(v).length===1){started=true;clearTimeout(startTimer);readyResolve();return;}
  if(v?.type==="closed"&&typeof v.disposed==="boolean"&&Object.keys(v).length===2){terminal=true;child.stdin.end();invalidate("EXPIRED");return;}
  if(v?.type!=="result"||!pending||v.id!==pending.id||typeof v.terminal!=="boolean"||typeof v.disposed!=="boolean"||!statuses.has(v.result?.status)||Object.keys(v).length!==5)throw Error("Invalid native execution result");
  const tool=pending.tool;terminal=v.terminal;finish(v.result);
  if(terminal){child.stdin.end();invalidate(tool==="logout"?"LOGOUT":"EXPIRED");}
 }
 void (async()=>{
  let buffer=Buffer.alloc(0);
  for await(const chunk of child.stdout){
   let begin=0;while(begin<chunk.length){const i=chunk.indexOf(10,begin),end=i<0?chunk.length:i;
    if(buffer.length+end-begin>MAX_FRAME+1)throw Error("Native execution frame too large");
    buffer=Buffer.concat([buffer,chunk.subarray(begin,end)]);if(i<0)break;
    if(!buffer.length)throw Error("Empty native execution frame");await frame(buffer);buffer=Buffer.alloc(0);begin=i+1;
   }
  }
  if(buffer.length)throw Error("Incomplete native execution frame");
 })().catch(()=>{if(!closing&&!terminal)abort("UPSTREAM_ERROR");});
 startTimer=setTimeout(()=>abort("UPSTREAM_TIMEOUT"),5000);
 function close(){
  if(!closePromise){closing=true;closePromise=(async()=>{
   if(!exited&&!terminal){if(pending){finish(fail(pending.tool==="logout"?"OUTCOME_UNKNOWN":"AUTH_REQUIRED"));kill();}else try{await send('@{"type":"close"}\n');}catch{kill();}}
   let timer;try{await Promise.race([exit,new Promise(resolve=>{timer=setTimeout(()=>{kill();resolve();},5000);})]);}finally{clearTimeout(timer);}
   if(!exited){let killTimer;try{await Promise.race([exit,new Promise(resolve=>{killTimer=setTimeout(resolve,1000);})]);}finally{clearTimeout(killTimer);}}
   terminal=true;clearTimeout(startTimer);const disposed=await commands.dispose();
   if(!exited||disposed!=="disposed")throw Error("Native execution cleanup incomplete");
  })();}
  return closePromise;
 }
 try{await ready;}catch(e){try{await close();}catch{const failure=Error("Native execution cleanup incomplete");failure.code="NATIVE_CLEANUP_INCOMPLETE";throw failure;}throw e;}
 async function invoke(tool,args={}){
  if(closing||terminal||terminating||exited)return fail("AUTH_REQUIRED");if(pending)return fail("LIMIT_EXCEEDED");
  if(typeof tool!=="string"||tool.length>128)return fail("UNVERIFIED_OPERATION");
  if(!tools.has(tool))tool="unknown";
  let wire;try{wire=JSON.stringify({type:"call",id:next+1,tool,args});if(Buffer.byteLength(wire)>MAX_FRAME)return fail("INVALID_INPUT");}catch{return fail("INVALID_INPUT");}
  return new Promise(resolve=>{const id=++next;pending={id,tool,resolve,timer:setTimeout(()=>abort("UPSTREAM_TIMEOUT"),callTimeoutMs)};void send("@"+wire+"\n").catch(()=>abort("UPSTREAM_ERROR"));});
 }
 return Object.freeze({invoke,close,active:()=>!closing&&!terminal&&!terminating&&!exited});
}
