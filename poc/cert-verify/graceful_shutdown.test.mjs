import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {installGracefulShutdown} from "./graceful_shutdown.mjs";

function fakeProcess(){
 const target=new EventEmitter(),exits=[];
 target.exit=code=>{exits.push(code);};
 return {target,exits};
}
const settle=()=>new Promise(resolve=>setImmediate(resolve));

test("a stop signal closes the runtime once, waits for cleanup, then exits cleanly",async()=>{
 const {target,exits}=fakeProcess();
 let closes=0,release;
 const results=[];
 const runtime={close:()=>{closes++;return new Promise(resolve=>{release=resolve;});}};
 installGracefulShutdown(runtime,{process:target,onResult:value=>results.push(value)});
 target.emit("SIGTERM");
 target.emit("SIGINT");
 target.emit("SIGTERM");
 await settle();
 assert.equal(closes,1);
 assert.deepEqual(exits,[]);
 release();
 await settle();
 assert.deepEqual(exits,[0]);
 assert.deepEqual(results,[{signal:"SIGTERM",exit_code:0}]);
 target.emit("SIGINT");
 await settle();
 assert.equal(closes,1);
 assert.deepEqual(exits,[0]);
});

test("failed or hung cleanup exits non-zero without leaking error detail",async()=>{
 const failing=fakeProcess(),failures=[];
 installGracefulShutdown({close:async()=>{throw Error("session-token-abc");}},{process:failing.target,onResult:value=>failures.push(value)});
 failing.target.emit("SIGTERM");
 await settle();
 assert.deepEqual(failing.exits,[1]);
 assert.deepEqual(failures,[{signal:"SIGTERM",exit_code:1,reason:"CLOSE_FAILED"}]);
 assert.ok(!JSON.stringify(failures).includes("session-token-abc"));

 const coded=fakeProcess(),codedResults=[];
 installGracefulShutdown({close:async()=>{throw Object.assign(Error("token=abc"),{code:"RUNTIME_CLEANUP_INCOMPLETE"});}},{process:coded.target,onResult:value=>codedResults.push(value)});
 coded.target.emit("SIGTERM");
 await settle();
 assert.deepEqual(codedResults,[{signal:"SIGTERM",exit_code:1,reason:"RUNTIME_CLEANUP_INCOMPLETE"}]);

 const hung=fakeProcess(),hungResults=[];
 installGracefulShutdown({close:()=>new Promise(()=>{})},{process:hung.target,timeoutMs:25,onResult:value=>hungResults.push(value)});
 hung.target.emit("SIGINT");
 await new Promise(resolve=>setTimeout(resolve,80));
 assert.deepEqual(hung.exits,[1]);
 assert.deepEqual(hungResults,[{signal:"SIGINT",exit_code:1,reason:"TIMEOUT"}]);
});

test("an onResult failure cannot prevent exit, dispose removes handlers, and bad configuration is refused",async()=>{
 const {target,exits}=fakeProcess();
 const handle=installGracefulShutdown({close:async()=>{}},{process:target,onResult:()=>{throw Error("log sink down");}});
 assert.equal(target.listenerCount("SIGTERM"),1);
 assert.equal(target.listenerCount("SIGINT"),1);
 assert.equal(await handle.stop("MANUAL"),0);
 assert.deepEqual(exits,[0]);
 handle.dispose();
 assert.equal(target.listenerCount("SIGTERM"),0);
 assert.equal(target.listenerCount("SIGINT"),0);
 for(const bad of [[null,{}],[{},{}],[{close(){}},{timeoutMs:0}],[{close(){}},{timeoutMs:300001}],
     [{close(){}},{signals:[]}],[{close(){}},{signals:["not-a-signal"]}],[{close(){}},{process:{}}]])
   assert.throws(()=>installGracefulShutdown(bad[0],{process:fakeProcess().target,...bad[1]}),/Trusted shutdown configuration required/);
});
