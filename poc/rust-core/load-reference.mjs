// Offline synthetic load. Worker threads model CPU parallelism, not HTTP requests.
import {Worker,isMainThread,parentPort,workerData} from "node:worker_threads";
import {performance} from "node:perf_hooks";
import assert from "node:assert/strict";
function project(raw){
 if(Buffer.byteLength(raw)>262144)throw Error("oversize");
 const d=JSON.parse(raw)?.data;
 if(!d||typeof d!=="object"||Array.isArray(d)||![0,1].includes(d.is_dark_site))throw Error("invalid");
 return {is_dark_site:d.is_dark_site===1};
}
if(!isMainThread){
 const {size,count,gate}=workerData;
 const input=JSON.stringify({data:{is_dark_site:1,extra:"x".repeat(size)}});
 for(let i=0;i<100;i++)project(input);
 const times=new Float64Array(count);
 parentPort.postMessage("ready");Atomics.wait(gate,0,0);
 for(let i=0;i<count;i++){
   const t=performance.now();const out=project(input);assert.equal(out.is_dark_site,true);times[i]=(performance.now()-t)*1000;
 }
 parentPort.postMessage(times,[times.buffer]);
}else{
 const [workers,size,count]=process.argv.slice(2).map(Number);
 assert.ok([1,4,16].includes(workers)&&[128,65536].includes(size)&&count%workers===0);
 const gate=new Int32Array(new SharedArrayBuffer(4));
 const jobs=Array.from({length:workers},()=>{
   const worker=new Worker(new URL(import.meta.url),{workerData:{size,count:count/workers,gate}});
   let markReady,finish,fail;
   const ready=new Promise(r=>markReady=r),result=new Promise((r,j)=>{finish=r;fail=j});
   worker.on("message",msg=>msg==="ready"?markReady():finish(msg));
   worker.on("error",e=>{markReady();fail(e);});
   worker.on("exit",code=>{if(code!==0){markReady();fail(Error("Worker failed"));}});
   return {ready,result};
 });
 const done=Promise.all(jobs.map(j=>j.result));
 await Promise.all(jobs.map(j=>j.ready));const start=performance.now();
 Atomics.store(gate,0,1);Atomics.notify(gate,0,workers);
 const groups=await done;const wall=performance.now()-start;
 const latency=groups.flatMap(g=>Array.from(g)).sort((a,b)=>a-b);assert.equal(latency.length,count);
 const q=p=>latency[Math.ceil(count*p/100)-1];
 console.log(JSON.stringify({workers,bytes:Buffer.byteLength(JSON.stringify({data:{is_dark_site:1,extra:"x".repeat(size)}})),count,wall_ms:wall,ops_s:count*1000/wall,p50_us:q(50),p95_us:q(95),p99_us:q(99)}));
}
