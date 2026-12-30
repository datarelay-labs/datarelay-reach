// One universal binding over 60 minutes, with a baseline 20/40/60-second
// operation cadence. Captures are 0.1–2 MiB, every 2–5 minutes in a repeating
// cadence. Each is fully delivered immediately, so the existing oldest-delivered
// eviction policy applies. Share delays are configurable below (ordinary 4–20
// minutes, with 30-minute re-reads for the first and seventh captures). No
// share is scheduled beyond the modeled hour. A read at the exact deadline
// is expired, as it is in the production store.
// Three 1/12/32 MiB files are downloaded and fetched in 512 KiB chunks, up to
// eight chunks per operation, then removed on complete delivery. Candidate caps
// preserve the existing 30-minute absolute default or match longer idle TTLs.
// This is deterministic workload sizing, not a production traffic estimate.
// A sustained two-minute capture cadence could evict an earlier share before
// its deadline. The eight-item bound still applies regardless of idle TTL.
import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {mkdtempSync,readdirSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileChunk,fileLimits} from "./file_spool.mjs";
import {captureArtifactLimits,createSessionArtifacts} from "./session_artifacts.mjs";

const minute=60_000,MiB=1024*1024;
const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
const origin="https://fixture.invalid";
const verify=async()=>({authenticated:true});
const capture=(store,bytes=png)=>store.store(bytes,"page");
const download=(store,bytes)=>{
 const file=store.receiveOriginal({url:origin+"/file",kind:"link",mime_type:"application/octet-stream"},"dash",bytes.length);
 assert.equal(file.append(bytes).status,"OK");
 return file.finish();
};
function makeStore(t,limits){
 const directory=mkdtempSync(join(tmpdir(),"isoc-lifetime-"));
 const store=createSessionArtifacts({origin,verify,limits,evictDelivered:true,spool:{directory,usage:()=>({binding:0,global:0})}});
 t.after(()=>{store.close();rmSync(directory,{recursive:true,force:true});});
 return {store,directory};
}

async function measure(t,idle,absolute,{shareDelays=[30*minute,4*minute,9*minute,14*minute,20*minute]}={}){
 t.mock.timers.enable({apis:["Date","setTimeout"]});
 const {store}=makeStore(t,{...fileLimits,ttl:idle*minute,maxLifetime:absolute*minute});
 // A capture the store evicted and named in a later capture's result was announced to the client (C-07); only an
 // eviction nobody was told about is a loss.
 const lost=new Set(),announced=new Set(),events=[];
 let announcedLost=0;
 const peaks={captureItems:0,captureBytes:0,items:0,bytes:0};
 let rejections=0;
 const add=(time,run)=>events.push({time,run});
 for(let time=0,i=0;time<60*minute;i++){
   const captureIndex=i;
   const size=Math.round([0.1,0.75,2,1.5,0.5][i%5]*MiB);
   let id;
   const read=async()=>{
     if(id&&(await store.read(id)).status==="OK")return;
     if(id&&announced.has(id))announcedLost++;else lost.add("capture "+captureIndex);
   };
   add(time,async()=>{
     const bytes=Buffer.alloc(size);
     png.copy(bytes);
     const result=capture(store,bytes);
     if(result.status==="ARTIFACT_LIMIT")rejections++;
     else assert.equal(result.status,"OK");
     id=result.data?.id;
     for(const evicted of result.data?.evicted_artifact_ids??[])announced.add(evicted);
     await read();
   });
   const share=time+(i===0||i===6?shareDelays[0]:shareDelays[1+i%(shareDelays.length-1)]);
   if(share<=60*minute)add(share,read);
   time+=[5,4,5,2,5,4,5,5][i%8]*minute;
 }
 const files=new Map([[3*minute,1],[23*minute,12],[43*minute,32]]);
 // File work starts at the next scheduled operation at or after its target.
 let pending=null;
 for(let time=0,i=0;time<=60*minute;time+=[20,40,60][i++%3]*1000){
   const operationTime=time;
   add(time,async()=>{
     const next=files.entries().next().value;
     if(next&&operationTime>=next[0]){
       assert.equal(pending,null);
       files.delete(next[0]);
       const result=download(store,Buffer.alloc(next[1]*MiB));
       assert.equal(result.status,"OK");
       pending={...result.data,offset:0};
       return;
     }
     for(let chunk=0;pending&&chunk<8;chunk++){
       const read=await store.read(pending.id,{offset:pending.offset});
       if(read.status!=="OK"){lost.add(pending.id);pending=null;break;}
       pending.offset+=read.data.bytes.length;
       if(pending.offset===pending.bytes)pending=null;
     }
   });
 }
 let previous=0;
 for(const {time,run} of events.sort((a,b)=>a.time-b.time)){
   t.mock.timers.tick(time-previous);
   previous=time;
   await run();
   const artifacts=(await store.list()).data.artifacts;
   const captures=artifacts.filter(item=>item.uri.startsWith("isoc-artifact://capture/"));
   const bytes=items=>items.reduce((sum,item)=>sum+item.bytes,0);
   peaks.captureItems=Math.max(peaks.captureItems,captures.length);
   peaks.captureBytes=Math.max(peaks.captureBytes,bytes(captures));
   peaks.items=Math.max(peaks.items,artifacts.length);
   peaks.bytes=Math.max(peaks.bytes,bytes(artifacts));
 }
 assert.equal(files.size,0);
 assert.equal(pending,null);
 return {idle,absolute,lost:lost.size,announced_lost:announcedLost,...peaks,rejections};
}

test("measure bounded artifact lifetime over a 60-minute workflow",async t=>{
 const results=[];
 for(const idle of [5,10,15,30,60]){
   await t.test(idle+" minute idle",async candidate=>{
     const row=await measure(candidate,idle,Math.max(30,idle));
     assert.ok(row.captureItems<=captureArtifactLimits.maxItems);
     assert.ok(row.captureBytes<=captureArtifactLimits.maxStoredBytes);
     results.push(row);
     candidate.diagnostic(JSON.stringify(row));
   });
 }
 const chosen=results.find(row=>row.lost===0&&row.rejections===0);
 assert.equal(chosen?.idle,60);
 assert.equal(chosen.absolute,60);
});

test("capture and file reads refresh to the absolute cap and expiry releases quota",async t=>{
 t.mock.timers.enable({apis:["Date","setTimeout"],now:0});
 const {store,directory}=makeStore(t,{...fileLimits,ttl:100,maxLifetime:250});
 const image=capture(store).data,file=download(store,Buffer.alloc(32)).data;
 for(const elapsed of [80,80,80]){
   t.mock.timers.tick(elapsed);
   const expected=new Date(Math.min(Date.now()+100,250)).toISOString();
   assert.equal((await store.read(image.id)).data.metadata.expires_at,expected);
   assert.equal((await store.read(file.id,{offset:0,limit:1})).data.metadata.expires_at,expected);
 }
 t.mock.timers.tick(10);
 assert.equal(store.fileUsage().binding,0);
 assert.deepEqual(readdirSync(directory),[]);
 assert.deepEqual((await store.list()).data.artifacts,[]);
 for(const {id,uri} of [image,file]){
   const expired=await store.read(id);
   assert.equal(expired.status,"ARTIFACT_EXPIRED");
   assert.equal(expired.expired_at,new Date(250).toISOString());
   assert.ok(uri.startsWith("isoc-artifact://"+expired.kind+"/"));
 }
 for(let i=0;i<8;i++)assert.equal(capture(store).status,"OK");
 const complete=download(store,Buffer.alloc(1)).data;
 assert.equal((await store.read(complete.id,{offset:0})).status,"OK");
 // A delivered file stays readable for a retry until its window ends, then reports that it expired.
 assert.equal((await store.read(complete.id)).status,"OK");
 t.mock.timers.tick(fileLimits.redelivery);
 assert.equal((await store.read(complete.id)).status,"ARTIFACT_EXPIRED");
});

test("expiry records are binding-private, bounded and cleared on logout or close",async t=>{
 t.mock.timers.enable({apis:["Date","setTimeout"],now:0});
 const limits={...fileLimits,ttl:100,maxLifetime:90};
 const {store}=makeStore(t,limits);
 const {store:other}=makeStore(t,limits);
 const ids=[];
 for(let i=0;i<65;i++){
   const artifact=capture(store).data;
   assert.equal(artifact.expires_at,new Date(Date.now()+90).toISOString());
   ids.push(artifact.id);
   t.mock.timers.tick(90);
 }
 const absent={status:"NOT_OBSERVED"};
 assert.deepEqual(await store.read(ids[0]),absent);
 for(const id of ids.slice(1))assert.equal((await store.read(id)).status,"ARTIFACT_EXPIRED");
 assert.deepEqual(await other.read(ids.at(-1)),absent);
 assert.deepEqual(await store.read(randomUUID()),absent);
 store.clear(); // Logout and grant replacement clear this store.
 assert.deepEqual(await store.read(ids.at(-1)),absent);
 const id=capture(store).data.id;
 t.mock.timers.tick(90);
 assert.equal((await store.read(id)).status,"ARTIFACT_EXPIRED");
 store.close();
 assert.deepEqual(await store.read(id),{status:"AUTH_REQUIRED"});
});

test("expiry, refresh and close clear unref'd timers",async t=>{
 let now=0;
 const pending=new Set();
 t.mock.method(Date,"now",()=>now);
 t.mock.method(globalThis,"setTimeout",(callback,delay)=>{
   const timer={callback,delay,unref:t.mock.fn()};
   pending.add(timer);
   return timer;
 });
 t.mock.method(globalThis,"clearTimeout",timer=>pending.delete(timer));
 const {store}=makeStore(t,{...fileLimits,ttl:100,maxLifetime:250});
 const id=capture(store).data.id;
 const [initial]=pending;
 assert.equal(initial.delay,100);
 assert.equal(initial.unref.mock.callCount(),1);
 now=80;
 await store.read(id);
 assert.equal(pending.has(initial),false);
 const [refreshed]=pending;
 assert.equal(refreshed.delay,100);
 assert.equal(refreshed.unref.mock.callCount(),1);
 now=180;
 refreshed.callback();
 assert.equal(pending.size,0);
 assert.equal((await store.read(id)).status,"ARTIFACT_EXPIRED");
 capture(store);
 assert.equal(pending.size,1);
 store.close();
 assert.equal(pending.size,0);
});

test("existing lifetime environment variables retain positive safe-integer validation",async t=>{
 const keys=["ISOC_FILE_TTL_MS","ISOC_FILE_MAX_LIFETIME_MS"];
 const originals=keys.map(key=>process.env[key]);
 t.after(()=>keys.forEach((key,index)=>{
   if(originals[index]===undefined)delete process.env[key];
   else process.env[key]=originals[index];
 }));
 let variant=0;
 const load=async()=>(await import("./file_spool.mjs?lifetime-test="+variant++)).fileLimits;
 keys.forEach(key=>delete process.env[key]);
 const defaults=await load();
 assert.deepEqual([defaults.ttl,defaults.maxLifetime],[3600000,3600000]);
 process.env.ISOC_FILE_TTL_MS="2300";
 process.env.ISOC_FILE_MAX_LIFETIME_MS="1200";
 const overrides=await load();
 assert.deepEqual([overrides.ttl,overrides.maxLifetime],[2300,1200]);
 for(const key of keys){
   for(const value of ["0","-1","1.5","9007199254740992","bogus"]){
     process.env[key]=value;
     await assert.rejects(load(),/Invalid file transfer limit/);
   }
   delete process.env[key];
 }
});
