import test from "node:test";
import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {mkdtemp,readdir,rm,stat,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {createFileSpool,downloadMime,safeLeaf} from "./file_spool.mjs";
import {sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";

test("opaque staged bytes are hashed, read by range, isolated, and kept for redelivery after delivery",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 assert.equal((await stat(spool.directory)).mode&0o777,0o700);
 let auth=true;
 const store=createSessionArtifacts({origin:"https://example.test",verify:async()=>({authenticated:auth}),spool});
 const other=createSessionArtifacts({origin:"https://example.test",verify:async()=>({authenticated:true})});
 t.after(()=>store.close());
 const bytes=Buffer.from([0,255,0,110]);
 const input={upload_id:randomUUID(),name:"résumé.bin",mime_type:"application/custom",total_bytes:4,
   sha256:createHash("sha256").update(bytes).digest("hex")};
 const put=(offset,data)=>store.put({...input,offset,data_base64:data.toString("base64")});
 assert.equal((await put(0,bytes.subarray(0,2))).status,"OK");
 // A part that does not fit says where the upload stands and takes nothing away. A part that comes again because its answer was
 // lost is answered as before; other bytes at a place that is taken are refused.
 const stands={upload_id:input.upload_id,next_offset:2};
 assert.deepEqual(await put(3,bytes.subarray(3)),{status:"INVALID_OFFSET",data:stands});
 assert.deepEqual(await put(0,bytes.subarray(0,2)),{status:"OK",data:{...stands,complete:false}});
 assert.deepEqual(await put(0,Buffer.from([9,9])),{status:"INVALID_INPUT",data:stands});
 assert.deepEqual(await put(1,bytes.subarray(1,2)),{status:"OK",data:{...stands,complete:false}});
 const {data:item}=await put(2,bytes.subarray(2));
 assert.deepEqual((await put(2,bytes.subarray(2))).data,item,"the answer to the last part can be asked for again");
 assert.equal(item.name,input.name);
 assert.equal(item.sha256,input.sha256);
 assert.equal((await other.read(item.id)).status,"NOT_OBSERVED");
 auth=false;
 assert.equal((await store.list()).status,"AUTH_REQUIRED");
 auth=true;
 assert.deepEqual((await store.list()).data.artifacts,[item]);
 const tail=await store.read(item.id,{offset:2,limit:2,deferDelivery:true});
 assert.deepEqual(tail.data.bytes,bytes.subarray(2));
 tail.acknowledge(2,2);
 const head=await store.read(item.id,{offset:0,limit:2,deferDelivery:true});
 head.acknowledge(0,2);
 // Delivery is not the client's receipt: a lost response can fetch the same bytes again.
 const again=await store.read(item.id,{offset:0,limit:4});
 assert.equal(again.status,"OK");
 assert.deepEqual(again.data.bytes,bytes);
});

test("spool sweeps dead owners and preserves browser names separately from safe leaves",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 assert.deepEqual(await sweepStaleBrowserProfiles({root}),[]);
 await writeFile(join(spool.directory,".isoc-owner"),process.pid+" 0\n");
 assert.equal((await sweepStaleBrowserProfiles({root})).length,1);
 assert.equal(safeLeaf("../Résumé.zip"),"Résumé.zip");
 assert.deepEqual(downloadMime("test.zip","application/custom"),{mime_type:"application/custom",mime_source:"response"});
 assert.deepEqual(downloadMime("test.zip"),{mime_type:"application/zip",mime_source:"extension"});
 assert.deepEqual(downloadMime("test.unknown"),{mime_type:"application/octet-stream",mime_source:"fallback"});
});

test("file quota, item cap, bad digest, unsafe leaves and expiry produce typed outcomes and clean up",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root), second=await createFileSpool(root);
 const limits={file:4,binding:5,global:5,items:2,ttl:2000,maxLifetime:4000};
 const verify=async()=>({authenticated:true});
 const store=createSessionArtifacts({origin:"https://example.test",verify,spool,limits});
 const other=createSessionArtifacts({origin:"https://example.test",verify,spool:second,limits});
 t.after(()=>{store.close();other.close();});
 const payload=Buffer.from([255,0,7]);
 const description={name:"../résumé.zip",mime_type:"application/custom",total_bytes:payload.length,
   sha256:createHash("sha256").update(payload).digest("hex"),offset:0,data_base64:payload.toString("base64")};
 const put=(store,extra)=>store.put({upload_id:randomUUID(),...description,...extra});
 assert.equal((await put(store,{total_bytes:5})).status,"FILE_TOO_LARGE");
 assert.equal((await put(store,{sha256:"0".repeat(64)})).status,"FILE_HASH_MISMATCH");
 assert.equal((await put(store,{extra:"field"})).status,"INVALID_INPUT");
 const {data:item}=await put(store);
 assert.equal(item.name,description.name);
 assert.equal(item.name_adjusted,true);
 assert.equal((await put(store)).status,"FILE_QUOTA");
 assert.equal((await put(other)).status,"FILE_QUOTA");
 const partial=await put(store,{total_bytes:2,data_base64:"AA=="});
 assert.equal(partial.data.complete,false);
 assert.equal((await put(store,{total_bytes:0,data_base64:""})).status,"ARTIFACT_LIMIT");
 store.clear();
 assert.deepEqual((await readdir(spool.directory)).sort(),[".isoc-owner","browser"]);
 const {data:afterClear}=await put(other);
 assert.equal(afterClear.kind,"upload");
 const ttlStore=createSessionArtifacts({origin:"https://example.test",verify,spool,
   limits:{...limits,ttl:30,maxLifetime:100}});
 const partialExpiry=await put(ttlStore,{total_bytes:2,data_base64:"AA=="});
 assert.equal(partialExpiry.status,"OK");
 await new Promise(resolve=>setTimeout(resolve,60));
 assert.deepEqual((await readdir(spool.directory)).sort(),[".isoc-owner","browser"]);
 ttlStore.close();
});

test("a delivered file stays readable for a bounded retry window, then expires; quota and clear still reclaim it",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 // Mock clock: the window must not end between the lost response and the retry on a slow run.
 t.mock.timers.enable({apis:["Date","setTimeout"],now:0});
 const verify=async()=>({authenticated:true});
 const limits={file:4,binding:5,global:5,items:3,ttl:5000,maxLifetime:10000,redelivery:80};
 const store=createSessionArtifacts({origin:"https://example.test",verify,spool,limits});
 t.after(()=>store.close());
 const upload=bytes=>store.put({upload_id:randomUUID(),name:"r.bin",mime_type:"application/custom",
   total_bytes:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),offset:0,
   data_base64:bytes.toString("base64")});
 const bytes=Buffer.from([9,8,7]);
 const {data:item}=await upload(bytes);
 // The whole file goes out in one read, then the response is lost: the retry gets the same bytes.
 const first=await store.read(item.id,{offset:0,limit:4,deferDelivery:true});
 first.acknowledge(0,bytes.length);
 const retry=await store.read(item.id,{offset:0,limit:4,deferDelivery:true});
 assert.equal(retry.status,"OK");
 assert.deepEqual(retry.data.bytes,bytes);
 retry.acknowledge(0,bytes.length);
 assert.ok(Date.parse(retry.data.metadata.expires_at)<=Date.now()+limits.redelivery,"retry keeps the short window");
 // A delivered file is the first space given back when a new file needs it.
 const {data:next}=await upload(Buffer.from([1,2,3]));
 assert.equal(next.bytes,3);
 const gone=await store.read(item.id,{offset:0});
 assert.equal(gone.status,"ARTIFACT_EXPIRED");
 // An unread file is never reclaimed for another one.
 assert.equal((await upload(Buffer.from([4,5,6]))).status,"FILE_QUOTA");
 // When giving back delivered files would still not be enough, none is given back.
 const small=await upload(Buffer.from([1]));
 assert.equal(small.status,"OK");
 await store.read(small.data.id,{offset:0});
 assert.equal((await upload(Buffer.from([1,2,3]))).status,"FILE_QUOTA");
 assert.equal((await store.read(small.data.id,{offset:0})).status,"OK");
 // The window ends on its own.
 const read=await store.read(next.id,{offset:0,limit:4});
 assert.equal(read.status,"OK");
 t.mock.timers.tick(limits.redelivery+1);
 assert.equal((await store.read(next.id,{offset:0})).status,"ARTIFACT_EXPIRED");
 assert.deepEqual((await readdir(spool.directory)).sort(),[".isoc-owner","browser"]);
 // Clear removes a delivered file inside its window too.
 const {data:third}=await upload(Buffer.from([7]));
 await store.read(third.id,{offset:0});
 store.clear();
 assert.equal((await store.read(third.id,{offset:0})).status,"NOT_OBSERVED");
 assert.deepEqual((await readdir(spool.directory)).sort(),[".isoc-owner","browser"]);
});

test("download ingest moves opaque bytes, preserves names and rejects oversized files",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 const file=join(spool.downloads,randomUUID());
 const bytes=Buffer.from([255,20,1,0,0]);
 await writeFile(file,bytes);
 const store=createSessionArtifacts({origin:"https://example.test",verify:async()=>({authenticated:true}),spool,
   limits:{file:5,binding:8,global:10,items:2,ttl:5000,maxLifetime:10000}});
 t.after(()=>store.close());
 const saved=await store.ingest(file,"libellé.zip","application/custom");
 assert.equal(saved.status,"OK");
 assert.equal(saved.data.name,"libellé.zip");
 assert.equal(saved.data.mime_source,"response");
 assert.deepEqual(await readdir(spool.downloads),[]);
 assert.equal(saved.data.sha256,createHash("sha256").update(bytes).digest("hex"));
 await writeFile(file,Buffer.alloc(6));
 assert.equal((await store.ingest(file,"large.zip")).status,"FILE_TOO_LARGE");
});

test("native download failures and cancellation surface typed results and delete temporary files",async()=>{
 const {createBrowserFileTransfer,createDownloadResponses}=await import("./file_transfer.mjs");
 const {EventEmitter}=await import("node:events");
 const responses=createDownloadResponses(),context=new EventEmitter();
 const url="https://example.test/file";
 responses.note(url,"application/zip");
 let deleted=0,canceled=0;
 const transfer=createBrowserFileTransfer({ingest:async(_path,name,type)=>{
   assert.equal(name,"archive.zip");
   assert.equal(type,"application/zip");
   return {status:"FILE_TOO_LARGE"};
 }},responses,null,()=>true);
 transfer.listen(context);
 const native={
   url:()=>url,suggestedFilename:()=>"archive.zip",path:async()=>"/trusted/temporary",
   cancel:async()=>{canceled++;},delete:async()=>{deleted++;}
 };
 const mark=transfer.mark();
 context.emit("download",native);
 context.emit("download",{...native,path:async()=>{throw Error("canceled");},failure:async()=>"canceled"});
 const result=await transfer.settle(mark,100);
 assert.deepEqual(result.downloads,[]);
 assert.deepEqual(result.failures,["FILE_TOO_LARGE","DOWNLOAD_CANCELED"]);
 assert.equal(canceled,2);
 assert.equal(deleted,2);
});

test("temporary download accounting includes staged files and transfers reservations once",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const first=await createFileSpool(root),second=await createFileSpool(root);
 t.after(()=>Promise.all([first.close(),second.close()]));
 const limits={file:8,binding:10,global:12,items:3,ttl:5000,maxLifetime:10000};
 const store=spool=>createSessionArtifacts({origin:"https://example.test",
   verify:async()=>({authenticated:true}),spool,limits});
 const a=store(first),b=store(second);
 t.after(()=>{a.close();b.close();});
 const initial=join(first.downloads,"initial");
 await writeFile(initial,Buffer.alloc(8));
 assert.deepEqual(await first.checkTemporary(a.fileUsage,limits),{too_large:[],over:false});
 assert.equal((await a.ingest(initial,"initial.bin")).status,"OK");
 assert.deepEqual(first.usage(),{binding:0,global:0});
 const partial=join(second.downloads,"partial.crdownload");
 await writeFile(partial,Buffer.alloc(5));
 assert.deepEqual(await second.checkTemporary(b.fileUsage,limits),{too_large:[],over:true});
 await writeFile(partial,Buffer.alloc(9));
 assert.deepEqual((await second.checkTemporary(b.fileUsage,limits)).too_large,[partial]);
 await rm(partial);
 await writeFile(join(first.downloads,"partial.crdownload"),Buffer.alloc(3));
 await second.checkTemporary(b.fileUsage,limits);
 assert.deepEqual(await first.checkTemporary(a.fileUsage,limits),{too_large:[],over:true});
 await rm(first.downloads,{recursive:true});
 assert.equal((await first.checkTemporary(a.fileUsage,limits)).unreadable,true,"a folder nobody can look into is not an empty one");
});

test("maximum-size staging uses ordered disk chunks and supplies a native path",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 const store=createSessionArtifacts({origin:"https://example.test",verify:async()=>({authenticated:true}),spool});
 t.after(()=>store.close());
 const total=64*1024*1024;
 const chunk=Buffer.alloc(512*1024,0xb7);
 const hash=createHash("sha256");
 for(let offset=0;offset<total;offset+=chunk.length)hash.update(chunk);
 const params={upload_id:randomUUID(),name:"maximum.bin",mime_type:"application/octet-stream",
   total_bytes:total,sha256:hash.digest("hex"),data_base64:chunk.toString("base64")};
 assert.equal((await store.put({...params,total_bytes:total+1,offset:0})).status,"FILE_TOO_LARGE");
 let result;
 for(let offset=0;offset<total;offset+=chunk.length){
   result=await store.put({...params,offset});
   assert.equal(result.status,"OK");
   if(offset+chunk.length<total)assert.equal(result.data.next_offset,offset+chunk.length);
 }
 assert.equal(result.data.bytes,total);
 assert.equal(result.data.sha256,params.sha256);
 const attachment=await store.attachments([result.data.id]);
 assert.equal(attachment.status,"OK");
 try{
   const {payload,metadata}=attachment.files[0];
   assert.equal(typeof payload,"string");
   assert.equal((await stat(payload)).size,total);
   assert.equal(metadata.sha256,params.sha256);
 }finally{attachment.release();}
});

// AL-07: whatever ends a binding (new grant or re-authentication clears it; logout, revoke and close end it) removes the bytes
// the AI staged or downloaded, from memory and from the spool directory, and the old ids read as unavailable.
test("clearing or closing the store removes every staged file from the spool and the old ids stop resolving",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 const store=createSessionArtifacts({origin:"https://example.test",verify:async()=>({authenticated:true}),spool});
 t.after(()=>store.close());
 const stage=async name=>{
  const bytes=Buffer.from(name+"-"+randomUUID());
  const result=await store.put({upload_id:randomUUID(),name,mime_type:"application/octet-stream",total_bytes:bytes.length,
    sha256:createHash("sha256").update(bytes).digest("hex"),offset:0,data_base64:bytes.toString("base64")});
  assert.equal(result.status,"OK",JSON.stringify(result));
  return result.data;
 };
 const staged=async()=>(await readdir(spool.directory)).filter(entry=>entry!==".isoc-owner"&&entry!=="browser");
 const first=await stage("one.bin"),second=await stage("two.bin");
 assert.equal((await staged()).length,2,"each staged file has a directory in the spool");
 assert.equal((await store.read(first.id)).status,"OK");
 store.clear();
 assert.deepEqual(await staged(),[],"clear (grant replacement, re-authentication) leaves nothing on disk");
 for(const id of [first.id,second.id])assert.equal((await store.read(id)).status,"NOT_OBSERVED","an id from before the clear no longer resolves");
 assert.equal((await store.list()).data.artifacts.length,0);
 // The store keeps working after a clear, and close (logout, revoke, browser close) removes what was staged since.
 const third=await stage("three.bin");
 assert.equal((await staged()).length,1);
 assert.equal((await store.read(third.id)).status,"OK");
 store.close();
 assert.deepEqual(await staged(),[],"close leaves nothing on disk");
 assert.equal((await store.read(third.id)).status,"AUTH_REQUIRED","a closed store answers nothing");
});

test("a file that is still being attached is removed when the last attachment ends, not left in the spool",async t=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 const store=createSessionArtifacts({origin:"https://example.test",verify:async()=>({authenticated:true}),spool});
 t.after(()=>store.close());
 const total=48*1024*1024,chunk=Buffer.alloc(512*1024,0x5a);
 const hash=createHash("sha256");
 for(let offset=0;offset<total;offset+=chunk.length)hash.update(chunk);
 const params={upload_id:randomUUID(),name:"attached.bin",mime_type:"application/octet-stream",total_bytes:total,
   sha256:hash.digest("hex"),data_base64:chunk.toString("base64")};
 let put;
 for(let offset=0;offset<total;offset+=chunk.length){put=await store.put({...params,offset});assert.equal(put.status,"OK");}
 const attachment=await store.attachments([put.data.id]);
 assert.equal(attachment.status,"OK",JSON.stringify(attachment).slice(0,200));
 const staged=async()=>(await readdir(spool.directory)).filter(entry=>entry!==".isoc-owner"&&entry!=="browser");
 assert.equal((await staged()).length,1);
 store.clear();
 assert.equal((await staged()).length,1,"the file stays only while the attachment still uses it");
 assert.equal((await store.read(put.data.id)).status,"NOT_OBSERVED","but its id no longer resolves");
 attachment.release();
 assert.deepEqual(await staged(),[],"and it is removed when the attachment ends");
});

test("a short download or a browser failure never publishes a finished file",async t=>{
 const {createBrowserFileTransfer,createDownloadResponses}=await import("./file_transfer.mjs");
 const {EventEmitter}=await import("node:events");
 const root=await mkdtemp(join(tmpdir(),"reach-cut-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const path=join(root,"part"),url="https://example.test/file";
 await writeFile(path,"cut");
 const responses=createDownloadResponses(),context=new EventEmitter();
 const page={};
 let published=0;
 const transfer=createBrowserFileTransfer({ingest:async()=>{published++;return {status:"OK",data:{id:"bad"}};}},responses,null,()=>true);
 transfer.listen(context);
 for(const [length,failure] of [["4",null],["3","failed"]]){
   responses.note(url,"text/plain",true,{"content-length":length},responses.begin(url,page));
   const mark=transfer.mark();
   context.emit("download",{page:()=>page,url:()=>url,path:async()=>path,suggestedFilename:()=>"file",failure:async()=>failure,cancel:async()=>{},delete:async()=>{}});
   assert.deepEqual(await transfer.settle(mark,1000),{downloads:[],failures:["DOWNLOAD_FAILED"],pending:0});
 }
 // Two at once at one address: which is which is not known, but neither was announced with this length.
 const both=[responses.begin(url,page),responses.begin(url,page)],mark=transfer.mark();
 for(const [at,length] of ["4","9"].entries())responses.note(url,"text/plain",true,{"content-length":length},both[at]);
 for(let n=0;n<2;n++)
   context.emit("download",{page:()=>page,url:()=>url,path:async()=>path,suggestedFilename:()=>"file",failure:async()=>null,cancel:async()=>{},delete:async()=>{}});
 assert.deepEqual(await transfer.settle(mark,1000),{downloads:[],failures:["DOWNLOAD_FAILED","DOWNLOAD_FAILED"],pending:0});
 assert.equal(published,0);
});
