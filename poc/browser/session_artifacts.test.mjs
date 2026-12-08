import {projectReviewedObject} from "./reviewed_artifact_scope.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {mkdtemp,rm} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {createSessionArtifacts} from "./session_artifacts.mjs";

const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
const origin="https://fixture.invalid";

test("artifact retrieval preserves PNG bytes and rechecks the current session",async()=>{
 let authenticated=true;
 const make=()=>createSessionArtifacts({origin,projectObject:projectReviewedObject,verify:async()=>({authenticated})});
 const first=make(),other=make();
 try{
   const result=first.store(png,"dashboard");
   const caseArtifact=first.store(png,"case_detail",{kind:"case",id:"case-1",private:"discard"});
   assert.deepEqual(caseArtifact.data.scope,{origin,surface:"case_detail",object:{kind:"case",id:"case-1"}});
   assert.equal(result.status,"OK");
   const {id,scope,width,height,bytes,sha256}=result.data;
   assert.deepEqual({scope,width,height,bytes,sha256},{scope:{origin,surface:"dashboard"},
     width:1,height:1,bytes:png.length,sha256:createHash("sha256").update(png).digest("hex")});
   assert.deepEqual(await first.read(id),{status:"OK",data:{metadata:result.data,bytes:png}});
   assert.deepEqual(await other.read(id),{status:"NOT_OBSERVED"});
   const delivered=await first.read(id);
   delivered.data.bytes.fill(0);
   assert.deepEqual((await first.read(id)).data.bytes,png);
   authenticated=false;
   assert.deepEqual(await first.read(id),{status:"AUTH_REQUIRED"});
   authenticated=true;
   first.close();
   assert.deepEqual(await first.read(id),{status:"AUTH_REQUIRED"});
 }finally{first.close();other.close();}
});

test("artifact store bounds capture and rejects malformed or over-capacity input",()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
 try{
   const tooLarge=Buffer.from(png);
   tooLarge.writeUInt32BE(100000,16);
   assert.deepEqual(store.store(tooLarge,"dashboard"),{status:"INVALID_CAPTURE"});
   assert.deepEqual(store.store(Buffer.from("not png"),"dashboard"),{status:"INVALID_CAPTURE"});
   for(let i=0;i<8;i++)assert.equal(store.store(png,"dashboard").status,"OK");
   assert.deepEqual(store.store(png,"dashboard"),{status:"ARTIFACT_LIMIT"});
 }finally{store.close();}
});


test("clearing client artifacts discards a read that is still verifying and preserves future captures",async()=>{
 let resume;
 const pending=new Promise(resolve=>{resume=resolve;});
 const store=createSessionArtifacts({origin,verify:()=>pending});
 try{
   const previous=store.store(png,"dashboard").data;
   const reading=store.read(previous.id);
   store.clear();
   resume({authenticated:true});
   assert.deepEqual(await reading,{status:"NOT_OBSERVED"});
   const fresh=store.store(png,"dashboard").data;
   assert.notEqual(fresh.id,previous.id);
   assert.deepEqual((await store.read(fresh.id)).data.bytes,png);
 }finally{store.close();}
});

test("capture capacity evicts the oldest fully read item and keeps unread or partly read items",async()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true}),evictDelivered:true});
 try{
   const ids=Array.from({length:8},()=>store.store(png,"page").data.id);
   const {acknowledge}=await store.read(ids[0],{deferDelivery:true});
   acknowledge?.(0,10);
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
   await store.read(ids[2]);
   await store.read(ids[1]);
   assert.equal(store.store(png,"page").status,"OK");
   assert.equal((await store.read(ids[1])).status,"ARTIFACT_EXPIRED");
   assert.equal(store.store(png,"page").status,"OK");
   assert.equal((await store.read(ids[2])).status,"ARTIFACT_EXPIRED");
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
   acknowledge?.(11,png.length-11);
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
   acknowledge?.(10,1);
   assert.equal(store.store(png,"page").status,"OK");
   assert.equal((await store.read(ids[0])).status,"ARTIFACT_EXPIRED");
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
 }finally{store.close();}
});

test("capture byte capacity reclaims delivered bytes and keeps accurate accounting",async()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true}),evictDelivered:true});
 try{
   const large=Buffer.alloc(8*1024*1024);
   png.copy(large);
   const first=store.store(large,"page").data.id;
   const second=store.store(large,"page").data.id;
   assert.equal(store.store(large,"page").status,"OK");
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
   await store.read(first);
   assert.equal(store.store(png,"page").status,"OK");
   assert.equal((await store.read(first)).status,"ARTIFACT_EXPIRED");
   assert.equal(store.store(large,"page").status,"ARTIFACT_LIMIT");
   await store.read(second);
   assert.equal(store.store(large,"page").status,"OK");
   assert.equal((await store.read(second)).status,"ARTIFACT_EXPIRED");
   assert.equal(store.store(Buffer.concat([large.subarray(0,large.length-png.length)]),"page").status,"OK");
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
 }finally{store.close();}
});

test("tile artifacts commit together and project only bounded render and tile fields",async()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
 const render={css_viewport:{width:640,height:480,url:"private"},dpr:1,scale:1,method:"scroll_clip",
   upscaled:false,layout_changed:false,text:"private"};
 const tile=index=>({index,x:0,y:index,width:1,height:1,overlap_x:0,overlap_y:0,text:"private"});
 const captures=[0,1].map(index=>({bytes:png,expected:{width:1,height:1},tile:tile(index)}));
 try{
   assert.deepEqual(store.storeCaptures([captures[0],{...captures[1],bytes:Buffer.alloc(0)}],"page",undefined,render),
     {status:"INVALID_CAPTURE"});
   assert.deepEqual((await store.list()).data.artifacts,[]);
   const result=store.storeCaptures(captures,"page",undefined,render);
   assert.equal(result.status,"OK");
   const {tiles}=result.data;
   assert.equal(tiles.length,2);
   assert.deepEqual(tiles.map(item=>item.tile.index),[0,1]);
   assert.ok(tiles.every(item=>!Object.hasOwn(item,"masked")&&!Object.hasOwn(item,"masked_regions")));
   assert.match(tiles[0].uri,/^isoc-artifact:\/\/capture\//);
   assert.equal(JSON.stringify(result).includes("private"),false);
   assert.deepEqual((await store.list()).data.artifacts,tiles);
   for(let i=0;i<5;i++)assert.equal(store.store(png,"page").status,"OK");
   assert.deepEqual(store.storeCaptures(captures,"page",undefined,render),{status:"ARTIFACT_LIMIT"});
   assert.equal((await store.list()).data.artifacts.length,7);
 }finally{store.close();}
});

test("original downloads are complete, digest-checked and scoped with a query-free source",async t=>{
 const spool=await mkdtemp(join(tmpdir(),"isoc-original-artifact-"));
 t.after(()=>rm(spool,{recursive:true,force:true}));
 const artifacts=createSessionArtifacts({origin,spool:{directory:spool,usage:()=>({binding:0,global:0})},verify:async()=>({authenticated:true})});
 const other=createSessionArtifacts({origin,spool:{directory:spool,usage:()=>({binding:0,global:0})},verify:async()=>({authenticated:true})});
 t.after(()=>{artifacts.close();other.close();});
 const sha256=createHash("sha256").update(png).digest("hex");
 const contract={url:origin+"/a.png?private=query",kind:"image",mime_type:"image/png",bytes:png.length,sha256};
 assert.equal(artifacts.storeDownload([png.subarray(0,-1)],contract,"page",{original:true}).status,"DOWNLOAD_FAILED");
 assert.equal(artifacts.storeDownload([png],{...contract,sha256:"a".repeat(64)},"page",{original:true}).status,"FILE_HASH_MISMATCH");
 assert.deepEqual((await artifacts.list()).data.artifacts,[]);
 const {status,data}=artifacts.storeDownload([png.subarray(0,16),png.subarray(16)],contract,"page",{original:true});
 assert.equal(status,"OK");
 assert.deepEqual([data.name,data.bytes,data.sha256,data.mime_type,data.source,data.source_kind,data.complete],
   ["a.png",png.length,sha256,"image/png",origin+"/a.png","image",true]);
 assert.doesNotMatch(JSON.stringify(data),/private|query/u);
 assert.equal((await other.read(data.id,{offset:0})).status,"NOT_OBSERVED");
 const first=await artifacts.read(data.id,{offset:0,limit:16});
 const last=await artifacts.read(data.id,{offset:16});
 assert.deepEqual(Buffer.concat([first.data.bytes,last.data.bytes]),png);
});

test("D6 captures record validated source url and title in capture and list results",async()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
 const source={url:"https://example.test/report",url_redacted:true,title:"Quarterly report"};
 const put=(value,surface="page")=>store.store(png,surface,undefined,undefined,undefined,undefined,value);
 try{
   const single=put(source);
   assert.equal(single.status,"OK");
   assert.deepEqual([single.data.source_url,single.data.source_url_redacted,single.data.source_title],
     ["https://example.test/report",true,"Quarterly report"]);
   const clean=put({url:"https://example.test/",title:null});
   assert.equal(clean.status,"OK");
   assert.equal(Object.hasOwn(clean.data,"source_url_redacted"),false);
   assert.deepEqual([clean.data.source_url,clean.data.source_title],["https://example.test/",null]);
   const none=put({url:null,title:null});
   assert.deepEqual([none.data.source_url,none.data.source_title],[null,null]);
   const tiles=store.storeCaptures([0,1].map(index=>({bytes:png,expected:{width:1,height:1},
     tile:{index,x:0,y:index,width:1,height:1,overlap_x:0,overlap_y:0}})),"page",undefined,undefined,source);
   assert.equal(tiles.status,"OK");
   assert.deepEqual(tiles.data.tiles.map(item=>[item.source_url,item.source_title]),
     [["https://example.test/report","Quarterly report"],["https://example.test/report","Quarterly report"]]);
   const listed=(await store.list()).data.artifacts;
   assert.equal(listed.length,5);
   assert.ok(listed.every(item=>Object.hasOwn(item,"source_url")&&Object.hasOwn(item,"source_title")));
   assert.equal(Object.hasOwn(store.store(png,"page").data,"source_url"),false,"callers without a source store none");
   for(const bad of [{url:"javascript:alert(1)",title:null},{url:"https://x.test/\nfoo",title:null},
     {url:"https://x.test/",title:"a\u0000b"},{url:"https://x.test/",title:"x".repeat(201)},
     {url:"https://x.test/",title:7},{url:"https://x.test/",url_redacted:false,title:null},
     {url:"https://x.test/"+"a".repeat(2100),title:null},"text"])
     assert.deepEqual(put(bad),{status:"INVALID_CAPTURE"},JSON.stringify(bad));
 }finally{store.close();}
});
