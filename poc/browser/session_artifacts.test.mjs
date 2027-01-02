import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {existsSync,readdirSync,writeFileSync} from "node:fs";
import {mkdtemp,rm,readdir} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {pageFacts} from "./page_secrets.mjs";

const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
const origin="https://fixture.invalid";

test("artifact retrieval preserves PNG bytes and rechecks the current session",async()=>{
 let authenticated=true;
 const make=()=>createSessionArtifacts({origin,verify:async()=>({authenticated})});
 const first=make(),other=make();
 try{
   const result=first.store(png,"dashboard");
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

test("capture capacity evicts the least recently accessed fully read item and keeps unread or partly read items",async()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true}),evictDelivered:true});
 try{
   const ids=Array.from({length:8},()=>store.store(png,"page").data.id);
   const {acknowledge}=await store.read(ids[0],{deferDelivery:true});
   acknowledge?.(0,10);
   assert.equal(store.store(png,"page").status,"ARTIFACT_LIMIT");
   await store.read(ids[2]);
   await store.read(ids[1]);
   assert.deepEqual(store.store(png,"page").data.evicted_artifact_ids,[ids[2]]);
   assert.equal((await store.read(ids[2])).status,"ARTIFACT_EXPIRED");
   assert.deepEqual(store.store(png,"page").data.evicted_artifact_ids,[ids[1]]);
   assert.equal((await store.read(ids[1])).status,"ARTIFACT_EXPIRED");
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
   assert.deepEqual(store.storeCaptures([captures[0],{...captures[1],bytes:Buffer.alloc(0)}],"page",render),
     {status:"INVALID_CAPTURE"});
   assert.deepEqual((await store.list()).data.artifacts,[]);
   const browserSettings={timezone_id:"Asia/Seoul",locale:"ko-KR"};
   const result=store.storeCaptures(captures,"page",render,undefined,browserSettings);
   assert.equal(result.status,"OK");
   const {tiles}=result.data;
   assert.equal(tiles.length,2);
   for(const {timezone_id,locale} of [result.data,...tiles])
     assert.deepEqual({timezone_id,locale},browserSettings);
   assert.deepEqual(tiles.map(item=>item.tile.index),[0,1]);
   assert.ok(tiles.every(item=>!Object.hasOwn(item,"masked")&&!Object.hasOwn(item,"masked_regions")));
   assert.match(tiles[0].uri,/^isoc-artifact:\/\/capture\//);
   assert.equal(JSON.stringify(result).includes("private"),false);
   assert.deepEqual((await store.list()).data.artifacts,tiles);
   for(let i=0;i<5;i++)assert.equal(store.store(png,"page").status,"OK");
   assert.deepEqual(store.storeCaptures(captures,"page",render),{status:"ARTIFACT_LIMIT"});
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
 const contract={url:origin+"/a.png?private=query",kind:"image",mime_type:"image/png"};
 const receive=(chunks,expected)=>{
   const sink=artifacts.receiveOriginal(contract,"page",expected);
   if(sink.status!=="OK")return sink;
   for(const chunk of chunks){const taken=sink.append(chunk);if(taken.status!=="OK")return taken;}
   return sink.finish();
 };
 assert.equal(receive([png.subarray(0,-1)],png.length).status,"DOWNLOAD_FAILED");
 assert.equal(receive([png,png],png.length).status,"DOWNLOAD_FAILED");
 assert.equal(receive([],9*1024*1024).status,"FILE_TOO_LARGE","an image has a limit of its own");
 // Without a length the limit is met on the way, and nothing of it stays.
 assert.equal(receive(Array(9).fill(Buffer.alloc(1024*1024)),null).status,"FILE_TOO_LARGE");
 assert.deepEqual(artifacts.fileUsage().binding,0);
 const given=artifacts.receiveOriginal(contract,"page",null);
 given.append(png);given.abort();
 assert.deepEqual([artifacts.fileUsage().binding,(await artifacts.list()).data.artifacts,await readdir(spool)],[0,[],[]]);
 const {status,data}=receive([png.subarray(0,16),png.subarray(16)],null);
 assert.equal(artifacts.fileUsage().binding,png.length,"only what was written is taken");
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
 const put=(value,surface="page")=>store.store(png,surface,undefined,undefined,undefined,value);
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
     tile:{index,x:0,y:index,width:1,height:1,overlap_x:0,overlap_y:0}})),"page",undefined,source);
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

test("a capture keeps which page it shows, and nothing that signs somebody in",()=>{
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
 try{
   for(const [given,kept] of [
     [["https://user:pw@example.test/invite/a8Kq2z?key=value#frag","Sign in token=hidden"],["https://example.test/invite/REDACTED?key=value#frag",true,"Sign in token=…"]],
     [["https://example.test/cases/case-detail/66f1a2b3c4d5e6f7a8b9c0d1?tab=2","Case #1106 - 120934 events"],["https://example.test/cases/case-detail/66f1a2b3c4d5e6f7a8b9c0d1?tab=2",undefined,"Case #1106 - 120934 events"]],
     [["https://example.test/a?access_token=abc","Your code is 123456"],["https://example.test/a?access_token=REDACTED",true,"Your code is …"]],
     [["https://example.test/reset/password-help","https://example.test/a?x=1"],["https://example.test/reset/password-help",undefined,null]]]){
     const {data}=store.store(png,"page",undefined,undefined,undefined,{url:given[0],title:given[1]});
     assert.deepEqual([data.source_url,data.source_url_redacted,data.source_title],kept);
   }
 }finally{store.close();}
});

test("an artifact can be exported for the Core without delivery bookkeeping and then dropped",async t=>{
 const spool=await mkdtemp(join(tmpdir(),"isoc-export-artifact-"));
 t.after(()=>rm(spool,{recursive:true,force:true}));
 let authenticated=true;
 const artifacts=createSessionArtifacts({origin,spool:{directory:spool,usage:()=>({binding:0,global:0})},verify:async()=>({authenticated})});
 const other=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
 t.after(()=>{artifacts.close();other.close();});
 const sha256=createHash("sha256").update(png).digest("hex");
 const capture=artifacts.store(png,"dashboard").data;
 const sink=artifacts.receiveOriginal({url:origin+"/a.png",kind:"image",mime_type:"image/png"},"page",png.length);
 sink.append(png);
 const file=sink.finish().data;
 assert.equal(file.sha256,sha256);
 // A capture is exported as its bytes, a file as the path of its spool file; neither is a delivery.
 const exportedCapture=await artifacts.exportEntry(capture.id);
 assert.equal(exportedCapture.status,"OK");
 assert.deepEqual(exportedCapture.data.bytes,png);
 assert.deepEqual(exportedCapture.data.metadata,capture);
 assert.equal(exportedCapture.data.path,undefined);
 const exportedFile=await artifacts.exportEntry(file.id);
 assert.equal(exportedFile.status,"OK");
 assert.equal(exportedFile.data.bytes,undefined);
 assert.equal(typeof exportedFile.data.path,"string");
 assert.equal(exportedFile.data.path.startsWith(spool),true);
 assert.deepEqual(exportedFile.data.metadata,file);
 // Exporting changes nothing the store reports: both artifacts are still listed, unchanged.
 assert.deepEqual((await artifacts.list()).data.artifacts.map(item=>item.id).sort(),[capture.id,file.id].sort());
 // Refusals: a malformed or unknown id, another store's id, a session that is no longer the AI's.
 assert.deepEqual(await artifacts.exportEntry("not-an-id"),{status:"INVALID_INPUT"});
 assert.deepEqual(await artifacts.exportEntry("00000000-0000-4000-8000-000000000000"),{status:"NOT_OBSERVED"});
 assert.deepEqual(await other.exportEntry(capture.id),{status:"NOT_OBSERVED"});
 authenticated=false;
 assert.deepEqual(await artifacts.exportEntry(capture.id),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await artifacts.dropEntry(capture.id),{status:"AUTH_REQUIRED"});
 authenticated=true;
 // Dropping removes the artifact and its spool file, once; the id is then unknown.
 assert.deepEqual(await artifacts.dropEntry(capture.id),{status:"OK"});
 assert.deepEqual(await artifacts.dropEntry(file.id),{status:"OK"});
 assert.deepEqual(await artifacts.dropEntry(file.id),{status:"NOT_OBSERVED"});
 assert.deepEqual((await artifacts.list()).data.artifacts,[]);
 assert.deepEqual(await artifacts.exportEntry(file.id),{status:"NOT_OBSERVED"});
 assert.equal(existsSync(exportedFile.data.path),false);
});

test("a file the Core lends is imported as a verified upload the browser can attach, and a bad one leaves nothing",async t=>{
 const spool=await mkdtemp(join(tmpdir(),"isoc-import-artifact-")),staging=await mkdtemp(join(tmpdir(),"isoc-import-staging-"));
 t.after(()=>Promise.all([rm(spool,{recursive:true,force:true}),rm(staging,{recursive:true,force:true})]));
 let authenticated=true;
 const artifacts=createSessionArtifacts({origin,spool:{directory:spool,usage:()=>({binding:0,global:0}),reserveTemporary:()=>()=>{}},verify:async()=>({authenticated})});
 t.after(()=>artifacts.close());
 const bytes=Buffer.from("bytes the Core holds ".repeat(500)),digest=value=>createHash("sha256").update(value).digest("hex");
 const description={name:"report.pdf",mime_type:"application/pdf",bytes:bytes.length,sha256:digest(bytes)};
 const stage=(content=bytes)=>{
   const path=join(staging,randomUUID());
   writeFileSync(path,content,{mode:0o600});
   return path;
 };
 const entries=()=>readdirSync(spool).sort();
 // The import is an upload of its own, with an identity the worker issues, and the staged file is consumed.
 const first=stage();
 const imported=await artifacts.importEntry(first,description);
 assert.equal(imported.status,"OK",JSON.stringify(imported));
 assert.equal(imported.data.kind,"upload");
 assert.equal(imported.data.uri,"isoc-artifact://upload/"+imported.data.id);
 assert.deepEqual({name:imported.data.name,mime_type:imported.data.mime_type,bytes:imported.data.bytes,sha256:imported.data.sha256,
   mime_source:imported.data.mime_source,scope:imported.data.scope},
   {...description,mime_source:"client",scope:{origin}});
 assert.equal(existsSync(first),false,"the staged file is consumed");
 assert.deepEqual(entries(),[imported.data.id]);
 assert.deepEqual((await artifacts.read(imported.data.id,{offset:0,deferDelivery:true})).data.bytes,bytes);
 const attachment=await artifacts.attachments([imported.data.id]);
 assert.equal(attachment.status,"OK");
 attachment.release();
 assert.equal(artifacts.fileUsage().binding,bytes.length,"it counts toward the file quota");
 // A file that is not what its description says, or a description that is not valid, is refused and leaves nothing behind.
 const refused=[
   [stage(Buffer.concat([bytes.subarray(0,bytes.length-1),Buffer.from("x")])),description,"FILE_HASH_MISMATCH"],
   [stage(Buffer.concat([bytes,Buffer.from("x")])),description,"DOWNLOAD_FAILED"],
   [stage(),{...description,sha256:digest("other")},"FILE_HASH_MISMATCH"],
   [stage(),{...description,bytes:bytes.length+1},"DOWNLOAD_FAILED"],
   [stage(),{...description,name:"bad\nname"},"INVALID_INPUT"],
   [stage(),{...description,name:""},"INVALID_INPUT"],
   [stage(),{...description,mime_type:"not a mime"},"INVALID_INPUT"],
   [stage(),{...description,sha256:"ABC"},"INVALID_INPUT"],
   [stage(),{...description,bytes:-1},"INVALID_INPUT"],
   [stage(),{...description,extra:true},"INVALID_INPUT"],
 ];
 for(const [path,wrong,status] of refused){
   assert.deepEqual(await artifacts.importEntry(path,wrong),{status},status+" "+JSON.stringify(wrong));
   assert.equal(existsSync(path),false,"a refused import still consumes its staged file");
 }
 assert.deepEqual(entries(),[imported.data.id],"nothing but the first import is in the spool");
 assert.equal((await artifacts.list()).data.artifacts.length,1);
 assert.equal(artifacts.fileUsage().binding,bytes.length);
 // A session that is no longer the AI's imports nothing.
 authenticated=false;
 const late=stage();
 assert.deepEqual(await artifacts.importEntry(late,description),{status:"AUTH_REQUIRED"});
 assert.equal(existsSync(late),false);
 authenticated=true;
 // The Core gives the copy back when the action is over.
 assert.deepEqual(await artifacts.dropEntry(imported.data.id),{status:"OK"});
 assert.deepEqual(entries(),[]);
 assert.equal(artifacts.fileUsage().binding,0);
});
test("the title of a page keeps its words and loses what is called a PIN or a code in it",()=>{
 for(const [title,kept] of [["PIN-BlueRiver42","PIN-…"],["PIN_BlueRiver42","PIN_…"],["PIN is BlueRiver42","PIN is …"],["Your code is 482913","Your code is …"],["ABCD is your code",null],["Device code ABCD-EFGH",null],["Use code ABCD to sign in",null],
  ["Bearer BlueRiver","Bearer …"],...["Your Orders 2026","Pinned 2026 alerts","Case #1106 - 120934 events"].map(title=>[title,title])])
  assert.equal(pageFacts("https://example.test/",title).title,kept);
});
