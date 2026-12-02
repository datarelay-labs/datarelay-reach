import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {createSessionArtifacts} from "./session_artifacts.mjs";

const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
const origin="https://fixture.invalid";

test("artifact retrieval preserves PNG bytes and rechecks the current session",async()=>{
 let authenticated=true;
 const make=()=>createSessionArtifacts({origin,verify:async()=>({authenticated})});
 const first=make(),other=make();
 try{
   const result=first.store(png,"dashboard",true);
   const caseArtifact=first.store(png,"case_detail",true,{kind:"case",id:"case-1",private:"discard"});
   assert.deepEqual(caseArtifact.data.scope,{origin,surface:"case_detail",object:{kind:"case",id:"case-1"}});
   assert.equal(result.status,"OK");
   const {id,scope,width,height,bytes,sha256,masked}=result.data;
   assert.deepEqual({scope,width,height,bytes,sha256,masked},{scope:{origin,surface:"dashboard"},
     width:1,height:1,bytes:png.length,sha256:createHash("sha256").update(png).digest("hex"),masked:true});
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
   assert.deepEqual(store.store(tooLarge,"dashboard",true),{status:"INVALID_CAPTURE"});
   assert.deepEqual(store.store(Buffer.from("not png"),"dashboard",true),{status:"INVALID_CAPTURE"});
   for(let i=0;i<8;i++)assert.equal(store.store(png,"dashboard",true).status,"OK");
   assert.deepEqual(store.store(png,"dashboard",true),{status:"ARTIFACT_LIMIT"});
 }finally{store.close();}
});


test("artifact expiry discards stored bytes without extending the TTL",async t=>{
 const now=Date.now();
 const clock=t.mock.method(Date,"now",()=>now);
 const store=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
 try{
   const artifact=store.store(png,"dashboard",true).data;
   clock.mock.mockImplementation(()=>now+4*60*1000);
   assert.equal((await store.read(artifact.id)).status,"OK");
   clock.mock.mockImplementation(()=>now+5*60*1000);
   assert.deepEqual(await store.read(artifact.id),{status:"NOT_OBSERVED"});
 }finally{store.close();}
});

test("clearing client artifacts discards a read that is still verifying and preserves future captures",async()=>{
 let resume;
 const pending=new Promise(resolve=>{resume=resolve;});
 const store=createSessionArtifacts({origin,verify:()=>pending});
 try{
   const previous=store.store(png,"dashboard",true).data;
   const reading=store.read(previous.id);
   store.clear();
   resume({authenticated:true});
   assert.deepEqual(await reading,{status:"NOT_OBSERVED"});
   const fresh=store.store(png,"dashboard",true).data;
   assert.notEqual(fresh.id,previous.id);
   assert.deepEqual((await store.read(fresh.id)).data.bytes,png);
 }finally{store.close();}
});
