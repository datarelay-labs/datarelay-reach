import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {prepareUpload} from "./upload_intake.mjs";
const b=(name,s)=>({name,bytes:Buffer.from(s)});
const legacy=()=>({kind:"parser.legacy.create",cust_id:"fixture-tenant",parser_name:"Fixture parser",version:"1",files:[b("fixture.json",'{"fixture":"opaque"}'),b("fixture.conf","# fixture only")]});
test("parser multipart is bound to exact original bytes and reviewed fixed field names",async()=>{
 const input=legacy(),prepared=prepareUpload(input),m=prepared.manifest;
 try{
   assert.equal(m.product_validation,"NOT_RUN");assert.equal(m.write_status,"NOT_RUN");
   assert.equal(m.files.length,2);assert.ok(Object.isFrozen(m)&&Object.isFrozen(m.files));
   assert.doesNotMatch(JSON.stringify(m),/opaque|fixture only/);
   input.files[0].bytes.fill(0);input.cust_id="other";
   assert.throws(()=>prepared.multipart("a".repeat(64)),{code:"INVALID_UPLOAD_INTAKE"});
   const form=prepared.multipart(m.sha256);
   assert.deepEqual([...form.keys()],["cust_id","parser_name","version","file","file"]);
   assert.equal(form.get("cust_id"),"fixture-tenant");
   const files=form.getAll("file");
   for(let i=0;i<files.length;i++){
     assert.equal(files[i].name,m.files[i].name);
     const bytes=Buffer.from(await files[i].arrayBuffer());
     assert.equal(createHash("sha256").update(bytes).digest("hex"),m.files[i].sha256);
   }
 }finally{prepared.dispose();}
 assert.throws(()=>prepared.multipart(m.sha256),{code:"INVALID_UPLOAD_INTAKE"});
});
test("digest changes with bytes, metadata, tenant and file name; file ordering is canonical",()=>{
 const original=legacy(),digest=x=>{const p=prepareUpload(x);try{return p.manifest.sha256;}finally{p.dispose();}};
 const baseline=digest(original);
 assert.equal(digest({...original,files:[...original.files].reverse()}),baseline);
 for(const v of [{...original,cust_id:"other"},{...original,parser_name:"Other"},{...original,version:"2"},{...original,files:[b("other.json",'{"fixture":"opaque"}'),original.files[1]]},{...original,files:[b("fixture.json",'{"fixture":"changed"}'),original.files[1]]}])assert.notEqual(digest(v),baseline);
});
test("intake rejects arbitrary file paths, malformed JSON, binary and excess size",()=>{
 for(const file of [b("../x.json","{}"),b("x/evil.json","{}"),b("x..json","{}"),b("x.rb","{}"),b("x.json","null"),b("x.json","{"),b("x.json",Buffer.from([255])),b("x.json",Buffer.alloc(1024*1024+1,32)),b("x.json","{}\u0000"),b("x.json","\ufeff{}")]){
   assert.throws(()=>prepareUpload({...legacy(),files:[file,b("x.conf","# fixture")]}),{code:"INVALID_UPLOAD_INTAKE"});
 }
 for(const x of [{...legacy(),files:[b("x.json","{}"),b("y.json","{}")]},{...legacy(),cust_id:"../other"},{...legacy(),route:"/arbitrary"},{...legacy(),files:[b("x.json","{}")]}])assert.throws(()=>prepareUpload(x),{code:"INVALID_UPLOAD_INTAKE"});
});
test("IDS accepts exactly one text rules artifact without claiming rule validity",async()=>{
 const p=prepareUpload({kind:"ids.custom.upload",files:[b("fixture.rules","# fictional fixture only")]});
 try{
  const form=p.multipart(p.manifest.sha256);assert.deepEqual([...form.keys()],["file"]);
  assert.equal(await form.get("file").text(),"# fictional fixture only");
  assert.equal(p.manifest.product_validation,"NOT_RUN");
 }finally{p.dispose();}
 assert.throws(()=>prepareUpload({kind:"ids.custom.upload",files:[b("x.rules","  ")]}),{code:"INVALID_UPLOAD_INTAKE"});
});
test("IDS rejects a missing artifact even when the array length is one",()=>{
 assert.throws(()=>prepareUpload({kind:"ids.custom.upload",files:new Array(1)}),{code:"INVALID_UPLOAD_INTAKE"});
});
