import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {execFileSync} from "node:child_process";
import {createHash,X509Certificate} from "node:crypto";
import {createVerifier} from "./verifier.mjs";
test("pin overrides only approved certificate errors and never a wrong key",()=>{
 const dir=mkdtempSync(join(tmpdir(),"isoc-cert-fixture-"));
 try{
  function generate(n){
   const cert=join(dir,n+".pem"),key=join(dir,n+".key");
   execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=fixture.invalid","-keyout",key,"-out",cert],{stdio:"ignore"});
   const data=readFileSync(cert,"utf8");
   return {data,pin:"sha256//"+createHash("sha256").update(new X509Certificate(data).publicKey.export({type:"spki",format:"der"})).digest("base64")};
  }
  const a=generate("a"),b=generate("b"),v=createVerifier("https://fixture.invalid:8443",a.pin);
  for(const errorCode of [0,-202,-200]){
   assert.equal(v.decision({hostname:"fixture.invalid",certificate:{data:a.data},errorCode}),errorCode===0?-3:0);
   assert.equal(v.decision({hostname:"fixture.invalid",certificate:{data:b.data},errorCode}),-2);
  }
  for(const errorCode of [-206,-201,-208,undefined])
   assert.equal(v.decision({hostname:"fixture.invalid",certificate:{data:a.data},errorCode}),-2);
  assert.equal(v.decision({hostname:"other.invalid",certificate:{data:a.data},errorCode:0}),-2);
  assert.equal(v.decision({hostname:"fixture.invalid",certificate:{data:"invalid"},errorCode:0}),-2);
  assert.equal(v.allows("https://fixture.invalid:8443/auth"),true);
  assert.equal(v.allows("wss://fixture.invalid:8443/socket"),true);
  for(const u of ["https://fixture.invalid:9443/auth","https://other.invalid:8443/","http://fixture.invalid:8443/","blob:https://fixture.invalid:8443/id","https://user@fixture.invalid:8443/"])assert.equal(v.allows(u),false);
  assert.throws(()=>createVerifier("https://fixture.invalid","invalid"));
  const old=Date.now;
  try{Date.now=()=>old()+3*86400000;
      assert.equal(v.decision({hostname:"fixture.invalid",certificate:{data:a.data},errorCode:-202}),-2);
  }finally{Date.now=old;}
 }finally{rmSync(dir,{recursive:true,force:true});}
});
