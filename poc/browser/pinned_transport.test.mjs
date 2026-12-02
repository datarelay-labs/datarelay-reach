import {test} from "node:test";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {mkdtempSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createHash,X509Certificate} from "node:crypto";
import https from "node:https";
import {createPinnedTransport} from "./pinned_transport.mjs";

test("Playwright transport sends HTTP only over an exact pinned connection",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"isoc-pinned-transport-"));
 const key=join(dir,"key.pem"),certPath=join(dir,"cert.pem");
 let server,pinned,wrong,validated,calls=[];
 try{
   execFileSync("openssl",["req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
     "-days","1","-subj","/CN=fixture.invalid","-keyout",key,"-out",certPath],{stdio:"ignore"});
   const cert=readFileSync(certPath),spki=new X509Certificate(cert).publicKey.export({type:"spki",format:"der"});
   const pin="sha256//"+createHash("sha256").update(spki).digest("base64");
   server=https.createServer({key:readFileSync(key),cert},(request,response)=>{
     calls.push({url:request.url,method:request.method,headers:request.headers,sni:request.socket.servername});
     if(request.url==="/redirect"){
       response.writeHead(302,{Location:"https://other.invalid/", "Set-Cookie":["fixture=one; Secure","fixture2=two; Secure"]});
       response.end();
     }else response.end("fixture");
   });
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   pinned=createPinnedTransport(origin,pin);
   wrong=createPinnedTransport(origin,"sha256//"+Buffer.alloc(32).toString("base64"));
   const options={method:"GET",headers:{Cookie:"fixture=synthetic",Host:"host-override.invalid"},signal:AbortSignal.timeout(3000),maxBytes:64};
   await assert.rejects(wrong.request(origin+"/",options),/TLS verification failed/);
   assert.equal(calls.length,0);
   await assert.rejects(pinned.request("https://other.invalid/",options),/request rejected/);
   const reply=await pinned.request(origin+"/",options);
   assert.equal(reply.body.toString(),"fixture");
   assert.equal(calls[0].headers.host,new URL(origin).host);
   assert.equal(calls[0].headers.cookie,"fixture=synthetic");
   const redirect=await pinned.request(origin+"/redirect",options);
   assert.equal(redirect.status,302);
   assert.equal(redirect.headers.location,"https://other.invalid/");
   assert.equal(redirect.headers["set-cookie"].length,2);
   assert.deepEqual(calls.map(call=>call.url),["/","/redirect"]);
   await assert.rejects(pinned.request(origin+"/",{...options,maxBytes:3}),/configured size/);
   await assert.rejects(pinned.request(origin+"/",{...options,signal:AbortSignal.abort()}),/request rejected/);
   const namedOrigin="https://dp.fixture.invalid:"+server.address().port;
   validated=createPinnedTransport(namedOrigin,pin,{connectAddress:"127.0.0.1"});
   assert.equal((await validated.request(namedOrigin+"/",{...options,signal:AbortSignal.timeout(3000)})).body.toString(),"fixture");
   assert.equal(calls.at(-1).headers.host,new URL(namedOrigin).host);
   assert.equal(calls.at(-1).sni,"dp.fixture.invalid");
   assert.throws(()=>createPinnedTransport(namedOrigin,pin,{connectAddress:"another.invalid"}),/Invalid pinned TLS destination/);
   pinned.close();
   await assert.rejects(pinned.request(origin+"/",options),/request rejected/);
 }finally{
   pinned?.close();
   validated?.close();
   wrong?.close();
   if(server?.listening)await new Promise(resolve=>server.close(resolve));
   rmSync(dir,{recursive:true,force:true});
 }
});
