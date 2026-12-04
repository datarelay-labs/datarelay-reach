import {test} from "node:test";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {mkdtempSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createHash,X509Certificate} from "node:crypto";
import https from "node:https";
import net from "node:net";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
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

const until=async(predicate,ms=2000)=>{
 const end=Date.now()+ms;
 while(!predicate()&&Date.now()<end)await new Promise(r=>setTimeout(r,10));
 assert.ok(predicate(),"fixture condition before deadline");
};
test("TLS handshake cancellation and binding close settle before the handshake timeout",{timeout:5000},async()=>{
 const clients=new Set(),server=net.createServer(socket=>{
   clients.add(socket);socket.on("close",()=>clients.delete(socket));socket.on("error",()=>{});socket.resume();
 });
 let transport;
 try{
  await new Promise(r=>server.listen(0,"127.0.0.1",r));
  const origin="https://127.0.0.1:"+server.address().port;
  transport=createPinnedTransport(origin,"sha256//"+Buffer.alloc(32).toString("base64"));
  const options={method:"GET",headers:{},body:Buffer.alloc(0),maxBytes:128};
  const controller=new AbortController();
  const pending=assert.rejects(transport.request(origin+"/",{...options,signal:controller.signal}),{name:"AbortError"});
  await until(()=>clients.size===1);const start=performance.now();controller.abort();
  await pending;await until(()=>clients.size===0);
  assert.ok(performance.now()-start<1500);
  const closePending=assert.rejects(transport.request(origin+"/",{...options,signal:AbortSignal.timeout(4000)}));
  await until(()=>clients.size===1);transport.close();await closePending;await until(()=>clients.size===0);
 }finally{
  transport?.close();for(const socket of clients)socket.destroy();
  await new Promise(r=>server.close(r));
 }
});
test("binding-private pool bounds active work, cancels queued reads, rechecks deferred authority and never replays effects",{timeout:15000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const connections=new Set(),hits=[],hold=[];
 let nextId=0,active=0,peak=0;
 const server=https.createServer({key,cert},(q,r)=>{
  hits.push({path:q.url,method:q.method,id:q.socket.fixtureId,cookie:q.headers.cookie});
  if(q.url==="/reset"){q.socket.destroy();return;}
  if(q.url==="/hold"){
   active++;peak=Math.max(peak,active);
   hold.push(()=>{active--;r.end("fixture");});return;
  }
  r.end("fixture");
 });
 server.on("secureConnection",socket=>{
  socket.fixtureId=++nextId;connections.add(socket);socket.on("close",()=>connections.delete(socket));
 });
 let a,b,wrong;
 try{
  await new Promise(r=>server.listen(0,"127.0.0.1",r));
  const origin="https://127.0.0.1:"+server.address().port,trust="sha256//"+pin;
  a=createPinnedTransport(origin,trust,{readPool:true});b=createPinnedTransport(origin,trust,{readPool:true});
  wrong=createPinnedTransport(origin,"sha256//"+Buffer.alloc(32).toString("base64"));
  const opt=(extra={})=>({method:"GET",headers:{Cookie:"fixture=a"},body:Buffer.alloc(0),signal:AbortSignal.timeout(8000),maxBytes:128,...extra});
  await assert.rejects(wrong.request(origin+"/wrong",opt()),/TLS verification failed/);
  assert.equal(hits.length,0);
  await a.request(origin+"/a",opt());await a.request(origin+"/a",opt());
  await b.request(origin+"/b",opt({headers:{Cookie:"fixture=b"}}));
  assert.equal(hits[0].id,hits[1].id);assert.notEqual(hits[0].id,hits[2].id);assert.equal(hits[2].cookie,"fixture=b");
  const initial=hits.length;
  await assert.rejects(a.request(origin+"/reset",opt({method:"POST",body:Buffer.from("{}")})));
  assert.equal(hits.length,initial+1);
  assert.notEqual(hits.at(-1).id,hits[0].id,"effect uses a fresh connection");
  await a.request(origin+"/marked",opt({reuse:false}));
  assert.notEqual(hits.at(-1).id,hits[0].id,"explicit marker bypasses pool");
  const batch=Array.from({length:8},()=>a.request(origin+"/hold",opt()));
  await until(()=>hold.length===8);
  const controller=new AbortController();
  const queuedAbort=assert.rejects(a.request(origin+"/cancelled",opt({signal:controller.signal})),{name:"AbortError"});
  let allowed=true;
  const deferred=assert.rejects(a.request(origin+"/revoked",opt({allowDeferred:()=>allowed})),{code:"PINNED_POLICY_CHANGED"});
  const later=a.request(origin+"/later",opt());
  controller.abort();allowed=false;await queuedAbort;
  assert.equal(peak,8);assert.equal(hits.filter(x=>x.path==="/later").length,0);
  const queuedControllers=Array.from({length:62},()=>new AbortController());
  const waiting=queuedControllers.map((c,i)=>assert.rejects(a.request(origin+"/overflow-fixture-"+i,opt({signal:c.signal})),{name:"AbortError"}));
  await assert.rejects(a.request(origin+"/capacity-denied",opt()),/capacity/);
  queuedControllers.forEach(c=>c.abort());await Promise.all(waiting);
  for(const done of hold.splice(0))done();
  await Promise.all(batch);await deferred;await later;
  assert.equal(hits.filter(x=>["/cancelled","/revoked"].includes(x.path)).length,0);
  assert.equal(hits.filter(x=>x.path==="/later").length,1);
  assert.equal(peak,8);
  const closing=Array.from({length:8},()=>assert.rejects(a.request(origin+"/hold",opt())));
  await until(()=>hold.length===8);
  const queued=assert.rejects(a.request(origin+"/closed",opt()));
  a.close();b.close();wrong.close();await Promise.all([...closing,queued]);
  await until(()=>connections.size===0);
  assert.equal(hits.filter(x=>x.path==="/closed").length,0);
 }finally{
  a?.close();b?.close();wrong?.close();server.closeAllConnections();
  await new Promise(r=>server.close(r));
 }
});

test("aged pooled connection is never reused and no request is replayed",{timeout:5000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 let transport;
 const hits=[];
 const server=https.createServer({key,cert},(q,r)=>{hits.push(q.socket);r.end("fixture");});
 const realNow=Date.now;
 try{
  await new Promise(r=>server.listen(0,"127.0.0.1",r));
  const origin="https://127.0.0.1:"+server.address().port;
  transport=createPinnedTransport(origin,"sha256//"+pin,{readPool:true});
  const opt=()=>({method:"GET",headers:{},body:Buffer.alloc(0),signal:AbortSignal.timeout(2000),maxBytes:128});
  await transport.request(origin+"/",opt());
  await new Promise(r=>setImmediate(r));
  Date.now=()=>realNow()+61000;
  await assert.rejects(transport.request(origin+"/",opt()),/Pinned connection expired|socket hang up/);
  await until(()=>hits[0].destroyed);
  assert.equal(hits.length,1);
  await transport.request(origin+"/",opt());
  assert.equal(hits.length,2);assert.notEqual(hits[0],hits[1]);
 }finally{
  Date.now=realNow;transport?.close();server.closeAllConnections();await new Promise(r=>server.close(r));
 }
});

test("default transport keeps fresh connections after the actual DP pooling regression",{timeout:5000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 let transport;
 const hits=[];
 const server=https.createServer({key,cert},(q,r)=>{hits.push(q.socket);r.end("fixture");});
 try{
  await new Promise(r=>server.listen(0,"127.0.0.1",r));
  const origin="https://127.0.0.1:"+server.address().port;
  transport=createPinnedTransport(origin,"sha256//"+pin);
  const opt=()=>({method:"GET",headers:{},body:Buffer.alloc(0),signal:AbortSignal.timeout(2000),maxBytes:128});
  await transport.request(origin+"/",opt());await transport.request(origin+"/",opt());
  assert.equal(hits.length,2);assert.notEqual(hits[0],hits[1]);
 }finally{transport?.close();server.closeAllConnections();await new Promise(r=>server.close(r));}
});
