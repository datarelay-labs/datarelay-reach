import assert from "node:assert/strict";
import {once} from "node:events";
import net from "node:net";
import tls from "node:tls";
import {execFileSync} from "node:child_process";
import {createHash,X509Certificate} from "node:crypto";
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {openNativeTunnelProxy} from "./native_tunnel_proxy.mjs";

test("UB11 CONNECT authentication, destination boundary, half-close and teardown",{timeout:10000},async()=>{
 const upstreamSockets=new Set();
 const upstream=net.createServer({allowHalfOpen:true},socket=>{
   upstreamSockets.add(socket);
   socket.once("close",()=>upstreamSockets.delete(socket));
   let input="";
   socket.setEncoding("utf8");
   socket.on("data",chunk=>{input+=chunk;});
   socket.on("end",()=>socket.end("echo:"+input));
 });
 upstream.listen(0,"127.0.0.1");
 await once(upstream,"listening");
 let tunnel;
 const clients=new Set();
 try{
   const authority="target.example:"+upstream.address().port;
   tunnel=await openNativeTunnelProxy({origin:"https://"+authority,connectAddress:"127.0.0.1"});
   assert.ok(!tunnel.args.some(arg=>arg.startsWith("--ignore-certificate-errors")));
   let upstreamConnections=0;
   upstream.on("connection",()=>upstreamConnections++);
   const address=new URL(tunnel.proxy.server);
   const auth="Proxy-Authorization: Basic "+Buffer.from(tunnel.proxy.username+":"+tunnel.proxy.password).toString("base64")+"\r\n";
   function connect(){
     const socket=net.connect(Number(address.port),address.hostname);
     clients.add(socket);
     socket.once("close",()=>clients.delete(socket));
     return socket;
   }
   async function denied(request,status){
     const socket=connect();
     let response="";
     socket.setEncoding("utf8");
     socket.on("data",chunk=>{response+=chunk;});
     socket.write(request);
     await once(socket,"end");
     assert.match(response,new RegExp("^HTTP/1.1 "+status));
   }
   await denied("GET http://"+authority+"/ HTTP/1.1\r\nHost: "+authority+"\r\n\r\n",403);
   await denied("CONNECT 169.254.169.254:443 HTTP/1.1\r\n"+auth+"\r\n",403);
   await denied("CONNECT "+authority+" HTTP/1.1\r\nProxy-Authorization: Basic Zm9v\r\n\r\n",407);
   assert.equal(upstreamConnections,0);
   const echo=connect();
   let response="",sentFin=false;
   echo.setEncoding("utf8");
   echo.on("data",chunk=>{
     response+=chunk;
     if(!sentFin&&response.includes("\r\n\r\n")){
       sentFin=true;
       echo.end(" second");
     }
   });
   echo.write("CONNECT "+authority+" HTTP/1.1\r\n"+auth+"\r\nfirst");
   await once(echo,"end");
   assert.equal(response,"HTTP/1.1 200 Connection established\r\n\r\necho:first second");
   const active=connect();
   active.write("CONNECT "+authority+" HTTP/1.1\r\n"+auth+"\r\n");
   assert.match((await once(active,"data"))[0].toString(),/^HTTP\/1\.1 200/u);
   assert.equal(upstreamConnections,2,"only the Chromium dials reached the plaintext fixture");
   const activeClosed=once(active,"close");
   const closing=tunnel.close();
   assert.equal(tunnel.close(),closing);
   await Promise.all([closing,activeClosed]);
   const rejected=connect();
   assert.equal((await once(rejected,"error"))[0].code,"ECONNREFUSED");
 }finally{
   for(const client of clients)client.destroy();
   await tunnel?.close();
   for(const socket of upstreamSockets)socket.destroy();
   await new Promise(resolve=>upstream.close(resolve));
 }
});

function certificate(dir,name,hostname,days){
 const key=join(dir,name+".key"),csr=join(dir,name+".csr"),cert=join(dir,name+".pem");
 execFileSync("openssl",["req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
   "-subj","/CN="+hostname,"-keyout",key,"-out",csr],{stdio:"ignore"});
 if(days>0)execFileSync("openssl",["x509","-req","-in",csr,"-signkey",key,"-days",String(days),"-out",cert],{stdio:"ignore"});
 else{
   // `-days` must be positive on current OpenSSL, so an already expired leaf is issued with fixed dates.
   const db=join(dir,name+"-db"),config=join(dir,name+".cnf");
   mkdirSync(db);writeFileSync(join(db,"index.txt"),"");writeFileSync(join(db,"serial"),"01\n");
   writeFileSync(config,["[ca]","default_ca=c","[c]","database="+join(db,"index.txt"),"new_certs_dir="+db,
     "serial="+join(db,"serial"),"default_md=sha256","policy=p","unique_subject=no","[p]","commonName=supplied",""].join("\n"));
   execFileSync("openssl",["ca","-selfsign","-batch","-notext","-config",config,"-keyfile",key,"-in",csr,
     "-startdate","20200101000000Z","-enddate","20200102000000Z","-out",cert],{stdio:"ignore"});
 }
 const data=readFileSync(cert);
 const spki=new X509Certificate(data).publicKey.export({type:"spki",format:"der"});
 return {key:readFileSync(key),cert:data,pin:"sha256//"+createHash("sha256").update(spki).digest("base64")};
}

async function connectStatus(tunnel,authority){
 const address=new URL(tunnel.proxy.server);
 const client=net.connect(Number(address.port),address.hostname);
 try{
   const auth=Buffer.from(tunnel.proxy.username+":"+tunnel.proxy.password).toString("base64");
   let response="";
   client.write("CONNECT "+authority+" HTTP/1.1\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n");
   for await(const chunk of client){
     response+=chunk;
     if(response.includes("\r\n\r\n"))return Number(response.split(" ")[1]);
   }
   assert.fail("CONNECT closed before sending a status");
 }finally{client.destroy();}
}

test("UB11 CONNECT TLS preflight shares the relay leaf-pin and validity policy",{timeout:30000},async t=>{
 const dir=mkdtempSync(join(tmpdir(),"isoc-tunnel-certs-"));
 const originalTrust=tls.getCACertificates("default");
 try{
   const match=certificate(dir,"matching","fixture.invalid",1);
   const other=certificate(dir,"other","fixture.invalid",1);
   const mismatch=certificate(dir,"hostname","different.invalid",1);
   const expired=certificate(dir,"expired","fixture.invalid",-1);
   for(const [name,leaf,pin,trust,status] of [
     ["matching self-signed key",match,match.pin,null,200],
     ["wrong key on untrusted chain",other,match.pin,null,403],
     ["wrong key on trusted chain",other,match.pin,other.cert,403],
     ["expired matching leaf",expired,expired.pin,expired.cert,403],
     ["matching key permits the existing hostname exception",mismatch,mismatch.pin,mismatch.cert,200]
   ])await t.test(name,async()=>{
     tls.setDefaultCACertificates(trust?[...originalTrust,trust.toString()]:originalTrust);
     const sockets=new Set(),names=[];
     let connections=0,tunnel;
     // SNICallback runs during ClientHello, so the name is recorded even though the preflight
     // closes the socket as soon as it has read the certificate.
     const server=tls.createServer({key:leaf.key,cert:leaf.cert,SNICallback:(name,done)=>{
       names.push(name);
       done(null,tls.createSecureContext({key:leaf.key,cert:leaf.cert}));
     }});
     server.on("connection",socket=>{
       connections++;
       sockets.add(socket);
       socket.once("close",()=>sockets.delete(socket));
     });
     server.listen(0,"127.0.0.1");
     await once(server,"listening");
     try{
       const port=server.address().port,authority="fixture.invalid:"+port,diagnostics=[];
       if(name==="wrong key on trusted chain"){
         const control=tls.connect({host:"127.0.0.1",port,servername:"fixture.invalid"});
         try{
           await once(control,"secureConnect");
           assert.equal(control.authorized,true);
         }finally{control.destroy();}
         connections=0;
       }
       tunnel=await openNativeTunnelProxy({origin:"https://"+authority,pin,connectAddress:"127.0.0.1",
         onDiagnostic:event=>diagnostics.push(event.reason)});
       assert.ok(tunnel.args.includes("--ignore-certificate-errors-spki-list="+pin.slice(8)));
       assert.equal(await connectStatus(tunnel,authority),status);
       assert.equal(connections,status===200?2:1);
       assert.deepEqual(diagnostics,status===200?[]:["tls_verification"]);
       if(status===200){
         assert.deepEqual(names,["fixture.invalid"]);
         assert.equal(await connectStatus(tunnel,authority),200);
         assert.equal(connections,3,"a burst reuses the short-lived verification");
       }
     }finally{
       await tunnel?.close();
       for(const socket of sockets)socket.destroy();
       await new Promise(resolve=>server.close(resolve));
     }
   });
 }finally{
   tls.setDefaultCACertificates(originalTrust);
   rmSync(dir,{recursive:true,force:true});
 }
});

test("UB11 stalled TLS preflight returns 403 without a Chromium dial",{timeout:15000},async()=>{
 const sockets=new Set(),diagnostics=[];
 let connections=0,tunnel;
 const server=net.createServer(socket=>{
   connections++;
   sockets.add(socket);
   socket.once("close",()=>sockets.delete(socket));
 });
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 try{
   const authority="fixture.invalid:"+server.address().port;
   tunnel=await openNativeTunnelProxy({origin:"https://"+authority,connectAddress:"127.0.0.1",
     pin:"sha256//"+Buffer.alloc(32).toString("base64"),onDiagnostic:event=>diagnostics.push(event.reason)});
   assert.equal(await connectStatus(tunnel,authority),403);
   assert.equal(connections,1);
   assert.deepEqual(diagnostics,["tls_timeout"]);
 }finally{
   await tunnel?.close();
   for(const socket of sockets)socket.destroy();
   await new Promise(resolve=>server.close(resolve));
 }
});

test("UB11 a CA-admitted app is left to Chromium's own certificate verification",{timeout:15000},async()=>{
 const sockets=new Set(),diagnostics=[];
 let tunnel;
 const server=net.createServer(socket=>{sockets.add(socket);socket.once("close",()=>sockets.delete(socket));});
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 try{
   const authority="fixture.invalid:"+server.address().port;
   // No handshake runs in the tunnel, so a leaf pin that edge servers could rotate cannot fail the app.
   tunnel=await openNativeTunnelProxy({origin:"https://"+authority,connectAddress:"127.0.0.1",
     pin:"sha256//"+Buffer.alloc(32).toString("base64"),nativeCertificateException:false,
     onDiagnostic:event=>diagnostics.push(event.reason)});
   assert.equal(await connectStatus(tunnel,authority),200);
   assert.deepEqual(diagnostics,[]);
   assert.ok(!tunnel.args.some(arg=>arg.startsWith("--ignore-certificate-errors-spki-list")));
 }finally{
   await tunnel?.close();
   for(const socket of sockets)socket.destroy();
   await new Promise(resolve=>server.close(resolve));
 }
});

test("UB12 dynamic CONNECT bounds authorities and shares validated numeric resolutions",{timeout:10000},async t=>{
 const backend=net.createServer(socket=>socket.end());
 await new Promise(resolve=>backend.listen(0,"127.0.0.1",resolve));
 t.after(()=>new Promise(resolve=>backend.close(resolve)));
 const port=backend.address().port,lookups=new Map(),diagnostics=[];
 const policy=createDpTargetPolicy({
   allowCidrs:["127.0.0.0/8"],
   resolve:async host=>{
     lookups.set(host,(lookups.get(host)??0)+1);
     return host==="mixed.example"?["127.0.0.1","169.254.169.254"]:["127.0.0.1"];
   }
 });
 const tunnel=await openNativeTunnelProxy({origin:"https://app.example:"+port,connectAddress:"127.0.0.1",
   resolveDestination:policy.resolveDestination,onDiagnostic:event=>diagnostics.push(event)});
 t.after(()=>tunnel.close());
 const connect=host=>connectStatus(tunnel,host+":"+port);
 assert.deepEqual(await Promise.all([connect("idp.example"),connect("idp.example")]),[200,200]);
 assert.equal(lookups.get("idp.example"),1);
 assert.equal(await connect("mixed.example"),403);
 assert.equal(await connect("10.0.0.1"),403);
 assert.equal(await connect("169.254.169.254"),403);
 assert.equal(await connectStatus(tunnel,"idp.example:25"),403);
 for(let index=0;index<59;index++)assert.equal(await connect("cdn-"+index+".example"),200);
 assert.equal(await connect("overflow.example"),403);
 assert.equal(lookups.has("overflow.example"),false);
 assert.equal(await connect("idp.example"),200);
 assert.ok(diagnostics.every(event=>event.reason==="destination_denied"));
});
