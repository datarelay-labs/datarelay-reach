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
   await denied("CONNECT another.example:443 HTTP/1.1\r\n"+auth+"\r\n",403);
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

test("UB12 multi-authority CONNECT admits exact destinations and retires sign-in sockets",{timeout:10000},async t=>{
 const peers=new Set();
 let dials=0;
 const server=net.createServer(socket=>{
   dials++;
   peers.add(socket);
   socket.once("close",()=>peers.delete(socket));
 });
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 t.after(async()=>{
   for(const peer of peers)peer.destroy();
   await new Promise(resolve=>server.close(resolve));
 });
 const port=server.address().port;
 const app="app.example:"+port,idp="idp.example:"+port,resource="assets.example:"+port;
 const denied=[];
 const profile=(authority,role)=>({origin:"https://"+authority,role,certificateMode:"ca",connectAddress:"127.0.0.1"});
 const tunnel=await openNativeTunnelProxy({origin:"https://"+app,connectAddress:"127.0.0.1",
   authorities:[profile(resource,"resource")],onDenied:origin=>denied.push(origin)});
 t.after(()=>tunnel.close());
 assert.ok(!tunnel.args.some(arg=>arg.startsWith("--ignore-certificate-errors")));
 async function connect(authority,authenticated=true){
   const url=new URL(tunnel.proxy.server);
   const socket=net.connect(Number(url.port),url.hostname);
   const auth=Buffer.from(tunnel.proxy.username+":"+tunnel.proxy.password).toString("base64");
   socket.write("CONNECT "+authority+" HTTP/1.1\r\n"+(authenticated?"Proxy-Authorization: Basic "+auth+"\r\n":"")+"\r\n");
   const [bytes]=await once(socket,"data");
   return {socket,status:Number(bytes.toString().split(" ")[1])};
 }
 const unauthenticated=await connect(idp,false);
 assert.equal(unauthenticated.status,407);
 unauthenticated.socket.destroy();
 assert.deepEqual(denied,[]);
 assert.equal(await connectStatus(tunnel,idp),403);
 assert.deepEqual(denied,["https://"+idp]);
 assert.equal(dials,0);
 tunnel.admit(profile(idp,"signin"));
 assert.throws(()=>tunnel.admit(profile(idp,"resource")));
 tunnel.verifying();
 const active=await connect(idp);
 assert.equal(active.status,200);
 const appTunnel=await connect(app),resourceTunnel=await connect(resource);
 assert.equal(appTunnel.status,200);
 assert.equal(resourceTunnel.status,200);
 const idpClosed=once(active.socket,"close");
 tunnel.handBack();
 await idpClosed;
 assert.equal(await connectStatus(tunnel,idp),403);
 assert.equal(await connectStatus(tunnel,"unapproved.example:"+port),403);
 assert.equal(dials,3);
 assert.equal(appTunnel.socket.destroyed,false);
 assert.equal(resourceTunnel.socket.destroyed,false);
 const resourceClosed=once(resourceTunnel.socket,"close");
 tunnel.removeAuthority(resource);
 await resourceClosed;
 assert.equal(await connectStatus(tunnel,resource),403);
 assert.equal(dials,3);
 appTunnel.socket.destroy();
});

test("UB12 replaced authority cannot reuse the stale generation after TLS preflight",{timeout:10000},async t=>{
 const dir=mkdtempSync(join(tmpdir(),"isoc-tunnel-generation-"));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const leaf=certificate(dir,"idp","fixture.invalid",1);
 const server=tls.createServer(leaf);
 let dials=0;
 const peers=new Set();
 server.on("connection",socket=>{
   dials++;
   peers.add(socket);
   socket.once("close",()=>peers.delete(socket));
 });
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 t.after(async()=>{
   for(const peer of peers)peer.destroy();
   await new Promise(resolve=>server.close(resolve));
 });
 const authority="fixture.invalid:"+server.address().port;
 const entry={origin:"https://"+authority,pin:leaf.pin,role:"signin",certificateMode:"ca",connectAddress:"127.0.0.1"};
 const tunnel=await openNativeTunnelProxy({origin:"https://app.example",connectAddress:"127.0.0.1",authorities:[entry]});
 t.after(()=>tunnel.close());
 const connect=tls.connect;
 const interception=t.mock.method(tls,"connect",(...args)=>{
   const socket=connect(...args);
   socket.once("close",()=>{
     tunnel.removeAuthority(authority);
     tunnel.admit(entry);
   });
   return socket;
 });
 const proxy=new URL(tunnel.proxy.server);
 const client=net.connect(Number(proxy.port),proxy.hostname);
 const auth=Buffer.from(tunnel.proxy.username+":"+tunnel.proxy.password).toString("base64");
 let response="";
 client.on("data",chunk=>{response+=chunk;});
 client.write("CONNECT "+authority+" HTTP/1.1\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n");
 await once(client,"close");
 interception.mock.restore();
 assert.equal(response,"");
 assert.equal(dials,1,"only the preflight dial reached the previous generation");
 assert.equal(await connectStatus(tunnel,authority),200);
 assert.equal(dials,3,"a replacement requires a fresh preflight and upstream connection");
});
