import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {createVerifier} from "../cert-verify/verifier.mjs";
import {verifyPinnedPeer} from "./pinned_transport.mjs";
import {randomBytes,timingSafeEqual} from "node:crypto";
import {settings} from "./target_settings.mjs";

export async function openNativeTunnelProxy({origin,pin,connectAddress,authorities,onDenied,onDiagnostic}){
 const multi=authorities!==undefined;
 const target=settings(origin,pin);
 const entries=new Map();
 let phase="human_login";
 function admit({origin,pin,connectAddress,role,certificateMode}){
   const target=settings(origin,pin);
   if((multi||connectAddress!==undefined)&&!net.isIP(connectAddress))throw Error("Invalid TLS destination");
   if(multi&&(origin!==target.origin||certificateMode!=="ca"||
      !["app","signin","resource"].includes(role)||(role==="app")!==(origin===appOrigin)))
     throw Error("Invalid native authority");
   const url=new URL(target.origin),port=Number(url.port||443);
   if(!port)throw Error("Nonzero target port required");
   const authority=url.hostname+":"+port;
   if(entries.size>=9||entries.has(authority)||closed||phase==="ai")throw Error("Native authority unavailable");
   entries.set(authority,{authority,role,connectAddress,certificateMode,port,
     hostname:url.hostname.replace(/^\[|\]$/gu,""),verifier:target.pin?createVerifier(target.origin,pin):null,
     sockets:new Set(),approvedUntil:0});
 }
 const appOrigin=target.origin;
 const username="isoc",password=randomBytes(32).toString("base64url");
 const expected=Buffer.from("Basic "+Buffer.from(username+":"+password).toString("base64"));
 const sockets=new Set();
 let closed=false,closeResult;
 if(multi&&(!Array.isArray(authorities)||authorities.length>8))throw Error("Invalid native authority set");
 admit({origin:appOrigin,pin,connectAddress,role:"app",certificateMode:multi?"ca":target.pin?"pin":"ca"});
 for(const entry of authorities??[])admit(entry);

 function current(entry){
   return !closed&&entries.get(entry.authority)===entry&&(phase!=="ai"||entry.role!=="signin");
 }
 function remove(entry){
   entries.delete(entry.authority);
   for(const socket of entry.sockets)socket.destroy();
 }

 function preflight(entry){
   const {connectAddress,hostname,port,verifier}=entry;
   if(performance.now()<entry.approvedUntil)return Promise.resolve({address:entry.approvedAddress});
   // Share an in-flight handshake and reuse a success for at most five seconds.
   return entry.verification??=new Promise(resolve=>{
     const socket=tls.connect({host:connectAddress??hostname,port,
       ...(net.isIP(hostname)?{}:{servername:hostname}),rejectUnauthorized:false,
       ALPNProtocols:["h2","http/1.1"]});
     track(socket,entry);
     const deadline=setTimeout(()=>finish("tls_timeout"),10000);
     deadline.unref();
     let settled=false;
     function finish(reason){
       if(settled)return;
       settled=true;
       clearTimeout(deadline);
       const address=socket.remoteAddress;
       const result=reason?{reason}:{address};
       if(socket.closed)resolve(result);
       else{
         socket.once("close",()=>resolve(result));
         socket.destroy();
       }
     }
     socket.on("error",()=>finish("tls_verification"));
     socket.once("close",()=>finish("tls_verification"));
     socket.once("secureConnect",()=>{
       try{
         const peer=socket.getPeerCertificate();
         if(!socket.remoteAddress||!verifyPinnedPeer(socket,hostname,verifier,peer))
           return finish("tls_verification");
         entry.approvedAddress=socket.remoteAddress;
         entry.approvedUntil=performance.now()+Math.max(0,Math.min(5000,Date.parse(peer.valid_to)-Date.now()));
         finish();
       }catch{finish("tls_verification");}
     });
   }).catch(()=>({reason:"tls_verification"})).finally(()=>{entry.verification=undefined;});
 }
 const server=http.createServer((_req,res)=>res.writeHead(403,{Connection:"close"}).end());
 function track(socket,entry){
   entry?.sockets.add(socket);
   sockets.add(socket);
   socket.once("close",()=>{sockets.delete(socket);entry?.sockets.delete(socket);});
 }
 function reject(socket,status,headers=""){
   socket.end("HTTP/1.1 "+status+"\r\n"+headers+"Connection: close\r\nContent-Length: 0\r\n\r\n",
     ()=>socket.destroy());
 }
 function diagnostic(reason,start,phase="proxy"){
   if(!closed)try{onDiagnostic?.({kind:"browser_relay",phase,reason,ms:Math.round(performance.now()-start)});}catch{}
 }
 server.on("connection",socket=>{
   track(socket);
   socket.on("error",()=>socket.destroy());
   if(closed)socket.destroy();
 });
 server.on("upgrade",(_req,socket)=>reject(socket,"403 Forbidden"));
 server.on("connect",async(req,client,head)=>{
   const start=performance.now();
   if(closed)return client.destroy();
   const actual=Buffer.from(req.headers["proxy-authorization"]??"");
   if(actual.length!==expected.length||!timingSafeEqual(actual,expected))
     return reject(client,"407 Proxy Authentication Required",'Proxy-Authenticate: Basic realm="ISOC"\r\n');
   const entry=entries.get(req.url);
   if(!entry||!current(entry)){
     diagnostic("destination_denied",start);
     // Only exact host:port syntax reaches the trusted viewer. Never include a URL path.
     if(multi&&phase!=="ai"&&/^(?:[a-z0-9.-]+|\[[0-9a-f:]+\]):[0-9]{1,5}$/u.test(req.url)){
       try{onDenied?.(new URL("https://"+req.url).origin);}catch{}
     }
     return reject(client,"403 Forbidden");
   }
   track(client,entry);
   const {connectAddress,hostname,port,verifier}=entry;
   client.allowHalfOpen=true;
   client.pause();
   let address=connectAddress??hostname;
   if(verifier){
     const result=await preflight(entry);
     if(!current(entry)||client.destroyed)return client.destroy();
     if(result.reason){
       diagnostic(result.reason,start,"upstream");
       return reject(client,"403 Forbidden");
     }
     address=connectAddress??result.address;
   }
   const upstream=net.createConnection({host:address,port,allowHalfOpen:true});
   track(upstream,entry);
   const deadline=setTimeout(()=>{
     diagnostic("deadline",start,"upstream");
     destroy();
   },10000);
   deadline.unref();
   function destroy(){
     clearTimeout(deadline);
     client.destroy();
     upstream.destroy();
   }
   upstream.once("error",()=>{
     diagnostic("request_failed",start,"upstream");
     destroy();
   });
   client.once("error",destroy);
   // A clean close can precede draining the other socket's write queue.
   for(const socket of [client,upstream])socket.once("close",()=>{
     if(!socket.readableEnded||!socket.writableFinished)destroy();
   });
   upstream.once("connect",()=>{
     clearTimeout(deadline);
     if(!current(entry)||client.destroyed)return destroy();
     client.write("HTTP/1.1 200 Connection established\r\n\r\n");
     // Node supplies bytes that followed the CONNECT header in the same read.
     // Put them back in the stream so pipe handles ordering and backpressure.
     if(head.length)client.unshift(head);
     client.pipe(upstream);
     upstream.pipe(client);
   });
 });
 try{
   await new Promise((resolve,reject)=>{
     server.once("error",reject);
     server.listen(0,"127.0.0.1",()=>{
       server.off("error",reject);
       resolve();
     });
   });
 }catch(error){
   for(const socket of sockets)socket.destroy();
   throw error;
 }
 return Object.freeze({
   proxy:Object.freeze({server:"http://127.0.0.1:"+server.address().port,username,password}),
   // Chromium's SPKI exception is process-wide. Multi-authority bindings require
   // native CA trust even for the app, with optional separate pin preflight.
   args:Object.freeze(["--proxy-bypass-list=<-loopback>",
     "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
     ...(!multi&&target.pin?["--ignore-certificate-errors-spki-list="+target.pin]:[])]),
   ...(multi?{
     admit,
     removeAuthority(authority){
       const entry=entries.get(authority);
       if(entry&&entry.role!=="app")remove(entry);
     },
     beginSignIn(){
       if(closed||phase!=="ai")return false;
       phase="human_login";
       for(const entry of authorities)if(entry.role==="signin")admit(entry);
       return true;
     },
     verifying(){if(phase==="human_login")phase="verifying";},
     handBack(){
       phase="ai";
       for(const entry of entries.values())if(entry.role==="signin")remove(entry);
     }
   }:{}),
   close(){
     if(closeResult)return closeResult;
     closed=true;
     for(const socket of sockets)socket.destroy();
     closeResult=new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
     return closeResult;
   }
 });
}
