import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {createVerifier} from "../cert-verify/verifier.mjs";
import {verifyPinnedPeer} from "./pinned_transport.mjs";
import {randomBytes,timingSafeEqual} from "node:crypto";
import {settings} from "./target_settings.mjs";

export async function openNativeTunnelProxy({origin,pin,connectAddress,onDiagnostic}){
 const target=settings(origin,pin);
 if(connectAddress!==undefined&&!net.isIP(connectAddress))throw Error("Invalid pinned TLS destination");
 const verifier=target.pin?createVerifier(target.origin,pin):null;
 const url=new URL(target.origin);
 const port=Number(url.port||443);
 if(!port)throw Error("Nonzero target port required");
 const authority=url.hostname+":"+port;
 const hostname=url.hostname.replace(/^\[|\]$/gu,"");
 const username="isoc",password=randomBytes(32).toString("base64url");
 const expected=Buffer.from("Basic "+Buffer.from(username+":"+password).toString("base64"));
 const sockets=new Set();
 let closed=false,closeResult,verification;
 let approvedAddress,approvedUntil=0;

 function preflight(){
   if(performance.now()<approvedUntil)return Promise.resolve({address:approvedAddress});
   // Share an in-flight handshake and reuse a success for at most five seconds.
   return verification??=new Promise(resolve=>{
     const socket=tls.connect({host:connectAddress??hostname,port,
       ...(net.isIP(hostname)?{}:{servername:hostname}),rejectUnauthorized:false,
       ALPNProtocols:["h2","http/1.1"]});
     track(socket);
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
         approvedAddress=socket.remoteAddress;
         approvedUntil=performance.now()+Math.max(0,Math.min(5000,Date.parse(peer.valid_to)-Date.now()));
         finish();
       }catch{finish("tls_verification");}
     });
   }).catch(()=>({reason:"tls_verification"})).finally(()=>{verification=undefined;});
 }
 const server=http.createServer((_req,res)=>res.writeHead(403,{Connection:"close"}).end());
 function track(socket){
   sockets.add(socket);
   socket.once("close",()=>sockets.delete(socket));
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
   if(req.url!==authority){
     diagnostic("destination_denied",start);
     return reject(client,"403 Forbidden");
   }
   const actual=Buffer.from(req.headers["proxy-authorization"]??"");
   if(actual.length!==expected.length||!timingSafeEqual(actual,expected))
     return reject(client,"407 Proxy Authentication Required",'Proxy-Authenticate: Basic realm="ISOC"\r\n');
   client.allowHalfOpen=true;
   client.pause();
   let address=connectAddress??hostname;
   if(verifier){
     const result=await preflight();
     if(closed||client.destroyed)return;
     if(result.reason){
       diagnostic(result.reason,start,"upstream");
       return reject(client,"403 Forbidden");
     }
     address=result.address;
   }
   const upstream=net.createConnection({host:address,port,allowHalfOpen:true});
   track(upstream);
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
     if(closed||client.destroyed)return destroy();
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
   args:Object.freeze(["--proxy-bypass-list=<-loopback>",
     "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
     ...(target.pin?["--ignore-certificate-errors-spki-list="+target.pin]:[])]),
   close(){
     if(closeResult)return closeResult;
     closed=true;
     for(const socket of sockets)socket.destroy();
     closeResult=new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
     return closeResult;
   }
 });
}
