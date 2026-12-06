import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {createVerifier} from "../cert-verify/verifier.mjs";
import {verifyPinnedPeer} from "./pinned_transport.mjs";
import {randomBytes,timingSafeEqual} from "node:crypto";
import {createDpTargetPolicy,canonicalSiteOrigin} from "../mcp/dp_target.mjs";
import {acceptCHFrameSwitch} from "./playwright_default_features.mjs";
import {settings} from "./target_settings.mjs";

const defaultResolve=createDpTargetPolicy().resolveDestination;
const MAX_AUTHORITIES=64;
const MAX_SOCKETS=256;

export async function openNativeTunnelProxy({origin,pin,connectAddress,nativeCertificateException=true,resolveDestination=defaultResolve,onDiagnostic}){
 const target=settings(origin,pin);
 const app=new URL(target.origin),appPort=Number(app.port||443);
 if(!appPort||(connectAddress!==undefined&&!net.isIP(connectAddress)))throw Error("Invalid TLS destination");
 const appAuthority=app.hostname+":"+appPort;
 const appEntry={hostname:app.hostname.replace(/^\[|\]$/gu,""),port:appPort,
   // A CA-admitted app (no Chromium SPKI exception) is verified by Chromium's own CA and hostname checks.
   // Edge servers behind one name can present different leaf keys, so a leaf pin would only add false failures.
   verifier:target.pin&&nativeCertificateException!==false?createVerifier(target.origin,pin):null,approvedUntil:0};
 const entries=new Map([[appAuthority,appEntry]]);
 const username="isoc",password=randomBytes(32).toString("base64url");
 const expected=Buffer.from("Basic "+Buffer.from(username+":"+password).toString("base64"));
 const sockets=new Set();
 let closed=false,closeResult;

 function destination(raw){
   if(!/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\]):[0-9]{1,5}$/iu.test(raw))return null;
   let url;
   try{url=new URL(canonicalSiteOrigin(new URL("https://"+raw).origin));}catch{return null;}
   const port=Number(url.port||443);
   if((port!==443&&port!==appPort)||raw.toLowerCase()!==url.hostname+":"+port)return null;
   const authority=url.hostname+":"+port;
   const existing=entries.get(authority);
   if(existing)return existing;
   if(entries.size>=MAX_AUTHORITIES)return null;
   const entry={hostname:url.hostname.replace(/^\[|\]$/gu,""),port};
   entries.set(authority,entry);
   return entry;
 }

 async function resolveEntry(entry){
   // The caller already admitted the app origin; an IP-literal app needs no second answer.
   if(entry===appEntry&&(connectAddress||net.isIP(entry.hostname)))return connectAddress??entry.hostname;
   if(performance.now()<entry.resolvedUntil)return entry.address;
   if(!entry.pending){
     // Keep stalled resolver calls bounded by the authority cap. A late answer
     // must never initiate a connection after the waiting client times out.
     entry.pending=Promise.resolve().then(()=>resolveDestination(entry.hostname)).then(address=>{
       if(!net.isIP(address))return null;
       entry.address=address;
       entry.resolvedUntil=performance.now()+5000;
       return address;
     }).catch(()=>null).finally(()=>{entry.pending=null;});
   }
   let deadline;
   try{
     return await Promise.race([entry.pending,new Promise(resolve=>{
       deadline=setTimeout(()=>resolve(null),5000);
       deadline.unref();
     })]);
   }finally{clearTimeout(deadline);}
 }

 function preflight(entry,address){
   const {hostname,port,verifier}=entry;
   if(entry.approvedAddress===address&&performance.now()<entry.approvedUntil)return Promise.resolve({address});
   // Share an in-flight handshake and reuse a success for at most five seconds.
   return entry.verification??=new Promise(resolve=>{
     const socket=tls.connect({host:address,port,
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
         entry.approvedAddress=address;
         entry.approvedUntil=performance.now()+Math.max(0,Math.min(5000,Date.parse(peer.valid_to)-Date.now()));
         finish();
       }catch{finish("tls_verification");}
     });
   }).catch(()=>({reason:"tls_verification"})).finally(()=>{entry.verification=undefined;});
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
   if(closed||sockets.size>=MAX_SOCKETS)return socket.destroy();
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
   const entry=destination(req.url);
   client.allowHalfOpen=true;
   client.pause();
   const address=entry&&await resolveEntry(entry);
   if(closed||client.destroyed)return client.destroy();
   if(!address){
     diagnostic("destination_denied",start);
     return reject(client,"403 Forbidden");
   }
   if(entry.verifier){
     const result=await preflight(entry,address);
     if(closed||client.destroyed)return client.destroy();
     if(result.reason||result.address!==address){
       diagnostic(result.reason??"tls_verification",start,"upstream");
       return reject(client,"403 Forbidden");
     }
   }
   if(sockets.size>=MAX_SOCKETS){
     diagnostic("destination_denied",start);
     return reject(client,"503 Service Unavailable");
   }
   const upstream=net.createConnection({host:address,port:entry.port,allowHalfOpen:true});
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
     ...(target.pin&&nativeCertificateException?["--ignore-certificate-errors-spki-list="+target.pin]:[]),acceptCHFrameSwitch]),
   close(){
     if(closeResult)return closeResult;
     closed=true;
     for(const socket of sockets)socket.destroy();
     closeResult=new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
     return closeResult;
   }
 });
}
