import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {createVerifier} from "../cert-verify/verifier.mjs";
import {verifyPinnedPeer} from "./pinned_transport.mjs";
import {randomBytes,timingSafeEqual} from "node:crypto";
import {createDpTargetPolicy,canonicalSiteOrigin} from "../mcp/dp_target.mjs";
import {acceptCHFrameSwitch} from "./playwright_default_features.mjs";
import {publicWebUrl} from "./same_site.mjs";
import {settings} from "./target_settings.mjs";

const defaultResolve=createDpTargetPolicy().resolveDestination;
const MAX_AUTHORITIES=64;
const MAX_SOCKETS=256;

// The browser's side of a destination-bound proxy, the same whether the proxy runs in this process or in the Core.
export function browserProxyArgs(target,nativeCertificateException){
 return Object.freeze(["--proxy-bypass-list=<-loopback>",
   "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
   ...(target?.pin&&nativeCertificateException?["--ignore-certificate-errors-spki-list="+target.pin]:[]),acceptCHFrameSwitch]);
}

export async function openNativeTunnelProxy({origin,pin,connectAddress,nativeCertificateException=true,resolveDestination=defaultResolve,resolveDial,publicContext=false,onDiagnostic}){
 const target=publicContext?null:settings(origin,pin);
 const app=target&&new URL(target.origin),appPort=app&&Number(app.port||443);
 if(!publicContext&&(!appPort||(connectAddress!==undefined&&!net.isIP(connectAddress))))throw Error("Invalid TLS destination");
 const appAuthority=app?app.hostname+":"+appPort:null;
 const appEntry=app&&{hostname:app.hostname.replace(/^\[|\]$/gu,""),port:appPort,
   // A CA-admitted app (no Chromium SPKI exception) is verified by Chromium's own CA and hostname checks.
   // Edge servers behind one name can present different leaf keys, so a leaf pin would only add false failures.
   verifier:target.pin&&nativeCertificateException!==false?createVerifier(target.origin,pin):null,approvedUntil:0};
 const entries=new Map(app?[[appAuthority,appEntry]]:[]);
 const username="isoc",password=randomBytes(32).toString("base64url");
 const expected=Buffer.from("Basic "+Buffer.from(username+":"+password).toString("base64"));
 const sockets=new Set();
 let closed=false,closeResult,pendingHttp=0;

 function destination(raw){
   if(publicContext){
     if(!/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\]):[0-9]{1,5}$/iu.test(raw))return null;
     const url=publicWebUrl("https://"+raw);
     return url&&publicEntry(url);
   }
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

 function publicEntry(url){
   const port=Number(url.port||(url.protocol==="http:"?80:443));
   const hostname=url.hostname.replace(/^\[|\]$/gu,"").replace(/\.$/u,"");
   const key=hostname+":"+port;
   if(entries.has(key))return entries.get(key);
   if(entries.size>=MAX_AUTHORITIES){
     const idle=[...entries].find(([,entry])=>!entry.pending&&!entry.waiters);
     if(!idle)return null;
     entries.delete(idle[0]);
   }
   const entry={hostname,port};
   entries.set(key,entry);
   return entry;
 }

 async function resolveEntry(entry){
   // The caller already admitted the app origin; an IP-literal app needs no second answer.
   if(entry===appEntry&&(connectAddress||net.isIP(entry.hostname)))return connectAddress??entry.hostname;
   if(!publicContext&&performance.now()<entry.resolvedUntil)return entry.address;
   if(publicContext&&resolveDial){
     try{
       const address=await resolveDial(entry.hostname,entry.port);
       return Array.isArray(address)?address.length>0&&address.length<=16&&address.every(ip=>net.isIP(ip))?address:null:
         typeof address==="string"&&net.isIP(address)?address:null;
     }catch{return null;}
   }
   if(!entry.pending){
     // Keep stalled resolver calls bounded by the authority cap. A late answer
     // must never initiate a connection after the waiting client times out.
     entry.pending=Promise.resolve().then(()=>publicContext?resolveDestination(entry.hostname,{publicContext:true,all:true}):resolveDestination(entry.hostname)).then(address=>{
       if(publicContext&&Array.isArray(address)){
         if(!address.length||address.length>16||!address.every(ip=>typeof ip==="string"&&net.isIP(ip)))return null;
       }else if(typeof address!=="string"||!net.isIP(address))return null;
       entry.address=address;
       entry.resolvedUntil=performance.now()+5000;
       return address;
     }).catch(()=>null).finally(()=>{entry.pending=null;});
   }
   let deadline;
   entry.waiters=(entry.waiters??0)+1;
   try{
     return await Promise.race([entry.pending,new Promise(resolve=>{
       deadline=setTimeout(()=>resolve(null),5000);
       deadline.unref();
     })]);
   }finally{entry.waiters--;clearTimeout(deadline);}
 }

 function dialOptions(entry,addresses){
   if(!Array.isArray(addresses)||addresses.length===1)
     return {host:Array.isArray(addresses)?addresses[0]:addresses,port:entry.port};
   // Node races address families using this fixed numeric list. No system DNS
   // lookup can run between admission and the individual connection attempts.
   const candidates=addresses.map(address=>({address,family:net.isIP(address)}));
   return {host:entry.hostname,port:entry.port,autoSelectFamily:true,
     lookup(_host,options,callback){
       if(options.all)callback(null,candidates);
       else callback(null,candidates[0].address,candidates[0].family);
     }};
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
 // Chromium sends HTTP in absolute form to HTTP proxies and uses CONNECT
 // for HTTPS. Relay HTTP to the admitted IP with the original Host header.
 function authorized(req){
   const actual=Buffer.from(req.headers["proxy-authorization"]??"");
   return actual.length===expected.length&&timingSafeEqual(actual,expected);
 }
 function relayHeaders(headers){
   const removed=new Set(["connection","proxy-connection","proxy-authorization","proxy-authenticate",
     "keep-alive","te","trailer","transfer-encoding","upgrade",...(headers.connection??"").toLowerCase().split(",").map(value=>value.trim())]);
   return Object.fromEntries(Object.entries(headers).filter(([name])=>!removed.has(name)));
 }
 const server=http.createServer(async(req,res)=>{
   const fail=(status,headers={})=>res.writeHead(status,{Connection:"close",...headers}).end();
   if(!publicContext)return fail(403);
   if(!authorized(req))return fail(407,{"Proxy-Authenticate":'Basic realm="ISOC"'});
   const url=publicWebUrl(req.url);
   const entry=url?.protocol==="http:"&&publicEntry(url);
   const address=entry&&await resolveEntry(entry);
   if(closed||res.destroyed)return;
   if(!address)return fail(403,{"X-Isoc-Destination-Denied":"1"});
   if(sockets.size+pendingHttp>=MAX_SOCKETS)return fail(503);
   pendingHttp++;
   const upstream=http.request({...dialOptions(entry,address),path:url.pathname+url.search,
     method:req.method,agent:false,headers:{...relayHeaders(req.headers),host:url.host}},response=>{
     const headers=relayHeaders(response.headers);
     delete headers["x-isoc-destination-denied"];
     res.writeHead(response.statusCode,headers);
     response.on("error",()=>res.destroy());
     response.pipe(res);
   });
   upstream.on("socket",socket=>{
     pendingHttp--;
     track(socket);
     socket.setTimeout(10000,()=>upstream.destroy());
     socket.once("connect",()=>socket.setTimeout(0));
   });
   upstream.on("error",()=>res.headersSent?res.destroy():fail(502));
   res.on("close",()=>upstream.destroy());
   req.on("error",()=>upstream.destroy());
   req.pipe(upstream);
 });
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
   if(closed||sockets.size+pendingHttp>=MAX_SOCKETS)return socket.destroy();
   track(socket);
   socket.on("error",()=>socket.destroy());
   if(closed)socket.destroy();
 });
 server.on("upgrade",(_req,socket)=>reject(socket,"403 Forbidden"));
 server.on("connect",async(req,client,head)=>{
   const start=performance.now();
   if(closed)return client.destroy();
   if(!authorized(req))
     return reject(client,"407 Proxy Authentication Required",'Proxy-Authenticate: Basic realm="ISOC"\r\n');
   const entry=destination(req.url);
   client.allowHalfOpen=true;
   client.pause();
   const address=entry&&await resolveEntry(entry);
   if(closed||client.destroyed)return client.destroy();
   if(!address){
     if(publicContext&&entry)entry.deniedAt=performance.now();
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
   if(sockets.size+pendingHttp>=MAX_SOCKETS){
     diagnostic("destination_denied",start);
     return reject(client,"503 Service Unavailable");
   }
   if(publicContext)entry.deniedAt=undefined;
   const upstream=net.createConnection({...dialOptions(entry,address),allowHalfOpen:true});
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
 const relayOrigin="http://127.0.0.1:"+server.address().port;
 return Object.freeze({
   proxy:Object.freeze({server:relayOrigin,username,password}),
   args:browserProxyArgs(target,nativeCertificateException),
   ...(publicContext?{
     challengeCredentials(challenge){
       if(challenge.source==="Proxy"&&challenge.realm==="ISOC"&&typeof challenge.origin==="string"){
         const address=challenge.origin.startsWith("http://")?challenge.origin:"http://"+challenge.origin;
         const challenger=URL.canParse(address)?new URL(address):null;
         if(challenger?.origin===relayOrigin&&!challenger.username&&!challenger.password)
           return {response:"ProvideCredentials",username,password};
       }
       return {response:"CancelAuth"};
     },
     destinationDenied(url){
       const port=url.port||(url.protocol==="http:"?80:443);
       const host=url.hostname.replace(/^\[|\]$/gu,"").replace(/\.$/u,"");
       return performance.now()-(entries.get(host+":"+port)?.deniedAt??-Infinity)<5000;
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
