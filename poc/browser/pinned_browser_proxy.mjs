// Private Chromium proxy. Chromium handles cookies and redirect semantics.
// The only CONNECT destination is a loopback TLS relay for the configured DP.
import http from "node:http";
import https from "node:https";
import net from "node:net";
import {execFile} from "node:child_process";
import {mkdtemp,readFile,rm,statfs} from "node:fs/promises";
import {join} from "node:path";
import {promisify} from "node:util";
import {createHash,randomBytes,timingSafeEqual,X509Certificate} from "node:crypto";
import {settings} from "./target_settings.mjs";
import {Transform} from "node:stream";
import {pipeline} from "node:stream/promises";
import {fileLimits} from "./file_spool.mjs";
import {createPinnedTransport} from "./pinned_transport.mjs";
import {createRequestDiagnostics,replyKind} from "./request_diagnostics.mjs";
import {upstreamDocumentHeader} from "./universal_policy.mjs";

const exec=promisify(execFile);
const sizeLimit=32*1024*1024;
let relayBytes=0;
const streamReservation=512*1024;
const requestLimit=2*1024*1024;
const hop=new Set(["connection","keep-alive","proxy-authenticate","proxy-authorization","proxy-connection",
 "transfer-encoding","upgrade","te","trailer"]);

export async function createRelayCertificate(){
 // OpenSSL requires reopenable file descriptors here. Generate the ephemeral
 // relay key on Linux tmpfs and remove its staging directory immediately.
 const memory="/dev/shm";
 if((await statfs(memory)).type!==0x01021994)throw Error("Local relay requires tmpfs");
 const dir=await mkdtemp(join(memory,"isoc-relay-"));
 const keyPath=join(dir,"key.pem"),certPath=join(dir,"cert.pem");
 try{
   await exec("openssl",["req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
    "-days","1","-subj","/CN=ISOC local browser relay","-keyout",keyPath,"-out",certPath],{maxBuffer:16384,timeout:5000});
   const [key,cert]=await Promise.all([readFile(keyPath),readFile(certPath)]);
   const spki=new X509Certificate(cert).publicKey.export({type:"spki",format:"der"});
   return {key,cert,pin:createHash("sha256").update(spki).digest("base64")};
 }finally{
   await rm(dir,{recursive:true,force:true});
 }
}

function listen(server){
 return new Promise((resolve,reject)=>{
   server.once("error",reject);
   server.listen(0,"127.0.0.1",()=>{
     server.off("error",reject);
     resolve(server.address().port);
   });
 });
}

export async function openPinnedBrowserProxy({origin,pin,connectAddress,allowRequest,acceptDownload=null,observeResponse=null,observeUpload=null,onDiagnostic=null,requestMode=null,onRequestFailure=null,onLoginResourceError=null,labelPath=undefined,diagnosticLabels,readPool=false,universal=false}){
 const config=settings(origin,pin);
 if(typeof allowRequest!=="function")throw Error("Trusted browser effect policy required");
 const target=new URL(config.origin),authority=target.hostname+":"+(target.port||443);
 const upstream=createPinnedTransport(config.origin,pin,{connectAddress,readPool});
 const ephemeral=await createRelayCertificate().catch(()=>{
   upstream.close();
   throw Error("Local browser relay unavailable");
 });
 const username="isoc",password=randomBytes(32).toString("base64url");
 const expected=Buffer.from("Basic "+Buffer.from(username+":"+password).toString("base64"));
 const sockets=new Set(),admittedPorts=new Set();
 const reported=new Map();
 const reportRequest=createRequestDiagnostics(typeof requestMode==="function"?onDiagnostic:null,
   {onFailure:typeof requestMode==="function"?onRequestFailure:null,onLoginResourceError,labelPath,...diagnosticLabels});
 function reportFailure(error,signal,phase,started){
   const reason=signal.aborted?signal.reason==="deadline"?"deadline":"client_closed":
     error?.code==="ECONNRESET"?"connection_reset":
     error?.message==="Pinned TLS verification failed"?"tls_verification":
     error?.message==="Pinned TLS negotiation timed out"?"tls_timeout":"request_failed";
   reportCategory(phase,reason,started);
 }
 function reportCategory(phase,reason,started){
   const key=phase+" "+reason;
   const now=performance.now();
   if(closed||now-(reported.get(key)??-Infinity)<1000)return;
   reported.set(key,now);
   try{onDiagnostic?.({kind:"browser_relay",phase,reason,ms:Math.round(now-started)});}catch{}
 }
 let proxy,relay,relayPort,closed=false,closeResult;
 const track=socket=>{sockets.add(socket);socket.once("close",()=>sockets.delete(socket));};
 function acknowledge(socket,status,headers=""){
   socket.end("HTTP/1.1 "+status+"\r\n"+headers+"Connection: close\r\nContent-Length: 0\r\n\r\n");
 }
 try{
   relay=https.createServer(ephemeral,async(req,res)=>{
     const abort=new AbortController();
     const started=performance.now();
     const timer=setTimeout(()=>{
       abort.abort("deadline");
       if(!req.complete)req.destroy();
     },60000);
     res.once("close",()=>{if(!res.writableFinished)abort.abort("client_closed");});
     let phase="request",request,mode,reserved=0;
     const note=(source,reason,status,upstream_status,reply)=>{
       if(request)reportRequest({request,mode,source,reason,status,upstream_status,reply,ms:performance.now()-started});
     };
     try{
       if(closed||!admittedPorts.has(req.socket.remotePort)||(req.headers.host!==target.host&&req.headers.host!==authority)||
          typeof req.url!=="string"||!req.url.startsWith("/")||req.url.startsWith("//")||
          /[\\\x00-\x20]/u.test(req.url))return res.writeHead(403).end();
       const url=new URL(req.url,config.origin);
       if(url.origin!==config.origin||url.hash||req.headers.upgrade)return res.writeHead(403).end();
       const nativeEffect=req.headers["x-isoc-native-effect"];
       request={url,method:req.method,contentType:req.headers["content-type"],nativeEffect,
         fetchDest:req.headers["sec-fetch-dest"],fetchSite:req.headers["sec-fetch-site"],fetchMode:req.headers["sec-fetch-mode"]};
       mode=requestMode?.();
       const cap=universal?fileLimits.binding+1024*1024:requestLimit;
       const refuse=(status,reason)=>{
         if(universal)note("relay",reason,status);
         res.writeHead(status,{"Connection":"close"}).end();
       };
       const reserve=bytes=>{
         if(relayBytes+bytes>fileLimits.relay)return false;
         reserved+=bytes;
         relayBytes+=bytes;
         return true;
       };
       if(universal&&!reserve(streamReservation))return refuse(503,"file_quota");
       if(Number(req.headers["content-length"])>cap)return refuse(413,"file_too_large");
       const chunks=[];
       let length=0;
       for await(const chunk of req.iterator({destroyOnReturn:false})){
         length+=chunk.length;
         if(length>cap)return refuse(413,"file_too_large");
         if(universal&&!reserve(2*chunk.length))return refuse(503,"file_quota");
         chunks.push(chunk);
       }
       const body=Buffer.concat(chunks,length);
       chunks.length=0;
       request.body=body;
       if(!universal)mode=requestMode?.();
       if(closed||abort.signal.aborted||allowRequest(request)!==true){
         note("policy","denied",403);
         return res.writeHead(403).end();
       }
       const headers=Object.fromEntries(Object.entries(req.headers).filter(([key])=>!hop.has(key)&&key!=="x-isoc-native-effect"));
       phase="upstream";
       const responseHeadersFor=(status,headers)=>{
         const responseHeaders=Object.fromEntries(Object.entries(headers).filter(([key])=>!hop.has(key)));
         if(typeof responseHeaders.location==="string"&&status>=300&&status<400){
           const redirect=new URL(responseHeaders.location,url);
           if(redirect.origin!==config.origin||redirect.username||redirect.password){
             note("relay","redirect",403,status);
             res.writeHead(403).end();
             return null;
           }
         }
         return responseHeaders;
       };
       const allowDeferred=()=>!closed&&!abort.signal.aborted&&requestMode?.()===mode&&allowRequest(request)===true;
       if(universal){
         await upstream.request(url.href,{method:req.method,headers,body,signal:abort.signal,maxBytes:fileLimits.file,
           allowDeferred,consumeResponse:async incoming=>{
             phase="response";
             const status=incoming.statusCode;
             const responseHeaders=responseHeadersFor(status,incoming.headers);
             if(!responseHeaders){incoming.destroy();return;}
             const max=Math.max(sizeLimit,fileLimits.file);
             if(req.method!=="HEAD"&&Number(responseHeaders["content-length"])>max){
               incoming.destroy();
               refuse(413,"file_too_large");
               return;
             }
             delete responseHeaders[upstreamDocumentHeader];
             if(request.fetchDest==="document"&&(status<200||status>=300))
               responseHeaders[upstreamDocumentHeader]="1";
             if(status>=200&&status<300)observeResponse?.(url.href,responseHeaders["content-type"]);
             note("upstream","http",status,undefined,replyKind(responseHeaders["content-type"]));
             res.writeHead(status,responseHeaders);
             let bytes=0;
             const bound=new Transform({transform(chunk,_encoding,done){
               bytes+=chunk.length;
               if(bytes>max){
                 note("relay","file_too_large",413);
                 done(Error("Pinned response exceeds configured size"));
               }else done(null,chunk);
             }});
             await pipeline(incoming,bound,res,{signal:abort.signal});
           }});
         return;
       }
       const response=await upstream.request(url.href,{method:req.method,headers,body,signal:abort.signal,maxBytes:sizeLimit,
         reuse:nativeEffect===undefined,allowDeferred});
       phase="response";
       try{observeUpload?.({url,method:req.method,body,nativeEffect},response);}catch{}
       if(typeof nativeEffect==="string"&&nativeEffect.startsWith("download-")){
         let accepted=false;
         try{accepted=!closed&&!abort.signal.aborted&&acceptDownload?.({url,nativeEffect},response)===true;}
         finally{response.body.fill(0);}
         note("relay","download",accepted?204:403,response.status);
         return res.writeHead(accepted?204:403,{"Cache-Control":"no-store"}).end();
       }
       if(/\battachment\b/i.test(response.headers["content-disposition"]??"")){
         note("relay","attachment",403,response.status);
         return res.writeHead(403).end();
       }
       const responseHeaders=responseHeadersFor(response.status,response.headers);
       if(!responseHeaders)return;
       note("upstream","http",response.status,undefined,replyKind(responseHeaders["content-type"]));
       res.writeHead(response.status,responseHeaders).end(response.body);
     }catch(error){
       if(error?.code==="PINNED_POLICY_CHANGED"){
         note("policy","denied",403);
         if(!res.headersSent&&!res.destroyed)res.writeHead(403).end();
         return;
       }
       reportFailure(error,abort.signal,phase,started);
       note("relay","transport",502);
       if(!res.headersSent&&!res.destroyed)res.writeHead(502).end();
       else res.destroy();
     }finally{relayBytes-=reserved;clearTimeout(timer);}
   });
   relay.on("connection",track);
   relay.on("upgrade",(_req,socket)=>socket.destroy());
   relayPort=await listen(relay);
   proxy=http.createServer((_req,res)=>{
     reportCategory("proxy","protocol_denied",performance.now());
     res.writeHead(403).end();
   });
   proxy.on("connection",track);
   proxy.on("connect",(req,socket,head)=>{
     const started=performance.now();
     if(closed)return acknowledge(socket,"403 Forbidden");
     if(req.url!==authority){
       reportCategory("proxy","destination_denied",started);
       return acknowledge(socket,"403 Forbidden");
     }
     if(head.length){
       reportCategory("proxy","protocol_denied",started);
       return acknowledge(socket,"403 Forbidden");
     }
     const actual=Buffer.from(req.headers["proxy-authorization"]??"");
     if(actual.length!==expected.length||!timingSafeEqual(actual,expected))
       return acknowledge(socket,"407 Proxy Authentication Required",'Proxy-Authenticate: Basic realm="ISOC"\r\n');
     const local=net.connect(relayPort,"127.0.0.1");
     track(local);
     local.once("error",()=>socket.destroy());
     socket.once("error",()=>local.destroy());
     socket.once("close",()=>local.destroy());
     local.once("close",()=>socket.destroy());
     local.once("connect",()=>{
       if(closed)return local.destroy();
       const sourcePort=local.localPort;
       admittedPorts.add(sourcePort);
       local.once("close",()=>admittedPorts.delete(sourcePort));
       socket.write("HTTP/1.1 200 Connection established\r\n\r\n");
       socket.pipe(local).pipe(socket);
     });
   });
   const port=await listen(proxy);
   return Object.freeze({
     proxy:Object.freeze({server:"http://127.0.0.1:"+port,username,password}),
     args:Object.freeze(["--ignore-certificate-errors-spki-list="+ephemeral.pin,"--proxy-bypass-list=<-loopback>",
       "--disable-quic","--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]),
     close
   });
 }catch(error){
   await close();
   throw error;
 }
 function close(){
   if(closeResult)return closeResult;
   closed=true;
   upstream.close();
   for(const socket of sockets)socket.destroy();
   closeResult=Promise.all([proxy,relay].map(server=>server?.listening?
     new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve())):undefined));
   return closeResult;
 }
}
