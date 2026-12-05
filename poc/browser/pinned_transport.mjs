// Internal HTTPS transport. HTTP bytes are released only after authentication
// of the peer on the socket that will carry the request.
import https from "node:https";
import tls from "node:tls";
import {isIP} from "node:net";
import {createVerifier} from "../cert-verify/verifier.mjs";
import {settings} from "./target_settings.mjs";

const hopHeaders=new Set(["host","connection","proxy-connection","proxy-authorization","keep-alive","transfer-encoding","upgrade","te","trailer","content-length"]);
const trustErrors=new Set([
  "DEPTH_ZERO_SELF_SIGNED_CERT","SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY","UNABLE_TO_VERIFY_LEAF_SIGNATURE"
]);

export function verifyPinnedPeer(socket,hostname,verifier,peer=socket.getPeerCertificate()){
  const hostnameError=tls.checkServerIdentity(hostname,peer);
  const trust=socket.authorizationError;
  const errorCode=socket.authorized?(hostnameError?-200:0):
    trustErrors.has(trust)?-202:trust==="ERR_TLS_CERT_ALTNAME_INVALID"?-200:-2;
  const certificate=peer.raw&&"-----BEGIN CERTIFICATE-----\n"+peer.raw.toString("base64")+"\n-----END CERTIFICATE-----";
  return verifier.decision({hostname,errorCode,certificate:{data:certificate}})!==-2;
}

export function createPinnedTransport(origin,pin,{connectAddress,readPool=false}={}){
  const config=settings(origin,pin);
  const target=new URL(config.origin);
  const hostname=target.hostname.replace(/^\[|\]$/g,"");
  if(connectAddress!==undefined&&!isIP(connectAddress))throw Error("Invalid pinned TLS destination");
  const verifier=createVerifier(config.origin,pin);
  // Experimental opt-in only: actual DP pre-login returned intermittent 522.
  // Only bodyless GET/HEAD use a binding-private pool. Effect submissions retain
  // the original fresh-connection path; neither path retries requests.
  const pool=new https.Agent({keepAlive:true,maxSockets:8,maxFreeSockets:4,maxTotalSockets:8});
  const fresh=new https.Agent({keepAlive:false});
  const sockets=new Set(),validUntil=new WeakMap(),waiting=[];
  const maxActive=8,maxWaiting=64,idleMs=5000,maxAgeMs=60000;
  let closed=false,active=0;
  const keep=pool.keepSocketAlive.bind(pool),reuse=pool.reuseSocket.bind(pool);
  pool.keepSocketAlive=socket=>{
    const remaining=(validUntil.get(socket)??0)-Date.now();
    if(closed||!(remaining>0)||!keep(socket))return false;
    socket.setTimeout(Math.min(idleMs,remaining));
    return true;
  };
  pool.reuseSocket=(socket,request)=>{
    reuse(socket,request);
    socket.setTimeout(0);
    if(closed||!(Date.now()<(validUntil.get(socket)??0))){
      request.destroy(Error("Pinned connection expired"));
      socket.destroy();
    }
  };
  const cancelled=()=>Object.assign(Error("Pinned request cancelled"),{name:"AbortError",code:"ABORT_ERR"});
  // Use Agent's asynchronous connection callback. Returning the TLSSocket
  // early would let Node enqueue credentials before the pin check completes.
  const connect=(_options,callback)=>{
    const signal=_options.isocHandshakeSignal;
    if(closed||signal?.aborted){callback(cancelled());return;}
    const socket=tls.connect({host:connectAddress??hostname,port:Number(target.port)||443,
      ...(isIP(hostname)?{}:{servername:hostname}),rejectUnauthorized:false,ALPNProtocols:["http/1.1"]});
    sockets.add(socket);
    socket.once("close",()=>sockets.delete(socket));
    let settled=false;
    const abort=()=>failure(cancelled());
    const prematureClose=()=>failure(Error("Pinned TLS connection closed"));
    const deadline=()=>failure(Error("Pinned TLS negotiation timed out"));
    const detach=()=>{
      signal?.removeEventListener("abort",abort);
      socket.removeListener("error",failure);
      socket.removeListener("close",prematureClose);
      socket.removeListener("timeout",deadline);
      socket.removeAllListeners("secureConnect");
    };
    socket.once("error",failure);
    socket.once("close",prematureClose);
    signal?.addEventListener("abort",abort,{once:true});
    socket.setTimeout(10000,deadline);
    if(signal?.aborted){abort();return;}
    socket.once("secureConnect",()=>{
      if(closed||signal?.aborted)return failure(cancelled());
      const peer=socket.getPeerCertificate();
      if(!verifyPinnedPeer(socket,hostname,verifier,peer))
        return failure(Error("Pinned TLS verification failed"));
      settled=true;
      validUntil.set(socket,Math.min(Date.now()+maxAgeMs,Date.parse(peer.valid_to)));
      detach();
      socket.setTimeout(0);
      callback(null,socket);
    });
    function failure(error){
      if(settled)return;
      settled=true;
      detach();
      socket.destroy();
      callback(error);
    }
  };
  pool.createConnection=connect;
  fresh.createConnection=connect;
  function request(url,{method,headers,body,signal,maxBytes,reuse=true,consumeResponse=null,allowDeferred=()=>true}){
    const destination=new URL(url);
    if(closed||destination.protocol!=="https:"||destination.hash||!verifier.allows(url)||
       !Number.isSafeInteger(maxBytes)||maxBytes<1||!(signal instanceof AbortSignal)||signal.aborted)
      return Promise.reject(Error("Pinned request rejected"));
    const forwarded=Object.fromEntries(Object.entries(headers??{}).filter(([name])=>!hopHeaders.has(name.toLowerCase())));
    const pooled=readPool===true&&reuse===true&&(method==="GET"||method==="HEAD")&&!(body?.length>0);
    const send=()=>new Promise((resolve,reject)=>{
      if(closed||signal.aborted){reject(cancelled());return;}
      const outgoing=https.request(destination,{agent:pooled?pool:fresh,method,headers:forwarded,signal,isocHandshakeSignal:signal},incoming=>{
        if(consumeResponse){
          Promise.resolve().then(()=>consumeResponse(incoming)).then(resolve,reject);
          return;
        }
        const chunks=[];
        let size=0;
        incoming.on("error",reject);
        incoming.on("data",chunk=>{
          size+=chunk.length;
          if(size>maxBytes){
            incoming.destroy(Error("Pinned response exceeds configured size"));
            return;
          }
          chunks.push(chunk);
        });
        incoming.on("end",()=>resolve({status:incoming.statusCode,headers:incoming.headers,body:Buffer.concat(chunks,size)}));
      });
      outgoing.on("error",reject);
      outgoing.end(body);
    });
    if(!pooled)return send();
    // Node's async createConnection does not count handshakes until completion.
    // Own admission counts in-flight work before entering the Agent, including
    // handshake time. A waiting request is cancellable and is never replayed.
    return new Promise((resolve,reject)=>{
      let deferred=false;
      const item={start(){
        signal.removeEventListener("abort",item.abort);
        if(closed||signal.aborted){reject(cancelled());return;}
        if(deferred){
          let permitted=false;
          try{permitted=allowDeferred()===true;}catch{}
          if(!permitted){reject(Object.assign(Error("Deferred request policy changed"),{code:"PINNED_POLICY_CHANGED"}));return;}
        }
        active++;
        send().then(resolve,reject).finally(()=>{active--;drain();});
      },abort(){
        const index=waiting.indexOf(item);
        if(index>=0)waiting.splice(index,1);
        signal.removeEventListener("abort",item.abort);
        reject(cancelled());
      }};
      if(active<maxActive){item.start();return;}
      if(waiting.length>=maxWaiting){reject(Error("Pinned request capacity"));return;}
      deferred=true;
      waiting.push(item);
      signal.addEventListener("abort",item.abort,{once:true});
      if(signal.aborted)item.abort();
    });
  }
  function drain(){
    while(!closed&&active<maxActive&&waiting.length)waiting.shift().start();
  }
  function close(){
    if(closed)return;
    closed=true;
    for(const item of [...waiting])item.abort();
    for(const socket of sockets)socket.destroy(Error("Pinned transport closed"));
    pool.destroy();
    fresh.destroy();
  }
  return Object.freeze({request,close});
}
