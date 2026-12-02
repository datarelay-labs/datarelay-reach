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

export function createPinnedTransport(origin,pin,{connectAddress}={}){
  const config=settings(origin,pin);
  const target=new URL(config.origin);
  const hostname=target.hostname.replace(/^\[|\]$/g,"");
  if(connectAddress!==undefined&&!isIP(connectAddress))throw Error("Invalid pinned TLS destination");
  const verifier=createVerifier(config.origin,pin);
  const agent=new https.Agent({keepAlive:false});
  const sockets=new Set();
  let closed=false;
  // Use Agent's asynchronous connection callback. Returning the TLSSocket
  // early would let Node enqueue credentials before the pin check completes.
  agent.createConnection=(_options,callback)=>{
    const socket=tls.connect({host:connectAddress??hostname,port:Number(target.port)||443,
      ...(isIP(hostname)?{}:{servername:hostname}),rejectUnauthorized:false,ALPNProtocols:["http/1.1"]});
    sockets.add(socket);
    socket.once("close",()=>sockets.delete(socket));
    socket.once("error",failure);
    socket.setTimeout(10000,()=>failure(Error("Pinned TLS negotiation timed out")));
    socket.once("secureConnect",()=>{
      if(closed)return failure(Error("Pinned transport closed"));
      const peer=socket.getPeerCertificate();
      const hostnameError=tls.checkServerIdentity(hostname,peer);
      const trust=socket.authorizationError;
      const errorCode=socket.authorized?(hostnameError?-200:0):
        trustErrors.has(trust)?-202:trust==="ERR_TLS_CERT_ALTNAME_INVALID"?-200:-2;
      const certificate=peer.raw&&"-----BEGIN CERTIFICATE-----\n"+peer.raw.toString("base64")+"\n-----END CERTIFICATE-----";
      if(verifier.decision({hostname,errorCode,certificate:{data:certificate}})===-2)
        return failure(Error("Pinned TLS verification failed"));
      socket.setTimeout(0);
      socket.removeListener("error",failure);
      callback(null,socket);
    });
    function failure(error){
      socket.removeAllListeners("secureConnect");
      socket.removeListener("error",failure);
      socket.destroy();
      callback(error);
    }
  };
  function request(url,{method,headers,body,signal,maxBytes}){
    const destination=new URL(url);
    if(closed||destination.protocol!=="https:"||destination.hash||!verifier.allows(url)||
       !Number.isSafeInteger(maxBytes)||maxBytes<1||!(signal instanceof AbortSignal)||signal.aborted)
      return Promise.reject(Error("Pinned request rejected"));
    const forwarded=Object.fromEntries(Object.entries(headers??{}).filter(([name])=>!hopHeaders.has(name.toLowerCase())));
    return new Promise((resolve,reject)=>{
      const outgoing=https.request(destination,{agent,method,headers:forwarded,signal},incoming=>{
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
  }
  function close(){
    closed=true;
    for(const socket of sockets)socket.destroy(Error("Pinned transport closed"));
    agent.destroy();
  }
  return Object.freeze({request,close});
}
