// Candidate native certificate policy, not connected to the live Gateway.
import {createHash,timingSafeEqual,X509Certificate} from "node:crypto";
export function createVerifier(origin,pin){
 const target=new URL(origin);
 if(typeof origin!=="string"||/\s/.test(origin)||target.protocol!=="https:"||!target.hostname||target.port==="0"||target.username||target.password||
 target.pathname!=="/"||target.search||target.hash)throw Error("Explicit HTTPS origin required");
 if(typeof pin!=="string"||!/^sha256\/\/[A-Za-z0-9+/]{43}=$/.test(pin))throw Error("Explicit SPKI required");
 const expected=Buffer.from(pin.slice(8),"base64");
 if(expected.length!==32||expected.toString("base64")!==pin.slice(8))throw Error("Invalid SPKI");
 const hostname=target.hostname.replace(/^\[|\]$/g,"");
 // Electron reports host, not port, in the certificate verifier.
 // Exact origin (including port) is enforced separately before each request.
 function allows(url){
  try {const u=new URL(url);return !u.username&&!u.password&&((u.protocol==="https:"&&u.origin===target.origin)||
     (u.protocol==="wss:"&&"https://"+u.host===target.origin));}catch{return false;}
 }
 function decision(request){
  try{
   if(request?.hostname!==hostname||typeof request.certificate?.data!=="string"||
      request.certificate.data.length>131072)return -2;
   const cert=new X509Certificate(request.certificate.data);
   const actual=createHash("sha256").update(cert.publicKey.export({type:"spki",format:"der"})).digest();
   if(!timingSafeEqual(actual,expected))return -2;
   // Do not override revocation, expiry, weak signatures or other errors.
   // D06 allows only trust-chain and hostname errors.
   // Numeric Chromium error codes avoid string-format ambiguity.
   // Independently check leaf validity; an authority error may mask
   // another certificate error. Full multi-error runtime behavior is unverified.
   const now=Date.now();
   const start=Date.parse(cert.validFrom),end=Date.parse(cert.validTo);
   if(!Number.isFinite(start)||!Number.isFinite(end)||now<start||now>end)return -2;
   if(![0,-200,-202].includes(request.errorCode))return -2;
   // Keep Chromium default verification and CT when normal trust succeeds.
   return request.errorCode===0?-3:0;
  }catch{return -2;}
 }
 return Object.freeze({allows,decision});
}
