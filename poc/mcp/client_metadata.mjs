// OAuth Client ID Metadata Documents (CIMD, draft-ietf-oauth-client-id-metadata-document).
//
// A client may identify itself with an HTTPS URL whose document lists its
// redirect URIs. ChatGPT and other remote MCP clients use this instead of
// Dynamic Client Registration. The policy mirrors the established ISOC
// Authenticated Web MCP (crates/isoc-oauth cimd.rs):
//  - strict identifier syntax: DNS host, default port, simple non-root path;
//  - the document is fetched only from public addresses, directly (no proxy,
//    no redirects, no cookies, bounded time and size, few concurrent fetches);
//  - the connection goes to the very address that passed the policy;
//  - the document must name the same client_id, be a public client
//    (auth method "none"), and every redirect URI must satisfy the server's
//    own redirect policy, so a document can never widen what is trusted;
//  - results are cached for at most five minutes and never when the origin
//    forbids caching.
import https from "node:https";
import dns from "node:dns/promises";
import {BlockList,isIP} from "node:net";

const MAX_DOCUMENT=64*1024,MAX_CACHE=128,MAX_TTL=300,DEFAULT_TTL=60,MAX_IN_FLIGHT=8,MAX_REDIRECT_URIS=8;
const HOST=/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/u;
const PATH=/^\/[A-Za-z0-9._~-]+(\/[A-Za-z0-9._~-]+)*$/u;

function list(entries){
 const out=new BlockList();
 for(const [address,prefix] of entries)out.addSubnet(address,prefix,isIP(address)===6?"ipv6":"ipv4");
 return out;
}
// Unlike the DP target policy there is no operator override: a client metadata
// document is attacker-nameable, so only publicly routable addresses qualify.
const notPublic=list([["0.0.0.0",8],["10.0.0.0",8],["100.64.0.0",10],["127.0.0.0",8],["169.254.0.0",16],["172.16.0.0",12],["192.0.0.0",24],
 ["192.0.2.0",24],["192.168.0.0",16],["198.18.0.0",15],["198.51.100.0",24],["203.0.113.0",24],["224.0.0.0",4],["240.0.0.0",4],
 ["::",128],["::1",128],["64:ff9b::",96],["100::",64],["2001:db8::",32],["2002::",16],["fc00::",7],["fe80::",10],["ff00::",8]]);
function normalize(raw){
 const lower=String(raw).toLowerCase();
 const dotted=/^::ffff:(\d+\.\d+\.\d+\.\d+)$/u.exec(lower);
 if(dotted&&isIP(dotted[1])===4)return dotted[1];
 const hex=/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u.exec(lower);
 if(hex){const high=parseInt(hex[1],16),low=parseInt(hex[2],16);return [high>>8,high&255,low>>8,low&255].join(".");}
 return lower;
}
function publicAddress(raw){
 if(typeof raw!=="string")return false;
 const ip=normalize(raw),kind=isIP(ip);
 return kind!==0&&!notPublic.check(ip,kind===6?"ipv6":"ipv4");
}

export function parseClientMetadataId(id){
 if(typeof id!=="string"||id.length>2048||!id.startsWith("https://"))return null;
 let u;try{u=new URL(id);}catch{return null;}
 if(u.href!==id||u.protocol!=="https:"||u.username||u.password||u.port||u.search||u.hash)return null;
 if(isIP(u.hostname)!==0||!HOST.test(u.hostname)||/^\d+$/u.test(u.hostname.slice(u.hostname.lastIndexOf(".")+1)))return null;
 if(!PATH.test(u.pathname)||u.pathname.split("/").some(segment=>segment==="."||segment===".."))return null;
 return u;
}

function cacheSeconds(headers){
 const vary=headers.vary;
 if(typeof vary==="string"&&vary.split(",").some(part=>part.trim()==="*"))return 0;
 let maxAge;
 const control=headers["cache-control"];
 if(typeof control==="string"){
  for(const directive of control.split(",").map(value=>value.trim().toLowerCase())){
   const [key,value]=[directive.split("=")[0].trim(),directive.includes("=")?directive.slice(directive.indexOf("=")+1).trim().replace(/^"|"$/gu,""):undefined];
   if(key==="no-store"||key==="no-cache"||key==="private")return 0;
   if(key==="max-age"){
    if(maxAge!==undefined||!/^\d{1,9}$/u.test(value??""))return 0;
    maxAge=Number(value);
   }
  }
 }
 const age=/^\d{1,9}$/u.test(headers.age??"")?Number(headers.age):0;
 return Math.max(0,Math.min(maxAge??DEFAULT_TTL,MAX_TTL)-age);
}

function optionalContains(document,key,required){
 if(!Object.hasOwn(document,key))return true;
 const value=document[key];
 return Array.isArray(value)&&value.every(item=>typeof item==="string")&&value.includes(required);
}
function publicAuthSupported(document){
 const preference=document.token_endpoint_auth_method,methods=document.token_endpoint_auth_methods_supported;
 if(methods===undefined)return preference===undefined||preference==="none";
 return Array.isArray(methods)&&methods.every(method=>method==="none"||method==="private_key_jwt")&&methods.includes("none")&&
  (preference===undefined||(typeof preference==="string"&&methods.includes(preference)));
}
function loopbackUri(uri){try{return new URL(uri).protocol==="http:";}catch{return false;}}

function validate(document,id,callbackAllowed){
 if(document===null||typeof document!=="object"||Array.isArray(document)||document.client_id!==id)return null;
 for(const forbidden of ["client_secret","client_secret_expires_at","software_statement"])if(Object.hasOwn(document,forbidden))return null;
 if(!publicAuthSupported(document)||!optionalContains(document,"grant_types","authorization_code")||!optionalContains(document,"response_types","code"))return null;
 const uris=document.redirect_uris;
 if(!Array.isArray(uris)||uris.length<1||uris.length>MAX_REDIRECT_URIS||!uris.every(uri=>typeof uri==="string"&&callbackAllowed(uri)))return null;
 const type=document.application_type;
 if(type!==undefined&&type!=="native"&&!(type==="web"&&!uris.some(loopbackUri)))return null;
 return Object.freeze({client_id:id,redirect_uris:Object.freeze([...uris]),token_endpoint_auth_method:"none",
  grant_types:["authorization_code","refresh_token"],response_types:["code"]});
}

function httpsRequest({address,hostname,path,maxBytes=MAX_DOCUMENT,connectTimeoutMs=4000,timeoutMs=8000}){
 return new Promise((resolve,reject)=>{
  let finished=false;
  const done=(fn,value)=>{if(finished)return;finished=true;clearTimeout(total);fn(value);};
  // agent:false keeps this off any shared agent and proxy configuration.
  const req=https.request({host:address,servername:hostname,port:443,method:"GET",path,agent:false,rejectUnauthorized:true,
   headers:{Host:hostname,Accept:"application/json","User-Agent":"isoc-mcp-client-metadata"}},response=>{
   const declared=Number(response.headers["content-length"]);
   if(Number.isFinite(declared)&&declared>maxBytes){response.destroy();return done(reject,Error("too_large"));}
   const chunks=[];let size=0;
   response.on("data",chunk=>{
    size+=chunk.length;
    if(size>maxBytes){req.destroy();return done(reject,Error("too_large"));}
    chunks.push(chunk);
   });
   response.on("end",()=>{
    const headers={};
    for(const [key,value] of Object.entries(response.headers))headers[key]=Array.isArray(value)?value.join(","):String(value);
    done(resolve,{status:response.statusCode,headers,body:Buffer.concat(chunks)});
   });
   response.on("error",error=>done(reject,error));
  });
  const total=setTimeout(()=>{req.destroy();done(reject,Error("timeout"));},timeoutMs);
  req.on("socket",socket=>{
   if(!socket.connecting)return;
   const timer=setTimeout(()=>{req.destroy();done(reject,Error("connect_timeout"));},connectTimeoutMs);
   socket.once("secureConnect",()=>clearTimeout(timer));socket.once("close",()=>clearTimeout(timer));
  });
  req.on("error",error=>done(reject,error));
  req.end();
 });
}

async function defaultLookup(hostname){
 return (await dns.lookup(hostname,{all:true,verbatim:true})).map(entry=>entry.address);
}

export function createClientMetadataResolver({callbackAllowed,lookup=defaultLookup,request=httpsRequest,clock=()=>Date.now(),deadlineMs=8000,onDiagnostic=null}={}){
 if(typeof callbackAllowed!=="function"||typeof lookup!=="function"||typeof request!=="function"||!Number.isSafeInteger(deadlineMs)||deadlineMs<1||deadlineMs>30000)throw Error("Trusted client metadata configuration required");
 const cache=new Map(),flights=new Map();
 let active=0;
 const note=reason=>{try{if(typeof onDiagnostic==="function")onDiagnostic({kind:"client_metadata",reason});}catch{}};
 function remember(id,client,seconds){
  if(seconds<=0)return;
  const now=clock();
  for(const [key,entry] of cache)if(entry.until<=now)cache.delete(key);
  while(cache.size>=MAX_CACHE)cache.delete(cache.keys().next().value);
  cache.set(id,{client,until:now+seconds*1000});
 }
 // One budget covers DNS, connect, TLS and the response. Work that outlives it is discarded.
 async function discover(id,u,ctx){
  let addresses;
  try{addresses=await lookup(u.hostname);}catch{note("unresolved");return undefined;}
  if(ctx.expired)return undefined;
  if(!Array.isArray(addresses)||addresses.length<1||addresses.length>16||!addresses.every(publicAddress)){note("address_forbidden");return undefined;}
  let response;
  try{const timeoutMs=ctx.remaining();response=await request({address:normalize(addresses[0]),hostname:u.hostname,path:u.pathname,maxBytes:MAX_DOCUMENT,timeoutMs,connectTimeoutMs:Math.min(4000,timeoutMs)});}
  catch(error){note(error?.message==="too_large"?"too_large":"fetch_failed");return undefined;}
  if(ctx.expired)return undefined;
  if(response?.status!==200){note("status");return undefined;}
  const mime=String(response.headers?.["content-type"]??"").split(";")[0].trim().toLowerCase();
  if(mime!=="application/json"&&!(mime.startsWith("application/")&&mime.endsWith("+json"))){note("content_type");return undefined;}
  if(!Buffer.isBuffer(response.body)||response.body.length>MAX_DOCUMENT){note("too_large");return undefined;}
  let document;
  try{document=JSON.parse(response.body.toString("utf8"));}catch{note("json_invalid");return undefined;}
  const client=validate(document,id,callbackAllowed);
  if(!client){note("document_invalid");return undefined;}
  if(ctx.expired)return undefined;
  remember(id,client,cacheSeconds(response.headers));
  note("ok");
  return client;
 }
 async function resolve(id){
  const u=parseClientMetadataId(id);
  if(!u){note("id_invalid");return undefined;}
  const cached=cache.get(id);
  if(cached){if(cached.until>clock())return cached.client;cache.delete(id);}
  if(flights.has(id))return flights.get(id);
  if(active>=MAX_IN_FLIGHT){note("busy");return undefined;}
  active++;
  const flight=new Promise(resolve=>{
   const started=Date.now(),ctx={expired:false,remaining:()=>Math.max(1,deadlineMs-(Date.now()-started))};
   const timer=setTimeout(()=>{ctx.expired=true;note("deadline");resolve(undefined);},deadlineMs);
   discover(id,u,ctx).then(client=>{clearTimeout(timer);resolve(ctx.expired?undefined:client);},()=>{clearTimeout(timer);if(!ctx.expired)note("fetch_failed");resolve(undefined);});
  }).finally(()=>{active--;flights.delete(id);});
  flights.set(id,flight);
  return flight;
 }
 return Object.freeze({resolve,size:()=>cache.size});
}
