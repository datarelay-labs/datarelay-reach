// Validation of a DP address that a member typed into the trusted Gateway page.
// The address is untrusted input: it must be an HTTPS origin whose every resolved
// address is permitted by the operator's policy, and its public key must be
// established either by a CA-valid handshake (then pinned) or by an
// operator-approved pin. The relay uses the same validated numeric address.
import tls from "node:tls";
import dns from "node:dns/promises";
import {BlockList,isIP} from "node:net";
import {createHash,X509Certificate} from "node:crypto";
import {settings} from "../browser/target_settings.mjs";

const PIN=/^sha256\/\/[A-Za-z0-9+/]{43}=$/u;
const HOST=/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/u;
const BARE=/^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$/u;
const CONTROL=/[\s\x00-\x1f\x7f]/u;

class DpTargetError extends Error{constructor(code,message){super(message);this.name="DpTargetError";this.code=code;}}
const refuse=(code,message)=>new DpTargetError(code,message);
const config=()=>new Error("Invalid DP target policy");

function list(entries){
 const out=new BlockList();
 for(const [address,prefix] of entries)out.addSubnet(address,prefix,isIP(address)===6?"ipv6":"ipv4");
 return out;
}
// Never reachable by a member, whatever the operator allows.
const forbidden=list([["0.0.0.0",8],["169.254.0.0",16],["224.0.0.0",4],["240.0.0.0",4],["100.100.100.200",32],["::",128],["fd00:ec2::254",128],["fe80::",10],["ff00::",8]]);
// Not publicly routable: allowed only when the operator names the range.
const nonPublic=list([["10.0.0.0",8],["172.16.0.0",12],["192.168.0.0",16],["100.64.0.0",10],["127.0.0.0",8],
 ["192.0.0.0",24],["192.0.2.0",24],["198.18.0.0",15],["198.51.100.0",24],["203.0.113.0",24],["::1",128],["fc00::",7],["2001:db8::",32]]);

// RFC 8215 translation is local to the operator's network.
const localTranslation=list([["64:ff9b:1::",48]]);

function family(ip){return isIP(ip)===6?"ipv6":"ipv4";}
function normalize(ip){
 const lower=isIP(ip)===6?new URL("https://["+ip+"]").hostname.slice(1,-1):ip.toLowerCase();
 const dotted=/^::ffff:(\d+\.\d+\.\d+\.\d+)$/u.exec(lower);
 if(dotted&&isIP(dotted[1])===4)return dotted[1];
 const hex=/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u.exec(lower);
 if(hex){const high=parseInt(hex[1],16),low=parseInt(hex[2],16);return [high>>8,high&255,low>>8,low&255].join(".");}
 return lower;
}

function parseAddress(input,{stripTrailingDot=false}={}){
 const invalid=()=>refuse("DP_ADDRESS_INVALID","DP address is not acceptable");
 if(typeof input!=="string"||input.length<1||input.length>300||CONTROL.test(input))throw invalid();
 let host,port="443";
 if(/^https:\/\//iu.test(input)){
  if(/[?#]/u.test(input))throw invalid();
  let url;try{url=new URL(input);}catch{throw invalid();}
  if(url.protocol!=="https:"||url.username||url.password||url.pathname!=="/"||url.search||url.hash||!url.hostname)throw invalid();
  host=url.hostname;port=url.port||"443";
 }else{
  const match=BARE.exec(input);
  if(!match)throw invalid();
  host=match[1].toLowerCase();if(match[2]!==undefined)port=match[2];
 }
 const bareHost=host.replace(/^\[|\]$/gu,"");
 const trailingDot=stripTrailingDot&&bareHost.endsWith(".");
 const bare=trailingDot?bareHost.slice(0,-1):bareHost;
 const ip=isIP(bare)!==0;
 if(!ip&&(bare.length>253||!HOST.test(bare)))throw invalid();
 const number=Number(port);
 if(!/^\d{1,5}$/u.test(port)||number<1||number>65535)throw invalid();
 return {hostname:bare,port:number,ip,trailingDot};
}

function hostAllowed(hostname,allowHosts){
 if(allowHosts===null)return true;
 return allowHosts.some(rule=>rule.startsWith("*.")?hostname.endsWith(rule.slice(1))&&hostname.length>rule.length-1:hostname===rule);
}

async function tlsProbe(ip,hostname,port,timeoutMs){
 return new Promise((resolve,reject)=>{
  const socket=tls.connect({host:ip,port,...(isIP(hostname)?{}:{servername:hostname}),rejectUnauthorized:false,ALPNProtocols:["http/1.1"]});
  const fail=error=>{socket.destroy();reject(error);};
  socket.setTimeout(timeoutMs,()=>fail(Error("DP TLS probe timed out")));
  socket.once("error",fail);
  socket.once("secureConnect",()=>{
   try{
    const peer=socket.getPeerCertificate();
    if(!peer?.raw)throw Error("No peer certificate");
    const spki=new X509Certificate(peer.raw).publicKey.export({type:"spki",format:"der"});
    const result={authorized:socket.authorized===true,hostnameOk:tls.checkServerIdentity(hostname,peer)===undefined,
      pin:"sha256//"+createHash("sha256").update(spki).digest("base64")};
    socket.destroy();resolve(result);
   }catch(error){fail(error);}
  });
 });
}

export function parseGenericTargets(entries=[]){
 if(!Array.isArray(entries)||entries.length>256)throw config();
 const targets=new Map();
 for(const entry of entries){
  if(!entry||Object.getPrototypeOf(entry)!==Object.prototype||
     Object.keys(entry).some(key=>key!=="origin"&&key!=="pin")||
     typeof entry.origin!=="string"||(Object.hasOwn(entry,"pin")&&(typeof entry.pin!=="string"||!PIN.test(entry.pin)))||
     settings(entry.origin,entry.pin).origin!==entry.origin||targets.has(entry.origin))throw config();
  parseAddress(entry.origin);
  targets.set(entry.origin,entry.pin);
 }
 return targets;
}

export function createDpTargetPolicy({allowCidrs=[],allowHosts=null,approvedPins={},genericTargets=[],timeoutMs=5000,
  resolve=async hostname=>(await dns.lookup(hostname,{all:true,verbatim:true})).map(entry=>entry.address),probe=tlsProbe}={}){
 if(!Array.isArray(allowCidrs)||allowCidrs.length>64||typeof resolve!=="function"||typeof probe!=="function"||
    !Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000||
    (allowHosts!==null&&(!Array.isArray(allowHosts)||allowHosts.length>256||
      !allowHosts.every(rule=>typeof rule==="string"&&/^(\*\.)?[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/u.test(rule))))||
    !approvedPins||typeof approvedPins!=="object"||Array.isArray(approvedPins)||Object.keys(approvedPins).length>256||
    !Object.entries(approvedPins).every(([key,pin])=>/^[a-z0-9.:[\]-]{1,260}:\d{1,5}$/u.test(key)&&typeof pin==="string"&&PIN.test(pin)))throw config();
 const operator=new BlockList();
 for(const entry of allowCidrs){
  const match=typeof entry==="string"?/^([0-9a-fA-F:.]+)\/(\d{1,3})$/u.exec(entry):null;
  const kind=match?isIP(match[1]):0;
  if(!kind||Number(match[2])>(kind===6?128:32))throw config();
  operator.addSubnet(match[1],Number(match[2]),kind===6?"ipv6":"ipv4");
 }
 const pins=new Map(Object.entries(approvedPins));
 const hosts=allowHosts===null?null:[...allowHosts];
 const targets=parseGenericTargets(genericTargets);

 function permitted(raw){
  const ip=normalize(raw);
  if(isIP(ip)===0)return false;
  if(forbidden.check(ip,family(ip)))return false;
  if(nonPublic.check(ip,family(ip)))return operator.check(ip,family(ip));
  return true;
 }

 async function resolveDestination(hostname,{publicContext=false,all=false}={}){
  const ip=isIP(hostname)!==0;
  let addresses;
  if(ip)addresses=[hostname];
  else{
   try{addresses=await resolve(hostname);}catch{throw refuse("DP_ADDRESS_UNRESOLVED","DP address does not resolve");}
   if(!Array.isArray(addresses)||addresses.length<1||addresses.length>16||!addresses.every(value=>typeof value==="string"))
    throw refuse("DP_ADDRESS_UNRESOLVED","DP address does not resolve");
  }
  if(!addresses.every(address=>{
   if(!permitted(address))return false;
   // Operator-allowed private ranges are for registered applications; the public context never reaches a private address.
   if(publicContext){const plain=normalize(address);if(isIP(plain)!==0&&nonPublic.check(plain,family(plain)))return false;}
   if(!publicContext||isIP(address)!==6)return true;
   // RFC 6052 well-known prefix. Check the embedded IPv4 address as well.
   const normalized=normalize(address);
   if(isIP(normalized)!==6)return true;
   if(localTranslation.check(normalized,"ipv6")&&!operator.check(normalized,"ipv6"))return false;
   const embedded=/^64:ff9b::(?:([0-9a-f]{1,4}):)?([0-9a-f]{1,4})?$/u.exec(normalized);
   if(!embedded)return true;
   const high=parseInt(embedded[1]??"0",16),low=parseInt(embedded[2]??"0",16);
   const inner=[high>>8,high&255,low>>8,low&255].join(".");
   return permitted(inner)&&!nonPublic.check(inner,"ipv4");
  }))throw refuse("DP_ADDRESS_FORBIDDEN","DP address is not permitted");
  return all?[...new Set(addresses.map(normalize))]:normalize(addresses[0]);
 }

 async function validate(input,mode){
  const generic=mode==="generic",site=mode==="site";
  const {hostname,port,trailingDot}=parseAddress(input,{stripTrailingDot:!generic&&!site});
  const origin=new URL("https://"+(isIP(hostname)===6?"["+hostname+"]":hostname)+":"+port).origin;
  if(generic?!targets.has(input):(!site&&targets.has(origin))||!hostAllowed(hostname,hosts))
   throw refuse("DP_ADDRESS_FORBIDDEN","DP address is not permitted");
  if(trailingDot)throw refuse("DP_ADDRESS_INVALID","DP address is not acceptable");
  const connectAddress=await resolveDestination(hostname);
  // Probe the very address that passed the policy; a fresh DNS answer is never trusted here.
  let observed;
  try{observed=await probe(connectAddress,hostname,port,timeoutMs);}
  catch{throw refuse("DP_TLS_UNREACHABLE","DP did not complete a TLS handshake");}
  if(!observed||typeof observed.pin!=="string"||!PIN.test(observed.pin))throw refuse("DP_TLS_UNREACHABLE","DP did not complete a TLS handshake");
  const key=hostname+":"+port;
  const configuredPin=targets.get(origin);
  if(site){
   const exactAuthority=new URL(origin).hostname+":"+port;
   const approved=[configuredPin,pins.get(key),pins.get(exactAuthority)].filter(pin=>pin!==undefined);
   if(approved.length?approved.some(pin=>pin!==observed.pin):!observed.authorized||!observed.hostnameOk)
    throw refuse("DP_TLS_UNTRUSTED","DP certificate is not trusted");
   return Object.freeze({origin,connectAddress,pin:observed.pin,source:approved.length?"operator":"ca"});
  }
  let source;
  if(generic&&configuredPin===observed.pin)source="operator";
  else if((!generic||configuredPin===undefined)&&observed.authorized===true&&observed.hostnameOk===true)source="ca";
  else if(!generic&&pins.get(key)===observed.pin)source="operator";
  else throw refuse("DP_TLS_UNTRUSTED","DP certificate is not trusted");
  settings(origin,observed.pin);
  return Object.freeze({origin,connectAddress,pin:observed.pin,source});
 }
 return Object.freeze({resolveDestination,validate:input=>validate(input,"dp"),validateGeneric:input=>validate(input,"generic"),
   validateSite:input=>validate(canonicalSiteOrigin(input),"site")});
}


export function canonicalSiteOrigin(input){
 parseAddress(input);
 if(!/^https:\/\//u.test(input)||input.includes("\\"))
  throw refuse("DP_ADDRESS_INVALID","HTTPS origin required");
 const origin=new URL(input).origin;
 if(input!==origin&&input!==origin+"/")
  throw refuse("DP_ADDRESS_INVALID","Canonical HTTPS origin required");
 return origin;
}
