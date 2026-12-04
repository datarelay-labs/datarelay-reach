import {test} from "node:test";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {mkdtempSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createHash,X509Certificate} from "node:crypto";
import https from "node:https";
import tls from "node:tls";
import {createDpTargetPolicy} from "./dp_target.mjs";

const pinA="sha256//"+Buffer.alloc(32,1).toString("base64");
const caProbe=async()=>({authorized:true,hostnameOk:true,pin:pinA});
const fixed=(...ips)=>async()=>ips;
const code=name=>error=>error?.code===name;

test("accepts host, host:port and https URL forms and canonicalizes to one origin",async()=>{
 const policy=createDpTargetPolicy({resolve:fixed("93.184.216.34"),probe:caProbe});
 for(const input of ["dp.example.com","DP.Example.com:443","https://dp.example.com","https://dp.example.com/"])
  assert.deepEqual(await policy.validate(input),{origin:"https://dp.example.com",connectAddress:"93.184.216.34",pin:pinA,source:"ca"});
 assert.equal((await policy.validate("dp.example.com:8443")).origin,"https://dp.example.com:8443");
});

test("rejects malformed addresses before any lookup or connection",async()=>{
 let lookups=0;
 const policy=createDpTargetPolicy({resolve:async()=>{lookups++;return ["93.184.216.34"];},probe:caProbe});
 for(const input of ["http://dp.example.com","ftp://dp.example.com","https://user:pw@dp.example.com","https://dp.example.com/path",
   "https://dp.example.com/?q=1","https://dp.example.com/#x","dp.example.com:0","dp.example.com:70000","dp example.com","","   ",
   "dp.example.com\n","dp.example.com/","a".repeat(400),42,null,undefined,"https://","://x","dp.example.com:abc"])
  await assert.rejects(policy.validate(input),code("DP_ADDRESS_INVALID"),String(input));
 assert.equal(lookups,0);
});

test("never allows metadata, link-local, unspecified or multicast destinations, even when listed by the operator",async()=>{
 const policy=createDpTargetPolicy({allowCidrs:["0.0.0.0/0","::/0"],resolve:fixed("169.254.169.254"),probe:caProbe});
 for(const ip of ["169.254.169.254","169.254.1.1","0.0.0.0","224.0.0.1","255.255.255.255","::","fe80::1","ff02::1","::ffff:169.254.169.254"])
  await assert.rejects(createDpTargetPolicy({allowCidrs:["0.0.0.0/0","::/0"],resolve:fixed(ip),probe:caProbe}).validate("dp.example.com"),code("DP_ADDRESS_FORBIDDEN"),ip);
 await assert.rejects(policy.validate("169.254.169.254"),code("DP_ADDRESS_FORBIDDEN"));
});

test("private and loopback ranges need an explicit operator allowance; every resolved address is checked",async()=>{
 for(const ip of ["10.0.0.5","172.16.4.4","192.168.1.9","100.64.0.1","127.0.0.1","::1","fd00::1","::ffff:10.0.0.5"])
  await assert.rejects(createDpTargetPolicy({resolve:fixed(ip),probe:caProbe}).validate("dp.example.com"),code("DP_ADDRESS_FORBIDDEN"),ip);
 const allowed=createDpTargetPolicy({allowCidrs:["10.0.0.0/8"],resolve:fixed("10.1.2.3"),probe:caProbe});
 assert.equal((await allowed.validate("dp.internal")).source,"ca");
 // A name that resolves to one public and one private address is refused whole.
 await assert.rejects(createDpTargetPolicy({resolve:fixed("93.184.216.34","10.1.2.3"),probe:caProbe}).validate("dp.example.com"),code("DP_ADDRESS_FORBIDDEN"));
 await assert.rejects(createDpTargetPolicy({resolve:fixed(),probe:caProbe}).validate("dp.example.com"),code("DP_ADDRESS_UNRESOLVED"));
 await assert.rejects(createDpTargetPolicy({resolve:async()=>{throw Error("ENOTFOUND");},probe:caProbe}).validate("dp.example.com"),code("DP_ADDRESS_UNRESOLVED"));
});

test("an operator host allowlist narrows what members may enter",async()=>{
 const policy=createDpTargetPolicy({allowHosts:["dp.example.com","*.stellarcyber.cloud"],resolve:fixed("93.184.216.34"),probe:caProbe});
 await policy.validate("dp.example.com");await policy.validate("tenant1.stellarcyber.cloud");
 for(const input of ["evil.example.com","stellarcyber.cloud.evil.com","dp.example.com.evil.com"])
  await assert.rejects(policy.validate(input),code("DP_ADDRESS_FORBIDDEN"),input);
});

test("TLS: a CA-valid certificate is pinned; anything else needs the operator-approved pin",async()=>{
 const untrusted=async()=>({authorized:false,hostnameOk:true,pin:pinA});
 const wrongName=async()=>({authorized:true,hostnameOk:false,pin:pinA});
 await assert.rejects(createDpTargetPolicy({resolve:fixed("93.184.216.34"),probe:untrusted}).validate("dp.example.com"),code("DP_TLS_UNTRUSTED"));
 await assert.rejects(createDpTargetPolicy({resolve:fixed("93.184.216.34"),probe:wrongName}).validate("dp.example.com"),code("DP_TLS_UNTRUSTED"));
 const approved=createDpTargetPolicy({approvedPins:{"dp.example.com:443":pinA},resolve:fixed("93.184.216.34"),probe:untrusted});
 assert.deepEqual(await approved.validate("dp.example.com"),{origin:"https://dp.example.com",connectAddress:"93.184.216.34",pin:pinA,source:"operator"});
 const other="sha256//"+Buffer.alloc(32,2).toString("base64");
 await assert.rejects(createDpTargetPolicy({approvedPins:{"dp.example.com:443":other},resolve:fixed("93.184.216.34"),probe:untrusted}).validate("dp.example.com"),code("DP_TLS_UNTRUSTED"));
});

test("the TLS probe connects to the address that passed the policy, not to a fresh DNS answer",async()=>{
 const seen=[];
 const policy=createDpTargetPolicy({resolve:fixed("93.184.216.34"),probe:async(ip,hostname,port)=>{seen.push([ip,hostname,port]);return caProbe();}});
 await policy.validate("dp.example.com:8443");
 assert.deepEqual(seen,[["93.184.216.34","dp.example.com",8443]]);
});

test("real TLS: a self-signed DP is refused until the operator approves its exact public key",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"isoc-dp-target-"));
 let server;
 try{
  const key=join(dir,"key.pem"),certPath=join(dir,"cert.pem");
  execFileSync("openssl",["req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-days","1",
   "-subj","/CN=dp.fixture.invalid","-addext","subjectAltName=DNS:dp.fixture.invalid","-keyout",key,"-out",certPath],{stdio:"ignore"});
  const cert=readFileSync(certPath);
  const pin="sha256//"+createHash("sha256").update(new X509Certificate(cert).publicKey.export({type:"spki",format:"der"})).digest("base64");
  server=https.createServer({key:readFileSync(key),cert},(_request,response)=>response.end("x"));
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const port=server.address().port;
  const base={allowCidrs:["127.0.0.0/8"],resolve:fixed("127.0.0.1"),timeoutMs:3000};
  await assert.rejects(createDpTargetPolicy(base).validate("dp.fixture.invalid:"+port),code("DP_TLS_UNTRUSTED"));
  const approved=createDpTargetPolicy({...base,approvedPins:{["dp.fixture.invalid:"+port]:pin}});
  assert.deepEqual(await approved.validate("dp.fixture.invalid:"+port),{origin:"https://dp.fixture.invalid:"+port,connectAddress:"127.0.0.1",pin,source:"operator"});
  const trusted=tls.getCACertificates("default");
  tls.setDefaultCACertificates([...trusted,cert.toString()]);
  try{
   const origin="https://dp.fixture.invalid:"+port;
   assert.equal((await createDpTargetPolicy(base).validate(origin)).source,"ca");
   const wrongPin=createDpTargetPolicy({...base,genericTargets:[{origin,pin:"sha256//"+Buffer.alloc(32,2).toString("base64")}]});
   await assert.rejects(wrongPin.validateGeneric(origin),code("DP_TLS_UNTRUSTED"));
   await assert.rejects(wrongPin.validate("DP.FIXTURE.INVALID.:"+port),code("DP_ADDRESS_FORBIDDEN"));
   const correctPin=createDpTargetPolicy({...base,genericTargets:[{origin,pin}]});
   assert.equal((await correctPin.validateGeneric(origin)).source,"operator");
  }finally{tls.setDefaultCACertificates(trusted);}
  await assert.rejects(createDpTargetPolicy({...base,resolve:fixed("127.0.0.1")}).validate("dp.fixture.invalid:1"),code("DP_TLS_UNREACHABLE"));
 }finally{
  if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
  rmSync(dir,{recursive:true,force:true});
 }
});

test("invalid policy configuration is refused",()=>{
 for(const options of [{allowCidrs:["nope"]},{allowCidrs:"10.0.0.0/8"},{allowHosts:[""]},{allowHosts:["a b"]},{approvedPins:{"x:443":"bad"}},{timeoutMs:0},{resolve:1},{probe:1}])
  assert.throws(()=>createDpTargetPolicy(options),/DP target policy/);
});

test("generic HTTPS admission requires the exact approved origin and enforces its configured pin",async()=>{
 const origin="https://app.example.com";
 const exact=createDpTargetPolicy({genericTargets:[{origin,pin:pinA}],resolve:fixed("93.184.216.34"),probe:caProbe});
 assert.deepEqual(await exact.validateGeneric(origin),{origin,connectAddress:"93.184.216.34",pin:pinA,source:"operator"});
 await assert.rejects(exact.validateGeneric(origin+":8443"),code("DP_ADDRESS_FORBIDDEN"));
 const wrongPin="sha256//"+Buffer.alloc(32,2).toString("base64");
 const mismatch=createDpTargetPolicy({genericTargets:[{origin,pin:wrongPin}],resolve:fixed("93.184.216.34"),probe:caProbe});
 await assert.rejects(mismatch.validateGeneric(origin),code("DP_TLS_UNTRUSTED"));
 const publicCa=createDpTargetPolicy({genericTargets:[{origin}],resolve:fixed("93.184.216.34"),probe:caProbe});
 assert.equal((await publicCa.validateGeneric(origin)).pin,pinA);
 const mixed=createDpTargetPolicy({genericTargets:[{origin}],resolve:fixed("93.184.216.34","169.254.169.254"),probe:caProbe});
 await assert.rejects(mixed.validateGeneric(origin),code("DP_ADDRESS_FORBIDDEN"));
});

test("generic roster membership excludes DP aliases before probing the peer",async()=>{
 const expected="sha256//"+Buffer.alloc(32,1).toString("base64");
 const other="sha256//"+Buffer.alloc(32,2).toString("base64");
 let probes=0;
 const policy=createDpTargetPolicy({genericTargets:[{origin:"https://generic.example",pin:expected}],
  resolve:async()=>["8.8.8.8"],probe:async()=>{
   probes++;
   return {authorized:true,hostnameOk:true,pin:other};
  }});
 for(const address of ["generic.example","GENERIC.EXAMPLE:443","https://generic.example:443","generic.example."])
  await assert.rejects(policy.validate(address),{code:"DP_ADDRESS_FORBIDDEN"});
 assert.equal(probes,0);
 await assert.rejects(policy.validateGeneric("https://generic.example"),{code:"DP_TLS_UNTRUSTED"});
 assert.equal((await policy.validate("dp.example")).source,"ca");
 await assert.rejects(policy.validateGeneric("https://dp.example"),{code:"DP_ADDRESS_FORBIDDEN"});
});
