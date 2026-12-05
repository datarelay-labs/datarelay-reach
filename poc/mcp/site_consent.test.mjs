import assert from "node:assert/strict";
import {createMemberChannel} from "./member_channel.mjs";
import {test} from "node:test";
import {createDpTargetPolicy,parseSiteConsent,validateSiteConsent} from "./dp_target.mjs";

const pin="sha256//"+Buffer.alloc(32,1).toString("base64");
const otherPin="sha256//"+Buffer.alloc(32,2).toString("base64");
const trusted={authorized:true,hostnameOk:true,pin};
const app="https://app.example";
const idp="https://idp.example:8443";

test("UB12 unrostered app and IdP honor exact roles, numeric address and native CA",async()=>{
 const probes=[];
 const policy=createDpTargetPolicy({
  resolve:async()=>["93.184.216.34"],
  probe:async(...args)=>{probes.push(args.slice(0,3));return trusted;}
 });
 const result=await validateSiteConsent(parseSiteConsent(app,idp+"\nhttps://assets.example resource"),policy.validateSite);
 assert.equal(result.pin,pin);
 assert.equal(result.certificateMode,"ca");
 assert.deepEqual(result.authorities.map(entry=>[entry.origin,entry.role,entry.connectAddress,entry.pin]),[
  [idp,"signin","93.184.216.34",undefined],["https://assets.example","resource","93.184.216.34",undefined]
 ]);
 assert.ok(probes.some(args=>args.join(",")==="93.184.216.34,idp.example,8443"));
 await assert.rejects(policy.validateGeneric(app),{code:"DP_ADDRESS_FORBIDDEN"});
});

test("UB12 site consent inherits host and CIDR policy and refuses mixed DNS before probe",async()=>{
 const policy=createDpTargetPolicy({
  resolve:async()=>["93.184.216.34","0:0:0:0:0:ffff:7f00:1"],
  probe:async()=>assert.fail("unexpected TLS probe")
 });
 for(const origin of ["https://127.0.0.1","https://10.0.0.1",app])
  await assert.rejects(policy.validateSite(origin),{code:"DP_ADDRESS_FORBIDDEN"});
 const operator=createDpTargetPolicy({allowCidrs:["127.0.0.0/8"],probe:async()=>trusted});
 assert.equal((await operator.validateSite("https://127.0.0.1")).connectAddress,"127.0.0.1");
 const blocked=createDpTargetPolicy({allowHosts:["app.example"],probe:async()=>trusted});
 await assert.rejects(blocked.validateSite(idp),{code:"DP_ADDRESS_FORBIDDEN"});
});

test("UB12 a configured pin remains effective with native CA and a private pin stays rostered",async()=>{
 const resolve=async()=>["93.184.216.34"];
 const approvedPins={"idp.example:8443":pin};
 const options={resolve,approvedPins,genericTargets:[{origin:app,pin}]};
 const good=createDpTargetPolicy({...options,probe:async()=>trusted});
 assert.equal((await validateSiteConsent(parseSiteConsent(app,idp),good.validateSite)).authorities[0].pin,pin);
 const wrong=createDpTargetPolicy({...options,probe:async()=>({...trusted,pin:otherPin})});
 await assert.rejects(wrong.validateSite(idp),{code:"DP_TLS_UNTRUSTED"});
 await assert.rejects(wrong.validateSite(app),{code:"DP_TLS_UNTRUSTED"});
 const privateApp=createDpTargetPolicy({...options,probe:async()=>({...trusted,authorized:false})});
 assert.equal((await privateApp.validateGeneric(app)).source,"operator");
 await assert.rejects(privateApp.validateSite(app),{code:"DP_TLS_UNTRUSTED"});
 const wrongHostname=createDpTargetPolicy({...options,probe:async()=>({...trusted,hostnameOk:false})});
 await assert.rejects(wrongHostname.validateSite(idp),{code:"DP_TLS_UNTRUSTED"});
});

test("UB12 site consent rejects duplicate, oversized and non-origin input",()=>{
 for(const [origin,extra] of [
  [app,app+"/ resource"],[app,"x".repeat(2501)],[app,Array.from({length:9},(_,i)=>"https://authority"+i+".example").join("\n")],
  ["http://app.example",""],[app+"/callback/..",""],[app+"?token=secret",""],["https://user@app.example",""],
  [app,idp+" app"],[app,idp+" resource 127.0.0.1"],[app,idp+" "+pin]
 ])assert.throws(()=>parseSiteConsent(origin,extra),{code:"DP_ADDRESS_INVALID"});
 assert.deepEqual(parseSiteConsent(app,""),[{origin:app,role:"app"}]);
});

test("UB14 retained secondary profiles revalidate every authority and the signed-in member",async()=>{
 let address="93.184.216.34",leaf=pin;
 const dpPolicy=createDpTargetPolicy({
  resolve:async()=>[address],
  probe:async()=>({...trusted,pin:leaf})
 });
 const member={id:"alice",codeHash:"a".repeat(64)};
 const channel=createMemberChannel({origin:"https://service.example",members:[member],dpPolicy,loginTtlMs:1000,maxSessions:1,siteConsentEnabled:true});
 try{
  const profile=await validateSiteConsent(parseSiteConsent(app,idp),dpPolicy.validateSite);
  assert.equal(await channel.matchSiteProfile("alice",profile),true);
  assert.equal(await channel.matchSiteProfile("bob",profile),false);
  leaf=otherPin;
  assert.equal(await channel.matchSiteProfile("alice",profile),false);
  leaf=pin;
  address="93.184.216.35";
  assert.equal(await channel.matchSiteProfile("alice",profile),false);
 }finally{await channel.close();}
});
