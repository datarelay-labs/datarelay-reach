import assert from "node:assert/strict";
import {createMemberChannel} from "./member_channel.mjs";
import {test} from "node:test";
import {createDpTargetPolicy,canonicalSiteOrigin} from "./dp_target.mjs";

const pin="sha256//"+Buffer.alloc(32,1).toString("base64");
const otherPin="sha256//"+Buffer.alloc(32,2).toString("base64");
const trusted={authorized:true,hostnameOk:true,pin};
const app="https://app.example";
const idp="https://idp.example:8443";

test("UB12 site consent validates only the unrostered app origin",async()=>{
 const policy=createDpTargetPolicy({
  resolve:async()=>["93.184.216.34"],
  probe:async(address,hostname,port)=>{
   assert.deepEqual([address,hostname,port],["93.184.216.34","app.example",443]);
   return trusted;
  }
 });
 assert.deepEqual(await policy.validateSite(app),{origin:app,pin,source:"ca",connectAddress:"93.184.216.34"});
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

test("UB12 site consent preserves independently configured public and private app pins",async()=>{
 const resolve=async()=>["93.184.216.34"];
 const approvedPins={"idp.example:8443":pin};
 const options={resolve,approvedPins,genericTargets:[{origin:app,pin}]};
 const good=createDpTargetPolicy({...options,probe:async()=>trusted});
 assert.equal((await good.validateSite(idp)).pin,pin);
 const wrong=createDpTargetPolicy({...options,probe:async()=>({...trusted,pin:otherPin})});
 await assert.rejects(wrong.validateSite(idp),{code:"DP_TLS_UNTRUSTED"});
 await assert.rejects(wrong.validateSite(app),{code:"DP_TLS_UNTRUSTED"});
 const privateApp=createDpTargetPolicy({...options,probe:async()=>({...trusted,authorized:false})});
 assert.equal((await privateApp.validateGeneric(app)).source,"operator");
 assert.equal((await privateApp.validateSite(app)).source,"operator");
 const wrongHostname=createDpTargetPolicy({resolve,probe:async()=>({...trusted,hostnameOk:false})});
 await assert.rejects(wrongHostname.validateSite(idp),{code:"DP_TLS_UNTRUSTED"});
});

test("UB12 site consent requires a canonical HTTPS origin",()=>{
 for(const origin of ["http://app.example",app+"/callback/..",app+"?token=secret","https://user@app.example"])
  assert.throws(()=>canonicalSiteOrigin(origin),{code:"DP_ADDRESS_INVALID"});
 assert.equal(canonicalSiteOrigin(app+"/"),app);
});

test("UB12 dynamic resolution shares mixed DNS and CIDR denials without TLS discovery",async()=>{
 const policy=createDpTargetPolicy({
  allowCidrs:["127.0.0.0/8","169.254.0.0/16","100.64.0.0/10","fc00::/7"],
  resolve:async()=>["93.184.216.34","::ffff:169.254.169.254"],
  probe:async()=>assert.fail("dynamic resolution must not probe TLS")
 });
 assert.equal(await policy.resolveDestination("127.0.0.2"),"127.0.0.2");
 for(const host of ["mixed.example","169.254.169.254","100.100.100.200","fd00:ec2::254","10.0.0.1","0.0.0.0","224.0.0.1","fe80::1"])
  await assert.rejects(policy.resolveDestination(host),{code:"DP_ADDRESS_FORBIDDEN"});
});

test("UB14 retained secondary profiles revalidate the app and the signed-in member",async()=>{
 let address="93.184.216.34",leaf=pin;
 const dpPolicy=createDpTargetPolicy({
  resolve:async()=>[address],
  probe:async()=>({...trusted,pin:leaf})
 });
 const member={id:"alice",codeHash:"a".repeat(64)};
 const channel=createMemberChannel({origin:"https://service.example",members:[member],dpPolicy,loginTtlMs:1000,maxSessions:1,siteConsentEnabled:true});
 try{
  const profile=await dpPolicy.validateSite(app);
  assert.equal(await channel.matchSiteProfile("alice",profile),true);
  assert.equal(await channel.matchSiteProfile("bob",profile),false);
  leaf=otherPin;
  assert.equal(await channel.matchSiteProfile("alice",profile),false);
  leaf=pin;
  address="93.184.216.35";
  assert.equal(await channel.matchSiteProfile("alice",profile),false);
 }finally{await channel.close();}
});

test("UB14 a retained profile still matches when DNS rotates the order of the app's addresses",async()=>{
 let answer=["93.184.216.34","93.184.216.35"],script=[];
 const dpPolicy=createDpTargetPolicy({
  resolve:async()=>[...(script.length?script.shift():answer)],
  probe:async()=>trusted
 });
 const member={id:"alice",codeHash:"a".repeat(64)};
 const channel=createMemberChannel({origin:"https://service.example",members:[member],dpPolicy,loginTtlMs:1000,maxSessions:1,siteConsentEnabled:true});
 try{
  const profile=await dpPolicy.validateSite(app);
  assert.equal(profile.connectAddress,"93.184.216.34");
  // A load-balanced host answers with the same addresses in another order: the address the profile was pinned to is still served.
  answer=["93.184.216.35","93.184.216.34"];
  assert.equal(await channel.matchSiteProfile("alice",profile),true);
  // Once the pinned address is no longer served, the profile is not the same target any more.
  answer=["93.184.216.35","93.184.216.36"];
  assert.equal(await channel.matchSiteProfile("alice",profile),false);
  // Every address of an answer has to pass the address policy: a forbidden address in the validation answer is refused outright,
  answer=["93.184.216.35","10.0.0.1","93.184.216.34"];
  await assert.rejects(channel.matchSiteProfile("alice",profile),{code:"DP_ADDRESS_FORBIDDEN"});
  // and one that only shows up in the second lookup (the check of the pinned address) does not keep the profile alive either.
  script=[["93.184.216.35","93.184.216.34"],["93.184.216.35","10.0.0.1","93.184.216.34"]];
  assert.equal(await channel.matchSiteProfile("alice",profile),false);
  assert.equal(script.length,0);
 }finally{await channel.close();}
});

test("a registered direct link activates its own workspace and publishes only to the ticket holder",async()=>{
 const {createSiteConsent}=await import("./site_consent.mjs");
 const origin="https://gateway.example.test";
 const id="12345678-1111-2222-3333-1234567890ab";
 const workspace="12345678-aaaa-bbbb-cccc-1234567890ab";
 const ticket="12345678-2222-3333-4444-1234567890ab";
 const viewer=origin+"/native-login/12345678-bbbb-cccc-dddd-1234567890ab/";
 const record={site_id:id,alias:"Fixture",origin:"https://fixture.example"};
 const owners={first:null,holder:null};
 let activatedScope;
 const router=createSiteConsent({origin,session:()=>({member:"member",key:"member-session"}),
   page:()=>assert.fail("expected a redirect"),escape:value=>value,
   registry:{select:()=>({site:record}),prepare:()=>record},
   sites:{
     has:()=>true,ticket:()=>record,
     activate:(_member,_id,scope)=>{
       activatedScope=scope;
       return {status:"OK",login_url:origin+"/native-login/site-add?request="+ticket};
     },
     viewer:(_member,_id,url)=>{owners.first=url;},
     begin:(_member,_ticket,_record,prepare)=>({
       binding:prepare({onViewer:url=>{owners.holder=url;}}),restoration:Promise.resolve(false)
     })
   },prepare:({onViewer})=>{onViewer(viewer);return {};}
 });
 const endpoint=router.stack.find(layer=>layer.route?.methods.get).route.stack[0].handle;
 let result;
 await endpoint({query:{site_id:id,workspace}},{redirect:(status,location)=>{result={status,location};}});
 assert.deepEqual(result,{status:303,location:viewer});
 assert.deepEqual(owners,{first:null,holder:viewer});
 assert.equal(activatedScope,workspace);
});
