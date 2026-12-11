import {test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {createHash} from "node:crypto";
import express from "express";
import {createMemberChannel,hashInvitation} from "./member_channel.mjs";

const origin="https://gateway.example.test";
const pinFor=byte=>"sha256//"+Buffer.alloc(32,byte).toString("base64");
const code=letter=>letter.repeat(40);
const uuid=n=>"11111111-2222-3333-4444-"+String(n).padStart(12,"0");
const loginUrl=n=>origin+"/native-login/"+uuid(n)+"/";

function fakePolicy(){
 const calls=[];
 const known={"dp-a.example.test":pinFor(1),"dp-b.example.test":pinFor(2)};
 return {calls,pins:known,policy:{validate:async address=>{
  calls.push(address);
  const host=String(address).replace(/^https:\/\//u,"").replace(/[:/].*$/u,"");
  if(!known[host]){const error=new Error("refused");error.code="DP_ADDRESS_FORBIDDEN";throw error;}
  return {origin:"https://"+host,connectAddress:"93.184.216.34",pin:known[host],source:"ca"};
 }}};
}
function build(extra={}){
 let now=1000;
 const dp=fakePolicy();
 const members=[{id:"alice",codeHash:hashInvitation(code("a"))},{id:"bob",codeHash:hashInvitation(code("b"))},{id:"carol",codeHash:hashInvitation(code("c"))}];
 const channel=createMemberChannel({origin,members,dpPolicy:dp.policy,loginTtlMs:60000,sessionTtlMs:60000,maxSessions:3,
  captureSurfaces:["dashboard"],clock:()=>now,...extra});
 return {channel,dp,advance:ms=>{now+=ms;}};
}
async function serve(router){
 const app=express();
 app.use("/native-login",router);
 const server=http.createServer(app);
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const port=server.address().port;
 const call=(method,path,{headers={},body}={})=>new Promise((resolve,reject)=>{
  const req=http.request({host:"127.0.0.1",port,method,path,headers:{...headers,...(body?{"content-type":"application/x-www-form-urlencoded","content-length":Buffer.byteLength(body)}:{})}},res=>{
   const chunks=[];res.on("data",chunk=>chunks.push(chunk));
   res.on("end",()=>resolve({status:res.statusCode,headers:res.headers,text:Buffer.concat(chunks).toString()}));
  });
  req.on("error",reject);req.end(body);
 });
 return {call,close:()=>new Promise(resolve=>{server.closeAllConnections();server.close(resolve);})};
}
const form=values=>new URLSearchParams(values).toString();
const signIn=(web,member,secret,headers={Origin:origin})=>web.call("POST","/native-login/member/session",{headers,body:form({member,code:secret})});
const cookieOf=response=>response.headers["set-cookie"][0].split(";")[0];
const setTarget=(web,cookie,values)=>web.call("POST","/native-login/member/target",{headers:{Origin:origin,Cookie:cookie},body:form(values)});
const asRequest=cookie=>({headers:{cookie}});

async function member(web,name,secret,address,account){
 const login=await signIn(web,name,secret);
 assert.equal(login.status,303);
 const cookie=cookieOf(login);
 const saved=await setTarget(web,cookie,{address,account});
 assert.equal(saved.status,303,saved.text);
 return cookie;
}

test("each member signs in with their own invitation; there is no shared secret",async()=>{
 const {channel}=build(),web=await serve(channel.router);
 try{
  const page=await web.call("GET","/native-login/member/");
  assert.equal(page.status,200);assert.match(page.text,/<title>DataRelay Reach<\/title>/);assert.match(page.text,/name="member"/);assert.match(page.text,/type="password"/);
  assert.equal(page.headers["cache-control"],"no-store");assert.equal(page.headers["referrer-policy"],"same-origin");
  const wrong=await signIn(web,"alice",code("b"));           // another member's invitation
  const unknown=await signIn(web,"mallory",code("a"));
  assert.equal(wrong.status,403);assert.equal(unknown.status,403);assert.equal(wrong.text,unknown.text);
  assert.equal((await signIn(web,"alice",code("a"),{Origin:"https://evil.example.test"})).status,403);
  assert.equal((await signIn(web,"alice",code("a"),{})).status,403);
  const ok=await signIn(web,"alice",code("a"));
  assert.equal(ok.status,303);
  const cookie=ok.headers["set-cookie"][0];
  assert.match(cookie,/^__Host-isoc_member=[A-Za-z0-9_-]{43}; Path=\/; Secure; HttpOnly; SameSite=Strict/);
  assert.equal(await channel.authorizeOwner(asRequest(cookieOf(ok))),"alice");
  assert.equal(channel.identify(asRequest(cookieOf(ok))),"alice");
  assert.equal(channel.identify({headers:{}}),null);
  assert.equal(channel.idleTtlMs,30*60*1000);assert.equal(channel.signInPath,"/native-login/member/");
  assert.equal(channel.identify(asRequest("__Host-isoc_member="+"x".repeat(43))),null);
 }finally{await web.close();}
});

test("failed sign-ins lock out only the targeted member",async()=>{
 const {channel,advance}=build({maxFailures:3,lockoutMs:30000}),web=await serve(channel.router);
 try{
  for(let i=0;i<3;i++)assert.equal((await signIn(web,"alice",code("x"))).status,403);
  assert.equal((await signIn(web,"alice",code("a"))).status,429);   // even the right invitation waits
  assert.equal((await signIn(web,"bob",code("b"))).status,303);     // others are unaffected
  advance(30001);
  assert.equal((await signIn(web,"alice",code("a"))).status,303);
 }finally{await web.close();}
});

test("a member enters their own DP address and DP account on the trusted page",async()=>{
 const {channel,dp}=build(),web=await serve(channel.router);
 try{
  const anonymous=await setTarget(web,"__Host-isoc_member="+"y".repeat(43),{address:"dp-a.example.test",account:"alice-dp"});
  assert.equal(anonymous.status,401);assert.equal(dp.calls.length,0);
  const cookie=cookieOf(await signIn(web,"alice",code("a")));
  const refused=await setTarget(web,cookie,{address:"169.254.169.254",account:"alice-dp"});
  assert.equal(refused.status,400);assert.doesNotMatch(refused.text,/169\.254/);
  for(const account of ["","a b","a/b","x".repeat(300)])
   assert.equal((await setTarget(web,cookie,{address:"dp-a.example.test",account})).status,400,account);
  assert.equal((await setTarget(web,cookie,{address:"dp-a.example.test",account:"alice-dp",extra:"1"})).status,400);
  assert.equal(await channel.admit({},{member:"alice"}),null);        // nothing saved yet
  assert.equal((await setTarget(web,cookie,{address:"dp-a.example.test",account:"alice-dp"})).status,303);
  const shown=await web.call("GET","/native-login/member/",{headers:{Cookie:cookie}});
  assert.match(shown.text,/dp-a\.example\.test/);assert.match(shown.text,/alice-dp/);
  assert.doesNotMatch(shown.text,/sha256\/\//);
  assert.doesNotMatch(shown.text,/Review browser reads/);
 }finally{await web.close();}
});

test("admission is per member: own DP, own account, one binding each, bounded in total",async()=>{
 const {channel,dp}=build(),web=await serve(channel.router);
 try{
  await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  await member(web,"bob",code("b"),"dp-a.example.test","bob-dp");      // same DP, different user
  await member(web,"carol",code("c"),"dp-b.example.test","carol-dp");  // different DP
  const a=await channel.admit({},{member:"alice"});
  const b=await channel.admit({},{member:"bob"});
  const c=await channel.admit({},{member:"carol"});
  assert.deepEqual([a.owner,a.account,a.origin,a.pin],["alice","alice-dp","https://dp-a.example.test",pinFor(1)]);
  assert.deepEqual([b.owner,b.account,b.origin],["bob","bob-dp","https://dp-a.example.test"]);
  assert.deepEqual([c.owner,c.account,c.origin,c.pin],["carol","carol-dp","https://dp-b.example.test",pinFor(2)]);
  assert.equal(a.connectAddress,"93.184.216.34");
  assert.deepEqual(a.captureSurfaces,["dashboard"]);
  assert.equal(typeof a.release,"function");
  assert.equal(await channel.admit({},{member:"alice"}),null);           // one binding per member
  assert.equal(await channel.admit({},{member:"mallory"}),null);
  assert.equal(await channel.admit({},{}),null);
  assert.equal(await channel.admit({}),null);
  assert.equal(channel.stats().leases,3);
  a.release();a.release();                                               // idempotent
  assert.equal(channel.stats().leases,2);
  const again=await channel.admit({},{member:"alice"});
  assert.equal(again.owner,"alice");
  assert.ok(dp.calls.length>=6);                                         // DP is re-validated at admission
 }finally{await web.close();}
});

test("total capacity stops further members without evicting anyone",async()=>{
 const {channel}=build({maxSessions:2}),web=await serve(channel.router);
 try{
  await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  await member(web,"bob",code("b"),"dp-a.example.test","bob-dp");
  await member(web,"carol",code("c"),"dp-b.example.test","carol-dp");
  const a=await channel.admit({},{member:"alice"}),b=await channel.admit({},{member:"bob"});
  assert.ok(a&&b);
  assert.equal(await channel.admit({},{member:"carol"}),null);
  assert.equal(channel.stats().leases,2);
  a.release();
  assert.equal((await channel.admit({},{member:"carol"})).owner,"carol");
  assert.equal((await channel.admit({},{member:"bob"})),null);           // bob still holds his
 }finally{await web.close();}
});

test("admission refuses a DP whose key changed after the member saved it",async()=>{
 const {channel,dp}=build(),web=await serve(channel.router);
 try{
  await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  dp.pins["dp-a.example.test"]=pinFor(9);
  assert.equal(await channel.admit({},{member:"alice"}),null);
  assert.equal(channel.stats().leases,0);
 }finally{await web.close();}
});

test("login links are listed only to the member they belong to",async()=>{
 const {channel,advance}=build({maxPendingPerMember:2}),web=await serve(channel.router);
 try{
  const alice=await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  const bob=await member(web,"bob",code("b"),"dp-b.example.test","bob-dp");
  const live=()=>new AbortController();
  const one=live();
  assert.equal(await channel.publishLogin({owner:"alice",url:loginUrl(1),signal:one.signal}),true);
  assert.equal(await channel.publishLogin({owner:"alice",url:loginUrl(2),signal:live().signal}),true);
  assert.equal(await channel.publishLogin({owner:"alice",url:loginUrl(3),signal:live().signal}),false);   // per-member cap
  assert.equal(await channel.publishLogin({owner:"bob",url:loginUrl(4),signal:live().signal}),true);      // bob unaffected
  assert.equal(await channel.publishLogin({owner:"mallory",url:loginUrl(5),signal:live().signal}),false);
  assert.equal(await channel.publishLogin({owner:"bob",url:"https://evil.example.test/native-login/x/",signal:live().signal}),false);
  assert.equal(await channel.publishLogin({owner:"bob",url:loginUrl(6)+"?x=1",signal:live().signal}),false);
  const a=(await web.call("GET","/native-login/member/",{headers:{Cookie:alice}})).text;
  const b=(await web.call("GET","/native-login/member/",{headers:{Cookie:bob}})).text;
  assert.ok(a.includes(uuid(1))&&a.includes(uuid(2))&&!a.includes(uuid(4)));
  assert.ok(b.includes(uuid(4))&&!b.includes(uuid(1))&&!b.includes(uuid(2)));
  assert.match(a,/reloads itself up to three times/);   // retry guidance accompanies pending links
  assert.doesNotMatch(await (async()=>(await web.call("GET","/native-login/member/pending",{headers:{Cookie:"x"}})).text)(),/reloads itself/);
  one.abort();
  assert.ok(!(await web.call("GET","/native-login/member/",{headers:{Cookie:alice}})).text.includes(uuid(1)));
  advance(60001);
  assert.ok(!(await web.call("GET","/native-login/member/",{headers:{Cookie:alice}})).text.includes(uuid(2)));
 }finally{await web.close();}
});

test("sign-out and expiry end a member's console but not their running binding",async()=>{
 const {channel,advance}=build({consoleTtlMs:5000}),web=await serve(channel.router);
 try{
  const cookie=await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  const lease=await channel.admit({},{member:"alice"});
  const out=await web.call("POST","/native-login/member/logout",{headers:{Origin:origin,Cookie:cookie}});
  assert.equal(out.status,303);
  assert.equal(await channel.authorizeOwner(asRequest(cookie)),null);
  assert.equal(channel.stats().leases,1);lease.release();
  const second=cookieOf(await signIn(web,"alice",code("a")));
  advance(5001);
  assert.equal(channel.identify(asRequest(second)),null);
 }finally{await web.close();}
});

test("closing the channel refuses everything and drops links and sessions",async()=>{
 const {channel}=build(),web=await serve(channel.router);
 try{
  const cookie=await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  await channel.close();
  assert.equal(await channel.ownerChannelReady(),false);
  assert.equal(await channel.admit({},{member:"alice"}),null);
  assert.equal(channel.identify(asRequest(cookie)),null);
  assert.equal((await signIn(web,"alice",code("a"))).status,503);
 }finally{await web.close();}
});

test("configuration is validated",()=>{
 const dp=fakePolicy().policy;
 const base={origin,members:[{id:"alice",codeHash:hashInvitation(code("a"))}],dpPolicy:dp,loginTtlMs:1000,sessionTtlMs:1000,maxSessions:2};
 createMemberChannel(base);
 for(const extra of [{origin:"http://x.test"},{members:[]},{members:[{id:"a b",codeHash:hashInvitation(code("a"))}]},
   {members:[{id:"alice",codeHash:"short"}]},
   {members:[{id:"alice",codeHash:hashInvitation(code("a"))},{id:"alice",codeHash:hashInvitation(code("b"))}]},
   {members:[{id:"alice",codeHash:hashInvitation(code("a"))},{id:"bob",codeHash:hashInvitation(code("a"))}]},
   {dpPolicy:{}},{maxSessions:0},{maxSessions:65},{loginTtlMs:0},{captureSurfaces:["Bad Name"]}])
  assert.throws(()=>createMemberChannel({...base,...extra}),/Trusted member channel configuration required/);
 assert.throws(()=>hashInvitation("too-short"),/Trusted member channel configuration required/);
 assert.equal(hashInvitation(code("a")),createHash("sha256").update(code("a")).digest("hex"));
});

test("a member fingerprint follows the invitation, never reveals it and is empty for an unknown member",()=>{
 const {channel}=build();
 const alice=channel.memberFingerprint("alice");
 assert.match(alice,/^[a-f0-9]{64}$/u);
 assert.notEqual(alice,hashInvitation(code("a")),"it is not the stored invitation hash");
 assert.equal(channel.memberFingerprint("alice"),alice,"stable");
 assert.notEqual(channel.memberFingerprint("bob"),alice);
 assert.equal(channel.memberFingerprint("nobody"),null);
 assert.equal(channel.memberFingerprint(undefined),null);
 channel.reload([{id:"alice",codeHash:hashInvitation(code("a"))},{id:"bob",codeHash:hashInvitation(code("x"))}]);
 assert.equal(channel.memberFingerprint("alice"),alice,"an unchanged invitation keeps its fingerprint");
 assert.notEqual(channel.memberFingerprint("bob"),null);
 assert.equal(channel.memberFingerprint("carol"),null,"a removed member has none");
});

test("roster reload adds, rotates and removes members without a restart",async()=>{
 const {channel}=build(),web=await serve(channel.router);
 try{
  const entry=(id,letter)=>({id,codeHash:hashInvitation(code(letter))});
  const aliceCookie=await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  const bobCookie=await member(web,"bob",code("b"),"dp-b.example.test","bob-dp");
  const carolCookie=await member(web,"carol",code("c"),"dp-a.example.test","carol-dp");
  const leaseOfBob=await channel.admit({},{member:"bob"});
  assert.ok(await channel.publishLogin({owner:"carol",url:loginUrl(1),signal:new AbortController().signal}));
  assert.deepEqual(channel.memberIds(),["alice","bob","carol"]);
  // alice unchanged, bob removed, carol's invitation rotated, dave added
  const result=channel.reload([entry("alice","a"),entry("carol","x"),entry("dave","d")]);
  assert.deepEqual({...result,ended:[...result.ended].sort()},{added:1,removed:1,rotated:1,ended:["bob","carol"]});
  assert.deepEqual(channel.memberIds(),["alice","carol","dave"]);
  assert.equal(channel.identify(asRequest(aliceCookie)),"alice");                 // untouched member keeps their console
  assert.equal(channel.identify(asRequest(bobCookie)),null);                      // removed: console gone
  assert.equal(channel.identify(asRequest(carolCookie)),null);                    // rotated: old console gone
  assert.equal((await web.call("GET","/native-login/member/",{headers:{Cookie:aliceCookie}})).status,200);
  assert.equal((await signIn(web,"bob",code("b"))).status,403);                   // removed cannot sign in
  assert.equal((await signIn(web,"carol",code("c"))).status,403);                 // old code is dead
  assert.equal((await signIn(web,"carol",code("x"))).status,303);                 // new code works
  assert.equal((await signIn(web,"dave",code("d"))).status,303);
  assert.equal(await channel.admit({},{member:"bob"}),null);                      // no new connection for a removed member
  assert.equal(await channel.publishLogin({owner:"bob",url:loginUrl(2),signal:new AbortController().signal}),false);
  assert.equal(channel.stats().pending,0);                                        // carol's stale link was dropped
  assert.equal(channel.stats().leases,1);                                         // bob's running binding ends on its own limits
  leaseOfBob.release();
  assert.equal(channel.stats().leases,0);
  // the saved DP of an unchanged member survives the reload
  assert.equal((await channel.admit({},{member:"alice"})).account,"alice-dp");
 }finally{await web.close();}
});

test("an invalid roster reload leaves the current roster untouched",async()=>{
 const {channel}=build(),web=await serve(channel.router);
 try{
  const good=hashInvitation(code("a"));
  for(const members of [[],"x",[{id:"a b",codeHash:good}],[{id:"alice",codeHash:"short"}],
    [{id:"alice",codeHash:good},{id:"alice",codeHash:hashInvitation(code("z"))}],
    [{id:"alice",codeHash:good},{id:"bob",codeHash:good}]])
   assert.throws(()=>channel.reload(members),/Trusted member channel configuration required/);
  assert.deepEqual(channel.memberIds(),["alice","bob","carol"]);
  assert.equal((await signIn(web,"bob",code("b"))).status,303);
  await channel.close();
  assert.throws(()=>channel.reload([{id:"alice",codeHash:good}]),/Trusted member channel configuration required/);
 }finally{await web.close();}
});


test("review UI is available only for a current owner binding with a matching manual contract",async()=>{
 const {browserReviewPath,createBrowserReviewChannel}=await import("./browser_review_channel.mjs");
 const {channel}=build();
 const review=createBrowserReviewChannel({origin,authorizeOwner:channel.authorizeOwner});
 const router=express.Router();
 router.use(review.router);
 router.use(async(req,res,next)=>{
  if(await review.available(req))res.locals.browserReviewPath=browserReviewPath;
  return channel.router(req,res,next);
 });
 const web=await serve(router);
 const path="/native-login/browser-review/",consolePath="/native-login/member/";
 let ready=false,live=true;
 const binding={reviewAvailable:()=>ready,reviewedBrowserReads:async()=>ready?{generation:"fixture-generation",choices:[{id:"fixture-read",pages:["/fixture"]}],active:null}:null,
  approveBrowserReads:async()=>false};
 try{
  const alice=await member(web,"alice",code("a"),"dp-a.example.test","alice-dp");
  const bob=await member(web,"bob",code("b"),"dp-b.example.test","bob-dp");
  const get=(path,cookie)=>web.call("GET",path,{headers:{Cookie:cookie}});
  assert.equal((await get(path,"")).status,404);
  assert.match((await get(path,alice)).text,/Browser review unavailable/);
  assert.doesNotMatch((await get(consolePath,alice)).text,/Review browser reads/);
  const detach=review.attach("alice","https://dp-a.example.test",binding,()=>live);
  assert.doesNotMatch((await get(consolePath,alice)).text,/Review browser reads/);
  ready=true;
  assert.match((await get(consolePath,alice)).text,/Review browser reads/);
  assert.match((await get(path,alice)).text,/Approve fixture-read/);
  assert.doesNotMatch((await get(consolePath,bob)).text,/Review browser reads/);
  assert.doesNotMatch((await get(path,bob)).text,/fixture-read|dp-a/);
  live=false;
  assert.doesNotMatch((await get(consolePath,alice)).text,/Review browser reads/);
  assert.match((await get(path,alice)).text,/Browser review unavailable/);
  detach();
 }finally{review.close();await web.close();}
});

test("a member saves an approved generic origin without a DP account and admission rechecks the pin",async()=>{
 const genericOrigin="https://app.example.test";
 let pin=pinFor(1),connectAddress="93.184.216.34";
 const {channel}=build({genericEnabled:true,dpPolicy:{
  validate:async()=>assert.fail("generic selection must not invoke DP validation"),
  validateSite:async address=>{
   if(address!==genericOrigin)throw Error("unapproved origin");
   return {origin:genericOrigin,pin,source:"ca",connectAddress};
  }
 }});
 const web=await serve(channel.router);
 try{
  const cookie=cookieOf(await signIn(web,"alice",code("a")));
  assert.equal((await setTarget(web,cookie,{genericOrigin:genericOrigin+":8443"})).status,400);
  assert.equal((await setTarget(web,cookie,{genericOrigin})).status,303);
  pin=pinFor(2);
  assert.equal(await channel.admit({}, {member:"alice"}),null);
  pin=pinFor(1);connectAddress="93.184.216.35";
  const lease=await channel.admit({}, {member:"alice"});
  assert.equal(lease.generic,true);
  assert.equal(lease.account,undefined);
  assert.equal(lease.connectAddress,connectAddress);
  assert.equal(await channel.admit({}, {member:"alice"}),null);
  assert.equal(await channel.admit({}, {member:"bob"}),null);
  lease.release();
 }finally{await web.close();await channel.close();}
});

test("member target forms keep generic and DP origins exclusive through admission",async()=>{
 const {createDpTargetPolicy}=await import("./dp_target.mjs");
 const genericOrigin="https://app.example.test";
 let peerPin=pinFor(2);
 const dpPolicy=createDpTargetPolicy({genericTargets:[{origin:genericOrigin,pin:pinFor(1)}],
   resolve:async()=>["93.184.216.34"],probe:async()=>({authorized:true,hostnameOk:true,pin:peerPin})});
 const {channel}=build({genericEnabled:true,dpPolicy});
 const web=await serve(channel.router);
 try{
  const cookie=cookieOf(await signIn(web,"alice",code("a")));
  for(const address of ["app.example.test","APP.EXAMPLE.TEST:443","https://app.example.test:443","app.example.test."])
   assert.equal((await setTarget(web,cookie,{address,account:"alice-dp"})).status,400,address);
  assert.equal((await setTarget(web,cookie,{genericOrigin})).status,400);
  assert.equal(await channel.admit({}, {member:"alice"}),null);
  peerPin=pinFor(1);
  assert.equal((await setTarget(web,cookie,{genericOrigin})).status,303);
  const generic=await channel.admit({}, {member:"alice"});
  assert.equal(generic.generic,true);
  assert.equal(generic.profileKey,channel.profileKey("alice"));
  generic.release();
  assert.equal((await setTarget(web,cookie,{address:"dp.example.test",account:"alice-dp"})).status,303);
  const dp=await channel.admit({}, {member:"alice"});
  assert.equal(dp.account,"alice-dp");
  assert.notEqual(dp.profileKey,generic.profileKey);
  dp.release();
 }finally{await web.close();await channel.close();}
});

const trustedProbe=pin=>async()=>({authorized:true,hostnameOk:true,pin});

test("first connection accepts any public HTTPS origin without genericTargets and admission rechecks it",async()=>{
 const {createDpTargetPolicy}=await import("./dp_target.mjs");
 let peerPin=pinFor(1),authorized=true,addresses=["140.82.112.3"];
 const dpPolicy=createDpTargetPolicy({resolve:async()=>addresses,probe:async()=>({authorized,hostnameOk:true,pin:peerPin})});
 const {channel}=build({genericEnabled:true,dpPolicy});
 const web=await serve(channel.router);
 try{
  const cookie=cookieOf(await signIn(web,"alice",code("a")));
  const console=await web.call("GET","/native-login/member/",{headers:{Cookie:cookie}});
  assert.match(console.text,/name="genericOrigin"/);
  for(const genericOrigin of ["http://github.com","https://github.com/login","https://github.com?x=1","https://user@github.com","github.com"])
   assert.equal((await setTarget(web,cookie,{genericOrigin})).status,400,genericOrigin);
  addresses=["10.0.0.5"];
  assert.equal((await setTarget(web,cookie,{genericOrigin:"https://github.com"})).status,400,"non-public address");
  addresses=["140.82.112.3"];authorized=false;
  assert.equal((await setTarget(web,cookie,{genericOrigin:"https://github.com"})).status,400,"untrusted certificate");
  authorized=true;
  assert.equal(await channel.admit({}, {member:"alice"}),null,"nothing saved after refusals");
  assert.equal((await setTarget(web,cookie,{genericOrigin:" https://github.com/ "})).status,303);
  assert.match((await web.call("GET","/native-login/member/",{headers:{Cookie:cookie}})).text,/Your web application: <strong>https:\/\/github\.com<\/strong>/);
  peerPin=pinFor(2);
  assert.equal(await channel.admit({}, {member:"alice"}),null,"changed key is refused at admission");
  peerPin=pinFor(1);
  const lease=await channel.admit({}, {member:"alice"});
  assert.equal(lease.generic,true);
  assert.equal(lease.account,undefined);
  assert.equal(lease.origin,"https://github.com");
  assert.equal(lease.pin,pinFor(1));
  assert.equal(lease.connectAddress,"140.82.112.3");
  assert.equal(lease.nativeCertificateException,false);
  lease.release();
 }finally{await web.close();await channel.close();}
});

test("the web application form needs the site validator and stays off when generic is disabled",async()=>{
 assert.throws(()=>build({genericEnabled:true,dpPolicy:{...fakePolicy().policy,validateGeneric:async()=>({})}}),/Trusted member channel configuration required/);
 const {channel}=build({dpPolicy:{...fakePolicy().policy,validateSite:async()=>assert.fail("must not validate when disabled")}});
 const web=await serve(channel.router);
 try{
  const cookie=cookieOf(await signIn(web,"alice",code("a")));
  assert.doesNotMatch((await web.call("GET","/native-login/member/",{headers:{Cookie:cookie}})).text,/genericOrigin/);
  assert.equal((await setTarget(web,cookie,{genericOrigin:"https://github.com"})).status,400);
 }finally{await web.close();await channel.close();}
});

test("UB12 member console reviews and confirms the app origin through the pending workspace",async t=>{
 const {createBrowserWorkspace}=await import("./browser_workspace.mjs");
 const checked=[];
 const {channel}=build({siteConsentEnabled:true,dpPolicy:{...fakePolicy().policy,validateSite:async origin=>{
  checked.push(origin);
  return {origin,connectAddress:"93.184.216.34",pin:pinFor(3),source:"ca"};
 }}});
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:origin+"/mcp"});
 const sites={
  start:member=>member==="alice"?workspace.requestSite():null,
  has:workspace.hasRequest,decline:workspace.declineRequest,
  begin:(member,request,profile,prepare)=>workspace.beginSite({connection:"grant",member,request,profile,prepare})
 };
 const router=express.Router();
 let controls,disposed=0,ready=false;
 router.use("/site-add",channel.siteConsent({sites,prepare:async input=>{
  controls=input;
  input.onViewer(loginUrl(9));
  return {policyProfile:"universal",browserControlAvailable:()=>ready,dispose:async()=>{disposed++;}};
 }}));
 router.use((_req,res,next)=>{res.locals.siteConsentEnabled=true;next();},channel.router);
 const web=await serve(router);
 t.after(()=>web.close());
 t.after(()=>workspace.close());
 t.after(()=>channel.close());
 const alice=cookieOf(await signIn(web,"alice",code("a")));
 const bob=cookieOf(await signIn(web,"bob",code("b")));
 const path="/native-login/site-add";
 const post=(body,cookie=alice,source=origin)=>web.call("POST",path,{headers:{Origin:source,Cookie:cookie},body:form(body)});
 const start=await post({action:"start"});
 assert.equal(start.status,303);
 const requested=new URL(start.headers.location);
 const request=requested.searchParams.get("request");
 assert.equal((await web.call("GET",requested.pathname+requested.search,{headers:{Cookie:bob}})).status,404);
 assert.equal((await post({action:"decline",request},alice,"https://other.test")).status,403);
 const review=await post({action:"review",request,app:"https://app.test"});
 assert.equal(review.status,200);
 assert.match(review.text,/https:\/\/app\.test/u);
 const draft=/name="draft" value="([^"]+)"/u.exec(review.text)[1];
 assert.deepEqual(checked,[],"no network validation before review and confirmation");
 assert.equal((await post({action:"confirm",request,draft,pin:pinFor(1)})).status,409);
 assert.equal((await post({action:"confirm",request,draft},bob)).status,404);
 const confirm=await post({action:"confirm",request,draft});
 assert.equal(confirm.status,303);
 assert.equal(confirm.headers.location,loginUrl(9));
 assert.equal((await post({action:"confirm",request,draft})).status,404);
 assert.deepEqual(checked,["https://app.test"]);
 assert.equal(controls.profile.origin,"https://app.test");
 assert.equal(workspace.list()[0].phase,"human_login");
 await workspace.closeSite(workspace.list()[0].site_id);
 assert.equal(disposed,1);
 const retry=new URL((await post({action:"start"})).headers.location).searchParams.get("request");
 assert.equal((await post({action:"decline",request:retry})).status,200);
 assert.ok(workspace.list().every(site=>site.phase==="closed"));
});
