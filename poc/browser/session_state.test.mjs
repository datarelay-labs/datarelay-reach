import assert from "node:assert/strict";
import {copyFile, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {createSessionStateStore,maxStateBytes,pruneState} from "./session_state.mjs";

const origin="https://docs.example.test";
const secretValue="canary-session-cookie-value";
const sample=()=>({cookies:[
 {name:"sid",value:secretValue,domain:"docs.example.test",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"},
 {name:"remember",value:"persistent-canary",domain:"docs.example.test",path:"/",expires:Math.floor(Date.now()/1000)+3600,httpOnly:true,secure:true,sameSite:"Lax"}
],origins:[{origin,localStorage:[{name:"token",value:"local-canary"}]}]});
const temp=async()=>mkdtemp(join(tmpdir(),"isoc-state-"));
const identity={member:"member-1",siteId:"site-a",origin};

test("state round-trips, is not stored in plaintext and uses private modes", async()=>{
 const dir=await temp();
 try{
  const store=await createSessionStateStore({directory:join(dir,"state")});
  await store.save({...identity,state:sample()});
  const loaded=await store.load(identity);
  assert.equal(loaded.state.cookies.length,2);
  assert.equal(loaded.state.origins[0].localStorage[0].value,"local-canary");
  const files=[];
  for(const member of await readdir(store.directory,{withFileTypes:true}))
   if(member.isDirectory())for(const file of await readdir(join(store.directory,member.name)))files.push(join(store.directory,member.name,file));
  assert.equal(files.length,1);
  const raw=await readFile(files[0]);
  for(const canary of [secretValue,"persistent-canary","local-canary","docs.example.test"])
   assert.equal(raw.includes(canary),false,"plaintext leaked: "+canary);
  assert.equal((await stat(files[0])).mode&0o777,0o600);
  assert.equal((await stat(store.directory)).mode&0o777,0o700);
  assert.equal((await stat(join(store.directory,"state.key"))).mode&0o777,0o600);
  assert.equal((await stat(join(files[0],".."))).mode&0o777,0o700);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("a stored key is reused and a different key cannot read the state", async()=>{
 const dir=await temp();
 try{
  const first=await createSessionStateStore({directory:join(dir,"s")});
  await first.save({...identity,state:sample()});
  const again=await createSessionStateStore({directory:join(dir,"s")});
  assert.ok(await again.load(identity));
  const other=await createSessionStateStore({directory:join(dir,"s"),key:Buffer.alloc(32,7)});
  assert.equal(await other.load(identity),null);
  assert.equal(await again.exists(identity),false,"an unreadable blob is deleted");
  await assert.rejects(()=>createSessionStateStore({directory:join(dir,"s2"),key:Buffer.alloc(16)}),{code:"INVALID_KEY"});
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("tampering, truncation and unknown versions fail closed and delete the blob", async()=>{
 const dir=await temp();
 try{
  const store=await createSessionStateStore({directory:join(dir,"s")});
  for(const damage of ["flip","truncate","version"]){
   await store.save({...identity,state:sample()});
   const member=(await readdir(store.directory,{withFileTypes:true})).find(entry=>entry.isDirectory()).name;
   const file=join(store.directory,member,"site-a.enc");
   const body=await readFile(file);
   if(damage==="flip")body[body.length-20]^=1;
   if(damage==="truncate")await writeFile(file,body.subarray(0,10));
   else if(damage==="version"){body[0]=9;await writeFile(file,body);}
   else await writeFile(file,body);
   assert.equal(await store.load(identity),null,damage);
   assert.equal(await store.exists(identity),false,damage);
  }
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("a blob cannot be moved to another site, member or origin", async()=>{
 const dir=await temp();
 try{
  const store=await createSessionStateStore({directory:join(dir,"s")});
  await store.save({...identity,state:sample()});
  assert.equal(await store.load({...identity,origin:"https://other.example.test"}),null);
  await store.save({...identity,state:sample()});
  const member=(await readdir(store.directory,{withFileTypes:true})).find(entry=>entry.isDirectory()).name;
  await copyFile(join(store.directory,member,"site-a.enc"),join(store.directory,member,"site-b.enc"));
  assert.equal(await store.load({...identity,siteId:"site-b"}),null);
  assert.ok(await store.load(identity),"the original stays readable after a failed load of a copy");
  await store.save({...identity,state:sample()});
  await mkdir(join(store.directory,"x"),{recursive:true});
  assert.equal(await store.load({...identity,member:"member-2"}),null);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("expired cookies are dropped, an empty state is rejected and age is enforced", async()=>{
 const dir=await temp();
 try{
  let now=1_700_000_000_000;
  const store=await createSessionStateStore({directory:join(dir,"s"),clock:()=>now});
  const state={cookies:[
   {name:"old",value:"x",domain:"d",path:"/",expires:Math.floor(now/1000)-5},
   {name:"keep",value:"y",domain:"d",path:"/",expires:Math.floor(now/1000)+60},
   {name:"session",value:"z",domain:"d",path:"/",expires:-1}],origins:[]};
  await store.save({...identity,state});
  assert.deepEqual((await store.load(identity)).state.cookies.map(cookie=>cookie.name),["keep","session"]);
  now+=120_000;
  assert.deepEqual((await store.load(identity)).state.cookies.map(cookie=>cookie.name),["session"]);
  await assert.equal(await store.load({...identity,maxAgeMs:60_000}),null,"older than the configured maximum age");
  assert.equal(await store.exists(identity),false);
  await store.save({...identity,state:{cookies:[{name:"gone",value:"x",domain:"d",path:"/",expires:1}],origins:[]}});
  assert.equal(await store.load(identity),null,"nothing left to restore");
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("remove, member removal and sweep delete state and leftovers", async()=>{
 const dir=await temp();
 try{
  const store=await createSessionStateStore({directory:join(dir,"s")});
  for(const siteId of ["site-a","site-b"])await store.save({...identity,siteId,state:sample()});
  await store.save({member:"member-2",siteId:"site-a",origin,state:sample()});
  await store.remove({...identity,siteId:"site-a"});
  assert.equal(await store.exists({...identity,siteId:"site-a"}),false);
  assert.equal(await store.exists({...identity,siteId:"site-b"}),true);
  const member=(await readdir(store.directory,{withFileTypes:true})).filter(entry=>entry.isDirectory())
   .find(async()=>true).name;
  await writeFile(join(store.directory,member,"left.over.tmp"),"x");
  const removed=await store.sweep(()=>new Set(["site-a"]));
  assert.ok(removed>=2,"unregistered site blob and temporary file are swept: "+removed);
  assert.equal(await store.exists({...identity,siteId:"site-b"}),false);
  await store.removeMember("member-2");
  assert.equal(await store.exists({member:"member-2",siteId:"site-a"}),false);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("identities that could escape the directory or are oversized are rejected", async()=>{
 const dir=await temp();
 try{
  const store=await createSessionStateStore({directory:join(dir,"s")});
  for(const siteId of ["../x","a/b","","a".repeat(65),".hidden"])
   await assert.rejects(()=>store.save({...identity,siteId,state:sample()}),{code:"INVALID_IDENTITY"},siteId);
  await assert.rejects(()=>store.save({...identity,member:"",state:sample()}),{code:"INVALID_IDENTITY"});
  await assert.rejects(()=>store.save({...identity,state:{cookies:[{name:"a",value:"x".repeat(maxStateBytes),domain:"d",path:"/",expires:-1}],origins:[]}}),{code:"TOO_LARGE"});
  await assert.rejects(()=>store.save({...identity,state:null}),{code:"INVALID_STATE"});
  assert.deepEqual(pruneState({cookies:"x"}).cookies,[]);
 }finally{await rm(dir,{recursive:true,force:true});}
});

// The journal used to say only NO_STATE, which could not tell "nothing was ever saved" from "a saved state was thrown away".
// load() now names why it returned nothing, from a fixed vocabulary, so a restore that keeps failing can be explained.
test("load reports why there was nothing to restore",async()=>{
 const dir=await temp();
 try{
  let now=1_700_000_000_000;
  const store=await createSessionStateStore({directory:join(dir,"s"),clock:()=>now});
  const why=async extra=>{let reason;const result=await store.load({...identity,...extra,report:value=>{reason=value;}});return {result,reason};};
  assert.deepEqual(await why(),{result:null,reason:"ABSENT"});
  await store.save({...identity,state:{cookies:[{name:"a",value:"x",domain:"d",path:"/",expires:-1}],origins:[]}});
  const loaded=await why();
  assert.equal(loaded.reason,undefined,"a usable state reports nothing");
  assert.ok(loaded.result.state);
  now+=120_000;
  assert.deepEqual(await why({maxAgeMs:60_000}),{result:null,reason:"EXPIRED"});
  await store.save({...identity,state:{cookies:[{name:"gone",value:"x",domain:"d",path:"/",expires:1}],origins:[]}});
  assert.deepEqual(await why(),{result:null,reason:"EMPTY"});
  await store.save({...identity,state:{cookies:[{name:"a",value:"x",domain:"d",path:"/",expires:-1}],origins:[]}});
  const file=join(dir,"s",(await readdir(join(dir,"s"))).find(name=>name!=="state.key"),identity.siteId+".enc");
  const bytes=await readFile(file);
  bytes[bytes.length-1]^=1;
  await writeFile(file,bytes);
  assert.deepEqual(await why(),{result:null,reason:"INVALID_FORMAT"});
  assert.deepEqual(await why(),{result:null,reason:"ABSENT"},"the bad blob was deleted");
  await assert.doesNotReject(store.load({...identity,report:()=>{throw Error("reporter failed");}}),"a failing reporter never breaks loading");
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("a load reports how many stored cookies had already expired, so a lapsed sign-in is told apart from a failed restore", async()=>{
 const dir=await temp();
 try{
  let now=1_700_000_000_000;
  const store=await createSessionStateStore({directory:join(dir,"s"),clock:()=>now});
  const seconds=()=>Math.floor(now/1000);
  await store.save({...identity,state:{cookies:[
   {name:"short",value:"x",domain:"d",path:"/",expires:seconds()+3480},
   {name:"long",value:"y",domain:"d",path:"/",expires:seconds()+31_000_000},
   {name:"session",value:"z",domain:"d",path:"/",expires:-1}],origins:[]}});
  const early=await store.load(identity);
  assert.equal(early.expiredCookiesDropped,0);
  now+=5_867_000;
  const late=await store.load(identity);
  assert.deepEqual(late.state.cookies.map(cookie=>cookie.name),["long","session"]);
  assert.equal(late.expiredCookiesDropped,1);
 }finally{await rm(dir,{recursive:true,force:true});}
});

test("upstream expiry replaces the default retention with a 48-hour ceiling",async t=>{
 const directory=await temp();
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const hour=3600000,start=Date.now();
 let now=start;
 const store=await createSessionStateStore({directory,clock:()=>now});
 for(const [expiry,age] of [[30,30],[60,48],[null,24]]){
   now=start;
   await store.save({...identity,state:{...sample(),upstreamExpiresAt:expiry===null?null:start+expiry*hour}});
   now=start+age*hour-1;
   assert.ok(await store.load({...identity,maxAgeMs:24*hour}));
   now++;
   assert.equal(await store.load({...identity,maxAgeMs:24*hour}),null);
   assert.equal(await store.exists(identity),false);
 }
});
