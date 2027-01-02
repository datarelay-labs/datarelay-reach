// How a sign-in of the product stays alive while it is worked with (product_sign_in.mjs). The stand-in does what the product's web
// application was seen to do: two cookies tell how long the sign-in has left, input renews it with /api/keep_session, no other
// request does, and the application signs the person out on the server as soon as the cookies are gone.
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {once} from "node:events";
import {createServer} from "node:https";
import {mkdtemp,rm} from "node:fs/promises";
import {after,test} from "node:test";
import {openBrowserBinding} from "./browser_binding.mjs";
import {useDeployedBuilds} from "./build_policy.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";

// A worker has a directory of its own for the files of its browser. Its supervisor makes it; here it is made for the tests.
process.env.TMPDIR=await mkdtemp("/dev/shm/isoc-worker-fixture-");
after(()=>rm(process.env.TMPDIR,{recursive:true,force:true}));

const roster={operation:"internal.work.tenant.roster",parameters:{view:"list",offset:0,limit:10}};
// Where calls have to keep the sign-in, the idle time leaves room for a machine that does other work: a cookie ends at a whole
// second and a browser rests a fifth of the time before it, which of five seconds left less than one.
const BUSY_IDLE_MS=12000;
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const application=`<!doctype html><title>Product</title><main></main><script>
 const has=name=>document.cookie.split("; ").some(one=>one.startsWith(name+"="));
 const leave=()=>fetch("/api/auth/logout",{method:"POST"}).then(()=>{document.querySelector("main").innerHTML="<input type=password aria-label=Password>";});
 const check=()=>has("local.sessionExpire")?setTimeout(check,200):leave();
 let last=0;for(const kind of ["pointerdown","keydown","wheel"])document.addEventListener(kind,()=>{if(Date.now()-last>300){last=Date.now();fetch("/api/keep_session");}},{capture:true});
 fetch("/auth/is_authenticated").then(r=>{if(!r.ok)throw Error();return r.json();}).then(({isAuthenticated})=>{if(!isAuthenticated)throw Error();
  document.querySelector("main").innerHTML="<h1>Home</h1><button>Press</button>";check();
 }).catch(()=>{document.querySelector("main").innerHTML="<input type=password aria-label=Password>";});</script>`;

async function product(t,{idleMs}){
 const {key,cert,pin}=await createRelayCertificate(),sessions=new Map(),asked=[];
 let down=false;
 const server=createServer({key,cert},(req,res)=>{
  const path=req.url.split("?")[0],sid=/sid=(\w+)/u.exec(req.headers.cookie??"")?.[1],alive=(sessions.get(sid)??0)>Date.now();
  asked.push(path);
  const json=(value,status=200)=>res.writeHead(status,{"content-type":"application/json"}).end(JSON.stringify(value));
  const renew=id=>{
   sessions.set(id,Date.now()+idleMs);
   const mark=(name,ms)=>`${name}=1; Secure; Path=/; Expires=${new Date(Date.now()+ms).toUTCString()}`;
   res.setHeader("set-cookie",[`sid=${id}; Secure; HttpOnly; Path=/; Max-Age=86400`,mark("local.sessionExpire",idleMs),mark("local.sessionWarning",idleMs*0.9)]);
  };
  if(down&&path!=="/"&&!path.startsWith("/login-"))return json({},502);
  if(path==="/auth/build_hash")return json({data:"renewal"});
  if(path==="/auth/is_authenticated")return json({isAuthenticated:alive});
  if(path==="/api/keep_session"){if(!alive)return json({},401);renew(sid);return json({});}
  if(path==="/api/auth/logout"){sessions.delete(sid);return json({});}
  if(path==="/auth/getcurrentuser")return alive?json({data:{name:"fixture",user_id:"u",user_role:"root",org_id:"o"}}):json({},401);
  if(path==="/api/tenants")return alive?json({data:[{cust_name:"Lab",cust_id:"lab"}]}):json({},401);
  if(path.startsWith("/login-"))renew(path.slice(7));
  res.writeHead(200,{"content-type":"text/html"}).end(path.startsWith("/login-")?"<!doctype html><main>in</main>":application);
 }).listen(0,"127.0.0.1");
 await once(server,"listening");
 const origin="https://127.0.0.1:"+server.address().port;
 useDeployedBuilds([{build_sha256:createHash("sha256").update("renewal").digest("hex"),label:"renewal",origins:[origin],stage:"approved",allow:["alert.read"]}]);
 t.after(()=>{server.closeAllConnections();server.close();useDeployedBuilds([]);});
 const open=async(restoreState,options={})=>{
  let page;
  const outcomes=[],ends=[],told=[],attachHuman=async attached=>{page=attached.page;return {revoke:async()=>true,close:async()=>{}};};
  const binding=await openBrowserBinding({origin,pin:"sha256//"+pin,workerOwned:true,registeredSite:true,generic:true,allowRequest:()=>true,
   resolveDestination:async()=>"127.0.0.1",registeredNativeAccount:"fixture",createRegisteredReads:createRegisteredNativeReads,
   loginTtlMs:60000,sessionTtlMs:null,attachHuman,attachReauthentication:attachHuman,onClosed:reason=>ends.push(reason),onDiagnostic:event=>{if(event.kind==="sign_in_renewed")told.push(event);},
   ...(restoreState?{restoreState,onRestoreResult:result=>outcomes.push(result)}:{}),...options});
  t.after(()=>binding.dispose());
  const shown=()=>binding.listPages()[0];
  return {binding,page,outcomes,ends,told,ui:()=>shown().ui,native:()=>binding.executeRegisteredNativeRead(shown().id,roster)};
 };
 const signIn=async sid=>{
  const first=await open();
  await first.page.goto(origin+"/login-"+sid);
  assert.equal(await first.binding.returnControl(),true);
  const state=await first.binding.captureState();
  await first.binding.dispose();
  asked.length=0;
  return state;
 };
 return {origin,sessions,open,signIn,count:path=>asked.filter(one=>one===path).length,down:value=>{down=value;}};
}

test("Native calls keep the sign-in they work with, past the idle time of the product",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:BUSY_IDLE_MS}),work=await site.open(await site.signIn("a"));
 for(const end=Date.now()+2*BUSY_IDLE_MS;Date.now()<end;await pause(900))assert.equal((await work.native()).status,"OK");
 assert.equal(site.count("/api/auth/logout"),0);
 // Many renewals, one line: what the product answered and how long the sign-in had then.
 assert.equal(work.told.length,1);
 assert.equal(work.told[0].status,200);
 assert.ok(work.told[0].left_s>=10&&work.told[0].left_s<=12,JSON.stringify(work.told));
 const saved=await work.binding.captureState();
 assert.ok(saved.renewedUntil>Date.now()+2000,"what is saved has the end the sign-in has now");
 const next=await site.open(saved);
 assert.deepEqual(next.outcomes,[{outcome:"RESTORED",page:"not_opened"}]);
 assert.equal((await next.native()).status,"OK");
});

test("looking at pages keeps the sign-in as well",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:BUSY_IDLE_MS}),work=await site.open(await site.signIn("a"));
 for(const end=Date.now()+2*BUSY_IDLE_MS;Date.now()<end;await pause(900)){
  const seen=await work.ui().observe({view:"compact"});
  assert.equal(seen.status,"OK",JSON.stringify(seen).slice(0,200));
  assert.match(JSON.stringify(seen),/Home/u);
 }
 assert.equal(site.count("/api/auth/logout"),0);
});

test("without a call nothing renews the sign-in, and the product ends it in its own time",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:5000}),state=await site.signIn("a"),work=await site.open(state);
 assert.equal(site.count("/api/keep_session"),0,"that a browser was opened is no use of the product yet");
 assert.equal((await work.native()).status,"OK");
 const renewed=site.count("/api/keep_session");
 assert.equal(renewed,1);
 for(let i=0;i<4;i++){await pause(1500);await work.binding.captureStateExplained();}
 assert.equal(site.count("/api/keep_session"),renewed,"saving is no use");
 const late=await site.open(state);
 assert.deepEqual(late.outcomes,[{outcome:"FAILED",reason:"not_authenticated"}]);
});

test("a sign-in that the product still accepts is renewed before its application could end it",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:60000}),state=await site.signIn("a");
 // Saved long ago: the two marks of the application have run out, the sign-in on the server has not.
 const old={...state,cookies:state.cookies.filter(({name})=>name==="sid")};
 const work=await site.open(old);
 assert.match(JSON.stringify(await work.ui().observe({view:"compact"})),/Home/u);
 await pause(600);
 assert.equal(site.count("/api/auth/logout"),0);
 assert.equal((await work.native()).status,"OK");
});

test("a browser nobody uses ends by itself before its application signs everybody out",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:BUSY_IDLE_MS}),state=await site.signIn("a");
 const idle=await site.open(state),busy=await site.open(state);
 assert.match(JSON.stringify(await idle.ui().observe({view:"compact"})),/Home/u);
 for(const end=Date.now()+1.7*BUSY_IDLE_MS;Date.now()<end;await pause(900))assert.equal((await busy.native()).status,"OK");
 assert.equal(site.count("/api/auth/logout"),0,"the sign-in belongs to the other Work too");
 assert.deepEqual(idle.ends,["idle"]);
 assert.deepEqual(busy.ends,[]);
});

test("a product that cannot answer for a moment has not ended the sign-in",{timeout:120000},async t=>{
 const site=await product(t,{idleMs:60000}),state=await site.signIn("a");
 site.down(true);
 const work=await site.open(state);
 assert.deepEqual(work.outcomes,[{outcome:"FAILED",reason:"product_unavailable"}]);
 assert.deepEqual(work.binding.listPages(),[],"nothing is opened on a guess");
 site.down(false);
 const again=await site.open(state);
 assert.deepEqual(again.outcomes,[{outcome:"RESTORED",page:"not_opened"}]);
});

test("a sign-in the product ended is told by the product's own word, without waiting for its page",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:60000}),state=await site.signIn("a");
 site.sessions.delete("a");
 const began=Date.now(),work=await site.open(state);
 assert.deepEqual(work.outcomes,[{outcome:"FAILED",reason:"not_authenticated"}]);
 assert.ok(Date.now()-began<8000,String(Date.now()-began));
 assert.equal(await work.page.title(),"Product","the person signs in on the application");
});

test("what a browser got and never changed is marked as nothing new, and a person's sign-in carries its time",{timeout:60000},async t=>{
 const site=await product(t,{idleMs:60000}),began=Date.now(),state=await site.signIn("a");
 assert.ok(state.signedInAt>=began&&state.signedInAt<=Date.now());
 const untouched=await site.open(state),kept=await untouched.binding.captureStateExplained();
 assert.equal(kept.unchanged,true);
 assert.equal(kept.state.signedInAt,state.signedInAt);
 // The time of a cookie has whole seconds.
 await pause(1500);
 await untouched.native();
 const renewed=await untouched.binding.captureStateExplained();
 assert.equal(renewed.unchanged,undefined);
 assert.equal(renewed.state.signedInAt,state.signedInAt,"a renewal is no new sign-in");
});
