// The proof of a saved sign-in by the product, apart from the web application (bare_document.mjs): what it may decide, what it
// has to leave to the application, and who gets the application instead of the empty document.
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
const application=`<!doctype html><title>Product</title><main></main><script>
 window.seenToken=localStorage.getItem("token");
 fetch("/auth/is_authenticated").then(r=>r.json()).then(({isAuthenticated})=>{
  document.querySelector("main").innerHTML=isAuthenticated?"<h1>Home "+location.pathname+"</h1>":"<input type=password aria-label=Password>";
 });</script>`;

async function product(t,{build="split",approved=true}={}){
 const {key,cert,pin}=await createRelayCertificate();
 // Who each sign-in belongs to. Taking one away is what the product does when it ends or is withdrawn.
 const people=new Map([["a","fixture"],["b","fixture"]]),asked=[];
 let slow=0,silent=false;
 const server=createServer({key,cert},(req,res)=>{
  const path=req.url.split("?")[0],sid=/sid=(\w+)/u.exec(req.headers.cookie??"")?.[1],name=people.get(sid);
  asked.push(path);
  if(silent)return;
  const json=(value,status=200)=>setTimeout(()=>res.writeHead(status,{"content-type":"application/json"}).end(JSON.stringify(value)),path==="/api/tenants"?slow:0);
  if(path==="/auth/build_hash")return json({data:build});
  if(path==="/auth/is_authenticated")return json({isAuthenticated:name!==undefined});
  if(path==="/auth/getcurrentuser")return name===undefined?json({},401):json({data:{name,user_id:"u-"+name,user_role:"root",org_id:"org-a"}});
  if(path==="/api/tenants")return name===undefined?json({},401):json({data:[{cust_name:"Tenant "+sid,cust_id:"tenant-"+sid}]});
  if(path.startsWith("/login-"))res.setHeader("set-cookie",`sid=${path.slice(7)}; Secure; HttpOnly; Path=/`);
  res.writeHead(200,{"content-type":"text/html"}).end(path.startsWith("/login-")?'<!doctype html><script>localStorage.setItem("token","kept")</script><main>in</main>':application);
 }).listen(0,"127.0.0.1");
 await once(server,"listening");
 const origin="https://127.0.0.1:"+server.address().port;
 useDeployedBuilds([{build_sha256:createHash("sha256").update(approved?build:"another").digest("hex"),label:"split",origins:[origin],stage:"approved",allow:["alert.read"]}]);
 t.after(()=>{server.closeAllConnections();server.close();useDeployedBuilds([]);});
 const open=async(restoreState,options={})=>{
  let page;
  const outcomes=[],timed=[];
  const attachHuman=async attached=>{page=attached.page;return {revoke:async()=>true,close:async()=>{}};};
  const binding=await openBrowserBinding({origin,pin:"sha256//"+pin,workerOwned:true,registeredSite:true,generic:true,allowRequest:()=>true,
   resolveDestination:async()=>"127.0.0.1",registeredNativeAccount:"fixture",createRegisteredReads:createRegisteredNativeReads,
   loginTtlMs:30000,sessionTtlMs:60000,attachHuman,attachReauthentication:attachHuman,
   onDiagnostic:event=>{if(event.kind==="restore_timed")timed.push(event);},
   ...(restoreState?{restoreState,onRestoreResult:result=>outcomes.push(result)}:{}),...options});
  t.after(()=>binding.dispose());
  const shown=()=>binding.listPages()[0];
  return {binding,page,outcomes,timed,ui:()=>shown().ui,native:input=>binding.executeRegisteredNativeRead(shown().id,input)};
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
 return {origin,people,asked,open,signIn,slow:ms=>{slow=ms;},silence:()=>{silent=true;}};
}
const proven=[{outcome:"RESTORED",page:"not_opened"}];
const text=async work=>JSON.stringify((await work.ui().observe({view:"compact"})).data);

test("a saved sign-in is proven by the product, and Native reads ask nothing of its web application",{timeout:60000},async t=>{
 const site=await product(t),work=await site.open(await site.signIn("a"));
 assert.deepEqual(work.outcomes,proven);
 assert.deepEqual(await work.native(roster).then(({status,data})=>({status,tenants:data?.tenants?.length??data?.items?.length})),{status:"OK",tenants:1});
 assert.ok(!site.asked.includes("/"),"the web application was not asked for: "+site.asked);
 const [timed]=work.timed;
 for(const step of ["launched","committed","identity","handback"])assert.ok(Number.isSafeInteger(timed[step]),step);
 assert.equal(timed.watched,undefined);
 // What was saved is saved again as it was, although no page of the application was open.
 const state=await work.binding.captureState();
 assert.deepEqual(state.cookies.map(({name,value})=>[name,value]),[["sid","a"]]);
 assert.deepEqual(state.origins,[{origin:site.origin,localStorage:[{name:"token",value:"kept"}]}]);
});

test("the first use as a page opens the application, where it was asked for",{timeout:60000},async t=>{
 const site=await product(t),state=await site.signIn("a");
 const looked=await site.open(state);
 assert.match(await text(looked),/Home \//u);
 assert.equal(await looked.page.evaluate(()=>window.seenToken),"kept");
 assert.equal(site.asked.filter(path=>path==="/").length,1);
 assert.equal((await looked.native(roster)).status,"OK","the Native API goes on beside the application");
 site.asked.length=0;
 const led=await site.open(state);
 assert.equal((await led.ui().navigate({surface:"page",path:"/cases"})).status,"OK");
 assert.match(await text(led),/Home \/cases/u);
 assert.ok(!site.asked.includes("/"),"the start page is not loaded on the way");
 const start=await site.open(state);
 assert.equal((await start.ui().navigate({surface:"page",path:"/"})).status,"OK");
 assert.match(await text(start),/Home \//u);
 const batched=await site.open(state);
 assert.equal((await batched.ui().batch({steps:[{op:"navigate",args:{surface:"page",path:"/alerts"}},{op:"observe",args:{view:"compact"}}]})).status,"OK");
 assert.match(await text(batched),/Home \/alerts/u);
 const refused=await site.open(state);
 assert.notEqual((await refused.ui().navigate({surface:"page",path:"//elsewhere"})).status,"OK");
 assert.match(await text(refused),/Home \//u,"a navigation that was refused leaves no empty document behind");
 const captured=await site.open(state);
 assert.equal((await captured.ui().capture({kind:"viewport"})).status,"OK");
 assert.equal(await captured.page.title(),"Product");
});

test("calls that come together open the application once, and none of them sees the empty document",{timeout:60000},async t=>{
 const site=await product(t),state=await site.signIn("a"),work=await site.open(state);
 const views=await Promise.all([1,2,3].map(()=>work.ui().observe({view:"compact"})));
 for(const view of views)assert.match(JSON.stringify(view),/Home \//u);
 assert.equal(site.asked.filter(path=>path==="/").length,1);
 // One that goes somewhere itself is not overtaken by one that only looks.
 const led=await site.open(state);
 const [gone,seen]=await Promise.all([led.ui().navigate({surface:"page",path:"/cases"}),led.ui().observe({view:"compact"})]);
 assert.equal(gone.status,"OK",JSON.stringify(gone));
 assert.match(JSON.stringify(seen),/Home \/cases/u);
 assert.equal(site.asked.filter(path=>path==="/").length,1);
});

test("without the product's word the application is looked at as before",{timeout:120000},async t=>{
 const site=await product(t),state=await site.signIn("a");
 site.people.delete("a");
 const ended=await site.open(state);
 assert.deepEqual(ended.outcomes,[{outcome:"FAILED",reason:"not_authenticated"}]);
 assert.deepEqual(ended.binding.listPages(),[]);
 assert.equal(await ended.page.title(),"Product","the person signs in on the application");
 // The person signs in there, as after any refused restore.
 site.people.set("a","fixture");
 await ended.page.goto(site.origin+"/login-a");
 assert.equal(await ended.binding.returnControl(),true);
 assert.equal((await ended.native(roster)).status,"OK");
 site.people.set("a","somebody-else");
 const other=await site.open(state);
 assert.deepEqual(other.outcomes,[{outcome:"RESTORED",page:"shown"}]);
 assert.notEqual((await other.native(roster)).status,"OK","another account gets no Native read");
});

test("a product that does not answer at all is no sign-in, and no word against one",{timeout:90000},async t=>{
 const site=await product(t),state=await site.signIn("a"),outcomes=[];
 site.silence();
 await assert.rejects(site.open(state,{onRestoreResult:result=>outcomes.push(result)}),"the empty document is never handed over for the application");
 assert.deepEqual(outcomes,[]);
});

test("a build that is not approved is not taken as proof",{timeout:60000},async t=>{
 const site=await product(t,{approved:false}),work=await site.open(await site.signIn("a"));
 assert.deepEqual(work.outcomes,[{outcome:"RESTORED",page:"shown"}]);
 assert.equal(typeof work.timed[0].watched,"number");
 assert.notEqual((await work.native(roster)).status,"OK");
});

test("a sign-in that ends or changes hands during the Work is refused, and not saved over another one",{timeout:60000},async t=>{
 const site=await product(t),state=await site.signIn("a"),ends=[];
 const work=await site.open(state,{onClosed:reason=>ends.push(reason)}),idle=await site.open(state),looked=await site.open(state);
 assert.equal((await work.native(roster)).status,"OK");
 site.people.set("a","somebody-else");
 assert.notEqual((await work.native(roster)).status,"OK");
 assert.deepEqual(ends,[],"another account is refused, and the browser is the person's to sign in again");
 site.people.delete("a");
 assert.deepEqual(await idle.binding.captureStateExplained(),{state:null,reason:"signed_out"});
 assert.notEqual((await looked.ui().observe({view:"compact"})).status,"OK","the application shows its sign-in form, and that is said");
 assert.equal((await work.native(roster)).status,"AUTH_REQUIRED");
 for(const end=Date.now()+5000;!ends.length&&Date.now()<end;)await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(ends,["UPSTREAM_SIGNED_OUT"],"a sign-in the product ended ends the browser, as its sign-in page would");
 const late=await site.open({...state,nativeExpiresAt:Date.now()-1});
 assert.deepEqual(late.outcomes,[{outcome:"FAILED",reason:"expired"}]);
 await late.page.waitForLoadState("domcontentloaded");
 assert.equal(await late.page.title(),"Product","the person signs in on the application");
});

test("two Works keep their own sign-in, tenant and page",{timeout:60000},async t=>{
 const site=await product(t),states=[await site.signIn("a"),await site.signIn("b")];
 const [one,two]=await Promise.all(states.map(state=>site.open(state)));
 const tenants=async work=>JSON.stringify((await work.native(roster)).data);
 assert.match(await tenants(one),/tenant-a/u);assert.match(await tenants(two),/tenant-b/u);
 assert.equal((await one.ui().navigate({surface:"page",path:"/cases"})).status,"OK");
 assert.equal(await two.page.evaluate(()=>document.title),"","the other Work opened nothing");
 site.people.delete("a");
 assert.equal((await one.native(roster)).status,"AUTH_REQUIRED");
 assert.match(await tenants(two),/tenant-b/u);
});

test("a person who looks on gets the application, and the AI's calls go on",{timeout:60000},async t=>{
 const site=await product(t),work=await site.open(await site.signIn("a"));
 site.slow(600);
 const running=work.native(roster);
 const release=work.binding.watched.hold();
 assert.equal((await running).status,"OK","a read that runs is not cut off");
 const results=[];
 for(let i=0;i<4;i++)results.push((await work.native(roster)).status);
 assert.ok(results.every(status=>["OK","BROWSER_BUSY"].includes(status)),String(results));
 for(const end=Date.now()+10000;await work.page.title().catch(()=>"")!=="Product"&&Date.now()<end;)await new Promise(resolve=>setTimeout(resolve,100));
 assert.equal(await work.page.title(),"Product");
 release();
});

test("a person who takes over gets the application",{timeout:60000},async t=>{
 const site=await product(t),state=await site.signIn("a");
 for(const keep of [false,true]){
  const work=await site.open(state);
  await work.binding.reauthenticate(back=>back(),()=>{},keep?{keep,page:work.page}:{});
  await work.page.waitForLoadState("domcontentloaded");
  assert.equal(await work.page.title(),"Product");
  assert.equal(await work.binding.returnControl(work.page),true);
  assert.equal((await work.native(roster)).status,"OK");
 }
});

test("what depends on a mark of the product's own document gets that document",{timeout:60000},async t=>{
 const site=await product(t),work=await site.open(await site.signIn("a"));
 await work.native({operation:"internal.config.receiver.inspect",parameters:{id:"r1",selected_tenant_id:"tenant-a"}});
 assert.equal(await work.page.title(),"Product");
});
