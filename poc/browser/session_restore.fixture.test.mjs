import assert from "node:assert/strict";
import {once} from "node:events";
import {createServer} from "node:https";
import {test} from "node:test";
import {chromium} from "playwright";
import {openBrowserBinding} from "./browser_binding.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {acceptCHFrameSwitch} from "./playwright_default_features.mjs";

async function fixture(t,{lateLoginForm=false,failing=false,user="wrong-user",keepOnMove=false,held=()=>0}={}){
 const {key,cert,pin}=await createRelayCertificate();
 const requests=[],identityRequests=[];
 const server=createServer({key,cert},(req,res)=>{
  const cookie=req.headers.cookie??"";
  if(req.url==="/")requests.push(cookie);
  const json=value=>res.writeHead(200,{"content-type":"application/json"}).end(JSON.stringify(value));
  if(req.url==="/auth/getcurrentuser"){
   identityRequests.push(cookie.includes("sid=fixture"));
   return json({authenticated:cookie.includes("sid=fixture"),name:user});
  }
  // A site that keeps a sign-in while the person moves the mouse: each answer gives the cookie a new end.
  if(req.url==="/sliding"||req.url==="/keep")res.setHeader("set-cookie","sid=fixture; Secure; HttpOnly; Path=/; Max-Age=20");
  if(req.url==="/keep")return json({});
  if(req.url==="/me")return res.writeHead(failing?502:200,{"content-type":"application/json"}).end("{}");
  if(req.url==="/login"){
   res.setHeader("set-cookie",["sid=fixture; Secure; Path=/","private=fixture; Secure; HttpOnly; Path=/"]);
  }
  res.writeHead(200,{"content-type":"text/html"}).end(req.url==="/login"?
   '<!doctype html><script>localStorage.setItem("token","fixture")</script><main>Signed in</main>':
   '<!doctype html><script>window.initialToken=localStorage.getItem("token")'+
   // Only for the test that moves the mouse: the browser sends a page a move of its own after its first layout.
   (keepOnMove?';addEventListener("mousemove",()=>fetch("/keep"),{once:true})':"")+
   (failing?';fetch("/me")':"")+
   (lateLoginForm?';setTimeout(()=>document.body.insertAdjacentHTML("beforeend","<input type=password aria-label=Password>"),1500)':"")+
   (held()?';setTimeout(()=>{for(const until=Date.now()+'+held()+';Date.now()<until;);},100)':"")+
   '</script><main>Fixture</main>');
 });
 t.after(async()=>{
  server.closeAllConnections();
  if(server.listening)await new Promise(resolve=>server.close(resolve));
 });
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 const origin="https://127.0.0.1:"+server.address().port;
 const open=async options=>{
  let page,revocations=0;
  const outcomes=[];
  const binding=await openBrowserBinding({origin,pin:"sha256//"+pin,generic:true,allowRequest:()=>true,
   loginTtlMs:20000,sessionTtlMs:20000,
   attachHuman:async attached=>{
    page=attached.page;
    return {revoke:async()=>{revocations++;return true;},close:async()=>{}};
   },
   onRestoreResult:result=>outcomes.push(result),...options});
  t.after(()=>binding.dispose());
  return {binding,page,outcomes,get revocations(){return revocations;}};
 };
 return {origin,pin,requests,identityRequests,open};
}

test("persistent binding captures and restores cookies and localStorage before generic automatic hand-back",{timeout:60000},async t=>{
 const {open,origin,pin,requests}=await fixture(t);
 const launch=chromium.launchPersistentContext.bind(chromium);
 const calls=t.mock.method(chromium,"launchPersistentContext",launch);
 const browserSettings={timezoneId:"Asia/Seoul",locale:"ko-KR"};
 const first=await open(browserSettings);
 assert.equal(first.binding.browserControlAvailable(),false);
 assert.equal(await first.binding.captureState(),null);
 assert.deepEqual(first.outcomes,[]);
 assert.equal(first.revocations,0);
 await first.page.goto(origin+"/login");
 assert.equal(await first.binding.returnControl(),true);
 const restoreState=await first.binding.captureState();
 assert.deepEqual(restoreState.cookies.map(({name,expires,httpOnly})=>({name,expires,httpOnly})).sort((a,b)=>a.name.localeCompare(b.name)),
  [{name:"private",expires:-1,httpOnly:true},{name:"sid",expires:-1,httpOnly:false}]);
 assert.deepEqual(restoreState.origins,[{origin,localStorage:[{name:"token",value:"fixture"}]}]);
 await first.binding.dispose();
 const restored=await open({restoreState,...browserSettings});
 assert.deepEqual(restored.outcomes,[{outcome:"RESTORED",page:"shown"}]);
 assert.equal(restored.revocations,1);
 assert.equal(restored.binding.browserControlAvailable(),true);
 assert.deepEqual(first.binding.browserSettings,{timezone_id:"Asia/Seoul",locale:"ko-KR"});
 assert.deepEqual(restored.binding.browserSettings,first.binding.browserSettings);
 assert.equal(await restored.page.evaluate(()=>window.initialToken),"fixture");
 assert.equal(await restored.page.evaluate(()=>localStorage.getItem("token")),"fixture");
 assert.equal(await restored.page.evaluate(()=>document.cookie.includes("private=")),false);
 assert.deepEqual(requests.at(-1).split("; ").sort(),["private=fixture","sid=fixture"]);

 // What the application removes after the restore stays removed, in the next document and in another tab.
 await restored.page.evaluate(()=>localStorage.removeItem("token"));
 await restored.page.reload();
 assert.equal(await restored.page.evaluate(()=>window.initialToken),null);
 const tab=await restored.page.context().newPage();
 await tab.goto(origin+"/");
 assert.equal(await tab.evaluate(()=>window.initialToken),null);
 await tab.close();

 const launches=calls.mock.calls.map(({arguments:[profile,options]})=>{
  assert.match(profile,/^\/dev\/shm\/isoc-playwright-/u);
  assert.match(options.proxy.server,/^http:\/\/127\.0\.0\.1:\d+$/u);
  assert.equal(/^[A-Za-z0-9_-]{43}$/u.test(options.proxy.password),true);
  assert.match(options.downloadsPath,/\/browser$/u);
  return {...options,proxy:{...options.proxy,server:"dynamic",password:"dynamic"},downloadsPath:"dynamic"};
 });
 assert.equal(launches.length,2);
 assert.deepEqual(launches[0],{headless:true,chromiumSandbox:true,
  proxy:{server:"dynamic",username:"isoc",password:"dynamic"},
  handleSIGINT:false,handleSIGTERM:false,handleSIGHUP:false,args:[
   "--proxy-bypass-list=<-loopback>","--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
   "--ignore-certificate-errors-spki-list="+pin,acceptCHFrameSwitch],
  serviceWorkers:"block",acceptDownloads:true,downloadsPath:"dynamic",timeout:15000,...browserSettings});
 assert.deepEqual(launches[1],launches[0]);
});

test("persistent binding discards cookies and localStorage from a foreign site",{timeout:30000},async t=>{
 const {open,requests}=await fixture(t);
 const restoreState={
  cookies:[{domain:"other.invalid",name:"foreign",value:"fixture",path:"/",expires:-1,httpOnly:false,secure:true,sameSite:"Lax"}],
  origins:[{origin:"https://other.invalid",localStorage:[{name:"token",value:"fixture"}]}]
 };
 const {page}=await open({restoreState});
 assert.equal(requests.at(-1),"");
 assert.equal((await page.context().cookies()).length,0);
 assert.equal(await page.evaluate(()=>localStorage.getItem("token")),null);
});

test("persistent DP binding reports failed identity proof and preserves the human viewer",{timeout:30000},async t=>{
 const {open,requests,identityRequests}=await fixture(t);
 const restoreState={
  cookies:[{domain:"127.0.0.1",name:"sid",value:"fixture",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"}],
  origins:[]
 };
 const opened=await open({generic:false,account:"approved-user",restoreState,native:{createSessionAuth:({page,account})=>{
  const identity=async()=>{
   const {authenticated,name}=await page.evaluate(async()=>await (await fetch("/auth/getcurrentuser")).json());
   return {authenticated,identity_match:name===account,current_user_read:true,binding:"a".repeat(64)};
  };
  return {humanIdentity:identity,identity};
 }}});
 assert.equal(requests.at(-1),"sid=fixture");
 assert.deepEqual(identityRequests,[true]);
 assert.deepEqual(opened.outcomes,[{outcome:"FAILED",reason:"identity_mismatch"}],"the failing proof step is named");
 assert.equal(opened.revocations,0);
 assert.equal(opened.page.isClosed(),false);
 assert.equal(await opened.binding.captureState(),null);
});

// A single-page application draws its sign-in form after the document has loaded. Restored browser state is not proof that
// the application still accepts it: a form that appears a moment later means the restore failed, and the page stays with the person.
test("a restore whose application shows its sign-in form shortly after load is a failed restore, not a signed-in session",{timeout:60000},async t=>{
 const {open,origin}=await fixture(t,{lateLoginForm:true});
 const first=await open();
 await first.page.goto(origin+"/login");
 assert.equal(await first.binding.returnControl(),true);
 const restoreState=await first.binding.captureState();
 await first.binding.dispose();
 const restored=await open({restoreState});
 assert.deepEqual(restored.outcomes,[{outcome:"FAILED",reason:"sign_in_form"}],"the sign-in form that appeared after load was noticed");
 assert.equal(restored.binding.browserControlAvailable(),false,"the AI is not given a page that is asking for a password");
});

test("a sign-in form that an application shows because its own server failed is no word against the saved sign-in",{timeout:60000},async t=>{
 const {open,origin}=await fixture(t,{lateLoginForm:true,failing:true});
 const first=await open();
 await first.page.goto(origin+"/login");
 assert.equal(await first.binding.returnControl(),true);
 const restoreState=await first.binding.captureState();
 await first.binding.dispose();
 const restored=await open({restoreState});
 assert.deepEqual(restored.outcomes,[{outcome:"FAILED",reason:"site_unavailable"}]);
 assert.equal(restored.binding.browserControlAvailable(),false,"and it is no word for it either");
});

// A large console computes for many seconds when it opens, longer still on a server that has much to do. It was taken for a sign-in form,
// the saved sign-in was thrown away and the person had to sign in again.
for(const [name,ms,outcome] of [["comes back when the page is free",11_000,{outcome:"RESTORED",page:"shown"}],["is not said to have shown a sign-in form when it stays busy",60_000,{outcome:"FAILED",reason:"not_settled"}]])
test("a restored application whose own code holds its page "+name,{timeout:120000},async t=>{
 let held=0;
 const {open,origin}=await fixture(t,{held:()=>held});
 const ttl={loginTtlMs:90000,sessionTtlMs:90000},first=await open(ttl);
 await first.page.goto(origin+"/login");
 assert.equal(await first.binding.returnControl(),true);
 const restoreState=await first.binding.captureState();
 await first.binding.dispose();
 held=ms;
 const began=Date.now(),restored=await open({restoreState,...ttl});
 assert.deepEqual(restored.outcomes,[outcome]);
 assert.equal(restored.binding.browserControlAvailable(),outcome.outcome==="RESTORED");
 assert.ok(Date.now()-began<50_000,"the Core waits for a minute: "+(Date.now()-began));
});

test("mouse movement in a restored browser keeps the sign-in past the end it was saved with",{timeout:90000},async t=>{
 const {open,origin}=await fixture(t,{keepOnMove:true});
 const settings={registeredSite:true,sessionTtlMs:null},ends=[];
 const first=await open(settings);
 await first.page.goto(origin+"/sliding");
 assert.equal(await first.binding.returnControl(),true);
 const restoreState=JSON.parse(JSON.stringify(await first.binding.captureState()));
 const savedEnd=restoreState.upstreamExpiresAt;
 assert.ok(savedEnd>Date.now());
 await first.binding.dispose();
 const restored=await open({...settings,restoreState,onClosed:reason=>ends.push(reason)});
 assert.deepEqual(restored.outcomes,[{outcome:"RESTORED",page:"shown"}]);
 const kept=restored.page.waitForResponse(origin+"/keep");
 await restored.page.mouse.move(40,40);
 await kept;
 const slid=await restored.binding.captureState();
 assert.ok(slid.upstreamExpiresAt>savedEnd,"the saved record carries the new end");
 await new Promise(resolve=>setTimeout(resolve,savedEnd-Date.now()+500));
 assert.deepEqual(ends,[]);
 assert.equal(restored.binding.browserControlAvailable(),true);
});

// A restored sign-in that the application still accepts has to reach the AI, not merely avoid a wrong answer. Only the refusals
// were covered here, so a hand-back step that refuses a good DP restore would have gone unnoticed.
test("a restored DP sign-in whose proof and hand-back both pass is handed to the AI",{timeout:30000},async t=>{
 const {open,requests}=await fixture(t,{user:"approved-user"});
 // A saved sign-in always carries the native expiry, so both expiry gates are the ones a real restore passes through.
 const restoreState={
  cookies:[{domain:"127.0.0.1",name:"sid",value:"fixture",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"}],
  origins:[],nativeExpiresAt:Date.now()+60000
 };
 const opened=await open({generic:false,account:"approved-user",restoreState,native:{createSessionAuth:({page,account})=>{
  const identity=async()=>{
   const {authenticated,name}=await page.evaluate(async()=>await (await fetch("/auth/getcurrentuser")).json());
   return {authenticated,identity_match:name===account,current_user_read:true,binding:"a".repeat(64)};
  };
  // A session the AI accepts is logged out when it is disposed, which the refusal cases never reach.
  return {humanIdentity:identity,identity,logout:async()=>({})};
 }}});
 assert.equal(requests.at(-1),"sid=fixture");
 assert.deepEqual(opened.outcomes,[{outcome:"RESTORED"}],"a good restore names no refusing step");
 assert.equal(opened.revocations,1,"the human viewer is revoked once when control returns");
 // Only an AI-held session answers captureState, so a saved state that still carries the restored cookie is the proof that
 // control reached the AI with the sign-in intact.
 const saved=await opened.binding.captureState();
 assert.deepEqual(saved?.cookies.map(({name,value})=>({name,value})),[{name:"sid",value:"fixture"}]);
});

// D2 What a restore cannot bring back. The saved state carries cookies and localStorage; sessionStorage and IndexedDB are not part of
// it. Whether a site keeps anything there is measured on the live browser as counts, never a name or a value, so that the cause of a
// failed restore is read from data and not assumed.
test("D2 the browser reports how much sessionStorage and IndexedDB it holds, as counts only, and the saved state carries neither",{timeout:60000},async t=>{
 const {open,origin}=await fixture(t);
 const first=await open();
 await first.page.goto(origin+"/login");
 assert.equal(await first.binding.returnControl(),true);
 assert.deepEqual(await first.binding.storageUsage(),{session_storage_keys:0,indexeddb_databases:0,indexeddb_records:0});
 await first.page.evaluate(async()=>{
  sessionStorage.setItem("tab-secret-name","tab-secret-value");
  await new Promise((resolve,reject)=>{
   const request=indexedDB.open("app-db-name",1);
   request.onupgradeneeded=()=>request.result.createObjectStore("store-name");
   request.onsuccess=()=>{
    const tx=request.result.transaction("store-name","readwrite");
    tx.objectStore("store-name").put("record-value","record-key");
    tx.oncomplete=()=>{request.result.close();resolve();};
    tx.onerror=()=>reject(tx.error);
   };
   request.onerror=()=>reject(request.error);
  });
 });
 const usage=await first.binding.storageUsage();
 assert.deepEqual(usage,{session_storage_keys:1,indexeddb_databases:1,indexeddb_records:1});
 const text=JSON.stringify(usage)+JSON.stringify(await first.binding.captureState());
 for(const forbidden of ["tab-secret","app-db-name","store-name","record-value","record-key"])assert.equal(text.includes(forbidden),false,forbidden);
});

// Many applications ask who the person is first and for the password on the next step. The first step has no credential field, so a
// session the application had ended looked signed in: it was reported as restored, and the sign-in page was saved as the sign-in.
async function twoStepSite(t){
 const {key,cert,pin}=await createRelayCertificate();
 const site={accepted:true,drawsAfter:2000};
 const step='<main><img alt=""><form onsubmit="return false"><label>Email <input name="username" type="text"></label><button>Next</button></form><small>Powered by Fixture</small></main>';
 const app='<nav><a href="/">Home</a><a href="/cases">Cases</a><a href="/hunt">Hunt</a><a href="/invite">Invite</a><button>Menu</button></nav><main>Signed in</main>';
 const pages={"/":app,"/cases":app,"/hunt":app,
  "/invite":app+'<form><label>Email <input name="email" type="email"></label><button>Send</button></form>'};
 const server=createServer({key,cert},(req,res)=>{
  const html=body=>res.writeHead(200,{"content-type":"text/html"}).end("<!doctype html><meta charset=utf-8><body>"+body);
  if(req.url==="/start"){res.setHeader("set-cookie","sid=fixture; Secure; HttpOnly; Path=/; Max-Age=3600");return html(app);}
  if(req.url==="/signin")return html("<script>setTimeout(()=>{document.body.innerHTML="+JSON.stringify(step)+"},"+site.drawsAfter+")</script>");
  // The application starts, asks whether it is still signed in, and only then goes to its sign-in: nothing is drawn meanwhile.
  if(!site.accepted||!(req.headers.cookie??"").includes("sid="))return html('<script>setTimeout(()=>location.replace("/signin"),2000)</script>');
  return html(pages[req.url]??app);
 });
 t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 const origin="https://127.0.0.1:"+server.address().port;
 const open=async options=>{
  let page;const outcomes=[],ends=[];
  const binding=await openBrowserBinding({origin,pin:"sha256//"+pin,generic:true,registeredSite:true,allowRequest:()=>true,
   loginTtlMs:60000,sessionTtlMs:null,onClosed:reason=>ends.push(reason),
   attachHuman:async attached=>{page=attached.page;return {revoke:async()=>true,close:async()=>{}};},
   onRestoreResult:result=>outcomes.push(result),...options});
  t.after(()=>binding.dispose());
  return {binding,page,outcomes,ends};
 };
 const signedIn=async()=>{
  const first=await open();
  await first.page.goto(origin+"/start");
  assert.equal(await first.binding.returnControl(),true);
  return first;
 };
 return {site,origin,open,signedIn};
}

test("a restore whose application asks who the person is, without a password field, is a failed restore",{timeout:90000},async t=>{
 const {site,open,signedIn}=await twoStepSite(t);
 const first=await signedIn(),restoreState=await first.binding.captureState();
 await first.binding.dispose();
 const good=await open({restoreState});
 assert.deepEqual(good.outcomes,[{outcome:"RESTORED",page:"shown"}],"a sign-in the application accepts is still restored");
 await good.binding.dispose();
 site.accepted=false;
 const ended=await open({restoreState});
 assert.deepEqual(ended.outcomes,[{outcome:"FAILED",reason:"sign_in_form"}]);
 assert.equal(ended.binding.browserControlAvailable(),false);
});

test("a sign-in page that asks for a name first is answered as a sign-in and is not saved as one",{timeout:90000},async t=>{
 const {site,origin,signedIn}=await twoStepSite(t);
 const {binding,page}=await signedIn();
 assert.equal((await binding.ui.observe({view:"interactive"})).status,"OK");
 await page.goto(origin+"/invite");
 assert.equal((await binding.ui.observe({view:"interactive"})).status,"OK","an application page with an email field is no sign-in");
 assert.ok((await binding.captureStateExplained()).state);
 site.accepted=false;
 // The application ends the sign-in while a call is running, so nothing closes the browser.
 const moved=await binding.ui.navigate({path:"/signin"});
 assert.notEqual(moved.status,"BROWSER_UNAVAILABLE",JSON.stringify(moved));
 await page.waitForSelector("input[name=username]");
 assert.deepEqual(await binding.captureStateExplained(),{state:null,reason:"signed_out"});
 const answer=await binding.ui.observe({view:"interactive"});
 assert.equal(answer.status,"AUTH_REQUIRED",JSON.stringify(answer).slice(0,300));
 assert.equal(answer.native_sign_in,true);
});

test("an unused browser whose application goes back to such a sign-in ends as signed out",{timeout:90000},async t=>{
 const {site,origin,signedIn}=await twoStepSite(t);
 const {page,ends}=await signedIn();
 site.accepted=false;
 // Later than a form is waited for on a page that shows something.
 site.drawsAfter=4000;
 await page.goto(origin+"/signin").catch(()=>{});
 for(let left=80;left&&!ends.length;left--)await new Promise(resolve=>setTimeout(resolve,250));
 assert.deepEqual(ends,["UPSTREAM_SIGNED_OUT"]);
});

test("a partial capture reports what was cut and restores only what fit",{timeout:60000},async t=>{
 const {open,origin}=await fixture(t),first=await open();
 await first.page.goto(origin+"/login");
 await first.page.evaluate(()=>{for(let i=0;i<500;i++)localStorage.setItem("item"+i,"x");});
 assert.equal(await first.binding.returnControl(),true);
 const saved=await first.binding.captureStateExplained();
 assert.equal(saved.partial,"limit_exceeded");
 assert.deepEqual(saved.dropped,{cookies:0,items:1});
 await first.binding.dispose();
 const restored=await open({restoreState:JSON.parse(JSON.stringify(saved.state))});
 assert.equal(await restored.page.evaluate(()=>localStorage.length),500);
});
