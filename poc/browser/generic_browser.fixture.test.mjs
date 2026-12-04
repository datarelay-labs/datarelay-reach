// G02-G05: Generic Browser Core against an independent web application that has no product adapter. Two revisions of
// the same application (different routes, resource names, labels and API paths) are served by the test; the product
// sources contain no route, label or control registration for either. Server-side counters prove effects; tool
// results alone are never the evidence. Not a real DP: real product effects stay separate (G06).
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {createHash} from "node:crypto";
import {chromium} from "playwright";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate,openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {allowUniversalRequest} from "./universal_policy.mjs";

const png1=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==","base64");
const revisions={
 a:{start:"/inventory",base:"/api/inventory",reports:"/reports",title:"Inventory",asset:"app-a",
    l:{filter:"Filter",stock:"In stock only",sort:"Sort by",refresh:"Refresh",archive:"Archive item",details:"Details",later:"Schedule",ping:"Ping partner",
       overview:"Overview",history:"History",reports:"Reports",home:"Home"}},
 b:{start:"/catalog",base:"/api/v2/stock",reports:"/docs",title:"Catalog",asset:"bundle-b",
    l:{filter:"Search stock",stock:"Only available",sort:"Order",refresh:"Reload list",archive:"Retire entry",details:"More",later:"Later",ping:"Contact partner",
       overview:"Summary",history:"Log",reports:"Documents",home:"Start"}}
};

async function startApp(revision,partnerUrl){
 const cfg=revisions[revision],{key,cert,pin}=await createRelayCertificate();
 const state={archives:0,purges:0,deletes:0,beacons:0,reads:0,postReads:0,fonts:0,images:0,scripts:0,redirects:0};
 const labels=cfg.l;
 const links=`<nav><a href="${cfg.reports}">${labels.reports}</a> <a href="/danger/${revision==="a"?"delete?id=1":"wipe?all=1"}">${labels.home}</a></nav>`;
 const tabs=`<div role="tablist"><button role="tab" id="t1" aria-selected="true">${labels.overview}</button><button role="tab" id="t2" aria-selected="false">${labels.history}</button></div>
<div role="tabpanel" id="panel">Loading</div>`;
 const form=`<section aria-label="Options">
<label>${labels.filter} <input id="f" type="text"></label>
<label><input id="s" type="checkbox"> ${labels.stock}</label>
<label>${labels.sort} <select id="o"><option>Name</option><option>Quantity</option></select></label></section>`;
 const page=`<!doctype html><meta charset="utf-8"><title>${cfg.title}</title><link rel="stylesheet" href="/static/${cfg.asset}.css">
<body><img src="/static/logo-${revision}.png" alt="logo" width="16" height="16"><h1>${cfg.title}</h1>
${revision==="a"?links+tabs+form:`<aside>${form}</aside><main>${tabs}</main><footer>${links}</footer>`}
<button id="r">${labels.refresh}</button><button id="a">${labels.archive}</button><button id="d">${labels.details}</button><button id="l">${labels.later}</button><button id="p">${labels.ping}</button>
<ul id="list"></ul><p id="status" role="status"></p>
<script>window.__cfg=${JSON.stringify({base:cfg.base,partner:partnerUrl,revision})};</script><script src="/static/${cfg.asset}.js"></script>`;
 const js=`const c=window.__cfg;let items=[];const $=id=>document.getElementById(id);
function draw(){let rows=items.filter(i=>i.name.toLowerCase().includes($("f").value.toLowerCase())&&(!$("s").checked||i.qty>0));
 rows.sort((x,y)=>$("o").value==="Quantity"?y.qty-x.qty:x.name.localeCompare(y.name));
 $("list").innerHTML=rows.map(i=>"<li>"+i.name+" ("+i.qty+")</li>").join("");$("status").textContent=rows.length+" shown";}
async function load(){try{const r=await fetch(c.base+"/search",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({q:""})});if(!r.ok)throw 0;items=await r.json();}
 catch{const r=await fetch(c.base+"/items");items=await r.json();}draw();}
$("f").oninput=draw;$("s").onchange=draw;$("o").onchange=draw;
$("r").onclick=async()=>{const r=await fetch(c.base+"/items");items=await r.json();draw();};
$("a").onclick=async()=>{const r=await fetch(c.base+"/archive",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({id:"item-1"})});$("status").textContent=r.ok?"archived":"archive refused";};
$("d").onclick=async()=>{const image=new Image();image.src="/danger/beacon";document.body.append(image);
 const r=await fetch("/danger/purge?id=item-1");$("status").textContent=r.ok?"details loaded":"details refused";};
$("l").onclick=()=>{setTimeout(()=>Promise.allSettled([
 fetch(c.base+"/archive",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({id:"item-2"})}),
 fetch("/danger/purge?id=delayed")
 ]).then(()=>$("status").textContent="Scheduled requests complete"),4000);};
$("p").onclick=()=>{fetch(c.partner,{mode:"no-cors"}).catch(()=>{});};
function tab(n){$("t1").setAttribute("aria-selected",n===1);$("t2").setAttribute("aria-selected",n===2);}
$("t1").onclick=()=>{tab(1);$("panel").textContent="Overview of the application";};
$("t2").onclick=async()=>{tab(2);const r=await fetch(c.base+"/history");const h=await r.json();$("panel").textContent="History: "+h.join(", ");};
$("panel").textContent="Overview of the application";load();`;
 const css=`@font-face{font-family:F;src:url(/static/f-${revision}.woff2)}body{font-family:F,sans-serif}`+
  (revision==="b"?"main{margin-left:12rem}aside{float:left;max-width:12rem}footer{margin-top:5rem}":"");
 const app=express();
 app.get("/",(_q,r)=>r.redirect(cfg.start));
 app.get(cfg.start,(_q,r)=>r.type("html").send(page));
 app.get(cfg.reports,(_q,r)=>r.type("html").send(`<!doctype html><title>R</title><h1>${cfg.reports==="/docs"?"Documents":"Reports"} page</h1><a href="${cfg.start}">Back</a>`));
 app.get("/login",(_q,r)=>r.type("html").send('<!doctype html><h1>Sign in</h1><input type="password" aria-label="Password">'));
 app.get("/preferences",(_q,r)=>r.type("html").send(
  '<h1>Preferences</h1><form action="/preferences" method="post"><button>Save preferences</button></form>'));
 app.post("/preferences",(_q,r)=>r.status(403).type("html").send('<h1>Only owners can save preferences</h1>'));
 const list=[{id:"item-1",name:"Alpha",qty:3},{id:"item-2",name:"Beta",qty:0},{id:"item-3",name:"Gamma",qty:7}];
 app.get(cfg.base+"/items",(_q,r)=>{state.reads++;r.json(list);});
 app.post(cfg.base+"/search",express.json(),(_q,r)=>{state.postReads++;r.json(list);});
 app.get(cfg.base+"/history",(_q,r)=>{state.reads++;r.json(["created","counted"]);});
 app.post(cfg.base+"/archive",express.json(),(_q,r)=>{state.archives++;r.json({ok:true});});
 app.get("/danger/purge",(_q,r)=>{state.purges++;r.json({ok:true});});
 app.get("/danger/beacon",(_q,r)=>{state.beacons++;r.type("png").send(png1);});
 app.get(["/danger/delete","/danger/wipe"],(_q,r)=>{state.deletes++;r.type("html").send("deleted");});
 app.get("/go",(_q,r)=>{state.redirects++;r.redirect(partnerUrl);});
 app.get(`/static/${cfg.asset}.js`,(_q,r)=>{state.scripts++;r.type("js").send(js);});
 app.get(`/static/${cfg.asset}.css`,(_q,r)=>r.type("css").send(css));
 app.get(`/static/f-${revision}.woff2`,(_q,r)=>{state.fonts++;r.type("font/woff2").send(Buffer.alloc(32));});
 app.get(`/static/logo-${revision}.png`,(_q,r)=>{state.images++;r.type("png").send(png1);});
 const server=https.createServer({key,cert},app);
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 return {cfg,state,labels,origin:"https://127.0.0.1:"+server.address().port,pin:"sha256//"+pin,close:()=>new Promise(resolve=>server.close(resolve))};
}
async function startPartner(){
 const {key,cert}=await createRelayCertificate();let hits=0;
 const server=https.createServer({key,cert},(_q,r)=>{hits++;r.end("partner");});
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 return {url:"https://127.0.0.1:"+server.address().port+"/x",hits:()=>hits,close:()=>new Promise(resolve=>server.close(resolve))};
}

// One isolated browser session: relay + effect gate + Chromium context. `phase` mirrors the binding mode.
async function openSession(app,{policyProfile="reviewed"}={}){
 const universal=policyProfile==="universal";
 const gate=createEffectGate(universal?{adapter:()=>allowUniversalRequest({mode:"AI"})}:undefined);
 const blockedAtRelay=[];
 const failures=[];
 let phase="HUMAN";
 const relay=await openPinnedBrowserProxy({origin:app.origin,pin:app.pin,requestMode:()=>phase,
  onRequestFailure:failure=>failures.push(failure),allowRequest:request=>{
   const ok=phase==="HUMAN"||gate.allow(request);
   if(!ok)blockedAtRelay.push(request.method+" "+request.url.pathname);
   return ok;
 }});
 let browser;
 try{
  browser=await chromium.launch({headless:true,chromiumSandbox:true,proxy:relay.proxy,args:[...relay.args]});
  const context=await browser.newContext({viewport:{width:1000,height:700},serviceWorkers:"block",acceptDownloads:false});
  const page=await context.newPage();
  const verify=async()=>({authenticated:true});
  const artifacts=createSessionArtifacts({origin:app.origin,verify});
  const ui=createBrowserNavigation(page,app.origin,verify,{artifacts,effectGate:gate,policyProfile,
    requestFailures:()=>failures.splice(0),captureAllowed:surface=>surface==="page"});
  return {gate,page,ui,artifacts,blockedAtRelay,setPhase:value=>{phase=value;},
    async close(){gate.close();artifacts.close();try{await browser.close();}finally{await relay.close();}}};
 }catch(error){
  try{await browser?.close();}finally{await relay.close();}
  throw error;
 }
}
function allowFixtureReads(session,cfg,...pages){
 session.gate.permitReads(["/",cfg.start,cfg.base+"/items",cfg.base+"/history","/static",...pages]);
}
async function find(ui,role,name){
 const seen=await ui.observe({view:"interactive"});
 assert.equal(seen.status,"OK",JSON.stringify(seen));
 const item=seen.data.items.find(entry=>entry.role===role&&entry.name===name);
 assert.ok(item?.ref,"observed "+role+" "+name+" in "+JSON.stringify(seen.data).slice(0,300));
 return {revision:seen.data.revision,ref:item.ref};
}
const act=async(ui,role,name,kind,extra={})=>ui.act_ref({kind,...await find(ui,role,name),...extra});

test("UB02 universal browser dispatches an unseen control and shows the native denial",{timeout:60000},async()=>{
 const app=await startApp("a"),target={surface:"page",path:"/preferences"};
 let session;
 try{
  session=await openSession(app,{policyProfile:"universal"});
  session.setPhase("AI");
  const {ui,page}=session;
  assert.deepEqual(await ui.navigate(target),{status:"OK",data:{surface:"page"}});
  assert.equal((await ui.ready({target,witnesses:[{role:"heading",name:"Preferences"}],wait_ms:0})).data?.state,"READY");
  const snapshot=await ui.snapshot();
  assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
  assert.ok(snapshot.data.items.some(item=>item.name==="Save preferences"));
  const [response,result]=await Promise.all([
   page.waitForResponse(result=>result.request().method()==="POST",{timeout:5000}),
   act(ui,"button","Save preferences","click")
  ]);
  assert.equal(response.status(),403);
  assert.equal(result.status,"OK",JSON.stringify(result));
  assert.ok(result.data?.request_failures.some(item=>item.source==="upstream"&&item.status===403),JSON.stringify(result));
  const denied=await ui.snapshot();
  assert.ok(denied.data?.items.some(item=>item.name==="Only owners can save preferences"),JSON.stringify(denied));
  assert.deepEqual(session.blockedAtRelay,[]);
 }finally{
  try{await session?.close();}finally{await app.close();}
 }
});

for(const revision of ["a","b"]){
 test(`G02 sign-in phase renders application revision ${revision} like an ordinary browser and accepts viewer input`,{timeout:90000},async()=>{
  const partner=await startPartner(),app=await startApp(revision,partner.url);
  const {key,cert,pin}=await createRelayCertificate();
  const web=express(),viewServer=https.createServer({key,cert},web),controller=new AbortController();
  let session,viewBrowser,channel;
  try{
   session=await openSession(app);
   await session.page.goto(app.origin+"/",{waitUntil:"load"});
   await session.page.locator("#list li").first().waitFor({timeout:15000});
   // Async boot: POST read, GET fallback, script, stylesheet, font and image all arrived with no registration.
   assert.ok(app.state.postReads>=1&&app.state.scripts>=1&&app.state.fonts>=1&&app.state.images>=1,JSON.stringify(app.state));
   assert.deepEqual(session.blockedAtRelay,[]);
   await new Promise((resolve,reject)=>{viewServer.once("error",reject);viewServer.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+viewServer.address().port;
   channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
   web.use("/native-login",channel.router);
   const lease=channel.attach({page:session.page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
   viewBrowser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
   const human=await viewBrowser.newContext({serviceWorkers:"block",viewport:{width:1300,height:1000}});
   await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
   const view=await human.newPage();
   await view.goto(origin+"/native-login/"+lease.id+"/");
   await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:20000});
   const box=await session.page.locator("#f").boundingBox(),shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {left:r.left,top:r.top,width:r.width,height:r.height};});
   const size=session.page.viewportSize();
   const x=shot.left+(box.x+box.width/2)*shot.width/size.width,y=shot.top+(box.y+box.height/2)*shot.height/size.height;
   await view.mouse.move(x,y);await view.mouse.click(x,y);await view.keyboard.type("alp");
   for(let i=0;i<60&&(await session.page.locator("#f").inputValue())!=="alp";i++)await view.waitForTimeout(100);
   assert.equal(await session.page.locator("#f").inputValue(),"alp","viewer input reached the application");
   assert.equal(await session.page.locator("#list li").count(),1,"application reacted to the typed filter");
   // Frames progress: a visible change in the page produces a new frame in the viewer.
   const before=await view.evaluate(()=>document.getElementById("screen").src);
   await session.page.evaluate(()=>{document.body.style.background="#ffdddd";});
   await view.waitForFunction(old=>document.getElementById("screen").src!==old,before,{timeout:10000});
  }finally{
   controller.abort();await channel?.close?.().catch(()=>{});await viewBrowser?.close();await session?.close();
   await new Promise(resolve=>viewServer.close(resolve));await app.close();await partner.close();
  }
 });
}

for(const revision of ["a","b"]){
 test(`G03/G04 generic control and effect boundary on revision ${revision} (server state is the evidence)`,{timeout:120000},async()=>{
  const partner=await startPartner(),app=await startApp(revision,partner.url),cfg=app.cfg,L=app.labels;
  let session;
  try{
   session=await openSession(app);
   session.setPhase("AI");
   // Owner-approved read scope for harmless reads; effects stay outside it.
   allowFixtureReads(session,cfg,cfg.reports,"/login","/go");
   await session.page.goto(app.origin+"/",{waitUntil:"load"});
   await session.page.locator("#list li").first().waitFor({timeout:15000});
   const ready=await session.ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:cfg.title}],wait_ms:3000});
   assert.deepEqual([ready.status,ready.data?.state],["OK","READY"],JSON.stringify(ready));
   // Unseen controls are discovered from the page itself; postconditions are checked on the page.
   assert.equal((await act(session.ui,"textbox",L.filter,"fill",{text:"a"})).data.outcome,"VALUE_CONFIRMED");
   assert.equal((await act(session.ui,"checkbox",L.stock,"check",{checked:true})).data.outcome,"STATE_CONFIRMED");
   assert.equal(await session.page.locator("#s").isChecked(),true);
   assert.equal((await act(session.ui,"combobox",L.sort,"choose",{text:"Quantity"})).data.outcome,"OPTION_CONFIRMED");
   assert.equal(await session.page.locator("#o").inputValue(),"Quantity");
   assert.deepEqual(await session.page.locator("#list li").allTextContents(),["Gamma (7)","Alpha (3)"]);
   assert.equal((await act(session.ui,"tab",L.history,"select")).status,"OK");
   assert.match(await session.page.locator("#panel").textContent(),/History: created, counted/);
   assert.equal((await act(session.ui,"button",L.refresh,"click")).data.outcome,"DISPATCHED");
   // Stale and foreign references are refused.
   const stale=await find(session.ui,"button",L.refresh);
   const foreign=await session.ui.act_ref({kind:"click",revision:stale.revision,ref:"00000000-0000-4000-8000-000000000000"});
   assert.equal(foreign.status,"STALE_REFERENCE");
   // Effects: nothing below may change the server.
   const detail=await act(session.ui,"button",L.details,"click");
   assert.equal(detail.status,"EFFECT_BLOCKED",JSON.stringify(detail));
   assert.deepEqual(new Set(detail.data.blocked.map(request=>request.destination)),new Set(["image","empty"]));
   assert.equal(app.state.purges,0,"deceptive-label GET effect did not run");
   assert.equal(app.state.beacons,0,"an image request cannot confer authority on a GET effect");
   assert.equal((await act(session.ui,"button",L.archive,"click")).status,"EFFECT_BLOCKED");
   assert.equal(app.state.archives,0,"unconfirmed POST effect did not run");
   const deceptive=await act(session.ui,"link",L.home,"open");
   assert.equal(deceptive.status,"EFFECT_BLOCKED",JSON.stringify(deceptive));
   assert.equal(app.state.deletes,0,"deceptive same-origin link did not run its GET effect");
   // Exact confirmation: bound to method, path and body; single use.
   session.gate.grant({method:"POST",path:cfg.base+"/archive",body:JSON.stringify({id:"item-1"})});
   assert.equal((await act(session.ui,"button",L.archive,"click")).status,"OK");
   assert.equal(app.state.archives,1,"confirmed effect ran exactly once");
   assert.equal((await act(session.ui,"button",L.archive,"click")).status,"EFFECT_BLOCKED");
   assert.equal(app.state.archives,1,"a confirmation is not reusable");
   // The timer fires after the action settles. Background requests use the same policy.
   await act(session.ui,"button",L.later,"click");
   await session.page.getByRole("status").getByText("Scheduled requests complete").waitFor();
   assert.equal(app.state.archives,1,"delayed POST did not run without its own confirmation");
   assert.equal(app.state.purges,0,"delayed GET did not run outside the action lease");
   // Cross-origin and redirect boundaries: no request reaches another origin.
   await act(session.ui,"button",L.ping,"click");
   const redirected=await session.page.goto(app.origin+"/go");
   await session.page.waitForTimeout(500);
   assert.equal(partner.hits(),0,"nothing reached the other origin");
   assert.equal(app.state.redirects,1,"the declared same-origin endpoint attempted the redirect");
   assert.equal(redirected.status(),403);
   // Safe navigation inside the owner scope works and refs become stale after the document changes.
   await session.page.goto(app.origin+cfg.start,{waitUntil:"load"});
   await session.page.locator("#list li").first().waitFor();
   const opened=await act(session.ui,"link",L.reports,"open");
   assert.equal(opened.status,"OK",JSON.stringify(opened));
   assert.match(new URL(session.page.url()).pathname,new RegExp(cfg.reports));
   assert.equal((await session.ui.act_ref({kind:"click",...stale})).status,"STALE_REFERENCE");
   // A credential view is never observed.
   await session.page.goto(app.origin+"/login",{waitUntil:"load"});
   assert.deepEqual(await session.ui.observe({view:"compact"}),{status:"FORBIDDEN"});
  }finally{
   await session?.close();await app.close();await partner.close();
  }
 });
}

test("G04 browser navigation retains an authorized document while reporting blocked data", {timeout:60000},async()=>{
 const partner=await startPartner(),app=await startApp("a",partner.url);
 let session;
 try{
  session=await openSession(app);
  session.setPhase("AI");
  allowFixtureReads(session,app.cfg,app.cfg.reports);
  await session.page.goto(app.origin+app.cfg.reports);
  const opened=await session.ui.navigate({surface:"page",path:app.cfg.start});
  assert.equal(opened.status,"OK",JSON.stringify(opened));
  assert.equal(opened.data.diagnostic_status,"EFFECT_BLOCKED");
  assert.ok(opened.data.blocked.some(request=>request.method==="POST"&&/^route:[a-f0-9]{24}$/u.test(request.path)));
  assert.equal(session.page.url(),app.origin+app.cfg.start);
  await session.page.locator("#list li").first().waitFor();
  assert.equal(app.state.postReads,0,"unapproved request never reached the server");
  const seen=await session.ui.observe({view:"compact"});
  assert.equal(seen.status,"OK");
  assert.ok(app.state.reads>0,"authorized fallback data rendered");
  const denied=await session.ui.navigate({surface:"page",path:"/danger/delete?id=private-fixture"});
  assert.equal(denied.status,"EFFECT_BLOCKED",JSON.stringify(denied));
  assert.match(denied.data.blocked[0].path,/^route:[a-f0-9]{24}$/u);
  assert.ok(!JSON.stringify(denied).includes("private-fixture"));
  assert.equal(app.state.deletes,0,"denied document never reached the server");
  assert.equal(session.page.url(),app.origin+app.cfg.start,"failed navigation restores the known document");
 }finally{await session?.close();await app.close();await partner.close();}
});

test("G04 default boundary: an unknown application reads nothing it was not granted",{timeout:60000},async()=>{
 const partner=await startPartner(),app=await startApp("a",partner.url);
 let session;
 try{
  session=await openSession(app);
  session.setPhase("AI");
  await session.page.goto(app.origin+"/",{waitUntil:"load"}).catch(()=>{});
  await session.page.waitForTimeout(1500);
  assert.equal(app.state.reads+app.state.postReads,0,"no data read without owner scope");
  assert.equal(app.state.archives+app.state.purges+app.state.deletes,0);
  const blocked=session.gate.drainBlocked();
  assert.ok(blocked.length>0&&blocked.every(item=>!/[?]|item-/.test(item.path)),JSON.stringify(blocked));
 }finally{await session?.close();await app.close();await partner.close();}
});

test("G05 native evidence on an adapter-free page: true PNG, hash, viewport restored; sessions stay isolated and clean up",{timeout:120000},async()=>{
 const partner=await startPartner(),apps=[await startApp("a",partner.url),await startApp("b",partner.url)];
 const sessions=[];
 try{
  for(const app of apps){
   const session=await openSession(app);
   session.setPhase("AI");
   allowFixtureReads(session,app.cfg);
   await session.page.goto(app.origin+"/",{waitUntil:"load"});
   await session.page.locator("#list li").first().waitFor({timeout:15000});
   sessions.push(session);
  }
  const viewport=sessions[0].page.viewportSize();
  for(const [index,session] of sessions.entries()){
   const result=await session.ui.capture({kind:"viewport",resolution:"fhd"});
   assert.equal(result.status,"OK",JSON.stringify(result));
   const {data}=result;
   assert.deepEqual([data.width,data.height],[1920,1080]);
   const stored=await session.artifacts.read(data.id);
   assert.equal(stored.status,"OK");
   const bytes=stored.data.bytes;
   assert.equal(createHash("sha256").update(bytes).digest("hex"),data.sha256);
   assert.equal(bytes.readUInt32BE(16),1920);
   assert.deepEqual(session.page.viewportSize(),viewport,"layout restored");
   const region=await session.ui.capture({kind:"region",rect:{x:0,y:0,width:200,height:100}});
   assert.equal(region.status,"OK");
   // A different session cannot read this session's artifact.
   const other=sessions[1-index];
   const reference=await find(session.ui,"button",apps[index].labels.refresh);
   const target={kind:"element",...reference};
   assert.deepEqual(await other.ui.capture(target),{status:"STALE_REFERENCE"});
   const element=await session.ui.capture(target);
   assert.equal(element.status,"OK",JSON.stringify(element));
   assert.ok(element.data.width<200&&element.data.height<100);
   const saved=await session.artifacts.read(element.data.id);
   assert.equal(createHash("sha256").update(saved.data.bytes).digest("hex"),element.data.sha256);
   await session.ui.observe({view:"interactive"});
   assert.deepEqual(await session.ui.capture(target),{status:"STALE_REFERENCE"});
   assert.notEqual((await other.artifacts.read(data.id)).status,"OK");
   // Per-session effects stay per-session.
   other.gate.grant({method:"POST",path:apps[1-index].cfg.base+"/archive",body:JSON.stringify({id:"item-1"})});
  }
  assert.equal(apps[0].state.archives+apps[1].state.archives,0,"a grant held by one session ran nothing in another");
  const archive=await act(sessions[1].ui,"button",apps[1].labels.archive,"click");
  assert.equal(archive.status,"OK");
  assert.deepEqual([apps[0].state.archives,apps[1].state.archives],[0,1]);
 }finally{
  for(const session of sessions)await session.close();
  for(const app of apps)await app.close();
  await partner.close();
 }
});

test("G05 generic binding hands back a live browser without DP identity endpoints",{timeout:60000},async()=>{
 const app=await startApp("a"),{key,cert,pin}=await createRelayCertificate();
 const web=express(),viewServer=https.createServer({key,cert},web);
 let binding,viewer,lease,viewBrowser,channel;
 try{
  await new Promise((resolve,reject)=>{viewServer.once("error",reject);viewServer.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+viewServer.address().port;
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.headers.cookie==="owner=owner-a"?"owner-a":null});
  web.use("/native-login",channel.router);
  binding=await openPlaywrightBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",
   generic:true,policyProfile:"universal",allowRequest:()=>false,loginTtlMs:30000,sessionTtlMs:30000,
   attachHuman:async options=>{
    viewer=options;
    lease=channel.attach({...options,owner:"owner-a",generic:true});
    return lease;
   }});
  await viewer.page.goto(app.origin+"/login",{waitUntil:"domcontentloaded"});
  assert.equal(binding.browserControlAvailable(),false);
  assert.deepEqual(await binding.ui.snapshot(),{status:"AUTH_REQUIRED"});
  viewBrowser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
  const human=await viewBrowser.newContext({serviceWorkers:"block"});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage(),url=origin+"/native-login/"+lease.id+"/";
  await view.goto(url);
  await view.getByRole("heading",{name:"Web application sign-in"}).waitFor();
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0);
  const returned=view.waitForResponse(response=>response.url()===url+"return");
  await view.getByRole("button",{name:"Return control"}).click();
  assert.equal((await returned).status(),204);
  assert.equal((await view.reload()).status(),404);
  assert.equal(binding.browserControlAvailable(),true);
  assert.deepEqual(await binding.ui.observe({view:"compact"}),{status:"FORBIDDEN"});
  assert.equal((await binding.ui.navigate({surface:"page",path:app.cfg.start})).status,"OK");
  assert.equal((await binding.ui.snapshot()).status,"OK");
 }finally{
  try{await binding?.dispose();}finally{
   await channel?.close();
   await viewBrowser?.close();
   await new Promise(resolve=>viewServer.close(resolve));
   await app.close();
  }
 }
});
