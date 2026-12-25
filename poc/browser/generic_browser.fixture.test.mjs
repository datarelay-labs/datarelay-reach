import {assertDenseParity} from "./dense_projection_test_support.mjs";
import {errorContract} from "../mcp/error_contract.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
// G02-G05: Generic Browser Core against an independent web application that has no product adapter. Two revisions of
// the same application (different routes, resource names, labels and API paths) are served by the test; the product
// sources contain no route, label or control registration for either. Server-side counters prove effects; tool
// results alone are never the evidence. Not a real DP: real product effects stay separate (G06).
import {test} from "node:test";
import {mkdtemp,readdir,rm} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {createSiteRegistry} from "../mcp/site_registry.mjs";
import {openSessionPersistence} from "../mcp/browser_mcp_server.mjs";
import assert from "node:assert/strict";
import https from "node:https";
import express from "../mcp/node_modules/express/index.js";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {createHash,randomUUID} from "node:crypto";
import {chromium} from "playwright";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createPlaywrightController} from "../cert-verify/playwright_controller.mjs";
import {createRelayCertificate,openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserDiagnosticsFor} from "./playwright_semantics.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {fixtureBrowserCa} from "./fixture_browser_ca.mjs";
import {startApp,startFixtureIdp} from "./generic_fixture_app.mjs";
import {existsSync,readdirSync,readFileSync} from "node:fs";
import {createReadMcpServer} from "../mcp/native_read_batch.mjs";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";

// Other test files run in parallel processes and create profile directories in the same tmpfs.
// Pick the new profile whose owner marker names this process, never another test's directory.
function ownProfile(before){
  return readdirSync("/dev/shm").find(name=>{
    if(!name.startsWith("isoc-playwright-")||before.has(name))return false;
    try{return readFileSync("/dev/shm/"+name+"/.isoc-owner","utf8").startsWith(process.pid+" ");}catch{return false;}
  });
}
import {InMemoryTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js";

const openBinding=async options=>(await import("./playwright_binding.mjs")).openPlaywrightBinding(options);

async function startPartner(host="127.0.0.1",credentials=null,port=0,respond=(_req,res)=>res.end("partner")){
 const {key,cert}=credentials??await createRelayCertificate();let hits=0;
 const server=https.createServer({key,cert},(req,res)=>{hits++;respond(req,res);});
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,host,resolve);});
 return {url:"https://"+host+":"+server.address().port+"/x",hits:()=>hits,close:()=>new Promise(resolve=>server.close(resolve))};
}

// One isolated browser session: relay + effect gate + Chromium context. `phase` mirrors the binding mode.
async function openSession(app,options={}){
 // The Universal Browser relays every request of the bound destination: its request gate admits all of them.
 const gate=createEffectGate({adapter:()=>true});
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
  const ui=createBrowserNavigation(page,app.origin,verify,{artifacts,effectGate:gate,
    requestFailures:()=>failures.splice(0),captureAllowed:surface=>surface==="page",...options});
  return {gate,page,ui,artifacts,blockedAtRelay,setPhase:value=>{phase=value;},
    async close(){gate.close();artifacts.close();try{await browser.close();}finally{await relay.close();}}};
 }catch(error){
  try{await browser?.close();}finally{await relay.close();}
  throw error;
 }
}
async function find(ui,role,name){
 const seen=await ui.observe({view:"interactive"});
 assert.equal(seen.status,"OK",JSON.stringify(seen));
 const item=seen.data.items.find(entry=>entry.role===role&&entry.name===name);
 assert.ok(item?.ref,"observed "+role+" "+name+" in "+JSON.stringify(seen.data).slice(0,300));
 return {revision:seen.data.revision,ref:item.ref};
}
const act=async(ui,role,name,kind,extra={})=>ui.act_ref({kind,...await find(ui,role,name),...extra});

test("CS-A1 a table that is empty at first and populated later is reported as it is, then as ready",{timeout:60000},async()=>{
 const app=await startApp("a");
 let session;
 try{
  session=await openSession(app,{publicContext:true});
  const {ui}=session;
  assert.equal((await ui.navigate({surface:"page",url:app.origin+"/late-table"})).status,"OK");
  const early=await ui.observe({view:"rows"});
  assert.equal(early.status,"OK",JSON.stringify(early));
  assert.deepEqual(early.data.rows,[],"no rows are invented before the page has them");
  const ready=await ui.ready({target:{surface:"page"},witnesses:[{role:"cell",name:"Alert-2"}],wait_ms:5000});
  assert.equal(ready.data?.state,"READY",JSON.stringify(ready));
  assert.deepEqual(ready.data.busy_regions,[]);
  const late=await ui.observe({view:"rows"});
  assert.equal(late.status,"OK");
  assert.deepEqual(late.data.rows.map(row=>row.cells),[["Alert-1"],["Alert-2"]]);
  assert.equal(late.data.complete,true);
 }finally{await session?.close();await app.close();}
});

test("D6 Chromium captures record the page url and title they show",{timeout:60000},async()=>{
 const app=await startApp("a");
 let session;
 try{
  session=await openSession(app,{publicContext:true});
  const {ui,artifacts}=session;
  assert.equal((await ui.navigate({surface:"page",url:app.origin+"/source-facts?id=7#top"})).status,"OK");
  const shot=await ui.capture({kind:"viewport"});
  assert.equal(shot.status,"OK",JSON.stringify(shot));
  assert.deepEqual([shot.data.source_url,shot.data.source_url_redacted,shot.data.source_title],
   [app.origin+"/source-facts",true,"Source facts"]);
  const listed=(await artifacts.list()).data.artifacts.find(item=>item.id===shot.data.id);
  assert.deepEqual([listed.source_url,listed.source_url_redacted,listed.source_title],
   [app.origin+"/source-facts",true,"Source facts"]);
 }finally{await session?.close();await app.close();}
 const registered=await startApp("a");
 try{
  await withUniversalBinding(registered,async({ui},viewer)=>{
   assert.equal(await viewer.returnControl(),true);
   assert.equal((await ui.navigate({surface:"page",path:"/source-facts?id=7"})).status,"OK");
   // `surface` is optional, alone and in a batch; an address of another site is refused by name.
   assert.equal((await ui.navigate({path:"/source-facts?id=7"})).status,"OK");
   assert.equal((await ui.navigate({url:registered.origin+"/source-facts?id=7"})).status,"OK");
   assert.equal((await ui.batch({steps:[{op:"navigate",args:{path:"/source-facts?id=7"}}]})).status,"OK");
   assert.deepEqual(await ui.navigate({url:"https://elsewhere.example/"}),{status:"INVALID_INPUT",data:{field:"url",reason:"not_on_this_site"}});
   for(const input of [{},{path:"/a",url:registered.origin},{surface:"frame",path:"/a"},{path:"//elsewhere.example"}])
    assert.equal((await ui.navigate(input)).status,"INVALID_INPUT");
   const shot=await ui.capture({kind:"viewport"});
   assert.equal(shot.status,"OK",JSON.stringify(shot));
   assert.deepEqual([shot.data.source_url,shot.data.source_title],[registered.origin+"/source-facts?id=7","Source facts"]);
   assert.equal(Object.hasOwn(shot.data,"source_url_redacted"),false);
  });
 }finally{await registered.close();}
});

test("D2 Chromium outcome facts distinguish documents, redirects, and same-document actions",{timeout:60000},async()=>{
 const app=await startApp("a");
 let session;
 try{
  session=await openSession(app,{publicContext:true});
  const {ui}=session;
  const navigate=path=>ui.navigate({surface:"page",url:app.origin+path});
  const check=(facts,{document=false,route=false,status=null,path="/outcome-facts",redacted}={})=>{
   assert.equal(facts.document_changed,document);
   assert.equal(facts.route_changed,route);
   assert.equal(facts.dom_changed,false);
   assert.equal(facts.http_status,status);
   assert.equal(facts.url_after,app.origin+path);
   assert.equal(facts.url_redacted,redacted);
  };

  await navigate("/outcome-facts");
  check((await act(ui,"button","No-op","click")).data.outcome_facts);
  check((await act(ui,"button","SPA route","click")).data.outcome_facts,
   {route:true,path:"/outcome-spa",redacted:true});
  for(const [label,status,redacted] of [["Redirect",200,true],["New document",200],["HTTP 418",418],["HTTP 403",403],["HTTP 502",502]]){
   await navigate("/outcome-facts");
   check((await act(ui,"link",label,"click")).data.outcome_facts,
    {document:true,route:true,status,path:"/outcome-document/"+status,redacted});
  }
  const login=await navigate("/outcome-login");
  assert.deepEqual(login.data,{http_status:200,url_after:app.origin+"/login",url_redacted:true});
 }finally{
  try{await session?.close();}finally{await app.close();}
 }
});

test("UB09 generic production binding observes, acts and captures without adapter modules",{timeout:60000},async()=>{
 const {registerHooks}=await import("node:module");
 const {adapterFile,withoutAdapter}=await import("./adapter_boundary_fixture.mjs");
 const hook=registerHooks(withoutAdapter(adapterFile));
 let app,binding;
 try{
  const {openPlaywrightBinding:openBinding}=await import("./playwright_binding.mjs");
  app=await startApp("a");
  binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",
   generic:true,loginTtlMs:30000,sessionTtlMs:30000,
   attachHuman:async({page})=>{
    await page.waitForLoadState("domcontentloaded");
    return {revoke:async()=>true,close:async()=>{}};
   }});
  assert.equal(await binding.returnControl(),true);
  const {ui}=binding;
  assert.equal((await ui.navigate({surface:"page",path:"/preferences"})).status,"OK");
  assert.equal((await act(ui,"button","Save preferences","click")).status,"OK");
  assert.ok((await ui.snapshot()).data.items.some(item=>item.name==="Only owners can save preferences"));
  assert.equal((await ui.capture({kind:"viewport"})).status,"OK");
 }finally{
  try{try{await binding?.dispose();}finally{await app?.close();}}finally{hook.deregister();}
 }
});

test("UB02 universal browser dispatches an unseen control and shows the native denial",{timeout:60000},async()=>{
 const app=await startApp("a"),target={surface:"page",path:"/preferences"};
 try{
  await withUniversalBinding(app,async({ui},viewer)=>{
   assert.equal(await viewer.returnControl(),true);
   const opened=await ui.navigate(target);
   assert.equal(opened.status,"OK");
   assert.equal(opened.data.surface,"page");
   assert.equal(opened.data.outcome_facts.document_changed,true);
   assert.equal((await ui.ready({target,witnesses:[{role:"heading",name:"Preferences"}],wait_ms:5000})).data?.state,"READY");
   const snapshot=await ui.snapshot();
   assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
   assert.ok(snapshot.data.items.some(item=>item.name==="Save preferences"));
   const [response,result]=await Promise.all([
    viewer.page.waitForResponse(result=>result.request().method()==="POST",{timeout:5000}),
    act(ui,"button","Save preferences","click")
   ]);
   assert.equal(response.status(),403);
   assert.equal(result.status,"OK",JSON.stringify(result));
   assert.ok(result.data?.request_failures.some(item=>item.source==="upstream"&&item.status===403),JSON.stringify(result));
   const denied=await ui.snapshot();
   assert.ok(denied.data?.items.some(item=>item.name==="Only owners can save preferences"),JSON.stringify(denied));
  });
 }finally{await app.close();}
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
   await waitForSettledViewer(view,session.page);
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
   // The Universal Browser is a pass-through: whatever the page asks of its own origin reaches the application, and the
   // server state, not the label of the control, is the evidence of what happened.
   const detail=await act(session.ui,"button",L.details,"click");
   assert.equal(detail.status,"OK",JSON.stringify(detail));
   await session.page.waitForTimeout(500);
   assert.ok(app.state.purges>0&&app.state.beacons>0,"the page's own GET and image requests reached the application");
   assert.equal((await act(session.ui,"button",L.archive,"click")).status,"OK");
   await session.page.waitForTimeout(300);
   assert.equal(app.state.archives,1,"the page's POST reached the application exactly once");
   assert.equal((await act(session.ui,"button",L.archive,"click")).status,"OK");
   await session.page.waitForTimeout(300);
   assert.equal(app.state.archives,2,"a second click is a second request");
   const deceptive=await act(session.ui,"link",L.home,"open");
   assert.equal(deceptive.status,"OK",JSON.stringify(deceptive));
   assert.ok(app.state.deletes>0,"a same-origin link opens the document it points to");
   assert.equal(session.blockedAtRelay.length,0,"the relay blocks nothing inside the bound destination");
   await session.page.goto(app.origin+cfg.start,{waitUntil:"load"});
   await session.page.locator("#list li").first().waitFor();
   // The timer fires after the action settles; background requests are ordinary requests of the page.
   const purgesBefore=app.state.purges;
   await act(session.ui,"button",L.later,"click");
   await session.page.getByRole("status").getByText("Scheduled requests complete").waitFor();
   assert.ok(app.state.purges>purgesBefore&&app.state.archives>2,"delayed requests of the page ran");
   // Cross-origin and redirect boundaries: no request reaches another origin.
   await act(session.ui,"button",L.ping,"click");
   await session.page.goto(app.origin+"/go").catch(()=>{});
   await session.page.waitForTimeout(500);
   assert.equal(partner.hits(),0,"nothing reached the other origin");
   assert.equal(app.state.redirects,1,"the declared same-origin endpoint attempted the redirect");
   // Navigation inside the destination works and refs become stale after the document changes.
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

test("G04 browser navigation reaches the application's documents and data without a Browser-side scope",{timeout:60000},async()=>{
 const partner=await startPartner(),app=await startApp("a",partner.url);
 let session;
 try{
  session=await openSession(app);
  session.setPhase("AI");
  await session.page.goto(app.origin+app.cfg.reports);
  const opened=await session.ui.navigate({surface:"page",path:app.cfg.start});
  assert.equal(opened.status,"OK",JSON.stringify(opened));
  assert.equal(opened.data.blocked,undefined);
  assert.equal(session.page.url(),app.origin+app.cfg.start);
  await session.page.locator("#list li").first().waitFor();
  assert.ok(app.state.postReads>0,"the page's own data request reached the server");
  const seen=await session.ui.observe({view:"compact"});
  assert.equal(seen.status,"OK");
  assert.ok(app.state.reads+app.state.postReads>0,"data rendered");
  const target=await session.ui.navigate({surface:"page",path:"/danger/delete?id=private-fixture"});
  assert.equal(target.status,"OK",JSON.stringify(target));
  // Converted from the effect-boundary profile: the Universal Browser reports the URL exactly as the page has it.
  assert.equal(session.page.url(),app.origin+"/danger/delete?id=private-fixture");
  assert.equal(target.data.url_after??session.page.url(),session.page.url());
  assert.ok(app.state.deletes>0,"the document the person asked for was opened");
 }finally{await session?.close();await app.close();await partner.close();}
});

test("G04 default boundary: an application is reached without a Browser-side grant and nothing leaves its destination",{timeout:60000},async()=>{
 const partner=await startPartner(),app=await startApp("a",partner.url);
 let session;
 try{
  session=await openSession(app);
  session.setPhase("AI");
  await session.page.goto(app.origin+"/",{waitUntil:"load"}).catch(()=>{});
  await session.page.waitForTimeout(1500);
  assert.ok(app.state.reads+app.state.postReads>0,"the page's reads are not withheld");
  assert.equal(session.gate.drainBlocked().length,0);
  assert.equal(partner.hits(),0,"nothing reached another origin");
 }finally{await session?.close();await app.close();await partner.close();}
});

test("G05 native evidence on an adapter-free page: true PNG, hash, viewport restored; sessions stay isolated and clean up",{timeout:120000},async()=>{
 const partner=await startPartner(),apps=[await startApp("a",partner.url),await startApp("b",partner.url)];
 const sessions=[];
 try{
  for(const app of apps){
   const session=await openSession(app);
   session.setPhase("AI");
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
   const foreign=await other.ui.capture(target);
   assert.equal(foreign.status,"STALE_REFERENCE");
   assert.ok(["superseded","document_changed","not_observed"].includes(foreign.data?.reason),JSON.stringify(foreign));
   const element=await session.ui.capture(target);
   assert.equal(element.status,"OK",JSON.stringify(element));
   assert.ok(element.data.width<200&&element.data.height<100);
   const saved=await session.artifacts.read(element.data.id);
   assert.equal(createHash("sha256").update(saved.data.bytes).digest("hex"),element.data.sha256);
   await session.ui.observe({view:"interactive"});
   assert.deepEqual(await session.ui.capture(target),{status:"STALE_REFERENCE",data:{reason:"superseded"}});
   assert.notEqual((await other.artifacts.read(data.id)).status,"OK");
  }
  assert.equal(apps[0].state.archives+apps[1].state.archives,0,"capturing in one session ran nothing in another");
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
  binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",
   generic:true,allowRequest:()=>false,loginTtlMs:30000,sessionTtlMs:30000,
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
  await view.getByRole("heading",{name:"DataRelay Reach · Browser sign-in"}).waitFor();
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

async function withUniversalBinding(app,callback,{sessionTtlMs=30000,onDiagnostic,resolveDestination,inspectViewer,nativeCertificateException,registeredSite=false}={}){
 let binding,viewer;
 try{
  binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:resolveDestination?undefined:new URL(app.origin).hostname,
   generic:true,registeredSite,allowRequest:()=>false,loginTtlMs:30000,sessionTtlMs,onDiagnostic,resolveDestination,nativeCertificateException,
   attachHuman:async input=>{
    viewer=input;
    inspectViewer?.();
    await input.page.waitForLoadState("domcontentloaded");
    return {revoke:async()=>true,close:async()=>{}};
   }});
  await callback(binding,viewer);
 }finally{await binding?.dispose();}
}

test("UB01 top-document controls work beside ordinary and credential frames",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({ui},viewer)=>{
   await viewer.page.goto(app.origin+"/plain-frame");
   assert.equal(await viewer.returnControl(),true);
   const target={surface:"page"};
   const witness={role:"button",name:"Refresh report"};
   assert.equal((await ui.ready({target,witnesses:[witness],wait_ms:5000})).data?.state,"READY");
   assert.equal((await act(ui,witness.role,witness.name,"click")).status,"OK");
   assert.ok((await ui.snapshot()).data?.items.some(item=>item.name==="Report refreshed"));
   const captured=await ui.capture({kind:"viewport"});
   assert.equal(captured.status,"OK");
   const native=await viewer.page.screenshot({type:"png",scale:"device",animations:"disabled"});
   assert.equal(Object.hasOwn(captured.data,"masked")||Object.hasOwn(captured.data,"masked_regions"),false);
   const preview=await ui.preview({});
   assert.equal(preview.status,"OK");
   assert.equal(Object.hasOwn(preview.data,"masked")||Object.hasOwn(preview.data,"masked_regions"),false);
   assert.equal(captured.data.sha256,createHash("sha256").update(native).digest("hex"),
     "the generic viewport preserves the ordinary frame");
   assert.equal((await ui.navigate({surface:"page",path:"/credential-frame"})).status,"OK");
   await viewer.page.frameLocator("iframe").locator("input[type=password]").waitFor();
   const observed=await ui.observe({view:"compact"});
   assert.equal(observed.status,"OK");
   assert.equal(observed.data.credential_fields,1);
   const field=observed.data.items.find(item=>item.credential);
   assert.deepEqual(field?.frame,[0]);
   assert.equal(field?.ref,undefined);
   assert.equal((await act(ui,witness.role,witness.name,"click")).status,"OK");
   assert.equal((await ui.capture({kind:"viewport"})).status,"OK");
  });
 }finally{await app.close();}
});

test("UB02 universal navigation and link open preserve upstream documents and visible denial text",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({ui},viewer)=>{
   await viewer.page.goto(app.origin+"/document-links");
   assert.equal(await viewer.returnControl(),true);
   const verifyDenial=async(result,status,message)=>{
    assert.equal(result.status,"OK",JSON.stringify(result));
    assert.ok(result.data.request_failures.some(item=>item.source==="upstream"&&item.status===status&&item.message===message),JSON.stringify(result));
    assert.ok((await ui.snapshot()).data?.items.some(item=>item.name===message));
   };
   const opened=await act(ui,"link","Owner report","open");
   await verifyDenial(opened,403,"Only owners can view this report");
   assert.equal(opened.data.outcome_facts.document_changed,true);
   assert.equal(opened.data.outcome_facts.url_after,app.origin+"/denied-403");
   for(const [path,status,message] of [
    ["/denied-403",403,"Only owners can view this report"],
    ["/missing-404",404,"This report does not exist"],
    ["/failed-500",500,"The report could not be generated"]
   ])await verifyDenial(await ui.navigate({surface:"page",path}),status,message);
   const unauthorized=await ui.navigate({surface:"page",path:"/denied-401"});
   assert.equal(unauthorized.status,"OK");
   assert.ok(unauthorized.data.request_failures.some(item=>item.source==="upstream"&&item.status===401));
   assert.deepEqual(await ui.snapshot(),{status:"FORBIDDEN"});

  });
 }finally{await app.close();}
});

test("UB04 readiness after hand-back reports stalled content and waits for delayed content",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({ui},viewer)=>{
   await viewer.page.goto(app.origin+"/stalled");
   assert.equal(await viewer.returnControl(),true);
   const shell={role:"heading",name:"Report shell"},data={role:"heading",name:"Report data"};
   for(const witnesses of [[shell],[shell,data]]){
    const partial=await ui.ready({target:{surface:"page"},witnesses,wait_ms:150});
    assert.equal(partial.status,"OK");
    assert.equal(partial.data.state,"PARTIAL");
    assert.deepEqual(partial.data.busy_regions,[{role:"region",name:"Report results"}]);
    assert.deepEqual(partial.data.witnesses_matched,witnesses);
    assert.ok(partial.data.elapsed_ms>=150);
   }
   assert.equal((await ui.navigate({surface:"page",path:"/delayed"})).status,"OK");
   const ready=await ui.ready({target:{surface:"page"},witnesses:[shell,data],wait_ms:5000});
   assert.equal(ready.data?.state,"READY",JSON.stringify(ready));
   assert.deepEqual(ready.data.busy_regions,[]);
  });
 }finally{await app.close();}
});

test("UB15 returning control while the page is still loading waits for the document instead of ending the session",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({browserControlAvailable},viewer)=>{
   await viewer.page.goto(app.origin+"/slow-document",{waitUntil:"commit"});
   await viewer.page.getByRole("heading",{name:"Slow document"}).waitFor();
   assert.equal(await viewer.page.evaluate(()=>document.readyState),"loading");
   // A person can press Return control as soon as the page shows; a first false must not be permanent.
   assert.equal(await viewer.returnControl(),true);
   assert.equal(await browserControlAvailable(),true);
  });
 }finally{await app.close();}
});

test("UB02 universal direct and batched download on a link reference is valid input and needs a signed-in session",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({ui,proof,browserControlAvailable},viewer)=>{
   await viewer.page.goto(app.origin+"/document-links");
   assert.equal(await viewer.returnControl(),true);
   const args={...await find(ui,"link","Owner report"),kind:"download"};
   const {server}=await createReadMcpServer(proof,{browserUi:ui,browserControlAvailable});
   const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
   const client=new Client({name:"universal-action-fixture",version:"1"});
   try{
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    for(const [name,input] of [["browser_act_ref",args],["browser_batch",{steps:[{op:"act_ref",args}]}]]){
     const result=await client.callTool({name,arguments:input});
     // Retrieval of original files is part of the universal action set (A3); the unauthenticated binding is refused.
     assert.equal(result.isError,true);
     assert.deepEqual(JSON.parse(result.content[0].text),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
    }
   }finally{await client.close();await server.close();}
  });
 }finally{await app.close();}
});

test("D2 universal dispose after a Chromium crash during an operation resolves and cleans up",{timeout:60000},async()=>{
 const app=await startApp("a");let page,binding;
 try{
  const before=new Set(readdirSync("/dev/shm"));
  binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,allowRequest:()=>false,loginTtlMs:60000,sessionTtlMs:null,idleTtlMs:300000,
   attachHuman:async viewer=>{page=viewer.page;return {revoke:async()=>true,close:async()=>{}};}});
  await page.locator("#list li").first().waitFor({timeout:20000});
  assert.equal(await binding.humanReady(),true);assert.equal(await binding.returnControl(),true);
  const profile=ownProfile(before);
  assert.ok(profile,"binding profile directory");
  const main=readdirSync("/proc").filter(name=>/^\d+$/u.test(name)).find(pid=>{
   try{const args=readFileSync("/proc/"+pid+"/cmdline","utf8");return args.includes("--user-data-dir=/dev/shm/"+profile)&&!args.includes("--type=");}catch{return false;}
  });
  assert.ok(main,"binding browser main process");
  const running=binding.ui.observe({view:"compact"});
  process.kill(Number(main),"SIGKILL");
  await running;
  assert.equal((await binding.ui.observe({view:"compact"})).status,"AUTH_REQUIRED","a crashed browser is a clear authentication-required result");
  await binding.dispose();await binding.dispose();
  assert.ok(!readdirSync("/dev/shm").includes(profile),"profile directory removed");
 }finally{try{await binding?.dispose();}catch{}await app.close();}
});

test("C06 universal browser operation on a wedged renderer returns OPERATION_TIMEOUT, then the binding is disposed cleanly",{timeout:90000},async()=>{
 const app=await startApp("a");let page,binding,client,server;
 try{
  const before=new Set(readdirSync("/dev/shm"));
  binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,allowRequest:()=>false,loginTtlMs:60000,sessionTtlMs:null,idleTtlMs:300000,
   attachHuman:async viewer=>{page=viewer.page;return {revoke:async()=>true,close:async()=>{}};}});
  await page.locator("#list li").first().waitFor({timeout:20000});
  assert.equal(await binding.humanReady(),true);assert.equal(await binding.returnControl(),true);
  const profile=ownProfile(before);
  assert.ok(profile,"binding profile directory");
  const invalidations=[];
  const unexpected=()=>assert.fail("native proof consulted");
  ({server}=await createReadMcpServer({status:unexpected,compareVisibleIdentifier:unexpected},{browserControlAvailable:async()=>true,browserUi:binding.ui,browserOperationTimeoutMs:1500,onInvalidated:reason=>invalidations.push(reason)}));
  const [ct,st]=InMemoryTransport.createLinkedPair();
  client=new Client({name:"c06",version:"1"});
  await server.connect(st);await client.connect(ct);
  assert.equal(JSON.parse((await client.callTool({name:"browser_observe",arguments:{view:"compact"}})).content[0].text).status,"OK");
  // The renderer stays alive but stops answering (busy loop in the page).
  void page.evaluate(()=>{for(;;);}).catch(()=>{});
  await new Promise(resolve=>setTimeout(resolve,300));
  const started=Date.now();
  const result=await client.callTool({name:"browser_observe",arguments:{view:"compact"}});
  assert.deepEqual(JSON.parse(result.content[0].text),{status:"OPERATION_TIMEOUT",error:errorContract("OPERATION_TIMEOUT")});
  assert.ok(Date.now()-started<10000,"typed result well before any idle expiry");
  assert.deepEqual(invalidations,["OPERATION_TIMEOUT"]);
  const disposal=Date.now();
  await binding.dispose();await binding.dispose();
  assert.ok(Date.now()-disposal<30000,"disposal of a wedged renderer is bounded");
  assert.ok(!readdirSync("/dev/shm").includes(profile),"profile directory removed");
  const left=readdirSync("/proc").filter(name=>/^\d+$/u.test(name)).filter(pid=>{
   try{return readFileSync("/proc/"+pid+"/cmdline","utf8").includes("--user-data-dir=/dev/shm/"+profile);}catch{return false;}
  });
  assert.deepEqual(left,[],"no Chromium process of the binding remains");
 }finally{try{await client?.close();await server?.close();}catch{}try{await binding?.dispose();}catch{}await app.close();}
});

test("UB10 universal native download variants and upload fidelity on two applications",{timeout:120000},async()=>{
 for(const revision of ["a","b"]){
  const app=await startApp(revision);
  let binding;
  try{
   binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,
    loginTtlMs:30000,sessionTtlMs:110000,
    attachHuman:async({page})=>{await page.waitForLoadState("domcontentloaded");return {revoke:async()=>true,close:async()=>{}};}});
   assert.equal(await binding.returnControl(),true);
   const {ui}=binding;
   const target={surface:"page",path:app.cfg.base+"/transfer"};
   assert.equal((await ui.navigate(target)).status,"OK");
   const zipBytes=Buffer.from([0x50,0x4b,3,4,0,255,0,128]);
   const packetBytes=Buffer.from([0xd4,0xc3,0xb2,0xa1,2,0,4,0,255,0]);
   for(const [role,name,expected] of [
     ["link","Attachment",zipBytes],["button","POST attachment",packetBytes],["button","Popup attachment",zipBytes],
     ["link","Network download",packetBytes],["button","Blob",packetBytes],["button","Fetch blob",packetBytes],
     ["button","XHR blob",packetBytes],["button","Data URL",zipBytes],["link","Non-renderable",zipBytes],
     ["link","CSV",Buffer.from("id,name\n1,café\n")],["link","JSON",Buffer.from('{"name":"café"}')],
     ["link","PDF",Buffer.from("%PDF-1.7\n%fixture\n")]
   ]){
    const result=await act(ui,role,name,"click");
    assert.equal(result.status,"OK",JSON.stringify(result));
    const downloaded=result.data.downloads?.[0];
    assert.ok(downloaded,name);
    const file=await binding.readArtifact(downloaded.id,{offset:0,deferDelivery:true});
    assert.deepEqual(file.data.bytes,expected,name);
    assert.equal(createHash("sha256").update(expected).digest("hex"),downloaded.sha256);
   }
   const listed=await ui.artifact_list({});
   const zip=listed.data.artifacts.find(item=>item.name==="résumé report.zip");
   assert.equal(zip.mime_source,"response");
   for(const [role,name,ids] of [["file","Visible file",[zip.id]],["file","Hidden file",[zip.id]],
     ["button","Choose files",[zip.id,zip.id]]]){
    const before=app.state.receivedCount??0;
    const outcome=await act(ui,role,name,"upload",{file_ids:ids});
    for(const deadline=Date.now()+15000;(app.state.receivedCount??0)<before+1&&Date.now()<deadline;)await new Promise(resolve=>setTimeout(resolve,50));
    assert.equal(app.state.receivedCount,before+1);
    assert.equal(outcome.status,"OK",JSON.stringify(outcome));
    assert.deepEqual(app.state.received.map(file=>file.sha256),ids.map(()=>zip.sha256));
    assert.equal(app.state.received[0].name,zip.name);
    assert.equal(app.state.received[0].mime_type,zip.mime_type);
    assert.equal(app.state.received[0].bytes,zip.bytes);
   }
   const large=await ui.navigate({surface:"page",path:app.cfg.base+"/transfer/large"});
   let item=large.data.downloads?.[0];
   if(!item){
     // A transfer of 51 MiB can outlast the call's wait on a busy machine. The call must then say that a download is
     // still running (never leave it unmentioned), and the artifact is listed once it has finished.
     assert.ok(large.data.downloads_pending>=1,"neither a download nor a pending download: "+JSON.stringify(large).slice(0,400));
     for(const deadline=Date.now()+90000;!item&&Date.now()<deadline;){
       await new Promise(resolve=>setTimeout(resolve,100));
       item=(await ui.artifact_list({})).data.artifacts.find(entry=>entry.bytes===51*1024*1024);
     }
   }
   assert.equal(item?.bytes,51*1024*1024);
   if(revision==="a"){
     const {handlers}=await createReadMcpServer(binding.proof,{browserUi:ui,
       browserControlAvailable:binding.browserControlAvailable,readArtifact:binding.readArtifact});
     const fetchChunk=async offset=>{
       const result=await handlers.callTool({params:{name:"artifact_fetch",arguments:{id:item.id,offset}}},{});
       assert.equal(result.isError,false);
       return JSON.parse(result.content[1].text);
     };
     // The first and final responses keep the same opaque chunk format.
     const first=await fetchChunk(0);
     assert.equal(first.transfer_complete,false);
     const lastOffset=item.bytes-first.chunk_bytes;
     const last=await fetchChunk(lastOffset);
     assert.equal(last.transfer_complete,true);
     assert.equal((await fetchChunk(lastOffset)).chunk_sha256,last.chunk_sha256);
   }
   const stage={upload_id:randomUUID(),name:item.name,mime_type:item.mime_type,
     total_bytes:item.bytes,sha256:item.sha256};
   let staged;
   for(let offset=0;offset<item.bytes;){
     const range=await binding.readArtifact(item.id,{offset,deferDelivery:true});
     assert.equal(range.status,"OK");
     const {bytes,range_start}=range.data;
     assert.equal(range_start,offset);
     assert.ok(bytes.length>0);
     const put=await ui.file_put({...stage,offset,data_base64:bytes.toString("base64")});
     assert.equal(put.status,"OK",JSON.stringify(put));
     offset+=bytes.length;
     if(offset<item.bytes)assert.equal(put.data.next_offset,offset);
     else staged=put.data;
   }
   assert.equal(staged.sha256,item.sha256);
   const before=app.state.receivedCount;
   const outcome=await act(ui,"file","Visible file","upload",{file_ids:[staged.id]});
   assert.equal(outcome.status,"OK",JSON.stringify(outcome));
   const until=Date.now()+12000;
   while(app.state.receivedCount===before&&Date.now()<until)await new Promise(resolve=>setTimeout(resolve,50));
   assert.equal(app.state.receivedCount,before+1);
   assert.equal(outcome.data.files[0].mime_source,"browser_path_inference");
   assert.equal(outcome.data.files[0].attached_mime_type,"application/zip");
   assert.equal(app.state.received[0].mime_type,"application/zip");
   assert.equal(app.state.received[0].sha256,item.sha256);
  }finally{try{await binding?.dispose();}finally{await app.close();}}
 }
});

test("UB10 original image and PDF refs preserve bytes across ten private bindings",{timeout:180000},async t=>{
 const root="127.0.0.1",foreign="cdn.original-fixture.test";
 const credentials=await createRelayCertificate();
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==","base64");
 const jpeg=Buffer.from("/9j/4AAQSkZJRgABAQAAAQABAAD//gAYb3JpZ2luYWwgZml4dHVyZSBieXRlc//bAEMABgQFBgUEBgYFBgcHBggKEAoKCQkKFA4PDBAXFBgYFxQWFhodJR8aGyMcFhYgLCAjJicpKikZHy0wLSgwJSgpKP/bAEMBBwcHCggKEwoKEygaFhooKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKP/AABEIAAIAAwMBIgACEQEDEQH/xAAfAAABBQEBAQEBAQAAAAAAAAAAAQIDBAUGBwgJCgv/xAC1EAACAQMDAgQDBQUEBAAAAX0BAgMABBEFEiExQQYTUWEHInEUMoGRoQgjQrHBFVLR8CQzYnKCCQoWFxgZGiUmJygpKjQ1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4eLj5OXm5+jp6vHy8/T19vf4+fr/xAAfAQADAQEBAQEBAQEBAAAAAAAAAQIDBAUGBwgJCgv/xAC1EQACAQIEBAMEBwUEBAABAncAAQIDEQQFITEGEkFRB2FxEyIygQgUQpGhscEJIzNS8BVictEKFiQ04SXxFxgZGiYnKCkqNTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqCg4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2dri4+Tl5ufo6ery8/T19vf4+fr/2gAMAwEAAhEDEQA/AOYooorE+AP/2Q==","base64");
 const pdf=Buffer.from("%PDF-1.7\n%original fixture\n%%EOF\n");
 const uniquePdfs=Array.from({length:10},(_,index)=>Buffer.concat([pdf,Buffer.from("% binding "+index)]));
 const digest=bytes=>createHash("sha256").update(bytes).digest("hex");
 let cdnHits=0,redirectHits=0,port;
 const server=await startPartner(root,credentials,0,(req,res)=>{
   const url=new URL(req.url,"https://"+req.headers.host);
   const send=(mime,bytes)=>res.writeHead(200,{"Content-Type":mime,"Content-Length":bytes.length}).end(bytes);
   if(url.hostname===foreign){cdnHits++;return send("image/png",png);}
   if(url.pathname==="/"){
     res.setHeader("Set-Cookie","original_fixture=authorized; Secure; HttpOnly; SameSite=Strict; Path=/");
     return send("text/html",Buffer.from(`<!doctype html><base href="/docs/"><h1>Original resources</h1><p id="ticker"></p>
       <img width="40" height="30" alt="Original PNG" src="/original.png">
       <img width="40" height="30" alt="Original JPEG" src="/original.png" srcset="/original.jpg?v=version-canary 1x">
       <figure aria-label="Single image figure"><img width="40" height="30" alt="Figure source" src="/original.png"></figure>
       <img width="40" height="30" alt="Inline image" src="data:image/png;base64,${png.toString("base64")}">
       <img width="40" height="30" alt="Foreign image" src="https://${foreign}:${port}/external.png">
       <a href="/original.pdf">Inline PDF</a><a href="/html">HTML file</a>
       <a href="../original.pdf">Relative PDF</a><a href="../download/">Trailing slash</a>
       <a href="/encoded%20file.pdf">Encoded PDF</a><a href="/attachment.pdf">Attachment PDF</a>
       <a href="/original.pdf" target="_blank">New tab PDF</a>
       <a href="/original.pdf?a=1&amp;b=2">Query PDF</a>
       <a href="/original.png" target="_blank">Open image tab</a>
       <a href="/truncated.pdf">Truncated PDF</a><a href="/redirect.pdf">Redirect PDF</a>
       <a href="/original.pdf#page">Hash PDF</a>
       ${uniquePdfs.map((_,index)=>`<a href="/original-${index}.pdf">PDF ${index}</a>`).join("")}`));
   }
   if(url.pathname==="/login")return send("text/html",Buffer.from(
     '<h1>Sign in</h1><form><label>Email <input type="email"></label><label>Password <input type="password"></label><button>Sign in</button></form>'));
   if(!req.headers.cookie?.includes("original_fixture=authorized"))return res.writeHead(401).end();
   if(url.pathname==="/original.png")return send("image/png",png);
   if(url.pathname==="/original.jpg"&&url.search==="?v=version-canary")return send("image/jpeg",jpeg);
   if(["/original.pdf","/download/","/encoded%20file.pdf","/attachment.pdf"].includes(url.pathname)){
    if(url.pathname==="/attachment.pdf")res.setHeader("Content-Disposition",'attachment; filename="manual.pdf"');
    return send("application/pdf",pdf);
   }
   const selected=/^\/original-(\d)\.pdf$/u.exec(url.pathname);
   if(selected)return send("application/pdf",uniquePdfs[Number(selected[1])]);
   if(url.pathname==="/html")return send("text/html",Buffer.from("<h1>HTML must be refused</h1>"));
   if(url.pathname==="/truncated.pdf")return res.writeHead(200,
     {"Content-Type":"application/pdf","Content-Length":pdf.length+4096,"Connection":"close"}).end(pdf);
   if(url.pathname==="/redirect.pdf")return res.writeHead(302,{"Location":"/redirect-target.pdf"}).end();
   if(url.pathname==="/redirect-target.pdf"){redirectHits++;return send("application/pdf",pdf);}
   res.writeHead(404).end();
 });
 port=new URL(server.url).port;
 const origin="https://"+root+":"+port;
 const policy=createDpTargetPolicy({allowCidrs:["127.0.0.0/8"],resolve:async name=>name===foreign?[root]:[]});
 const bindings=[];
 t.after(async()=>{
   try{await Promise.all(bindings.map(({binding})=>binding.dispose()));}
   finally{await server.close();}
 });
 for(let index=0;index<10;index++){
   let page;
   const binding=await openBinding({origin,pin:"sha256//"+credentials.pin,generic:true,registeredSite:true,
     resolveDestination:policy.resolveDestination,
     loginTtlMs:30000,sessionTtlMs:170000,attachHuman:async viewer=>{
       page=viewer.page;
       await page.waitForLoadState("load");
       return {revoke:async()=>true,close:async()=>{}};
     }});
   bindings.push({binding,page});
 }
 assert.ok((await Promise.all(bindings.map(({binding})=>binding.returnControl()))).every(Boolean));
 const originals=[
   ["img","Original PNG",png,"image/png","/original.png"],
   ["img","Original JPEG",jpeg,"image/jpeg","/original.jpg"],
   ["link","Inline PDF",pdf,"application/pdf","/original.pdf"],
   ["link","Relative PDF",pdf,"application/pdf","/original.pdf"],
   ["link","New tab PDF",pdf,"application/pdf","/original.pdf"],
   ["link","Trailing slash",pdf,"application/pdf","/download/"],
   ["link","Encoded PDF",pdf,"application/pdf","/encoded%20file.pdf"],
   ["link","Attachment PDF",pdf,"application/pdf","/attachment.pdf"],
   ["figure","Single image figure",png,"image/png","/original.png"]
 ];
 async function reference(ui,role,name){
   // The compact view is bounded by a time budget: a machine that is busy sees fewer items in one look and says so
   // (truncated, reason snapshot_budget). That is the contract, so the test looks again instead of assuming a full view.
   let observed,item;
   for(let attempt=0;attempt<60;attempt++){
     observed=await ui.observe({view:"compact"});
     assert.equal(observed.status,"OK",JSON.stringify(observed));
     item=observed.data.items.find(entry=>entry.role===role&&entry.name===name);
     if(item?.ref||!(observed.data.truncated&&observed.data.reason==="snapshot_budget"))break;
   }
   assert.ok(item?.ref,name+" "+JSON.stringify({...observed.data,items:observed.data.items.length,names:observed.data.items.map(entry=>entry.name).slice(0,60)}).slice(0,1500));
   return {revision:observed.data.revision,ref:item.ref,kind:"download"};
 }
 async function retrieve(binding,[role,name,bytes,mime,path],mutate=async()=>{}){
   const ref=await reference(binding.ui,role,name);
   await mutate();
   const result=await binding.ui.act_ref(ref);
   assert.equal(result.status,"OK",JSON.stringify(result));
   const item=result.data;
   assert.equal(item.sha256,digest(bytes));
   assert.equal(item.complete,true);
   assert.equal(item.mime_type,mime);
   assert.equal(item.source,origin+path);
   assert.equal(item.source_kind,role==="link"?"link":"image");
   assert.doesNotMatch(JSON.stringify(item),/version-canary|original_fixture|authorized/u);
   assert.equal(item.bytes,bytes.length);
   const first=await binding.readArtifact(item.id,{offset:0,limit:8});
   const last=await binding.readArtifact(item.id,{offset:8});
   assert.deepEqual(Buffer.concat([first.data.bytes,last.data.bytes]),bytes);
   return item.id;
 }
 const ids=await Promise.all(bindings.map(({binding},index)=>
   retrieve(binding,["link","PDF "+index,uniquePdfs[index],"application/pdf","/original-"+index+".pdf"])));
 assert.equal(new Set(ids).size,10);
 const {binding,page}=bindings[0],{ui}=binding;
 const numberOfTabs=binding.listPages().length;
 for(const original of originals)await retrieve(binding,original);
 assert.equal(binding.listPages().length,numberOfTabs,"downloads do not activate their anchors");
 const relative=originals.find(([,name])=>name==="Relative PDF");
 await retrieve(binding,relative,()=>page.evaluate(()=>{
   document.querySelector("#ticker").textContent="tick";
   location.hash="details";
 }));
 await retrieve(binding,relative,()=>page.evaluate(()=>history.pushState({},"","/spa/route")));
 await page.evaluate(()=>history.replaceState({},"","/"));
 const rebased=await reference(ui,"link","Relative PDF");
 await page.locator("base").evaluate(node=>node.href="/other/path/");
 assert.deepEqual(await ui.act_ref(rebased),{status:"STALE_REFERENCE",data:{reason:"link_changed"}});
 await page.locator("base").evaluate(node=>node.href="/docs/");
 const query=await reference(ui,"link","Query PDF");
 assert.equal((await ui.act_ref(query)).status,"FILE_TRANSFER_UNAVAILABLE");
 await page.getByRole("link",{name:"Query PDF"}).evaluate(node=>node.search="?b=2&a=1");
 assert.deepEqual(await ui.act_ref(query),{status:"STALE_REFERENCE",data:{reason:"link_changed"}});
 const removed=await reference(ui,"link","Relative PDF");
 await page.getByRole("link",{name:"Relative PDF"}).evaluate(node=>node.replaceWith(node.cloneNode(true)));
 assert.deepEqual(await ui.act_ref(removed),{status:"STALE_REFERENCE",data:{reason:"element_gone"}});
 const reloaded=await reference(ui,"link","Inline PDF");
 await page.reload();
 assert.deepEqual(await ui.act_ref(reloaded),{status:"STALE_REFERENCE",data:{reason:"document_changed"}});
 const opened=await act(ui,"link","Open image tab","click");
 assert.equal(opened.status,"OK",JSON.stringify(opened));
 const popup=binding.listPages().find(entry=>entry.id===opened.data.page_ids?.[0]);
 assert.ok(popup,"the approved image document is listed as a tab");
 const imageTab=await popup.ui.observe({view:"compact"});
 assert.equal(imageTab.status,"OK",JSON.stringify(imageTab));
 assert.deepEqual(imageTab.data.images.map(({kind,width,height})=>[kind,width,height]),[["image_document",1,1]]);

 assert.equal((await binding.readArtifact(ids[1],{offset:0})).status,"NOT_OBSERVED");
 assert.deepEqual(await ui.act_ref(await reference(ui,"img","Inline image")),
   {status:"FILE_TRANSFER_UNAVAILABLE",data:{source_kind:"data"}});
 assert.equal(await page.locator('img[alt="Foreign image"]').evaluate(img=>img.naturalWidth>0),true);
 const loadedCdnHits=cdnHits;
 assert.deepEqual(await ui.act_ref(await reference(ui,"img","Foreign image")),
   {status:"FILE_TRANSFER_UNAVAILABLE",data:{reason:"origin_not_approved"}});
 assert.equal(cdnHits,loadedCdnHits);
 assert.equal((await ui.act_ref(await reference(ui,"link","Hash PDF"))).status,"FILE_TRANSFER_UNAVAILABLE");
 for(const name of ["HTML file","Truncated PDF","Redirect PDF"])
   assert.equal((await ui.act_ref(await reference(ui,"link",name))).status,"DOWNLOAD_FAILED",name);
 assert.equal(redirectHits,0);
 const stale=await reference(ui,"img","Original PNG");
 await page.locator('img[alt="Original PNG"]').evaluate(img=>img.replaceWith(img.cloneNode()));
 assert.equal((await ui.act_ref(stale)).status,"STALE_REFERENCE");
 const signedOut=await reference(ui,"link","Inline PDF");
 await page.context().clearCookies();
 assert.equal((await ui.act_ref(signedOut)).status,"AUTH_REQUIRED");
 await page.goto(origin+"/login");
 assert.equal((await ui.act_ref(signedOut)).status,"AUTH_REQUIRED");
});

test("UB10 registered popup downloads and explicit file drops preserve original bytes",{timeout:60000},async t=>{
 const app=await startApp("a");
 t.after(()=>app.close());
 const binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,
   loginTtlMs:30000,sessionTtlMs:55000,
   attachHuman:async({page})=>{await page.waitForLoadState("domcontentloaded");return {revoke:async()=>true,close:async()=>{}};}});
 try{
   assert.equal(await binding.returnControl(),true);
   assert.equal((await binding.ui.navigate({surface:"page",path:app.cfg.base+"/transfer"})).status,"OK");
   const opened=await act(binding.ui,"link","Open transfer tab","click");
   assert.equal(opened.status,"OK");
   const [pageId]=opened.data.page_ids;
   const popup=binding.listPages().find(entry=>entry.id===pageId);
   assert.ok(popup);
   const download=await act(popup.ui,"link","Attachment","click");
   assert.equal(download.status,"OK");
   const [file]=download.data.downloads;
   const original=Buffer.from([0x50,0x4b,3,4,0,255,0,128]);
   assert.equal(file.name,"résumé report.zip");
   assert.equal(file.mime_type,"application/zip");
   assert.equal(file.bytes,original.length);
   assert.equal(file.sha256,createHash("sha256").update(original).digest("hex"));
   const read=await binding.readArtifact(file.id,{offset:0,deferDelivery:true});
   assert.deepEqual(read.data.bytes,original);
   const args={file_ids:[file.id,file.id],drop:true};
   const accepted=await act(popup.ui,"button","Drop files here","upload",args);
   assert.equal(accepted.status,"OK",JSON.stringify(accepted));
   assert.equal(accepted.data.outcome,"FILES_DROPPED");
   assert.deepEqual(app.state.received,Array.from({length:2},()=>({
     name:file.name,mime_type:file.mime_type,bytes:file.bytes,sha256:file.sha256
   })));
   const before=app.state.receivedCount;
   assert.equal((await act(popup.ui,"button","Reject file drops","upload",args)).status,"UPLOAD_FAILED");
   assert.equal((await act(popup.ui,"file","Choose folder","upload",{file_ids:[file.id]})).status,"UPLOAD_TARGET_UNSUPPORTED");
   assert.equal(app.state.receivedCount,before);
 }finally{await binding.dispose();}
});

test("UB10 ten universal bindings transfer concurrently with isolated spool budgets",{timeout:120000},async t=>{
 const {readdir,readFile,stat}=await import("node:fs/promises");
 const {join}=await import("node:path");
 const app=await startApp("a"),bindings=[];
 const before=process.memoryUsage().rss;
 const root=process.env.ISOC_FILE_SPOOL_ROOT??"/dev/shm";
 const owned=async()=>{
   const dirs=await readdir(root);
   const mine=[];
   for(const dir of dirs.filter(name=>name.startsWith("isoc-files-"))){
     const path=join(root,dir);
     if((await readFile(join(path,".isoc-owner"),"utf8").catch(()=>"")).startsWith(process.pid+" "))mine.push(path);
   }
   return mine;
 };
 const initial=await owned();
 try{
  for(let index=0;index<10;index++){
   bindings.push(await openBinding({origin:app.origin,pin:app.pin,generic:true,resolveDestination:createDpTargetPolicy({allowCidrs:["127.0.0.0/8"]}).resolveDestination,
     loginTtlMs:30000,sessionTtlMs:100000,attachHuman:async({page})=>{await page.waitForLoadState("domcontentloaded");return {revoke:async()=>true,close:async()=>{}};}}));
  }
  assert.ok((await Promise.all(bindings.map(binding=>binding.returnControl()))).every(Boolean));
  const results=await Promise.all(bindings.map(binding=>binding.ui.navigate({surface:"page",path:app.cfg.base+"/transfer/medium"})));
  const items=results.map(result=>result.data.downloads[0]);
  assert.equal(new Set(items.map(item=>item.id)).size,10);
  assert.ok(items.every(item=>item.bytes===2*1024*1024&&item.sha256===items[0].sha256));
  const directories=(await owned()).filter(path=>!initial.includes(path));
  assert.equal(directories.length,10);
  let spoolBytes=0;
  for(const directory of directories){
   for(const item of items){
    spoolBytes+=(await stat(join(directory,item.id,"medium.bin")).catch(()=>null))?.size??0;
   }
  }
  assert.equal(spoolBytes,20*1024*1024);
  let peakRss=process.memoryUsage().rss;
  const sample=setInterval(()=>{peakRss=Math.max(peakRss,process.memoryUsage().rss);},20);
  try{
   const uploads=await Promise.all(bindings.map(async(binding,index)=>{
    const {ui}=binding;
    assert.equal((await ui.navigate({surface:"page",path:app.cfg.base+"/transfer"})).status,"OK");
    return act(ui,"file","Visible file","upload",{file_ids:[items[index].id]});
   }));
   assert.ok(uploads.every(result=>result.status==="OK"));
   // An OK upload means the file was attached to the page's input. The page's own change handler posts it afterwards,
   // so the fixture server receives each request on the page's schedule, not on the tool's.
   for(const deadline=Date.now()+30000;(app.state.receivedCount??0)<10&&Date.now()<deadline;)await new Promise(resolve=>setTimeout(resolve,50));
   assert.equal(app.state.receivedCount,10);
   assert.equal(app.state.received[0].sha256,items[0].sha256);
  }finally{clearInterval(sample);}
  t.diagnostic(JSON.stringify({bindings:10,spoolBytes,nodeRssBefore:before,nodeRssUploadPeak:peakRss}));
  const wrong=await Promise.all(bindings.map((binding,index)=>binding.readArtifact(items[(index+1)%10].id,{offset:0})));
  assert.ok(wrong.every(result=>result.status==="NOT_OBSERVED"));
  await Promise.all(bindings.map(async(binding,index)=>{
   const {id,sha256}=items[index];
   const digest=createHash("sha256");
   for(let offset=0;offset<items[index].bytes;offset+=512*1024){
    const file=await binding.readArtifact(id,{offset});
    assert.equal(file.status,"OK");
    digest.update(file.data.bytes);
   }
   assert.equal(digest.digest("hex"),sha256);
   // A fully read file stays listed for a bounded retry window, so a client whose response was lost can fetch again.
   assert.deepEqual((await binding.ui.artifact_list({})).data.artifacts.map(item=>item.id),[id]);
  }));
 }finally{
  try{await Promise.allSettled(bindings.map(binding=>binding.dispose()));}finally{await app.close();}
 }
 assert.deepEqual((await owned()).sort(),initial.sort());
});

test("UB11 universal binding streams SSE, echoes WebSocket, downloads attachments and denies foreign redirects",{timeout:120000},async()=>{
 const partner=await startPartner();
 let app;
 try{
   app=await startApp("a",partner.url);
   await withUniversalBinding(app,async(binding,viewer)=>{
     const {page}=viewer;
     await page.goto(app.origin+"/preferences");
     const streamed=await page.evaluate(()=>Promise.all([
       new Promise((resolve,reject)=>{
         const stream=new EventSource("/fixture-events"),messages=[];
         stream.onmessage=event=>{
           messages.push(event.data);
           if(messages.length===2){stream.close();resolve(messages);}
         };
         stream.onerror=()=>{stream.close();reject(Error("SSE failed"));};
       }),
       new Promise((resolve,reject)=>{
         const socket=new WebSocket(location.origin.replace(/^https:/u,"wss:")+"/fixture-echo");
         socket.onopen=()=>socket.send("tunnel echo");
         socket.onmessage=event=>resolve(event.data);
         socket.onerror=()=>reject(Error("WebSocket failed"));
       })
     ]));
     assert.deepEqual(streamed,[["first","second"],"tunnel echo"]);
     assert.equal(await viewer.returnControl(),true);
     const ui=binding.ui;
     assert.equal((await ui.navigate({surface:"page",path:app.cfg.base+"/transfer"})).status,"OK");
     const downloaded=await act(ui,"link","Attachment","click");
     assert.equal(downloaded.status,"OK",JSON.stringify(downloaded));
     const [item]=downloaded.data.downloads;
     assert.equal(item.name,"résumé report.zip");
     assert.equal(item.mime_source,"response");
     assert.deepEqual((await binding.readArtifact(item.id,{offset:0})).data.bytes,
       Buffer.from([0x50,0x4b,3,4,0,255,0,128]));

     const [redirect]=await Promise.all([
       page.waitForResponse(response=>response.url()===app.origin+"/go"),
       assert.rejects(page.goto(app.origin+"/go"),/ERR_TUNNEL_CONNECTION_FAILED/u)
     ]);
     assert.equal(redirect.status(),302);
     assert.equal(partner.hits(),0);
   });
 }finally{
   await Promise.all([app?.close(),partner.close()]);
 }
});

test("UB11 a native event stream stays usable beyond the former relay deadline",{timeout:100000},async()=>{
 const app=await startApp("a",undefined,{eventDelay:61500});
 try{
   await withUniversalBinding(app,async(_binding,viewer)=>{
     await viewer.page.goto(app.origin+"/preferences");
     assert.equal(await viewer.returnControl(),true);
     const messages=await viewer.page.evaluate(()=>new Promise((resolve,reject)=>{
       const stream=new EventSource("/fixture-events"),received=[];
       stream.onmessage=event=>{
         received.push(event.data);
         if(received.length===2){stream.close();resolve(received);}
       };
       stream.onerror=()=>{stream.close();reject(Error("event stream disconnected"));};
     }));
     assert.deepEqual(messages,["first","second"]);
   },{sessionTtlMs:90000});
 }finally{await app.close();}
});

test("UB11 native login viewer records upstream script errors and masked network failures",{timeout:45000},async()=>{
 const app=await startApp("a"),events=[];
 try{
   await withUniversalBinding(app,async(_binding,viewer)=>{
     await viewer.page.goto(app.origin+"/fixture-boot-error");
     assert.ok(viewer.loadIssue());
     assert.ok(events.some(event=>event.kind==="browser_request"&&event.source==="upstream"&&
       event.status===522&&event.destination==="script"));
     await viewer.page.evaluate(()=>fetch("/fixture-network-error?secret=fixture-secret").catch(()=>null));
     const relayFailure=events.find(event=>event.kind==="browser_request"&&event.source==="relay"&&event.status===502);
     assert.equal(relayFailure?.reason,"upstream_closed",JSON.stringify(events.filter(event=>event.source==="relay")));
     assert.doesNotMatch(JSON.stringify(events),/fixture-network-error|fixture-secret/u);
   },{onDiagnostic:event=>events.push(event)});
 }finally{await app.close();}
});

test("UB13 native viewer switches a same-origin popup, rejects stale input and returns focus to its opener",{timeout:60000},async t=>{
 const app=await startApp("a",undefined,{tabFixture:true});
 t.after(()=>app.close());
 const {key,cert,pin}=await createRelayCertificate();
 const web=express(),server=https.createServer({key,cert},web);
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 t.after(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
 const origin="https://127.0.0.1:"+server.address().port;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.headers.cookie==="owner=fixture"?"fixture":null});
 web.use("/native-login",channel.router);
 t.after(()=>channel.close());
 let viewer,lease,closed=0;
 const binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,
   loginTtlMs:45000,sessionTtlMs:30000,onClosed:()=>{closed++;},
   attachHuman:async options=>{
    viewer=options;
    lease=channel.attach({...options,owner:"fixture",generic:true});
    return lease;
   }});
 t.after(()=>binding.dispose());
 const {page,tabs}=viewer;
 await page.goto(app.origin+"/fixture-tabs");
 const [popup]=await Promise.all([page.waitForEvent("popup"),page.getByRole("link",{name:"Open tab"}).click()]);
 await popup.getByRole("heading",{name:"Fixture popup"}).waitFor();
 const openerId=tabs.find(page).id,popupId=tabs.find(popup).id;
 assert.notEqual(openerId,popupId);
 assert.equal(tabs.find(popup).opener,openerId);

 const browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server",
  "--ignore-certificate-errors-spki-list="+pin]});
 t.after(()=>browser.close());
 const human=await browser.newContext({serviceWorkers:"block"});
 await human.addCookies([{name:"owner",value:"fixture",url:origin}]);
 const view=await human.newPage(),url=origin+"/native-login/"+lease.id+"/";
 // The picture the viewer painted last. It is replaced when the viewer gives a tab its own size, however late that is.
 let painted=null;
 view.on("response",response=>{if(response.url()===url+"painted"&&response.status()===204)painted=response.request().postDataJSON().stream;});
 const initialPaint=view.waitForResponse(response=>response.url()===url+"painted"&&response.status()===204);
 await view.goto(url);
 const token=(await initialPaint).request().postDataJSON().stream;
 const tabSelector=view.getByRole("combobox",{name:"Sign-in tab"});
 const popupPaint=view.waitForResponse(response=>response.url()===url+"painted"&&response.status()===204);
 await tabSelector.selectOption(popupId);
 const popupToken=(await popupPaint).request().postDataJSON().stream;
 assert.notEqual(token,popupToken);
 assert.equal(await view.locator("#tab-origin").textContent(),app.origin);
 assert.ok(!(await tabSelector.textContent()).includes("fixture_token"));
 const input=(stream,text)=>view.evaluate(async({stream,text})=>(await fetch("input",{method:"POST",
  headers:{"Content-Type":"application/json","X-ISOC-Viewer-Stream":stream},body:JSON.stringify({kind:"text",text})})).status,
  {stream,text});
 await popup.getByRole("textbox",{name:"Popup text"}).focus();
 await page.getByRole("textbox",{name:"Opener text"}).focus();
 assert.equal(await input(token,"stale opener input"),409);
 // As the viewer does: input for a picture that was replaced meanwhile goes to the picture that replaced it.
 let shown=popupToken,answer=await input(shown,"popup only");
 while(answer===409){
  while(painted===shown)await new Promise(resolve=>setTimeout(resolve,20));
  shown=painted;answer=await input(shown,"popup only");
 }
 assert.equal(answer,204);
 assert.equal(await popup.getByRole("textbox").inputValue(),"popup only");
 const openerPaint=view.waitForResponse(response=>response.url()===url+"painted"&&response.status()===204);
 await popup.close();
 await openerPaint;
 await view.waitForFunction(id=>document.querySelector("#tabs").value===id,openerId);
 assert.equal(await input(shown,"late closed tab input"),409);
 assert.equal(await page.getByRole("textbox").inputValue(),"");

 const [blank]=await Promise.all([page.waitForEvent("popup"),page.getByRole("button",{name:"Open blank tab"}).click()]);
 assert.equal(tabs.find(blank).origin,null);
 const returned=view.waitForResponse(response=>response.url()===url+"return");
 await view.getByRole("button",{name:"Return control"}).click();
 assert.equal((await returned).status(),204);
 assert.equal(blank.isClosed(),true);
 assert.deepEqual(binding.listPages().map(entry=>entry.id),[openerId]);

 const result=await act(binding.ui,"link","Open tab","click");
 assert.equal(result.status,"OK");
 const [actionTab]=binding.listPages().filter(entry=>entry.id!==openerId);
 assert.ok(actionTab);
 assert.deepEqual(result.data.page_ids,[actionTab.id]);
 await page.close();
 assert.equal(closed,0);
 assert.equal(binding.browserControlAvailable(),true);
 assert.equal((await actionTab.ui.observe({view:"compact"})).status,"OK");
 assert.equal((await binding.ui.observe({view:"compact"})).status,"AUTH_REQUIRED");
 await tabs.get(actionTab.id).page.close();
 assert.equal(closed,1);
 assert.equal(binding.browserControlAvailable(),false);
});

test("UB12 two generic origins authenticate independently",{timeout:60000},async t=>{
 const first=await startApp("a",undefined,{signIn:true});
 t.after(()=>first.close());
 const second=await startApp("b",undefined,{signIn:true,host:"127.0.0.2"});
 t.after(()=>second.close());
 assert.equal(new Set([first.origin,second.origin]).size,2);
 async function signIn(page){
  await page.locator('input[name="answer"]').fill("fixture-password");
  await page.getByRole("button",{name:"Continue"}).click();
  await page.getByRole("heading",{name:"Verification code"}).waitFor();
  await page.locator('input[name="answer"]').fill("314159");
  await page.getByRole("button",{name:"Continue"}).click();
  await page.waitForURL(url=>url.pathname==="/inventory"||url.pathname==="/catalog");
 }
 await withUniversalBinding(first,async(firstBinding,firstViewer)=>{
  await signIn(firstViewer.page);
  assert.equal(await firstViewer.returnControl(),true);
  await withUniversalBinding(second,async(secondBinding,viewer)=>{
   const {page}=viewer;
   await page.getByRole("heading",{name:"Sign in"}).waitFor();
   await signIn(page);
   assert.equal(await viewer.returnControl(),true);
   assert.equal(first.state.completedSignIns,1);
   assert.equal(second.state.completedSignIns,1);
   assert.equal((await firstBinding.ui.snapshot()).status,"OK");
   assert.equal((await secondBinding.ui.snapshot()).status,"OK");
  });
 });
});

// Synthetic fixtures only. These tests do not replace real federated SSO acceptance (P5).
for(const variant of ["redirect","popup"])test("UB12 synthetic cross-authority SSO "+variant,{timeout:60000},async t=>{
 const trust=fixtureBrowserCa(t);
 // Playwright resolves its installed executable above, when its module loads.
 // Only this fixture's Chromium launch reads the isolated Linux NSS database.
 process.env.HOME=trust.home;
 const dnsNames=Array.from({length:12},(_,index)=>"cdn-"+index+".fixture.test");
 let app,idp,resource,port;
 // The three authorities differ by address and share one port, which only the first of them can be given by the system. Another
 // process may hold that port on another address, so the three are then started again on a new one.
 for(let attempt=1;;attempt++){
  app=await startApp("b",undefined,{signIn:true,idp:{get origin(){return idp.origin;}},host:"127.0.0.2"});
  port=Number(new URL(app.origin).port);
  try{
   idp=await startFixtureIdp({credentials:trust.issue("127.0.0.3"),port});
   resource=await startPartner("127.0.0.1",trust.issue("127.0.0.1",dnsNames),port);
   break;
  }catch(error){
   await idp?.close();await app.close();idp=undefined;
   if(error?.code!=="EADDRINUSE"||attempt===5)throw error;
  }
 }
 t.after(()=>app.close());
 t.after(()=>idp.close());
 t.after(()=>resource.close());
 idp.setApp(app.origin);
 const policy=createDpTargetPolicy({allowCidrs:["127.0.0.0/8"],resolve:async name=>
   dnsNames.includes(name)?["127.0.0.1"]:[]});
 const diagnostics=[];
 await withUniversalBinding(app,async(binding,viewer)=>{
  const {page,tabs}=viewer;
  const unrelated=await page.context().newPage();
  await assert.rejects(unrelated.goto("https://169.254.169.254"),/ERR_TUNNEL_CONNECTION_FAILED/u);
  assert.ok(diagnostics.some(event=>event.reason==="destination_denied"));
  await unrelated.close();
  let login=page;
  if(variant==="popup"){
   [login]=await Promise.all([page.waitForEvent("popup"),page.getByRole("button",{name:"Fixture SSO popup"}).click()]);
  }else await page.getByRole("link",{name:"Fixture SSO redirect"}).click();
  await login.getByRole("heading",{name:"Fixture identity provider"}).waitFor();
  assert.equal(tabs.find(login).origin,idp.origin);
  assert.equal(await viewer.ready(login),false);
  await login.getByRole("textbox",{name:"Verification code"}).fill("314159");
  const closed=variant==="popup"?login.waitForEvent("close"):null;
  await login.getByRole("button",{name:"Confirm"}).click();
  await closed;
  await page.waitForURL(app.origin+app.cfg.start);
  assert.equal(await viewer.returnControl(page),true);
  assert.equal(idp.hits(),1);
  assert.equal(app.state.completedSignIns,1);
  assert.equal((await binding.ui.snapshot()).status,"OK");
  const after=await page.context().newPage();
  assert.equal((await after.goto(idp.origin+"/authorize?after=1")).status(),200);
  assert.equal(idp.hits(),2);
  await after.close();
  await page.evaluate(async ({dnsNames,port})=>{
   await Promise.all(dnsNames.map(host=>fetch("https://"+host+":"+port+"/x",{mode:"no-cors"})));
  },{dnsNames,port});
  assert.equal(resource.hits(),dnsNames.length);
 },{resolveDestination:policy.resolveDestination,onDiagnostic:event=>diagnostics.push(event)});
});

test("D09 generic target keeps control across same-site hosts in one tab",{timeout:60000},async t=>{
 const trust=fixtureBrowserCa(t);
 process.env.HOME=trust.home;
 const [appHost,siblingHost,externalHost]=["www.fixture.test","search.fixture.test","other.example-idp.test"];
 const dnsNames=[appHost,siblingHost,externalHost],loopback="127.0.0.1";
 const credentials=trust.issue(loopback,dnsNames);
 const server=await startPartner(loopback,credentials,0,(req,res)=>{
  res.setHeader("Content-Type","text/html; charset=utf-8");
  const authority=new URL("https://"+req.headers.host);
  const siblingUrl="https://"+siblingHost+":"+authority.port+"/results";
  const content=authority.hostname===appHost?
   `<h1>Search home</h1><a href="${siblingUrl}">Search results</a>`:
   authority.hostname===siblingHost?
    "<h1>Results</h1><label>Filter results <input></label>":
    "<h1>External site</h1>";
  res.end("<!doctype html>"+content);
 });
 t.after(()=>server.close());
 const port=new URL(server.url).port;
 const app={origin:"https://"+appHost+":"+port,pin:"sha256//"+credentials.pin};
 const siblingUrl="https://"+siblingHost+":"+port+"/results";
 const externalUrl="https://"+externalHost+":"+port+"/";
 const policy=createDpTargetPolicy({allowCidrs:["127.0.0.0/8"],resolve:async hostname=>
   dnsNames.includes(hostname)?[loopback]:[]});

 await withUniversalBinding(app,async(binding,viewer)=>{
  const {page,tabs}=viewer,{ui}=binding;
  const id=tabs.find(page).id;
  assert.equal(await viewer.returnControl(),true);
  assert.equal((await act(ui,"link","Search results","click")).status,"OK");
  await page.waitForURL(siblingUrl);
  assert.deepEqual(binding.listPages().map(entry=>entry.id),[id]);
  assert.equal(tabs.find(page).visitedExternal,false);
  assert.equal((await ui.snapshot()).status,"OK");
  assert.equal((await ui.observe({view:"compact"})).status,"OK");
  const fill={kind:"fill",...await find(ui,"textbox","Filter results"),text:"fixture query"};
  assert.equal((await ui.act_ref(fill)).status,"OK");
  assert.equal(await page.getByRole("textbox",{name:"Filter results"}).inputValue(),"fixture query");

  assert.equal((await ui.navigate({surface:"page",path:"/"})).status,"OK");
  assert.equal(page.url(),app.origin+"/");
  assert.equal((await act(ui,"link","Search results","open")).status,"OK");
  assert.equal(page.url(),siblingUrl);
  assert.equal((await ui.navigate({surface:"page",url:siblingUrl})).status,"OK");
  assert.equal((await ui.navigate({surface:"page",url:externalUrl})).status,"INVALID_INPUT");

  assert.equal((await page.goto(externalUrl)).status(),200);
  assert.deepEqual(await ui.observe({view:"compact"}),{status:"AUTH_REQUIRED"});
  assert.deepEqual(await ui.act_ref(fill),{status:"AUTH_REQUIRED"});
  assert.deepEqual(binding.listPages(),[]);
  assert.equal(tabs.find(page).id,id);
  assert.equal(tabs.find(page).visitedExternal,true);

  assert.equal((await ui.navigate({surface:"page",url:app.origin+"/"})).status,"OK");
  assert.equal((await ui.snapshot()).status,"OK");
  assert.deepEqual(binding.listPages().map(entry=>entry.id),[id]);
  assert.equal(tabs.find(page).visitedExternal,true);
 },{resolveDestination:policy.resolveDestination,nativeCertificateException:false});
});

test("UB12 wrong app pin closes allocation before the Chromium sign-in viewer opens",{timeout:30000},async t=>{
 const app=await startApp("a",undefined,{signIn:true});
 t.after(()=>app.close());
 const unrelatedKey=await createRelayCertificate();
 const diagnostics=[];
 let shown=false;
 await assert.rejects(withUniversalBinding({...app,pin:"sha256//"+unrelatedKey.pin},()=>assert.fail("binding became callable"),{
  onDiagnostic:event=>diagnostics.push(event),inspectViewer:()=>{shown=true;}
 }),/ERR_TUNNEL_CONNECTION_FAILED/u);
 assert.equal(shown,false);
 assert.equal(app.state.signedOutStarts,undefined);
 assert.ok(diagnostics.some(event=>event.reason==="tls_verification"));
});

test("UB14 Chromium sessions survive repeated reconnect, with site-local logout, reauthentication and idle cleanup",{timeout:90000},async t=>{
 const resource="https://service.test/mcp",member="fixture";
 const workspace=createBrowserWorkspace({owner:"initial",member,resource});
 t.after(()=>workspace.close());
 const apps=[];
 for(const [revision,host] of [["a","127.0.0.1"],["b","127.0.0.2"]]){
  const app=await startApp(revision,undefined,{signIn:true,host});
  apps.push(app);
  t.after(()=>app.close());
 }
 async function signIn(page){
  await page.locator('input[name="answer"]').fill("fixture-password");
  await page.getByRole("button",{name:"Continue"}).click();
  await page.getByRole("heading",{name:"Verification code"}).waitFor();
  await page.locator('input[name="answer"]').fill("314159");
  await page.getByRole("button",{name:"Continue"}).click();
  await page.waitForURL(url=>url.pathname==="/inventory"||url.pathname==="/catalog");
 }
 async function openSite(app,idleTtlMs,onClosed){
  let viewer,reauthViewer;
  const before=new Set(readdirSync("/dev/shm"));
  const lease={revoke:async()=>true,close:async()=>{}};
  const binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:new URL(app.origin).hostname,
   generic:true,loginTtlMs:30000,sessionTtlMs:null,idleTtlMs,onClosed,
   attachHuman:async options=>{viewer=options;return lease;},
   attachReauthentication:async options=>{
    reauthViewer=options;
    return {...lease,url:new URL("/native-login/"+randomUUID()+"/",resource).href};
   }});
  t.after(()=>binding.dispose());
  const profile=ownProfile(before);
  assert.ok(profile);
  await signIn(viewer.page);
  return {binding,viewer,profile:"/dev/shm/"+profile,reauthViewer:()=>reauthViewer};
 }
 let primary;
 const first=await openSite(apps[0],30000,reason=>void workspace.closeSite(primary.id,reason==="idle"?"closed_idle":"closed_error"));
 assert.equal(await first.viewer.returnControl(),true);
 primary=workspace.addPrimary({origin:apps[0].origin},Promise.resolve(first.binding),null,"ai");
 const ticket=workspace.requestSite();
 let second;
 const site=workspace.beginSite({connection:"initial",member,request:new URL(ticket.url).searchParams.get("request"),
  profile:{origin:apps[1].origin},prepare:async({onEnded})=>{
   second=await openSite(apps[1],10000,onEnded);
   return second.binding;
  }});
 assert.equal(await site.verify(async()=>second.viewer.returnControl()),true);

 async function connect(){
  const {server}=await createReadMcpServer(first.binding.proof,{workspace,primarySite:primary,browserUi:first.binding.ui,
   browserControlAvailable:first.binding.browserControlAvailable});
  const [ct,st]=InMemoryTransport.createLinkedPair();
  const client=new Client({name:"ub14-fixture",version:"1"});
  await server.connect(st);
  await client.connect(ct);
  const close=async()=>{await client.close();await server.close();};
  t.after(close);
  return {close,call:async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text)};
 }
 const expectSignedIn=async(api,site_id,title)=>{
  const path=title==="Inventory"?"/inventory":"/catalog";
  assert.equal((await api.call("browser_navigate",{site_id,surface:"page",path})).status,"OK");
  const result=await api.call("browser_ready",{site_id,target:{surface:"page",path},
   witnesses:[{role:"heading",name:title}],wait_ms:1000});
  assert.equal(result.data?.state,"READY",JSON.stringify(result));
 };
 let api=await connect();
 const firstSite=primary.id,secondSite=ticket.site_id;
 const before=(await api.call("site_list")).sites;
 await api.close();
 assert.equal(workspace.suspend(),true);
 assert.equal(await workspace.adopt({owner:"replacement",member,matches:site=>apps.some(app=>app.origin===site.profile.origin)}),true);
 for(let reconnect=0;reconnect<2;reconnect++){
  api=await connect();
  assert.deepEqual((await api.call("site_list")).sites,before);
  await expectSignedIn(api,firstSite,"Inventory");
  await expectSignedIn(api,secondSite,"Catalog");
  if(reconnect===0)await api.close();
 }
 assert.deepEqual(apps.map(app=>app.state.completedSignIns),[1,1]);

 // The first app really removes its cookie and natively redirects to its sign-in page.
 assert.equal(await first.viewer.page.evaluate(async()=> (await fetch("/fixture-logout",{method:"POST"})).status),204);
 await first.viewer.page.goto(apps[0].origin+"/");
 await first.viewer.page.getByRole("heading",{name:"Sign in"}).waitFor();
 const login=await api.call("authenticate",{site_id:firstSite,signed_out:true});
 assert.equal(login.state,"human_login");
 assert.equal((await api.call("browser_snapshot",{site_id:firstSite})).status,"ROUTE_UNAVAILABLE");
 await expectSignedIn(api,secondSite,"Catalog");
 await signIn(first.reauthViewer().page);
 assert.equal(await first.reauthViewer().returnControl(),true);
 await expectSignedIn(api,firstSite,"Inventory");
 assert.deepEqual(apps.map(app=>app.state.completedSignIns),[2,1]);

 // Status polling must not keep the browser or tmpfs profile alive.
 const browserProcess=profile=>readdirSync("/proc").find(pid=>{
  if(!/^\d+$/u.test(pid))return false;
  try{
   const args=readFileSync("/proc/"+pid+"/cmdline","utf8").split("\0");
   return args.includes("--user-data-dir="+profile)&&!args.some(arg=>arg.startsWith("--type="));
  }
  catch{return false;}
 });
 const firstProcess=browserProcess(first.profile),secondProcess=browserProcess(second.profile);
 assert.ok(firstProcess&&secondProcess);
 const end=Date.now()+15000;
 while((existsSync(second.profile)||browserProcess(second.profile))&&Date.now()<end){
  await api.call("auth_status",{site_id:secondSite});
  await api.call("site_list");
  await new Promise(resolve=>setTimeout(resolve,200));
 }
 assert.equal(existsSync(second.profile),false);
 assert.equal(second.viewer.page.isClosed(),true);
 assert.equal(browserProcess(second.profile),undefined);
 assert.equal((await api.call("auth_status",{site_id:secondSite})).state,"closed_idle");
 assert.equal(existsSync(first.profile),true);
 assert.equal(first.viewer.page.isClosed(),false);
 assert.equal(browserProcess(first.profile),firstProcess);
 await expectSignedIn(api,firstSite,"Inventory");
 assert.equal((await api.call("logout",{site_id:firstSite})).status,"OK");
 assert.equal((await api.call("auth_status",{site_id:firstSite})).state,"closed_logout");
 assert.equal(existsSync(first.profile),false);
});

test("UB14 registered native login survives idle and workspace restart and native logout deletes the snapshot",{timeout:90000},async t=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-session-fixture-"));
 const app=await startApp("a",undefined,{signIn:true});
 const member="fixture",resource="https://service.test/mcp",owner="fixture-connection";
 const validateSite=async origin=>({origin,pin:app.pin,connectAddress:"127.0.0.1",source:"ca"});
 const registry=createSiteRegistry({directory:join(directory,"registry"),dpPolicy:{validateSite},identity:()=>member});
 const {sites:[record]}=await registry.add(member,[{kind:"generic",origin:app.origin}]);
 const stateDirectory=join(directory,"state");
 let workspace,peer,viewer,client,server,primary;
 // The idle limit is what the first part is about. Afterwards two Works are open side by side, and how long the second takes
 // to open must not end the first.
 let idleTtlMs=4000;
 const siteOwners=new Map();
 t.after(async()=>{
   await client?.close();
   await server?.close();
   await Promise.all([workspace?.close(),peer?.close()]);
   await app.close();
   await rm(directory,{recursive:true,force:true});
 });
 const files=()=>readdir(join(stateDirectory,createHash("sha256").update(member).digest("hex")));
 const prepare=async({profile,signal,onEnded,beforeIdleClose,restoreState,onRestoreResult,onViewer})=>{
   return openBinding({origin:profile.origin,pin:profile.pin,connectAddress:profile.connectAddress,
     generic:true,registeredSite:true,signal,loginTtlMs:20000,sessionTtlMs:null,
     idleTtlMs,onClosed:onEnded,beforeIdleClose,restoreState,onRestoreResult,
     attachHuman:async lease=>{
       viewer=lease;
       onViewer?.(new URL("/native-login/"+randomUUID()+"/",resource).href);
       return {revoke:async()=>true,close:async()=>{}};
     }});
 };
 async function freshWorkspace(){
   const sessionPersistence=await openSessionPersistence({directory:stateDirectory,registry,memberIds:()=>[member],
     periodicMs:30000,maxAgeMs:60000});
   const shared={member,resource,registry,sessionPersistence,prepareRegistered:prepare,siteLifecycle:true,siteOwners};
   workspace=createBrowserWorkspace({owner,...shared});
   peer=createBrowserWorkspace({owner:"fixture-peer",...shared});
 }
 await freshWorkspace();
 const activation=await workspace.registered.activate(record.site_id);
 const opened=workspace.beginSite({connection:owner,member,request:new URL(activation.login_url).searchParams.get("request"),
   profile:await registry.prepare(record),prepare});
 assert.ok(await opened.binding);
 assert.deepEqual(await peer.registered.activate(record.site_id),
   {status:"SITE_BUSY",site_id:record.site_id,reason:"LOGIN_IN_PROGRESS"});
 await viewer.page.locator('input[name="answer"]').fill("fixture-password");
 await viewer.page.getByRole("button",{name:"Continue"}).click();
 await viewer.page.getByRole("heading",{name:"Verification code"}).waitFor();
 await viewer.page.locator('input[name="answer"]').fill("314159");
 await viewer.page.getByRole("button",{name:"Continue"}).click();
 await viewer.page.getByRole("heading",{name:"Inventory"}).waitFor();
 assert.equal(await opened.verify(()=>viewer.returnControl()),true);
 primary=workspace.resolve(record.site_id,undefined,false).site;
 assert.deepEqual(await files(),[record.site_id+".enc"]);
 async function reconnect(){
   await client?.close();
   await server?.close();
   const binding=await primary.binding;
   ({server}=await createReadMcpServer(binding.proof,{workspace,primarySite:primary,browserUi:binding.ui,
     browserControlAvailable:binding.browserControlAvailable}));
   const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
   client=new Client({name:"ub14-session-state",version:"1"});
   await server.connect(serverTransport);
   await client.connect(clientTransport);
 }
 const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
 await reconnect();
 const firstPage=viewer.page;
 const end=Date.now()+10000;
 while(!firstPage.isClosed()&&Date.now()<end)await new Promise(resolve=>setTimeout(resolve,50));
 assert.equal(firstPage.isClosed(),true);
 await reconnect();
 const restored=await call("browser_navigate",{site_id:record.site_id,surface:"page",path:"/inventory"});
 assert.equal(restored.status,"OK");
 await viewer.page.getByRole("heading",{name:"Inventory"}).waitFor();
 assert.equal(app.state.completedSignIns,1);

 idleTtlMs=60000;
 await client.close();
 await server.close();
 await workspace.close();
 await freshWorkspace();
 assert.equal((await workspace.registered.activate(record.site_id)).auth_state,"ready");
 await viewer.page.getByRole("heading",{name:"Inventory"}).waitFor();
 assert.equal(app.state.completedSignIns,1);

 primary=workspace.resolve(record.site_id,undefined,false).site;
 await reconnect();
 const aPage=viewer.page;
 assert.equal((await peer.registered.activate(record.site_id)).auth_state,"ready");
 const bPage=viewer.page;
 assert.notEqual(aPage,bPage);
 assert.equal(aPage.isClosed(),false);
 assert.equal(app.state.completedSignIns,1);
 const bBinding=await peer.resolve(record.site_id,undefined,false).site.binding;
 const aNavigation=await call("browser_navigate",{site_id:record.site_id,surface:"page",path:"/inventory?connection=a"});
 assert.equal(aNavigation.status,"OK");
 assert.equal(new URL(aPage.url()).search,"?connection=a");
 assert.equal(new URL(bPage.url()).search,"");
 assert.equal(bBinding.browserControlAvailable(),true);
 assert.equal(await aPage.evaluate(async()=> (await fetch("/fixture-logout",{method:"POST"})).status),204);
 assert.equal((await call("logout",{site_id:record.site_id})).status,"OK");
 assert.deepEqual(await files(),[]);
 assert.equal(bPage.isClosed(),true);
 assert.equal(peer.authStatus(record.site_id).state,"closed_logout");
 const signedOut=await call("browser_navigate",{site_id:record.site_id,surface:"page",path:"/inventory"});
 assert.equal(signedOut.status,"AUTH_REQUIRED");
 assert.ok(signedOut.login_url);
 assert.deepEqual(await files(),[]);
});

test("UB01 A01–A05 action outcomes distinguish routes, documents, no-ops and selection readback",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({ui},viewer)=>{
   const page=viewer.page;
   await page.goto(app.origin+"/document-links");
   await page.evaluate(()=>{
    document.body.insertAdjacentHTML("beforeend",`
      <button id="noop">Do nothing</button>
      <button id="navigate">New document</button>
      <button id="spa" role="tab" aria-selected="false">SPA tab</button>
      <select aria-label="Reverting option"><option>First</option><option>Second</option></select>`);
    document.querySelector("#navigate").onclick=()=>location.assign("/preferences");
    document.querySelector("#spa").onclick=event=>{
     history.pushState({}, "", "/same-document");
     event.currentTarget.setAttribute("aria-selected","true");
    };
    document.querySelector("select").onchange=event=>{
     const select=event.currentTarget;
     setTimeout(()=>{select.selectedIndex=0;},25);
    };
   });
   assert.equal(await viewer.returnControl(),true);
   const noop=await act(ui,"button","Do nothing","click");
   assert.equal(noop.status,"OK");
   assert.equal(noop.data.outcome,"DISPATCHED");
   for(const key of ["document_changed","route_changed","dom_changed","loading"])
    assert.equal(noop.data.outcome_facts[key],false,key+" "+JSON.stringify(noop.data));
   const option=await act(ui,"combobox","Reverting option","choose",{text:"Second"});
   assert.equal(option.status,"OUTCOME_UNVERIFIED");
   assert.equal(option.data.outcome_facts.selected_confirmed,false);
   const route=await act(ui,"tab","SPA tab","select");
   assert.equal(route.status,"OK",JSON.stringify(route));
   assert.equal(route.data.outcome_facts.route_changed,true);
   assert.equal(route.data.outcome_facts.document_changed,false);
   assert.equal(route.data.outcome_facts.selected_confirmed,true);
   const full=await act(ui,"button","New document","click");
   assert.equal(full.status,"OK",JSON.stringify(full));
   assert.equal(full.data.outcome_facts.document_changed,true);
  });
 }finally{await app.close();}
});

test("UB02 a click whose request the target refuses and a refused open preserve the page without reloading the source",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  const session=await openSession(app);
  try{
   const {page,ui}=session;
   await page.addInitScript(()=>{
    if(location.pathname==="/document-links")sessionStorage.loads=Number(sessionStorage.loads??0)+1;
   });
   await page.goto(app.origin+"/document-links");
   session.setPhase("AI");
   await page.evaluate(()=>{
    const button=document.createElement("button");
    button.textContent="Save draft";
    button.onclick=()=>{
     history.pushState({}, "", "/document-links?draft=1");
     void fetch("/unreviewed",{method:"POST"}).catch(()=>{});
    };
    document.body.append(button);
   });
   const clicked=await act(ui,"button","Save draft","click");
   assert.equal(clicked.status,"OK");
   assert.equal(clicked.data.outcome_facts.route_changed,true);
   assert.equal(page.url(),app.origin+"/document-links?draft=1");
   assert.equal(await page.evaluate(()=>sessionStorage.loads),"1");
   await page.route("**/denied-403",async route=>{
    await route.fulfill({status:403,body:"Denied"});
   });
   const result=await act(ui,"link","Owner report","open");
   assert.equal(result.status,"OK");
   assert.equal(page.url(),app.origin+"/denied-403");
   assert.equal(await page.evaluate(()=>sessionStorage.loads),"1");
  }finally{await session.close();}
 }finally{await app.close();}
});

test("UB04 readiness stays loading through a 1.5 second mutation burst",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
  await withUniversalBinding(app,async({ui},viewer)=>{
   const page=viewer.page;
   await page.goto(app.origin+"/preferences");
   assert.equal(await viewer.returnControl(),true);
   await page.evaluate(()=>{
    let changes=0;
    const timer=setInterval(()=>{
     document.body.dataset.changes=++changes;
     if(changes===30)clearInterval(timer);
    },50);
   });
   const args={target:{surface:"page"},witnesses:[{role:"heading",name:"Preferences"}]};
   assert.equal((await ui.ready({...args,wait_ms:600})).data.state,"STILL_LOADING");
   assert.equal((await ui.ready({...args,wait_ms:5000})).data.state,"READY");
   assert.equal(await page.locator("body").getAttribute("data-changes"),"30");
  });
 }finally{await app.close();}
});

test("UB01 dense and virtualized tables stay readable through the universal binding",{timeout:60000},async t=>{
 const app=await startApp("a");
 try{
   await withUniversalBinding(app,async({ui},viewer)=>{
     assert.equal(await viewer.returnControl(),true);
     assert.equal((await ui.navigate({surface:"page",path:"/adaptive-table"})).status,"OK");
     for(const view of ["compact","interactive"]){
       const observed=await ui.observe({view});
       assert.equal(observed.status,"OK");
       if(view==="compact")assert.deepEqual(observed.data.items,[]);
       assert.equal(observed.data.truncated,true);
       assert.equal(observed.data.reason,view==="interactive"?"viewport_scope":"dense_page");
       assert.ok(observed.data.counts.dom_nodes>6000);
       t.diagnostic(JSON.stringify({view,dom_nodes:observed.data.counts.dom_nodes,snapshot_ms:observed.data.snapshot_ms}));
     }
     await assertDenseParity(t,viewer.page,ui);
     const overview=await ui.observe({view:"overview"});
     assert.equal(overview.status,"OK");
     assert.equal(overview.data.counts.tables,1);
     assert.ok(overview.data.headings.some(heading=>heading.text==="Sensor inventory"));
     let result=await ui.observe({view:"rows"});
     assert.equal(result.status,"OK");
     assert.equal(result.data.rows.length,50);
     assert.deepEqual(result.data.columns,["Sensor"]);
     let index=0;
     for(;;){
       const {rows,row_cursor,total_rows,truncated,complete}=result.data;
       assert.equal(total_rows,3000);
       assert.equal(truncated,!complete);
       for(const row of rows){
         assert.deepEqual(row,{row_index:index,cells:[`sensor-${index}`]});
         index++;
       }
       if(complete){
         assert.equal(row_cursor,null);
         break;
       }
       assert.ok(row_cursor);
       result=await ui.observe({view:"rows",row_cursor,limit:200});
       assert.equal(result.status,"OK");
     }
     assert.equal(index,3000);
     const old=(await ui.observe({view:"rows"})).data.row_cursor;
     assert.equal((await ui.navigate({surface:"page",path:"/adaptive-window"})).status,"OK");
     assert.deepEqual(await ui.observe({view:"rows",row_cursor:old}),{status:"STALE_REFERENCE",data:{reason:"observation_changed"}});
     // A refused row continuation says why in fixed words, so a stale cursor on a live page can be diagnosed from evidence.
     const refused=browserDiagnosticsFor(viewer.page).findLast(event=>event.kind==="cursor_stale");
     assert.ok(refused&&["cursor_replaced","observation_changed"].includes(refused.cause),JSON.stringify(refused));
     assert.equal(await ui.observe({view:"rows",row_cursor:"00000000-0000-4000-8000-000000000000"}).then(result=>result.status),"STALE_REFERENCE");
     assert.equal(browserDiagnosticsFor(viewer.page).findLast(event=>event.kind==="cursor_stale").cause,"cursor_replaced");
     const window=await ui.observe({view:"rows"});
     assert.equal(window.status,"OK");
     assert.equal(window.data.total_rows,1000);
     assert.equal(window.data.rows.length,8);
     assert.equal(window.data.virtualized,true);
     assert.equal(window.data.complete,false);
     assert.equal(window.data.truncated,true);
     assert.equal(window.data.row_cursor,null);
   });
 }finally{await app.close();}
});

test("G02 T05 credential-only observation is refused except for overview",{timeout:60000},async()=>{
 const app=await startApp("a");
 try{
   await withUniversalBinding(app,async({ui},viewer)=>{
     assert.equal(await viewer.returnControl(),true);
     const outputs=[await ui.navigate({surface:"page",path:"/b4-credential-only"})];
     assert.equal(outputs[0].status,"OK");
     const opaque="a".repeat(36);
     for(const view of ["interactive","compact","rows","content","region"]){
       const result=await ui.observe({view,...(view==="region"?{revision:opaque,ref:opaque}:{})});
       outputs.push(result);
       assert.deepEqual(result,{status:"FORBIDDEN"},view);
     }
     const overview=await ui.observe({view:"overview"});
     outputs.push(overview);
     assert.equal(overview.status,"OK");
     assert.equal(overview.data.counts.credential_fields,1);
     assert.doesNotMatch(JSON.stringify(outputs),/b4-only-canary/u);
   });
 }finally{await app.close();}
});

test("G02 T07 registered binding distinguishes mixed settings, dominant login and 401",{timeout:60000},async t=>{
 const app=await startApp("a");
 try{
   await withUniversalBinding(app,async(binding,viewer)=>{
     const {ui}=binding;
     assert.equal(await viewer.returnControl(),true);
     const outputs=[];
     const navigate=async path=>{
       const result=await ui.navigate({surface:"page",path});
       outputs.push(result);
       return result;
     };
     assert.equal((await navigate("/b4-settings")).status,"OK");
     const observed=await ui.observe({view:"interactive"});
     outputs.push(observed);
     assert.equal(observed.status,"OK");
     assert.equal(observed.data.credential_fields,1);
     const item=observed.data.items.find(entry=>entry.name==="Setting 4");
     assert.ok(item?.ref);
     const acted=await ui.act_ref({kind:"click",revision:observed.data.revision,ref:item.ref});
     outputs.push(acted);
     assert.equal(acted.status,"OK");
     assert.equal(await viewer.page.getByRole("button",{name:"Setting 4"}).getAttribute("data-clicked"),"1");
     const captured=await ui.capture({kind:"viewport"});
     outputs.push(captured);
     assert.equal(captured.status,"OK");
     assert.equal(Object.hasOwn(captured.data,"masked")||Object.hasOwn(captured.data,"masked_regions"),false);
     const nativeShot=await viewer.page.screenshot({type:"png",scale:"device",animations:"disabled"});
     assert.equal(captured.data.sha256,createHash("sha256").update(nativeShot).digest("hex"),
       "a mixed settings page is captured exactly as Chromium renders it");
     const original=await binding.readArtifact(captured.data.id);
     assert.equal(original.status,"OK");
     assert.doesNotMatch(JSON.stringify(original.data.metadata),/b4-settings-canary/u);
     assert.equal(original.data.bytes.includes(Buffer.from("b4-settings-canary")),false);
     assert.equal(createHash("sha256").update(original.data.bytes).digest("hex"),captured.data.sha256);
     const preview=await ui.preview({});
     assert.equal(preview.status,"OK");
     assert.equal(Object.hasOwn(preview.data,"masked")||Object.hasOwn(preview.data,"masked_regions"),false);
     outputs.push(preview.data);
     const auth={status:"AUTH_REQUIRED",native_sign_in:true};
     assert.deepEqual(await navigate("/b4-dominant"),auth);
     const overview=await ui.observe({view:"overview"});
     outputs.push(overview);
     assert.equal(overview.status,"OK");
     assert.equal(overview.data.counts.credential_fields,1);
     // Emulate the human moving away from the login surface before the next AI call.
     await viewer.page.goto(app.origin+"/b4-settings");
     assert.deepEqual(await navigate("/b4-401"),auth);
     const diagnostics=browserDiagnosticsFor(viewer.page);
     assert.ok(diagnostics.some(event=>event.login_dominance?.credential_fields===1&&event.login_dominance.outside_controls===3));
     assert.ok(diagnostics.some(event=>event.login_dominance?.credential_fields===1&&event.login_dominance.outside_controls===5));
     assert.doesNotMatch(JSON.stringify({outputs,diagnostics}),/b4-(?:dominant|settings|401)-canary/u);
     t.diagnostic(JSON.stringify(diagnostics));
   },{registeredSite:true});
 }finally{await app.close();}
});

test("UB16 a signed-in Chromium session goes to the person and back three times with the same page, URL, state and one sign-in",{timeout:90000},async t=>{
 const app=await startApp("a",undefined,{signIn:true,host:"127.0.0.1"});
 let viewer,reauthViewer;
 const lease={revoke:async()=>true,close:async()=>{}};
 const binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:new URL(app.origin).hostname,
  generic:true,loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:600000,onClosed(){},
  attachHuman:async options=>{viewer=options;return lease;},
  attachReauthentication:async options=>{reauthViewer=options;return {...lease,url:"https://service.test/native-login/"+randomUUID()+"/"};}});
 // The browser goes first: the app server waits for its keep-alive connections.
 t.after(async()=>{await binding.dispose();await app.close();});
 const page=viewer.page;
 await page.locator('input[name="answer"]').fill("fixture-password");
 await page.getByRole("button",{name:"Continue"}).click();
 await page.getByRole("heading",{name:"Verification code"}).waitFor();
 await page.locator('input[name="answer"]').fill("314159");
 await page.getByRole("button",{name:"Continue"}).click();
 await page.waitForURL(url=>url.pathname==="/inventory"||url.pathname==="/catalog");
 assert.equal(await viewer.returnControl(),true);
 await page.evaluate(()=>{window.__kept="same page";sessionStorage.setItem("kept","yes");});
 const url=page.url();
 const contexts=page.context().browser()?.contexts().length;
 for(let round=1;round<=3;round++){
  assert.equal(binding.browserControlAvailable(),true,"the AI has control before round "+round);
  const link=await binding.reauthenticate(async handBack=>handBack());
  assert.match(link,/\/native-login\//u);
  assert.equal(binding.browserControlAvailable(),false,"the AI is stopped while the person controls it");
  assert.equal(reauthViewer.page,page,"the person controls the very same page");
  await page.evaluate(()=>{window.__manual=(window.__manual??0)+1;});
  assert.equal(await reauthViewer.returnControl(),true,"round "+round);
  assert.equal(binding.browserControlAvailable(),true);
  assert.equal(page.url(),url,"same URL");
  assert.deepEqual(await page.evaluate(()=>[window.__kept,sessionStorage.getItem("kept"),window.__manual]),["same page","yes",round]);
  assert.equal(page.context().browser()?.contexts().length,contexts,"no second browser context");
 }
 assert.equal(app.state.completedSignIns,1,"nothing was signed in again");
});

test("UB14 C13 one sign-in survives browser reuse and restart until the application rejects it",{timeout:120000},async t=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-expired-fixture-"));
 const app=await startApp("a",undefined,{signIn:true});
 const member="fixture",resource="https://service.test/mcp";
 let owner="fixture-connection";
 const validateSite=async origin=>({origin,pin:app.pin,connectAddress:"127.0.0.1",source:"ca"});
 const registry=createSiteRegistry({directory:join(directory,"registry"),dpPolicy:{validateSite},identity:()=>member});
 const {sites:[record]}=await registry.add(member,[{kind:"generic",origin:app.origin}]);
 const stateDirectory=join(directory,"state"),diagnostics=[];
 let workspace,viewer,client,server,primary;
 t.after(async()=>{
  await client?.close();await server?.close();await workspace?.close();await app.close();
  await rm(directory,{recursive:true,force:true});
 });
 const prepare=async({profile,signal,onEnded,beforeIdleClose,restoreState,onRestoreResult,onViewer})=>openBinding({
  origin:profile.origin,pin:profile.pin,connectAddress:profile.connectAddress,generic:true,registeredSite:true,signal,
  loginTtlMs:20000,sessionTtlMs:null,idleTtlMs:4000,onClosed:onEnded,beforeIdleClose,restoreState,onRestoreResult,
  attachHuman:async lease=>{
   viewer=lease;
   onViewer?.(new URL("/native-login/"+randomUUID()+"/",resource).href);
   return {revoke:async()=>true,close:async()=>{}};
  }});
 async function freshWorkspace(){
  const sessionPersistence=await openSessionPersistence({directory:stateDirectory,registry,memberIds:()=>[member],periodicMs:30000,maxAgeMs:60000,onDiagnostic:event=>diagnostics.push(event)});
  workspace=createBrowserWorkspace({owner,member,resource,registry,sessionPersistence,prepareRegistered:prepare,siteLifecycle:true});
 }
 async function reconnect(){
  await client?.close();await server?.close();
  const binding=await primary.binding;
  ({server}=await createReadMcpServer(binding.proof,{workspace,primarySite:primary,browserUi:binding.ui,
   browserControlAvailable:binding.browserControlAvailable}));
  const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
  client=new Client({name:"ub14-expired-login",version:"1"});
  await server.connect(serverTransport);await client.connect(clientTransport);
 }
 const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
 const stable=()=>workspace.registered.loginLink(record.site_id);
 const assertStable=result=>{
  assert.ok(["AUTH_REQUIRED","HUMAN_CONTROL"].includes(result.status),JSON.stringify(result));
  const given=result.login_url??result.control_url;
  assert.equal(given,stable(),JSON.stringify(result));
  assert.doesNotMatch(given,/\/native-login\/[0-9a-f-]{36}\/$/u,"never the address of a viewer that may already be gone");
  const link=new URL(given);
  assert.equal(link.pathname,"/native-login/site-add");
  assert.equal(link.searchParams.get("site_id"),record.site_id);
 };
 const signIn=async()=>{
  await viewer.page.locator('input[name="answer"]').fill("fixture-password");
  await viewer.page.getByRole("button",{name:"Continue"}).click();
  await viewer.page.getByRole("heading",{name:"Verification code"}).waitFor();
  await viewer.page.locator('input[name="answer"]').fill("314159");
  await viewer.page.getByRole("button",{name:"Continue"}).click();
  await viewer.page.getByRole("heading",{name:"Inventory"}).waitFor();
 };

 await freshWorkspace();
 const activation=await workspace.registered.activate(record.site_id);
 const opened=workspace.beginSite({connection:owner,member,request:new URL(activation.login_url).searchParams.get("request"),
  profile:await registry.prepare(record),prepare});
 assert.ok(await opened.binding);
 await signIn();
 assert.equal(await opened.verify(()=>viewer.returnControl()),true);
 primary=workspace.resolve(record.site_id,undefined,false).site;
 await reconnect();
 const site={site_id:record.site_id};
 const expectReady=async()=>{
  const result=await call("site_login",site);
  assert.equal(result.auth_state,"ready",JSON.stringify(result));
  assert.equal(result.login_url,undefined);
  const navigation=await call("browser_navigate",{...site,surface:"page",path:"/inventory"});
  assert.equal(navigation.status,"OK",JSON.stringify(navigation));
  assert.equal(navigation.login_url,undefined);
 };
 await expectReady();
 await expectReady();

 assert.equal(workspace.suspend(),true);
 owner="replacement";
 assert.equal(await workspace.adopt({owner,member,matches:()=>true}),true);
 await reconnect();
 await expectReady();

 assert.equal((await call("site_close",site)).status,"OK");
 await expectReady();

 await client.close();await server.close();await workspace.close();
 client=server=undefined;
 await freshWorkspace();
 await reconnect();
 await expectReady();

 const firstPage=viewer.page;
 const end=Date.now()+10000;
 while(!firstPage.isClosed()&&Date.now()<end)await new Promise(resolve=>setTimeout(resolve,50));
 assert.equal(firstPage.isClosed(),true,"the idle session was closed and its login saved");

 await reconnect();
 await expectReady();
 assert.deepEqual(diagnostics.filter(row=>["LOADED","RESTORED"].includes(row.outcome)).map(row=>row.outcome),
  ["LOADED","RESTORED","LOADED","RESTORED","LOADED","RESTORED"]);
 assert.deepEqual(diagnostics.filter(row=>row.outcome==="LOGIN_REQUIRED").map(row=>row.reason),["ABSENT"]);
 assert.equal(app.state.completedSignIns,1);
 assert.equal((await call("site_close",site)).status,"OK");

 // The application stops accepting the saved login: restoring it shows the sign-in form (RESTORE_FAILED sign_in_form).
 app.state.rejectSessions=true;
 await reconnect();
 const expired=await call("browser_navigate",{site_id:record.site_id,surface:"page",path:"/inventory"});
 assertStable(expired);
 assert.equal(diagnostics.findLast(row=>row.outcome==="LOGIN_REQUIRED")?.reason,"sign_in_form");
 assert.equal(app.state.completedSignIns,1);
 assertStable(await call("browser_observe",{site_id:record.site_id,view:"overview"}));
 // Following that one link reaches the single live viewer, which shows the application's sign-in screen.
 const reached=await workspace.registered.activate(record.site_id);
 assert.match(reached.login_url,/\/native-login\/[0-9a-f-]{36}\/$/u);
 await viewer.page.locator('input[name="answer"]').waitFor();
 assert.equal((await call("site_login",{site_id:record.site_id})).login_url,stable());

 // The service restarts with the login still expired: the site is not signed in, its one link is unchanged and a viewer is open.
 await client.close();await server.close();await workspace.close();
 client=server=undefined;
 await freshWorkspace();
 const afterRestart=await workspace.registered.activate(record.site_id);
 assert.notEqual(afterRestart.auth_state,"ready");
 assert.match(afterRestart.login_url,/\/native-login\/|request=/u,"a sign-in is open for the person");
 assert.equal(workspace.registered.loginLink(record.site_id),stable());
 assert.notEqual(workspace.registered.status(record.site_id).auth_state,"ready");
});

test("UB15 a site registered with an account opens the Universal Browser sign-in through the production controller",{timeout:90000},async t=>{
 // Regression for the Native Login URL that answered "Site could not be opened": a registry record with kind dp reached the
 // allocator as a non-generic request, which the single Universal Browser profile refuses before any browser starts.
 const directory=await mkdtemp(join(tmpdir(),"isoc-dp-kind-fixture-"));
 const app=await startApp("a",undefined,{signIn:true});
 const member="fixture",resource="https://service.test/mcp";
 // The fixture application has a self-signed certificate, so its pin is the operator-approved one.
 const target=async origin=>({origin,pin:app.pin,connectAddress:"127.0.0.1",source:"operator"});
 const registry=createSiteRegistry({directory:join(directory,"registry"),dpPolicy:{validate:target,validateSite:target},identity:()=>member});
 const {sites:[record]}=await registry.add(member,[{kind:"dp",origin:app.origin,account:"fixture-account"}]);
 let requested,signInPage;
 // The real allocator, observed only to see what the controller asked it for and which page it handed to the person.
 const observedBinding=async options=>{
   requested=options;
   return openBinding({...options,attachHuman:async lease=>{signInPage=lease.page;return options.attachHuman(lease);}});
 };
 const controller=createPlaywrightController({resource,loginTtlMs:20000,sessionTtlMs:null,idleTtlMs:4000,
   authorizeOwner:async()=>member,publishLogin:async()=>true,ownerChannelReady:async()=>true,admit:async()=>null,
   siteConsent:()=>()=>{},registry,openBinding:observedBinding});
 let binding;
 t.after(async()=>{
   await binding?.dispose();
   await controller.close();
   await app.close();
   await rm(directory,{recursive:true,force:true});
 });
 const profile=await registry.prepare(record);
 assert.equal(record.kind,"dp");
 assert.equal(profile.generic,false,"the registry still describes the record as an account site");
 let viewerUrl;
 binding=await controller.prepareRegistered({profile,owner:member,signal:new AbortController().signal,onEnded:()=>{},
   onViewer:url=>{viewerUrl=url;},verify:async()=>true});
 assert.ok(binding,"a sign-in browser is opened for the account site");
 assert.match(viewerUrl,/^https:\/\/service\.test\/native-login\/[0-9a-f-]{36}\/$/u);
 assert.equal(requested.generic,true,"the browser is always the Universal Browser");
 assert.equal(requested.account,undefined,"the account is not handed to the browser");
 assert.equal(requested.origin,app.origin);
 assert.equal(new URL(signInPage.url()).origin,app.origin,"the person is shown the application itself");
});

test("UB16 an account site signs in and hands control back through the production controller",{timeout:90000},async t=>{
 // The same hand-back as UB14, for a record of kind dp, opened by the controller the service uses.
 const directory=await mkdtemp(join(tmpdir(),"isoc-dp-kind-handback-"));
 const app=await startApp("a",undefined,{signIn:true});
 const member="fixture",resource="https://service.test/mcp",owner="fixture-connection";
 const target=async origin=>({origin,pin:app.pin,connectAddress:"127.0.0.1",source:"operator"});
 const registry=createSiteRegistry({directory:join(directory,"registry"),dpPolicy:{validate:target,validateSite:target},identity:()=>member});
 const {sites:[record]}=await registry.add(member,[{kind:"dp",origin:app.origin,account:"fixture-account"}]);
 let viewer,workspace;
 const controller=createPlaywrightController({resource,loginTtlMs:20000,sessionTtlMs:null,idleTtlMs:4000,
   authorizeOwner:async()=>member,publishLogin:async()=>true,ownerChannelReady:async()=>true,admit:async()=>null,
   siteConsent:()=>()=>{},registry,
   openBinding:async options=>openBinding({...options,attachHuman:async lease=>{viewer=lease;return options.attachHuman(lease);}})});
 t.after(async()=>{
   await workspace?.close();
   await controller.close();
   await app.close();
   await rm(directory,{recursive:true,force:true});
 });
 workspace=createBrowserWorkspace({owner,member,resource,registry,siteLifecycle:true,
   prepareRegistered:options=>controller.prepareRegistered({...options,owner:member,onViewer:()=>{}})});
 assert.equal(record.kind,"dp");
 const activation=await workspace.registered.activate(record.site_id);
 const opened=workspace.beginSite({connection:owner,member,request:new URL(activation.login_url).searchParams.get("request"),
   profile:await registry.prepare(record),prepare:options=>controller.prepareRegistered({...options,owner:member,onViewer:()=>{}})});
 assert.ok(await opened.binding);
 await viewer.page.locator('input[name="answer"]').fill("fixture-password");
 await viewer.page.getByRole("button",{name:"Continue"}).click();
 await viewer.page.getByRole("heading",{name:"Verification code"}).waitFor();
 await viewer.page.locator('input[name="answer"]').fill("314159");
 await viewer.page.getByRole("button",{name:"Continue"}).click();
 await viewer.page.getByRole("heading",{name:"Inventory"}).waitFor();
 assert.equal(await opened.verify(()=>viewer.returnControl()),true);
 assert.equal(workspace.registered.status(record.site_id).auth_state,"ready");
 assert.equal(app.state.completedSignIns,1);
});

test("C15 observes native sign-out without sending upstream traffic while idle",{timeout:60000},async t=>{
 const app=await startApp("a",undefined,{signIn:true});
 t.after(()=>app.close());
 for(const signal of ["navigation","response"]){
   let viewer,resolveEnd;
   const ended=new Promise(resolve=>{resolveEnd=resolve;});
   const binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",
     generic:true,registeredSite:true,loginTtlMs:20000,sessionTtlMs:null,onClosed:resolveEnd,
     attachHuman:async lease=>{viewer=lease;return {revoke:async()=>true,close:async()=>{}};}});
   try{
     const {page}=viewer;
     await page.locator('input[name="answer"]').fill("fixture-password");
     await page.getByRole("button",{name:"Continue"}).click();
     await page.getByRole("heading",{name:"Verification code"}).waitFor();
     await page.locator('input[name="answer"]').fill("314159");
     await page.getByRole("button",{name:"Continue"}).click();
     await page.getByRole("heading",{name:"Inventory"}).waitFor();
     await page.waitForLoadState("networkidle");
     assert.equal(await viewer.returnControl(),true);
     assert.equal((await binding.captureState()).upstreamExpiresAt,null);
     const requests=app.state.requests;
     await new Promise(resolve=>setTimeout(resolve,300));
     assert.equal(app.state.requests,requests);
     assert.equal(binding.browserControlAvailable(),true);
     // These two synthetic app events originate in the existing renderer.
     // One API call refused with 401 is not a sign-out: the site may refuse one resource while the session lives.
     await page.evaluate(()=>fetch("/fixture-session-401").then(r=>r.status)).catch(()=>{});
     await new Promise(resolve=>setTimeout(resolve,300));
     assert.equal(binding.browserControlAvailable(),true);
     if(signal==="navigation")
       void page.evaluate(()=>{location.assign("/fixture-password");}).catch(()=>{});
     else void page.evaluate(()=>{location.assign("/fixture-session-401");}).catch(()=>{});
     assert.equal(await ended,"UPSTREAM_SIGNED_OUT");
     assert.equal(binding.browserControlAvailable(),false);
   }finally{await binding.dispose();}
 }
});

test("C21 compact projection, point basis and capture limits on nested browser content",{timeout:60000},async t=>{
 const app=await startApp("a");
 t.after(()=>app.close());
 const artifacts=createSessionArtifacts({origin:app.origin,verify:async()=>({authenticated:true}),evictDelivered:true});
 t.after(()=>artifacts.close());
 const session=await openSession(app,{artifacts});
 t.after(()=>session.close());
 const {page,ui}=session;
 await page.goto(app.origin+"/");
 await page.setContent(`
   <h1>Workspace</h1>
   <nav aria-label="Actions" style="height:150px;overflow:auto">
     <ul role="menu"><li role="none"><button role="menuitem">First action</button>
       <ul role="menu"><li role="menuitem">Nested action</li></ul>
     </li></ul>
     <div style="cursor:pointer;width:130px;height:30px" onclick="this.dataset.used='yes'">Expand details</div>
     ${"<p>Scroll entry</p>".repeat(180)}
   </nav>
   <iframe srcdoc="<h2>Embedded panel</h2><button>Frame action</button>"></iframe>
 `);
 const compact=await ui.observe({view:"compact"});
 assert.equal(compact.status,"OK",JSON.stringify(compact));
 assert.ok(compact.data.items.some(item=>item.name==="Workspace"));
 let current=compact;
 let pointer=current.data.items.find(item=>item.clickable&&item.text==="Expand details");
 for(let count=0;!pointer&&current.data.next_cursor&&count<5;count++){
   current=await ui.observe({view:"compact",cursor:current.data.next_cursor});
   assert.equal(current.status,"OK",JSON.stringify(current));
   pointer=current.data.items.find(item=>item.clickable&&item.text==="Expand details");
 }
 assert.ok(pointer);
 const target=await ui.observe({view:"target",target:{role:"menuitem",name:"First action"}});
 assert.equal(target.status,"OK",JSON.stringify(target));
 const point=await ui.act_point({kind:"click",revision:target.data.revision,x:20,y:60});
 assert.equal(point.data?.reason,"viewport_observation_required");
 const ids=[];
 for(let index=0;index<8;index++){
   const capture=await ui.capture({kind:"viewport"});
   assert.equal(capture.status,"OK",JSON.stringify(capture));
   ids.push(capture.data.id);
   assert.equal((await artifacts.read(capture.data.id)).status,"OK");
 }
 assert.equal((await artifacts.read(ids[0])).status,"OK");
 const ninth=await ui.capture({kind:"viewport"});
 assert.deepEqual(ninth.data.evicted_artifact_ids,[ids[1]]);
 await page.locator("body").evaluate(body=>{body.style.minHeight="20000px";});
 const oversized=await ui.capture({kind:"full_page"});
 assert.equal(oversized.status,"CAPTURE_LIMIT");
 assert.ok(oversized.data.height_pixels>=20000);
 assert.equal(oversized.data.max_tiles,12);
});

test("C21 site switching preserves live page IDs and reads wait for Chromium navigation",{timeout:60000},async t=>{
 const resource="https://service.test/mcp",member="fixture",owner="connection";
 const opens=[];
 for(const [variant,host] of [["a","127.0.0.1"],["b","127.0.0.2"]]){
   const app=await startApp(variant,undefined,{host});
   t.after(()=>app.close());
   const session=await openSession(app);
   t.after(()=>session.close());
   opens.push({app,session,profile:{site_id:randomUUID(),alias:variant,origin:app.origin,kind:"generic",generic:true},page:randomUUID()});
   await session.page.goto(app.origin+app.cfg.start);
 }
 const records=opens.map(entry=>entry.profile);
 const registry={list:()=>records,changing:()=>false,select:(_member,id)=>{
   const site=records.find(record=>record.site_id===id);
   return site?{status:"OK",site}:{status:"SITE_UNAVAILABLE"};
 }};
 const workspace=createBrowserWorkspace({owner,member,resource,registry});
 t.after(()=>workspace.close());
 for(const {profile,page,session} of opens){
   const {login_url}=await workspace.registered.activate(profile.site_id);
   const opened=workspace.beginSite({connection:owner,member,profile,request:new URL(login_url).searchParams.get("request"),
     prepare:()=>({browserControlAvailable:()=>!session.page.isClosed(),ui:session.ui,
       listPages:()=>session.page.isClosed()?[]:[{id:page,ui:session.ui}],dispose:async()=>{}})});
   assert.equal(await opened.verify(),true);
 }
 const [first,second]=opens;
 const primary=workspace.resolve(first.profile.site_id,first.page,true).site;
 const {server}=await createReadMcpServer(null,{workspace,primarySite:primary,browserUi:first.session.ui,
   browserControlAvailable:()=>true});
 const [clientSide,serverSide]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"c21-switch",version:"1"});
 t.after(async()=>{await client.close();await server.close();});
 await server.connect(serverSide);
 await client.connect(clientSide);
 const call=async(name,args)=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
 for(const {profile} of [first,second,first])
   assert.equal((await call("site_login",{site_id:profile.site_id})).auth_state,"ready");
 const held=Promise.withResolvers(),release=Promise.withResolvers();
 const path=first.app.cfg.start+"?c21=1";
 await first.session.page.route(first.app.origin+path,async route=>{
   held.resolve();
   await release.promise;
   await route.continue();
 });
 const navigating=call("browser_navigate",{page_id:first.page,surface:"page",path});
 await held.promise;
 const reading=call("browser_observe",{page_id:first.page,view:"compact"});
 try{
   const busy=await call("browser_navigate",{page_id:first.page,surface:"page",path:first.app.cfg.start});
   assert.equal(busy.status,"BROWSER_BUSY");
   assert.match(busy.data.hint,/reobserve/u);
 }finally{release.resolve();}
 assert.equal((await navigating).status,"OK");
 const result=await reading;
 assert.equal(result.status,"OK",JSON.stringify(result));
 assert.equal(result.page_id,first.page);
 assert.equal(new URL(first.session.page.url()).search,"?c21=1");
 await first.session.page.close();
 const status=await call("auth_status",{site_id:first.profile.site_id});
 assert.equal(status.auth_state,"unavailable");
 assert.equal(status.session_state,"unavailable");
});
