// G02-G05 and the Universal Browser against an independent web application that has no product adapter. Two revisions of the same
// application (different routes, resource names, labels and API paths) are served by the test; the product sources contain no route,
// label or control registration for either. Server-side counters prove effects; tool results alone are never the evidence. Not a real
// DP: real product effects stay separate (G06). Files and streams are in generic_files, sign-ins in generic_sessions.
import {assertDenseParity} from "./dense_projection_test_support.mjs";
import {errorContract} from "../mcp/error_contract.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";
import {test} from "node:test";
import {mkdtemp,rm} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {createSiteRegistry} from "../mcp/site_registry.mjs";
import assert from "node:assert/strict";
import https from "node:https";
import express from "../mcp/node_modules/express/index.js";
import {createHash} from "node:crypto";
import {chromium} from "playwright";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createPlaywrightController} from "../cert-verify/playwright_controller.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {browserDiagnosticsFor} from "./playwright_semantics.mjs";
import {startApp} from "./generic_fixture_app.mjs";
import {readdirSync,readFileSync} from "node:fs";
import {createReadMcpServer} from "../mcp/native_read_batch.mjs";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {InMemoryTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js";
import {ownProfile,openBinding,startPartner,openSession,find,act,withUniversalBinding} from "./generic_browser_session.mjs";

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
