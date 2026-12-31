import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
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
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {fixtureBrowserCa} from "./fixture_browser_ca.mjs";
import {startApp,startFixtureIdp} from "./generic_fixture_app.mjs";
import {existsSync,readdirSync,readFileSync} from "node:fs";
import {createReadMcpServer} from "../mcp/native_read_batch.mjs";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {InMemoryTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js";
import {ownProfile,openBinding,startPartner,openSession,find,act,withUniversalBinding} from "./generic_browser_session.mjs";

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
 assert.equal(await input(token,"stale opener input"),410,"the person has turned to another tab: it is not sent, and nobody is asked to send it again");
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
 assert.equal(await input(shown,"late closed tab input"),410);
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
 await page.locator("body").evaluate(body=>{body.style.minHeight="2000000px";});
 const oversized=await ui.capture({kind:"full_page"});
 assert.equal(oversized.status,"CAPTURE_LIMIT");
 assert.ok(oversized.data.height_pixels>=2000000);
 assert.equal(oversized.data.max_tiles,600);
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
