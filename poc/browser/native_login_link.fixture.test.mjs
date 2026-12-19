// Real Chromium: a sign-in link followed from another site (the assistant's page) reaches the target's viewer.
// The member console cookie is SameSite=Strict, so the first cross-site navigation arrives without it.
// Synthetic loopback only; no product credentials.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createMemberChannel,hashInvitation} from "../mcp/member_channel.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const pin="sha256//"+"A".repeat(43)+"=";
const code="a".repeat(40);
const viewerId="11111111-2222-3333-4444-555555555555";

async function listen(app,{key,cert}){
 const server=https.createServer({key,cert},app);
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 return server;
}

async function fixture(t,{beforeViewer,onActivate=()=>{}}={}){
 const cert=await createRelayCertificate();
 const directory=await mkdtemp(join(tmpdir(),"isoc-link-"));
 const gateway=express(),assistant=express();
 const gatewayServer=await listen(gateway,cert),assistantServer=await listen(assistant,cert);
 const origin="https://127.0.0.1:"+gatewayServer.address().port;
 // A different host name is a different site: following a link from here is a cross-site navigation.
 const assistantOrigin="https://localhost:"+assistantServer.address().port;
 const dpPolicy=createDpTargetPolicy({resolve:async()=>["8.8.8.8"],probe:async()=>({authorized:true,hostnameOk:true,pin})});
 const channel=createMemberChannel({origin,members:[{id:"alice",codeHash:hashInvitation(code)}],dpPolicy,registryDirectory:directory,
  genericEnabled:true,siteConsentEnabled:true,loginTtlMs:60000,maxSessions:4});
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:origin+"/mcp",registry:channel.registry,capacity:3});
 const [site]=(await channel.registry.add("alice",[{origin:"https://docs.example",alias:"Docs"}])).sites;
 const requests=[];
 const sites={start:()=>null,activate:(_m,id,reason,options)=>{
   onActivate();
   return workspace.registered.activate(id,reason,options);
  },
  ticket:(m,request)=>workspace.registered.ticket(m,request),
  has:workspace.hasRequest,decline:workspace.declineRequest,
  begin:(member,request,profile,prepare)=>workspace.beginSite({connection:"grant",member,request,profile,prepare})};
 channel.attachWorkingSites({status:(_m,id)=>workspace.registered.status(id),activate:sites.activate,close:async(_m,id)=>workspace.registered.close(id)});
 gateway.use((req,_res,next)=>{requests.push({path:req.path,query:req.query,cookie:!!req.headers.cookie});next();});
 const router=express.Router();
 router.use("/site-add",channel.siteConsent({sites,prepare:async input=>{
  await beforeViewer?.();
  input.onViewer(origin+"/native-login/"+viewerId+"/");
  return {browserControlAvailable:()=>true,dispose:async()=>{}};
 }}));
 router.get("/"+viewerId+"/",(_req,res)=>res.type("html").send("<!doctype html><h1 id=\"viewer\">target viewer</h1>"));
 router.use((_req,res,next)=>{res.locals.siteConsentEnabled=true;next();},channel.router);
 gateway.use("/native-login",router);
 const link=workspace.registered.loginLink(site.site_id).replace(/^https:\/\/service\.example/u,origin).replace(/^https:\/\/[^/]+/u,origin);
 assistant.get("/",(_req,res)=>res.type("html").send('<!doctype html><a id="open" href="'+link+'">Open the sign-in</a>'));
 const browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+cert.pin]});
 t.after(async()=>{
  await browser.close();await channel.close();await workspace.close();await rm(directory,{recursive:true,force:true});
  for(const server of [gatewayServer,assistantServer])await new Promise(resolve=>{server.closeAllConnections();server.close(resolve);});
 });
 return {browser,origin,assistantOrigin,link,requests,site};
}

async function signInConsole(context,origin){
 const page=await context.newPage();
 await page.goto(origin+"/native-login/member/");
 await page.getByLabel("Member").fill("alice");
 await page.getByLabel("Invitation code").fill(code);
 await page.getByRole("button",{name:"Sign in"}).click();
 await page.getByRole("heading",{name:/Signed in as alice/}).waitFor();
 return page;
}

test("a signed-in member who follows the link from the assistant's site lands on the target viewer",{timeout:40000},async t=>{
 const f=await fixture(t);
 const context=await f.browser.newContext({serviceWorkers:"block"});
 await signInConsole(context,f.origin);
 const from=await context.newPage();
 await from.goto(f.assistantOrigin+"/");
 f.requests.length=0;
 await from.locator("#open").click();
 await from.waitForURL(f.origin+"/native-login/"+viewerId+"/",{timeout:15000});
 assert.equal(await from.locator("#viewer").count(),1);
 const siteAdd=f.requests.filter(request=>request.path==="/native-login/site-add");
 assert.ok(siteAdd.length>=2,"the Strict cookie is absent on the cross-site hop, so one same-site hop follows: "+JSON.stringify(siteAdd));
 assert.equal(siteAdd[0].cookie,false,"the first cross-site request carries no member cookie");
 assert.equal(siteAdd.at(-1).cookie,true,"the same-site hop carries it");
 assert.equal(f.requests.some(request=>request.path==="/native-login/member/"),false,"the management page is never shown");
 await context.close();
});

test("a signed-out member signs in once on the link and lands on the target viewer, not the management page",{timeout:40000},async t=>{
 const f=await fixture(t);
 const context=await f.browser.newContext({serviceWorkers:"block"});
 const from=await context.newPage();
 await from.goto(f.assistantOrigin+"/");
 f.requests.length=0;
 await from.locator("#open").click();
 await from.getByLabel("Invitation code").waitFor({timeout:15000});
 assert.equal(await from.getByText("Registered sites").count(),0);
 await from.getByLabel("Member").fill("alice");
 await from.getByLabel("Invitation code").fill(code);
 await Promise.all([from.waitForURL(f.origin+"/native-login/"+viewerId+"/",{timeout:15000}),from.getByRole("button",{name:"Sign in"}).click()]);
 assert.equal(await from.locator("#viewer").count(),1);
 assert.equal(f.requests.some(request=>request.path==="/native-login/member/"),false,"no stop on the management page");
 await context.close();
});

test("C21 concurrent direct-link tabs reach the same pending sign-in viewer",{timeout:40000},async t=>{
 const started=Promise.withResolvers(),release=Promise.withResolvers(),secondActivation=Promise.withResolvers();
 let launches=0;
 const f=await fixture(t,{beforeViewer:()=>{
   launches++;
   started.resolve();
   return release.promise;
 },onActivate:()=>{if(launches)secondActivation.resolve();}});
 const context=await f.browser.newContext({serviceWorkers:"block"});
 await signInConsole(context,f.origin);
 const first=await context.newPage(),second=await context.newPage();
 // Start from the same site so these requests carry the already-established member session.
 await Promise.all([first,second].map(page=>page.goto(f.origin+"/native-login/member/")));
 const opening=first.goto(f.link);
 await started.promise;
 const concurrent=second.goto(f.link);
 await secondActivation.promise;
 release.resolve();
 await Promise.all([opening,concurrent]);
 const expected=f.origin+"/native-login/"+viewerId+"/";
 assert.equal(first.url(),expected);
 assert.equal(second.url(),expected);
 assert.equal(launches,1);
 await context.close();
});
