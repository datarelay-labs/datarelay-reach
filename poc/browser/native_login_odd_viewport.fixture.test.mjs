// Real Chromium on both sides. Audit minor from the stabilization batch: if the page's viewport has odd pixels, would the
// engine's even-sized frames never equal viewportSize(), so that every click carrying the picture size is refused with
// 412? Measured: no. The picture size the viewer sends equals the page viewport exactly, so odd viewports are clicked
// accurately, with the viewer's own window sizing the page first and also when that sizing is refused. Synthetic loopback only.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic desktop</title>
<body style="margin:0;font:20px sans-serif">
<button id="corner" style="position:fixed;right:20px;bottom:20px;width:120px;height:60px">corner</button>
<script>
window.clicks=[];
document.getElementById("corner").addEventListener("click",()=>window.clicks.push("corner"));
</script>`;

const scenarios=[
 {label:"the viewer sizes an odd page to its window",odd:{width:1281,height:721},refuseSizing:false},
 {label:"the page stays odd when sizing is refused (odd width and height)",odd:{width:1281,height:721},refuseSizing:true},
 {label:"the page stays odd when sizing is refused (odd height only)",odd:{width:1280,height:721},refuseSizing:true},
];

for(const {label,odd,refuseSizing} of scenarios)test("odd original viewport: "+label+", clicks land and a hand-back changes no size",{timeout:120000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 let browser,channel;
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});

  const productContext=await browser.newContext({viewport:odd});
  const product=await productContext.newPage();
  await product.setContent(productHtml);
  assert.deepEqual(product.viewportSize(),odd,"the product page starts with an odd viewport");
  let handbacks=0,viewAtHandback=null;
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,
    returnControl:async()=>{handbacks++;viewAtHandback=product.viewportSize();return true;}});

  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1920,height:1080},deviceScaleFactor:1});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  const inputStatuses=[];
  view.on("response",response=>{if(response.request().method()==="POST"&&response.url().endsWith("/input"))inputStatuses.push(response.status());});
  let refused=0;
  const sizingRefused=Promise.withResolvers();
  if(refuseSizing)await view.route("**/viewport",route=>{refused++;sizingRefused.resolve();return route.fulfill({status:422});});
  await view.goto(origin+"/native-login/"+lease.id+"/");

  let viewport;
  if(refuseSizing){
   await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:20000});
   // The viewer asks to size the page shortly after its picture is laid out; the click below is made once that request
   // has been refused, so the page really is odd when the person clicks.
   await sizingRefused.promise;
   viewport=product.viewportSize();
   assert.deepEqual(viewport,odd,"with sizing refused the page keeps its odd viewport");
  }else{
   viewport=await waitForSettledViewer(view,product);
   assert.ok(viewport.width%2===0&&viewport.height%2===0,"the viewer moves the page to an even viewport: "+JSON.stringify(viewport));
  }

  const box=await product.locator("#corner").boundingBox();
  const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height};});
  await view.mouse.click(shot.x+(box.x+box.width/2)*shot.width/viewport.width,shot.y+(box.y+box.height/2)*shot.height/viewport.height);
  await product.waitForFunction(()=>window.clicks.length===1,null,{timeout:10000});
  assert.deepEqual(await product.evaluate(()=>window.clicks),["corner"],"the click landed on the odd-viewport page");
  // The response event can trail the page-side click, so wait for it instead of reading the list once.
  for(const end=Date.now()+5000;!inputStatuses.includes(204)&&Date.now()<end;)await new Promise(resolve=>setTimeout(resolve,50));
  assert.ok(inputStatuses.includes(204)&&!inputStatuses.includes(412),"the click was accepted, not refused as stale: "+JSON.stringify(inputStatuses));
  if(refuseSizing)assert.ok(refused>0,"the viewer did ask to size the page and was refused, so the page really stayed odd");

  await view.locator("#return").click();
  const end=Date.now()+10000;
  while(handbacks===0&&Date.now()<end)await new Promise(resolve=>setTimeout(resolve,100));
  assert.equal(handbacks,1);
  assert.deepEqual(viewAtHandback,viewport,"the page stands as the person left it when the hand-back is verified");
 }finally{
  controller.abort();
  await browser?.close().catch(()=>{});
  await channel?.close().catch(()=>{});
  await new Promise(resolve=>server.close(resolve));
 }
});
