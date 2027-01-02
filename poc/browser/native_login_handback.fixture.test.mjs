// C04: Return control must never overtake input that is still queued or unacknowledged in the viewer tab.
// Real Chromium on both sides, synthetic product page only; nothing here talks to a real DP.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic product</title>
<body style="font:20px sans-serif;margin:30px"><input id="user" autocomplete="off" style="font-size:20px;width:260px"><script>user.focus();</script>`;

async function harness(run){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app),controller=new AbortController();
 // The product receives an input at once, but the acknowledgement for the first one reaches the tab late.
 const hooks={firstAckDelayMs:0};
 app.use((req,res,next)=>{
  if(req.method==="POST"&&req.url.endsWith("/input")&&hooks.firstAckDelayMs>0){
   const delay=hooks.firstAckDelayMs;hooks.firstAckDelayMs=0;
   const end=res.end.bind(res);
   res.end=(...args)=>{setTimeout(()=>end(...args),delay);return res;};
  }
  next();
 });
 let browser,channel;
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
  const productContext=await browser.newContext({viewport:{width:1024,height:640}});
  const product=await productContext.newPage();
  await product.setContent(productHtml);
  const returns=[];
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,
   returnControl:async()=>{returns.push(await product.locator("#user").inputValue());return true;}});
  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1280,height:1000}});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  await view.goto(origin+"/native-login/"+lease.id+"/");
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
  await waitForSettledViewer(view,product);
  // Focus the product's field through the viewer, exactly like a person.
  const box=await product.locator("#user").boundingBox();
  const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {left:r.left,top:r.top,width:r.width,height:r.height};});
  const source=product.viewportSize();
  await view.mouse.click(shot.left+(box.x+box.width/2)*shot.width/source.width,shot.top+(box.y+box.height/2)*shot.height/source.height);
  await run({view,product,returns,hooks});
 }finally{
  controller.abort();
  await channel?.close();
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
 }
}

test("C04 Return control waits for an input whose acknowledgement is slower than five seconds, so the last keystroke reaches the page first",{timeout:60000},async()=>{
 await harness(async({view,product,returns,hooks})=>{
  hooks.firstAckDelayMs=7000;                         // the acknowledgement of the first input arrives after 7 s
  await view.keyboard.type("a");
  await view.keyboard.type("b");                      // queued behind the unacknowledged "a"
  await view.waitForFunction(()=>!document.getElementById("return").disabled,null,{timeout:15000});
  await view.locator("#return").click();
  await view.waitForFunction(()=>!document.getElementById("notice").hidden,null,{timeout:45000});
  assert.deepEqual(returns,["ab"],"the hand-back happened after every typed key had reached the page");
  assert.equal(await product.locator("#user").inputValue(),"ab");
 });
});

test("C04 Return control stays pending and says why when a typed input is refused during the hand-back",{timeout:60000},async()=>{
 await harness(async({view,product,returns})=>{
  await view.keyboard.type("a");
  await view.waitForFunction(()=>!document.getElementById("return").disabled,null,{timeout:15000});
  await view.waitForTimeout(500);
  let refuse=true;
  await view.route("**/input",async route=>{
   if(refuse){await new Promise(resolve=>setTimeout(resolve,400));await route.abort();return;}
   await route.continue();
  });
  await view.keyboard.type("b");
  await view.locator("#return").click();
  await view.waitForFunction(()=>document.getElementById("missing").open&&/could not confirm that some text reached the page/i.test(document.getElementById("missing-text").textContent)&&!document.getElementById("return").disabled,null,{timeout:15000});
  assert.deepEqual(returns,[],"control was not handed back over a lost keystroke");
  assert.equal(await view.locator("#notice").isHidden(),true,"the viewer stays usable");
  refuse=false;
  await view.locator("#missing-return").click();
  await view.waitForFunction(()=>!document.getElementById("notice").hidden,null,{timeout:15000});
  assert.equal(returns.length,1);
  assert.equal(await product.locator("#user").inputValue(),"a");
 });
});
