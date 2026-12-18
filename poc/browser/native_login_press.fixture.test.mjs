// A person's press on the viewer's picture must become a click on the product page even when a new picture arrives
// between the mouse going down and coming up. The viewer used to swap the <img> element for every picture, and a
// browser fires no click when the element the button went down on has been removed: the press vanished (no focus, no
// press mark, nothing sent, no message). Real Chromium on both sides, synthetic product page only. The new picture is
// forced to arrive inside the press with an event the test waits for, not with timing.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic product</title>
<body style="font:20px sans-serif;margin:30px;background:#fff"><input id="user" autocomplete="off" style="font-size:20px;width:260px"><input id="other" style="font-size:20px;width:260px;display:block;margin-top:20px">`;

async function harness(run){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app),controller=new AbortController();
 let browser,channel;
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
  const product=await (await browser.newContext({viewport:{width:1024,height:640}})).newPage();
  await product.setContent(productHtml);
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1280,height:1000}});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  await view.goto(origin+"/native-login/"+lease.id+"/");
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
  await waitForSettledViewer(view,product);
  await run({view,product});
 }finally{
  controller.abort();
  await channel?.close();
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
 }
}

async function pointOn(view,product,selector){
 const box=await product.locator(selector).boundingBox();
 const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {left:r.left,top:r.top,width:r.width,height:r.height};});
 const source=product.viewportSize();
 return {x:shot.left+(box.x+box.width/2)*shot.width/source.width,y:shot.top+(box.y+box.height/2)*shot.height/source.height};
}

test("a press that spans a new picture still reaches the product page as a click",{timeout:60000},async()=>{
 await harness(async({view,product})=>{
  const point=await pointOn(view,product,"#user");
  await view.evaluate(()=>{window.__shown=document.getElementById("screen").src;});
  await view.mouse.move(point.x,point.y);
  await view.mouse.down();
  // The product page changes while the button is down; the press goes on once the viewer has shown that picture.
  await product.evaluate(()=>{document.body.style.background="#fde";});
  await view.waitForFunction(()=>document.getElementById("screen").src!==window.__shown,null,{timeout:15000});
  await view.mouse.up();
  await product.waitForFunction(()=>document.activeElement?.id==="user",null,{timeout:10000});
  assert.equal(await view.evaluate(()=>document.activeElement?.id),"capture","the viewer is ready for the person to type");
  // What follows the press is typed into the field the press reached.
  await view.keyboard.type("x");
  await product.waitForFunction(()=>document.getElementById("user").value==="x",null,{timeout:10000});
 });
});
