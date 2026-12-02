// Real Chromium regression for the human login viewer. The channel unit test sets
// request headers by hand; this drives the shipped page in a browser so the real
// Origin, CSP (scripts, blob: frames, fetch), password-typed input and hand-back
// behavior are exercised end to end. Synthetic loopback only.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");

test("real Chromium can type into and hand back from the owner-scoped login viewer",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 const keys=[],texts=[];
 let handbacks=0,browser,channel;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
   app.use("/native-login",channel.router);
   const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>png,
     mouse:{click:async()=>{},wheel:async()=>{}},keyboard:{press:async key=>{keys.push(key);},insertText:async text=>{texts.push(text);}}};
   const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>{handbacks++;return true;}});
   browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   await context.addCookies([{name:"owner",value:"owner-a",url:origin}]);
   const view=await context.newPage();
   const base=origin+"/native-login/"+lease.id+"/";
   await view.goto(base);
   await view.waitForFunction(()=>{const image=document.getElementById("screen");return image?.naturalWidth>0;},null,{timeout:10000});
   assert.equal(await view.locator("#text").getAttribute("type"),"password");

   await view.locator("#text").fill("synthetic-entry");
   await view.getByRole("button",{name:"Send text"}).click();
   await view.waitForFunction(()=>document.getElementById("text").value==="","",{timeout:10000});
   await view.waitForTimeout(300);
   assert.deepEqual(texts,["synthetic-entry"]);
   assert.equal(await view.locator("#status").innerText(),"");

   await view.locator("#screen").focus();
   await view.keyboard.press("Enter");
   await view.waitForFunction(()=>document.getElementById("status").textContent==="","",{timeout:10000});
   assert.deepEqual(keys,["Enter"]);

   await view.getByRole("button",{name:"Return control"}).click();
   await view.waitForFunction(()=>document.getElementById("status").textContent!=="Returning control…"&&
     document.getElementById("status").textContent!=="",null,{timeout:10000});
   assert.equal(await view.locator("#status").innerText(),"Control returned. Continue in your assistant.");
   assert.equal(handbacks,1);

   // After hand-back the lease is closed: the same owner can no longer read frames or send input.
   const after=await view.evaluate(async()=>(await fetch("frame",{cache:"no-store"})).status);
   assert.equal(after,404);
 }finally{
   controller.abort();
   await channel?.close();
   await browser?.close();
   await new Promise(resolve=>server.close(resolve));
 }
});
