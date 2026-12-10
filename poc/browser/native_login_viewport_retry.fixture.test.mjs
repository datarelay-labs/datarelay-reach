// Real Chromium on both sides. The viewer asks the server for a viewport that matches the person's window. When that
// request fails for a passing reason (busy, rejected) the viewer must ask again on its own, even if the page never
// changes again; when the answer is "this browser cannot be resized" (422) or "this sign-in ended" (404) it must not.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";

async function withViewer(t,{failures=[],window={width:1600,height:900},onInput},body){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController(),posts=[];
 let browser,channel;
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
  // Failures are injected in front of the real route; everything after them reaches the real server.
  app.use("/native-login",(req,res,next)=>{
   if(req.method==="POST"&&req.path.endsWith("/viewport")){
    posts.push(Date.now());
    const status=failures[posts.length-1];
    if(status)return res.sendStatus(status);
   }
   next();
  });
  const inputs=[];
  app.use("/native-login",express.json({limit:"16kb"}),(req,res,next)=>{
   if(req.method==="POST"&&req.path.endsWith("/input")){
    inputs.push(req.body?.kind);
    if(onInput)return onInput(req,res,next);
   }
   next();
  });
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
  const product=await (await browser.newContext({viewport:{width:1280,height:720}})).newPage();
  await product.setContent("<!doctype html><title>static</title><body style='margin:0'>a page that never changes</body>");
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
  const human=await browser.newContext({serviceWorkers:"block",viewport:window,deviceScaleFactor:1});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  await view.goto(origin+"/native-login/"+lease.id+"/");
  await body({view,product,posts,inputs});
 }finally{
  controller.abort();
  await browser?.close().catch(()=>{});
  await channel?.close().catch(()=>{});
  await new Promise(resolve=>server.close(resolve));
 }
}

test("a viewport request that failed for a passing reason is asked again on a page that never changes",{timeout:90000},async t=>{
 await withViewer(t,{failures:[502,409]},async({view,product,posts})=>{
  const settled=await waitForSettledViewer(view,product,{timeoutMs:30000});
  assert.ok(settled.width>=1500,"the browser took the window's size after the retries: "+JSON.stringify(settled));
  assert.ok(posts.length>=3,"two refusals, then the request that worked: "+posts.length);
  assert.ok(posts[1]-posts[0]>=2500,"the viewer waits before asking again, it does not hammer: "+(posts[1]-posts[0])+" ms");
 });
});

test("a browser that cannot be resized (422) or a sign-in that ended (404) is not asked again",{timeout:60000},async t=>{
 for(const status of [422,404]){
  await withViewer(t,{failures:[status]},async({view,posts})=>{
   const end=Date.now()+15000;
   while(posts.length===0&&Date.now()<end)await view.waitForTimeout(100);
   assert.equal(posts.length,1,"the first request was made for "+status);
   await view.waitForTimeout(7000);
   assert.equal(posts.length,1,"no request after a "+status+": "+posts.length);
  });
 }
});

test("a click aimed at a picture that is no longer current is dropped once, never replayed, and nothing typed after it is sent",{timeout:60000},async t=>{
 let held=false,release;
 const reached=new Promise(resolve=>{release=resolve;});
 await withViewer(t,{onInput:(req,res,next)=>{
   // The first click is held in flight while the AI-side browser changes size, as it does when the picture is out of date.
   if(req.body?.kind==="click"&&!held){held=true;release();return setTimeout(next,600);}
   next();
  }},async({view,product,inputs})=>{
  await waitForSettledViewer(view,product,{timeoutMs:30000});
  const box=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height};});
  await view.mouse.click(box.x+box.width/2,box.y+box.height/2);
  await view.keyboard.type("abc");
  await reached;
  await product.setViewportSize({width:1100,height:700});
  await view.waitForFunction(()=>/not sent/i.test(document.getElementById("status")?.textContent??""),null,{timeout:15000});
  await view.waitForTimeout(2500);
  assert.equal(inputs.filter(kind=>kind==="click").length,1,"the click was posted once: "+JSON.stringify(inputs));
  assert.deepEqual(inputs.filter(kind=>kind==="key"||kind==="text"),[],"nothing typed behind the dropped click was sent: "+JSON.stringify(inputs));
 });
});

// After a click was dropped as out of date the person has not yet aimed at what is on screen now. Whatever they type before
// clicking again would go to whichever field was focused before (a password into the username box), so it is held back and
// counted as not delivered, and Return control says so instead of handing over silently.
test("after a dropped click, typing waits for the next click, Return control warns, and a fresh click resumes input",{timeout:90000},async t=>{
 let held=false,release;
 const reached=new Promise(resolve=>{release=resolve;});
 await withViewer(t,{onInput:(req,res,next)=>{
   if(req.body?.kind==="click"&&!held){held=true;release();return setTimeout(next,600);}
   next();
  }},async({view,product,inputs})=>{
  await waitForSettledViewer(view,product,{timeoutMs:30000});
  const aim=async()=>{const box=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height};});await view.mouse.click(box.x+box.width/2,box.y+box.height/2);};
  await aim();
  await reached;
  await product.setViewportSize({width:1100,height:700});
  await view.waitForFunction(()=>/not sent/i.test(document.getElementById("status")?.textContent??""),null,{timeout:15000});
  await view.keyboard.type("xyz");
  await view.waitForTimeout(800);
  assert.deepEqual(inputs.filter(kind=>kind==="key"||kind==="text"),[],"typing before the next click was not sent: "+JSON.stringify(inputs));
  await view.click("#return");
  await view.waitForFunction(()=>/has not reached the page/i.test(document.getElementById("status")?.textContent??""),null,{timeout:10000});
  assert.match(await view.textContent("#return"),/without that input/i,"Return control no longer hands over silently");
  // The person aims again at the picture now on screen; that picture is current, so the click is accepted.
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth===1100,null,{timeout:15000});
  await aim();
  await view.keyboard.type("ok");
  await view.waitForTimeout(800);
  assert.ok(inputs.filter(kind=>kind==="key"||kind==="text").length>0,"a fresh click that was accepted lets typing resume: "+JSON.stringify(inputs));
 });
});

