// Real Chromium regression for the human login viewer. The channel unit test sets
// request headers by hand; this drives the shipped page in a browser so the real
// Origin, CSP (scripts, blob: frames, fetch), password-typed input and hand-back
// behavior are exercised end to end. Synthetic loopback only.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {viewerHeartbeatMs} from "../mcp/native_login_view.mjs";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const jpeg=Buffer.from("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAGAAgDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDj6KKK7zyz/9k=","base64");

test("real Chromium can type into and hand back from the owner-scoped login viewer",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 const keys=[],texts=[],clicks=[],diagnostics=[];
 let handbacks=0,browser,channel,produceFrame;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1],
     continueUrl:"/authorize?continue=1&returned=1",onDiagnostic:event=>diagnostics.push(event)});
   app.use("/native-login",channel.router);
   const page={viewportSize:()=>({width:640,height:480}),screencast:{start:async({onFrame})=>{
     produceFrame=()=>onFrame({data:jpeg,viewportWidth:640,viewportHeight:480});
   },stop:async()=>{}},
     mouse:{click:async(x,y)=>{clicks.push([x,y]);},wheel:async()=>{}},keyboard:{press:async key=>{keys.push(key);},type:async text=>{texts.push(text);}}};
   const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>{handbacks++;return true;}});
   browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   await context.addCookies([{name:"owner",value:"owner-a",url:origin}]);
   const view=await context.newPage();
   const base=origin+"/native-login/"+lease.id+"/";
   const painted=view.waitForResponse(response=>response.url()===base+"painted");
   await view.goto(base);
   await view.getByText("Viewer connected. Waiting for the first sign-in image…",{exact:true}).waitFor();
   assert.equal(await view.locator("#screen").evaluate(image=>image.naturalWidth),0);
   produceFrame();
   await view.waitForFunction(()=>{const image=document.getElementById("screen");return image?.naturalWidth>0;},null,{timeout:10000});
   assert.equal(await view.locator("#status").innerText(),"");
   assert.equal((await painted).status(),204);
   assert.deepEqual(diagnostics.filter(event=>["first_frame","first_painted"].includes(event.reason)).map(event=>event.reason),
     ["first_frame","first_painted"]);
   assert.equal(await view.locator("#text").getAttribute("type"),"password");

   await view.locator("#more").click();
   await view.locator("#text").fill("synthetic-entry");
   await view.getByRole("button",{name:"Send text"}).click();
   await view.waitForFunction(()=>document.getElementById("text").value==="","",{timeout:10000});
   await view.waitForTimeout(300);
   assert.deepEqual(texts,["synthetic-entry"]);
   assert.equal(await view.locator("#status").innerText(),"");

   const screen=await view.locator("#screen").boundingBox();
   await view.locator("#screen").click({position:{x:screen.width/2,y:screen.height/2}});
   await view.locator("#capture").focus();
   assert.equal(await view.locator("#screen").evaluate(element=>getComputedStyle(element).outlineStyle),"none");

   await view.keyboard.press("Enter");
   await view.waitForFunction(()=>document.getElementById("status").textContent==="","",{timeout:10000});
   // The status is empty both before and after the key is sent, so wait for the key itself rather than racing it.
   for(let attempt=0;attempt<100&&!keys.length;attempt++)await new Promise(resolve=>setTimeout(resolve,100));
   assert.deepEqual(keys,["Enter"]);
   assert.ok(Math.abs(clicks[0][0]-320)<=2&&Math.abs(clicks[0][1]-240)<=2);

   // A verified hand-back sends this same tab on to finish the connection (the Gateway serves that page).
   await Promise.all([view.waitForURL(origin+"/authorize?continue=1&returned=1",{waitUntil:"commit",timeout:10000}),view.getByRole("button",{name:"Return control"}).click()]);
   assert.equal(handbacks,1);

   // After hand-back the lease is closed: the same owner can no longer read frames or send input.
   const after=(await context.request.get(base+"stream",{ignoreHTTPSErrors:true})).status();
   assert.equal(after,404);
   const late=await context.request.post(base+"painted",{ignoreHTTPSErrors:true,headers:{Origin:origin},
     data:{stream:"00000000-0000-0000-0000-000000000000",sequence:1}});
   assert.equal(late.status(),404);
 }finally{
   controller.abort();
   await channel?.close();
   await browser?.close();
   await new Promise(resolve=>server.close(resolve));
 }
});

async function viewer(options){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app),controller=new AbortController();
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 const origin="https://127.0.0.1:"+server.address().port;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1],continueUrl:options.continueUrl??null});
 let streamRequests=0;
 if(options.stalledStream)app.use((req,res,next)=>{
  if(!req.path.endsWith("/stream")||++streamRequests!==1)return next();
  res.status(200).type("application/octet-stream").flushHeaders();
 });
 app.use("/native-login",channel.router);
 const page={viewportSize:()=>({width:640,height:480}),screencast:{start:async({onFrame})=>onFrame({data:jpeg,viewportWidth:640,viewportHeight:480}),stop:async()=>{}},mouse:{click:async()=>{},wheel:async()=>{}},keyboard:{press:async()=>{},type:async()=>{}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:options.returnControl,ready:options.ready??null,loadIssue:options.loadIssue??null});
 const browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
 const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
 await context.addCookies([{name:"owner",value:"owner-a",url:origin}]);
 const view=await context.newPage();
 if(options.stalledStream)await view.clock.install();
 await view.goto(origin+"/native-login/"+lease.id+"/");
 if(options.stalledStream){
  await view.getByText("Viewer connected. Waiting for the first sign-in image…",{exact:true}).waitFor();
  await view.clock.fastForward(viewerHeartbeatMs*3+1);
  await view.clock.runFor(400);
 }
 await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:10000});
 return {view,controller,streamRequests,close:async()=>{controller.abort();await channel.close();await browser.close();await new Promise(resolve=>server.close(resolve));}};
}

test("a silent viewer stream reconnects to the same sign-in lease",{timeout:30000},async()=>{
 const v=await viewer({returnControl:async()=>true,stalledStream:true});
 try{
  assert.equal(v.streamRequests,2);
  assert.equal(await v.view.locator("#status").innerText(),"");
  await v.view.getByRole("button",{name:"Return control"}).click();
  await v.view.getByRole("heading",{name:"Sign-in complete"}).waitFor();
 }finally{await v.close();}
});

test("after Return control the viewer shows a clear completion state instead of a blank screen",{timeout:30000},async()=>{
 const v=await viewer({returnControl:async()=>true});
 try{
  // The viewer tells the person what they are looking at, and must not claim the page is blocked or read-only.
  await v.view.locator("#more").click();
  const intro=await v.view.locator("main").innerText();
  assert.match(intro,/sign-in page/i);
  assert.match(intro,/only you can see and control it/i);
  assert.doesNotMatch(intro,/read-only|blocked/i);
  assert.equal(await v.view.locator("#notice").isVisible(),false);
  await v.view.getByRole("button",{name:"Return control"}).click();
  await v.view.locator("#notice").waitFor({state:"visible",timeout:10000});
  assert.match(await v.view.locator("#notice-title").innerText(),/sign-in complete/i);
  assert.match(await v.view.locator("#notice-text").innerText(),/assistant/i);
  assert.equal(await v.view.locator("#stage").isVisible(),false,"no dead, blank screen area is left");
 }finally{await v.close();}
});

test("a viewer whose sign-in session ended, or could not be verified, says so and what to do",{timeout:30000},async()=>{
 let v=await viewer({returnControl:async()=>false});
 try{
  await v.view.getByRole("button",{name:"Return control"}).click();
  await v.view.locator("#notice").waitFor({state:"visible",timeout:10000});
  assert.match(await v.view.locator("#notice-title").innerText(),/could not be verified/i);
  assert.match(await v.view.locator("#notice-text").innerText(),/reconnect/i);
 }finally{await v.close();}
 v=await viewer({returnControl:async()=>true});
 try{
  v.controller.abort();
  await v.view.locator("#notice").waitFor({state:"visible",timeout:10000});
  assert.match(await v.view.locator("#notice-title").innerText(),/ended/i);
  assert.equal(await v.view.locator("#stage").isVisible(),false);
 }finally{await v.close();}
});

test("G01 viewer shows bounded automatic reload progress for a login resource failure",{timeout:15000},async()=>{
 const r=await viewer({ready:async()=>false,loadIssue:()=>"retry:2",returnControl:async()=>true});
 try{
   await r.view.getByText("A page resource returned a server error. Reloading the sign-in page automatically (attempt 2 of 3).",{exact:true}).waitFor();
   assert.equal(await r.view.getByRole("button",{name:"Return control"}).isDisabled(),true);
 }finally{await r.close();}
});

test("G01 viewer reports upstream resource failure without bypassing native readiness",{timeout:15000},async()=>{
 let signedIn=false,returned=0;
 const v=await viewer({ready:async()=>signedIn,loadIssue:()=>true,returnControl:async()=>{returned++;return true;}});
 try{
   await v.view.getByText("A DP page resource returned a server error. If the sign-in screen remains incomplete, cancel sign-in and reconnect.",{exact:true}).waitFor();
   assert.equal(await v.view.getByRole("button",{name:"Return control"}).isDisabled(),true);
   assert.equal(returned,0);
   signedIn=true;
   await v.view.getByText(/Stellar Cyber confirmed sign-in/).waitFor();
   assert.equal(await v.view.getByRole("button",{name:"Return control"}).isEnabled(),true);
   await v.view.getByRole("button",{name:"Return control"}).click();
   await v.view.getByRole("heading",{name:"Sign-in complete"}).waitFor();
   assert.equal(returned,1);
 }finally{await v.close();}
});
