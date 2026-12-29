// The whole way of a person through the shipped viewer, in real Chromium on both sides, at the sizes it is used at:
// read the address, take control, sign in, return control. A synthetic web application only.
// VIEWER_SHOTS=<directory> keeps the pictures.
import {mkdirSync} from "node:fs";
import {join} from "node:path";
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";

const shots=process.env.VIEWER_SHOTS;
if(shots)mkdirSync(shots,{recursive:true});
const longOrigin="https://console.ap-northeast-2.operations.example-organization.example.com:8443";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Harbor console</title>
<style>
 :root{color-scheme:light dark}
 body{margin:0;min-height:100vh;display:grid;grid-template-rows:auto 1fr;font:16px/1.5 system-ui,sans-serif;background:#eef2f5;color:#16303f}
 header{padding:14px 28px;background:#16303f;color:#fff;font-weight:600}
 main{display:grid;place-items:center;padding:24px}
 form{width:min(360px,100%);display:grid;gap:14px;background:#fff;padding:28px;border-radius:6px;border:1px solid #cfdae1;box-sizing:border-box}
 h1{font-size:22px;margin:0}label{display:grid;gap:4px;font-size:14px}
 input{font-size:16px;padding:9px;border:1px solid #8aa0ad;border-radius:4px;cursor:text;color:#16303f;background:#fff}
 button{font-size:16px;padding:10px;border:0;border-radius:4px;background:#1f6f8b;color:#fff}
</style>
<header>Harbor console</header>
<main><form id="login"><h1>Sign in</h1>
 <label>Account <input id="user" autocomplete="off"></label>
 <label>Password <input id="pass" type="password" autocomplete="off"></label>
 <button id="go">Sign in</button></form></main>
<script>
 window.events=[];
 document.getElementById("login").addEventListener("submit",event=>{event.preventDefault();
  window.events.push({user:user.value,pass:pass.value});
  document.querySelector("main").innerHTML="<div><h1>Berths today</h1><p>14 arrivals, 9 departures</p></div>";});
</script>`;

async function open(t,{width,height,scheme="light",mobile=false,siteOrigin=longOrigin,onPainted,onInput}){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 const origin="https://127.0.0.1:"+server.address().port;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
 if(onPainted)app.post(/^\/native-login\/[^/]+\/painted$/,onPainted);
 if(onInput)app.post(/^\/native-login\/[^/]+\/input$/,express.json(),onInput);
 app.use("/native-login",channel.router);
 const browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
 t.after(async()=>{controller.abort();await channel.close();await browser.close();await new Promise(resolve=>{server.closeAllConnections();server.close(resolve);});});
 const product=await (await browser.newContext({viewport:{width:1024,height:640}})).newPage();
 await product.setContent(productHtml);
 let returned=0,ready=false;
 const entries=[{id:"first",page:product,origin:siteOrigin}];
 const tabs={list:()=>entries,find:p=>entries.find(e=>e.page===p),get:id=>entries.find(e=>e.id===id),subscribe:()=>()=>{}};
 const lease=channel.attach({page:product,generic:true,tabs,owner:"owner-a",signal:controller.signal,origin:siteOrigin,
  ready:async()=>ready,returnControl:async()=>{returned++;return true;}});
 const human=await browser.newContext({serviceWorkers:"block",viewport:{width,height},colorScheme:scheme,isMobile:mobile,hasTouch:mobile,deviceScaleFactor:mobile?2:1});
 await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
 const view=await human.newPage();
 await view.goto(origin+"/native-login/"+lease.id+"/");
 return {view,product,returned:()=>returned,setReady:value=>{ready=value;},controller};
}
const picture=view=>view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
const eventually=async(view,read,expected,label)=>{
 let last;
 for(let i=0;i<100;i++){last=await read();if(JSON.stringify(last)===JSON.stringify(expected))return;await view.waitForTimeout(100);}
 assert.deepEqual(last,expected,label);
};
const at=async(view,product,selector)=>{
 const box=await product.locator(selector).boundingBox(),source=product.viewportSize();
 const shown=await view.locator("#screen").boundingBox();
 return [shown.x+(box.x+box.width/2)*shown.width/source.width,shown.y+(box.y+box.height/2)*shown.height/source.height];
};
const said=view=>view.evaluate(()=>({control:document.getElementById("control").textContent,state:document.getElementById("bar").dataset.control}));

const desktops=[[1280,800],[1366,768],[1440,900],[1920,1080]];
for(const [width,height] of desktops)for(const scheme of width===1366?["light","dark"]:["light"]){
 test(`a person signs in at ${width}x${height} (${scheme})`,{timeout:60000},async t=>{
  const {view,product,returned,setReady}=await open(t,{width,height,scheme});
  const shot=name=>shots&&view.screenshot({path:join(shots,`${width}x${height}-${scheme}-${name}.png`)});
  await picture(view);
  await waitForSettledViewer(view,product);
  // 1. Before anything is sent: whose page it is, and that the AI waits.
  assert.deepEqual(await said(view),{control:"AI is paused",state:"offered"});
  assert.equal(await view.locator("#tab-origin").textContent(),longOrigin);
  const ends=await view.locator("#tab-origin").evaluate(e=>{const end=e.lastElementChild,r=end.getBoundingClientRect(),box=e.getBoundingClientRect();return [end.textContent,r.right<=box.right+1&&r.left>=box.left-1];});
  assert.deepEqual(ends,["example.com:8443",true],"the end of a long address is always shown");
  const room=await view.evaluate(()=>({bar:document.getElementById("bar").getBoundingClientRect().height,stage:document.getElementById("stage").getBoundingClientRect().height,
   scroll:document.documentElement.scrollWidth<=innerWidth&&document.documentElement.scrollHeight<=innerHeight,one:new Set([...document.querySelectorAll("#brand,#address,#control,#state,#actions")].map(e=>{const r=e.getBoundingClientRect();return Math.round((r.top+r.bottom)/2);})).size}));
  assert.ok(room.bar>=48&&room.bar<=56&&room.stage>=height-56&&room.scroll&&room.one===1,JSON.stringify(room));
  assert.equal(await view.locator("#readiness").evaluate(e=>e.scrollHeight<=e.clientHeight+3),true,"what to do is read whole");
  await shot("1-opened");
  // Moving over the page sends nothing.
  const sent=[];view.on("request",r=>{if(r.url().endsWith("/input"))sent.push(r.postData());});
  const [x,y]=await at(view,product,"#user");
  await view.mouse.move(x,y);await view.waitForTimeout(200);
  assert.deepEqual(sent,[]);
  // 2. The address in full, over the page and without moving it.
  const before=await view.locator("#screen").boundingBox();
  if(await view.locator("#address-toggle").isVisible()){
   const place=await view.locator("#control").boundingBox();
   await view.locator("#address-toggle").click();
   assert.equal(await view.locator("#tab-origin").evaluate(e=>e.scrollWidth<=e.clientWidth&&e.scrollHeight<=e.clientHeight),true);
   assert.deepEqual(await view.locator("#control").boundingBox(),place,"nothing beside it moves");
   await shot("2-address");
   await view.keyboard.press("Escape");
   assert.equal(await view.locator("#address-toggle").getAttribute("aria-expanded"),"false");
  }else assert.equal(await view.locator("#tab-origin").evaluate(e=>e.firstElementChild.scrollWidth<=e.firstElementChild.clientWidth),true);
  assert.deepEqual(await view.locator("#screen").boundingBox(),before);
  // 3. Take control with the keyboard alone, then type into the page.
  await view.locator("#take").focus();await view.keyboard.press("Enter");
  assert.deepEqual(await said(view),{control:"You have control",state:"held"});
  assert.equal(await view.locator("#take").isVisible(),false);
  assert.equal(await view.evaluate(()=>document.activeElement.id),"capture");
  assert.deepEqual(await view.locator("#screen").boundingBox(),before,"taking control moves nothing");
  assert.equal(await view.locator("#return").isDisabled(),true);
  assert.match(await view.locator("#ready-text").innerText(),/Waiting for the approved page/,"why it cannot be returned yet");
  await view.mouse.click(x,y);
  await view.keyboard.type("kim.minji");await view.keyboard.press("Tab");await view.keyboard.type("synthetic-7");
  await eventually(view,()=>product.evaluate(()=>[user.value,pass.value]),["kim.minji","synthetic-7"],"typed into the page");
  await shot("3-you-have-control");
  // 4. What is seldom needed waits behind More.
  assert.equal(await view.locator("#input").isVisible(),false);
  await view.locator("#more").click();
  assert.equal(await view.locator("#text").evaluate(e=>e===document.activeElement),true);
  await shot("4-more");
  await view.locator("#text").fill("!");await view.getByRole("button",{name:"Send text"}).click();
  await eventually(view,()=>product.evaluate(()=>pass.value),"synthetic-7!","sent text");
  await view.mouse.click(...await at(view,product,"#go"));
  assert.equal(await view.locator("#input").isVisible(),false,"a click on the page closes More");
  await eventually(view,()=>product.evaluate(()=>window.events),[{user:"kim.minji",pass:"synthetic-7!"}],"signed in once");
  // 5. Return control.
  setReady(true);
  await view.locator("#return:enabled").waitFor({timeout:10000});
  await shot("5-ready");
  await view.locator("#return").click();
  await view.locator("#notice").waitFor({timeout:10000});
  assert.equal(returned(),1);
  assert.equal(await view.locator("#bar").isVisible(),false);
  assert.equal(await view.locator("#portal").isVisible(),true);
  await shot("6-returned");
 });
}

for(const [width,height,name] of [[390,844,"phone"],[844,390,"phone-landscape"],[820,1180,"tablet"]])for(const scheme of name==="phone"?["light","dark"]:["light"]){
 test(`the viewer on a ${name} (${scheme})`,{timeout:60000},async t=>{
  const {view,product,returned,setReady}=await open(t,{width,height,scheme,mobile:true});
  const shot=n=>shots&&view.screenshot({path:join(shots,`${name}-${scheme}-${n}.png`)});
  await picture(view);await waitForSettledViewer(view,product);
  const fits=()=>view.evaluate(()=>[document.documentElement.scrollWidth<=innerWidth,["#take","#return"].map(s=>document.querySelector(s).getBoundingClientRect()).filter(r=>r.width).every(r=>r.left>=0&&r.right<=innerWidth&&r.top>=0)]);
  assert.deepEqual(await fits(),[true,true]);
  const before=await view.locator("#stage").boundingBox();
  await shot("1-opened");
  await view.locator("#take").tap();
  assert.deepEqual(await view.locator("#stage").boundingBox(),before,"taking control moves nothing");
  await view.touchscreen.tap(...await at(view,product,"#user"));
  await view.keyboard.insertText("김민지");
  await eventually(view,()=>product.evaluate(()=>user.value),"김민지","typed");
  await shot("2-you-have-control");
  setReady(true);
  await view.locator("#return:enabled").waitFor({timeout:10000});
  await view.locator("#return").tap();
  await view.locator("#notice").waitFor({timeout:10000});
  assert.equal(returned(),1);
  await shot("3-returned");
 });
}

test("the word that the first picture was shown is said again until it arrives",{timeout:60000},async t=>{
 let asked=0;
 const {view,product}=await open(t,{width:1280,height:800,onPainted:(req,res,next)=>{asked++;if(asked===1)return req.socket.destroy();if(asked===2)return res.sendStatus(503);next();}});
 await picture(view);await waitForSettledViewer(view,product);
 await view.mouse.click(...await at(view,product,"#user"));
 await view.keyboard.type("ok");
 await eventually(view,()=>product.evaluate(()=>user.value),"ok","input works after a lost acknowledgement");
 assert.ok(asked>=3);
});

for(const [lost,first] of [["Tab",{kind:"key",key:"Tab"}],["click",{kind:"click"}]]){
 test(`what is typed behind a ${lost} nobody can account for is not sent anywhere`,{timeout:60000},async t=>{
  let broken=false;
  const {view,product}=await open(t,{width:1280,height:800,onInput:(req,res,next)=>{
   if(broken&&req.body.kind===first.kind&&(!first.key||req.body.key===first.key)){broken=false;return setTimeout(()=>res.sendStatus(502),300);}
   next();}});
  await picture(view);await waitForSettledViewer(view,product);
  await view.mouse.click(...await at(view,product,"#user"));
  await view.keyboard.type("kim");
  await eventually(view,()=>product.evaluate(()=>user.value),"kim","name");
  broken=true;
  if(lost==="Tab")await view.keyboard.press("Tab");else await view.mouse.click(...await at(view,product,"#pass"));
  await view.keyboard.type("synthetic-secret");
  await view.waitForFunction(()=>/could not confirm|was not typed/.test(document.getElementById("status").textContent),null,{timeout:10000});
  await view.waitForTimeout(500);
  assert.deepEqual(await product.evaluate(()=>[user.value,pass.value]),["kim",""],"the password went into no other field");
  await view.mouse.click(...await at(view,product,"#pass"));
  await view.keyboard.type("synthetic-secret");
  await eventually(view,()=>product.evaluate(()=>[user.value,pass.value]),["kim","synthetic-secret"],"a new click goes on");
 });
}

test("a lost connection is said, keeps its place and comes back",{timeout:60000},async t=>{
 const {view,product}=await open(t,{width:1366,height:768});
 await picture(view);await waitForSettledViewer(view,product);
 await view.locator("#take").click();
 await view.context().setOffline(true);
 await view.waitForFunction(()=>document.getElementById("bar").dataset.link==="lost",null,{timeout:20000}).catch(()=>{});
 await view.evaluate(()=>frameRequest.abort());
 await view.waitForFunction(()=>document.getElementById("control").textContent==="Reconnecting",null,{timeout:10000});
 if(shots)await view.screenshot({path:join(shots,"1366x768-light-7-reconnecting.png")});
 await view.context().setOffline(false);
 await view.waitForFunction(()=>document.getElementById("control").textContent==="You have control",null,{timeout:15000});
});

for(const failure of ["409","lost reply"])
test("a click with "+failure+" drops queued text and unfinished Korean input",{timeout:60000},async t=>{
 let clicks=0,broken=false;
 const {view,product}=await open(t,{width:1280,height:800,onInput:(req,res,next)=>{
  if(!broken||req.body.kind!=="click")return next();
  clicks++;
  if(failure==="409")return setTimeout(()=>res.sendStatus(409),80);
  // The page below loses the successful response after dispatch.
  next();
 }});
 await picture(view);await waitForSettledViewer(view,product);
 await view.mouse.click(...await at(view,product,"#user"));
 await view.keyboard.type("kim");
 await eventually(view,()=>product.evaluate(()=>user.value),"kim","name");
 if(failure==="lost reply")await view.evaluate(()=>{
  const send=window.fetch;
  window.fetch=async(url,options)=>{
   const response=await send(url,options);
   if(url==="input"&&JSON.parse(options.body).kind==="click"&&response.ok){
    window.fetch=send;
    await new Promise(resolve=>setTimeout(resolve,300));
    throw TypeError("reply lost");
   }
   return response;
  };
 });
 broken=true;
 await view.mouse.click(...await at(view,product,"#pass"));
 await view.keyboard.type("private");
 await view.evaluate(()=>{
  capture.dispatchEvent(new CompositionEvent("compositionstart"));
  capture.dispatchEvent(new CompositionEvent("compositionupdate",{data:"ㅎ"}));
 });
 await view.waitForFunction(()=>document.getElementById("status").textContent.includes("could not confirm"),null,{timeout:10000});
 assert.equal(clicks,failure==="409"?6:1);
 assert.equal(await product.evaluate(()=>document.activeElement.id),failure==="409"?"user":"pass");
 await view.evaluate(()=>capture.dispatchEvent(new CompositionEvent("compositionend",{data:"한"})));
 broken=false;
 await view.mouse.click(...await at(view,product,"#pass"));
 await view.keyboard.insertText("글");
 await eventually(view,()=>product.evaluate(()=>[user.value,pass.value]),["kim","글"],"fresh input only");
});

test("a painted request that never answers does not block the next one",{timeout:60000},async t=>{
 let asked=0;
 const {view,product}=await open(t,{width:1280,height:800,onPainted:(req,res,next)=>{if(++asked>1)next();}});
 await picture(view);
 await view.waitForFunction(()=>!!acknowledgedStream,null,{timeout:10000});
 assert.ok(asked>=2);
 await waitForSettledViewer(view,product);
 await view.mouse.click(...await at(view,product,"#user"));
 await view.keyboard.type("ok");
 await eventually(view,()=>product.evaluate(()=>user.value),"ok","input after timeout");
});
