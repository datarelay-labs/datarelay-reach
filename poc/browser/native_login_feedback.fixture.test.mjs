// C28: real Chromium on both sides. A sign-in that moves from its name step to its password step on the same origin
// (as Google's does, with history.pushState) must keep the viewer's picture and take the next keys at once, and a
// click must show on the person's screen before the page has answered. Synthetic values only; no real site.
import {waitForSettledViewer} from "./viewer_settle.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic two-step sign-in</title>
<body style="font:20px sans-serif;margin:30px">
<h1 id="step">Enter your name</h1>
<input id="field" autocomplete="off" style="font-size:20px;width:260px">
<button id="next" style="font-size:20px">Next</button>
<script>
window.values=[];
const field=document.getElementById("field");
document.getElementById("next").onclick=()=>{
 window.values.push(field.value);
 field.value="";
 if(window.values.length===1){
  history.pushState({},"","/product/challenge");
  document.getElementById("step").textContent="Enter your password";
  field.type="password";
 }
 field.focus();
};
field.focus();
</script>`;

async function withViewer(body){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 let browser,channel;
 const notes=[];
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  app.get(["/product","/product/challenge"],(_req,res)=>res.type("html").send(productHtml));
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1],
    onDiagnostic:note=>notes.push(note.reason)});
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
  const productContext=await browser.newContext({viewport:{width:1024,height:640}});
  const product=await productContext.newPage();
  await product.goto(origin+"/product");
  const tabs=createNativePageRegistry(productContext,origin);
  const lease=channel.attach({page:product,tabs,generic:true,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1280,height:1000}});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  await view.goto(origin+"/native-login/"+lease.id+"/");
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
  await waitForSettledViewer(view,product);
  const remotePoint=async selector=>{
   const box=await product.locator(selector).boundingBox();
   const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();
     return {left:r.left,top:r.top,width:r.width,height:r.height};});
   const source=product.viewportSize();
   return {x:shot.left+(box.x+box.width/2)*shot.width/source.width,y:shot.top+(box.y+box.height/2)*shot.height/source.height};
  };
  const eventually=async(read,expected,label)=>{
   let last;
   for(let attempt=0;attempt<100;attempt++){last=await read();if(JSON.stringify(last)===JSON.stringify(expected))return;await view.waitForTimeout(100);}
   assert.deepEqual(last,expected,label);
  };
  // The viewer posts painted after its first picture; input is accepted from then on.
  await view.waitForFunction(()=>!/Waiting|Reconnecting/.test(document.getElementById("status").textContent));
  await body({view,product,remotePoint,eventually,notes});
 }finally{
  controller.abort();
  await channel?.close();
  await browser?.close();
  server.closeAllConnections?.();
  await new Promise(resolve=>server.close(resolve));
 }
}

test("C28 a same-origin sign-in step keeps the viewer's picture and takes the next keys at once, in real Chromium",{timeout:90000},async()=>{
 await withViewer(async({view,product,remotePoint,eventually,notes})=>{
  // Record every status the person sees from here on.
  await view.evaluate(()=>{
   window.seen=[];
   const status=document.getElementById("status");
   new MutationObserver(()=>window.seen.push(status.textContent)).observe(status,{childList:true,characterData:true,subtree:true});
  });
  const field=await remotePoint("#field");
  await view.mouse.click(field.x,field.y);
  await view.keyboard.type("alice");
  await eventually(()=>product.locator("#field").inputValue(),"alice","name step");
  const next=await remotePoint("#next");
  const streamsBefore=notes.filter(reason=>reason==="stream_started").length;
  await view.mouse.click(next.x,next.y);
  // The person types the password as soon as the next step appears, with no new click.
  await eventually(()=>product.evaluate(()=>location.pathname),"/product/challenge","password step");
  await view.keyboard.type("s3cret");
  await eventually(()=>product.locator("#field").inputValue(),"s3cret","password typed right after the step change");
  await view.mouse.click(next.x,next.y);
  await eventually(()=>product.evaluate(()=>window.values),["alice","s3cret"],"both steps submitted once");
  assert.equal(notes.filter(reason=>reason==="stream_started").length,streamsBefore,"the picture was restarted on a same-origin step");
  const seen=await view.evaluate(()=>window.seen);
  assert.ok(!seen.some(text=>/Reconnecting|not accepted|Wait for the sign-in image/.test(text)),JSON.stringify(seen));
 });
});

test("C28 a click shows on the person's screen before the page answers, and a slow answer says it is on its way",{timeout:90000},async()=>{
 await withViewer(async({view,product,remotePoint,eventually})=>{
  const click=product.mouse.click.bind(product.mouse);
  let release;
  product.mouse.click=async(...args)=>{await new Promise(resolve=>{release=resolve;});return click(...args);};
  const field=await remotePoint("#field");
  await view.mouse.click(field.x,field.y);
  assert.equal(await view.locator(".press").count(),1,"no press mark on the person's screen");
  await view.waitForFunction(()=>/Sending your input/.test(document.getElementById("status").textContent),null,{timeout:3000});
  await view.waitForFunction(()=>!document.querySelector(".press"),null,{timeout:3000});
  release();
  await view.waitForFunction(()=>!/Sending your input/.test(document.getElementById("status").textContent),null,{timeout:5000});
  await view.keyboard.type("bob");
  await eventually(()=>product.locator("#field").inputValue(),"bob","typing after the slow click");
 });
});
