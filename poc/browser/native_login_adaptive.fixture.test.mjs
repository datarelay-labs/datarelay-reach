// Real Chromium on both sides. The person's window (FHD) sets the browser viewport while they hold control, the picture
// is shown pixel for pixel, clicks land where the person sees them (including far corners that a 1280x720 page would not
// have), a later resize is followed, and the AI goes on at that size after the hand-back. Synthetic loopback only.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic desktop</title>
<body style="margin:0;font:20px sans-serif">
<div id="count" style="font-size:80px">0</div>
<button id="corner" style="position:fixed;right:20px;bottom:20px;width:120px;height:60px">corner</button>
<button id="left" style="position:fixed;left:20px;top:150px;width:120px;height:60px">left</button>
<script>
window.clicks=[];
for(const id of ["corner","left"])document.getElementById(id).addEventListener("click",()=>{
 window.clicks.push(id);
 document.body.style.background=window.clicks.length%2?"#ffdddd":"#ddffdd";
 document.getElementById("count").textContent=String(window.clicks.length);
});
</script>`;

const percentile=(values,p)=>[...values].sort((a,b)=>a-b)[Math.min(values.length-1,Math.floor(values.length*p))];

test("the person's window sets the browser viewport, clicks land where they see them and the AI goes on at the same size",{timeout:120000},async t=>{
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 let browser,channel;
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  const diagnostics=[];
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1],
    onDiagnostic:event=>diagnostics.push(event)});
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});

  const productContext=await browser.newContext({viewport:{width:1280,height:720}});
  const product=await productContext.newPage();
  await product.setContent(productHtml);
  let handbacks=0,viewAtHandback=null;
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,
    returnControl:async()=>{handbacks++;viewAtHandback=product.viewportSize();return true;}});

  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1920,height:1080},deviceScaleFactor:1});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  await view.goto(origin+"/native-login/"+lease.id+"/");

  const stageSize=()=>view.evaluate(()=>{const s=document.getElementById("stage");return {width:s.clientWidth*devicePixelRatio,height:s.clientHeight*devicePixelRatio};});
  const even=n=>Math.round(n)-Math.round(n)%2;
  const settled=async()=>{
   const stage=await stageSize();
   const expected={width:even(stage.width),height:even(stage.height)};
   try{
     const end=Date.now()+20000;
     while(Date.now()<end){const now=product.viewportSize();if(now.width===expected.width&&now.height===expected.height)break;await new Promise(resolve=>setTimeout(resolve,100));}
     await view.waitForFunction(({width,height})=>{
       const image=document.getElementById("screen");
       return image?.naturalWidth===width&&image?.naturalHeight===height;
     },expected,{timeout:20000});
   }catch(error){
     const seen=await view.evaluate(()=>{const i=document.getElementById("screen"),s=document.getElementById("stage");
       return {natural:[i?.naturalWidth,i?.naturalHeight],stage:[s.clientWidth,s.clientHeight],status:document.getElementById("status")?.textContent};});
     throw Error("picture never matched the window: "+JSON.stringify({expected,seen,product:product.viewportSize(),
       viewer:diagnostics.filter(event=>event.reason!=="first_frame").slice(-6)}),{cause:error});
   }
   return expected;
  };
  const size1=await settled();
  assert.ok(size1.width>=1900,"an FHD window gets at least FHD-wide pixels: "+size1.width);
  assert.deepEqual(product.viewportSize(),size1,"the browser follows the window");
  const shown=await view.locator("#screen").evaluate(image=>({natural:image.naturalWidth,css:image.clientWidth}));
  assert.ok(Math.abs(shown.natural-shown.css)<=1,"shown pixel for pixel, not stretched: "+JSON.stringify(shown));

  const remotePoint=async selector=>{
   const box=await product.locator(selector).boundingBox();
   const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();
     return {x:r.x,y:r.y,width:r.width,height:r.height,natural:[document.getElementById("screen").naturalWidth,document.getElementById("screen").naturalHeight]};});
   if(!(shot.width>0&&shot.height>0))throw Error("picture has no size at click time: "+JSON.stringify(shot));
   const view1=product.viewportSize();
   if(!box||!shot)throw Error("no box for "+selector+": "+JSON.stringify({box,shot,html:await view.evaluate(()=>({screen:document.getElementById("screen")?.outerHTML.slice(0,200),
     body:document.body.className,hidden:[...document.querySelectorAll("[hidden]")].map(e=>e.id),status:document.getElementById("status")?.textContent}))}));
   return {x:shot.x+(box.x+box.width/2)*shot.width/view1.width,y:shot.y+(box.y+box.height/2)*shot.height/view1.height};
  };
  const clickAt=async selector=>{const point=await remotePoint(selector);await view.mouse.click(point.x,point.y);};

  await clickAt("#corner");
  await product.waitForFunction(()=>window.clicks.length===1,null,{timeout:10000});
  assert.deepEqual(await product.evaluate(()=>window.clicks),["corner"],"the far corner of an FHD page was hit");
  await clickAt("#left");
  await product.waitForFunction(()=>window.clicks.length===2,null,{timeout:10000});
  assert.deepEqual(await product.evaluate(()=>window.clicks),["corner","left"]);

  // Input to changed picture, as the person experiences it.
  const samples=[];
  for(let i=0;i<10;i++){
   const before=await view.locator("#screen").getAttribute("src");
   const began=Date.now();
   await clickAt(i%2?"#left":"#corner");
   await view.waitForFunction(old=>document.getElementById("screen").getAttribute("src")!==old,before,{timeout:10000});
   samples.push(Date.now()-began);
  }
  t.diagnostic(JSON.stringify({window:size1,input_to_new_picture_ms:{p50:percentile(samples,.5),p95:percentile(samples,.95),max:Math.max(...samples)},
    frames:diagnostics.filter(event=>event.reason==="stream_closed").map(({frames,bytes})=>({frames,bytes}))}));
  assert.ok(percentile(samples,.95)<1500,"input to new picture p95 "+percentile(samples,.95)+" ms");
  // The picture can change before the last click has been delivered, so the count is awaited, not read at once: a click that
  // is late still arrives, one that is lost never does and fails here, and a duplicate shows as more than 12.
  await product.waitForFunction(()=>window.clicks.length>=12,null,{timeout:10000});
  assert.equal(await product.evaluate(()=>window.clicks.length),12,"every click arrived once");

  // The window changes: the browser follows and clicks stay accurate.
  await view.setViewportSize({width:1366,height:768});
  const size2=await settled();
  assert.deepEqual(product.viewportSize(),size2);
  assert.ok(size2.width<size1.width);
  await clickAt("#corner");
  await product.waitForFunction(()=>window.clicks.length===13,null,{timeout:10000});
  assert.equal((await product.evaluate(()=>window.clicks)).at(-1),"corner");

  // Hand-back: the page keeps the size the person saw.
  await view.locator("#return").click();
  await view.waitForFunction(()=>!document.getElementById("work")||document.getElementById("work").hidden,null,{timeout:15000}).catch(()=>{});
  const end=Date.now()+10000;
  while(handbacks===0&&Date.now()<end)await new Promise(resolve=>setTimeout(resolve,100));
  assert.equal(handbacks,1);
  assert.deepEqual(viewAtHandback,size2,"the page stands as the person saw it when the hand-back is verified");
  assert.deepEqual(product.viewportSize(),size2,"and the AI goes on with it");
 }finally{
  controller.abort();
  await browser?.close().catch(()=>{});
  await channel?.close().catch(()=>{});
  await new Promise(resolve=>server.close(resolve));
 }
});
