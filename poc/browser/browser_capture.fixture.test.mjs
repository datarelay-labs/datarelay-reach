import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {dpBrowserSurfaces} from "./dp_browser_surfaces.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";

const origin="https://fixture.invalid";
const hash=bytes=>createHash("sha256").update(bytes).digest("hex");

const createDpNavigation=(page,origin,verify,options)=>
 createBrowserNavigation(page,origin,verify,{...options,product:dpBrowserSurfaces});

test("Chromium captures original device pixels, rerenders responsive layouts and restores the viewport",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true});
 try{
   const viewport={width:800,height:500};
   const context=await browser.newContext({viewport,deviceScaleFactor:2});
   const page=await context.newPage();
   // Playwright serves the fixture document. Wide-view red and other
   // renders green distinguish fresh responsive rendering from resampling.
   await page.route(origin+"/home",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <style>body{margin:0;background:#00ff00} main{height:650px}
     button{width:120px;height:32px} input{display:block;width:80px;height:24px}
     @media(min-width:1250px){body{background:#ff0000}}</style>
     <main><button>Search</button><input value="Open cases">
     <div style="position:absolute;left:240px;top:80px">
       <input type="search" value="Ready"><input type="date" value="2026-12-05">
       <input type="date" value="2026-12-06"><textarea>Incident notes</textarea>
       <select><option>All</option><option selected>High</option></select>
       <input type="checkbox" checked><input type="range" value="75"><input type="number" value="3">
       <div contenteditable>Current notes</div>
     </div></main>`}));
   await page.goto(origin+"/home");
   await page.evaluate(()=>window.scrollTo(0,50));
   const verify=async()=>({authenticated:true});
   const artifacts=createSessionArtifacts({origin,verify});
   const ui=createDpNavigation(page,origin,verify,{artifacts,deviceScaleFactor:2,captureAllowed:()=>true});
   async function capture(input,width,height){
     const result=await ui.capture(input);
     assert.equal(result.status,"OK",JSON.stringify(result));
     const {data}=result;
     assert.deepEqual([data.width,data.height,data.masked],[width,height,true]);
     const downloaded=await artifacts.read(data.id);
     assert.equal(downloaded.status,"OK");
     const bytes=downloaded.data.bytes;
     assert.equal(bytes.length,data.bytes);
     assert.equal(hash(bytes),data.sha256);
     return bytes;
   }
   const fhd=await capture({kind:"viewport",resolution:"fhd"},1920,1080);
   const qhd=await capture({kind:"viewport",resolution:"qhd"},2560,1440);
   const uhd=await capture({kind:"viewport",resolution:"uhd"},3840,2160);
   assert.deepEqual(page.viewportSize(),viewport);
   assert.equal(await page.evaluate(()=>scrollY),50);

   const pixel=(png,x,y)=>page.evaluate(async({encoded,x,y})=>{
     const img=await createImageBitmap(new Blob([Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0))],{type:"image/png"}));
     const canvas=new OffscreenCanvas(1,1),ctx=canvas.getContext("2d");
     ctx.drawImage(img,x,y,1,1,0,0,1,1);
     img.close();
     return [...ctx.getImageData(0,0,1,1).data];
   },{encoded:png.toString("base64"),x,y});
   assert.deepEqual(await pixel(fhd,150,150),[0,255,0,255]);
   assert.deepEqual(await pixel(qhd,150,150),[255,0,0,255]);
   assert.deepEqual(await pixel(uhd,150,150),[255,0,0,255]);

   await capture({kind:"region",rect:{x:120,y:80,width:120,height:70}},240,140);
   await capture({kind:"element",control:"search"},240,64);
   assert.equal(await page.evaluate(()=>scrollY),50);
   const full=await capture({kind:"full_page"},1600,1300);
   const native=await page.screenshot({type:"png",scale:"device",animations:"disabled",fullPage:true});
   assert.ok(full.equals(native),"business controls and their values match the native full-page render");
   await capture({kind:"tile",rect:{x:0,y:550,width:300,height:100}},600,200);
   assert.deepEqual(await ui.capture({kind:"region",rect:{x:790,y:0,width:11,height:10}}),{status:"CAPTURE_LIMIT"});
   assert.deepEqual(await ui.capture({kind:"viewport",resolution:"arbitrary"}),{status:"INVALID_INPUT"});
   await page.locator("main").evaluate(node=>{node.style.height="2800px";});
   assert.deepEqual(await ui.capture({kind:"full_page"}),{status:"CAPTURE_LIMIT"});
   await page.locator("input").first().evaluate(node=>node.type="password");
   assert.deepEqual(await ui.capture({kind:"viewport",resolution:"uhd"}),{status:"FORBIDDEN"});
   assert.deepEqual(page.viewportSize(),viewport);
   artifacts.close();
 }finally{await browser.close();}
});

test("compact browser observation provides capture-only references for visible charts and tables",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 let artifacts;
 try{
   const page=await browser.newPage({viewport:{width:800,height:600}});
   await page.route(origin+"/home",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <main><figure aria-label="Event chart" style="width:320px;height:180px;background:#008800">
     <canvas role="img" aria-label="Event distribution" width="300" height="140"></canvas>
     <figcaption>Events</figcaption></figure>
     <table aria-label="Severity summary" style="width:300px;height:100px"><tr><th>Severity</th><td>High</td></tr></table>
     <button>Search</button></main>`}));
   await page.goto(origin+"/home");
   const verify=async()=>({authenticated:true});
   artifacts=createSessionArtifacts({origin,verify});
   const gate=createEffectGate();
   const ui=createDpNavigation(page,origin,verify,{artifacts,effectGate:gate,captureAllowed:()=>true});
   const observed=await ui.observe({view:"compact"});
   assert.equal(observed.status,"OK");
   const items=observed.data.items;
   for(const name of ["Event distribution","Severity summary"]){
     const item=items.find(item=>item.name===name);
     assert.ok(item?.ref&&item.capture_only,JSON.stringify(items));
     const target={revision:observed.data.revision,ref:item.ref};
     assert.equal((await ui.inspect_ref(target)).data.capture_only,true);
     assert.deepEqual(await ui.act_ref({...target,kind:"click"}),{status:"EFFECT_NOT_REVIEWED"});
     const captured=await ui.capture({kind:"element",...target});
     assert.equal(captured.status,"OK",JSON.stringify(captured));
     const retrieved=await artifacts.read(captured.data.id);
     assert.equal(hash(retrieved.data.bytes),captured.data.sha256);
     assert.ok(captured.data.width>0&&captured.data.height>0);
   }
   const table=items.find(item=>item.name==="Severity summary");
   await page.locator("table").evaluate(node=>node.remove());
   assert.equal((await ui.capture({kind:"element",revision:observed.data.revision,ref:table.ref})).status,"STALE_REFERENCE");
   const controls=await ui.observe({view:"interactive"});
   assert.ok(controls.data.items.every(item=>!item.capture_only));
 }finally{artifacts?.close();await browser.close();}
});

test("reviewed frame element and viewport capture preserve native pixels",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 let artifacts;
 try{
   const page=await browser.newPage({viewport:{width:800,height:600}});
   await page.route(origin+"/**",route=>{
     const path=new URL(route.request().url()).pathname;
     const body=path==="/pane"?`<!doctype html><style>body{margin:0}figure{margin:0;width:180px;height:120px;background:#00ff00}
       input{margin:0;width:70px;height:20px}</style>
       <figure aria-label="Embedded chart"><input aria-label="Filter" value="Recent"><figcaption>Chart data</figcaption></figure>`:
       `<!doctype html><iframe src="/pane" style="position:absolute;left:40px;top:120px;width:200px;height:140px;border:0"></iframe>
       <h1>Dashboard</h1>`;
     return route.fulfill({contentType:"text/html",body});
   });
   await page.goto(origin+"/home");
   const verify=async()=>({authenticated:true}),gate=createEffectGate();
   artifacts=createSessionArtifacts({origin,verify});
   let frameCapture=false;
   const ui=createDpNavigation(page,origin,verify,{artifacts,effectGate:gate,captureAllowed:()=>true,
     approvedFrame:url=>url===origin+"/pane",approvedFrameCapture:url=>frameCapture&&url===origin+"/pane"});
   const observed=await ui.observe({view:"compact"});
   const chart=observed.data.items.find(item=>item.name==="Embedded chart");
   assert.ok(chart?.ref&&chart.capture_only,JSON.stringify(observed));
   const target={kind:"element",revision:observed.data.revision,ref:chart.ref};
   assert.deepEqual(await ui.capture(target),{status:"FORBIDDEN"});
   frameCapture=true;
   const result=await ui.capture(target);
   assert.equal(result.status,"OK",JSON.stringify(result));
   assert.deepEqual([result.data.width,result.data.height],[180,120]);
   const saved=(await artifacts.read(result.data.id)).data.bytes;
   assert.equal(hash(saved),result.data.sha256);
   const pixel=(bytes,x,y)=>page.evaluate(async({encoded,x,y})=>{
     const img=await createImageBitmap(new Blob([Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0))],{type:"image/png"}));
     const canvas=new OffscreenCanvas(1,1),ctx=canvas.getContext("2d");
     ctx.drawImage(img,x,y,1,1,0,0,1,1);img.close();return [...ctx.getImageData(0,0,1,1).data];
   },{encoded:bytes.toString("base64"),x,y});
   const native=await page.screenshot({type:"png",scale:"device",animations:"disabled",clip:{x:40,y:120,width:180,height:120}});
   assert.ok(saved.equals(native),"frame element and its filter match the native render");
   assert.deepEqual(await pixel(saved,150,100),[0,255,0,255],"reviewed chart pixels are original");
   const whole=await ui.capture({kind:"viewport"});
   const wholeBytes=(await artifacts.read(whole.data.id)).data.bytes;
   const nativeViewport=await page.screenshot({type:"png",scale:"device",animations:"disabled"});
   assert.ok(wholeBytes.equals(nativeViewport),"normal viewport preserves the rendered frame");
   frameCapture=false;
   assert.deepEqual(await ui.capture(target),{status:"FORBIDDEN"});
   frameCapture=true;
   await page.frameLocator("iframe").locator("figure").evaluate(node=>node.insertAdjacentHTML("beforeend",'<input type="password">'));
   assert.deepEqual(await ui.capture(target),{status:"FORBIDDEN"});
 }finally{artifacts?.close();await browser.close();}
});
