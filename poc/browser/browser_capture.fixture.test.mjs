import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {renderOriginalPng} from "./playwright_capture.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";

const origin="https://fixture.invalid";
const hash=bytes=>createHash("sha256").update(bytes).digest("hex");

const createPageNavigation=(page,origin,verify,options)=>
 createBrowserNavigation(page,origin,verify,{effectGate:createEffectGate(),...options});

test("Chromium captures original device pixels, rerenders responsive layouts and restores the viewport",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true});
 try{
   const viewport={width:800,height:500};
   const context=await browser.newContext({viewport,deviceScaleFactor:2,timezoneId:"Asia/Seoul",locale:"ko-KR"});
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
   const browserSettings=await page.evaluate(()=>({
     timezone_id:Intl.DateTimeFormat().resolvedOptions().timeZone,locale:navigator.language
   }));
   assert.deepEqual(browserSettings,{timezone_id:"Asia/Seoul",locale:"ko-KR"});
   const ui=createPageNavigation(page,origin,verify,{artifacts,browserSettings,deviceScaleFactor:2,transfer:{},captureAllowed:()=>true});
   function assertBrowserSettings({timezone_id,locale}){
     assert.deepEqual({timezone_id,locale},browserSettings);
   }
   async function capture(input,width,height){
     const result=await ui.capture(input);
     assert.equal(result.status,"OK",JSON.stringify(result));
     const {data}=result;
     assertBrowserSettings(data);
     assert.equal(data.render.method,input.resolution?"C0":input.kind==="tile"?"scroll_clip":"native");
     assert.equal(data.render.layout_changed,!!input.resolution);
     assert.deepEqual([data.width,data.height],[width,height]);
     assert.equal(Object.hasOwn(data,"masked")||Object.hasOwn(data,"masked_regions"),false);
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
   // Converted from the product control catalogue: an element is captured through the reference its own observation gave.
   const seen=await ui.observe({view:"compact"});
   const search=seen.data.items.find(item=>item.name==="Search");
   assert.ok(search?.ref,JSON.stringify(seen));
   await capture({kind:"element",revision:seen.data.revision,ref:search.ref},240,64);
   assert.equal(await page.evaluate(()=>scrollY),50);
   const full=await ui.capture({kind:"full_page"});
   assert.equal(full.status,"OK");
   assert.equal(full.data.render.method,"scroll_clip");
   assert.deepEqual(full.data.tiles.map(({width,height,tile})=>[width,height,tile.y,tile.overlap_y]),
     [[1600,1000,0,0],[1600,428,436,64]]);
   assertBrowserSettings(full.data);
   for(const item of full.data.tiles){
     assertBrowserSettings(item);
     const {data}=await artifacts.read(item.id);
     assert.deepEqual(await pixel(data.bytes,700,100),[0,255,0,255]);
   }
   await capture({kind:"tile",rect:{x:0,y:550,width:300,height:100}},600,200);
   const listed=await ui.artifact_list({});
   assert.equal(listed.status,"OK");
   assert.equal(listed.data.artifacts.length,8);
   listed.data.artifacts.forEach(assertBrowserSettings);
   assert.deepEqual(await ui.capture({kind:"region",rect:{x:790,y:0,width:11,height:10}}),{status:"CAPTURE_LIMIT"});
   assert.deepEqual(await ui.capture({kind:"viewport",resolution:"arbitrary"}),{status:"INVALID_INPUT"});
   await page.locator("main").evaluate(node=>{node.style.height="6100px";});
   // UAT 2026-12-31: a page of more tiles than one answer holds is taken in several answers, and each says where it is and what is left.
   artifacts.clear();
   const parts=[];
   for(let at=0;at!==null;){
     const part=await ui.capture({kind:"full_page",...(at?{from_tile:at}:{})});
     assert.equal(part.status,"OK",JSON.stringify(part));
     const tiles=part.data.tiles??[part.data];
     assert.ok(tiles.length<=8);
     assert.deepEqual([part.data.plan.from_tile,part.data.plan.returned,part.data.plan.complete],[at,tiles.length,false]);
     parts.push(...tiles.map(({tile})=>tile));
     at=part.data.plan.next;
     assert.equal(!!part.data.next_step,at!==null);
     artifacts.clear();
   }
   assert.deepEqual(parts.map(({index})=>index),parts.map((_,index)=>index));
   assert.ok(parts.length>8);
   assert.ok(parts.every(tile=>tile.total_tiles===parts.length));
   // Far beyond what a plan may hold, the measured size is given with the refusal.
   await page.locator("main").evaluate(node=>{node.style.height="900000px";});
   const oversized=await ui.capture({kind:"full_page"});
   assert.equal(oversized.status,"CAPTURE_LIMIT");
   assert.deepEqual(Object.keys(oversized.data).sort(),["height_pixels","max_tiles","pixels","width_pixels"]);
   assert.equal(oversized.data.pixels,oversized.data.width_pixels*oversized.data.height_pixels);
   await page.locator("input").first().evaluate(node=>node.type="password");
   artifacts.clear();
   assert.equal((await ui.capture({kind:"viewport",resolution:"uhd"})).status,"OK","a password-type field does not stop a capture");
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
   const ui=createPageNavigation(page,origin,verify,{artifacts,effectGate:gate,captureAllowed:()=>true});
   const observed=await ui.observe({view:"compact"});
   assert.equal(observed.status,"OK");
   const items=observed.data.items;
   for(const name of ["Event distribution","Severity summary"]){
     const item=items.find(item=>item.name===name);
     assert.ok(item?.ref&&item.capture_only,JSON.stringify(items));
     const target={revision:observed.data.revision,ref:item.ref};
     assert.equal((await ui.inspect_ref(target)).data.capture_only,true);
     // A capture-only reference is evidence, not a control: acting on it is refused before anything is dispatched.
     assert.deepEqual(await ui.act_ref({...target,kind:"click"}),{status:"INVALID_INPUT"});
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

test("a frame element capture is refused, and the viewport capture preserves the rendered frame pixels",{timeout:30000},async()=>{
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
   const ui=createPageNavigation(page,origin,verify,{artifacts,effectGate:gate,captureAllowed:()=>true});
   const observed=await ui.observe({view:"compact"});
   const chart=observed.data.items.find(item=>item.name==="Embedded chart");
   assert.ok(chart?.ref&&chart.capture_only,JSON.stringify(observed));
   const target={kind:"element",revision:observed.data.revision,ref:chart.ref};
   assert.deepEqual(await ui.capture(target),{status:"FORBIDDEN"},"a Universal Browser reads no pixels through a frame element reference");
   const pixel=(bytes,x,y)=>page.evaluate(async({encoded,x,y})=>{
     const img=await createImageBitmap(new Blob([Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0))],{type:"image/png"}));
     const canvas=new OffscreenCanvas(1,1),ctx=canvas.getContext("2d");
     ctx.drawImage(img,x,y,1,1,0,0,1,1);img.close();return [...ctx.getImageData(0,0,1,1).data];
   },{encoded:bytes.toString("base64"),x,y});
   const whole=await ui.capture({kind:"viewport"});
   const wholeBytes=(await artifacts.read(whole.data.id)).data.bytes;
   const nativeViewport=await page.screenshot({type:"png",scale:"device",animations:"disabled"});
   assert.ok(wholeBytes.equals(nativeViewport),"normal viewport preserves the rendered frame");
   assert.deepEqual(await pixel(wholeBytes,150,200),[0,255,0,255],"the rendered frame pixels are original");
   await page.frameLocator("iframe").locator("figure").evaluate(node=>node.insertAdjacentHTML("beforeend",'<input type="password">'));
   assert.deepEqual(await ui.capture(target),{status:"FORBIDDEN"});
 }finally{artifacts?.close();await browser.close();}
});

test("T07 renders main, iframe and open-shadow password fields as Chromium paints them on each capture path",{timeout:45000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 let artifacts;
 try{
   const page=await browser.newPage({viewport:{width:640,height:480}});
   const canaries=["capture-main-A","capture-frame-B","capture-open-C","capture-closed-D","capture-closed-E"];
   const field=(value,attrs='type="password"')=>`<input ${attrs} value="${value}" style="width:160px;height:26px;display:block">`;
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:route.request().url().endsWith("/pane")?
     `<!doctype html><body style="margin:0">${field(canaries[1],'autocomplete="one-time-code"')}</body>`:
     `<!doctype html><style>body{margin:0;background:white}figure{margin:0;width:400px;height:360px;background:#00ff00}
       iframe{display:block;width:260px;height:65px;border:0}</style>
       <figure aria-label="Settings"><button>Refresh</button><button>Save</button><button>Reset</button><button>Export</button>${field(canaries[0])}
         <iframe src="/pane"></iframe><div id="opened"></div><div id="closed"></div>
         <input aria-label="Ordinary input" value="ordinary value">
       </figure><script>
         document.querySelector('#opened').attachShadow({mode:'open'}).innerHTML=${JSON.stringify(field(canaries[2]))};
         const root=document.querySelector('#closed').attachShadow({mode:'closed'});
         root.innerHTML=${JSON.stringify(field(canaries[3]))};
         window.replaceClosedValue=()=>{root.querySelector('input').value=${JSON.stringify(canaries[4])};};
       </script>`}));
   await page.goto(origin+"/settings");
   const verify=async()=>({authenticated:true});
   artifacts=createSessionArtifacts({origin,verify});
   const ui=createBrowserNavigation(page,origin,verify,
     {effectGate:createEffectGate(),artifacts,captureAllowed:()=>true});
   const observed=await ui.observe({view:"compact"});
   assert.equal(observed.status,"OK");
   assert.equal(observed.data.credential_fields,3);
   const figure=observed.data.items.find(item=>item.role==="figure");
   assert.ok(figure?.ref&&figure.capture_only);
   const point=async locator=>{
     const {x,y,width,height}=await locator.boundingBox();
     return [Math.floor(x+width/2),Math.floor(y+height/2)];
   };
   const points=await Promise.all([
     point(page.locator('figure > input[type="password"]')),
     point(page.frameLocator("iframe").locator("input")),
     point(page.locator("#opened input"))
   ]);
   const ordinary=await point(page.getByRole("textbox",{name:"Ordinary input"}));
   const decode=(encoded,type)=>page.evaluate(async({encoded,points,type})=>{
     const bytes=Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0));
     const image=await createImageBitmap(new Blob([bytes],{type}));
     const canvas=new OffscreenCanvas(image.width,image.height),ctx=canvas.getContext("2d");
     ctx.drawImage(image,0,0);
     const colors=points.map(([x,y])=>Array.from(ctx.getImageData(x,y,1,1).data));
     image.close();
     return colors;
   },{encoded:encoded.toString("base64"),points:[...points,ordinary],type});
   const metadata=[observed];
   async function capture(input){
     const result=await ui.capture(input);
     assert.equal(result.status,"OK");
     metadata.push(result);
     const saved=await artifacts.read(result.data.id);
     assert.equal(saved.status,"OK");
     const bytes=saved.data.bytes;
     const colors=await decode(bytes,"image/png");
     assert.ok(colors.every(color=>!(color[0]===255&&color[1]===0&&color[2]===255)),"no overlay is painted over any field");
     return bytes;
   }
   const initial=await capture({kind:"viewport"});
   await capture({kind:"full_page"});
   const rect={x:0,y:0,width:400,height:300};
   await capture({kind:"region",rect});
   await capture({kind:"tile",rect});
   await capture({kind:"element",revision:observed.data.revision,ref:figure.ref});
   const preview=await ui.preview({});
   assert.equal(preview.status,"OK");
   metadata.push(preview.data);
   const isMask=([red,green,blue])=>red>220&&green<35&&blue>220;
   const jpeg=await decode(preview.image,"image/jpeg");
   assert.ok(jpeg.every(color=>!isMask(color)));
   const native=await page.screenshot({type:"png",scale:"device",animations:"disabled"});
   assert.ok(initial.equals(native),"the viewport capture equals the native Chromium screenshot");
   const savedMetadata=JSON.stringify(metadata);
   for(const canary of canaries){
     assert.equal(savedMetadata.includes(canary),false);
     assert.equal(initial.includes(canary),false);
   }
 }finally{artifacts?.close();await browser.close();}
});

test("T06/T07 ordered scroll clips keep refs and publish no tiles after navigation",{timeout:45000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 const verify=async()=>({authenticated:true});
 const artifacts=createSessionArtifacts({origin,verify});
 try{
   const page=await browser.newPage({viewport:{width:640,height:480}});
   const fields=[120,550,990].map((y,index)=>
     `<input type="password" value="scroll-canary-${index}" style="position:absolute;left:24px;top:${y}px;width:120px;height:24px">`);
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <style>body,figure{margin:0}figure{position:relative;height:1100px}button{margin-top:60px}</style>
     <figure aria-label="Long chart"><button>Refresh chart</button><button>Zoom</button><button>Export</button><button>Share</button><button>Print</button>${fields.join("")}</figure>
     <script>window.resizes=0;addEventListener("resize",()=>window.resizes++);</script>`}));
   await page.goto(origin+"/chart");
   await page.evaluate(()=>scrollTo(0,37));
   const ui=createBrowserNavigation(page,origin,verify,
     {effectGate:createEffectGate(),artifacts,captureAllowed:()=>true});
   const observed=await ui.observe({view:"compact"});
   assert.equal(observed.status,"OK");
   const {items,revision}=observed.data;
   const button=items.find(item=>item.name==="Refresh chart");
   const figure=items.find(item=>item.role==="figure");
   assert.ok(button?.ref&&figure?.ref);
   const render={css_viewport:{width:640,height:480},dpr:1,scale:1,method:"scroll_clip",
     upscaled:false,layout_changed:false};
   async function checkTiles(input){
     const result=await ui.capture(input);
     assert.equal(result.status,"OK",JSON.stringify(result));
     assert.deepEqual(result.data.render,render);
     assert.deepEqual(result.data.tiles.map(({width,height,tile})=>
       [tile.index,tile.x,tile.y,width,height,tile.overlap_y]),
       [[0,0,0,640,480,0],[1,0,416,640,480,64],[2,0,832,640,268,64]]);
     for(const [index,tile] of result.data.tiles.entries()){
       assert.deepEqual(tile.render,render);
       const {data}=await artifacts.read(tile.id);
       assert.equal(data.bytes.includes("scroll-canary-"),false);
       const pixel=await page.evaluate(async({encoded,y})=>{
         const image=await createImageBitmap(new Blob([Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0))],
           {type:"image/png"}));
         const ctx=new OffscreenCanvas(1,1).getContext("2d");
         ctx.drawImage(image,30,y,1,1,0,0,1,1);
         image.close();
         return [...ctx.getImageData(0,0,1,1).data];
       },{encoded:data.bytes.toString("base64"),y:[132,562,1002][index]-tile.tile.y});
       assert.notDeepEqual(pixel,[255,0,255,255]);
     }
     assert.deepEqual(await page.evaluate(()=>[scrollY,window.resizes]),[37,0]);
     assert.equal((await ui.inspect_ref({revision,ref:button.ref})).status,"OK");
     artifacts.clear();
   }
   await checkTiles({kind:"full_page"});
   await checkTiles({kind:"element",revision,ref:figure.ref});
   await checkTiles({kind:"tile",rect:{x:0,y:0,width:640,height:1100}});

   const original=page.screenshot.bind(page);
   const hook=t.mock.method(page,"screenshot",async options=>{
     const bytes=await original(options);
     await page.goto(origin+"/replacement");
     return bytes;
   });
   assert.deepEqual(await ui.capture({kind:"full_page"}),{status:"STILL_LOADING",data:{reason:"document_changed"}});
   assert.equal(hook.mock.callCount(),1);
   assert.deepEqual((await artifacts.list()).data.artifacts,[]);
 }finally{artifacts.close();await browser.close();}
});

test("T07 C0 marks a change of width separately from a height-only resize",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 const verify=async()=>({authenticated:true});
 const artifacts=createSessionArtifacts({origin,verify});
 try{
   const page=await browser.newPage({viewport:{width:960,height:480},deviceScaleFactor:2});
   await page.route(origin+"/home",route=>route.fulfill({contentType:"text/html",body:"<!doctype html><main>Chart</main>"}));
   await page.goto(origin+"/home");
   const ui=createPageNavigation(page,origin,verify,{artifacts,deviceScaleFactor:2,captureAllowed:()=>true});
   const heightOnly=await ui.capture({kind:"viewport",resolution:"fhd"});
   assert.equal(heightOnly.status,"OK");
   assert.deepEqual(heightOnly.data.render,{css_viewport:{width:960,height:540},dpr:2,scale:2,
     method:"C0",upscaled:false,layout_changed:false});
   assert.deepEqual(page.viewportSize(),{width:960,height:480});
   const widthChanged=await ui.capture({kind:"viewport",resolution:"qhd"});
   assert.equal(widthChanged.status,"OK");
   assert.equal(widthChanged.data.render.layout_changed,true);
 }finally{artifacts.close();await browser.close();}
});

test("T07 large elements tile across a nested scrollport and restore both axes",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage({viewport:{width:320,height:240}});
   await page.route(origin+"/nested",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <style>body{margin:0}main{margin:10px;width:240px;height:160px;overflow:auto;scrollbar-width:none}
     figure{margin:0;position:relative;width:480px;height:320px;background:linear-gradient(120deg,red,blue)}</style>
     <main><figure><input type="password" value="tile-canary-0" style="position:absolute;left:100px;top:30px;width:60px;height:20px"><input type="password" value="tile-canary-3" style="position:absolute;left:300px;top:200px;width:60px;height:20px"></figure></main>
     <script>window.resizes=0;addEventListener("resize",()=>window.resizes++);</script>`}));
   await page.goto(origin+"/nested");
   const port=page.locator("main");
   await port.evaluate(node=>node.scrollTo(13,17));
   const result=await renderOriginalPng(page,{kind:"element"},{locator:page.locator("figure"),
     dpr:1,stillCurrent:async()=>true,timeout:5000});
   assert.equal(result.status,"OK");
   assert.deepEqual(result.captures.map(({tile,bytes})=>
     [tile.index,tile.x,tile.y,tile.overlap_x,tile.overlap_y,bytes.readUInt32BE(16),bytes.readUInt32BE(20)]),
     [[0,0,0,0,0,240,160],[1,240,0,0,0,240,160],[2,0,160,0,0,240,160],[3,240,160,0,0,240,160]]);
   // Fields are painted by Chromium; no mask color is applied in any tile.
   const pixel=(bytes,x,y)=>page.evaluate(async({encoded,x,y})=>{
     const raw=Uint8Array.from(atob(encoded),character=>character.charCodeAt(0));
     const image=await createImageBitmap(new Blob([raw],{type:"image/png"}));
     const canvas=new OffscreenCanvas(image.width,image.height),context=canvas.getContext("2d");
     context.drawImage(image,0,0);
     image.close();
     return Array.from(context.getImageData(x,y,1,1).data).slice(0,3);
   },{encoded:bytes.toString("base64"),x,y});
   assert.notDeepEqual(await pixel(result.captures[0].bytes,130,40),[255,0,255]);
   assert.notDeepEqual(await pixel(result.captures[3].bytes,90,50),[255,0,255]);
   assert.deepEqual(await port.evaluate(node=>[node.scrollLeft,node.scrollTop,window.resizes]),[13,17,0]);
 }finally{await browser.close();}
});

test("T06/T07 C2 preset captures preserve the layout and refs and render credential-type fields in every frame unmodified",{timeout:60000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 const verify=async()=>({authenticated:true});
 const artifacts=createSessionArtifacts({origin,verify});
 const canaries=["c2-main-secret","c2-frame-secret","c2-shadow-secret"];
 try{
   const viewport={width:1280,height:720};
   const page=await browser.newPage({viewport});
   await page.route(origin+"/**",route=>{
     const path=new URL(route.request().url()).pathname;
     const body=path==="/frame"?`<!doctype html><input type="password" value="${canaries[1]}">`:
       `<!doctype html>
       <style>body{margin:0}main{padding:30px;height:1000px}iframe{display:block}</style>
       <main><div id="chart"></div><button>Zoom</button><button>Export</button><button>Share</button>
       <button>Print</button><input id="credential" type="password" value="${canaries[0]}">
       <iframe src="/frame"></iframe><div id="shadow"></div></main>
       <script>
         window.resizes=0;
         const render=()=>document.querySelector("#chart").innerHTML="<button>Refresh chart</button>";
         render();
         addEventListener("resize",()=>{window.resizes++;render();});
         document.querySelector("#shadow").attachShadow({mode:"open"}).innerHTML=
           '<input type="password" value="${canaries[2]}">';
       </script>`;
     return route.fulfill({contentType:"text/html",body});
   });
   await page.goto(origin+"/chart");
   await page.evaluate(()=>scrollTo(0,19));
   const ui=createBrowserNavigation(page,origin,verify,
     {effectGate:createEffectGate(),artifacts,captureAllowed:()=>true});
   const observed=await ui.observe({view:"compact"});
   assert.equal(observed.status,"OK");
   assert.equal(observed.data.credential_fields,3);
   const ref=observed.data.items.find(item=>item.name==="Refresh chart")?.ref;
   assert.ok(ref);
   const target={revision:observed.data.revision,ref};
   const fields=[page.locator("#credential"),page.frameLocator("iframe").locator("input"),page.locator("#shadow input")];
   const boxes=()=>Promise.all([page.locator("main"),page.locator("#chart button"),...fields].map(locator=>locator.boundingBox()));
   const before=await boxes();
   const facts=()=>page.evaluate(()=>({
     width:document.documentElement.clientWidth,height:innerHeight,dpr:devicePixelRatio,scroll:scrollY,resizes:window.resizes
   }));
   const initial=await facts();
   const assertRestored=async()=>{
     await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
     assert.deepEqual(page.viewportSize(),viewport);
     assert.deepEqual(await facts(),initial);
     for(const frame of page.frames())
       assert.equal(await frame.locator("[data-capture-credential-overlay]").count(),0);
   };
   const resize=t.mock.method(page,"setViewportSize",()=>assert.fail("C2 called setViewportSize"));
   for(const [resolution,width,height,scale] of [["fhd",1920,1080,1.5],["qhd",2560,1440,2],["uhd",3840,2160,3]]){
     const result=await ui.capture({kind:"viewport",resolution});
     assert.equal(result.status,"OK",JSON.stringify(result));
     assert.deepEqual([result.data.width,result.data.height],[width,height]);
     assert.deepEqual(result.data.render,{css_viewport:viewport,dpr:scale,scale,method:"C2",upscaled:false,layout_changed:false});
     await assertRestored();
     assert.deepEqual(await boxes(),before);
     assert.equal((await ui.inspect_ref(target)).status,"OK");
     const saved=await artifacts.read(result.data.id);
     assert.equal(saved.status,"OK");
     const {bytes}=saved.data;
     for(const canary of canaries){
       assert.equal(bytes.includes(canary),false);
       assert.equal(JSON.stringify({observed,result}).includes(canary),false);
     }
     const points=before.slice(2).map(({x,y,width,height})=>
       [Math.floor((x+width/2)*scale),Math.floor((y+height/2)*scale)]);
     const colors=await page.evaluate(async({encoded,points})=>{
       const raw=Uint8Array.from(atob(encoded),character=>character.charCodeAt(0));
       const image=await createImageBitmap(new Blob([raw],{type:"image/png"}));
       const context=new OffscreenCanvas(1,1).getContext("2d");
       const pixels=points.map(([x,y])=>{
         context.drawImage(image,x,y,1,1,0,0,1,1);
         return [...context.getImageData(0,0,1,1).data];
       });
       image.close();
       return pixels;
     },{encoded:bytes.toString("base64"),points});
     assert.ok(colors.every(color=>!(color[0]===255&&color[1]===0&&color[2]===255)));
     artifacts.clear();
   }
   assert.equal(resize.mock.callCount(),0);
   assert.equal((await ui.act_ref({...target,kind:"wait"})).status,"OK");

   const capture=()=>ui.capture({kind:"viewport",resolution:"fhd"});
   const noArtifact=async()=>assert.deepEqual((await artifacts.list()).data.artifacts,[]);
   const context=page.context(),newSession=context.newCDPSession.bind(context);
   const intercept=hook=>t.mock.method(context,"newCDPSession",async target=>{
     const session=await newSession(target),send=session.send.bind(session);
     t.mock.method(session,"send",(method,params)=>method==="Page.captureScreenshot"?hook(send,method,params):send(method,params));
     return session;
   });
   const failure=intercept(()=>{throw Error("synthetic CDP failure");});
   assert.deepEqual(await capture(),{status:"BROWSER_UNAVAILABLE"});
   failure.mock.restore();
   await assertRestored();
   await noArtifact();

   intercept(async(send,method,params)=>{
     const result=await send(method,params);
     await page.goto(origin+"/replacement");
     return result;
   });
   assert.deepEqual(await capture(),{status:"STILL_LOADING",data:{reason:"document_changed"}});
   assert.equal(await page.evaluate(()=>devicePixelRatio),initial.dpr);
   for(const frame of page.frames())
     assert.equal(await frame.locator("[data-capture-credential-overlay]").count(),0);
   await noArtifact();
 }finally{artifacts.close();await browser.close();}
});
