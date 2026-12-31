import {test} from "node:test";
import assert from "node:assert/strict";
import {planTiles,presetMetrics,renderOriginalPng,resolutions,validCapture} from "./playwright_capture.mjs";

test("planner covers exact fits, one-pixel overflow and both axes in row-major order",()=>{
 const viewport={width:100,height:100};
 const plan=document=>planTiles({document,viewport});
 assert.deepEqual(plan(viewport),[{index:0,x:0,y:0,width:100,height:100}]);
 assert.deepEqual(plan({width:101,height:101}),[
   {index:0,x:0,y:0,width:100,height:100},{index:1,x:36,y:0,width:65,height:100},
   {index:2,x:0,y:36,width:100,height:65},{index:3,x:36,y:36,width:65,height:65}
 ]);
 assert.deepEqual(plan({width:101,height:101}),plan({width:101,height:101}));
 assert.deepEqual(plan({width:100,height:200}).map(({y,height})=>[y,height]),[[0,100],[100,100]]);
 assert.deepEqual(plan({width:100,height:101}).map(({x,y})=>[x,y]),[[0,0],[0,36]]);
});

test("planner handles small scrollports and rejects over-limit plans before materializing them",()=>{
 const viewport={width:32,height:50},document={width:32,height:100};
 assert.deepEqual(planTiles({document,viewport,max:2}),[
   {index:0,x:0,y:0,width:32,height:50},{index:1,x:0,y:50,width:32,height:50}
 ]);
 assert.deepEqual(planTiles({document,viewport,max:1}),{status:"CAPTURE_LIMIT"});
 // A long page is taken in several answers; what bounds the plan is only that it stays a plan.
 assert.equal(planTiles({document:{width:32,height:30000},viewport}).length,600);
 assert.deepEqual(planTiles({document:{width:32,height:30001},viewport}),{status:"CAPTURE_LIMIT"});
 assert.deepEqual(planTiles({document,viewport:{width:0,height:50}}),{status:"CAPTURE_LIMIT"});
});

test("capture validation retains the exact kind, rectangle and preset contracts",()=>{
 const rect={x:0,y:1,width:2,height:3};
 for(const input of [{kind:"viewport"},{kind:"viewport",resolution:"uhd"},{kind:"region",rect},
   {kind:"tile",rect},{kind:"tile",rect,from_tile:8},{kind:"full_page"},{kind:"full_page",from_tile:16},{kind:"element",control:"search"},{kind:"element",revision:"r",ref:"e1",whole:true},{kind:"element",revision:"r",ref:"e1"}])
   assert.equal(validCapture(input),true);
 for(const input of [{kind:"viewport",resolution:"hd720"},{kind:"tile",rect,resolution:"fhd"},
   {kind:"tile",rect:{...rect,x:-1}},{kind:"region",rect:{...rect,width:0}},
   {kind:"full_page",rect},{kind:"full_page",whole:true},{kind:"full_page",from_tile:-1},{kind:"viewport",from_tile:1},{kind:"region",rect,from_tile:1},{kind:"element",revision:"r",ref:"e1",whole:false},{kind:"element"},{kind:"viewport",render:{}}])
   assert.equal(validCapture(input),false);
});

test("preset metrics preserve the CSS viewport within one output pixel of the target aspect",()=>{
 for(const [preset,scale] of [[resolutions.fhd,1.5],[resolutions.qhd,2],[resolutions.uhd,3]]){
   assert.deepEqual(presetMetrics({width:1280,height:720},preset),
     {width:1280,height:720,deviceScaleFactor:scale,mobile:false});
 }
 for(const height of [1079,1080,1081])
   assert.equal(presetMetrics({width:1920,height},resolutions.fhd)?.height,height);
 for(const height of [1078,1082])
   assert.equal(presetMetrics({width:1920,height},resolutions.fhd),null);
});

test("capture reports only bounded render facts for native and C0 paths",async()=>{
 for(const [initial,input,method,layoutChanged,size] of [
   [{width:800,height:500},{kind:"viewport"},"native",false,{width:800,height:500}],
   [{width:800,height:500},{kind:"viewport",resolution:"fhd"},"C0",true,{width:960,height:540}],
   [{width:960,height:500},{kind:"viewport",resolution:"fhd"},"C0",false,{width:960,height:540}]
 ]){
   let viewport=initial;
   const page={viewportSize:()=>({...viewport,url:"private",text:"private"}),
     setViewportSize:async size=>{viewport={width:size.width,height:size.height};},evaluate:async()=>({x:0,y:0}),
     screenshot:async()=>Buffer.from("png")};
   const result=await renderOriginalPng(page,input,{dpr:2,stillCurrent:async()=>true,timeout:1000});
   assert.equal(result.status,"OK");
   assert.deepEqual(result.render,{css_viewport:size,dpr:2,scale:2,method,upscaled:false,layout_changed:layoutChanged});
   assert.deepEqual(viewport,initial);
 }
});

test("C2 chooses CDP, reports output pixels and cleans up after capture or failure",async()=>{
 for(const failAt of [null,"Page.captureScreenshot","Emulation.clearDeviceMetricsOverride"]){
   const viewport={width:1280,height:720},calls=[];
   const session={send:async(method,params)=>{
     calls.push({method,params});
     if(method===failAt&&calls.filter(call=>call.method===method).length===1)throw Error("CDP failure");
     return {data:Buffer.from("png").toString("base64")};
   },detach:async()=>{calls.push({method:"detach"});}};
   const page={
     viewportSize:()=>viewport,
     context:()=>({newCDPSession:async target=>{assert.equal(target,page);return session;}}),
     evaluate:async(fn,arg)=>{
       if(fn.name==="layout")return {x:0,y:37};
       if(fn.name==="paintAfterScroll")return true;
       assert.deepEqual(arg,{x:0,y:37});
       calls.push({method:"restoreScroll"});
     },
     setViewportSize:async()=>assert.fail("C2 resized the viewport")
   };
   const result=await renderOriginalPng(page,{kind:"viewport",resolution:"fhd"},
     {dpr:1,stillCurrent:async()=>true,timeout:1000});
   assert.deepEqual(calls[0],{method:"Emulation.setDeviceMetricsOverride",
     params:{...viewport,deviceScaleFactor:1.5,mobile:false}});
   assert.equal(calls[1].method,"Page.captureScreenshot");
   // The page is scrolled by 37 px: CDP clips are in document coordinates.
   assert.deepEqual(calls[1].params.clip,{x:0,y:37,width:1280,height:720,scale:1});
   assert.deepEqual(calls.slice(-3).map(call=>call.method),
     ["Emulation.clearDeviceMetricsOverride","detach","restoreScroll"]);
   // The override is disabled by zero metrics before it is cleared, so the page never sees a restore resize.
   const lastSet=calls.map(call=>call.method).lastIndexOf("Emulation.setDeviceMetricsOverride");
   assert.deepEqual(calls[lastSet].params,{width:0,height:0,deviceScaleFactor:0,mobile:false});
   assert.ok(lastSet<calls.findIndex(call=>call.method==="Emulation.clearDeviceMetricsOverride"));
   if(failAt)assert.deepEqual(result,{status:"BROWSER_UNAVAILABLE"});
   else assert.deepEqual(result,{status:"OK",bytes:Buffer.from("png"),expectedPixels:resolutions.fhd,
     render:{css_viewport:viewport,dpr:1.5,scale:1.5,method:"C2",upscaled:false,layout_changed:false}});
 }
});

test("scroll clips stay inside the viewport, discard a changed document",async()=>{
 const clips=[],viewport={width:100,height:100};
 let scrolled=9,current=true,interrupt=false;
 const page={viewportSize:()=>viewport,evaluate:async(fn,arg)=>{
   if(fn.name==="layout")return {x:0,y:scrolled,width:100,height:165};
   if(fn.name==="scrollWindow"){scrolled=Math.min(arg.y,65);return;}
   if(fn.name==="paintAfterScroll")return true;
   return {...arg,y:arg.y-scrolled};
 },screenshot:async options=>{
   assert.equal(Object.hasOwn(options,"mask"),false);
   assert.equal(Object.hasOwn(options,"fullPage"),false);
   clips.push(options.clip);
   if(interrupt)current=false;
   return Buffer.from("tile");
 }};
 const capture=()=>renderOriginalPng(page,{kind:"tile",rect:{x:15,y:5,width:80,height:145}},
   {dpr:1,stillCurrent:async()=>current,timeout:1000});
 const result=await capture();
 assert.equal(result.status,"OK");
 assert.equal(result.render.method,"scroll_clip");
 assert.deepEqual(clips,[
   {x:15,y:0,width:80,height:100},{x:15,y:0,width:80,height:100},{x:15,y:12,width:80,height:73}
 ]);
 assert.deepEqual(result.captures.map(({tile})=>[tile.y,tile.overlap_y]),[[5,0],[41,64],[77,64]]);
 assert.equal(scrolled,9);
 interrupt=true;
 assert.deepEqual(await capture(),{status:"FORBIDDEN"});
 assert.equal(clips.length,4);
});

test("a context running at a DPR other than 1 keeps the C0 preset path",async()=>{
 let viewport={width:1280,height:720};
 const page={viewportSize:()=>viewport,context:()=>assert.fail("C2 used at DPR 2"),
   setViewportSize:async size=>{viewport={width:size.width,height:size.height};},evaluate:async()=>({x:0,y:0}),
   screenshot:async()=>Buffer.from("png")};
 const result=await renderOriginalPng(page,{kind:"viewport",resolution:"fhd"},
   {dpr:2,stillCurrent:async()=>true,timeout:1000});
 assert.equal(result.status,"OK");
 assert.equal(result.render.method,"C0");
});

test("an oversized full page reports the measured extent and tile limit before allocating a bitmap",async()=>{
 const viewport={width:100,height:100};
 const page={viewportSize:()=>viewport,evaluate:async fn=>fn.name==="layout"?
   {width:100,height:200000,x:0,y:0}:undefined};
 assert.deepEqual(await renderOriginalPng(page,{kind:"full_page"},{dpr:1,stillCurrent:async()=>true}),{
   status:"CAPTURE_LIMIT",data:{width_pixels:100,height_pixels:200000,pixels:20000000,max_tiles:600}
 });
});
