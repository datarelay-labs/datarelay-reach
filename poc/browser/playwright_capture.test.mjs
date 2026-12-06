import {test} from "node:test";
import assert from "node:assert/strict";
import {planTiles,renderOriginalPng,validCapture} from "./playwright_capture.mjs";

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
 assert.equal(planTiles({document:{width:32,height:600},viewport}).length,12);
 assert.deepEqual(planTiles({document:{width:32,height:601},viewport}),{status:"CAPTURE_LIMIT"});
 assert.deepEqual(planTiles({document,viewport:{width:0,height:50}}),{status:"CAPTURE_LIMIT"});
});

test("capture validation retains the exact kind, rectangle and preset contracts",()=>{
 const rect={x:0,y:1,width:2,height:3};
 for(const input of [{kind:"viewport"},{kind:"viewport",resolution:"uhd"},{kind:"region",rect},
   {kind:"tile",rect},{kind:"full_page"},{kind:"element",control:"search"},{kind:"element",revision:"r",ref:"e1"}])
   assert.equal(validCapture(input),true);
 for(const input of [{kind:"viewport",resolution:"hd720"},{kind:"tile",rect,resolution:"fhd"},
   {kind:"tile",rect:{...rect,x:-1}},{kind:"region",rect:{...rect,width:0}},
   {kind:"full_page",rect},{kind:"element"},{kind:"viewport",render:{}}])
   assert.equal(validCapture(input),false);
});

test("capture reports only bounded render facts for native and preset paths",async()=>{
 for(const [initial,input,method,layoutChanged,size] of [
   [{width:800,height:500},{kind:"viewport"},"native",false,{width:800,height:500}],
   [{width:800,height:500},{kind:"viewport",resolution:"fhd"},"C0",true,{width:960,height:540}],
   [{width:960,height:500},{kind:"viewport",resolution:"fhd"},"C0",false,{width:960,height:540}],
   [{width:960,height:540},{kind:"viewport",resolution:"fhd"},"native",false,{width:960,height:540}]
 ]){
   let viewport=initial;
   const page={viewportSize:()=>({...viewport,url:"private",text:"private"}),
     setViewportSize:async size=>{viewport={width:size.width,height:size.height};},evaluate:async()=>({x:0,y:0}),
     screenshot:async()=>Buffer.from("png")};
   const result=await renderOriginalPng(page,input,{mask:[{}],dpr:2,stillCurrent:async()=>true,timeout:1000});
   assert.equal(result.status,"OK");
   assert.deepEqual(result.render,{css_viewport:size,dpr:2,scale:2,method,upscaled:false,layout_changed:layoutChanged});
   assert.deepEqual(viewport,initial);
 }
});

test("scroll clips stay inside the viewport, keep masks and discard a changed document",async()=>{
 const mask=[{}],clips=[],viewport={width:100,height:100};
 let scrolled=9,current=true,interrupt=false;
 const page={viewportSize:()=>viewport,evaluate:async(fn,arg)=>{
   if(fn.name==="layout")return {x:0,y:scrolled,width:100,height:165};
   if(fn.name==="scrollWindow"){scrolled=Math.min(arg.y,65);return;}
   if(fn.name==="paintAfterScroll")return true;
   return {...arg,y:arg.y-scrolled};
 },screenshot:async options=>{
   assert.equal(options.mask,mask);
   assert.equal(Object.hasOwn(options,"fullPage"),false);
   clips.push(options.clip);
   if(interrupt)current=false;
   return Buffer.from("tile");
 }};
 const capture=()=>renderOriginalPng(page,{kind:"tile",rect:{x:15,y:5,width:80,height:145}},
   {mask,dpr:1,stillCurrent:async()=>current,timeout:1000});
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
