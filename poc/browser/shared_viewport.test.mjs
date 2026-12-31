import {test} from "node:test";
import assert from "node:assert/strict";
import {createResizer,nearly,sharedViewport} from "./shared_viewport.mjs";

test("the page takes the window's own proportions within what a page for a computer needs",()=>{
 assert.deepEqual(sharedViewport({width:1366,height:716}),{width:1366,height:716},"an ordinary window is taken as it is");
 assert.deepEqual(sharedViewport({width:1281,height:721}),{width:1280,height:720},"even pixels");
 // A tall or very large window is not cut on one side only: the picture fills it.
 for(const window of [{width:2560,height:1896},{width:3840,height:1980},{width:800,height:600}]){
  const page=sharedViewport(window);
  assert.ok(Math.abs(page.width/page.height-window.width/window.height)<0.01,JSON.stringify(page));
  assert.ok(page.width>=1024&&page.width<=2560&&page.height>=576&&page.height<=1440);
 }
 assert.deepEqual(sharedViewport({width:780,height:1688}),{width:1024,height:1440},"a phone gets the narrowest page and as much of its height as there may be");
});
test("a difference nobody sees lays no page out anew",()=>{
 assert.equal(nearly({width:1440,height:848},{width:1440,height:846}),true);
 assert.equal(nearly({width:1280,height:720},{width:1440,height:848}),false);
 assert.equal(nearly(null,{width:1280,height:720}),false);
});
// One window takes over from another while the size of the first is being set, or still waits for the AI.
for(const begun of [true,false])
test("the size that stays is that of the window that asked last: "+(begun?"the first is under way":"the first still waits"),async()=>{
 const set=[];let size={width:1280,height:720},busy=!begun,go;
 const held=new Promise(resolve=>{go=resolve;});
 const page={isClosed:()=>false,viewportSize:()=>size,setViewportSize:async to=>{size=to;if(!set.length)await held;set.push(to.width);}};
 const resizer=createResizer(()=>busy,{pauseMs:1}),signal=new AbortController().signal;
 const first=resizer.resize(page,{width:1600,height:900},signal);
 await new Promise(resolve=>setTimeout(resolve,10));
 const second=resizer.resize(page,{width:1280,height:720},signal);
 await new Promise(resolve=>setTimeout(resolve,10));
 busy=false;go();
 assert.deepEqual([await first,await second],begun?[true,true]:[false,true]);
 assert.deepEqual([set,size.width],begun?[[1600,1280],1280]:[[],1280]);
 assert.equal(resizer.running(),null);
});
