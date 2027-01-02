// The picture of a browser for whoever looks on while the AI works, with a real Chromium: it follows the page the AI acts on, shows
// how the page ended up, waits for a slow viewer without waiting for more than one picture, and changes nothing.
import {after,before,test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createWatchDriver} from "./watch_driver.mjs";
import {createResizer} from "./shared_viewport.mjs";

let browser,context,eye;
before(async()=>{browser=await chromium.launch();context=await browser.newContext({viewport:{width:900,height:600}});eye=await (await browser.newContext()).newPage();});
after(async()=>{await browser?.close();});
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const until=async(ready,ms=5000)=>{const end=Date.now()+ms;while(!await ready()){if(Date.now()>end)return false;await pause(25);}return true;};
const colour=frame=>eye.evaluate(async data=>{
 const image=new Image();image.src="data:image/jpeg;base64,"+data;await image.decode();
 const canvas=document.createElement("canvas");canvas.width=image.width;canvas.height=image.height;
 const area=canvas.getContext("2d");area.drawImage(image,0,0);
 const [r,g,b]=area.getImageData(image.width/2,image.height/2,1,1).data;return r>200&&g<90?"red":g>150&&r<90?"green":b>200?"blue":"other";
},frame.data.toString("base64"));
const paint=(page,name)=>page.evaluate(value=>{document.body.style.background=value;},name);

function watched(...pages){
 const list=pages.map((page,index)=>({id:"tab-"+index,page,origin:"https://site-"+index+".invalid"}));
 const listeners=new Set();
 const state={list,shown:pages[0],frames:[],stopped:0,ended:0,held:0};
 state.driver=createWatchDriver({pages:()=>state.list,shown:()=>state.shown,subscribe:notify=>{listeners.add(notify);return()=>listeners.delete(notify);},hold:()=>{state.held++;return()=>{state.held--;};},onEnded:()=>{state.ended++;}});
 state.tell=()=>{for(const notify of listeners)notify();};
 state.open=(write=true)=>{
  const answer=state.driver.openStream({onFrame:frame=>{state.frames.push(frame);if(write)answer.stream.wrote(state.frames.length);},onStopped:()=>{state.stopped++;}});
  return answer;
 };
 state.last=async()=>state.frames.length?colour(state.frames.at(-1)):null;
 return state;
}

test("a page that changes in a rush and then stands still is shown as it stands",async()=>{
 const page=await context.newPage();
 await page.setContent("<body style='background:red'>");
 const view=watched(page);
 assert.equal(view.held,0);
 assert.equal(view.open().status,200);
 assert.equal(view.held,1,"the browser draws while somebody looks");
 assert.ok(await until(()=>view.frames.length>0),"a page that stands still has a picture");
 assert.equal(await view.last(),"red");
 assert.deepEqual([view.frames[0].width,view.frames[0].height],[900,600]);
 // Forty changes in less than half a second, the last one of which counts.
 const began=view.frames.length;
 await page.evaluate(async()=>{for(let i=0;i<40;i++){document.body.style.background=i%2?"red":"blue";await new Promise(requestAnimationFrame);}document.body.style.background="lime";});
 assert.ok(await until(async()=>await view.last()==="green"),"the last change is shown");
 assert.ok(view.frames.length-began<=8,"not every change is a picture: "+(view.frames.length-began));
 // Nothing moves: nothing is sent.
 await pause(600);
 const quiet=view.frames.length;
 await pause(800);
 assert.equal(view.frames.length,quiet);
 assert.deepEqual(page.viewportSize(),{width:900,height:600});
 await view.driver.end();
 assert.deepEqual([view.stopped,view.ended,view.held],[1,1,0]);
 await page.close();
});

test("a viewer that does not read gets one picture, and then the newest",async()=>{
 const page=await context.newPage();
 await page.setContent("<body style='background:red'>");
 const view=watched(page);
 const answer=view.open(false);
 assert.ok(await until(()=>view.frames.length===1));
 for(let i=0;i<30;i++){await paint(page,i%2?"red":"blue");await pause(20);}
 await paint(page,"lime");
 // The page is as quick as without a viewer: nothing waits for the pictures.
 const started=performance.now();
 for(let i=0;i<20;i++)await page.evaluate(()=>document.body.offsetHeight);
 assert.ok(performance.now()-started<1000);
 assert.equal(view.frames.length,1);
 answer.stream.wrote(1);
 assert.ok(await until(async()=>{answer.stream.wrote(view.frames.length);return await view.last()==="green";}));
 assert.ok(view.frames.length<=4,"what was missed is not caught up on: "+view.frames.length);
 await view.driver.end();
 await page.close();
});

test("it goes where the AI goes, and stays when a tab is closed",async()=>{
 const one=await context.newPage(),two=await context.newPage();
 await one.setContent("<body style='background:red'>");await two.setContent("<body style='background:lime'>");
 const view=watched(one,two);
 view.open();
 assert.ok(await until(async()=>await view.last()==="red"));
 view.shown=two;view.driver.moved();
 assert.ok(await until(async()=>await view.last()==="green"));
 assert.equal(view.driver.tabs().selected,"tab-1");
 await two.close();
 view.list=view.list.slice(0,1);view.tell();
 assert.ok(await until(async()=>await view.last()==="red"));
 assert.equal(view.stopped,0);
 view.list=[];view.tell();
 assert.ok(await until(()=>view.stopped===1),"without a page there is no picture to wait for");
 await view.driver.end();
 await one.close();
});

test("there is nothing to act with",async()=>{
 const page=await context.newPage();
 const view=watched(page);
 assert.deepEqual(await view.driver.input({kind:"text",text:"no"}),{status:409});
 for(const name of ["switchTab","viewport","giveBack","cancel"])assert.equal(await view.driver[name]({}),409);
 assert.equal(view.open().status,200);
 assert.equal(view.open().status,409,"one picture at a time");
 await view.driver.end();
 assert.equal(view.open().status,404);
 await page.close();
});

test("late attachment is detached and the same tab is tried again",async()=>{
 let attempts=0,detached=0;
 const session={on(){},async send(){},async detach(){detached++;}};
 const view=watched({context:()=>({async newCDPSession(){if(++attempts===1)await pause(3100);return session;}})});
 view.open();
 try {assert.ok(await until(()=>detached===1&&attempts===2));}
 finally {await view.driver.end();}
 assert.equal(detached,2);
});

test("the window of whoever looks on gives the page its shape, between two requests of the AI, and a difference nobody sees changes nothing",async()=>{
 const page=await context.newPage();
 await page.setContent("<body style='background:red'>");
 const asked=[];let busy=true;
 const resizer=createResizer(()=>busy,{waitMs:200}),set=page.setViewportSize.bind(page);
 page.setViewportSize=size=>{asked.push(size);return set(size);};
 const driver=createWatchDriver({pages:()=>[{id:"tab",page,origin:null}],shown:()=>page,resize:resizer.resize});
 assert.equal(await driver.viewport({width:1440,height:848}),409,"a request of the AI runs: the window asks again");
 assert.deepEqual(page.viewportSize(),{width:900,height:600});
 busy=false;
 assert.equal(await driver.viewport({width:1440,height:848}),204);
 assert.deepEqual(page.viewportSize(),{width:1440,height:848});
 assert.equal(await driver.viewport({width:1436,height:850}),204);
 assert.equal(asked.length,1,"the page is not laid out anew for four pixels");
 for(const wrong of [{},{width:0,height:5},{width:10,height:10,x:1},null])assert.equal(await driver.viewport(wrong),422);
 await driver.end();
 assert.equal(await driver.viewport({width:1440,height:900}),404);
 await page.close();
});
