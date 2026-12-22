import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {genericLoginHtml,loginHtml,loginCss,loginScriptFor} from "../mcp/native_login_view.mjs";

test("status, readiness and stream reconnects preserve the picture and remote viewport",async t=>{
 const browser=await chromium.launch({chromiumSandbox:true});
 t.after(()=>browser.close());
 const failures=[];
 for(const generic of [true,false]) for(const [width,height] of [[360,740],[390,844],[430,932],[1280,800]]){
  const page=await browser.newPage({viewport:{width,height},isMobile:width<600});
  await page.setContent((generic?genericLoginHtml:loginHtml).replace('<script src="view.js"></script>',""));
  await page.addStyleTag({content:loginCss});
  await page.evaluate(()=>{
   const canvas=document.createElement("canvas");
   canvas.width=640;canvas.height=480;
   const jpeg=Uint8Array.from(atob(canvas.toDataURL("image/jpeg").split(",")[1]),c=>c.charCodeAt(0));
   const frame=new Uint8Array(12+jpeg.length),header=new DataView(frame.buffer);
   header.setUint32(0,jpeg.length);header.setUint32(4,1);header.setUint16(8,640);header.setUint16(10,480);
   frame.set(jpeg,12);
   window.initialStatus=document.querySelector("#status").textContent;
   window.sizes=[];
   window.fetch=async(path,options)=>{
    if(path==="stream")return new Response(new ReadableStream({start(c){
     window.feed=()=>c.enqueue(frame);window.disconnect=()=>c.close();
    }}),{headers:{"x-isoc-viewer-origin":"https://fixture.invalid"}});
    if(path==="viewport"){sizes.push(JSON.parse(options.body));return new Response(null,{status:204});}
    return new Response(null,{status:425});
   };
  });
  const script=loginScriptFor(null,generic);
  await page.addScriptTag({content:script});
  await page.evaluate(()=>window.feed());
  await page.waitForFunction(()=>document.querySelector("#screen").naturalWidth && sizes.length);
  const initial=await page.locator("#screen").boundingBox();
  await page.evaluate(()=>{
   window.transitions=[];
   new MutationObserver(()=>{
    const {x,y,width,height}=document.querySelector("#screen").getBoundingClientRect();
    transitions.push({x,y,width,height});
   }).observe(document.querySelector("#status"),{childList:true,subtree:true,characterData:true});
   window.disconnect();
  });
  await page.waitForFunction(()=>document.querySelector("#status").textContent.startsWith("Reconnecting"));
  await page.waitForFunction(()=>document.querySelector("#status").textContent.startsWith("Viewer connected"));
  await page.waitForTimeout(350);
  await page.evaluate(()=>window.feed());
  await page.waitForFunction(()=>!document.querySelector("#status").textContent);
  await page.waitForTimeout(350);
  const cycle=await page.evaluate(()=>transitions);
  assert.ok(cycle.length>=3);
  for(const box of cycle)assert.deepEqual(box,initial);
  const result=await page.evaluate(source=>{
   // Include both branches of the hand-back message and literals from the
   // input, tab, cancel and return handlers, without firing user actions.
   const messages=new Set(["",waitingForImage,reconnecting,sending,window.initialStatus]);
   for(const [,expression] of source.matchAll(/(?:status\.textContent = |stop\()([^;]+);/gu)){
    for(const [,message] of expression.matchAll(/"([^"]*)"/gu))messages.add(message);
   }
   const rects=new Set(),ys=[],heights=[];
   let readable=true;
   for(const args of [[false],[true],[false,true],[false,false,1],[false,false,2],[false,false,3]]){
    setReady(...args);
    for(const message of messages){
     document.querySelector("#status").textContent=message;
     fit();
     const {x,y,width,height}=document.querySelector("#screen").getBoundingClientRect();
     rects.add(JSON.stringify({x,y,width,height}));ys.push(y);heights.push(stage.clientHeight);
     for(const node of document.querySelectorAll("#state > *")){
      readable &&= node.getAttribute("role")==="status" &&
       (node.getAttribute("aria-live")??"polite")==="polite" &&
       getComputedStyle(node).visibility==="visible" && node.clientHeight>0 && node.clientWidth>=90 &&
       node.scrollWidth<=node.clientWidth && (node.scrollHeight<=node.clientHeight || getComputedStyle(node).overflowY==="auto");
     }
    }
   }
   const spread=a=>Math.max(...a)-Math.min(...a);
   return {count:messages.size,rects:rects.size,first:[...rects][0],dy:spread(ys),dh:spread(heights),sizes,readable};
  },script);
  console.log(generic?"generic":"native",width,JSON.stringify(result));
  if(result.rects!==1 || result.first!==JSON.stringify(initial) || result.sizes.length!==1 || !result.readable)failures.push([generic,width]);
  await page.close();
 }
 assert.deepEqual(failures,[]);
});
