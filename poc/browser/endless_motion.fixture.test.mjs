import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Real use, 2026-12-26: every article of a public encyclopedia has a dot beside its account menu that pulses for ever, and
// browser_ready answered STILL_LOADING for as long as it was asked. An animation without an end is what an unnamed loader looks
// like too, so the two are told apart by what else goes on: a loader stands for work, and work shows as a request or a change.
const page=(motion,script="")=>`<!doctype html><title>Article</title><style>
 @keyframes pulse{0%{transform:scale(1);opacity:1}100%{transform:scale(3);opacity:0}}
 @keyframes spin{to{transform:rotate(360deg)}}
 ${motion}</style><nav><ul><li class="dot"><a href="/account">Account</a></li></ul></nav><h1>Article</h1><p id="state">Text</p><script>${script}</script>`;
const dot=`.dot::before{content:"";display:block;width:12px;height:12px;background:#36c;animation:pulse 3s ease infinite}`;
const loader=`#state{width:40px;animation:spin 1s linear infinite}`;
const pages={
 "/dot":page(dot),
 "/loader":page(loader,`fetch("/held").then(r=>r.text()).then(text=>{const p=document.querySelector("#state");p.style.animation="none";p.textContent=text;});`),
 "/rushing":page(loader,`let n=0;setInterval(()=>{document.querySelector("#state").textContent="Step "+ ++n;},40);`),
 "/changing":page(loader,`let n=0;setInterval(()=>{document.querySelector("#state").textContent="Step "+ ++n;},400);`)
};
async function withSite(path,body){
 const held=[];
 const server=http.createServer((request,response)=>{
  if(request.url==="/held"){held.push(response);return;}
  if(pages[request.url]){response.writeHead(200,{"content-type":"text/html"});response.end(pages[request.url]);return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),registeredSite:true});
  await tab.goto(origin+path);
  await body({tab,ui,release:text=>{for(const response of held.splice(0)){response.writeHead(200,{"content-type":"text/plain"});response.end(text);}}});
 }finally{for(const response of held)response.destroy();await browser.close();server.close();}
}
const ready=(ui,wait_ms)=>ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Article"}],wait_ms});

test("an ornament that moves for ever does not keep a finished page from being ready",{timeout:60000},async()=>{
 await withSite("/dot",async({tab,ui})=>{
  const result=await ready(ui,8000);
  assert.equal(result.data?.state,"READY",JSON.stringify(result));
  assert.equal(await tab.evaluate(()=>document.getAnimations().filter(animation=>animation.playState==="running").length),1,"the dot still moves");
 });
});

test("an unnamed loader is waited for while its request is open",{timeout:60000},async()=>{
 await withSite("/loader",async({ui,release})=>{
  const waiting=await ready(ui,4500);
  assert.equal(waiting.data?.state,"STILL_LOADING",JSON.stringify(waiting));
  // The document has loaded, and a wait that ends does not make it otherwise.
  assert.equal(waiting.data.reached_level,"document",JSON.stringify(waiting));
  assert.ok(!waiting.data.pending.includes("document"),JSON.stringify(waiting));
  release("Done");
  const done=await ready(ui,8000);
  assert.equal(done.data?.state,"READY",JSON.stringify(done));
 });
});

test("an unnamed loader is waited for while the page goes on changing",{timeout:60000},async()=>{
 await withSite("/changing",async({ui})=>{
  const result=await ready(ui,4500);
  assert.equal(result.data?.state,"STILL_LOADING",JSON.stringify(result));
 });
});

test("a last sample that is cut short before the time is up says nothing against the document",{timeout:60000},async()=>{
 await withSite("/rushing",async({tab,ui})=>{
  const evaluate=tab.evaluate.bind(tab),locator=tab.locator.bind(tab),wait=4500;
  await ready(ui,1500);
  const started=performance.now();
  let cut=0;
  // The last sample comes to nothing while a moment is left, and the time runs out before the round is over.
  const at=()=>performance.now()-started;
  tab.evaluate=(...given)=>at()<wait-700?evaluate(...given):
   new Promise(resolve=>{cut++;setTimeout(()=>resolve(null),Math.max(0,wait-60-at()));});
  tab.locator=(...given)=>{
   const found=locator(...given);
   if(!String(given[0]).includes("aria-busy"))return found;
   const all=found.evaluateAll.bind(found);
   found.evaluateAll=async(...asked)=>{if(at()>wait-61)await new Promise(resolve=>setTimeout(resolve,180));return all(...asked);};
   return found;
  };
  const waiting=await ready(ui,wait);
  assert.ok(cut>0);
  assert.equal(waiting.data?.reached_level,"document",JSON.stringify(waiting));
 });
});
