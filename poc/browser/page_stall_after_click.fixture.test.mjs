import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserOutcomeReason} from "../mcp/browser_outcome_reason.mjs";

// P0 (ChatGPT real use on a heavy console, 2026-12-15): a click that the page accepted left its main thread busy for longer than
// the sign-in check's budget. The check could not read the page, and the click was answered BROWSER_UNAVAILABLE, a status that
// says nothing happened, while the page had already acted on it. The AI then repeated or abandoned a click that had worked.
// The answer must say what is known: the input was delivered, the page is not answering, the outcome is not verified.
//
// The page is held busy by a synchronous request that the server answers only when the test releases it, never by a clock:
// the stall provably outlasts the check however slowly the click settles, and it ends exactly when the test says so.
const page=(title,body="")=>`<!doctype html><title>${title}</title><h1>${title}</h1>${body}`;
const busy=`<button id="go">Open the case</button><script>
document.getElementById("go").addEventListener("click",()=>{
  fetch("/applied").catch(()=>{});
  setTimeout(()=>{const request=new XMLHttpRequest();request.open("GET","/hold",false);try{request.send();}catch{}},400);
});</script>`;

async function withBusyPage(body){
 const hits=[];
 let held=null;
 const waiting=[];
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  if(url.pathname==="/list"){response.writeHead(200,{"content-type":"text/html"});response.end(page("Cases",busy));return;}
  if(url.pathname==="/hold"){held=response;waiting.splice(0).forEach(resolve=>resolve());return;}
  response.writeHead(200,{"content-type":"text/plain"});response.end("ok");
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const gate={
  arrived:()=>held?Promise.resolve():new Promise(resolve=>waiting.push(resolve)),
  release:()=>{held?.writeHead(200,{"content-type":"text/plain"});held?.end("ok");held=null;}
 };
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const diagnostics=[];
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),registeredSite:true,onDiagnostic:event=>diagnostics.push(event)});
  await tab.goto(origin+"/list");
  const observed=await ui.observe({view:"interactive"});
  const entry=observed.data.items.find(item=>item.name==="Open the case"&&item.ref);
  assert.ok(entry,JSON.stringify(observed).slice(0,300));
  await body({tab,ui,hits,diagnostics,gate,click:{revision:observed.data.revision,ref:entry.ref,kind:"click"}});
 }finally{gate.release();await browser.close();server.close();}
}

test("a click accepted by a page that then stops answering is reported as dispatched and unverified, never as nothing happened",async()=>{
 await withBusyPage(async({ui,hits,diagnostics,gate,click})=>{
  const result=await ui.act_ref(click);
  await gate.arrived();
  assert.equal(hits.filter(path=>path==="/applied").length,1,"the page received the click once");
  assert.equal(result.status,"OUTCOME_UNVERIFIED",JSON.stringify(result));
  assert.equal(result.data.reason,"page_busy",JSON.stringify(result));
  assert.ok(result.data.busy_ms>1000,JSON.stringify(result));
  assert.equal(result.data.effect,"dispatched");
  assert.equal(result.data.outcome_facts.dispatched,true);
  assert.ok(diagnostics.some(event=>event.kind==="isolation_denied"&&event.main==="unresponsive"),JSON.stringify(diagnostics));
  // Nothing is replayed, and the same session reads again once the page answers.
  gate.release();
  const again=await ui.observe({view:"interactive"});
  assert.equal(again.status,"OK",JSON.stringify(again).slice(0,300));
  assert.equal(hits.filter(path=>path==="/applied").length,1,"nothing was replayed");
 });
});

test("a page that is still computing is waited for with ready, is never called lost, and is not asked to do anything again",async()=>{
 await withBusyPage(async({ui,hits,gate,click})=>{
  await ui.act_ref(click);
  await gate.arrived();
  const wait=wait_ms=>({target:{surface:"page"},witnesses:[{role:"heading",name:"Cases"}],wait_ms});
  // Known to be busy: the answer comes when the caller's own wait is over, not after another scan of the page.
  const began=performance.now(),still=await ui.ready(wait(600));
  assert.equal(still.status,"STILL_LOADING",JSON.stringify(still));
  assert.equal(still.data.reason,"page_busy");
  assert.ok(performance.now()-began<3000,"answered at the caller's wait: "+Math.round(performance.now()-began));
  assert.ok(still.data.busy_ms>1000,JSON.stringify(still));
  // A longer wait ends as soon as the page is free, and says it is ready in the same call.
  setTimeout(gate.release,1200);
  const at=performance.now(),ready=await ui.ready(wait(20000));
  assert.equal(ready.status,"OK",JSON.stringify(ready));
  assert.equal(ready.data.state,"READY",JSON.stringify(ready));
  assert.ok(performance.now()-at<9000,"not held longer than the page was busy: "+Math.round(performance.now()-at));
  assert.equal(hits.filter(path=>path==="/list").length,1,"the page was not loaded again");
  assert.equal(hits.filter(path=>path==="/applied").length,1,"nothing was replayed");
 });
});

test("a page that lets go for a moment between two parts of its work is busy since the first of them",async()=>{
 await withBusyPage(async({tab,ui,gate,click})=>{
  await tab.evaluate(()=>{
   const open=XMLHttpRequest.prototype.send;let parts=0;
   XMLHttpRequest.prototype.send=function(){open.call(this);if(++parts===1)setTimeout(()=>{const next=new XMLHttpRequest();next.open("GET","/hold",false);try{next.send();}catch{}},200);};
  });
  const wait=wait_ms=>({target:{surface:"page"},witnesses:[{role:"heading",name:"Cases"}],wait_ms});
  await ui.act_ref(click);
  await gate.arrived();
  const first=await ui.ready(wait(600));
  assert.equal(first.data.reason,"page_busy",JSON.stringify(first));
  gate.release();
  await gate.arrived();
  const second=await ui.ready(wait(600));
  assert.equal(second.data.reason,"page_busy",JSON.stringify(second));
  assert.ok(second.data.busy_ms>=first.data.busy_ms,JSON.stringify([first.data.busy_ms,second.data.busy_ms]));
 });
});

test("the journal reason vocabulary carries page_unresponsive for an unverified outcome as well",()=>{
 assert.equal(browserOutcomeReason("browser_act_ref","OUTCOME_UNVERIFIED","page_unresponsive"),"page_unresponsive");
 assert.equal(browserOutcomeReason("browser_act_ref","BROWSER_UNAVAILABLE","page_unresponsive"),"page_unresponsive");
 assert.equal(browserOutcomeReason("browser_act_ref","OK","page_unresponsive"),undefined);
 assert.equal(browserOutcomeReason("browser_act_ref","OUTCOME_UNVERIFIED","page_busy"),"page_busy");
 assert.equal(browserOutcomeReason("browser_observe","STILL_LOADING","page_busy"),"page_busy");
});
