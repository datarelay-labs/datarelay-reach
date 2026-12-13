import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserOutcomeReason} from "../mcp/browser_outcome_reason.mjs";

// P0 (ChatGPT E2E, 2026-12-13): a registered site's next document answered slowly (a case page, a record search). Until its
// response headers arrive the main frame cannot be read, the sign-in check waited its whole budget and then said
// FORBIDDEN credential_isolation:unavailable, although nothing was wrong with isolation. It must say the document is loading.
const SLOW_MS=9500;
const page=(title,body="")=>`<!doctype html><title>${title}</title><h1>${title}</h1>${body}<main>`+
 Array.from({length:40},(_,i)=>`<section><h2>Row ${i}</h2><button>Act ${i}</button></section>`).join("")+`</main>`;
async function withSite(body){
 const hits=[];
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  if(url.pathname==="/slow"){setTimeout(()=>{response.writeHead(200,{"content-type":"text/html"});response.end(page("Slow case"));},SLOW_MS);return;}
  if(url.pathname==="/hop"){response.writeHead(200,{"content-type":"text/html"});response.end(page("Hop",`<script>setTimeout(()=>{location.href="/slow";},150)</script>`));return;}
  if(url.pathname==="/list"){response.writeHead(200,{"content-type":"text/html"});response.end(page("Cases",`<a href="/hop">Open the slow case</a>`));return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const diagnostics=[];
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),registeredSite:true,onDiagnostic:event=>diagnostics.push(event)});
  await tab.goto(origin+"/list");
  await ui.observe({view:"interactive"});
  await body({tab,ui,origin,hits,diagnostics});
 }finally{await browser.close();server.close();}
}

test("an observation made while the next document is awaited says the document is loading, then works once it has arrived",async()=>{
 await withSite(async({tab,ui,origin,diagnostics})=>{
  const navigation=tab.goto(origin+"/slow",{waitUntil:"commit",timeout:30000});
  await new Promise(resolve=>setTimeout(resolve,300));
  const started=performance.now();
  const loading=await ui.observe({view:"interactive"});
  assert.equal(loading.status,"STILL_LOADING",JSON.stringify(loading));
  assert.equal(loading.data.reason,"document_loading");
  assert.equal(loading.data.credential_isolation,"unavailable");
  assert.equal(loading.data.items,undefined,"nothing of the page is read while it loads");
  assert.ok(performance.now()-started<9000,"the answer stays inside the scan budget");
  assert.ok(diagnostics.some(event=>event.kind==="isolation_denied"&&event.cause==="navigation_pending"),JSON.stringify(diagnostics));
  await navigation;
  const loaded=await ui.observe({view:"interactive"});
  assert.equal(loaded.status,"OK",JSON.stringify(loaded).slice(0,300));
 });
});

test("a click that starts a slow navigation reports the action as dispatched and the document as loading, never as a refusal",async()=>{
 await withSite(async({tab,ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const link=observed.data.items.find(entry=>entry.name==="Open the slow case"&&entry.ref);
  assert.ok(link,JSON.stringify(observed).slice(0,400));
  const result=await ui.act_ref({revision:observed.data.revision,ref:link.ref,kind:"click"});
  assert.equal(result.status,"OUTCOME_UNVERIFIED",JSON.stringify(result));
  assert.equal(result.data.reason,"document_loading");
  assert.equal(result.data.effect,"dispatched");
  assert.deepEqual(result.data.outcome_facts,{dispatched:true});
  await tab.waitForURL(/\/slow$/);
  await tab.waitForLoadState("load");
  const after=await ui.observe({view:"interactive"});
  assert.equal(after.status,"OK",JSON.stringify(after).slice(0,300));
 });
});

test("the journal reason vocabulary carries document_loading for both statuses and nothing else new",()=>{
 assert.equal(browserOutcomeReason("browser_observe","STILL_LOADING","document_loading"),"document_loading");
 assert.equal(browserOutcomeReason("browser_act_ref","OUTCOME_UNVERIFIED","document_loading"),"document_loading");
 assert.equal(browserOutcomeReason("browser_observe","FORBIDDEN","document_loading"),undefined);
 assert.equal(browserOutcomeReason("browser_observe","STILL_LOADING","anything else"),undefined);
});
