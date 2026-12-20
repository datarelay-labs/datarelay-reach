import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Readiness (ChatGPT E2E, 2026-12-13): browser_ready with wait_ms=5000 on a case page answered STILL_LOADING after
// elapsed_ms=37291. The caller's wait is a promise about how long the call may take; every read the call makes on the way
// (sign-in scan, witness measurement, busy regions) has to stay inside it, including while the next document is awaited.
// The slow document is held by the server until the test releases it: the state "the next document is awaited" is reached by
// an event (the request arrived) and lasts exactly as long as the test needs, instead of a timer the sign-in check budget
// and the caller's waits could overtake.
const page=(title)=>`<!doctype html><title>${title}</title><h1>${title}</h1><main>`+
 Array.from({length:40},(_,i)=>`<section><h2>Row ${i}</h2><button>Act ${i}</button></section>`).join("")+`</main>`;
async function withSite(body){
 let held=null,arrival=null;
 const arrived=new Promise(resolve=>{arrival=resolve;});
 const release=()=>{if(!held)return;try{held.writeHead(200,{"content-type":"text/html"});held.end(page("Slow case"));}catch{}held=null;};
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  if(url.pathname==="/slow"){held=response;arrival();return;}
  if(url.pathname==="/list"){response.writeHead(200,{"content-type":"text/html"});response.end(page("Cases"));return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),registeredSite:true});
  await tab.goto(origin+"/list");
  await ui.observe({view:"interactive"});
  await body({tab,ui,origin,arrived,release});
 }finally{held?.destroy();await browser.close();server.close();}
}
const input=wait_ms=>({target:{surface:"page"},witnesses:[{role:"heading",name:"Slow case"}],wait_ms});

test("browser_ready answers within its wait while the next document is still awaited",{timeout:60000},async()=>{
 await withSite(async({tab,ui,origin,arrived,release})=>{
  const navigation=tab.goto(origin+"/slow",{waitUntil:"commit",timeout:40000}).catch(()=>{});
  await arrived;
  for(const wait of [1000,3000]){
   const started=performance.now();
   const result=await ui.ready(input(wait));
   const took=performance.now()-started;
   assert.notEqual(result.status,"OK",JSON.stringify(result).slice(0,300));
   assert.ok(took<wait+1500,`wait_ms ${wait} took ${Math.round(took)} ms: ${JSON.stringify(result).slice(0,300)}`);
  }
  release();
  await navigation;
 });
});
