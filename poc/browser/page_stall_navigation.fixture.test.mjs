import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Real use (POC APAC, 2026-12-19): a click on a case link navigated to the detail page, the detail page then kept its main
// thread busy past the sign-in check's budget, and the click was answered OUTCOME_UNVERIFIED page_unresponsive. The page
// had in fact moved: the facts that the call itself had already established (the address moved to the link's destination) were dropped from
// the answer, so the caller could not tell "the link worked, the page is slow" from "nothing is known".
//
// The destination page is held busy by a synchronous request that the server answers only when the test releases it, never
// by a clock, so the stall outlasts the check however slowly the click settles.
const html=(title,body="")=>`<!doctype html><title>${title}</title><h1>${title}</h1>${body}`;
const heavy=`<script>const request=new XMLHttpRequest();request.open("GET","/hold",false);try{request.send();}catch{}</script>`;

async function withHeavyDestination(body){
 const hits=[];
 let held=null;
 const waiting=[];
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  if(url.pathname==="/list"){response.writeHead(200,{"content-type":"text/html"});response.end(html("Cases",`<a href="/case">Open the case</a>`));return;}
  if(url.pathname==="/case"){response.writeHead(200,{"content-type":"text/html"});response.end(html("Case detail",heavy));return;}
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

test("a link click whose destination then stops answering still reports that the address moved and the document is loading, without the address",async()=>{
 await withHeavyDestination(async({ui,hits,gate,click})=>{
  const result=await ui.act_ref(click);
  await gate.arrived();
  assert.equal(hits.filter(path=>path==="/case").length,1,"the destination was requested once");
  assert.equal(result.status,"OUTCOME_UNVERIFIED",JSON.stringify(result));
  assert.equal(result.data.reason,"page_busy",JSON.stringify(result));
  assert.ok(result.data.busy_ms>1000,JSON.stringify(result));
  assert.equal(result.data.effect,"dispatched");
  assert.equal(result.data.outcome_facts.dispatched,true);
  // What the call had already established from the browser's own events is kept as two booleans, never as an address.
  assert.equal(result.data.outcome_facts.address_changed,true,JSON.stringify(result));
  assert.equal(result.data.outcome_facts.loading,true,JSON.stringify(result));
  assert.notEqual(result.data.outcome_detail,"destination_reached","the document may still be loading: reached is not claimed");
  assert.ok(!JSON.stringify(result).includes("/case")&&!JSON.stringify(result).includes("/list"),"no address leaves with the answer: "+JSON.stringify(result));
  // Nothing is replayed, and the session reads again once the page answers.
  gate.release();
  const again=await ui.observe({view:"interactive"});
  assert.equal(again.status,"OK",JSON.stringify(again).slice(0,300));
  assert.equal(hits.filter(path=>path==="/case").length,1,"nothing was replayed");
 });
});
