import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";

// R20 real ChatGPT E2E: "Interactive Observe, FHD Capture, then clicking the Analysis tab returned
// STALE_REFERENCE". On the real DP page a read-only capture between observe and click left the reference
// usable, but the same STALE_REFERENCE appeared once the 60 s reference lifetime had passed (observe
// ~8 s + capture + two model turns). These tests pin both facts: capture never affects a reference, and a
// reference outlives an ordinary agent turn gap yet still expires.
const origin="https://fixture.invalid";

// Date keeps running; advance() only adds an offset, so settle loops that read Date.now() still finish.
function clock(t){
 const real=Date.now.bind(Date);let offset=0;
 t.mock.method(Date,"now",()=>real()+offset);
 return {advance:ms=>{offset+=ms;}};
}

async function withPage(t,body){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   // 1280x720 is the production viewport: an FHD capture at DPR 1.5 takes the C2 path, which keeps the
   // CSS viewport (and so the page layout) unchanged.
   const context=await browser.newContext({viewport:{width:1280,height:720}});
   const page=await context.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     '<!doctype html><title>Case</title><main><h1>Case detail</h1>'+
     '<div role="tablist"><button role="tab" aria-selected="true">Detection</button>'+
     '<button role="tab" aria-selected="false" onclick="window.analysis=(window.analysis||0)+1">Analysis</button></div></main>'}));
   await page.goto(origin+"/case");
   const verify=async()=>({authenticated:true});
   const artifacts=createSessionArtifacts({origin,verify});
   const ui=createBrowserNavigation(page,origin,verify,{policyProfile:"universal",effectGate:createEffectGate(),
     artifacts,captureAllowed:surface=>surface==="page"});
   try{await body({page,ui});}finally{artifacts.close();}
 }finally{await browser.close();}
}

const observeAnalysis=async ui=>{
 const seen=await ui.observe({view:"interactive"});
 assert.equal(seen.status,"OK",JSON.stringify(seen));
 const item=seen.data.items.find(entry=>entry.role==="tab"&&entry.name==="Analysis");
 assert.ok(item?.ref,JSON.stringify(seen.data).slice(0,300));
 return {kind:"click",revision:seen.data.revision,ref:item.ref};
};

test("a read-only FHD capture between observe and click leaves the reference usable",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   const shot=await ui.capture({kind:"viewport",resolution:"fhd"});
   assert.equal(shot.status,"OK",JSON.stringify(shot));
   assert.deepEqual([shot.data.render.method,shot.data.render.layout_changed,shot.data.render.upscaled],["C2",false,false]);
   assert.deepEqual([shot.data.width,shot.data.height],[1920,1080]);
   const clicked=await ui.act_ref(action);
   assert.equal(clicked.status,"OK",JSON.stringify(clicked));
   assert.equal(await page.evaluate(()=>window.analysis),1);
 });
});

test("a reference outlives the gap between agent turns",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const time=clock(t);
   const action=await observeAnalysis(ui);
   time.advance(100_000);
   const clicked=await ui.act_ref(action);
   assert.equal(clicked.status,"OK",JSON.stringify(clicked));
   assert.equal(await page.evaluate(()=>window.analysis),1);
 });
});

test("a reference still expires after a long idle gap",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const time=clock(t);
   const action=await observeAnalysis(ui);
   time.advance(10*60_000);
   assert.deepEqual(await ui.act_ref(action),{status:"STALE_REFERENCE",data:{reason:"expired"}});
   assert.equal(await page.evaluate(()=>window.analysis??0),0,"an expired reference performs no action");
 });
});
