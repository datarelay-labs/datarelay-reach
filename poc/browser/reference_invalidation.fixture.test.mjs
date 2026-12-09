import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";

// R20: which page events invalidate an observation reference? A reference must stay usable while the page
// only does things that do not touch the observed control (capture, readiness checks, unrelated DOM updates,
// a same-address history call, frame churn), and must go stale, without acting, when the control or its page
// state really changed (node replaced, route changed).
const origin="https://fixture.invalid";
const page_html='<!doctype html><title>Case</title><main><h1>Case detail</h1><p id="ticker">0</p>'+
  '<div role="tablist"><button role="tab" aria-selected="true">Detection</button>'+
  '<button id="analysis-tab" role="tab" aria-selected="false" onclick="window.clicks=(window.clicks||0)+1">Analysis</button></div>'+
  '<div style="height:3000px"></div></main>';

async function withPage(t,body){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const context=await browser.newContext({viewport:{width:1280,height:720}});
   const page=await context.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:page_html}));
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
 return {kind:"hover",revision:seen.data.revision,ref:item.ref};
};
const usable=async(ui,action)=>{
 const result=await ui.act_ref(action);
 assert.equal(result.status,"OK",JSON.stringify(result));
};

test("repeated observe, capture, ready and act cycles keep every fresh reference usable",{timeout:90000},async t=>{
 await withPage(t,async({ui})=>{
   for(let cycle=0;cycle<6;cycle++){
     const action=await observeAnalysis(ui);
     assert.equal((await ui.capture({kind:"viewport",resolution:"fhd"})).status,"OK");
     assert.equal((await ui.ready({target:{surface:"page"},witnesses:[{role:"tab",name:"Analysis"}],wait_ms:500})).status,"OK");
     await usable(ui,action);
   }
 });
});

test("element, region and tile captures leave the reference usable",{timeout:90000},async t=>{
 await withPage(t,async({ui})=>{
   const action=await observeAnalysis(ui);
   const shots=[{kind:"element",revision:action.revision,ref:action.ref},
     {kind:"region",rect:{x:0,y:0,width:400,height:200}},{kind:"full_page"},{kind:"tile",rect:{x:0,y:0,width:640,height:360}}];
   for(const shot of shots)assert.equal((await ui.capture(shot)).status,"OK",JSON.stringify(shot));
   await usable(ui,action);
 });
});

test("a history call that leaves the address unchanged does not invalidate a reference",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.evaluate(()=>{history.replaceState(history.state,"",location.href);});
   await usable(ui,action);
 });
});

test("unrelated DOM updates and frame churn do not invalidate a reference",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.evaluate(()=>{
     document.getElementById("ticker").textContent="tick";
     const frame=document.createElement("iframe");frame.src="about:blank";document.body.append(frame);
     frame.remove();
   });
   await usable(ui,action);
 });
});

test("scrolling the page does not invalidate a reference",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.evaluate(()=>window.scrollTo(0,800));
   await usable(ui,action);
 });
});

test("a replaced control and a changed route make the reference stale without acting",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.evaluate(()=>{const old=document.getElementById("analysis-tab");old.replaceWith(old.cloneNode(true));});
   assert.deepEqual(await ui.act_ref({...action,kind:"click"}),{status:"STALE_REFERENCE"});
   assert.equal(await page.evaluate(()=>window.clicks??0),0);
 });
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.evaluate(()=>{history.pushState({},"","/case/other");});
   assert.deepEqual(await ui.act_ref({...action,kind:"click"}),{status:"STALE_REFERENCE"});
   assert.equal(await page.evaluate(()=>window.clicks??0),0);
 });
});

test("a reload or a new document at the same address still makes the reference stale without acting",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.reload();
   assert.deepEqual(await ui.act_ref({...action,kind:"click"}),{status:"STALE_REFERENCE"});
   assert.equal(await page.evaluate(()=>window.clicks??0),0);
 });
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.goto(origin+"/case");
   assert.deepEqual(await ui.act_ref({...action,kind:"click"}),{status:"STALE_REFERENCE"});
   assert.equal(await page.evaluate(()=>window.clicks??0),0);
 });
});

test("a fragment change makes the reference stale and a later observation is usable again",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observeAnalysis(ui);
   await page.evaluate(()=>{location.hash="#analysis";});
   assert.deepEqual(await ui.act_ref({...action,kind:"click"}),{status:"STALE_REFERENCE"});
   await usable(ui,await observeAnalysis(ui));
 });
});
