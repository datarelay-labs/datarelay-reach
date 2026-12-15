import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// WP2.1. A page below the dense-node threshold whose whole-page accessibility snapshot does not finish in the
// budget (a mail client with hundreds of controls) used to answer an interactive observation with no item at all
// (`snapshot_budget`). The controls were in the viewport and reachable by the viewport-scoped DOM read the dense
// path already has, so the answer now degrades to that read, with a fresh budget, instead of returning nothing.
// A document that has shown itself slow is not asked for the whole snapshot again until the memory expires.
const origin="https://fixture.invalid";
const CONTROLS=40;

function slowSnapshot(t,page,{delayMs=1300}={}){
 const prototype=Object.getPrototypeOf(page);
 const original=prototype.ariaSnapshotJSON;
 const calls={page:0};
 t.mock.method(prototype,"ariaSnapshotJSON",async function(...args){
   if(this!==page)return original.apply(this,args);
   calls.page++;
   await new Promise(resolve=>setTimeout(resolve,delayMs));
   const error=new Error("snapshot timed out");error.name="TimeoutError";throw error;
 });
 return calls;
}

async function fixture(t,{delayMs}={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 t.after(()=>browser.close());
 const page=await browser.newPage({viewport:{width:1200,height:800}});
 await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
   "<!doctype html><title>Inbox</title>"+
   Array.from({length:CONTROLS},(_,i)=>`<button>Row ${i}</button>`).join("")+
   '<div style="height:3000px"></div>'+
   Array.from({length:200},(_,i)=>`<button>Below ${i}</button>`).join("")}));
 await page.goto(origin+"/inbox");
 const calls=slowSnapshot(t,page,{delayMs});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),snapshotBudgetMs:1000});
 return {page,ui,calls};
}

test("an interactive observation whose whole-page snapshot exceeds the budget still answers with the viewport's controls",{timeout:90000},async t=>{
 const {ui}=await fixture(t);
 const observed=await ui.observe({view:"interactive"});
 assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
 const rows=observed.data.items.filter(item=>item.name?.startsWith("Row "));
 assert.ok(rows.length>=CONTROLS-2,"controls in view are returned, not an empty fallback: "+rows.length);
 assert.ok(rows.every(item=>item.ref),"every control carries a reference");
 assert.equal(observed.data.truncated,true,"the answer says it is scoped to the viewport");
 assert.equal(observed.data.reason,"snapshot_budget","the answer says why it is scoped to the viewport");
 assert.ok(!observed.data.items.some(item=>item.name?.startsWith("Below ")),"controls outside the viewport are not offered");
});

test("a reference from the degraded answer acts on the control it names",{timeout:90000},async t=>{
 const {ui,page}=await fixture(t);
 await page.evaluate(()=>{window.clicked=null;document.addEventListener("click",event=>{window.clicked=event.target.textContent;});});
 const observed=await ui.observe({view:"interactive"});
 const target=observed.data.items.find(item=>item.name==="Row 3");
 assert.ok(target?.ref,"Row 3 offered");
 const acted=await ui.act_ref({revision:observed.data.revision,ref:target.ref,kind:"click"});
 assert.equal(acted.status,"OK",JSON.stringify(acted).slice(0,300));
 assert.equal(await page.evaluate(()=>window.clicked),"Row 3");
});

test("a document that was too slow for the whole snapshot is not asked for it again at once",{timeout:90000},async t=>{
 const {ui,calls}=await fixture(t);
 const first=await ui.observe({view:"interactive"});
 assert.equal(first.status,"OK");
 assert.equal(calls.page,1);
 const second=await ui.observe({view:"interactive"});
 assert.equal(second.status,"OK");
 assert.ok(second.data.items.some(item=>item.name==="Row 0"));
 assert.equal(calls.page,1,"the second read goes straight to the viewport read");
});

test("a compact observation keeps its established fallback and is not degraded into an interactive answer",{timeout:90000},async t=>{
 const {ui}=await fixture(t);
 const observed=await ui.observe({view:"compact"});
 assert.equal(observed.status,"OK");
 assert.equal(observed.data.reason,"snapshot_budget");
});
