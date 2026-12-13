import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {assertDenseParity} from "./dense_projection_test_support.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// R20 real DP case page: 6,874 DOM nodes, 49 controls in view. An interactive observation spent the whole
// 8 s budget on 30 of them (about 270 ms each), so every repeat returned the same 30. Each control cost
// three selector resolutions (aria snapshot, readProjection/identity evaluate, element handle) and a
// Playwright selector resolution on a dense DOM costs ~25 ms, while a read on an already resolved element
// handle is nearly free. A control is now resolved once for its snapshot and once for its handle.
const origin="https://fixture.invalid";
const CONTROLS=60;

test("dense interactive projection resolves each control's selector at most twice",{timeout:90000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage({viewport:{width:1200,height:800}});
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     "<!doctype html>"+"<span></span>".repeat(7000)+
     Array.from({length:CONTROLS},(_,i)=>`<button>In view ${i}</button>`).join("")+
     '<div style="height:900px"></div>'+
     Array.from({length:300},(_,i)=>`<button>Below ${i}</button>`).join("")}));
   await page.goto(origin+"/dense");
   const locatorPrototype=Object.getPrototypeOf(page.locator("body"));
   const calls={evaluate:0,elementHandle:0,ariaSnapshotJSON:0};
   for(const name of Object.keys(calls)){
     const original=locatorPrototype[name];
     t.mock.method(locatorPrototype,name,function(...args){calls[name]++;return original.apply(this,args);});
   }
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {effectGate:createEffectGate(),snapshotBudgetMs:30000});
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
   const inView=observed.data.items.filter(item=>item.name?.startsWith("In view "));
   assert.equal(inView.length,CONTROLS);
   assert.ok(inView.every(item=>item.ref),"every in-view control carries a reference");
   assert.equal(calls.ariaSnapshotJSON,0,"plain controls need no AX snapshots");
   assert.equal(calls.elementHandle,0,"plain control pins come from the array");
   assert.ok(calls.evaluate<=10,"only observation-wide locator reads are allowed for plain controls");
   // The behaviour is unchanged: a reference from the dense projection still resolves and still goes stale.
   const {revision}=observed.data;
   assert.equal((await ui.inspect_ref({revision,ref:inView[0].ref})).status,"OK");
   const resolutions=calls.evaluate+calls.elementHandle+calls.ariaSnapshotJSON;
   assert.ok(resolutions<=2*CONTROLS+10,"selector resolutions during projection: "+JSON.stringify(calls));
   await assertDenseParity(t,page,ui);
 }finally{await browser.close();}
});
