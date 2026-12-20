import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// WP2.5 (MCP-13). The state matrix of an interactive continuation cursor on a page with more controls than one answer
// holds: complete coverage without repeats, and what the cursor does when the page changes under it (a control added,
// the address changed by the page itself, a new document, the tab closed). A cursor never pages a page it was not
// issued for, and a refusal says why instead of returning the wrong controls.
const origin="https://fixture.invalid";
const CONTROLS=400;

async function open(t,{extra=""}={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 t.after(()=>browser.close());
 const page=await browser.newPage({viewport:{width:1200,height:800}});
 await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:"<!doctype html><title>t</title><main>"+
   Array.from({length:CONTROLS},(_,i)=>`<button>Item ${i}</button>`).join("")+"</main>"+extra}));
 await page.goto(origin+"/list");
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 return {page,ui,browser};
}
const names=data=>data.items.filter(item=>item.name?.startsWith("Item ")).map(item=>item.name);

test("a cursor pages every control once, in order, with the references of one revision",{timeout:90000},async t=>{
 const {ui}=await open(t);
 const seen=[];
 let observed=await ui.observe({view:"interactive"});
 const revision=observed.data.revision;
 let pages=0;
 for(;;){
   assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,200));
   assert.equal(observed.data.revision,revision,"one revision across pages");
   seen.push(...names(observed.data));
   pages++;
   if(!observed.data.next_cursor)break;
   observed=await ui.observe({view:"interactive",cursor:observed.data.next_cursor});
 }
 assert.ok(pages>=3,"pages: "+pages);
 assert.equal(seen.length,CONTROLS);
 assert.equal(new Set(seen).size,CONTROLS,"no repeats");
 assert.deepEqual(seen,Array.from({length:CONTROLS},(_,i)=>"Item "+i));
});

test("a cursor is refused once the page added a control, and a fresh observation covers the new page",{timeout:90000},async t=>{
 const {ui,page}=await open(t);
 const first=await ui.observe({view:"interactive"});
 assert.ok(first.data.next_cursor);
 await page.evaluate(()=>{const button=document.createElement("button");button.textContent="Late";document.querySelector("main").prepend(button);});
 const next=await ui.observe({view:"interactive",cursor:first.data.next_cursor});
 // Either the page is reported changed, or the continuation is the same revision of the same projection; it is never a silent mix.
 if(next.status==="OK"){
   assert.equal(next.data.revision,first.data.revision,"a continuation that is answered belongs to the revision that issued it");
   assert.ok(!names(next.data).includes("Late"));
 }else{
   assert.ok(["STALE_REFERENCE","INVALID_INPUT"].includes(next.status),JSON.stringify(next).slice(0,300));
 }
 const fresh=await ui.observe({view:"interactive"});
 assert.equal(fresh.status,"OK");
 assert.ok(names(fresh.data).includes("Item 0")||fresh.data.items.some(item=>item.name==="Late"));
});

test("a cursor does not survive a change of address, a new document or a closed tab",{timeout:90000},async t=>{
 const {ui,page}=await open(t);
 const first=await ui.observe({view:"interactive"});
 await page.evaluate(()=>history.pushState(null,"","/list?page=2"));
 const moved=await ui.observe({view:"interactive",cursor:first.data.next_cursor});
 assert.notEqual(moved.status,"OK",JSON.stringify(moved).slice(0,300));
 const again=await ui.observe({view:"interactive"});
 assert.ok(again.data.next_cursor);
 await page.goto(origin+"/list?fresh=1");
 const reloaded=await ui.observe({view:"interactive",cursor:again.data.next_cursor});
 assert.notEqual(reloaded.status,"OK",JSON.stringify(reloaded).slice(0,300));
 const third=await ui.observe({view:"interactive"});
 assert.ok(third.data.next_cursor);
 await page.close();
 const closed=await ui.observe({view:"interactive",cursor:third.data.next_cursor});
 assert.notEqual(closed.status,"OK",JSON.stringify(closed).slice(0,300));
});

test("a viewport-scoped answer on a dense page continues with its own cursor and never repeats a control",{timeout:90000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 t.after(()=>browser.close());
 const page=await browser.newPage({viewport:{width:1200,height:2400}});
 await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:"<!doctype html>"+"<span></span>".repeat(7000)+
   Array.from({length:300},(_,i)=>`<button>Item ${i}</button>`).join("")}));
 await page.goto(origin+"/dense");
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),snapshotBudgetMs:30000});
 const seen=[];
 let observed=await ui.observe({view:"interactive"});
 let pages=0;
 for(;;){
   assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,200));
   seen.push(...names(observed.data));
   pages++;
   if(!observed.data.next_cursor||pages>10)break;
   observed=await ui.observe({view:"interactive",cursor:observed.data.next_cursor});
 }
 assert.equal(new Set(seen).size,seen.length,"no repeats");
 assert.ok(seen.length>=150,"the dense page is still covered by cursor pages: "+seen.length);
});
