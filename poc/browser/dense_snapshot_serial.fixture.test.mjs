import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {assertDenseParity} from "./dense_projection_test_support.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {denseOrigin,denseObservationHtml} from "./observe_fixture_page.mjs";

// D3 (measured, not changed) The dense observation spends most of its time resolving its controls one at a time: an accessibility
// snapshot of the control, then a handle for it. The obvious speed-up, asking for the snapshots of the next controls while the
// current one is read, does not work: a reference of a snapshot only resolves against the LAST snapshot taken on the page, so a
// snapshot that runs ahead takes the references of the control being read away (its handle then waits out its whole timeout and
// the control is dropped). These tests keep that boundary visible: one snapshot at a time, every control found, references usable.
const nested=Array.from({length:6},(_,index)=>
 `<div role="group" tabindex="0" aria-label="Group ${index}" style="margin:4px"><button type="button">Inner button ${index}</button><a href="/inner/${index}">Inner link ${index}</a></div>`).join("");
// Three buttons named through aria-labelledby: the page read does not model that name source, so each goes down the serial AX path
// (one snapshot, one handle found by reference) and is the witness that the fallback still resolves its control correctly.
const labelled=Array.from({length:3},(_,index)=>
 `<span id="ext${index}">External name ${index}</span><button type="button" aria-labelledby="ext${index}" style="margin:4px">Visible ${index}</button>`).join("");
const page=()=>denseObservationHtml({filler:700,natives:60}).replace("<span></span>",nested+labelled+"<span></span>");

async function withPage(body){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await browser.newPage({viewport:{width:1200,height:800}});
  await tab.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:page()}));
  await tab.goto(denseOrigin+"/dense");
  await body(tab);
 }finally{await browser.close();}
}
const navigation=(tab,options={})=>createBrowserNavigation(tab,denseOrigin,async()=>({authenticated:true}),
 {effectGate:createEffectGate(),snapshotBudgetMs:30000,compactBudgetMs:30000,denseNodeThreshold:500,...options});

// Counts how many accessibility snapshots of a single control are waiting at the same time.
function watchSnapshots(tab){
 const prototype=Object.getPrototypeOf(tab.locator("html"));
 const original=prototype.ariaSnapshotJSON;
 const seen={running:0,most:0,calls:0};
 prototype.ariaSnapshotJSON=async function(...args){
  seen.calls++;
  seen.most=Math.max(seen.most,++seen.running);
  try{return await original.apply(this,args);}finally{seen.running--;}
 };
 return {seen,stop(){prototype.ariaSnapshotJSON=original;}};
}
async function observeAll(ui){
 const pages=[];
 let input={view:"interactive"};
 for(let guard=0;guard<20;guard++){
  const observed=await ui.observe(input);
  assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
  pages.push(observed.data);
  if(!observed.data.next_cursor)break;
  input={view:"interactive",cursor:observed.data.next_cursor};
 }
 return pages;
}
const plain=pages=>pages.map(data=>data.items.map(({ref,...item})=>item));

test("D3 the dense projection takes one control snapshot at a time",{timeout:120000},async()=>{
 await withPage(async tab=>{
  const watch=watchSnapshots(tab);
  try{
   const pages=await observeAll(navigation(tab));
   assert.equal(pages[0].reason,"viewport_scope","the fixture must take the dense path");
   // The 60 native controls, the twelve nested buttons and links and the eleven pointer targets are projected in page. The six
   // role=group wrappers are no controls and never were in the answer, so nothing is asked about them.
   assert.equal(watch.seen.calls,3,"only the three aria-labelledby buttons (which the page read does not model) take control snapshots; pointer targets and native controls are read in page");
   assert.equal(watch.seen.most,1,"a snapshot that overlaps another one takes its references away");
  }finally{watch.stop();}
 });
});

test("D3 controls inside controls are all found, in the same order on every observation",{timeout:120000},async()=>{
 await withPage(async tab=>{
  const ui=navigation(tab);
  const first=plain(await observeAll(ui)),second=plain(await observeAll(ui));
  assert.deepEqual(second,first);
  const names=first.flat().map(item=>item.name??item.text);
  for(let index=0;index<6;index++)assert.ok(names.includes("Inner button "+index)&&names.includes("Inner link "+index),"inner control "+index);
 });
});

test("D3 a reference from the dense projection still resolves",{timeout:120000},async()=>{
 await withPage(async tab=>{
  const ui=navigation(tab);
  const observed=await ui.observe({view:"interactive"});
  assert.equal(observed.status,"OK");
  const first=observed.data;
  const target=first.items.find(item=>item.role==="button"&&item.ref);
  assert.ok(target);
  const inspected=await ui.inspect_ref({revision:first.revision,ref:target.ref});
  assert.equal(inspected.status,"OK",JSON.stringify(inspected).slice(0,300));
 });
});

// D3 (changed) The handle of a control used to be found by intersecting the control's selector with its reference over the whole
// document, which costs more the larger the document is (16 ms per control at 6,000 nodes, 38 ms at 24,000, against 10 and 12 ms
// by the reference alone). The reference alone finds the element and the element is then checked against the selector.
test("D3 a control's handle is found by its reference and checked against its selector, not by intersecting the two",{timeout:120000},async()=>{
 await withPage(async tab=>{
  const prototype=Object.getPrototypeOf(tab.locator("html"));
  const original=prototype.and;
  const originalHandle=prototype.elementHandle;
  let intersections=0,referenceResolutions=0;
  prototype.elementHandle=function(...args){
   if(this.toString().includes("aria-ref="))referenceResolutions++;
   return originalHandle.apply(this,args);
  };
  prototype.and=function(...args){intersections++;return original.apply(this,args);};
  try{
   const pages=await observeAll(navigation(tab));
   assert.equal(pages[0].reason,"viewport_scope");
   const names=pages.flatMap(data=>data.items).map(item=>item.name??item.text).filter(Boolean);
   assert.ok(names.length>60,"controls found: "+names.length);
   for(const prefix of ["Inner button ","Inner link "])
    for(let index=0;index<6;index++)assert.equal(names.filter(name=>name===prefix+index).length,1,prefix+index);
   assert.equal(intersections,0,"selector intersections: "+intersections);
   assert.ok(referenceResolutions>=3,"fallback handles are resolved by reference: "+referenceResolutions);
   for(let index=0;index<3;index++)assert.equal(names.filter(name=>name==="External name "+index).length,1,"External name "+index);
  }finally{prototype.and=original;prototype.elementHandle=originalHandle;}
 });
});

test("dense AX parity for controls inside controls",{timeout:120000},async t=>{
 await withPage(tab=>assertDenseParity(t,tab,navigation(tab)));
});
