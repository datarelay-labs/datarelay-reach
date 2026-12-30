import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {denseOrigin,denseObservationHtml} from "./observe_fixture_page.mjs";
import {grid} from "./grid_fixture_page.mjs";
import {assertDenseParity} from "./dense_projection_test_support.mjs";

function navigation(page){
 return createBrowserNavigation(page,denseOrigin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),denseNodeThreshold:500,snapshotBudgetMs:30000});
}

async function fixture(html,run){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage({viewport:{width:1200,height:800}});
   await page.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:html}));
   await page.goto(denseOrigin+"/dense");
   await run(page,navigation(page));
 }finally{await browser.close();}
}

const filler="<span></span>".repeat(600);
const padded=markup=>"<!doctype html><meta charset=utf-8>"+markup+filler;
const tricky=padded(`
  <style>#generated::before {content: 'Prefix '}</style>
  <button id="plain">Plain <span>span</span></button>
  <button id="nested"><span><span>Nested</span> spans</span></button>
  <span id="label">External label</span><button id="labelled" aria-labelledby="label">Different</button>
  <button id="generated">Generated</button>
  <button id="hidden">Shown <span hidden>Hidden</span></button>
  <button id="title" title="Title only"></button>
  <input id="placeholder" placeholder="Placeholder only">
  <a id="image" href="/asset"><img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" alt="Image link"></a>
  <label>Wrapping label <input id="wrapped"></label>
  <label for="explicit">Associated label</label><input id="explicit">
  <button aria-label="Author name" aria-pressed="mixed" disabled>Visible text</button>
  <div role="tab" aria-selected="true">Selected tab</div>
`);

test("dense AX parity for tricky names, including author labels and name from content",{timeout:120000},async t=>{
 await fixture(tricky,async(page,ui)=>{
   const rows=await assertDenseParity(t,page,ui);
   const cases=await page.evaluate(selectors=>Object.fromEntries(selectors.map(selector=>
     [document.querySelector(selector).id,selector])),rows.map(row=>row.selector));
   for(const id of ["plain","nested","labelled","generated","hidden","title","placeholder","image","wrapped","explicit"])
     assert.ok(cases[id],id+" must be checked as a candidate");
   for(const id of ["labelled","generated","hidden","title","placeholder","image"])
     assert.equal(rows.find(row=>row.selector===cases[id]).needs_ax,true,id);
   for(const id of ["plain","wrapped","explicit"])
     assert.equal(rows.find(row=>row.selector===cases[id]).needs_ax,false,id);
 });
});

for(const [name,html] of [
 ["ordering and below-viewport controls",denseObservationHtml({filler:6000,below:300})],
 ["grid overflow panes",grid({rows:5,pinnedLeft:true})+filler]
]){
 test("dense AX parity for "+name,{timeout:120000},async t=>{
   await fixture(html,(page,ui)=>assertDenseParity(t,page,ui));
 });
}

test("dense AX parity keeps disclosed controls ahead of the viewport controls",{timeout:120000},async t=>{
 await fixture(padded(`
   <button id="ordinary">Viewport control</button>
   <button id="disclosure" aria-expanded="true" aria-controls="panel">Disclosure</button>
   <section id="panel" style="margin-top:1200px"><button id="revealed">Revealed action</button></section>
 `),async(page,ui)=>{
   const rows=await assertDenseParity(t,page,ui);
   const ids=await page.evaluate(selectors=>selectors.map(selector=>document.querySelector(selector).id),rows.map(row=>row.selector));
   assert.deepEqual(ids,["revealed","ordinary","disclosure"]);
 });
});

test("dense batches never read password or OTP values or offer controls inside credential nodes",{timeout:120000},async()=>{
 await fixture(padded(`
   <input id="password" type="password" value="PasswordCanary823">
   <input id="otp" autocomplete="one-time-code" value="OtpCanary927">
   <input aria-label="Ordinary field" value="ordinary value">
   <button>Outside one</button><button>Outside two</button><button>Outside three</button>
   <button>Outside four</button><button>Outside five</button><button>Outside six</button>
 `),async(page,ui)=>{
   await page.evaluate(()=>{
     const password=document.querySelector("#password");
     const otp=document.querySelector("#otp");
     for(const field of [password,otp]){
       const button=document.createElement("button");
       button.textContent="Excluded control";
       // A child of a credential element, even with a viewport-visible box.
       button.style="position:fixed;left:40px;top:40px";
       button.getBoundingClientRect=()=>new DOMRect(40,40,100,24);
       button.checkVisibility=()=>true;
       field.append(button);
     }
     window.credentialValueReads=0;
     const descriptor=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value");
     Object.defineProperty(HTMLInputElement.prototype,"value",{
       ...descriptor,get(){
         if(this===password||this===otp)window.credentialValueReads++;
         return descriptor.get.call(this);
       }
     });
   });
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   assert.equal(observed.data.reason,"viewport_scope");
   assert.equal(observed.data.items.filter(item=>item.credential).length,2);
   assert.doesNotMatch(JSON.stringify(observed.data.items),/PasswordCanary823|OtpCanary927|Excluded control/u);
   assert.equal(await page.evaluate(()=>window.credentialValueReads),0);
   assert.equal(observed.data.items.find(item=>item.name==="Ordinary field")?.value,"ordinary value");
 });
});

test("dense deltas reuse refs only for the same pinned element",{timeout:120000},async()=>{
 await fixture(padded("<button id=retained>Retained</button><button id=replaced>Replaced</button>"),async(page,ui)=>{
   const first=await ui.observe({view:"interactive"});
   assert.equal(first.status,"OK");
   const {items,revision}=first.data;
   await page.locator("#replaced").evaluate(button=>button.replaceWith(button.cloneNode(true)));
   const second=await ui.observe({view:"interactive",since:revision});
   assert.equal(second.status,"OK");
   const update=second.data;
   const changed=[...items];
   if(update.format==="delta")changed.splice(update.start,update.delete_count,...update.items);
   else changed.splice(0,changed.length,...update.items);
   const retained=changed.find(item=>item.name==="Retained")?.ref;
   const replaced=changed.find(item=>item.name==="Replaced")?.ref;
   assert.ok(retained&&replaced);
   assert.equal(retained,items.find(item=>item.name==="Retained").ref);
   assert.notEqual(replaced,items.find(item=>item.name==="Replaced").ref);
   for(const ref of [retained,replaced])
     assert.equal((await ui.inspect_ref({revision:update.revision,ref})).status,"OK");
 });
});

// A2-2: a pointer-cursor element without a role (a div or span a script wired) is a clickable generic. Its text comes from the
// DOM text nodes outside form controls and its identity from the same facts the AX path reads, so it needs no snapshot.
test("dense pointer targets without a role are projected in page and equal the AX path",{timeout:120000},async t=>{
 await fixture(denseObservationHtml({filler:6000}),async(page,ui)=>{
   const rows=await assertDenseParity(t,page,ui);
   const generic=rows.filter(row=>row.node?.role==="generic"||row.fallback==="role");
   assert.equal(generic.length,11,"toolbar and row actions of the fixture");
   assert.deepEqual(rows.filter(row=>row.needs_ax).map(row=>row.fallback),[],"no control of the fixture needs a snapshot");
 });
});

test("dense pointer targets keep nesting, empty text and attribute rules identical to the AX path",{timeout:120000},async t=>{
 await fixture(padded(`
   <div id="toolbar" style="cursor:pointer;display:inline-block">Refresh <span>data</span></div>
   <div id="outer" style="cursor:pointer;display:block"><div id="inner">Inner text</div><input aria-label="Nested field" value="nested"></div>
   <span id="empty" style="cursor:pointer;display:inline-block;width:20px;height:20px"></span>
   <div id="labelled" aria-label="Author label" style="cursor:pointer">Labelled</div>
   <div id="titled" title="Title" style="cursor:pointer">Titled</div>
   <div id="hiddenText" style="cursor:pointer">Shown <span hidden>Hidden</span><script>1</script></div>
   <li id="listitem" style="cursor:pointer">Item</li>
 `),async(page,ui)=>{
   const rows=await assertDenseParity(t,page,ui);
   const byId=await page.evaluate(selectors=>Object.fromEntries(selectors.map(selector=>[document.querySelector(selector).id,selector])),rows.map(row=>row.selector));
   const row=id=>rows.find(entry=>entry.selector===byId[id]);
   for(const id of ["toolbar","hiddenText"])assert.equal(row(id)?.needs_ax,false,id);
   for(const id of ["labelled","titled","listitem"])assert.equal(row(id)?.needs_ax,true,id+" has a role or a name source the page read does not model");
   assert.equal(row("outer")?.needs_ax,true,"a wrapper with no text of its own may collapse into its child in the AX tree, so the AX path decides");
   assert.equal(row("inner"),undefined,"only the outermost pointer target is a candidate");
 });
});

test("dense candidates that depend on a credential subtree stay candidates and go through the AX path",{timeout:120000},async t=>{
 await fixture(padded(`
   <input id="password" type="password" value="PasswordCanary823">
   <div id="holder" style="cursor:pointer;display:inline-block">Wraps <input id="inside" type="password" value="InsideCanary114"></div>
   <button id="plain">Plain</button>
   <button>Outside one</button><button>Outside two</button><button>Outside three</button>
   <button>Outside four</button><button>Outside five</button><button>Outside six</button>
 `),async(page,ui)=>{
   await assertDenseParity(t,page,ui);
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   assert.doesNotMatch(JSON.stringify(observed.data.items),/PasswordCanary823|InsideCanary114/u);
   assert.ok(observed.data.items.some(item=>item.name==="Plain"));
 });
});
