import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {assertDenseParity} from "./dense_projection_test_support.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {denseOrigin,denseObservationHtml,toolbarNames,rowActionNames} from "./observe_fixture_page.mjs";

// D4 Clickable elements without a role (a toolbar of divs with a pointer cursor) were appended after every native control, so on a
// page with many controls the toolbar at the top of the screen only appeared on a later page of the observation. They are now
// placed where they are on the screen, among the controls around them; nothing is added or dropped, the native controls keep
// their order, and every reference still resolves.
const wanted=[...toolbarNames,...rowActionNames];
const labelOf=item=>item.name??item.text;
const generic=item=>item.role==="generic";

async function observeAll(ui,view="interactive"){
 const pages=[];
 let input={view};
 for(let guard=0;guard<40;guard++){
  const observed=await ui.observe(input);
  assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
  pages.push(observed.data);
  if(!observed.data.next_cursor)break;
  input={view,cursor:observed.data.next_cursor};
 }
 return pages;
}
async function withFixture(options,body){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1200,height:800}});
  await page.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:denseObservationHtml(options)}));
  await page.goto(denseOrigin+"/ordinary");
  const ui=createBrowserNavigation(page,denseOrigin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),snapshotBudgetMs:30000,compactBudgetMs:30000});
  await body({page,ui});
 }finally{await browser.close();}
}

test("D4 the toolbar is on the first page and every clickable element is still found exactly once",{timeout:120000},async()=>{
 await withFixture({filler:200,natives:300},async({ui})=>{
  const pages=await observeAll(ui);
  assert.ok(pages.length>=2,"the fixture must need more than one page: "+pages.length);
  const first=pages[0].items.filter(generic).map(labelOf);
  assert.deepEqual(first.slice(0,4).sort(),[...toolbarNames].sort(),"the toolbar is on the first page: "+JSON.stringify(first));
  const all=pages.flatMap(data=>data.items);
  const clickable=all.filter(generic).map(labelOf);
  assert.equal(clickable.length,wanted.length,JSON.stringify(clickable));
  for(const name of wanted)assert.equal(clickable.filter(found=>found===name).length,1,name+" must appear exactly once: "+JSON.stringify(clickable));
  // The actions under the controls come after the toolbar, and the controls themselves keep the order they had.
  for(const name of toolbarNames)assert.ok(clickable.indexOf(name)<clickable.indexOf(rowActionNames[0]),name+" comes before the actions under the controls");
  const natives=all.filter(item=>!generic(item)).map(item=>Number(/(\d+)$/.exec(labelOf(item))[1]));
  assert.equal(natives.length,300);
  assert.deepEqual(natives,[...natives].sort((left,right)=>left-right),"native controls must stay in page order");
  assert.equal(new Set(all.map(item=>item.ref)).size,all.length,"references are unique across pages");
 });
});

test("D4 a clickable element keeps working as a reference after it moved in the order",{timeout:120000},async()=>{
 await withFixture({filler:200,natives:300},async({ui})=>{
  const [first]=await observeAll(ui);
  const toolbar=first.items.find(item=>generic(item)&&labelOf(item)===toolbarNames[0]);
  assert.ok(toolbar?.ref,"the toolbar is on the first page with a reference");
  assert.equal((await ui.inspect_ref({revision:first.revision,ref:toolbar.ref})).status,"OK");
 });
});

test("D4 a page that fits on one page lists the toolbar before the actions under the controls",{timeout:120000},async t=>{
 await withFixture({filler:200,natives:84},async({page,ui})=>{
  const pages=await observeAll(ui);
  assert.equal(pages.length,1);
  const order=pages[0].items.filter(generic).map(labelOf);
  assert.deepEqual(order.slice(0,4).sort(),[...toolbarNames].sort());
  assert.deepEqual(order.slice(4).sort(),[...rowActionNames].sort());
  assert.equal(pages[0].items.length,84+wanted.length);
  await page.evaluate(()=>{
   for(let index=0;index<400;index++)document.body.append(document.createElement("span"));
  });
  const dense=createBrowserNavigation(page,denseOrigin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),denseNodeThreshold:500,snapshotBudgetMs:30000});
  await assertDenseParity(t,page,dense);
 });
});
