import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {assertDenseParity} from "./dense_projection_test_support.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {serveUnder} from "./call_signal.mjs";
import {denseOrigin,denseObservationHtml,toolbarNames,rowActionNames} from "./observe_fixture_page.mjs";

// A page with more than 6,000 DOM nodes is observed through the viewport-scoped path. That path started from a fixed list of
// native selectors, so a role-less clickable element (a toolbar of divs with a pointer cursor, wired by a script) never entered
// the answer even though it is on the screen: the AI saw no way to press "Refresh data" on exactly the pages that are largest.
const wanted=[...toolbarNames,...rowActionNames];
const labelOf=item=>item.name??item.text;
const generic=item=>item.role==="generic";

async function withDensePage(html,body,options={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1200,height:800}});
  await page.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:html}));
  await page.goto(denseOrigin+"/dense");
  const ui=createBrowserNavigation(page,denseOrigin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),snapshotBudgetMs:30000,compactBudgetMs:30000,...options});
  await body({page,ui});
 }finally{await browser.close();}
}

test("a dense page lists the clickable elements that are on the screen, once each, with working references",{timeout:120000},async t=>{
 await withDensePage(denseObservationHtml({filler:6000,natives:30,below:10}),async({page,ui})=>{
  assert.ok(await page.evaluate(()=>document.querySelectorAll("*").length)>6000,"the fixture must take the dense path");
  const observed=await ui.observe({view:"interactive"});
  assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
  assert.equal(observed.data.reason,"viewport_scope","the dense path answered");
  const clickable=observed.data.items.filter(generic).map(labelOf);
  assert.deepEqual([...clickable].sort(),[...wanted].sort(),"every on-screen clickable element, once: "+JSON.stringify(clickable));
  assert.ok(observed.data.items.filter(generic).every(item=>item.ref&&item.clickable===true),"each carries a reference and is marked clickable");
  assert.ok(!observed.data.items.some(item=>String(labelOf(item)).startsWith("Below ")),"controls below the screen stay out of the viewport answer");
  assert.equal(observed.data.items.filter(item=>!generic(item)).length,30,"the native controls are all still there");
  assert.equal(new Set(observed.data.items.map(item=>item.ref)).size,observed.data.items.length,"references are unique");
  // The toolbar is at the top of the screen, so it is listed before the controls under it.
  const labels=observed.data.items.map(labelOf);
  for(const name of toolbarNames)assert.ok(labels.indexOf(name)<labels.indexOf("Action 0"),name+" comes first");
  const toolbar=observed.data.items.find(item=>labelOf(item)===toolbarNames[0]);
  assert.equal((await ui.inspect_ref({revision:observed.data.revision,ref:toolbar.ref})).status,"OK");
  await assertDenseParity(t,page,ui);
 });
});

test("a dense page does not list the children of a clickable element or an element that only inherits the pointer",{timeout:120000},async t=>{
 const html=denseObservationHtml({filler:6000,natives:3})
  .replace("<span></span>",'<div style="position:absolute;top:300px;left:8px;cursor:pointer;border:1px solid #888;padding:6px">Outer target <span>inner label</span> <b>bold part</b></div>'+
   '<p style="position:absolute;top:360px;left:8px">Plain text with no action</p><span></span>');
 await withDensePage(html,async({page,ui})=>{
  const observed=await ui.observe({view:"interactive"});
  assert.equal(observed.status,"OK");
  const clickable=observed.data.items.filter(generic).map(labelOf);
  assert.equal(clickable.filter(label=>/Outer target/.test(String(label))).length,1,"the outer element once: "+JSON.stringify(clickable));
  assert.ok(!clickable.some(label=>label==="inner label"||label==="bold part"),"its children are not separate targets: "+JSON.stringify(clickable));
  assert.ok(!clickable.some(label=>/Plain text/.test(String(label))),"text without a pointer is not a target");
  await assertDenseParity(t,page,ui);
 });
});

test("a dense page lists the same clickable elements as an ordinary page with the same markup",{timeout:120000},async t=>{
 // The two paths must agree on what is a target: a wrapper around a native control, a link, a card with several inner parts.
 const markup='<div style="position:absolute;top:20px;left:8px;cursor:pointer;border:1px solid #888;padding:6px"><button type="button">Inner button</button></div>'+
  '<div style="position:absolute;top:80px;left:8px;cursor:pointer;border:1px solid #888;padding:6px">Card <b>title</b> <i>meta</i></div>'+
  '<a href="/x" style="position:absolute;top:140px;left:8px;cursor:pointer">Plain link</a>'+
  '<div style="position:absolute;top:200px;left:8px;cursor:pointer;border:1px solid #888;padding:6px" role="button">Role button</div>';
 const html=filler=>"<!doctype html><meta charset=utf-8><body style=\"margin:0;font:13px sans-serif\">"+markup+"<span></span>".repeat(filler)+"</body>";
 const seen={};
 for(const [label,filler] of [["ordinary",100],["dense",6500]]){
  await withDensePage(html(filler),async({page,ui})=>{
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   seen[label]=observed.data.items.map(item=>item.role+":"+(labelOf(item)??"")).sort();
   assert.equal(observed.data.reason==="viewport_scope",label==="dense");
   if(label==="dense")await assertDenseParity(t,page,ui);
  });
 }
 assert.deepEqual(seen.dense,seen.ordinary,"dense "+JSON.stringify(seen.dense)+" ordinary "+JSON.stringify(seen.ordinary));
});

test("a page with a password field stays refused on the dense path, with or without a pointer wrapper",{timeout:120000},async()=>{
 // The credential guard refuses the whole observation, so the new pointer candidates cannot widen what a login page shows.
 const secret="hunter2-DO-NOT-LEAK";
 const field="<input type=\"password\" autocomplete=\"current-password\" value=\""+secret+"\">";
 const page=inner=>"<!doctype html><meta charset=utf-8><body style=\"margin:0;font:13px sans-serif\">"+inner+
  "<div style=\"position:absolute;top:80px;left:8px;cursor:pointer;border:1px solid #888;padding:6px\">Visible card</div>"+"<span></span>".repeat(6500)+"</body>";
 const answers={};
 for(const [label,inner] of [
  ["pointer wrapper","<label style=\"position:absolute;top:20px;left:8px;cursor:pointer;display:block;padding:6px\">Wrapped secret "+field+"</label>"],
  ["plain wrapper","<label style=\"position:absolute;top:20px;left:8px;display:block;padding:6px\">Wrapped secret "+field+"</label>"]]){
  await withDensePage(page(inner),async({ui})=>{
   const observed=await ui.observe({view:"interactive"});
   assert.ok(!JSON.stringify(observed).includes(secret),label+": the password value never reaches the answer");
   answers[label]=observed.status;
  });
 }
 assert.equal(answers["pointer wrapper"],"FORBIDDEN");
 assert.equal(answers["pointer wrapper"],answers["plain wrapper"],"the wrapper changes nothing: "+JSON.stringify(answers));
});

// On a slow page the scan of the document used to stop after 250 ms and the controls it had not reached were left out, while the
// answer named the viewport as the only limit: the AI was told to scroll for buttons that were in front of it.
const slowPage=spinMs=>denseObservationHtml({filler:6000,natives:40,below:10}).replace("</body>","")+
 `<script>const see=Element.prototype.checkVisibility;Element.prototype.checkVisibility=function(...args){
  const end=performance.now()+${spinMs};while(performance.now()<end);return see.apply(this,args);};</script>`;
const natives=observed=>observed.data.items.filter(item=>!generic(item)).length;
test("a dense page that is slow to scan is scanned to its end, in turns with the page",{timeout:120000},async()=>{
 await withDensePage(slowPage(12),async({page,ui})=>{
  await page.evaluate(()=>{window.turns=0;const turn=()=>{window.turns++;setTimeout(turn,0);};turn();});
  const before=await page.evaluate(()=>window.turns);
  const observed=await ui.observe({view:"interactive"});
  assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
  assert.equal(natives(observed),40,"every control on the screen");
  assert.equal(observed.data.reason,"viewport_scope");
  assert.ok(await page.evaluate(()=>window.turns)>before);
 });
});
test("a dense scan that runs out of time says that time was the limit, not the viewport",{timeout:120000},async()=>{
 await withDensePage(slowPage(60),async({ui})=>{
  const observed=await ui.observe({view:"interactive"});
  assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
  assert.ok(natives(observed)<40);
  assert.equal(observed.data.truncated,true);
  assert.equal(observed.data.reason,"snapshot_budget");
 },{snapshotBudgetMs:1000,compactBudgetMs:1000});
});

// A console with a grid of fifty rows is just under the size at which the page is read by its screen, and an open menu takes it over.
// Each control of the menu was then looked up by a selector whose credential part was asked of the whole document: seconds for each
// in a nested grid, so the time was gone before the first one and the answer was empty.
test("a nested grid with an open menu is read by its controls, and all of them are there",{timeout:120000},async()=>{
 const wrap=(inner,depth)=>depth?"<div>"+wrap(inner,depth-1)+"</div>":inner;
 const cell=(row,column)=>'<div role="gridcell" style="width:150px">'+wrap("<span><span>x</span><i></i><b></b></span>",5)+
  wrap(column<2?'<button type="button" title="More"><svg width="10" height="10"><path d="M0 0h10v10z"/></svg></button>':"<span>10.0.0."+row+"</span>",5)+"</div>";
 const grid=Array.from({length:50},(_,row)=>'<div role="row" style="height:40px;display:flex">'+
  Array.from({length:9},(_,column)=>cell(row,column)).join("")+"</div>").join("");
 const names=["Select All","Alerts","Assets","AWS Events","Hyperautomation","Traffic"];
 const menu='<button type="button" aria-expanded="true" aria-controls="indices">Indices</button><div id="indices" style="position:absolute;top:60px;left:200px;background:#eee">'+
  names.map((name,index)=>'<div><div><input type="checkbox" id="k'+index+'" checked></div><label for="k'+index+'"><span></span>'+name+"</label></div>").join("")+"</div>";
 const html='<!doctype html><meta charset=utf-8><body style="margin:0;font:13px sans-serif">'+menu+wrap(grid,8)+"</body>";
 await withDensePage(html,async({page,ui})=>{
  assert.ok(await page.evaluate(()=>document.querySelectorAll("*").length)>6000,"the fixture must take the dense path");
  // Counted, not timed: other suites run beside this one. Looked up the old way each control ran into its own 2 s and was left out,
  // whatever the budget of the whole answer.
  const prototype=Object.getPrototypeOf(page.locator("html")),snapshot=prototype.ariaSnapshotJSON;
  let looked=0;
  prototype.ariaSnapshotJSON=function(...args){looked++;return snapshot.apply(this,args);};
  let observed;
  try{observed=await ui.observe({view:"interactive"});}finally{prototype.ariaSnapshotJSON=snapshot;}
  assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
  assert.ok(looked<=observed.data.items.length,"only what is listed is looked up: "+looked+" for "+observed.data.items.length);
  assert.equal(observed.data.reason,"viewport_scope",JSON.stringify([observed.data.reason,observed.data.items.length,observed.data.snapshot_ms]));
  assert.deepEqual(observed.data.items.filter(item=>item.role==="checkbox").map(item=>item.name),names);
  const onScreen=await page.evaluate(()=>[...document.querySelectorAll("button[title=More]")].filter(node=>node.getBoundingClientRect().top<innerHeight).length);
  assert.equal(observed.data.items.filter(item=>item.role==="button"&&item.name==="More").length,onScreen,"the cells around them do not use up the answer");
  const ready=await ui.ready({target:{surface:"page"},witnesses:[{role:"button",name:"Indices"}],semantic_witness:"Traffic",wait_ms:8000});
  assert.equal(ready.data?.state,"READY",JSON.stringify(ready));
  const traffic=observed.data.items.find(item=>item.name==="Traffic");
  assert.equal((await serveUnder(new AbortController().signal,()=>ui.act_ref({revision:observed.data.revision,ref:traffic.ref,kind:"check",checked:false}))).status,"OK");
  assert.equal(await page.locator("#k5").isChecked(),false);
 });
});
