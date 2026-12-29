import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

import {createSessionArtifacts} from "./session_artifacts.mjs";
// Public-site E2E follow-up: a full observation is cut off on ordinary sites (NAVER, Hacker News, MDN), so a target
// that can be named exactly must not depend on one. A target is looked up by role, exact accessible name, frame and an
// optional named container; the whole scope is searched; exactly one match becomes a reference, anything else returns
// nothing to act on blindly.
const frameInner=`<button type="button" data-i="inner" onclick="parent.hits.push(this.dataset.i)">Frame only</button>`;
const html=`<!doctype html><meta charset=utf-8><title>locate</title><body><h1>Locate</h1>
<label>Search <input id="q" value="hello"></label>
<label>Password <input id="pw" type="password" value="secret-value"></label>
<button id="checkout" type="button">Checkout</button>
<button class="del" type="button" data-i="d1">Delete</button><button class="del" type="button" data-i="d2">Delete</button>
<div role="dialog" aria-label="Settings"><button class="save" type="button" data-i="dialog-save">Save</button></div>
<div role="dialog" aria-label="Other"><button class="save" type="button" data-i="other-save">Save</button></div>
<div role="region" aria-label="Twin"><button type="button" data-i="twin-1">Twin action</button></div>
<div role="region" aria-label="Twin"><button type="button" data-i="twin-2">Twin action</button></div>
<button type="button" style="display:none">Hidden thing</button>
<div aria-hidden="true"><button type="button">Aria hidden thing</button></div>
<button type="button" data-i="export" style="cursor:pointer"><span class="ripple"></span><span class="label"><i role="img" aria-hidden="true" style="font-family:'Material Icons'"> save_alt </i> Export CSV </span></button>
<iframe title="inner" srcdoc='${frameInner}'></iframe>
${Array.from({length:900},(_,index)=>`<button type="button">Item number ${index} with a reasonably long accessible name</button>`).join("")}
<script>
window.hits=[];window.checkouts=0;
document.getElementById("checkout").onclick=()=>window.checkouts++;
for(const b of document.querySelectorAll("[data-i]"))b.onclick=()=>window.hits.push(b.dataset.i);
</script>`;

async function withPage(body,{source=html,options={}}={}){
 const server=createServer((request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(source);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),...options});
  await page.goto(origin+"/");
  await body({page,ui});
 }finally{await browser.close();server.close();}
}
// A machine that is busy makes a page of thousands of nodes slow. Then the answer is that the page is still at work, or that the
// search ran out of its time, and a client asks again. Anything else is the answer.
async function locate(ui,target){
 for(let left=10;;left--){
  const found=await ui.observe({view:"target",target});
  const again=found.status==="STILL_LOADING"||found.data?.reason==="lookup_deadline";
  if(!again||!left)return found;
 }
}
const hits=page=>page.evaluate(()=>window.hits);

test("a target on a page whose full observation is cut off is found, unique, and acts on exactly itself",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const full=await ui.observe({view:"interactive"});
  assert.equal(full.data.truncated,true,"the full observation of this page is cut off");
  const found=await locate(ui,{role:"button",name:"Checkout"});
  assert.equal(found.status,"OK",JSON.stringify(found).slice(0,400));
  assert.equal(found.data.view,"target");
  assert.equal(found.data.items.length,1);
  assert.equal(found.data.matches,1);
  const [item]=found.data.items;
  assert.equal(item.role,"button");
  assert.equal(item.name,"Checkout");
  assert.ok(item.ref&&item.box);
  const acted=await ui.act_ref({revision:found.data.revision,ref:item.ref,kind:"click"});
  assert.equal(acted.status,"OK",JSON.stringify(acted).slice(0,300));
  assert.equal(await page.evaluate(()=>window.checkouts),1);
 });
});

test("a batch step can name its target with no observation, after a cut-off one and after a continuation page",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const click=name=>({op:"act_target",args:{target:{role:"button",name},kind:"click"}});
  const alone=await ui.batch({steps:[click("Checkout")]});
  assert.equal(alone.status,"OK");
  assert.equal(alone.data.results[0].status,"OK",JSON.stringify(alone.data).slice(0,400));
  assert.equal(alone.data.results[0].dispatched,true);
  const cut=await ui.batch({steps:[{op:"observe",args:{view:"interactive"}},click("Checkout")]});
  assert.equal(cut.data.results[1].status,"OK",JSON.stringify(cut.data.results[1]).slice(0,400));
  const first=await ui.observe({view:"interactive"});
  assert.ok(first.data.next_cursor);
  const next=await ui.batch({steps:[{op:"observe",args:{view:"interactive",cursor:first.data.next_cursor}},click("Checkout")]});
  assert.equal(next.data.results[1].status,"OK",JSON.stringify(next.data.results[1]).slice(0,400));
  assert.equal(await page.evaluate(()=>window.checkouts),3);
 });
});

test("several matches act on nothing and return candidates that are references with their own position",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const found=await locate(ui,{role:"button",name:"Delete"});
  assert.equal(found.status,"TARGET_AMBIGUOUS");
  assert.equal(found.data.reason,"multiple_matches");
  assert.equal(found.data.matches,2);
  assert.equal(found.data.candidates.length,2);
  assert.ok(found.data.candidates.every(candidate=>candidate.ref&&candidate.box));
  assert.notDeepEqual(found.data.candidates[0].box,found.data.candidates[1].box);
  assert.deepEqual(await hits(page),[]);
  const batch=await ui.batch({steps:[{op:"act_target",args:{target:{role:"button",name:"Delete"},kind:"click"}}]});
  assert.equal(batch.data.results[0].status,"TARGET_AMBIGUOUS");
  assert.equal(batch.data.results[0].dispatched,false);
  assert.deepEqual(await hits(page),[],"an ambiguous target is never clicked");
  const chosen=found.data.candidates[1];
  const again=await locate(ui,{role:"button",name:"Delete"});
  const second=again.data.candidates.find(candidate=>candidate.box.x===chosen.box.x&&candidate.box.y===chosen.box.y);
  const acted=await ui.act_ref({revision:again.data.revision,ref:second.ref,kind:"click"});
  assert.equal(acted.status,"OK",JSON.stringify(acted).slice(0,300));
  assert.deepEqual(await hits(page),["d2"]);
 });
});

// PoC APAC Threat Hunting, 2026-12-25: an observation listed the control under this very name, and the lookup said there was none.
test("a control of an icon and a label is found by the name an observation gives it",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const found=await locate(ui,{role:"button",name:"Export CSV"});
  assert.equal(found.status,"OK",JSON.stringify(found).slice(0,300));
  assert.equal(found.data.items[0].name,"Export CSV");
  const batch=await ui.batch({steps:[{op:"act_target",args:{target:{role:"button",name:"Export CSV"},kind:"click"}}]});
  assert.equal(batch.data.results[0].status,"OK",JSON.stringify(batch).slice(0,400));
  assert.deepEqual(await hits(page),["export"]);
 });
});

test("a named container narrows the scope, and a container that is missing or not unique refuses",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  assert.equal((await locate(ui,{role:"button",name:"Save"})).status,"TARGET_AMBIGUOUS");
  const inside=await locate(ui,{role:"button",name:"Save",within:{role:"dialog",name:"Settings"}});
  assert.equal(inside.status,"OK",JSON.stringify(inside).slice(0,300));
  await ui.act_ref({revision:inside.data.revision,ref:inside.data.items[0].ref,kind:"click"});
  assert.deepEqual(await hits(page),["dialog-save"]);
  const missing=await locate(ui,{role:"button",name:"Save",within:{role:"dialog",name:"Nowhere"}});
  assert.equal(missing.status,"TARGET_NOT_FOUND");
  assert.equal(missing.data.reason,"scope_not_found");
  const twin=await locate(ui,{role:"button",name:"Twin action",within:{role:"region",name:"Twin"}});
  assert.equal(twin.status,"TARGET_AMBIGUOUS");
  assert.equal(twin.data.reason,"scope_ambiguous");
  assert.deepEqual(await hits(page),["dialog-save"]);
 });
});

test("the top document is the default scope and a frame is named by its path",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const top=await locate(ui,{role:"button",name:"Frame only"});
  assert.equal(top.status,"TARGET_NOT_FOUND");
  assert.equal(top.data.reason,"no_match");
  const inner=await locate(ui,{role:"button",name:"Frame only",frame:[0]});
  assert.equal(inner.status,"OK",JSON.stringify(inner).slice(0,300));
  assert.deepEqual(inner.data.items[0].frame,[0]);
  await ui.act_ref({revision:inner.data.revision,ref:inner.data.items[0].ref,kind:"click"});
  assert.deepEqual(await hits(page),["inner"]);
  const missingFrame=await locate(ui,{role:"button",name:"Frame only",frame:[5]});
  assert.equal(missingFrame.status,"TARGET_NOT_FOUND");
  assert.equal(missingFrame.data.reason,"frame_unavailable");
 });
});

test("nothing that does not exist, is hidden or is a credential field is ever offered",{timeout:90000},async()=>{
 await withPage(async({ui})=>{
  for(const target of [{role:"button",name:"Nonexistent"},{role:"button",name:"Hidden thing"},{role:"button",name:"Aria hidden thing"},
    {role:"textbox",name:"Password"}]){
   const found=await locate(ui,target);
   assert.equal(found.status,"TARGET_NOT_FOUND",JSON.stringify([target,found]).slice(0,300));
   assert.equal(found.data.candidates,undefined);
   assert.doesNotMatch(JSON.stringify(found),/secret-value/u);
  }
  const search=await locate(ui,{role:"textbox",name:"Search"});
  assert.equal(search.status,"OK");
  assert.equal(search.data.items[0].value,"hello");
 });
});

test("a reference from a target lookup is not relinked when the control is replaced or stops being unique",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const replaced=await locate(ui,{role:"button",name:"Checkout"});
  await page.evaluate(()=>{const old=document.getElementById("checkout");const copy=old.cloneNode(true);copy.onclick=old.onclick;old.replaceWith(copy);});
  const stale=await ui.act_ref({revision:replaced.data.revision,ref:replaced.data.items[0].ref,kind:"click"});
  assert.equal(stale.status,"STALE_REFERENCE");
  assert.equal(await page.evaluate(()=>window.checkouts),0);
  const again=await locate(ui,{role:"button",name:"Checkout"});
  assert.equal(again.status,"OK");
  await page.evaluate(()=>{const twin=document.createElement("button");twin.textContent="Checkout";twin.onclick=()=>window.checkouts++;document.body.append(twin);});
  const duplicated=await ui.act_ref({revision:again.data.revision,ref:again.data.items[0].ref,kind:"click"});
  assert.equal(duplicated.status,"STALE_REFERENCE");
  assert.equal(await page.evaluate(()=>window.checkouts),0,"a control that stopped being unique is not acted on");
 });
});

test("a target lookup refuses malformed targets before looking at the page",{timeout:60000},async()=>{
 await withPage(async({ui})=>{
  for(const input of [{view:"target"},{view:"target",target:{role:"button"}},{view:"target",target:{role:"button",name:""}},
    {view:"target",target:{role:"button",name:"Checkout",ref:"x"}},{view:"target",target:{role:"button",name:"Checkout",within:{role:"dialog"}}},
    {view:"target",target:{role:"nonsense",name:"Checkout"}},{view:"target",target:{role:"button",name:"Checkout",frame:"top"}},
    {view:"target",target:{role:"button",name:"Checkout"},cursor:"x"}]){
   const result=await ui.observe(input);
   assert.equal(result.status,"INVALID_INPUT",JSON.stringify(input));
  }
 });
});

// Independent audit of the first implementation.
const wire="<script>window.hits=[];for(const b of document.querySelectorAll('[data-i]'))b.onclick=()=>window.hits.push(b.dataset.i);</script>";
const dialogs="<!doctype html><meta charset=utf-8><title>dialogs</title><body><h1>Dialogs</h1>"+
  "<div role=\"dialog\" aria-label=\"Settings\"><button type=\"button\" data-i=\"s-save\">Save</button></div>"+
  "<div role=\"dialog\" aria-label=\"Other\"><button type=\"button\" data-i=\"o-save\">Save</button><button type=\"button\" data-i=\"o-only\">Archive</button></div>"+wire;

test("a named container is honored even when the same batch holds a complete observation",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const step=(name,within)=>({op:"act_target",args:{target:{role:"button",name,within:{role:"dialog",name:within}},kind:"click"}});
  const observe={op:"observe",args:{view:"interactive"}};
  const outside=await ui.batch({steps:[observe,step("Archive","Settings")]});
  assert.equal(outside.data.results[1].status,"TARGET_NOT_FOUND",JSON.stringify(outside.data).slice(0,500));
  assert.equal(outside.data.results[1].dispatched,false);
  assert.deepEqual(await hits(page),[],"a control outside the named container is never acted on");
  const inside=await ui.batch({steps:[observe,step("Save","Settings")]});
  assert.equal(inside.data.complete,true,JSON.stringify(inside.data).slice(0,500));
  assert.deepEqual(await hits(page),["s-save"]);
 },{source:dialogs});
});

test("a control whose name comes from a credential field is never offered, so its value cannot be guessed",{timeout:90000},async()=>{
 const source="<!doctype html><meta charset=utf-8><title>oracle</title><body><h1>Oracle</h1>"+
   "<button type=\"button\" aria-labelledby=\"pin\">x</button><input id=\"pin\" type=\"password\" value=\"hunter2-secret\" aria-label=\"Pin\">"+
   "<label>Code <input type=\"text\" value=\"visible\"></label><label>Code <input type=\"text\" autocomplete=\"one-time-code\" value=\"123456\"></label>"+
   Array.from({length:40},(_,index)=>"<button type=\"button\">Filler "+index+"</button>").join("")+wire;
 await withPage(async({ui})=>{
  const guess=await locate(ui,{role:"button",name:"hunter2-secret"});
  assert.equal(guess.status,"TARGET_NOT_FOUND",JSON.stringify(guess).slice(0,400));
  assert.equal(guess.data.candidates,undefined);
  assert.doesNotMatch(JSON.stringify(guess),/hunter2-secret.*ref|"ref"/u);
  // A credential field that shares a label with an ordinary field is not counted in what is reported.
  const code=await locate(ui,{role:"textbox",name:"Code"});
  assert.equal(code.status,"TARGET_AMBIGUOUS",JSON.stringify(code).slice(0,400));
  assert.equal(code.data.matches,code.data.candidates.length,"only controls that may be offered are counted");
  assert.doesNotMatch(JSON.stringify(code),/123456/u);
 },{source});
});

test("a refusal from a batch lookup lists plain candidates and more than eight matches are cut to eight",{timeout:90000},async()=>{
 const source="<!doctype html><meta charset=utf-8><title>many</title><body>"+
   Array.from({length:12},(_,index)=>"<input type=\"text\" aria-label=\"Field\" value=\"v"+index+"\">").join("")+wire;
 await withPage(async({ui})=>{
  const found=await locate(ui,{role:"textbox",name:"Field"});
  assert.equal(found.status,"TARGET_AMBIGUOUS");
  assert.equal(found.data.candidates.length,8);
  assert.equal(found.data.matches,8,"matches never exceeds what is offered");
  const batch=await ui.batch({steps:[{op:"act_target",args:{target:{role:"textbox",name:"Field"},kind:"fill",text:"x"}}]});
  const [refusal]=batch.data.results;
  assert.equal(refusal.status,"TARGET_AMBIGUOUS");
  assert.equal(refusal.dispatched,false);
  for(const candidate of refusal.data.candidates){
   assert.deepEqual(Object.keys(candidate).sort(),["name","ref","role"],"batch candidates carry no box or value");
  }
 },{source});
});

test("a target lookup over many candidates stops at the observation budget and never reports a unique match",async()=>{
 const crowd=`<!doctype html><meta charset=utf-8><title>crowd</title><body>${Array.from({length:128},(_,index)=>
  `<div><span>${"x".repeat(200)}</span><button type="button" data-i="c${index}">Same <i>${index}</i></button></div>`).join("")}`;
 await withPage(async({ui})=>{
  const started=performance.now();
  const found=await ui.observe({view:"target",target:{role:"button",name:"Same 0"}});
  const elapsed=performance.now()-started;
  assert.ok(elapsed<1000+2*2000+1500,"lookup took "+elapsed+" ms");
  if(found.data?.reason==="lookup_deadline")assert.equal(found.status,"TARGET_AMBIGUOUS");
  else assert.equal(found.status,"OK",JSON.stringify(found).slice(0,300));
 },{source:crowd,options:{snapshotBudgetMs:1000}});
});

test("one four-step batch observes, finds and acts, verifies, and captures",{timeout:30000},async()=>{
 const verify=async()=>({authenticated:true});
 const artifacts=createSessionArtifacts({origin:"http://127.0.0.1",verify});
 try{
   await withPage(async({page,ui})=>{
     let snapshots=0;
     const snapshot=page.ariaSnapshotJSON.bind(page);
     page.ariaSnapshotJSON=(...args)=>{snapshots++;return snapshot(...args);};
     const steps=[
       {op:"observe",args:{view:"interactive"}},
       {op:"act_target",args:{target:{role:"button",name:"Checkout"},kind:"click"}},
       {op:"ready",args:{target:{surface:"page",path:"/"},witnesses:[{role:"heading",name:"Checked out"}],wait_ms:2000}},
       {op:"capture",args:{kind:"viewport"}}
     ];
     const batch=await ui.batch({steps});
     assert.equal(batch.data?.complete,true,JSON.stringify(batch).slice(0,500));
     assert.equal(batch.data.results.length,4);
     assert.equal(batch.data.results[1].dispatched,true);
     assert.equal(batch.data.results[2].data.state,"READY");
     assert.ok(batch.data.results[3].data.id);
     for(const step of batch.data.results)assert.ok(Number.isInteger(step.phase_ms.browser_dispatch));
     assert.equal(await page.evaluate(()=>window.checkouts),1);
     assert.equal(snapshots,1,"the action resolves the observed target without another full tree walk");
   },{source:`<h1>Locate</h1><button onclick="window.checkouts=1;document.querySelector('h1').textContent='Checked out'">Checkout</button>`,
       options:{artifacts,captureAllowed:()=>true}});
 }finally{artifacts.close();}
});
