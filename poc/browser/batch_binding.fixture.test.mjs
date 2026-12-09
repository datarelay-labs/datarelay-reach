import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation,dispatchMarker} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Browser Harness Optimization H03/H04: a batch step can name its target by role, name and frame instead of a
// reference known in advance, so observe and act fit one call. The binding only reads the latest observe step of the
// same batch, requires exactly one match, and otherwise stops before dispatching anything.
const page_html=`<!doctype html><meta charset=utf-8><title>bind</title><body>
<h1>Bind</h1><label>Email address <input id="email"></label>
<button id="save" type="button">Save changes</button>
<button class="del" type="button">Delete</button><button class="del" type="button">Delete</button>
<button id="rerender" type="button">Rerender</button>
<button id="remove" type="button">Remove</button>
<button id="expire" type="button">Expire</button>
<iframe title="inner" srcdoc='<button onclick="parent.window.frameRemoves=(parent.window.frameRemoves||0)+1">Remove</button><button onclick="parent.window.frameOnly=(parent.window.frameOnly||0)+1">Frame only</button>'></iframe>
<p id="log">saves: 0</p>
<script>
window.saves=0;window.deletes=0;window.mainRemoves=0;window.frameRemoves=0;window.frameOnly=0;window.expired=false;
const bind=()=>{
 document.getElementById("save").onclick=()=>{window.saves++;document.getElementById("log").textContent="saves: "+window.saves+" email: "+document.getElementById("email").value;};
 for(const b of document.querySelectorAll(".del"))b.onclick=()=>{window.deletes++;};
 document.getElementById("remove").onclick=()=>{window.mainRemoves++;};
 document.getElementById("expire").onclick=()=>{window.expired=true;};
 document.getElementById("rerender").onclick=()=>{
  for(const id of ["save","email","rerender"]){const old=document.getElementById(id);const copy=old.cloneNode(true);old.replaceWith(copy);}
  bind();
 };
};
bind();
</script>`;

const many=`<!doctype html><meta charset=utf-8><title>many</title><body><h1>Many</h1><button class="dup" type="button">Dup</button>`+
 Array.from({length:900},(_,index)=>`<button type="button">Item number ${index} with a reasonably long accessible name</button>`).join("")+
 `<button class="dup" type="button">Dup</button><script>window.dups=0;for(const b of document.querySelectorAll(".dup"))b.onclick=()=>{window.dups++;};</script>`;
async function withPage(body,{html=page_html,verify=async()=>({authenticated:true})}={}){
 const server=createServer((request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(html);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,()=>verify(page),{policyProfile:"universal",effectGate:createEffectGate()});
  await page.goto(origin+"/");
  await body({page,ui});
 }finally{await browser.close();server.close();}
}
const counts=page=>page.evaluate(()=>({saves:window.saves,deletes:window.deletes,mainRemoves:window.mainRemoves,frameRemoves:window.frameRemoves}));
const observe={op:"observe",args:{view:"interactive"}};
const target=(role,name,kind,extra={},frame)=>({op:"act_target",args:{target:{role,name,...(frame?{frame}:{})},kind,...extra}});

test("H04 observe and act run in one batch, each step bound by role and name, and report what was dispatched",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const result=await ui.batch({steps:[observe,target("textbox","Email address","fill",{text:"a@b.example"}),target("button","Save changes","click")]});
  assert.equal(result.status,"OK");
  assert.equal(result.data.complete,true,JSON.stringify(result.data).slice(0,600));
  assert.deepEqual(result.data.results.map(entry=>entry.op),["observe","act_target","act_target"]);
  assert.deepEqual(result.data.results.map(entry=>entry.status),["OK","OK","OK"]);
  assert.equal(result.data.results.every(entry=>entry.executed===true),true);
  assert.equal(result.data.results[1].dispatched,true);
  assert.equal(result.data.results[2].dispatched,true);
  assert.equal(result.data.results[0].dispatched,undefined,"a read-only step carries no dispatch marker");
  assert.equal((await counts(page)).saves,1);
  assert.equal(await page.locator("#log").textContent(),"saves: 1 email: a@b.example");
 });
});

test("H03 two matching controls stop the batch before any dispatch and list the candidates",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const result=await ui.batch({steps:[observe,target("button","Delete","click"),target("button","Save changes","click")]});
  assert.equal(result.status,"OK");
  const data=result.data;
  assert.equal(data.complete,false);
  assert.equal(data.stopped_at,1);
  assert.equal(data.stop_reason,"TARGET_AMBIGUOUS");
  assert.equal(data.not_executed,1);
  assert.equal(typeof data.recovery,"string");
  const step=data.results[1];
  assert.equal(step.status,"TARGET_AMBIGUOUS");
  assert.equal(step.executed,true);
  assert.equal(step.dispatched,false);
  assert.equal(step.data.matches,2);
  assert.equal(step.data.candidates.length,2);
  assert.ok(step.data.candidates.every(candidate=>candidate.role==="button"&&candidate.name==="Delete"&&typeof candidate.ref==="string"));
  assert.equal(step.data.revision,data.results[0].data.revision);
  assert.deepEqual(await counts(page),{saves:0,deletes:0,mainRemoves:0,frameRemoves:0});
 });
});

test("H03 a name that matches nothing, or only differs in case, is not found and nothing is dispatched",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  for(const name of ["Nope","save changes","Save change"]){
   const result=await ui.batch({steps:[observe,target("button",name,"click")]});
   assert.equal(result.data.stop_reason,"TARGET_NOT_FOUND",name);
   const step=result.data.results[1];
   assert.equal(step.dispatched,false);
   assert.equal(step.data.matches,0);
   assert.ok(step.data.candidates.length>0&&step.data.candidates.length<=8);
   assert.ok(step.data.candidates.every(candidate=>candidate.role==="button"),"candidates share the requested role");
  }
  assert.deepEqual(await counts(page),{saves:0,deletes:0,mainRemoves:0,frameRemoves:0});
 });
});

test("H03 a step with no earlier observe step looks the control up on the page and acts only on a unique one",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const missing=await ui.batch({steps:[target("button","No such control","click")]});
  assert.equal(missing.data.stop_reason,"TARGET_NOT_FOUND");
  assert.equal(missing.data.results[0].data.reason,"no_match");
  assert.equal(missing.data.results[0].dispatched,false);
  const twin=await ui.batch({steps:[target("button","Delete","click")]});
  assert.equal(twin.data.stop_reason,"TARGET_AMBIGUOUS");
  assert.equal(twin.data.results[0].data.reason,"multiple_matches");
  assert.equal(twin.data.results[0].dispatched,false);
  assert.deepEqual(await counts(page),{saves:0,deletes:0,mainRemoves:0,frameRemoves:0},"nothing is dispatched on none or several");
  const unique=await ui.batch({steps:[target("button","Save changes","click")]});
  assert.equal(unique.data.complete,true,JSON.stringify(unique.data).slice(0,500));
  assert.equal(unique.data.results[0].dispatched,true);
  assert.equal((await counts(page)).saves,1);
 });
});

test("H03 the top document is the default scope and a control in a frame is named with its frame path",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const main=await ui.batch({steps:[observe,target("button","Remove","click")]});
  assert.equal(main.data.complete,true,JSON.stringify(main.data).slice(0,500));
  assert.deepEqual(await counts(page),{saves:0,deletes:0,mainRemoves:1,frameRemoves:0},"an unframed name binds to the top document only");
  const hidden=await ui.batch({steps:[observe,target("button","Frame only","click")]});
  assert.equal(hidden.data.stop_reason,"TARGET_NOT_FOUND");
  const step=hidden.data.results[1];
  assert.equal(step.data.reason,"frame_required");
  assert.equal(step.dispatched,false);
  const candidate=step.data.candidates[0];
  assert.ok(Array.isArray(candidate.frame)&&candidate.frame.length>0,JSON.stringify(step.data.candidates));
  assert.equal(await page.evaluate(()=>window.frameOnly),0);
  const chosen=await ui.batch({steps:[observe,target("button","Frame only","click",{},candidate.frame),target("button","Remove","click",{},candidate.frame)]});
  assert.equal(chosen.data.complete,true,JSON.stringify(chosen.data).slice(0,500));
  assert.equal(await page.evaluate(()=>window.frameOnly),1);
  assert.deepEqual(await counts(page),{saves:0,deletes:0,mainRemoves:1,frameRemoves:1});
 });
});

test("H03 a cut-off or continued observation does not decide: the whole page does",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const first=await ui.observe({view:"interactive"});
  assert.equal(first.data.truncated,true);
  assert.equal(typeof first.data.next_cursor,"string");
  const whole=await ui.batch({steps:[observe,target("button","Dup","click")]});
  assert.equal(whole.data.stop_reason,"TARGET_AMBIGUOUS","a name that appears twice on the whole page is never chosen");
  assert.equal(whole.data.results[1].data.reason,"multiple_matches");
  assert.equal(whole.data.results[1].data.matches,2);
  assert.equal(whole.data.results[1].dispatched,false);
  const second=await ui.observe({view:"interactive"});
  const continued=await ui.batch({steps:[{op:"observe",args:{view:"interactive",cursor:second.data.next_cursor}},target("button","Dup","click")]});
  assert.equal(continued.data.results[0].status,"OK",JSON.stringify(continued.data.results[0]).slice(0,300));
  assert.equal(continued.data.complete,false);
  assert.equal(continued.data.results[1].status,"TARGET_AMBIGUOUS");
  assert.equal(continued.data.results[1].data.reason,"multiple_matches");
  assert.equal(await page.evaluate(()=>window.dups),0);
  // A name that exists once, far beyond the cut-off, is found and acted on with the same result either way.
  const far=await ui.batch({steps:[observe,target("button","Item number 700 with a reasonably long accessible name","click")]});
  assert.equal(far.data.complete,true,JSON.stringify(far.data).slice(0,500));
  assert.equal(far.data.results[1].dispatched,true);
 },{html:many});
});

test("H04 a session that ends after a step has acted reports that step instead of a bare refusal",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const result=await ui.batch({steps:[observe,target("button","Save changes","click"),target("button","Expire","click"),target("button","Save changes","click")]});
  assert.equal(result.status,"AUTH_REQUIRED");
  assert.equal(result.data.stop_reason,"AUTH_REQUIRED");
  assert.equal(result.data.results[1].dispatched,true);
  assert.equal(result.data.results.at(-1).dispatched,"unknown");
  assert.equal(result.data.not_executed,1);
  assert.equal(typeof result.data.recovery,"string");
  assert.equal((await counts(page)).saves,1,"the batch is not replayed");
 },{verify:async page=>({authenticated:!(await page.evaluate(()=>window.expired).catch(()=>false))})});
});

test("H04 dispatch markers claim true or false only when the step is known to have, or not to have, dispatched",()=>{
 assert.deepEqual(dispatchMarker("observe",{status:"OK"}),{});
 assert.deepEqual(dispatchMarker("act_ref",{status:"OK"}),{dispatched:true});
 assert.deepEqual(dispatchMarker("act_ref",{status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{dispatched:true}}}),{dispatched:true});
 assert.deepEqual(dispatchMarker("act_ref",{status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{dispatched:false}}}),{dispatched:"unknown"},
   "a drag that pressed the mouse and failed afterwards reports dispatched false in its facts");
 assert.deepEqual(dispatchMarker("act_ref",{status:"STALE_REFERENCE"}),{dispatched:"unknown"});
 assert.deepEqual(dispatchMarker("act_ref",{status:"INVALID_INPUT"}),{dispatched:false});
 assert.deepEqual(dispatchMarker("act_target",{status:"TARGET_AMBIGUOUS"}),{dispatched:false});
 assert.deepEqual(dispatchMarker("act_target",{status:"TARGET_NOT_FOUND"}),{dispatched:false});
});

test("H04 a page that is replaced between steps is never acted on with the old observation",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const stale=await ui.batch({steps:[observe,target("button","Rerender","click"),target("button","Save changes","click")]});
  assert.equal(stale.data.complete,false);
  assert.equal(stale.data.stopped_at,2);
  assert.equal(stale.data.stop_reason,"STALE_REFERENCE");
  assert.equal(stale.data.results[2].dispatched,"unknown","a refused stale reference is not claimed to be undispatched");
  assert.equal(stale.data.results[1].dispatched,true);
  assert.equal((await counts(page)).saves,0,"the old reference never clicked the replacement");
  const fresh=await ui.batch({steps:[observe,target("button","Rerender","click"),observe,target("button","Save changes","click")]});
  assert.equal(fresh.data.complete,true,JSON.stringify(fresh.data).slice(0,500));
  assert.equal((await counts(page)).saves,1);
 });
});

test("H04 a bound step takes the same checks as any other action: invalid shapes are refused before the batch runs",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  const bad=[
   {target:{role:"button",name:"Save changes"},kind:"click",revision:"00000000-0000-4000-8000-000000000001"},
   {target:{role:"button",name:"Save changes"},kind:"click",ref:"00000000-0000-4000-8000-000000000001"},
   {target:{role:"button",name:""},kind:"click"},
   {target:{role:"button",name:"Save changes",extra:1},kind:"click"},
   {target:{role:"nothing",name:"Save changes"},kind:"click"},
   {target:{role:"button",name:"Save changes",frame:"main"},kind:"click"},
   {target:{name:"Save changes"},kind:"click"},
   {kind:"click"},
   {target:{role:"textbox",name:"Email address"},kind:"fill"}
  ];
  for(const args of bad){
   const result=await ui.batch({steps:[observe,{op:"act_target",args}]});
   assert.equal(result.status,"INVALID_INPUT",JSON.stringify(args));
  }
  assert.deepEqual(await counts(page),{saves:0,deletes:0,mainRemoves:0,frameRemoves:0});
  assert.equal((await ui.act_ref({target:{role:"button",name:"Save changes"},kind:"click"})).status,"INVALID_INPUT","bound targets exist only inside a batch");
 });
});

test("H04 a failed classic step reports what ran, what did not and how to recover",{timeout:60000},async()=>{
 await withPage(async({ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const save=observed.data.items.find(entry=>entry.name==="Save changes");
  const stale={op:"act_ref",args:{revision:"00000000-0000-4000-8000-000000000001",ref:save.ref,kind:"click"}};
  const result=await ui.batch({steps:[stale,observe]});
  assert.equal(result.data.complete,false);
  assert.equal(result.data.stopped_at,0);
  assert.equal(result.data.not_executed,1);
  assert.equal(result.data.results.length,1);
  assert.equal(result.data.results[0].executed,true);
  assert.notEqual(result.data.results[0].dispatched,true);
  assert.equal(typeof result.data.recovery,"string");
 });
});
