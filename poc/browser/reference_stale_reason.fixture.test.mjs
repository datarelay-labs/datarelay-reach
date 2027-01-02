import {randomUUID} from "node:crypto";
import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {browserOutcomeReason} from "../mcp/browser_outcome_reason.mjs";

// Public-site E2E: "NAVER Observe -> FHD Capture -> Ref click = STALE_REFERENCE while Example.com stayed valid".
// Real NAVER, driven in-process (30 refs at 0, 20 and 60 s after a capture), never reproduced it, so the cause has
// to be named by the product when it happens. A stale reference now says why, from a fixed vocabulary, and these
// tests separate the three things the report mixed: a capture, an ordinary DOM update elsewhere, and a replaced target.
const origin="https://fixture.invalid";

function clock(t){
 const real=Date.now.bind(Date);let offset=0;
 t.mock.method(Date,"now",()=>real()+offset);
 return {advance:ms=>{offset+=ms;}};
}

async function withPage(t,body,options={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const context=await browser.newContext({viewport:{width:1280,height:720}});
   const page=await context.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     '<!doctype html><title>Case</title><main><h1>Case detail</h1><p id="note">quiet</p><ul id="feed"><li>first</li></ul>'+
     '<div role="tablist"><button role="tab" aria-selected="true">Detection</button>'+
     '<button id="tab-analysis" role="tab" aria-selected="false" onclick="window.analysis=(window.analysis||0)+1">Analysis</button></div>'+
     '<button id="other" onclick="window.other=(window.other||0)+1">Other action</button></main>'}));
   await page.goto(origin+"/case");
   const verify=async()=>({authenticated:true});
   const artifacts=createSessionArtifacts({origin,verify});
   const ui=createBrowserNavigation(page,origin,verify,{effectGate:createEffectGate(),
     artifacts,captureAllowed:surface=>surface==="page",...options});
   try{await body({page,ui});}finally{artifacts.close();}
 }finally{await browser.close();}
}

const observe=async(ui,name="Analysis")=>{
 const seen=await ui.observe({view:"interactive"});
 assert.equal(seen.status,"OK",JSON.stringify(seen));
 const item=seen.data.items.find(entry=>entry.name===name);
 assert.ok(item?.ref,JSON.stringify(seen.data).slice(0,300));
 return {kind:"click",revision:seen.data.revision,ref:item.ref};
};
const stale=(result,reason)=>assert.deepEqual(result,{status:"STALE_REFERENCE",data:{reason}});

test("a capture and ordinary DOM updates elsewhere leave the reference usable",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   assert.equal((await ui.capture({kind:"viewport",resolution:"fhd"})).status,"OK");
   await page.evaluate(()=>{
     document.getElementById("note").textContent="changed text";
     document.getElementById("feed").append(Object.assign(document.createElement("li"),{textContent:"second"}));
     document.getElementById("other").setAttribute("data-x","1");
   });
   const clicked=await ui.act_ref(action);
   assert.equal(clicked.status,"OK",JSON.stringify(clicked));
   assert.equal(await page.evaluate(()=>window.analysis),1);
 });
});

for(const resolveMode of ["snapshot","fast"]){
 test(`a replaced target is stale and says the element is gone (${resolveMode} resolution)`,{timeout:60000},async t=>{
  await withPage(t,async({page,ui})=>{
    const action=await observe(ui);
    await page.evaluate(()=>{const node=document.getElementById("tab-analysis");node.replaceWith(node.cloneNode(true));});
    stale(await ui.act_ref(action),"element_gone");
    assert.equal(await page.evaluate(()=>window.analysis??0),0,"a stale reference performs no action");
  },{resolveMode,denseNodeThreshold:10000});
 });
}

test("a target whose accessible name changed is stale and says the element changed",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   await page.evaluate(()=>{document.getElementById("tab-analysis").textContent="Billing";});
   const result=await ui.act_ref(action);
   assert.equal(result.status,"STALE_REFERENCE");
   assert.ok(["element_changed","element_gone"].includes(result.data?.reason),JSON.stringify(result));
   assert.equal(await page.evaluate(()=>window.analysis??0),0);
 });
});

test("an expired reference says it expired",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const time=clock(t);
   const action=await observe(ui);
   time.advance(10*60_000);
   stale(await ui.act_ref(action),"expired");
 });
});

test("a new document says the document changed",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   await page.goto(origin+"/other");
   stale(await ui.act_ref(action),"document_changed");
 });
});

test("an older observation says it was superseded and an invented reference says it is unknown",{timeout:60000},async t=>{
 await withPage(t,async({ui})=>{
   const first=await observe(ui);
   await observe(ui,"Other action");
   stale(await ui.act_ref(first),"superseded");
   const current=await observe(ui);
   stale(await ui.act_ref({...current,ref:randomUUID()}),"unknown_reference");
 });
});

test("an observation requested while a reference is being resolved is refused as busy, so the reference acts on the observation it names",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   const original=page.ariaSnapshotJSON.bind(page);let delayed=false;
   page.ariaSnapshotJSON=async(...args)=>{if(!delayed){delayed=true;await new Promise(resolve=>setTimeout(resolve,500));}return original(...args);};
   const pending=ui.act_ref(action);
   await new Promise(resolve=>setTimeout(resolve,150));
   const next=ui.observe({view:"interactive"});
   const [clicked,observed]=await Promise.all([pending,next]);
   assert.equal(clicked.status,"OK",JSON.stringify(clicked));
   // The observation waits for the action instead of replacing the observation the reference names.
   assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,200));
   assert.equal(await page.evaluate(()=>window.analysis),1);
 });
});

test("a failed newer observation after a navigation says superseded, not document_changed",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   await page.goto(origin+"/again");
   const action=await observe(ui);
   const found=await ui.observe({view:"target",target:{role:"button",name:"No such control"}});
   assert.notEqual(found.status,"OK");
   stale(await ui.act_ref(action),"superseded");
 });
});

// The whole-page snapshot that re-checks a reference has a short limit. A busy page can miss it although the browser is
// fine and nothing was sent, which used to read as BROWSER_UNAVAILABLE.
const lateSnapshot=page=>{
 page.ariaSnapshotJSON=async()=>{throw Object.assign(Error("page.ariaSnapshotJSON: Timeout 2000ms exceeded."),{name:"TimeoutError"});};
};
test("a page too busy for the re-check snapshot is acted on once through the proof of the element itself",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   lateSnapshot(page);
   const clicked=await ui.act_ref(action);
   assert.equal(clicked.status,"OK",JSON.stringify(clicked));
   assert.equal(await page.evaluate(()=>window.analysis),1);
   assert.equal(await page.evaluate(()=>typeof window.other==="number"),false);
 });
 // The element proof is as strict as the snapshot: another element in its place is never clicked.
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   lateSnapshot(page);
   await page.evaluate(()=>{document.getElementById("tab-analysis").textContent="Delete";});
   const refused=await ui.act_ref(action);
   assert.equal(refused.status,"STALE_REFERENCE",JSON.stringify(refused));
   assert.equal(await page.evaluate(()=>window.analysis),undefined);
 });
});
test("without another proof a late re-check snapshot is refused as such, with nothing sent",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   lateSnapshot(page);
   assert.deepEqual(await ui.act_ref(action),{status:"OBSERVATION_FAILED",data:{reason:"snapshot_budget",effect:"none"}});
   assert.equal(browserOutcomeReason("browser_act_ref","OBSERVATION_FAILED","snapshot_budget"),"snapshot_budget");
   assert.equal(await page.evaluate(()=>window.analysis),undefined);
 },{resolveMode:"snapshot"});
});
test("a failure after the input was sent is an unknown outcome, never an unavailable browser",{timeout:60000},async t=>{
 const transfer={mark:()=>0,settle:async()=>{throw Error("the evidence could not be read");}};
 await withPage(t,async({page,ui})=>{
   const result=await ui.act_ref(await observe(ui));
   assert.deepEqual(result,{status:"OUTCOME_UNVERIFIED",data:{reason:"result_unreadable",effect:"unknown",
     progress:{command:"unknown",address:"unknown",document:"unknown",screen:"unknown",data:"unknown",next:"look at the page with browser_observe before you do it again: it may have been done"}}});
   assert.equal(browserOutcomeReason("browser_act_ref",result.status,result.data.reason),"result_unreadable");
   assert.equal(await page.evaluate(()=>window.analysis),1);
 },{transfer});
});
test("a read that ran out of time before anything was sent says so, and is not an unavailable browser",{timeout:60000},async t=>{
 await withPage(t,async({page,ui})=>{
   const action=await observe(ui);
   page.ariaSnapshotJSON=async()=>[];
   const context=page.evaluate.bind(page);
   page.evaluate=async(...args)=>{throw Object.assign(Error("page.evaluate: Timeout 2000ms exceeded."),{name:"TimeoutError"});};
   const result=await ui.act_ref(action);
   page.evaluate=context;
   assert.deepEqual(result,{status:"OBSERVATION_FAILED",data:{reason:"read_timeout",effect:"none"}});
   assert.equal(browserOutcomeReason("browser_act_ref",result.status,result.data.reason),"read_timeout");
   assert.equal(await page.evaluate(()=>window.analysis),undefined);
 });
});
