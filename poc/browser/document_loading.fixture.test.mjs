import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserOutcomeReason} from "../mcp/browser_outcome_reason.mjs";
import {assertAnswerMatchesCause,assertNothingExposed,deniedAction,deniedRead} from "./isolation_invariants.mjs";

// P0 (ChatGPT E2E, 2026-12-13): a registered site's next document answered slowly (a case page, a record search). Until its
// response headers arrive the main frame cannot be read, the sign-in check waited its whole budget and then said
// FORBIDDEN credential_isolation:unavailable, although nothing was wrong with isolation. It must say the document is loading.
//
// Every state here is reached by an explicit event and held by a barrier, never by a clock. Earlier versions started the
// follow-up navigation 150 ms after the click and answered the slow document after 9.5 s; the click settled after about
// 100 ms in some runs and later in others, and the slow document arrived inside or outside the sign-in check's own budget,
// so the same product code gave two legitimate answers and the test chose between them by timing. Now:
//   - a document that must be slow is held by the server until the test releases it (gates.hold / gates.release);
//   - the follow-up navigation of /hop starts only when the test dispatches the page's "go" event;
//   - a request that keeps the click's settle open (/pending) is held until the test lets it go, so the follow-up
//     navigation is provably already running when the click's outcome is decided.
const page=(title,body="")=>`<!doctype html><title>${title}</title><h1>${title}</h1>${body}<main>`+
 Array.from({length:40},(_,i)=>`<section><h2>Row ${i}</h2><button>Act ${i}</button></section>`).join("")+`</main>`;
const pageWords=["Row ","Act "];
const hop=`<script>addEventListener("go",()=>{location.href="/slow";});</script>`;
const hopHoldingSettle=`<script>fetch("/pending").catch(()=>{});addEventListener("go",()=>{location.href="/slow";});</script>`;

// Responses the server answers only when told to.
function createGates(){
 const held=new Map(),waiting=new Map();
 return {
  hold(path,response){held.set(path,response);waiting.get(path)?.();waiting.delete(path);},
  arrived:path=>held.has(path)?Promise.resolve():new Promise(resolve=>waiting.set(path,resolve)),
  release(path,html){
   const response=held.get(path);held.delete(path);
   assert.ok(response,"nothing is held for "+path);
   response.writeHead(200,{"content-type":"text/html"});response.end(html);
  },
  drop(){for(const response of held.values())response.destroy();held.clear();}
 };
}
async function withSite({hopPage=hop}={},body){
 const hits=[],gates=createGates();
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  const send=html=>{response.writeHead(200,{"content-type":"text/html"});response.end(html);};
  if(url.pathname==="/slow"||url.pathname==="/pending"){gates.hold(url.pathname,response);return;}
  if(url.pathname==="/hop"){send(page("Hop",hopPage));return;}
  if(url.pathname==="/list"){send(page("Cases",`<a href="/hop">Open the case</a><a href="/slow">Open the slow case</a><button>Do nothing</button>`));return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const diagnostics=[];
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),registeredSite:true,onDiagnostic:event=>diagnostics.push(event)});
  await tab.goto(origin+"/list");
  const observed=await ui.observe({view:"interactive"});
  const control=name=>{
   const entry=observed.data.items.find(item=>item.name===name&&item.ref);
   assert.ok(entry,"control "+name+": "+JSON.stringify(observed).slice(0,400));
   return {revision:observed.data.revision,ref:entry.ref,kind:"click"};
  };
  const refusals=from=>diagnostics.slice(from).filter(event=>event.kind==="isolation_denied");
  await body({tab,ui,origin,hits,gates,diagnostics,control,refusals});
 }finally{gates.drop();await browser.close();server.close();}
}
const count=(hits,path)=>hits.filter(entry=>entry===path).length;

test("an observation made while the next document is awaited says the document is loading, then works once it has arrived",async()=>{
 await withSite({},async({tab,ui,origin,gates,diagnostics})=>{
  const navigation=tab.goto(origin+"/slow",{waitUntil:"commit",timeout:30000});
  await gates.arrived("/slow");
  const started=performance.now();
  const loading=await ui.observe({view:"interactive"});
  assert.equal(loading.status,"STILL_LOADING",JSON.stringify(loading));
  assert.equal(loading.data.reason,"document_loading");
  assert.equal(loading.data.credential_isolation,"unavailable");
  assert.equal(loading.data.items,undefined,"nothing of the page is read while it loads");
  assert.ok(performance.now()-started<9000,"the answer stays inside the scan budget");
  assert.ok(diagnostics.some(event=>event.kind==="isolation_denied"&&event.cause==="navigation_pending"),JSON.stringify(diagnostics));
  // The exact body, the journalled cause, and nothing of the page or a credential in the answer.
  assert.equal(deniedRead(loading),"loading");
  assertAnswerMatchesCause("loading",diagnostics);
  assertNothingExposed([loading],{pageWords:[...pageWords,"Open the case"]});
  gates.release("/slow",page("Slow case"));
  await navigation;
  const loaded=await ui.observe({view:"interactive"});
  assert.equal(loaded.status,"OK",JSON.stringify(loaded).slice(0,300));
 });
});

// 1. The destination is reached and nothing else has started: the answer is OK with destination_reached, backed by facts.
test("a click whose destination is reached before any follow-up navigation starts reports destination_reached, once",async()=>{
 await withSite({},async({tab,ui,hits,control,refusals,diagnostics})=>{
  const generation=await tab.evaluate(()=>performance.timeOrigin);
  const click=control("Open the case");
  const mark=diagnostics.length;
  const result=await ui.act_ref(click);
  assert.equal(result.status,"OK",JSON.stringify(result));
  assert.equal(result.data.outcome_detail,"destination_reached",JSON.stringify(result));
  assert.equal(result.data.credential_isolation,undefined,"isolation was established, nothing is refused");
  assert.equal(result.data.outcome_facts.document_changed,true);
  assert.equal(result.data.outcome_facts.route_changed,true);
  assert.equal(result.data.outcome_facts.http_status,200);
  assert.match(result.data.outcome_facts.url_after,/\/hop$/);
  assert.equal(count(hits,"/hop"),1,"the click was executed once");
  assert.equal(count(hits,"/slow"),0,"no follow-up navigation has started");
  assert.notEqual(await tab.evaluate(()=>performance.timeOrigin),generation,"a new document generation");
  assert.deepEqual(refusals(mark),[]);
  // The same reference does not act again on the new document.
  const again=await ui.act_ref(click);
  assert.notEqual(again.status,"OK",JSON.stringify(again));
  assert.equal(count(hits,"/hop"),1,"nothing is replayed");
 });
});

// 2. The follow-up navigation is already running when the click's outcome is decided: the outcome cannot be verified.
for(const [name,variant] of [
 ["a follow-up navigation that started after the destination was reached","followUp"],
 ["the click's own navigation that has not been answered","own"]]){
 test("a click with "+name+" reports the action as dispatched and the document as loading, never as OK or as a refusal",{timeout:120000},async()=>{
  await withSite({hopPage:hopHoldingSettle},async({tab,ui,hits,gates,control,refusals,diagnostics})=>{
   const click=control(variant==="own"?"Open the slow case":"Open the case");
   const mark=diagnostics.length;
   let outcome;
   const acting=ui.act_ref(click).then(value=>{outcome=value;return value;});
   if(variant==="followUp"){
    // The click's settle is held open by a request of the destination document; the follow-up navigation is started and
    // answered by nothing before the settle is allowed to end.
    await gates.arrived("/pending");
    assert.equal(outcome,undefined,"the click's outcome is still open");
    await tab.evaluate(()=>dispatchEvent(new Event("go")));
    await gates.arrived("/slow");
    assert.equal(outcome,undefined,"the click's outcome is still open when the follow-up navigation is running");
    // Only now may the click's settle end: the follow-up navigation is running and unanswered.
    gates.release("/pending","");
   }else await gates.arrived("/slow");
   const result=await acting;
   assert.equal(deniedAction(result),"loading",JSON.stringify(result));
   assertAnswerMatchesCause("loading",diagnostics,mark);
   assertNothingExposed([result],{pageWords:[...pageWords,"Open the case"]});
   // No OK, no destination claim, no replay of the dispatched click.
   assert.notEqual(result.status,"OK");
   assert.equal(result.data.outcome_detail,undefined);
   assert.equal(count(hits,"/slow"),1,"the follow-up navigation was requested once");
   assert.equal(count(hits,variant==="own"?"/slow":"/hop"),1,"the click was executed once");
   // Reads say the document is loading while it is awaited; they read nothing.
   const during=diagnostics.length;
   const read=await ui.observe({view:"interactive"});
   assert.equal(deniedRead(read),"loading");
   assertAnswerMatchesCause("loading",diagnostics,during);
   assertNothingExposed([read],{pageWords});
   const waiting=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Slow case"}],wait_ms:0});
   assert.equal(deniedRead(waiting),"loading");
   // 4. Once the document has arrived the same session observes and is ready, without signing in or a new browser.
   gates.release("/slow",page("Slow case"));
   await tab.waitForURL(/\/slow$/);
   await tab.waitForLoadState("load");
   const settled=diagnostics.length;
   const after=await ui.observe({view:"interactive"});
   assert.equal(after.status,"OK",JSON.stringify(after).slice(0,300));
   assert.notEqual(after.data.revision,click.revision,"the observation belongs to the new document");
   const ready=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Slow case"}],wait_ms:3000});
   assert.equal(ready.status,"OK",JSON.stringify(ready));
   assert.equal(ready.data.state,"READY",JSON.stringify(ready));
   assert.deepEqual(refusals(settled),[],"no further refusal once the document arrived");
   // A reference from before the navigation never acts on the new document.
   const stale=await ui.act_ref(click);
   assert.notEqual(stale.status,"OK",JSON.stringify(stale));
   assert.equal(count(hits,variant==="own"?"/slow":"/hop"),1,"nothing is replayed");
   assert.equal(count(hits,"/slow"),1);
  });
 });
}

// 3. Without evidence that a destination was reached nothing says it was.
test("a click that changes nothing is not reported as a destination, and nothing is requested again",async()=>{
 await withSite({},async({tab,ui,hits,control,refusals,diagnostics})=>{
  const generation=await tab.evaluate(()=>performance.timeOrigin);
  const mark=diagnostics.length;
  const result=await ui.act_ref(control("Do nothing"));
  assert.equal(result.data?.outcome_detail,"dispatched",JSON.stringify(result));
  assert.notEqual(result.data.outcome_detail,"destination_reached");
  assert.notEqual(result.data.outcome_detail,"content_ready");
  assert.equal(result.data.outcome_facts.route_changed,false);
  assert.equal(result.data.outcome_facts.document_changed,false);
  assert.match(result.data.outcome_facts.url_after,/\/list$/);
  assert.deepEqual(hits,["/list"],"nothing was requested");
  assert.equal(await tab.evaluate(()=>performance.timeOrigin),generation,"the document generation is unchanged");
  assert.deepEqual(refusals(mark),[]);
 });
});

test("the journal reason vocabulary carries document_loading for both statuses and nothing else new",()=>{
 assert.equal(browserOutcomeReason("browser_observe","STILL_LOADING","document_loading"),"document_loading");
 assert.equal(browserOutcomeReason("browser_act_ref","OUTCOME_UNVERIFIED","document_loading"),"document_loading");
 assert.equal(browserOutcomeReason("browser_observe","FORBIDDEN","document_loading"),undefined);
 assert.equal(browserOutcomeReason("browser_observe","STILL_LOADING","anything else"),undefined);
});
