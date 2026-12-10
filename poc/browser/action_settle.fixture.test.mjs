import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Browser Harness Optimization H02: one action has one settle layer. The outcome tracker already waits for requests
// in flight and for DOM activity to go quiet; a second fixed wait after it only added latency. These tests pin both
// sides: no stacked wait, and no loss of the effects an action starts a moment after it was dispatched.
const shell=(body,script)=>"<!doctype html><meta charset=utf-8><title>settle</title><body>"+body+"<script>"+script+"</script>";
const pages={
 "/quiet":shell('<h1>Quiet</h1><label>Name <input id="name"></label><button id="noop">Noop</button><button id="mutate">Mutate</button><ul id="out"></ul>',
  `const out=document.getElementById("out");document.getElementById("mutate").onclick=()=>{const li=document.createElement("li");li.textContent="mutated";out.append(li);};`),
 "/delayed":shell('<h1>Delayed</h1><button id="late">Late request</button><label>Search <input id="search"></label><ul id="out"></ul>',
  `const out=document.getElementById("out");const add=t=>{const li=document.createElement("li");li.textContent=t;out.append(li);};
document.getElementById("late").onclick=()=>setTimeout(()=>fetch("/slow").then(r=>r.text()).then(add),250);
let timer;document.getElementById("search").addEventListener("input",()=>{clearTimeout(timer);timer=setTimeout(()=>fetch("/slow").then(r=>r.text()).then(add),300);});`),
 "/stream":shell('<h1>Stream</h1><button id="noop">Noop</button>','new EventSource("/events");'),
 "/replace":shell('<h1>Account</h1><div id="app"></div><p id="log">clicks: 0</p>',
  `let clicks=0,gen=0;const rid=()=>Math.random().toString(36).slice(2,8);
function render(){gen++;const app=document.getElementById("app");app.innerHTML="";const form=document.createElement("form");form.onsubmit=e=>e.preventDefault();
const parts=[\`<div><label for="em-\${gen}">Email address</label><input id="em-\${gen}" class="i-\${rid()}" type="email"></div>\`,
\`<div><span><button type="button" class="b-\${rid()}" data-gen="\${gen}">Save changes</button></span></div>\`,
\`<div><button type="button" class="b-\${rid()}">Cancel</button></div>\`];if(gen%2)parts.reverse();form.innerHTML=parts.join("");app.appendChild(form);
form.querySelectorAll("button").forEach(b=>{if(b.textContent==="Save changes")b.onclick=()=>{clicks++;document.getElementById("log").textContent="clicks: "+clicks+" gen: "+b.dataset.gen+" email: "+form.querySelector("input").value;};});}
window.rerender=render;render();`)
};

async function withPage(path,body){
 const server=createServer((request,response)=>{
  const route=request.url.split("?")[0];
  if(route==="/slow"){setTimeout(()=>{response.writeHead(200,{"content-type":"text/plain"});response.end("slow done");},700);return;}
  if(route==="/events"){response.writeHead(200,{"content-type":"text/event-stream"});response.write("data: 1\n\n");return;}
  if(pages[route]){response.writeHead(200,{"content-type":"text/html"});response.end(pages[route]);return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{policyProfile:"universal",effectGate:createEffectGate()});
  await page.goto(origin+path);
  await body({page,ui});
 }finally{await browser.close();server.close();}
}
const item=(observed,name)=>{
 const found=observed.data?.items?.find(entry=>entry.name===name&&entry.ref);
 assert.ok(found,"missing "+name+" in "+JSON.stringify(observed.data?.items?.map(entry=>entry.name)));
 return found;
};
const request=(observed,target,kind,extra={})=>({revision:observed.data.revision,ref:target.ref,kind,...extra});
async function timed(ui,action){
 const started=performance.now();
 const result=await ui.act_ref(action);
 return {result,total:performance.now()-started,facts:result.data?.outcome_facts??{}};
}

test("H02 an action does not stack a second settle wait on top of the outcome tracker",{timeout:60000},async()=>{
 await withPage("/quiet",async({page,ui})=>{
  // The settle loop is the only code that polls the network every 50 ms from a function named settleNetwork. Counting
  // those timers states the property directly (no second settle layer) and does not depend on how fast the machine is:
  // a wall-clock bound on the time outside the tracker failed under load although nothing was stacked.
  const nativeSetTimeout=globalThis.setTimeout;
  let settleTimers=0;
  globalThis.setTimeout=function(callback,delay,...rest){
   if(delay===50&&/settleNetwork/.test(new Error().stack??""))settleTimers++;
   return nativeSetTimeout.call(this,callback,delay,...rest);
  };
  try{
   for(let round=0;round<3;round++){
    const observed=await ui.observe({view:"interactive"});
    const fill=await timed(ui,request(observed,item(observed,"Name"),"fill",{text:"n"+round}));
    const noop=await timed(ui,request(observed,item(observed,"Noop"),"click"));
    const mutate=await timed(ui,request(observed,item(observed,"Mutate"),"click"));
    for(const [label,run] of [["fill",fill],["noop",noop],["mutate",mutate]]){
     assert.equal(run.result.status,"OK",label);
     assert.equal(typeof run.facts.waited_ms,"number",label);
    }
    assert.equal(await page.locator("#name").inputValue(),"n"+round);
    assert.equal(mutate.facts.dom_changed,true);
    assert.equal(mutate.facts.loading,false);
    assert.equal(noop.facts.dom_changed,false);
   }
  }finally{globalThis.setTimeout=nativeSetTimeout;}
  assert.equal(settleTimers,0,"an action that already carries the tracker's outcome facts ran the network settle loop again");
 });
});

test("H02 an open event stream does not hold an action for the whole settle budget",{timeout:60000},async()=>{
 await withPage("/stream",async({ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Noop"),"click"));
  assert.equal(run.result.status,"OK");
  assert.ok(run.total<1500,"the action took "+Math.round(run.total)+" ms on a page that only holds an event stream open");
  assert.equal(run.facts.loading,false);
 });
});

test("H02 a request an action starts shortly after it was dispatched is not reported as finished",{timeout:60000},async()=>{
 await withPage("/delayed",async({page,ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const before=await page.locator("#out li").count();
  const run=await timed(ui,request(observed,item(observed,"Late request"),"click"));
  assert.equal(run.result.status,"OK");
  const after=await page.locator("#out li").count();
  // Either the action waited for the request (its effect is visible) or it reports that the page is still loading.
  assert.ok(after>before||run.facts.loading===true,JSON.stringify({before,after,facts:run.facts}));
 });
});

test("H02 a debounced fill that starts a request later is not reported as finished",{timeout:60000},async()=>{
 await withPage("/delayed",async({page,ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const before=await page.locator("#out li").count();
  const run=await timed(ui,request(observed,item(observed,"Search"),"fill",{text:"alerts"}));
  assert.equal(run.result.status,"OK");
  assert.equal(run.result.data.outcome,"VALUE_CONFIRMED");
  const after=await page.locator("#out li").count();
  assert.ok(after>before||run.facts.loading===true,JSON.stringify({before,after,facts:run.facts}));
 });
});

test("H02 after the DOM is replaced every fill and click lands on the new control 20 of 20 times, and a stale reference never acts",{timeout:120000},async()=>{
 await withPage("/replace",async({page,ui})=>{
  const first=await ui.observe({view:"interactive"});
  const save=item(first,"Save changes");
  await page.evaluate(()=>window.rerender());
  const stale=await ui.act_ref(request(first,save,"click"));
  assert.equal(stale.status,"STALE_REFERENCE");
  assert.equal(await page.locator("#log").innerText(),"clicks: 0");
  let passed=0;
  for(let i=1;i<=20;i++){
   await page.evaluate(()=>window.rerender());
   const gen=await page.locator("button[data-gen]").getAttribute("data-gen");
   const observed=await ui.observe({view:"interactive"});
   const fill=await ui.act_ref(request(observed,item(observed,"Email address"),"fill",{text:"u"+i+"@ex.com"}));
   const click=await ui.act_ref(request(observed,item(observed,"Save changes"),"click"));
   const log=await page.locator("#log").innerText();
   if(fill.status==="OK"&&click.status==="OK"&&log==="clicks: "+i+" gen: "+gen+" email: u"+i+"@ex.com")passed++;
  }
  assert.equal(passed,20);
 });
});
