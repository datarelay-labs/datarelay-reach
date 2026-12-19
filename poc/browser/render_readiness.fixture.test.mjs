import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// WP2.2. `render.state` said READY while a table still showed a visible loading spinner: it looked at the
// document, the requests in flight and `aria-busy`, and nothing else the page shows to say "not finished".
// It now also reports a visible progress indicator, a navigation that has not committed and a child frame that
// is still loading. None of this is specific to a site. When none of the signals is present the answer is still
// READY, but it says that this is the absence of signals (`basis`), not proof that the application has drawn
// all of its content.
const origin="https://fixture.invalid";

async function open(t,body,{frame}={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 t.after(()=>browser.close());
 const page=await browser.newPage({viewport:{width:1000,height:700}});
 let release;
 const gate=new Promise(resolve=>{release=resolve;});
 await page.route(origin+"/**",async route=>{
   if(route.request().url().endsWith("/slow-frame")){await gate;return route.fulfill({contentType:"text/html",body:"<p>late</p>"});}
   return route.fulfill({contentType:"text/html",body:"<!doctype html><title>t</title>"+body});
 });
 await page.goto(origin+"/page",{waitUntil:frame?"domcontentloaded":"load"});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 return {page,ui,release};
}
const render=async ui=>{
 const observed=await ui.observe({view:"compact"});
 assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,200));
 return observed.data.render;
};

test("a visible progress indicator makes the observation LOADING",{timeout:60000},async t=>{
 const {ui}=await open(t,'<h1>Alerts</h1><div role="progressbar" aria-label="Loading alerts" style="width:40px;height:40px"></div>');
 const state=await render(ui);
 assert.equal(state.state,"LOADING");
 assert.ok(state.signals.includes("progress_indicator"),JSON.stringify(state));
});

test("a finished, hidden or removed progress indicator does not hold the answer in LOADING",{timeout:60000},async t=>{
 const {ui,page}=await open(t,'<h1>Done</h1><div id="a" role="progressbar" aria-valuenow="100" aria-valuemax="100" style="width:40px;height:40px"></div>'+
   '<div id="b" role="progressbar" style="display:none"></div><div id="c" role="progressbar" style="visibility:hidden;width:20px;height:20px"></div>');
 const state=await render(ui);
 assert.equal(state.state,"READY",JSON.stringify(state));
 await page.evaluate(()=>{const bar=document.createElement("div");bar.setAttribute("role","progressbar");bar.style.cssText="width:30px;height:30px";bar.id="d";document.body.append(bar);});
 assert.equal((await render(ui)).state,"LOADING");
 await page.evaluate(()=>document.getElementById("d").remove());
 assert.equal((await render(ui)).state,"READY");
});

test("a child frame that is still loading makes the observation LOADING",{timeout:60000},async t=>{
 const {ui,release}=await open(t,'<h1>Host</h1><iframe src="/slow-frame" title="inner"></iframe>',{frame:true});
 const early=await render(ui);
 assert.equal(early.state,"LOADING",JSON.stringify(early));
 assert.ok(early.signals.some(signal=>["frame_loading","requests_in_flight"].includes(signal)),JSON.stringify(early));
 release();
 let late;
 for(let i=0;i<40;i++){late=await render(ui);if(late.state==="READY")break;await new Promise(resolve=>setTimeout(resolve,100));}
 assert.equal(late.state,"READY",JSON.stringify(late));
});

test("READY says what it rests on and that it is the absence of signals",{timeout:60000},async t=>{
 const {ui}=await open(t,"<h1>Static</h1><p>text</p>");
 const state=await render(ui);
 assert.equal(state.state,"READY");
 assert.deepEqual(state.basis,["document","requests","navigation","busy_region","progress_indicator","frames"]);
 assert.equal(state.certainty,"no_loading_signal");
 assert.equal(state.signals,undefined);
});
