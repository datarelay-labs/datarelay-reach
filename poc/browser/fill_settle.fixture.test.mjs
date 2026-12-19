import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// WP2.3. A fill was confirmed by reading the field once, right after Playwright set it. A page whose framework
// re-renders or normalises the value a moment later (a controlled input, an autosave, a debounced formatter) had
// already been told "VALUE_CONFIRMED" for a value the person would never see. The field is read again after the
// page has had a few frames to react; a value that did not survive is OUTCOME_UNVERIFIED, with what the field holds
// now (its state, never its content). The action is never replayed: a fill that did not settle is reported once.
const origin="https://fixture.invalid";

async function open(t,body){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 t.after(()=>browser.close());
 const page=await browser.newPage({viewport:{width:900,height:600}});
 await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:"<!doctype html><title>t</title><main>"+body+"</main>"}));
 await page.goto(origin+"/compose");
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 return {page,ui};
}
async function fill(ui,name,text){
 const observed=await ui.observe({view:"interactive"});
 assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,200));
 const field=observed.data.items.find(item=>item.name===name);
 assert.ok(field?.ref,"field offered: "+name);
 return ui.act_ref({revision:observed.data.revision,ref:field.ref,kind:"fill",text});
}

test("a value that stays is confirmed (input, textarea and contenteditable)",{timeout:60000},async t=>{
 const {ui}=await open(t,'<input aria-label="Subject"><textarea aria-label="Notes"></textarea><div role="textbox" contenteditable="true" aria-label="Body"></div>');
 for(const [name,text] of [["Subject","Quarterly report"],["Notes","two\nlines"],["Body","Hello"]]){
   const result=await fill(ui,name,text);
   assert.equal(result.status,"OK",name+" "+JSON.stringify(result).slice(0,300));
   assert.equal(result.data.outcome,"VALUE_CONFIRMED",name);
 }
});

test("a value the page rewrites a moment later is not confirmed",{timeout:60000},async t=>{
 const {ui,page}=await open(t,'<input aria-label="Subject" id="s"><script>'+
   'document.getElementById("s").addEventListener("input",event=>{const field=event.target;setTimeout(()=>{field.value=field.value.toUpperCase();},20);});</script>');
 const result=await fill(ui,"Subject","quarterly report");
 assert.equal(result.status,"OUTCOME_UNVERIFIED",JSON.stringify(result).slice(0,400));
 assert.equal(result.data.outcome_facts.value_confirmed,false);
 assert.equal(result.data.outcome_facts.field_state,"changed");
 assert.doesNotMatch(JSON.stringify(result),/QUARTERLY|quarterly report/u,"the answer never carries the field's content");
 assert.equal(await page.inputValue("#s"),"QUARTERLY REPORT","the fill was not replayed");
});

test("a controlled field that empties itself after the fill is reported as emptied",{timeout:60000},async t=>{
 const {ui}=await open(t,'<input aria-label="Subject" id="s"><script>'+
   'document.getElementById("s").addEventListener("input",event=>{const field=event.target;setTimeout(()=>{field.value="";},20);});</script>');
 const result=await fill(ui,"Subject","anything");
 assert.equal(result.status,"OUTCOME_UNVERIFIED",JSON.stringify(result).slice(0,400));
 assert.equal(result.data.outcome_facts.field_state,"emptied");
});

test("a single-page app that changes its own address while the field is filled still has its value confirmed",{timeout:60000},async t=>{
 const {ui,page}=await open(t,'<input aria-label="Subject" id="s"><script>'+
   'document.getElementById("s").addEventListener("input",()=>{history.replaceState(null,"","/compose?draft="+Date.now());document.title="Draft saved "+Date.now();document.body.append(document.createElement("i"));});</script>');
 const result=await fill(ui,"Subject","Quarterly report");
 assert.equal(result.status,"OK",JSON.stringify(result).slice(0,500));
 assert.equal(result.data.outcome,"VALUE_CONFIRMED");
 assert.equal(await page.inputValue("#s"),"Quarterly report");
});

test("the same field after the page navigated to another document is not confirmed",{timeout:60000},async t=>{
 const {ui}=await open(t,'<input aria-label="Subject" id="s"><script>'+
   'document.getElementById("s").addEventListener("input",()=>{setTimeout(()=>{location.href="/other"},10);});</script>');
 const result=await fill(ui,"Subject","Quarterly report");
 assert.notEqual(result.data?.outcome,"VALUE_CONFIRMED",JSON.stringify(result).slice(0,500));
});

test("typed text is confirmed on a page that moves its own address while the person types",{timeout:60000},async t=>{
 const {ui,page}=await open(t,'<input aria-label="Subject" id="s"><script>'+
   'document.getElementById("s").addEventListener("input",()=>{history.replaceState(null,"","/compose?draft="+Date.now());});</script>');
 const observed=await ui.observe({view:"interactive"});
 const field=observed.data.items.find(item=>item.name==="Subject");
 const result=await ui.act_ref({revision:observed.data.revision,ref:field.ref,kind:"type",text:"abc"});
 assert.equal(result.status,"OK",JSON.stringify(result).slice(0,500));
 assert.equal(result.data.outcome,"VALUE_CONFIRMED");
 assert.equal(await page.inputValue("#s"),"abc");
});
