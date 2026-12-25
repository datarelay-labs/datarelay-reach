import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {serveUnder} from "./call_signal.mjs";

// What a person does with a mouse has to work the same way here, and an action that sent nothing has to say so and why. Each
// page below repeats one thing met on a live product: a date picker that closes unless the mouse was pressed in it, a field that
// opens it on a click, a panel that covers the menu, a text combobox, and a page that is too slow to be read in time.
const html=`<!doctype html><meta charset=utf-8><title>person</title><body style="margin:0">
<label>From <input id="from" readonly value="2026-12-25 00:00"></label>
<div id="picker" hidden><label>Minute <input id="minute" type="range" min="0" max="59" value="0" tabindex="9"></label>
<label>Hour <input id="hour" type="range" min="0" max="23" value="16" tabindex="9"></label></div>
<label>Plain range <input id="plain" type="range" min="0" max="100" value="5"></label>
<label>Unseen range <span style="position:relative"><input id="unseen" type="range" min="0" max="10" value="5"><i style="position:absolute;inset:-4px;background:#ccc8"></i></span></label>
<label>Period <input id="period" role="combobox" aria-expanded="false" value="last 12 hours"></label>
<button id="menu" type="button" style="position:absolute;left:20px;top:300px">Cases</button>
<button id="free" type="button" style="position:absolute;left:20px;top:360px">Free</button>
<div id="cover" hidden style="position:fixed;left:0;top:280px;width:200px;height:60px;background:#0008"></div>
<script>
window.log=[];
const from=document.getElementById("from"),picker=document.getElementById("picker");
let pressedInside=false;
from.onclick=()=>{picker.hidden=false;log.push("open");};
picker.onmousedown=()=>{pressedInside=true;};
picker.addEventListener("focusin",()=>{if(!pressedInside){picker.hidden=true;log.push("closed");}});
for(const id of ["minute","hour","plain","unseen"]){
 const field=document.getElementById(id);
 field.onchange=()=>log.push(id+"="+field.value);
}
for(const id of ["menu","free"])document.getElementById(id).onclick=()=>log.push(id);
</script>`;

async function withPage(body){
 const server=createServer((_request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(html);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin+"/");
  const call=run=>serveUnder(new AbortController().signal,run);
  const act=async(role,name,kind,more={})=>{
   const found=await ui.observe({view:"target",target:{role,name}});
   assert.equal(found.status,"OK",JSON.stringify(found).slice(0,300));
   return call(()=>ui.act_ref({revision:found.data.revision,ref:found.data.items[0].ref,kind,...more}));
  };
  const slide=async(name,value)=>{
   const seen=await ui.observe({view:"interactive"});
   const item=seen.data.items.find(entry=>entry.role==="slider"&&entry.name===name);
   assert.ok(item,JSON.stringify(seen).slice(0,400));
   return call(()=>ui.act_ref({revision:seen.data.revision,ref:item.ref,kind:"slide",value}));
  };
  await body({page,ui,act,slide,log:()=>page.evaluate(()=>window.log)});
 }finally{await browser.close();server.close();}
}

test("a field that opens something on a click can be clicked, read-only or not",{timeout:60000},async()=>{
 await withPage(async({page,act,log})=>{
  const opened=await act("textbox","From","click");
  assert.equal(opened.status,"OK",JSON.stringify(opened));
  assert.deepEqual(await log(),["open"]);
  assert.equal(await page.locator("#picker").isVisible(),true);
 });
});

test("a slider in a panel that only stays open for the mouse is set to the exact value",{timeout:60000},async()=>{
 await withPage(async({page,act,slide,log})=>{
  await act("textbox","From","click");
  for(const [name,value] of [["Minute",37],["Hour",3],["Minute",0],["Minute",59]]){
   const moved=await slide(name,value);
   assert.equal(moved.status,"OK",name+" "+JSON.stringify(moved));
   assert.equal(moved.data.outcome_facts.value_confirmed,true);
   assert.equal(await page.locator("#"+name.toLowerCase()).inputValue(),String(value));
   assert.equal(await page.locator("#picker").isVisible(),true,"the panel is still open after "+name);
  }
  assert.ok(!(await log()).includes("closed"),JSON.stringify(await log()));
 });
});

test("a slider outside such a panel, and one the mouse cannot reach, are still set",{timeout:60000},async()=>{
 await withPage(async({page,slide})=>{
  assert.equal((await slide("Plain range",64)).status,"OK");
  assert.equal(await page.locator("#plain").inputValue(),"64");
  assert.equal((await slide("Plain range",64)).status,"OK","the value it already has");
  const unseen=await slide("Unseen range",9);
  assert.equal(unseen.status,"OK",JSON.stringify(unseen));
  assert.equal(await page.locator("#unseen").inputValue(),"9");
 });
});

test("a click on a control that something covers sends nothing and says that it is covered",{timeout:60000},async()=>{
 await withPage(async({page,act,log})=>{
  await page.evaluate(()=>{document.getElementById("cover").hidden=false;});
  for(const kind of ["click","dblclick","contextclick","hover"]){
   const covered=await act("button","Cases",kind);
   assert.equal(covered.status,"ELEMENT_NOT_ACTIONABLE",kind+" "+JSON.stringify(covered));
   assert.equal(covered.data.reason,"covered_or_off_screen");
   assert.equal(covered.data.effect,"none");
  }
  assert.deepEqual(await log(),[]);
  assert.equal((await act("button","Free","click")).status,"OK");
  await page.evaluate(()=>{document.getElementById("cover").hidden=true;});
  assert.equal((await act("button","Cases","click")).status,"OK");
  assert.deepEqual(await log(),["free","menu"]);
 });
});

test("a click that was sent before the call ran out of time is never called unsent",{timeout:60000},async()=>{
 await withPage(async({page,act,log})=>{
  // The page takes the press and then holds its thread past the time the action has.
  await page.evaluate(()=>{
   document.getElementById("free").addEventListener("click",()=>{const end=Date.now()+9000;while(Date.now()<end);});
  });
  const held=await act("button","Free","click");
  assert.notEqual(held.status,"ELEMENT_NOT_ACTIONABLE",JSON.stringify(held));
  assert.notEqual(held.data?.effect,"none",JSON.stringify(held));
  assert.deepEqual(await log(),["free"]);
 });
});

test("choosing by label on a combobox that is not a select sends nothing and says what it is",{timeout:60000},async()=>{
 await withPage(async({page,act})=>{
  const chosen=await act("combobox","Period","choose",{text:"last 24 hours"});
  assert.equal(chosen.status,"ELEMENT_NOT_ACTIONABLE",JSON.stringify(chosen));
  assert.equal(chosen.data.reason,"not_a_select");
  assert.equal(chosen.data.effect,"none");
  assert.equal(await page.locator("#period").inputValue(),"last 12 hours");
 });
});

test("an action a control does not take is refused with the reason",{timeout:60000},async()=>{
 await withPage(async({act})=>{
  const refused=await act("button","Free","fill",{text:"x"});
  assert.equal(refused.status,"INVALID_INPUT");
  assert.equal(refused.data.reason,"action_not_for_role");
  assert.equal(refused.data.effect,"none");
 });
});

test("a control that could not be read in time is undecided, not absent",{timeout:60000},async()=>{
 await withPage(async({page,ui})=>{
  // The page's thread is held longer than one read may take, but only once.
  await page.evaluate(()=>{
   const button=document.getElementById("free");
   let slow=true;
   Object.defineProperty(button,"localName",{get(){
    if(slow){slow=false;const end=Date.now()+3000;while(Date.now()<end);}
    return "button";
   }});
  });
  const first=await ui.observe({view:"target",target:{role:"button",name:"Free"}});
  assert.equal(first.status,"TARGET_AMBIGUOUS",JSON.stringify(first));
  assert.equal(first.data.reason,"lookup_deadline");
  const second=await ui.observe({view:"target",target:{role:"button",name:"Free"}});
  assert.equal(second.status,"OK",JSON.stringify(second));
  const absent=await ui.observe({view:"target",target:{role:"button",name:"Not here"}});
  assert.equal(absent.status,"TARGET_NOT_FOUND");
 });
});
