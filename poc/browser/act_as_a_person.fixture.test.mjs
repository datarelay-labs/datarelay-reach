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
<label>Until <input id="until" readonly value="2026-12-25 16:00"></label>
<div id="panel" tabindex="32767" hidden><label>Late minute <input id="late" type="range" min="0" max="59" value="0" tabindex="90000" style="width:129px"></label></div>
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
// A picker that takes the focus back to its own panel each time a value changes, and closes when that panel loses it.
const until=document.getElementById("until"),panel=document.getElementById("panel"),late=document.getElementById("late");
let pressedPanel=false;
until.onclick=()=>{panel.hidden=false;};
panel.onmousedown=()=>{pressedPanel=true;};
panel.onmouseup=()=>{pressedPanel=false;};
panel.onblur=()=>{if(!pressedPanel){panel.hidden=true;log.push("panel closed");}};
late.onchange=()=>{until.value="2026-12-25 16:"+late.value.padStart(2,"0");log.push("late="+late.value);panel.focus();};
for(const id of ["menu","free"])document.getElementById(id).onclick=()=>log.push(id);
</script>`;

async function withPage(body){
 const server=createServer((_request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(html);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),downloadBrowserOriginal:async()=>assert.fail("nothing to fetch")});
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

test("a slider whose panel takes the focus back when the value changes is confirmed by its value",{timeout:90000},async()=>{
 await withPage(async({page,act,slide,log})=>{
  await act("textbox","Until","click");
  for(const value of [10,37,59,0,23,24]){
   const moved=await slide("Late minute",value);
   assert.equal(moved.status,"OK",value+" "+JSON.stringify(moved));
   assert.equal(moved.data.outcome_facts.value_confirmed,true);
   assert.equal(await page.locator("#until").inputValue(),"2026-12-25 16:"+String(value).padStart(2,"0"));
   assert.equal(await page.locator("#panel").isVisible(),true,"the panel is still open after "+value);
  }
  assert.ok(!(await log()).includes("panel closed"),JSON.stringify(await log()));
 });
});

test("a slider that the page sets to another value is not confirmed",{timeout:60000},async()=>{
 await withPage(async({page,act,slide})=>{
  await act("textbox","Until","click");
  await page.evaluate(()=>{const late=document.getElementById("late");late.addEventListener("change",()=>{late.value="5";});});
  const moved=await slide("Late minute",40);
  assert.equal(moved.status,"OUTCOME_UNVERIFIED",JSON.stringify(moved));
  assert.equal(moved.data.outcome_facts.value_confirmed,false);
 });
});

test("a step of a batch that pressed nothing says so, and what follows is not run",{timeout:60000},async()=>{
 await withPage(async({page,ui,log})=>{
  await page.evaluate(()=>{document.getElementById("cover").hidden=false;});
  const done=await serveUnder(new AbortController().signal,()=>ui.batch({steps:[
   {op:"observe",args:{view:"interactive"}},
   {op:"act_target",args:{target:{role:"button",name:"Cases"},kind:"click"}},
   {op:"act_target",args:{target:{role:"button",name:"Free"},kind:"click"}}]}));
  const step=done.data.results[1];
  assert.equal(step.status,"ELEMENT_NOT_ACTIONABLE",JSON.stringify(done));
  assert.equal(step.data.effect,"none");
  assert.equal(step.dispatched,false);
  assert.match(done.data.recovery,/refused before it was dispatched/u);
  assert.equal(done.data.not_executed,1);
  assert.deepEqual(await log(),[]);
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
  assert.match(chosen.data.hint,/open it, then click the option/);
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

test("a download asked of a button says why it is refused and what to do instead",{timeout:60000},async()=>{
 await withPage(async({act,log})=>{
  const refused=await act("button","Free","download");
  assert.equal(refused.status,"FILE_TRANSFER_UNAVAILABLE",JSON.stringify(refused));
  assert.equal(refused.data.reason,"not_an_image_or_file_link");
  assert.equal(refused.data.effect,"none");
  assert.match(refused.data.hint,/click/u);
  assert.deepEqual(await log(),[]);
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

test("the list a search field owns is seen and chosen from, wherever it stands in the page",{timeout:60000},async()=>{
 await withPage(async({page,ui,act})=>{
  // What a common component library draws: the panel is at the end of the page and the search field in it names the list as its own.
  await page.evaluate(()=>{
   document.body.insertAdjacentHTML("beforeend",`<div style="position:absolute;left:300px;top:300px"><input id="find" type="text" role="searchbox" placeholder="Search Tenants" aria-owns="tenants" aria-activedescendant="t0">
    <div><ul id="tenants" role="listbox" aria-label="Tenants"><li id="t0" role="option" aria-selected="true">All Tenants</li><li id="t1" role="option" aria-selected="false">Rick Test</li></ul></div></div>`);
   document.getElementById("t1").onclick=()=>log.push("chosen");
  });
  for(const view of ["compact","interactive"]){
   const seen=(await ui.observe({view})).data.items;
   assert.deepEqual(seen.filter(item=>item.role==="option").map(item=>item.name),["All Tenants","Rick Test"],view+" "+JSON.stringify(seen).slice(-600));
   assert.equal(seen.filter(item=>item.role==="searchbox").length,1);
  }
  const chosen=await act("option","Rick Test","click");
  assert.equal(chosen.status,"OK",JSON.stringify(chosen));
  assert.equal((await page.evaluate(()=>window.log)).at(-1),"chosen");
 });
});

test("a click that is refused leaves the page where it was",{timeout:60000},async()=>{
 await withPage(async({page,act,log})=>{
  // An application shell that cannot be scrolled by hand, and in it a part that can.
  await page.evaluate(()=>{
   const cover=document.getElementById("cover");cover.hidden=false;cover.style.cssText="position:fixed;inset:0;background:#0008";
   document.body.style.cssText="margin:0;height:100vh;overflow:hidden;position:relative";
   document.body.insertAdjacentHTML("beforeend",`<div style="position:absolute;top:900px;left:0;width:10px;height:900px"></div>`);
  });
  const places=()=>page.evaluate(()=>[document.scrollingElement.scrollTop,document.body.scrollTop,document.getElementById("menu").getBoundingClientRect().top]);
  const before=await places();
  const covered=await act("button","Cases","click");
  assert.equal(covered.status,"ELEMENT_NOT_ACTIONABLE",JSON.stringify(covered));
  assert.equal(covered.data.effect,"none");
  assert.deepEqual(await places(),before);
  assert.deepEqual(await log(),[]);
 });
});
