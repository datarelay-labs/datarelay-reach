import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {scrollingInventory} from "./generic_fixture_app.mjs";
import {renderOriginalPng} from "./playwright_capture.mjs";
let browser;
before(async()=>{browser=await chromium.launch({chromiumSandbox:true});});
after(()=>browser.close());
const origin="https://fixture.invalid";
function fixture(name,run){
 test(name,async()=>{
  const page=await browser.newPage({viewport:{width:500,height:360}});
  try{
   await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:scrollingInventory}));
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
   await page.goto(origin);
   await run(ui,page);
  }finally{await page.close();}
 });
}
const lookup=ui=>ui.observe({view:"target",target:{role:"button",name:"Inspect",within:{role:"row",name:"Item 0"}}});
fixture("wrapper names and row controls",async ui=>{
 const result=await lookup(ui);
 assert.equal(result.status,"OK");
 const rows=await ui.observe({view:"rows",controls:true});
 assert.equal(rows.data.rows[0].controls[0].label_hint,"Inspect");
 assert.equal(rows.data.rows[0].controls[0].expanded,false);
});
fixture("redraw retains one row action",async(ui,page)=>{
 const {data}=await lookup(ui);
 await page.evaluate(()=>{const row=document.querySelector("tbody tr");row.replaceWith(row.cloneNode(true));});
 const result=await ui.act_ref({ref:data.ref??data.items?.[0].ref,revision:data.revision,kind:"click"});
 assert.equal(result.data?.rereferenced,true);
 assert.equal(await page.evaluate(()=>window.hit),"0");
});
fixture("scroll reports actual movement",async ui=>{
 const port=(await ui.observe({view:"overview"})).data.scroll_containers[0];
 assert.ok(port.ref);
 const result=await ui.scroll({ref:port.ref,revision:port.revision,to:"end"});
 assert.ok(result.data.moved&&result.data.at_end);
});
fixture("pager is not virtual",async ui=>{
 const {data}=await ui.observe({view:"rows"});
 assert.equal(data.virtualized,false);
 assert.deepEqual(data.paging.shown,[1,20]);
 assert.ok(data.paging.next.ref);
});
fixture("loading rows are provisional",async(ui,page)=>{
 await page.evaluate(()=>{document.body.innerHTML='<main aria-busy="true">Working</main>';});
 const result=await ui.observe({view:"rows"});
 assert.equal(result.status,"STILL_LOADING");
 assert.equal(result.data.rows_final,false);
});
fixture("invalid fields have a path and example",async ui=>{
 for(const [op,args] of [["scroll",{pixels:1,y:1}],["observe",{view:"rows",limit:201}],["capture",{kind:"tile"}]]){
  const result=await ui[op](args);
  assert.equal(result.status,"INVALID_INPUT");
  assert.ok(result.data?.path&&result.data.example);
 }
});
fixture("read only picker",async(ui,page)=>{
 const {data}=await ui.observe({view:"target",target:{role:"combobox",name:"Start"}});
 const result=await ui.act_ref({revision:data.revision,ref:data.ref??data.items?.[0].ref,kind:"fill",text:"today"});
 assert.equal(result.data?.reason,"read_only");
 assert.equal(await page.locator("input").inputValue(),"");
});
fixture("tile continuation",async(ui,page)=>{
 await page.evaluate(()=>document.body.style.height="5000px");
 const render=from_tile=>renderOriginalPng(page,{kind:"tile",from_tile},{dpr:1,timeout:10000,stillCurrent:async()=>true});
 const first=await render(0);
 assert.equal(first.captures?.length,8);
 assert.equal((await render(first.plan.next)).captures[0].tile.index,8);
});
fixture("read phases",async ui=>{
 assert.ok((await ui.observe({view:"overview"})).data.phase_ms.read>=0);
});
