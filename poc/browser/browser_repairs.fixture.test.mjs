import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {drawnOnScroll,scrollingInventory} from "./generic_fixture_app.mjs";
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
 const result=await ui.scroll({ref:port.ref,revision:port.revision,edge:"end"});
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
fixture("read only picker",async(ui,page)=>{
 const {data}=await ui.observe({view:"target",target:{role:"combobox",name:"Start"}});
 const result=await ui.act_ref({revision:data.revision,ref:data.ref??data.items?.[0].ref,kind:"fill",text:"today"});
 assert.equal(result.data?.read_only,true,JSON.stringify(result));
 assert.equal(await page.locator("input").inputValue(),"");
});
fixture("tile continuation",async(ui,page)=>{
 await page.evaluate(()=>document.body.style.height="5000px");
 const render=from_tile=>renderOriginalPng(page,{kind:"full_page",...(from_tile?{from_tile}:{})},{dpr:1,timeout:10000,stillCurrent:async()=>true});
 const first=await render(0);
 assert.equal(first.captures?.length,8);
 assert.deepEqual([first.plan.next,first.plan.complete],[8,false]);
 const seen=[...first.captures];
 for(let at=first.plan.next;at!==null;){const part=await render(at);assert.equal(part.captures[0].tile.index,at);seen.push(...part.captures);at=part.plan.next;}
 assert.equal(seen.length,first.plan.total_tiles);
 // Without a gap from the first pixel to the last.
 assert.equal(seen[0].tile.y,0);
 assert.equal(seen.at(-1).tile.y+seen.at(-1).tile.height,first.plan.css_height);
 seen.slice(1).forEach(({tile},i)=>assert.ok(tile.y<=seen[i].tile.y+seen[i].tile.height));
 assert.equal((await render(first.plan.total_tiles)).status,"INVALID_INPUT");
});
fixture("a busy page says where the time went",async(ui,page)=>{
 await page.evaluate(()=>setTimeout(()=>{const end=performance.now()+700;while(performance.now()<end);},0));
 assert.ok((await ui.observe({view:"overview"})).data.phase_ms.read>=100);
});

for(const numbered of [true,false])
test("a table that draws its rows while it is scrolled is read to its end, once each, and put back: "+(numbered?"numbered":"without numbers"),async()=>{
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:drawnOnScroll(127,{numbered})}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  await page.evaluate(()=>port.scrollTo(0,300));
  await page.waitForTimeout(150);
  const names=[];
  let answer=await ui.observe({view:"rows",limit:50}),calls=1;
  assert.equal(answer.status,"OK",JSON.stringify(answer));
  assert.deepEqual([answer.data.paging.kind,answer.data.virtualized,answer.data.complete],["virtual",true,false]);
  for(;;){
   names.push(...answer.data.rows.map(row=>row.cells[0]));
   if(!answer.data.row_cursor)break;
   assert.ok(++calls<20);
   answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor,limit:50});
   assert.equal(answer.status,"OK",JSON.stringify(answer));
  }
  assert.deepEqual([answer.data.collected,answer.data.gaps,answer.data.complete],[127,0,true]);
  assert.equal(new Set(names).size,127);
  assert.equal(names.length,127);
  await page.waitForFunction(()=>port.scrollTop===300);
  // Another order is another table: the reading that was begun does not go on as if nothing had happened.
  await page.evaluate(()=>port.scrollTo(0,0));
  await page.waitForTimeout(150);
  answer=await ui.observe({view:"rows"});
  await page.evaluate(()=>document.querySelector("[role=columnheader]").setAttribute("aria-sort","descending"));
  answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor});
  assert.deepEqual([answer.status,answer.data.reason],["STALE_REFERENCE","table_changed"]);
  answer=await ui.observe({view:"rows"});
  await page.evaluate(()=>document.querySelector("[role=columnheader]").textContent="Other");
  answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor});
  assert.deepEqual([answer.status,answer.data.reason],["STALE_REFERENCE","table_changed"]);
 }finally{await page.close();}
});
test("records that read alike are all given, and the table is still complete",async()=>{
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:drawnOnScroll(60,{numbered:false})}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  await page.evaluate(()=>redraw(order=>order.map((n,at)=>[12,30,31,55].includes(at)?7:n)));
  const names=[];let answer=await ui.observe({view:"rows",limit:200});
  for(let calls=0;;calls++){
   assert.ok(calls<10);
   assert.equal(answer.status,"OK",JSON.stringify(answer));
   names.push(...answer.data.rows.map(row=>row.cells[0]));
   if(!answer.data.row_cursor)break;
   answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor,limit:200});
  }
  assert.deepEqual(names,Array.from({length:60},(_,at)=>"Event "+([12,30,31,55].includes(at)?7:at)));
  assert.deepEqual([answer.data.complete,answer.data.total_rows,answer.data.gaps],[true,60,0]);
 }finally{await page.close();}
});
for(const [limit,within] of [[5,"beside"],[200,"beside"],[200,"in the same scrolled part"]])
test("a table that another one has taken the place of is not read on in it: "+limit+", "+within,async()=>{
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:drawnOnScroll(60)}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  // With rows that are drawn and not given yet, and after all of these were given.
  let first=await ui.observe({view:"rows",limit});
  if(limit===5)first=await ui.observe({view:"rows",row_cursor:first.data.row_cursor,limit});
  assert.equal(first.status,"OK",JSON.stringify(first));
  if(within==="beside")await page.evaluate(()=>{const other=document.querySelector("[role=grid]").cloneNode(true);other.querySelector("#port").style.height="100px";document.body.prepend(other);});
  // The records of the other one stand in the very part that is scrolled.
  else await page.evaluate(()=>{const own=document.querySelector("[role=grid]"),other=own.cloneNode(false);own.replaceWith(other);other.append(...own.childNodes);});
  const next=await ui.observe({view:"rows",row_cursor:first.data.row_cursor,limit:50});
  assert.deepEqual([next.status,next.data.reason],["STALE_REFERENCE",limit===5?"observation_changed":"table_replaced"],JSON.stringify(next));
 }finally{await page.close();}
});
// The bottom of a table is its end only when the page no longer says that it is fetching.
for(const [comes,numbered] of [[true,false],[false,false],[false,true]])
test("a table that is still fetching at its bottom is not complete: "+(comes?"the rest comes":"the rest does not come")+(numbered?", though its number is reached":""),async()=>{
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:drawnOnScroll(40,{numbered})}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  await page.evaluate(comes=>{let asked=false;port.addEventListener("scroll",()=>{
   if(asked||port.scrollTop<port.scrollHeight-port.clientHeight-1)return;
   asked=true;port.setAttribute("aria-busy","true");
   if(comes)setTimeout(()=>{space.style.height=60*25+"px";redraw(order=>[...order,...Array.from({length:20},(_,i)=>40+i)]);port.removeAttribute("aria-busy");},2000);
  });},comes);
  const names=[];let answer=await ui.observe({view:"rows",limit:200});
  for(let calls=0;;calls++){
   assert.ok(calls<10);
   assert.equal(answer.status,"OK",JSON.stringify(answer));
   names.push(...answer.data.rows.map(row=>row.cells[0]));
   if(!answer.data.row_cursor)break;
   answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor,limit:200});
  }
  assert.equal(new Set(names).size,comes?60:40);
  assert.deepEqual([answer.data.complete,answer.data.stopped],comes?[true,undefined]:[false,"not_advancing"]);
 }finally{await page.close();}
});
test("a container is taken whole by its tiles, and the page says that it scrolls inside",async()=>{
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.setContent('<style>body{margin:0;height:100vh;overflow:hidden}#in{height:340px;width:480px;overflow:auto}</style><div id="in"><div style="height:1500px;background:linear-gradient(red,blue)"></div></div>');
  const render=input=>renderOriginalPng(page,input,{dpr:1,timeout:10000,stillCurrent:async()=>true,element:input.kind==="element"?page.locator("#in"):undefined});
  const whole=await render({kind:"element",revision:"r",ref:"e",whole:true});
  assert.equal(whole.status,"OK",JSON.stringify(whole.data));
  assert.deepEqual([whole.plan.css_height,whole.plan.complete,whole.plan.next],[1500,true,null]);
  assert.equal(whole.captures.at(-1).tile.y+whole.captures.at(-1).tile.height,1500);
  assert.equal(await page.locator("#in").evaluate(node=>node.scrollTop),0);
  // One that has become small meanwhile has no second part, and does not give its whole picture for one.
  await page.locator("#in").evaluate(node=>{node.style.height="100px";});
  const gone=await render({kind:"element",revision:"r",ref:"e",from_tile:1});
  assert.deepEqual([gone.status,gone.data?.reason],["INVALID_INPUT","beyond_the_last_tile"]);
 }finally{await page.close();}
});

// A page that brings nothing for a while has not shown its end. Only the end of the way is one.
for(const goesOn of [true,false])
test("a table that stands still before its end is never called complete: "+(goesOn?"it goes on later":"it stays"),async()=>{
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:drawnOnScroll(127,{numbered:false})}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  await page.evaluate(()=>{window.held=true;port.addEventListener("scroll",()=>{if(window.held&&port.scrollTop>500)port.scrollTop=500;});});
  let answer=await ui.observe({view:"rows",limit:200}),calls=0;
  while(answer.data.row_cursor&&answer.data.stopped!=="waiting_for_rows"){
   assert.ok(++calls<10);
   answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor,limit:200});
   assert.equal(answer.status,"OK",JSON.stringify(answer));
  }
  assert.deepEqual([answer.data.stopped,answer.data.complete,answer.data.truncated],["waiting_for_rows",false,true]);
  assert.ok(answer.data.at_least<127);
  if(goesOn)await page.evaluate(()=>{window.held=false;});
  for(calls=0;answer.data.row_cursor;){
   assert.ok(++calls<20);
   answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor,limit:200});
   assert.equal(answer.status,"OK",JSON.stringify(answer));
  }
  if(goesOn)assert.deepEqual([answer.data.collected,answer.data.complete,answer.data.stopped],[127,true,undefined]);
  else assert.deepEqual([answer.data.complete,answer.data.truncated,answer.data.stopped,answer.data.total_rows],[false,true,"not_advancing",undefined]);
  // What was scrolled is back where it was when the answer is there, not some time later.
  assert.equal(await page.evaluate(()=>port.scrollTop),0);
 }finally{await page.close();}
});
