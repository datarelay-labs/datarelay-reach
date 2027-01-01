import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {drawnOnScroll,scrollingInventory} from "./generic_fixture_app.mjs";
import {renderOriginalPng} from "./playwright_capture.mjs";
import {scrolledExtent} from "./table_extent.mjs";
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
fixture("an empty table of a page that is loading is not a whole one",async(ui,page)=>{
 await page.evaluate(()=>{document.body.innerHTML='<table><thead><tr><th>Name</th></tr></thead><tbody></tbody></table>';});
 const {data:settled}=await ui.observe({view:"rows"});
 assert.deepEqual([settled.rows,settled.complete,settled.rows_final],[[],true,undefined]);
 await page.evaluate(()=>{document.body.insertAdjacentHTML("beforeend",'<main aria-busy="true">Working</main>');});
 const {data}=await ui.observe({view:"rows"});
 assert.deepEqual([data.rows,data.rows_final,data.complete,data.incomplete_because],[[],false,false,["still_fetching"]]);
 assert.match(data.next_step,/wait/);
});
// A list that asks its server a while after a filter was pressed, and shows what it had until the answer is there.
const filtered=(before,late)=>`<main><button>7D</button><table><thead><tr><th>Name</th></tr></thead><tbody>${before.map(name=>"<tr><td>"+name+"</td></tr>").join("")}</tbody></table></main>
 <script>document.querySelector("button").onclick=()=>{history.pushState({},"","?range=7d");document.querySelector("main").dataset.range="7d";
  setTimeout(async()=>{const names=await(await fetch("/rows")).json();document.querySelector("tbody").innerHTML=names.map(name=>"<tr><td>"+name+"</td></tr>").join("");},${late});};</script>`;
for(const [before,late,answer] of [[[],500,400],[["Old"],500,400],[[],900,100],[["Old"],0,1500]])
fixture("rows that are read right after a filter was pressed are those of the filter: "+[before.length,late,answer],async(ui,page)=>{
 await page.route("**/rows",async route=>{await new Promise(resolve=>setTimeout(resolve,answer));await route.fulfill({json:["One","Two"]});});
 await page.route("**/filtered",route=>route.fulfill({contentType:"text/html",body:filtered(before,late)}));
 await page.goto(new URL("/filtered",page.url()).href);
 const {data:{items,revision}}=await ui.observe({view:"interactive"});
 const pressed=await ui.act_ref({revision,ref:items.find(item=>item.name==="7D").ref,kind:"click"});
 assert.equal(pressed.status,"OK",JSON.stringify(pressed));
 const {data}=await ui.observe({view:"rows"});
 assert.deepEqual([data.rows.map(row=>row.cells[0]),data.complete,data.rows_final],[["One","Two"],true,undefined]);
});
fixture("rows that are read while what a filter asked for is still on its way are not called final",async(ui,page)=>{
 await page.route("**/rows",()=>{});
 await page.route("**/filtered",route=>route.fulfill({contentType:"text/html",body:filtered(["Old"],500)}));
 await page.goto(new URL("/filtered",page.url()).href);
 const {data:{items,revision}}=await ui.observe({view:"interactive"});
 await ui.act_ref({revision,ref:items.find(item=>item.name==="7D").ref,kind:"click"});
 const {data}=await ui.observe({view:"rows"});
 assert.deepEqual([data.rows.length,data.complete,data.incomplete_because,data.rows_final],[1,false,["still_fetching"],false]);
 await page.unrouteAll();
});
fixture("the whole of a page whose body is a part of its own is what its window shows",async(ui,page)=>{
 await page.evaluate(()=>{document.documentElement.style.cssText="height:100%;overflow:hidden";document.body.style.cssText="margin:0;height:100%;overflow:hidden auto";document.body.innerHTML='<main style="height:2000px">Inside</main>';});
 const answer=await renderOriginalPng(page,{kind:"full_page"},{dpr:1,timeout:10000,stillCurrent:async()=>true});
 assert.deepEqual([answer.status,answer.expected],["OK",{width:500,height:360}]);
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
/** Reads a table to its end and gives the first cell of every row, with the last answer. */
async function wholeTable(body,prepare=null,limit=200){
 const page=await browser.newPage({viewport:{width:500,height:360}});
 try{
  await page.route(origin+"/rows",async route=>{await new Promise(resolve=>setTimeout(resolve,500));await route.fulfill({body:"{}"});});
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  if(prepare)await page.evaluate(prepare);
  const names=[];let answer=await ui.observe({view:"rows",limit});
  for(let calls=0;;calls++){
   assert.ok(calls<20);
   assert.equal(answer.status,"OK",JSON.stringify(answer));
   names.push(...answer.data.rows.map(row=>row.cells[0]));
   if(!answer.data.row_cursor)return {names,data:answer.data};
   answer=await ui.observe({view:"rows",row_cursor:answer.data.row_cursor,limit});
  }
 }finally{await page.close();}
}
// Rows of a real table between two empty ones that keep the place of all others.
const spaced=count=>`<!doctype html><meta charset=utf-8><style>#port{height:200px;overflow:auto}td,th{height:25px;padding:0;border:0}table{border-spacing:0}</style><div id=port><table><thead><tr><th>Name</th><th>Size</th></tr></thead><tbody></tbody></table></div>
<script>const draw=()=>{const first=Math.max(0,Math.floor(port.scrollTop/25)-2),last=Math.min(${count},first+13),gap=n=>'<tr style="height:'+n*25+'px"></tr>';
document.querySelector("tbody").innerHTML=gap(first)+Array.from({length:last-first},(_,i)=>'<tr><td>Event '+(first+i)+'</td><td>1</td></tr>').join("")+gap(${count}-last);};
port.addEventListener("scroll",()=>setTimeout(draw,40));draw();</script>`;
// Rows of different heights in a list that is as tall as all of them.
const uneven=heights=>`<!doctype html><meta charset=utf-8><style>#port{height:200px;width:420px;overflow:auto}#space{position:relative}[role=row]{position:absolute;left:0;right:0;display:flex}[role=gridcell]{width:200px}</style>
<div id=port role=table><div id=space></div></div><script>const heights=${JSON.stringify(heights)},tops=[0];for(const height of heights)tops.push(tops.at(-1)+height);space.style.height=tops.at(-1)+"px";
const draw=()=>{const first=Math.max(0,tops.findIndex(top=>top>port.scrollTop)-3),last=Math.min(heights.length,first+13);
space.innerHTML=heights.slice(first,last).map((height,i)=>'<div role=row style="top:'+tops[first+i]+'px;height:'+height+'px"><div role=gridcell>Event '+(first+i)+'</div><div role=gridcell>1</div></div>').join("");};
port.addEventListener("scroll",()=>setTimeout(draw,40));draw();</script>`;
// The place of the other rows is kept by elements beside the table.
const beside=count=>`<!doctype html><meta charset=utf-8><style>#port{height:200px;overflow:auto;overflow-anchor:none}td,th{height:25px;padding:0;border:0}table{border-spacing:0}</style><div id=port><div id=before></div><table><tbody></tbody></table><div id=after></div><p>That is all.</p></div>
<script>const draw=()=>{const first=Math.max(0,Math.floor(port.scrollTop/25)-2),last=Math.min(${count},first+13);before.style.height=first*25+"px";after.style.height=(${count}-last)*25+"px";
document.querySelector("tbody").innerHTML=Array.from({length:last-first},(_,i)=>'<tr><td>Event '+(first+i)+'</td><td>1</td></tr>').join("");};
port.addEventListener("scroll",()=>setTimeout(draw,40));draw();</script>`;
const padded=count=>`<!doctype html><meta charset=utf-8><style>#port{box-sizing:border-box;height:200px;overflow:auto;overflow-anchor:none}td{height:25px;padding:0;border:0}table{border-spacing:0}</style><div id=port><table><tbody></tbody></table></div>
<script>const draw=()=>{const first=Math.max(0,Math.floor(port.scrollTop/25)-2),last=Math.min(${count},first+13);port.style.paddingTop=first*25+"px";port.style.paddingBottom=(${count}-last)*25+"px";
document.querySelector("tbody").innerHTML=Array.from({length:last-first},(_,i)=>'<tr><td>Event '+(first+i)+'</td><td>1</td></tr>').join("");};
port.addEventListener("scroll",()=>setTimeout(draw,40));draw();</script>`;
const events=count=>Array.from({length:count},(_,n)=>"Event "+n);
for(const [name,body,expected,prepare] of [
 ...[14,15,20].map(count=>["a short one, most of which is drawn: "+count,drawnOnScroll(count,{numbered:false}),events(count)]),
 ["one that is shown a little smaller and draws far ahead, with records that read alike",drawnOnScroll(192,{numbered:false,drawn:100}),Array(192).fill("Event 7"),
  ()=>{document.body.style.transform="scale(0.99)";document.body.style.transformOrigin="0 0";redraw(order=>order.map(()=>7));}],
 ["one that is only shown less tall",drawnOnScroll(192,{numbered:false,drawn:100}),Array(192).fill("Event 7"),
  ()=>{document.body.style.transform="scaleY(0.99)";document.body.style.transformOrigin="0 0";redraw(order=>order.map(()=>7));}],
 ["one whose last row is lower than the others",uneven([...Array(13).fill(50),25]),events(14)],
 ["one whose rows are all of another height",uneven(Array.from({length:80},(_,n)=>20+n*7%45)),events(80)],
 ["one that keeps the place of a single row with an empty one",spaced(14),events(14)],
 ["one with something below it in the same scrolled part",spaced(40).replace("</table>","</table><p>That is all.</p>"),events(40)],
 ["one that keeps the place with the padding of what scrolls",padded(14),events(14)],
 ["one with a heading in what scrolls, which keeps the place with its padding",padded(14).replace("<table>","<h2>Events</h2><table>"),events(14)],
 ["one with several groups of rows, the last of which goes on",spaced(14).replace("<tbody></tbody>","<tbody class=own></tbody>").replace('querySelector("tbody")','querySelector(".own")')
  .replace("</thead>","</thead><tbody><tr><td>Newest</td><td>1</td></tr></tbody>"),["Newest",...events(14)]],
 ["one with an empty element below it that keeps the place",beside(30),events(30)],
 ["one that draws more rows than one look takes",drawnOnScroll(700,{numbered:false,drawn:230}),events(700)],
 ["one that keeps the place of its other rows with empty ones",spaced(60),events(60)],
 ["one that is shown smaller than it is laid out, with records that read alike",drawnOnScroll(60,{numbered:false}),Array(60).fill("Event 7"),
  ()=>{document.body.style.transform="scale(0.875)";document.body.style.transformOrigin="0 0";redraw(order=>order.map(()=>7));}],
 ["one that the page itself scrolls",drawnOnScroll(60,{numbered:false,drawn:20}).replace("height:200px;width:420px;overflow:auto","width:420px").replace("height:100vh;overflow:hidden","")
  .replaceAll("port.scrollTop","scrollY").replace('port.addEventListener("scroll"','addEventListener("scroll"'),events(60)]])
test("an ordinary table is given whole: "+name,async()=>{
 const {names,data}=await wholeTable(body,prepare);
 assert.deepEqual(names,expected);
 assert.deepEqual([data.complete,data.total_rows,data.gaps,data.rows_known_by],[true,expected.length,0,"place"]);
});
for(const [style,after] of [["","<p>That is all.</p>"],["padding:80px 0",""],["padding:80px 0;border-bottom:30px solid","<p>That is all.</p>"]])
test("a table that is there as a whole is not taken for one that is drawn while it is scrolled: "+style,async()=>{
 const rows=events(30).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join("");
 const {names,data}=await wholeTable('<style>#around{height:200px;overflow:auto;'+style+'}</style><div id="around"><table><thead><tr><th>Name</th><th>Size</th></tr></thead><tbody>'+rows+'</tbody></table>'+after+'</div>');
 assert.deepEqual([names.length,data.complete,data.virtualized],[30,true,false]);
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
for(const [count,held] of [[14,""],[60,""],[60,"tfoot td{position:sticky;bottom:0;background:#fff}"]])
test("a line of totals below the rows does not hide that some are not drawn: "+count+(held&&", held in view"),async()=>{
 const {names,data}=await wholeTable(spaced(count).replace("</style>",held+"</style>").replace("</tbody>","</tbody><tfoot><tr><td>Total</td><td>14</td></tr></tfoot>"));
 assert.deepEqual(names.toSorted(),[...events(count),"Total"].toSorted());
 assert.equal(data.complete,true);
});
const totals=(body,foot='<tfoot><tr><td>Total</td><td>14</td></tr></tfoot>')=>body.replace("</tbody></table>","</tbody>"+foot+"</table>");
for(const [name,body,first] of [["a pager",totals(spaced(14)).replace("<script>","<p>1 - 14 of 14</p><script>"),[]],
 ["a number on the table that leaves the totals out",totals(spaced(14)).replace("<table>",'<table aria-rowcount="15">'),[]],
 ["a number on the table that counts the totals",totals(spaced(14)).replace("<table>",'<table aria-rowcount="16">'),[]],
 ["another group of rows before",totals(spaced(14)).replace("<tbody></tbody>","<tbody class=own></tbody>").replace('querySelector("tbody")','querySelector(".own")').replace("</thead>","</thead><tbody><tr><td>Newest</td><td>1</td></tr></tbody>"),["Newest"]]])
test("totals are not taken for the record that is not drawn: "+name,async()=>{
 const {names,data}=await wholeTable(body);
 assert.deepEqual(names.toSorted(),[...first,...events(14),"Total"].toSorted());
 assert.equal(data.complete,true,JSON.stringify(data));
});
test("one page of a pager whose rows are drawn while it is scrolled is read whole, and the answer says that there are others",async()=>{
 const {names,data}=await wholeTable(uneven(Array(50).fill(25)).replace("<script>","<p>1 - 50 of 200</p><button>Next</button><script>"));
 assert.deepEqual(names,events(50));
 assert.deepEqual([data.complete,data.paging,data.stopped],[false,{kind:"pager",shown:[1,50],total:200},undefined]);
 assert.match(data.next_step,/one page of a pager/u);
 // A pager that gives no numbers, and one with a line of totals under its page.
 const bare=await wholeTable(uneven(Array(50).fill(25)).replace("<script>",'<nav class="pagination"><button disabled>Previous</button><button>Next</button></nav><script>'));
 assert.deepEqual([bare.names,bare.data.complete,bare.data.paging],[events(50),false,{kind:"pager"}]);
 assert.match(bare.data.next_step,/one page of a pager/u);
 for(const foot of [undefined,"<tbody><tr><td>Total</td><td>14</td></tr></tbody>"]){
  const more=await wholeTable(totals(spaced(14),foot).replace("<script>","<p>1 - 14 of 15</p><button>Next</button><script>"));
  assert.deepEqual([more.names.toSorted(),more.data.complete],[[...events(14),"Total"].toSorted(),false]);
 }
 // The last page of one without numbers is the end.
 const last=await wholeTable(uneven(Array(50).fill(25)).replace("<script>",'<nav class="pagination"><button>Previous</button><button disabled>Next</button></nav><script>'));
 assert.deepEqual([last.names,last.data.complete],[events(50),true]);
 // A page may tell with the same words what is in view: then the end of the table is the end.
 const view=await wholeTable(uneven(Array(50).fill(25)).replace("<script>","<p id=info>1 - 13 of 50</p><script>").replace("port.addEventListener",'port.addEventListener("scroll",()=>{info.textContent=(Math.floor(port.scrollTop/25)+1)+" - "+Math.min(50,Math.floor(port.scrollTop/25)+13)+" of 50";});port.addEventListener'));
 assert.deepEqual([view.names,view.data.complete,view.data.total_rows],[events(50),true,50]);
});
for(const [words,least] of [["1 - 14 of 14+ Results",14],["Showing 1 - 14 of 14+ entries",14],["1-14 / 1,000+",1000],["1 - 14 of 2K",14],["1 - 14 of 1.5K+",14],["\uCD1D 14+ \uAC74 \uC911 1 - 14",14],["1 - 14 / 14\uAC1C \uC774\uC0C1",14]])
test("a pager that tells no more than at least how many there are is not taken for the whole table: "+words,async()=>{
 for(const next of ["<button>Next</button>",""]){
  const {names,data}=await wholeTable(spaced(14).replace("<script>","<p>"+words+"</p>"+next+"<script>"));
  assert.deepEqual(names.toSorted(),events(14).toSorted());
  assert.deepEqual([data.complete,data.incomplete_because,data.paging.shown,data.paging.total_at_least,"total" in data.paging,"total_rows" in data],[false,["other_pages"],[1,14],least,false,false],JSON.stringify(data));
 }
});
test("a plus that stands beside the words of a pager is not its number",async()=>{
 const {data}=await wholeTable(spaced(14).replace("<script>","<p>1 - 14 of 14 + Add</p><script>"));
 assert.deepEqual([data.complete,data.paging.total],[true,14]);
});
test("the control that leads on is found below the table where the words of its pager stand above it",async()=>{
 const rows=events(14).map(name=>"<tr><td>"+name+"</td></tr>").join(""),table=words=>'<section><div><div class="bar"><span>'+words+'</span><button>Refresh</button></div><div><table><tbody>'+rows+"</tbody></table></div></div>";
 const pager='<div class="mat-paginator"><span>1 - 14 of 50</span><button aria-label="Previous page" disabled>&lt;</button><input value="1"><button aria-label="Next page">&gt;</button></div>';
 const {data}=await wholeTable(table("1 - 14 of 50 Results")+pager+"</section>");
 assert.deepEqual([data.complete,data.paging.shown,data.paging.total],[false,[1,14],50]);
 assert.ok(data.paging.next?.ref,JSON.stringify(data.paging));
 assert.match(data.next_step,/press the control in paging.next/);
 const deep=await wholeTable(table("1 - 14 of 50 Results").replace("<div><table>","<div>".repeat(9)+"<table>").replace("</table></div>","</table>"+"</div>".repeat(9))+"<div><div>"+pager+"</div></div></section>");
 assert.ok(deep.data.paging.next?.ref,JSON.stringify(deep.data.paging));
 // What goes on with something else is not taken for it, and a table that is whole needs none.
 const wizard=await wholeTable(table("1 - 14 of 50 Results")+"<footer><button>Next</button></footer></section>");
 assert.equal(wizard.data.paging.next?.ref,undefined);
 assert.match(wizard.data.next_step,/was not found/);
 const last=await wholeTable(table("37 - 50 of 50 Results")+pager.replace("1 - 14","37 - 50").replace('"Next page"','"Next page" disabled')+"</section>");
 assert.deepEqual([last.data.complete,last.data.incomplete_because],[false,["other_pages"]]);
 assert.match(last.data.next_step,/last page/);
 const whole=await wholeTable(table("1 - 14 of 14 Results")+pager.replace("of 50","of 14")+"</section>");
 assert.deepEqual([whole.data.complete,whole.data.paging.next?.ref],[true,undefined]);
});
test("the pager of a table with much in it is found",async()=>{
 const cell="<td><div><span>Value</span></div></td>",rows=events(100).map(name=>"<tr><td>"+name+"</td>"+cell.repeat(20)+"</tr>").join("");
 for(const pager of ['<nav class="pagination"><button disabled>Previous</button><button>Next</button></nav>','<div><span>1 - 100 of 300</span><button>Next</button></div>']){
  const {names,data}=await wholeTable("<section><div><table><tbody>"+rows+"</tbody></table></div>"+pager+"</section>");
  assert.deepEqual([names,data.complete,data.paging.kind],[events(100),false,"pager"]);
  assert.ok(data.paging.next.ref);
 }
 // The marked one is found below much else, and one beside a table that stands in another.
 const much=await wholeTable("<section>"+"<i></i>".repeat(7000)+"<table><tbody>"+events(5).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join("")+'</tbody></table><nav class="pagination"><button>Next</button></nav></section>');
 assert.deepEqual([much.data.complete,much.data.paging.kind],[false,"pager"]);
});
test("a pager at the foot of the table itself, or in the grid beside its rows, is found",async()=>{
 const rows=events(25).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join("");
 const buttons="<button disabled>Previous</button><button>Next</button>";
 for(const pager of ['<nav class="pagination"><span>1 - 25 of 100</span>'+buttons+"</nav>","<div><p>1 - 25 of 100</p>"+buttons+"</div>",'<nav class="pagination">'+buttons+"</nav>"]){
  const {names,data}=await wholeTable("<table><tbody>"+rows+"</tbody><tfoot><tr><td colspan=2>"+pager+"</td></tr></tfoot></table>");
  assert.deepEqual([names.slice(0,25),data.complete,data.paging.kind],[events(25),false,"pager"],pager);
  const grid=await wholeTable("<div role=grid><div role=rowgroup>"+events(25).map(name=>"<div role=row><span role=gridcell>"+name+"</span><span role=gridcell>1</span></div>").join("")+"</div>"+pager+"</div>");
  assert.deepEqual([grid.names,grid.data.complete,grid.data.paging.kind],[events(25),false,"pager"],pager);
 }
 // What stands in the rows is no pager.
 const plain=await wholeTable('<table><tbody><tr><td>Event 0</td><td><nav class="pagination"><span>1 - 2 of 9</span><button>Next</button></nav></td></tr></tbody></table>');
 assert.deepEqual([plain.data.complete,plain.data.paging.kind],[true,"none"]);
});
test("a table is only called complete when nothing leads on from it, and the answer says what may",async()=>{
 const rows=events(25).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join(""),table='<table><thead><tr><th>Name</th><th>Size</th></tr></thead><tbody>'+rows+"</tbody>",pair="<button disabled>Previous</button><button>Next</button>";
 for(const [body,kind,why] of [
  [table+"<tfoot><tr><td colspan=2>"+pair+"</td></tr></tfoot></table>","pager","other_pages"],
  [table+"</table><div>"+pair+"</div>","pager","other_pages"],
  [table+'</table><div><a href="#">1</a><b class="current">2</b><a href="#">3</a></div>',"unclear","paging_unclear"],
  [table.replace("</tbody>","<tr><td colspan=2><table><tr><td><span>1</span></td><td><a href='#'>2</a></td></tr></table></td></tr></tbody></table>"),"unclear","paging_unclear"],
  [table+"</table><div><span>1</span> <a href='#'>2</a></div>","unclear","paging_unclear"],
  [table+"</table><ul><li><b>1</b></li><li><a href='#'>2</a></li></ul>","unclear","paging_unclear"],
  [table+"</table><button>Load more</button>","more","more_to_load"],
  // The heading of the table's own panel, and a panel that holds nothing else, go with the table.
  ["<section><div><h3>Events</h3><a href='#'>View all</a></div>"+table+"</table></section>","more","more_to_load"],
  ["<div>"+table+"</table></div><section><button>Load more</button></section>","more","more_to_load"],
  ["<div>"+table+"</table></div><nav><button>Load more</button><button>Back to top</button></nav>","more","more_to_load"],
  ["<section><div><h3>Events</h3><ul><li>Open</li><li>Closed</li></ul><a href='#'>View all</a></div><div>"+table+"</table></div></section>","more","more_to_load"],
  [table+'</table><p><a href="#">View all</a></p>',"more","more_to_load"],
  ["<meta charset=utf-8>"+table+"</table><button>더 보기</button>","more","more_to_load"]]){
  const {data}=await wholeTable(body);
  assert.deepEqual([data.complete,data.paging.kind,data.incomplete_because],[false,kind,[why]],body);
  assert.ok(data.next_step);
 }
 for(const body of [table+"</table>",
  // The last page, by its control and by its number.
  table+'</table><div><button>Previous</button><button disabled>Next</button></div>',
  table+'</table><div><a href="#">1</a><a href="#">2</a><b class="current">3</b></div>',
  // A control of another panel or of the menu, and a number that is no page.
  "<main><div>"+table+"</table></div><aside><h3>Notifications</h3><ul><li>New sign-in</li></ul><a href='#'>View all</a></aside></main>",
  "<div><div>"+table+"</table></div><div><h3>Notifications</h3><ul><li>New sign-in <a href='#'>View all</a></li></ul></div></div>",
  "<nav><ul><li><a href='#'>Home</a></li><li><a href='#'>View all</a></li></ul></nav>"+table+"</table>",
  table+"</table><p>Open <a href='#'>3</a> cases</p>",
  // What turns a calendar, goes with another table or stands in a record leads nowhere from here.
  "<div><button>Previous month</button><button>Next month</button></div>"+table+"</table>",
  "<section>"+table+"</table></section><section><h2>Other</h2><table><tbody><tr><td>a</td></tr><tr><td>b</td></tr></tbody></table><div>"+pair+"</div></section>",
  table.replace("Event 3</td><td>1","Event 3</td><td><button>Previous</button><button>Next</button>")+"</table>"]){
  const {names,data}=await wholeTable(body);
  assert.deepEqual([data.complete,data.incomplete_because],[true,undefined],body+JSON.stringify(data.paging));
  assert.deepEqual(names,events(25),body);
 }
});
test("rows that only come at the end of a scrolled table are not missed",async()=>{
 const body=(more,wait)=>`<div id=port style="height:200px;overflow:auto"><table><tbody id=list></tbody></table></div><script>let n=0,busy=false;
const add=count=>{for(let i=0;i<count;i++)list.insertAdjacentHTML("beforeend","<tr><td>Event "+(n++)+"</td><td>1</td></tr>");};add(20);
port.addEventListener("scroll",async()=>{if(busy||n>=${more}||port.scrollTop<port.scrollHeight-port.clientHeight-5)return;busy=true;${wait?'await fetch("/rows");':""}add(20);busy=false;});</script>`;
 for(const wait of [false,true])for(const count of [20,60]){
  const {names,data}=await wholeTable(body(count,wait));
  assert.deepEqual([names,data.complete],[events(count),true],wait+" "+count+" "+JSON.stringify(data));
 }
});
test("the way on that a table names can be pressed, also when it calls itself a link and has no address",async()=>{
 const rows=n=>Array.from({length:10},(_,i)=>`<tr><td>Event ${n+i}</td><td>1</td></tr>`).join("");
 for(const next of ['<button role="link" type="button" aria-label="Next" onclick="go()">›</button>','<a role="link" aria-label="Next" tabindex="0" onclick="go()">›</a>','<span role="link" aria-label="Next" tabindex="0" onclick="go()">›</span>','<button type="button" onclick="go()">Next</button>']){
  const page=await browser.newPage({viewport:{width:500,height:900}});
  try{
   await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:`<meta charset=utf-8><table><thead><tr><th>Name</th><th>Count</th></tr></thead><tbody id=list>${rows(0)}</tbody></table><div id=info>Showing 1 to 10 of 20 entries</div><nav aria-label="pagination"><button role="link" disabled aria-label="Previous">‹</button>${next}</nav><script>function go(){list.innerHTML=${JSON.stringify(rows(10))};info.textContent="Showing 11 to 20 of 20 entries";document.querySelector("nav").lastElementChild.remove();}</script>`}));
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
   await page.goto(origin);
   const first=await ui.observe({view:"rows"}),{revision,paging}=first.data;
   const pressed=await ui.act_ref({revision,ref:paging.next.ref,kind:"click",then_observe:{view:"rows"}});
   assert.equal(pressed.status,"OK",next+JSON.stringify(pressed).slice(0,300));
   assert.deepEqual(pressed.observation.data.rows.map(row=>row.cells[0]),events(20).slice(10),next);
   // The same control, looked up by its name and out of a whole look at the page.
   await page.goto(origin);
   for(const look of [{view:"target",target:{role:next.includes("role")?"link":"button",name:"Next"}},{view:"interactive"}]){
    await page.goto(origin);
    const {data}=await ui.observe(look),item=data.items.find(({name})=>name==="Next");
    const again=await ui.act_ref({revision:data.revision,ref:item.ref,kind:"click",then_observe:{view:"rows"}});
    assert.equal(again.status,"OK",look.view+next+JSON.stringify(again).slice(0,300));
    assert.equal(again.observation.data.rows[0].cells[0],"Event 10",look.view+next);
   }
  }finally{await page.close();}
 }
});
test("the lines of its heading are no missing records of a grid that counts them",async()=>{
 // A line of groups, one of columns and one of filters, all in the number that the grid tells, as ag-grid does.
 const grid=(heads,indexed,count)=>`<div role=grid aria-rowcount=${heads+count} style="width:400px"><div role=rowgroup>${Array.from({length:heads},(_,at)=>`<div role=row class=ag-header-row ${indexed?"aria-rowindex="+(at+1):""} style="height:20px"><div role=columnheader class=ag-header-cell aria-colindex=1>${["Group","Name","Filter"].at(heads===1?1:at)}</div></div>`).join("")}</div>
<div id=port style="height:200px;overflow:auto;position:relative"><div id=canvas style="height:${60*20}px;position:relative"></div></div></div><script>const draw=()=>{const from=Math.max(0,Math.floor(port.scrollTop/20)-2);canvas.innerHTML="";for(let i=from;i<Math.min(${60},from+15);i++)if(i<${60})canvas.insertAdjacentHTML("beforeend","<div role=row aria-rowindex="+(i+1+${heads})+" style='position:absolute;height:20px;top:"+i*20+"px'><div role=gridcell aria-colindex=1>Event "+i+"</div></div>");};draw();port.addEventListener("scroll",draw);</script>`;
 for(const heads of [1,2,3]){
  const {names,data}=await wholeTable(grid(heads,true,60));
  assert.deepEqual([names,data.complete,data.total_rows],[events(60),true,60],heads+JSON.stringify({...data,rows:0}));
 }
 // One that tells of more records than it ever shows is still not whole.
 const {names,data}=await wholeTable(grid(3,true,61));
 assert.deepEqual([names,data.complete,data.incomplete_because],[events(60),false,["fewer_than_told"]]);
});
test("a number that fits says nothing where the end of the table was never reached",()=>{
 const read={paging:{kind:"virtual",total:40},total:40,records:40,lines:40,gaps:0,stopped:"not_advancing"};
 assert.deepEqual(scrolledExtent({...read,ended:false}).incomplete_because,["not_advancing"]);
 assert.deepEqual(scrolledExtent({...read,ended:false,stopped:"row_limit"}).incomplete_because,["row_limit"]);
 // The page goes on asking its server for something else while the table stands at its end.
 assert.equal(scrolledExtent({...read,ended:false,bottom:true}).complete,true);
 assert.equal(scrolledExtent({...read,ended:true,gaps:1,stopped:undefined}).complete,true);
});
const grows=(first,most,act)=>`<div id=port style="height:200px;overflow:auto"><table><tbody id=list></tbody></table></div><script>let n=0,busy=false,timer;
const add=count=>{for(let i=0;i<count;i++)list.insertAdjacentHTML("beforeend","<tr><td>Event "+(n++)+"</td><td>1</td></tr>");};add(${first});
const atEnd=()=>port.scrollTop>=port.scrollHeight-port.clientHeight-5;port.addEventListener("scroll",()=>{${act.replaceAll("MOST",most)}});</script>`;
test("rows that come at the end of a table that is read in parts go on from the last part",async()=>{
 for(const act of ["if(!busy&&n<MOST&&atEnd()){busy=true;add(100);busy=false;}","if(!busy&&n<MOST&&atEnd()){busy=true;fetch('/rows').then(()=>{add(100);busy=false;});}"]){
  const {names,data}=await wholeTable(grows(100,300,act),undefined,50);
  assert.deepEqual([names,data.complete],[events(300),true],JSON.stringify(data));
 }
});
test("rows that a page asks for a moment after its end was reached are not missed",async()=>{
 const act="clearTimeout(timer);timer=setTimeout(()=>{if(!busy&&n<MOST&&atEnd()){busy=true;fetch('/rows').then(()=>{add(20);busy=false;});}},500);";
 const {names,data}=await wholeTable(grows(20,60,act));
 assert.deepEqual([names,data.complete],[events(60),true],JSON.stringify(data));
});
test("a control that brings more and is only drawn at the end of a table keeps it from being called whole",async()=>{
 const body=uneven(Array(50).fill(25)).replace("port.addEventListener",'port.addEventListener("scroll",()=>{if(port.scrollTop>=port.scrollHeight-port.clientHeight-5&&!window.more){window.more=true;port.insertAdjacentHTML("afterend","<button>Load more</button>");}});port.addEventListener');
 const {names,data}=await wholeTable(body);
 assert.deepEqual([names,data.complete,data.incomplete_because],[events(50),false,["more_to_load"]],JSON.stringify(data));
});
test("a line of totals that nothing tells from a record does not make a number fit",async()=>{
 const {names,data}=await wholeTable(totals(spaced(14),"<tbody><tr><td>Total</td><td>14</td></tr></tbody>").replace("<script>","<p>1 - 14 of 14</p><script>"));
 assert.deepEqual(names.toSorted(),[...events(14),"Total"].toSorted(),JSON.stringify(data));
});
test("a whole table with totals is given at once, whether its number counts them or not",async()=>{
 const table=count=>totals('<div style="height:100px;overflow:auto"><table aria-rowcount="'+count+'"><tbody>'+events(8).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join("")+"</tbody></table></div>");
 for(const count of [8,9]){
  const {names,data}=await wholeTable(table(count));
  assert.deepEqual([names,data.complete,data.virtualized],[[...events(8),"Total"],true,false]);
 }
});
for(const cells of ["","<td style=height:auto></td>".repeat(2)])
test("a table that says how many rows it has is not whole when empty rows make up the number: "+(cells||"no cells"),async()=>{
 const {names,data}=await wholeTable(spaced(14).replace("<table>",'<table aria-rowcount="15">').replace('px"></tr>','px">'+cells+'</tr>'));
 assert.deepEqual(names,events(14));
 assert.deepEqual([data.complete,data.total_rows],[true,14]);
});
for(const declared of [false,true])
test("a table with all of its rows on one page of a pager is read to the last of them"+(declared?", also when it tells their number":""),async()=>{
 const {names,data}=await wholeTable(uneven(Array(100).fill(25)).replace("role=table","role=table"+(declared?' aria-rowcount=100':"")).replace("<script>","<p>1 - 100 of 100</p><script>"));
 assert.deepEqual(names,events(100));
 assert.deepEqual([data.complete,data.total_rows],[true,100]);
});
test("a whole table beside other things of the page is given at once",async()=>{
 const rows=events(8).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join(""),table='<table><tbody>'+rows+'</tbody></table>';
 for(const body of ['<div style="display:flex"><section style="flex:1"><h2>Events</h2>'+table+'</section><aside style="height:1500px">Other things</aside></div>',
  '<style>.card{padding:80px 0}</style><main style="height:300px;overflow:auto"><h1>Report</h1><div class="card">'+table+'</div><p style="margin-top:60px">Words</p><p style="height:900px">More words</p></main>',
  '<div style="height:150px;overflow:auto"><div style="position:relative">'+table+'<div style="position:absolute;inset:0"></div></div></div>',
  '<table aria-rowcount="8"><tbody>'+rows+'</tbody></table><div style="height:1500px">Other things</div>',
  '<div style="height:150px;overflow:auto">'+table+'</div><p>1 - 8 of 8</p>']){
  const {names,data}=await wholeTable(body);
  assert.deepEqual([names,data.complete,data.virtualized],[events(8),true,false],body);
 }
});
test("space that an element sets itself around a whole table costs a step and loses nothing",async()=>{
 const table='<table><tbody>'+events(20).map(name=>"<tr><td>"+name+"</td><td>1</td></tr>").join("")+'</tbody></table>';
 for(const body of ['<div style="height:200px;overflow:auto"><div style="padding:80px 0">'+table+'</div></div>','<div style="height:200px;overflow:auto;padding:80px 0">'+table+'</div>']){
  const {names,data}=await wholeTable(body);
  assert.deepEqual([names,data.complete,data.total_rows],[events(20),true,20],body);
 }
});
test("what a page keeps as a secret in a button of a row is no part of what the button is called",async()=>{
 const page=await browser.newPage();
 try{
  await page.route(origin+"/",route=>route.fulfill({contentType:"text/html",body:`<table aria-label="Keys"><thead><tr><th>Name</th><th>Copy</th><th>Show</th><th>More</th></tr></thead><tbody><tr><td>Key</td><td><button>Copy <span data-secret>canary-one</span></button></td>
<td><button aria-label="Show canary-two">Show <b data-secret>canary-two</b></button></td><td><button aria-describedby=note><svg width=9 height=9></svg></button><i id=note data-secret>canary-three</i></td></tr>
<tr><td>Bare</td><td><button aria-label="canary-four" title="canary-four"><span data-secret>canary-four</span></button></td><td aria-label="canary-five"><span data-secret>canary-five</span></td><td title="canary-six"><span data-secret>canary-six</span><button><svg width=16 height=16></svg></button></td></tr>
<tr><td>Beside</td><td><span data-secret>canary-seven</span><button aria-label="Copy canary-seven"><svg width=16 height=16></svg></button></td><td><button title="Copy canary-seven"><svg width=16 height=16></svg></button></td><td><ul><li data-secret>canary-eight</li></ul><button aria-label="Copy canary-eight"><svg width=16 height=16></svg></button></td></tr>
<tr><td>Field</td><td><input readonly data-secret value="canary-nine"><button aria-label="Copy canary-nine"><svg width=16 height=16></svg></button></td><td><input readonly aria-label="API key" value="canary-ten"><button title="Copy canary-ten"><svg width=16 height=16></svg></button></td>
<td><button data-secret>canary-twelve</button><div data-secret><input readonly value="canary-eleven"></div><a href="#" aria-label="canary-eleven"><svg width=16 height=16></svg></a></td></tr>
<tr><td>Long</td><td><input readonly data-secret value="canary-${"x1y2z3".repeat(60)}"><button aria-label="Copy canary-${"x1y2z3".repeat(60)}"><svg width=16 height=16></svg></button></td><td><input readonly data-secret value="canary-more"><button>Copy canary-more</button></td>
<td><input readonly data-secret value="canary-${"a9b8c7".repeat(20)}"><button title="Copy canary-${"a9b8c7".repeat(12)}…"><svg width=16 height=16></svg></button></td></tr>
<tr><td>Words</td><td><input readonly data-secret value="canary-link"><a href="#">Copy canary-link</a></td><td><input readonly data-secret value="canary-plain"><span>It is canary-plain now</span></td><td>1</td></tr>
<tr><td>Short</td><td><input readonly data-secret value="731"><span>CVV 731</span></td><td>Order 17310</td><td>1</td></tr></tbody></table><section id="host"></section><script>document.getElementById("host").attachShadow({mode:"open"}).innerHTML='<table><tbody><tr><td>Shadow</td><td><input readonly data-secret value="canary-shadow"><a href="#">Copy canary-shadow</a></td></tr></tbody></table>';</script><ul><li><input readonly data-secret value="canary-list"> <a href="#">canary-list</a></li></ul>`}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin);
  for(const input of [{view:"rows",controls:true},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Key"}},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Bare"}},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Beside"}},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Field"}},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Long"}},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Words"}},{view:"rows",table_name:"Keys",match:{column:"Name",value:"Short"}},{view:"rows"},{view:"rows",table:1},{view:"content",links:true},{view:"compact"},{view:"interactive"}]){
   const answer=await ui.observe(input);
   assert.equal(answer.status,"OK",JSON.stringify(answer));
   assert.doesNotMatch(JSON.stringify(answer),/canary|CVV 731/u);
   // What only looks like it stays as the page shows it.
   if(input.view==="content")assert.match(answer.data.text,/Order 17310/u);
   if(input.controls)assert.deepEqual(answer.data.rows[0].controls.map(({name})=>name),["Copy","Show",undefined]);
  }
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
