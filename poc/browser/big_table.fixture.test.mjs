import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";

// UAT 2026-12-28, item 14: a page of four tables and tens of thousands of nodes. A row is asked for by the name of its table and a
// value, cells that cover several columns or rows are read in all of them, and the row found can be pointed at.
const ports=Array.from({length:1200},(_,n)=>n===700?
  '<tr><td>3389</td><td colspan="2">Yes</td><td></td><td></td><td>Microsoft Terminal Server (RDP)</td></tr>':
  `<tr><td>${10000+n}</td><td>Yes</td><td>${n%2?"No":""}</td><td></td><td></td><td>Service <a href="#s${n}">number ${n}</a> <span>x</span></td></tr>`).join("");
const html=`<!doctype html><meta charset=utf-8><title>ports</title><body>
<table><caption>Legend</caption><tr><th>Cell</th><th>Meaning</th></tr><tr><td>Yes</td><td>Described by a standard</td></tr><tr><td>3389</td><td>An example</td></tr></table>
<table><caption>Well-known ports</caption><tr><th>Port</th><th>TCP</th></tr><tr><td>22</td><td>Yes</td></tr></table>
<table><caption>Registered <i>ports</i></caption><tbody><tr><th>Port</th><th>TCP</th><th>UDP</th><th>SCTP</th><th>DCCP</th><th>Description</th></tr>${ports}</tbody></table>
<table id="levels"><caption>Levels</caption><thead><tr><th rowspan="2">Host</th><th colspan="2">Traffic</th></tr><tr><th>In</th><th>Out</th></tr></thead>
<tbody><tr><td rowspan="2">alpha</td><td>1</td><td>2</td></tr><tr><td>3</td><td>4</td></tr><tr><td>beta</td><td>5</td><td style="display:none">9</td></tr></tbody></table>`;

async function withPage(body,source=html){
 const server=createServer((request,response)=>{response.writeHead(200,{"content-type":"text/html; charset=utf-8"});response.end(source);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const artifacts=createSessionArtifacts({origin,verify:async()=>({authenticated:true})});
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),artifacts,captureAllowed:()=>true});
  await page.goto(origin+"/",{waitUntil:"domcontentloaded"});
  await body({page,ui});
 }finally{await browser.close();server.close();}
}

test("a row of a very large table is found by the table's name and a value, read under the right headings and captured",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const found=await ui.observe({view:"rows",table_name:"Registered ports",match:{column:"Port",value:"3389"}});
  assert.equal(found.status,"OK",JSON.stringify(found).slice(0,400));
  assert.equal(found.data.table_index,2);
  assert.equal(found.data.matched,1);
  const [row]=found.data.rows;
  assert.deepEqual(row.cells,["3389","Yes","Yes","","","Microsoft Terminal Server (RDP)"]);
  assert.deepEqual(row.merged,[{columns:["TCP","UDP"]}],"one cell stands for both, and says so");
  assert.equal(row.row_index,700);
  const captured=await ui.capture({kind:"element",revision:found.data.revision,ref:row.ref});
  assert.equal(captured.status,"OK",JSON.stringify(captured).slice(0,300));
  assert.ok(captured.data.width>300&&captured.data.height<80,"the picture is of the row: "+captured.data.width+"x"+captured.data.height);
  assert.equal(await page.evaluate(()=>scrollY),0,"and the page stands where it stood");
  const region=await ui.observe({view:"region",revision:found.data.revision,ref:row.ref});
  assert.equal(region.status,"OK",JSON.stringify(region).slice(0,300));
  assert.match(JSON.stringify(region.data),/Microsoft Terminal Server/u);
  const again=await ui.observe({view:"rows",table_name:"Registered ports",match:{column:"Port",value:"3389"}});
  const scrolled=await ui.act_ref({kind:"scroll",revision:again.data.revision,ref:again.data.rows[0].ref});
  assert.equal(scrolled.status,"OK",JSON.stringify(scrolled).slice(0,300));
  assert.ok(await page.evaluate(()=>scrollY)>1000,"the row was brought into view");
 });
});

test("a blank cell is blank, and nothing after a covering cell moves",{timeout:90000},async()=>{
 await withPage(async({ui})=>{
  const plain=await ui.observe({view:"rows",table:2,limit:2});
  assert.deepEqual(plain.data.rows.map(row=>row.cells.slice(0,3)),[["10000","Yes",""],["10001","Yes","No"]]);
  assert.equal(plain.data.rows[0].merged,undefined);
  const levels=await ui.observe({view:"rows",table_name:"levels"});
  assert.deepEqual(levels.data.columns,["Host","Traffic / In","Traffic / Out"]);
  assert.deepEqual(levels.data.rows.map(row=>row.cells),[["alpha","1","2"],["alpha","3","4"],["beta","5",""]]);
  assert.deepEqual(levels.data.rows[1].merged,[{columns:["Host"],from_row_above:true}]);
 });
});

test("a table or a column that is not there, or a value nobody has, is said and never guessed",{timeout:90000},async()=>{
 await withPage(async({ui})=>{
  const table=await ui.observe({view:"rows",table_name:"Ports",match:{column:"Port",value:"3389"}});
  assert.equal(table.status,"TARGET_NOT_FOUND");
  assert.equal(table.data.reason,"table_not_found");
  assert.deepEqual(table.data.names.map(({name})=>name),["Legend","Well-known ports","Registered ports","Levels"]);
  const column=await ui.observe({view:"rows",table_name:"Registered ports",match:{column:"Protocol",value:"3389"}});
  assert.equal(column.data.reason,"column_not_found");
  assert.deepEqual(column.data.columns,["Port","TCP","UDP","SCTP","DCCP","Description"]);
  const nothing=await ui.observe({view:"rows",table_name:"Registered ports",match:{column:"Port",value:"338"}});
  assert.equal(nothing.status,"OK");
  assert.equal(nothing.data.matched,0);
  assert.deepEqual(nothing.data.rows,[]);
  for(const wrong of [{table_name:"x",table:1},{match:{column:"Port"}},{table_name:"x",row_cursor:"0".repeat(36)}])
   assert.equal((await ui.observe({view:"rows",...wrong})).status,"INVALID_INPUT",JSON.stringify(wrong));
 });
});

test("a cell of a page of thousands is found by its name within the time of one lookup",{timeout:90000},async()=>{
 await withPage(async({ui})=>{
  const started=performance.now();
  const twice=await ui.observe({view:"target",target:{role:"cell",name:"3389"}});
  assert.equal(twice.status,"TARGET_AMBIGUOUS");
  assert.equal(twice.data.reason,"multiple_matches","the legend has one too: "+JSON.stringify(twice).slice(0,300));
  const once=await ui.observe({view:"target",target:{role:"cell",name:"3389",within:{role:"table",name:"Registered ports"}}});
  assert.equal(once.status,"OK",JSON.stringify(once).slice(0,300));
  assert.ok(performance.now()-started<20000);
 });
});

test("a field is known by the words that stand before it",{timeout:60000},async()=>{
 const source=`<!doctype html><meta charset=utf-8><title>filters</title><body>
<div class="f"><div class="t">Time Type</div><div><div><input role="combobox" value="relative"></div><i></i></div></div>
<div class="f"><div class="t">Time Interval</div><div><div><input role="combobox" value="last 24 hours"></div></div></div>
<div><span>RANGE</span><div><label>From:</label><div><input readonly value="2026-12-27 09:00"></div><span>To:</span><div><input readonly value="2026-12-27 12:00"></div></div></div>
<div class="f"><div class="t">Auto Refresh (Min)</div><div><div><input role="combobox" value="None" title="None"></div></div></div>
<div class="f"><div class="t">Assignee</div><div><div><input role="combobox" value="None" title="None"></div></div></div>
<p>${"A paragraph that is no label. ".repeat(5)}</p><div><input role="combobox" value="alone"></div>`;
 await withPage(async({ui})=>{
  for(const [role,name,value] of [["combobox","Time Type","relative"],["combobox","Time Interval","last 24 hours"],["combobox","Auto Refresh (Min)","None"],
    ["textbox","From:","2026-12-27 09:00"],["textbox","To:","2026-12-27 12:00"]]){
   const found=await ui.observe({view:"target",target:{role,name}});
   assert.equal(found.status,"OK",name+": "+JSON.stringify(found).slice(0,300));
   assert.equal(found.data.items[0].value,value);
   assert.equal(found.data.items[0].label_hint,name);
   if(role==="textbox"){
    const typed=await ui.act_ref({kind:"fill",revision:found.data.revision,ref:found.data.items[0].ref,text:"x"});
    assert.equal(typed.status,"ELEMENT_NOT_ACTIONABLE");
    assert.equal(typed.data.read_only,true);
   }
  }
  const all=await ui.observe({view:"interactive"});
  assert.deepEqual(all.data.items.map(item=>item.label_hint),["Time Type","Time Interval","From:","To:","Auto Refresh (Min)","Assignee","Unlabelled combobox"]);
  // The one that is named by its choice in the tooltip is acted on like any other, also beside one of the same choice.
  const refresh=await ui.observe({view:"target",target:{role:"combobox",name:"Auto Refresh (Min)"}});
  const typed=await ui.act_ref({kind:"fill",revision:refresh.data.revision,ref:refresh.data.items[0].ref,text:"5"});
  assert.equal(typed.status,"OK",JSON.stringify(typed));
 },source);
});

test("the published list of port numbers, as it was in the UAT",{skip:!process.env.REACH_PORTS_PAGE,timeout:120000},async()=>{
 await withPage(async({ui})=>{
  const found=await ui.observe({view:"rows",table_name:"Registered ports",match:{column:"Port",value:"3389"}});
  assert.equal(found.status,"OK",JSON.stringify(found).slice(0,400));
  // The row that was asked for, with what the list really says in it.
  assert.equal(found.data.rows.length,2,"3389 over TCP and UDP");
  for(const row of found.data.rows){
   const cells=JSON.stringify(row);
   assert.match(cells,/"3389"/u);
   assert.match(cells,/Remote Desktop Protocol|ms-wbt-server|WBT Server/iu);
  }
  const captured=await ui.capture({kind:"element",revision:found.data.revision,ref:found.data.rows[0].ref});
  assert.equal(captured.status,"OK",JSON.stringify(captured).slice(0,300));
  const started=performance.now(),cell=await ui.observe({view:"target",target:{role:"cell",name:"3389"}});
  assert.equal(cell.status,"OK",JSON.stringify(cell).slice(0,300));
  assert.equal(cell.data.items[0].name,"3389");
  console.log(Math.round(performance.now()-started)+" ms");
 },await readFile(process.env.REACH_PORTS_PAGE??"/dev/null","utf8"));
});
