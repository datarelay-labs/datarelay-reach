import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {extractRows} from "./page_extract.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Product-neutral extraction fixtures from the 2026-12-12 real E2E findings: a table header must never come back as a data
// row, a cell that only carries an accessible name must report it (and never a guessed meaning), and a read of a page
// that is still loading must say so instead of looking like a finished, empty page.
const origin="https://fixture.invalid";

async function withChromium(body){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{await body(browser);}finally{await browser.close();}
}
const rowsOf=async(page,html)=>{await page.setContent(html);return extractRows(page,{table:0,cursor:0,limit:50});};

test("a header declared in thead with td cells is the header, not a data row",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage();
  const result=await rowsOf(page,`<table><thead><tr><td>Name</td><td>Status</td></tr></thead><tbody><tr><td>sensor-1</td><td>up</td></tr><tr><td>sensor-2</td><td>down</td></tr></tbody></table>`);
  assert.deepEqual(result.columns,["Name","Status"]);
  assert.deepEqual(result.rows.map(row=>row.cells),[["sensor-1","up"],["sensor-2","down"]]);
  assert.equal(result.total_rows,2);
 });
});

test("a table that declares no header keeps its first row as data, and a row header is never a column header",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage();
  const plain=await rowsOf(page,`<table><tr><td>a</td><td>b</td></tr><tr><td>c</td><td>d</td></tr></table>`);
  assert.deepEqual(plain.columns,[]);
  assert.deepEqual(plain.rows.map(row=>row.cells),[["a","b"],["c","d"]]);
  const rowHeaders=await rowsOf(page,`<table><tr><th scope="row">cpu</th><td>12%</td></tr><tr><th scope="row">memory</th><td>40%</td></tr></table>`);
  assert.deepEqual(rowHeaders.columns,[]);
  assert.deepEqual(rowHeaders.rows.map(row=>row.cells),[["cpu","12%"],["memory","40%"]]);
  const grid=await rowsOf(page,`<div role="grid"><div role="row"><div role="columnheader">Host</div><div role="columnheader">State</div></div><div role="row"><div role="gridcell">h1</div><div role="gridcell">ok</div></div></div>`);
  assert.deepEqual(grid.columns,["Host","State"]);
  assert.deepEqual(grid.rows.map(row=>row.cells),[["h1","ok"]]);
 });
});

test("icon-only cells report their accessible name, and an unlabeled icon stays empty",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage();
  const result=await rowsOf(page,`<table><thead><tr><th>Name</th><th><span title="Connection state"></span></th></tr></thead><tbody>
   <tr><td>a</td><td><span class="icon-ok" title="Connected"></span></td></tr>
   <tr><td>b</td><td><svg width="8" height="8"><title>Disconnected</title><circle r="3" cx="4" cy="4"/></svg></td></tr>
   <tr><td>c</td><td><img alt="Degraded" src="data:image/gif;base64,R0lGODlhAQABAAAAACw="></td></tr>
   <tr><td>d</td><td><i aria-label="Unknown state"></i></td></tr>
   <tr><td>e</td><td><span class="icon-red"></span></td></tr>
   <tr><td>f</td><td>text wins<span title="ignored"></span></td></tr></tbody></table>`);
  assert.deepEqual(result.columns,["Name","Connection state"]);
  assert.deepEqual(result.rows.map(row=>row.cells[1]),["Connected","Disconnected","Degraded","Unknown state","","text wins"]);
 });
});

test("a read of a page that is still loading says LOADING; a finished empty page is READY and empty",{timeout:60000},async()=>{
 await withChromium(async browser=>{
  const context=await browser.newContext({serviceWorkers:"block"});
  let release;const gate=new Promise(resolve=>{release=resolve;});
  await context.route(origin+"/**",async route=>{
   const url=new URL(route.request().url());
   if(url.pathname==="/data.json"){await gate;return route.fulfill({contentType:"application/json",body:JSON.stringify({text:"Loaded resources"})});}
   if(url.pathname==="/empty")return route.fulfill({contentType:"text/html",body:"<main></main>"});
   return route.fulfill({contentType:"text/html",body:`<main id="app"></main><script>fetch("/data.json").then(r=>r.json()).then(d=>{document.getElementById("app").textContent=d.text;});</script>`});
  });
  const page=await context.newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin+"/home",{waitUntil:"domcontentloaded"});
  const early=await ui.observe({view:"content"});
  assert.equal(early.status,"OK",JSON.stringify(early));
  assert.equal(early.data.total_chars,0);
  assert.equal(early.data.complete,true,"pagination is complete: there is nothing more to page");
  assert.equal(early.data.render.state,"LOADING","the page has not finished loading");
  assert.ok(early.data.render.signals.includes("requests_in_flight"),JSON.stringify(early.data.render));
  release();
  let late;
  for(let i=0;i<40;i++){
   await new Promise(resolve=>setTimeout(resolve,100));
   late=await ui.observe({view:"content"});
   if(late.data.render.state==="READY"&&late.data.total_chars>0)break;
  }
  assert.equal(late.data.render.state,"READY");
  assert.match(late.data.text,/Loaded resources/u);
  await page.goto(origin+"/empty",{waitUntil:"load"});
  const empty=await ui.observe({view:"content"});
  assert.deepEqual([empty.status,empty.data.total_chars,empty.data.complete,empty.data.render.state],["OK",0,true,"READY"],"a valid empty page is READY, not an error");
  await context.close();
 });
});
