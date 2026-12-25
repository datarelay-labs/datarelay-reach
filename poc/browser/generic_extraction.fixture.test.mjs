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

test("C17 case-style extraction keeps labelled statuses and filters action and blank rows",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage();
  const result=await rowsOf(page,`<style>.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}</style>
   <span id="description" class="sr-only">Needs review</span>
   <table><tr><th>Alert</th><th>Status</th><th>Actions</th></tr>
   <tr><td><button>Export</button></td><td role="menu"><span role="menuitem">Select</span></td><td><input type="checkbox"></td></tr>
   <tr><td></td><td> </td><td></td></tr>
   <tr><td>A-101</td><td><i aria-label="Open"></i></td><td><button>Open menu</button></td></tr>
   <tr><td>A-102</td><td><i title="Closed"></i></td><td></td></tr>
   <tr><td>A-103</td><td><i aria-describedby="description"></i></td><td></td></tr>
   <tr><td>A-104</td><td><span class="sr-only">Available</span></td><td></td></tr></table>`);
  assert.deepEqual(result.columns,["Alert","Status","Actions"]);
  assert.deepEqual(result.rows.map(({cells})=>cells),[
   ["A-101","Open","Open menu"],["A-102","Closed",""],["A-103","Needs review",""],["A-104","Available",""]
  ]);
  assert.equal(result.total_rows,4);
 });
});

test("C17 AG Grid uses column IDs and virtual rows omit repeated headers",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage();
  const ag=await rowsOf(page,`<div class="ag-root"><div class="ag-header-row">
   <div class="ag-header-cell" col-id="host"><span>Host</span></div><div class="ag-header-cell" col-id="state">State</div></div>
   <div class="ag-row"><div class="ag-cell" col-id="state"><svg width="12" height="12"><title>Available</title></svg></div>
   <div class="ag-cell" col-id="host">sensor-a</div></div>
   <div class="ag-row"><div class="ag-cell" col-id="state">Busy</div></div></div>`);
  assert.deepEqual(ag.columns,["Host","State"]);
  assert.deepEqual(ag.rows.map(({cells})=>cells),[["sensor-a","Available"],["","Busy"]]);
  // PoC APAC Threat Hunting, 2026-12-25: addresses are drawn as buttons, and the rows came back without them.
  const values=await rowsOf(page,`<style>.pictures{font-family:"Material Icons"}</style><div class="ag-root"><div class="ag-header-row">
   <div class="ag-header-cell" col-id="time">Time</div><div class="ag-header-cell" col-id="srcip">Source Host</div><div class="ag-header-cell" col-id="more">Actions</div></div>
   <div class="ag-row"><div class="ag-cell" col-id="time">16:03:41</div><div class="ag-cell" col-id="srcip"><button><span>192.0.2.13</span><i class="pictures">expand_more</i></button></div>
   <div class="ag-cell" col-id="more"><button aria-label="More info"><i class="pictures">visibility</i></button></div></div>
   <div class="ag-row"><div class="ag-cell" col-id="time">16:03:42</div><div class="ag-cell" col-id="srcip"><button style="display:none">192.0.2.99</button></div>
   <div class="ag-cell" col-id="more"></div></div></div>`);
  assert.deepEqual(values.rows.map(({cells})=>cells),[["16:03:41","192.0.2.13","More info"],["16:03:42","",""]]);
  const virtual=await rowsOf(page,`<div role="treegrid" aria-rowcount="100">
   <div role="row"><div role="columnheader" aria-colindex="1">Alert</div><div role="columnheader" aria-colindex="2">State</div></div>
   <div role="row"><div role="gridcell" aria-colindex="2">Open</div><div role="gridcell" aria-colindex="1">A-101</div></div>
   <div role="row"><div role="columnheader">Alert</div><div role="columnheader">State</div></div>
   <div role="row"><div role="gridcell">Alert</div><div role="gridcell">State</div></div>
   <div role="row"><div role="gridcell">A-102</div><div role="gridcell">Closed</div></div></div>`);
  assert.deepEqual(virtual.rows.map(({cells})=>cells),[["A-101","Open"],["A-102","Closed"]]);
  assert.equal(virtual.virtualized,true);
  const first=await extractRows(page,{limit:1});
  const next=await extractRows(page,{limit:1,cursor:first.next_cursor});
  assert.deepEqual(next.rows,[{row_index:1,cells:["A-102","Closed"]}]);
 });
});

test("C17 observes a lightbox and an image navigation with image metadata",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage();
  const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==","base64");
  await page.route(origin+"/**",route=>new URL(route.request().url()).pathname==="/photo.png"?
   route.fulfill({contentType:"image/png",body:png}):route.fulfill({contentType:"text/html",body:
    '<main><button onclick="this.parentElement.inert=true;this.parentElement.setAttribute(\'aria-hidden\',\'true\');document.querySelector(\'aside\').hidden=false">Enlarge</button></main>'+
    '<aside hidden role="dialog" aria-modal="true" aria-label="Image lightbox"><img src="/photo.png" alt="Documentation image" title="Enlarged diagram" width="400"></aside>'}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin+"/docs");
  const initial=await ui.observe({view:"interactive"});
  const button=initial.data.items.find(item=>item.name==="Enlarge");
  const click=await ui.act_point({revision:initial.data.revision,kind:"click",x:button.box.x+8,y:button.box.y+8});
  assert.equal(click.status,"OK",JSON.stringify(click));
  const modal=await ui.observe({view:"compact"});
  assert.equal(modal.status,"OK",JSON.stringify(modal));
  assert.deepEqual(modal.data.images,[{kind:"modal",alt:"Documentation image",title:"Enlarged diagram",width:1,height:1}]);
  assert.ok(!modal.data.items.some(item=>item.name==="Enlarge"));
  // Exercise the exact legacy rejection path independently of Chromium's AX representation.
  const snapshot=page.ariaSnapshotJSON.bind(page);
  page.ariaSnapshotJSON=async()=>null;
  const unavailableTree=await ui.observe({view:"compact"});
  assert.equal(unavailableTree.status,"OK");
  assert.equal(unavailableTree.data.items[0].name,"Documentation image");
  page.ariaSnapshotJSON=snapshot;
  await page.goto(origin+"/photo.png");
  const image=await ui.observe({view:"compact"});
  assert.equal(image.status,"OK",JSON.stringify(image));
  assert.deepEqual(image.data.images.map(({kind,width,height})=>[kind,width,height]),[["image_document",1,1]]);
 });
});

test("C17 dense readiness waits for a unique witness despite unrelated frame churn and history restatement",{timeout:30000},async()=>{
 await withChromium(async browser=>{
  const page=await browser.newPage({viewport:{width:1000,height:700}});
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
   '<main><h1>Case details</h1><table aria-label="Associated alerts">'+
   '<tr><td>Alert</td></tr>'.repeat(3200)+'</table></main>'}));
  await page.goto(origin+"/case");
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),
   artifacts:{},captureAllowed:surface=>surface==="page"});
  const target={surface:"page",path:"/case"};
  const witnesses=[{role:"heading",name:"Associated alerts loaded"}];
  const pending=ui.ready({target,witnesses,wait_ms:5000});
  await page.waitForFunction(()=>!!window.__isocOutcome);
  await page.evaluate(()=>{
   history.replaceState(history.state,"",location.href);
   const frame=document.createElement("iframe");
   document.body.append(frame);
   frame.remove();
   document.querySelector("main").insertAdjacentHTML("afterbegin","<h2>Associated alerts loaded</h2>");
  });
  const ready=await pending;
  assert.equal(ready.status,"OK",JSON.stringify(ready));
  assert.equal(ready.data.state,"READY",JSON.stringify(ready));
  const missing=await ui.ready({target,witnesses:[{role:"heading",name:"Missing"}],wait_ms:0});
  assert.equal(missing.data.reason,"witness_not_unique_or_missing");
  const viewed=await ui.observe({view:"interactive"});
  await page.evaluate(()=>window.scrollTo(0,100));
  const stale=await ui.act_point({kind:"hover",revision:viewed.data.revision,x:10,y:10});
  assert.equal(stale.status,"STALE_REFERENCE");
  assert.equal(stale.data.reason,"viewport_changed");
  const fresh=await ui.observe({view:"interactive"});
  assert.equal((await ui.preview({})).status,"OK");
  assert.equal((await ui.act_point({kind:"hover",revision:fresh.data.revision,x:10,y:10})).status,"OK");
 });
});
