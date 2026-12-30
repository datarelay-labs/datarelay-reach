// What an observation of a real page gives out and what it says is missing: values a person keeps to themselves, frames and
// component trees, places on the screen, and a call that ended before its action could be sent.
import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {serveUnder} from "./call_signal.mjs";
import {withoutSecrets} from "./page_secrets.mjs";

const origin="https://fixture.invalid";
let browser;
before(async()=>{browser=await chromium.launch({headless:true});});
after(()=>browser?.close());

async function open(pages,options={}){
 const context=await browser.newContext({viewport:{width:1000,height:700}});
 await context.route("**/*",route=>{
  const url=new URL(route.request().url());
  const body=pages[url.pathname];
  return body===undefined?route.fulfill({status:404,body:""}):route.fulfill({contentType:"text/html; charset=utf-8",body:"<!doctype html><title>Fixture</title>"+body});
 });
 const page=await context.newPage();
 await page.goto(origin+"/");
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),captureAllowed:()=>true,...options});
 return {page,ui,close:()=>context.close()};
}
const filler=count=>"<ul>"+Array.from({length:count},(_,i)=>"<li>row "+i+"</li>").join("")+"</ul>";

test("a value a person keeps to themselves is withheld in every view, and the answer says so",{timeout:60000},async()=>{
 const secrets={otp:"483920",key:"key-5f0a9c1b7d",card:"4111 1111 1111 1111",jwt:"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln",masked:"hunter2hunter2",korean:"739104",shown:"correct horse"};
 const form=`<label>Verification code <input id=otp value="${secrets.otp}"></label><label for=k>API key</label><input id=k name=apiKey value="${secrets.key}">
  <input aria-label="Payment" value="${secrets.card}"><textarea aria-label="Notes">${secrets.jwt}</textarea>
  <input aria-label="Answer" style="-webkit-text-security:disc" value="${secrets.masked}"><input placeholder="인증번호 6자리" value="${secrets.korean}">
  <input aria-label="Case number" value="1234567890123"><input aria-label="Filter" value="Open cases"><div role=textbox contenteditable aria-label="Access token">${secrets.key}</div>`;
 for(const dense of [false,true]){
  const {ui,close}=await open({"/":form+(dense?filler(700):"")},dense?{denseNodeThreshold:500}:{});
  try{
   const seen=await ui.observe({view:"interactive"});
   assert.equal(seen.status,"OK",JSON.stringify(seen));
   const text=JSON.stringify(seen);
   for(const [name,value] of Object.entries(secrets))if(name!=="shown")assert.ok(!text.includes(value),`${name} in ${dense?"dense":"whole"} view`);
   const byName=name=>seen.data.items.find(item=>item.name===name);
   assert.equal(byName("API key").value_withheld,true);
   assert.equal(byName("Filter").value,"Open cases");
   assert.equal(byName("Filter").value_withheld,undefined);
   assert.equal(byName("Case number").value,"1234567890123","a long number is not a card because it is long");
   const inspected=await ui.inspect_ref({revision:seen.data.revision,ref:byName("API key").ref});
   assert.equal(inspected.data.value_withheld,true);
   assert.ok(!JSON.stringify(inspected).includes(secrets.key));
   const target=await ui.observe({view:"target",target:{role:"textbox",name:"API key"}});
   assert.equal(target.status,"OK",JSON.stringify(target));
   assert.ok(!JSON.stringify(target).includes(secrets.key));
  }finally{await close();}
 }
});

test("a password its page turns into text stays withheld",{timeout:60000},async()=>{
 const {page,ui,close}=await open({"/":`<input id=p type=password aria-label="Word" value="correct horse"><button onclick="p.type='text'">Show</button><a href="/x">x</a><a href="/y">y</a><button>a</button><button>b</button>`});
 try{
  await ui.observe({view:"interactive"});
  await page.locator("button").first().click();
  const seen=await ui.observe({view:"interactive"});
  assert.equal(seen.status,"OK");
  assert.ok(!JSON.stringify(seen).includes("correct horse"));
  assert.equal(seen.data.items.find(item=>item.name==="Word").value_withheld,true);
 }finally{await close();}
});

test("links keep where they lead and lose what signs their holder in",()=>{
 const cases={
  "https://a.example/x?tab=2&access_token=abc&q=1":["https://a.example/x?tab=2&access_token=REDACTED&q=1",true],
  "https://a.example/x?key=overview&code=KR":["https://a.example/x?key=overview&code=KR",false],
  "https://a.example/cb?code=4f9a1c7be2d84c3f9a10&state=ok":["https://a.example/cb?code=REDACTED&state=ok",true],
  "https://a.example/#id_token=eyJhbGciOiJI.eyJzdWIiOiIx.c2ln":["https://a.example/#id_token=REDACTED",true],
  "https://a.example/#/cases/5?sort=asc":["https://a.example/#/cases/5?sort=asc",false],
  "https://u:p@a.example/":["https://a.example/",false],
  "https://b.example/f?X-Amz-Signature=99aa&name=r.pdf":["https://b.example/f?X-Amz-Signature=REDACTED&name=r.pdf",true]
 };
 for(const [given,[href,redacted]] of Object.entries(cases))assert.deepEqual(withoutSecrets(given),{href,redacted},given);
});

test("content and tables are read through frames and component trees, and hidden text is not",{timeout:60000},async()=>{
 const component=`<my-card></my-card><script>customElements.define("my-card",class extends HTMLElement{connectedCallback(){this.attachShadow({mode:"open"}).innerHTML="<h2>Inside the component</h2><table><tr><th>Part</th></tr><tr><td>shadow cell</td></tr></table>";}});</script>`;
 const {ui,close}=await open({"/":`<h1>Outer</h1><table><tr><th>Name</th></tr><tr><td>outer cell</td></tr></table>${component}<iframe src="/inner" width=400 height=200></iframe>
  <details><summary>More</summary><p>closed text</p></details><p style="opacity:0">transparent text</p><div style="visibility:hidden">hidden <span style="visibility:visible">shown again</span></div>`,
  "/inner":"<p>Inside the frame</p><table><tr><th>Id</th></tr><tr><td>frame cell</td></tr></table>"});
 try{
  const {data}=await ui.observe({view:"content"});
  for(const text of ["Outer","Inside the component","shadow cell","Inside the frame","frame cell","shown again","More"])assert.ok(data.text.includes(text),text+" in "+data.text);
  for(const text of ["closed text","transparent text","hidden"])assert.ok(!data.text.includes(text),text);
  assert.ok(data.text.indexOf("[frame 0]")>data.text.indexOf("Outer"));
  assert.equal(data.complete,true);
  const cells=[];
  for(const table of [0,1,2]){
   const rows=await ui.observe({view:"rows",table});
   assert.equal(rows.status,"OK",JSON.stringify(rows));
   assert.equal(rows.data.tables,3);
   cells.push(rows.data.rows[0].cells[0]);
  }
  assert.deepEqual(cells,["outer cell","shadow cell","frame cell"]);
  const {data:overview}=await ui.observe({view:"overview"});
  assert.equal(overview.counts.tables,2);
  assert.ok(overview.headings.some(({text})=>text==="Inside the component"));
 }finally{await close();}
});

// PoC APAC Threat Hunting, 2026-12-25: the page keeps an empty grid before the one with the results, and rows came back empty.
test("rows without a table named are those of the first table that has some, and a named table is read as it is",{timeout:60000},async()=>{
 const grid=body=>`<div role=grid><div role=row><div role=columnheader>Host</div></div>${body}</div>`;
 const {ui,close}=await open({"/":grid("")+grid("<div role=row><div role=gridcell>sensor-a</div></div>"),"/none":grid("")+grid("")});
 try{
  const {data}=await ui.observe({view:"rows"});
  assert.equal(data.table_index,1);
  assert.deepEqual(data.rows.map(({cells})=>cells),[["sensor-a"]]);
  assert.equal((await ui.observe({view:"rows",table:0})).data.total_rows,0);
  await ui.navigate({path:"/none",surface:"page"});
  const none=(await ui.observe({view:"rows"})).data;
  assert.equal(none.table_index,0);assert.equal(none.total_rows,0);
 }finally{await close();}
});

test("rows without a table named are those of the table that holds the data, not of a legend before it, and the others are named",{timeout:60000},async()=>{
 const legend='<table><caption>Legend</caption>'+["Alerts","Assets","Traffic"].map(name=>`<tr><td>*</td><td>${name}</td></tr>`).join("")+"</table>";
 const grid='<div role=grid aria-label="Results"><div role=row><div role=columnheader>Time</div><div role=columnheader>Host</div></div>'+
  Array.from({length:12},(_,i)=>`<div role=row><div role=gridcell>10:${i}</div><div role=gridcell>host-${i}</div></div>`).join("")+"</div>";
 const layout=inner=>`<table><tr><td>${inner}</td><td>Side</td></tr></table>`;
 const {ui,close}=await open({"/":legend+layout(grid)+"<table><tr><td></td></tr></table>","/one":grid,"/same":legend+legend.replace("Legend","Second"),
  "/framed":legend+'<iframe src="/one" style="width:400px;height:300px"></iframe>',
  "/virtual":legend+'<div role=grid aria-rowcount=5000><div role=row aria-rowindex=2><div role=gridcell>only one drawn</div></div></div>'});
 try{
  const {data}=await ui.observe({view:"rows"});
  assert.equal(data.table_index,2,JSON.stringify(data));
  assert.deepEqual(data.columns,["Time","Host"]);
  assert.equal(data.total_rows,12);
  assert.deepEqual(data.other_tables,[{table:0,rows:3,name:"Legend"},{table:1,rows:1}]);
  // A table that is asked for is read as it is, and nobody is told about others then.
  const named=(await ui.observe({view:"rows",table:0})).data;
  assert.equal(named.caption,"Legend");assert.equal(named.other_tables,undefined);
  // The next page goes on in the table that was chosen.
  const first=(await ui.observe({view:"rows",limit:5})).data,next=(await ui.observe({view:"rows",limit:5,row_cursor:first.row_cursor})).data;
  assert.equal(next.table_index,2);assert.equal(next.rows[0].row_index,5);
  await ui.navigate({path:"/one",surface:"page"});
  const one=(await ui.observe({view:"rows"})).data;
  assert.equal(one.table_index,0);assert.equal(one.other_tables,undefined);
  await ui.navigate({path:"/same",surface:"page"});
  assert.equal((await ui.observe({view:"rows"})).data.table_index,0,"of two alike the first");
  await ui.navigate({path:"/framed",surface:"page"});
  const framed=(await ui.observe({view:"rows"})).data;
  assert.equal(framed.total_rows,12,JSON.stringify(framed));assert.deepEqual(framed.frame,[0]);
  await ui.navigate({path:"/virtual",surface:"page"});
  assert.equal((await ui.observe({view:"rows"})).data.table_index,1,"a grid that draws one of its 5,000 rows is still the large one");
 }finally{await close();}
});

test("a list that only draws the rows in view is not called complete",{timeout:60000},async()=>{
 const rows=Array.from({length:12},(_,i)=>`<div role=row style="height:20px"><div role=gridcell>row ${i}</div></div>`).join("");
 const {ui,close}=await open({"/":`<div style="height:200px;overflow:auto"><div style="height:20000px"><div role=grid>${rows}</div></div></div><div role=grid>${rows}</div>`});
 try{
  const drawn=await ui.observe({view:"rows",table:0});
  assert.equal(drawn.data.virtualized,true);
  assert.equal(drawn.data.complete,false);
  assert.equal(drawn.data.truncated,true);
  const whole=await ui.observe({view:"rows",table:1});
  assert.equal(whole.data.complete,true);
 }finally{await close();}
});

test("a control in a frame is given where it is on the screen, in the whole view and in a dense page",{timeout:60000},async()=>{
 const inner="<body style='margin:0'><button style='position:absolute;left:30px;top:40px;width:80px;height:20px' onclick='parent.hit=1'>Inner action</button>";
 for(const dense of [false,true]){
  const {page,ui,close}=await open({"/":`<iframe src="/inner" style="position:absolute;left:200px;top:100px;width:300px;height:200px;border:5px solid;padding:7px"></iframe><button>Outer action</button>`+(dense?"<div style='position:absolute;top:900px'>"+filler(700)+"</div>":""),"/inner":inner},dense?{denseNodeThreshold:500}:{});
  try{
   const seen=await ui.observe({view:"interactive"});
   const item=seen.data.items.find(({name})=>name==="Inner action");
   assert.ok(item,JSON.stringify(seen.data));
   assert.deepEqual(item.frame,[0]);
   assert.deepEqual([item.box.x,item.box.y],[242,152],dense?"dense":"whole");
   const pressed=await ui.act_point({revision:seen.data.revision,x:item.box.x+10,y:item.box.y+10,kind:"click"});
   assert.equal(pressed.status,"OK",JSON.stringify(pressed));
   assert.equal(await page.evaluate(()=>globalThis.hit),1);
  }finally{await close();}
 }
});

test("a dense page says what it leaves out, and a cut name still finds its control",{timeout:60000},async()=>{
 const long="Quarterly review of ".repeat(12)+"end";
 const {ui,close}=await open({"/":`<x-tool tabindex=0></x-tool><script>customElements.define("x-tool",class extends HTMLElement{connectedCallback(){this.attachShadow({mode:"open"}).innerHTML="<button>Component action</button>";}});</script><button>${long}</button><button>Plain</button><input placeholder="Search text">`+filler(700)},{denseNodeThreshold:500});
 try{
  const seen=await ui.observe({view:"interactive"});
  assert.ok(seen.data.counts.not_listed?.in_components>=1,JSON.stringify(seen.data.counts));
  assert.equal(seen.data.truncated,true);
  const cut=seen.data.items.find(({name_truncated})=>name_truncated);
  assert.ok(cut,"the cut name is marked");
  const found=await ui.observe({view:"target",target:{role:"button",name:cut.name}});
  assert.equal(found.status,"OK",JSON.stringify(found));
  const inside=await ui.observe({view:"target",target:{role:"button",name:"Component action"}});
  assert.equal(inside.status,"OK","what is left out can still be asked for");
 }finally{await close();}
});

test("an action whose call ended before it could be sent is never sent",{timeout:60000},async()=>{
 const {page,ui,close}=await open({"/":`<button id=go style="position:absolute;left:50px;top:50px" onclick="globalThis.pressed=1">Go</button><input id=f aria-label=Name style="position:absolute;top:120px" disabled>
  <div id=cover style="position:absolute;inset:0;background:#fff"></div>`});
 try{
  const seen=await ui.observe({view:"interactive"});
  const go=seen.data.items.find(({name})=>name==="Go");
  const ended=new AbortController();
  const acting=serveUnder(ended.signal,()=>ui.act_ref({revision:seen.data.revision,ref:go.ref,kind:"click"}));
  setTimeout(()=>ended.abort(),300);
  setTimeout(()=>void page.evaluate(()=>document.getElementById("cover").remove()),900);
  const result=await acting;
  assert.notEqual(result.status,"OK");
  await new Promise(resolve=>setTimeout(resolve,1500));
  assert.equal(await page.evaluate(()=>globalThis.pressed),undefined);
  // The page is free again for the next call, which works.
  const again=await ui.observe({view:"interactive"});
  const pressed=await ui.act_ref({revision:again.data.revision,ref:again.data.items.find(({name})=>name==="Go").ref,kind:"click"});
  assert.equal(pressed.status,"OK",JSON.stringify(pressed));
  assert.equal(await page.evaluate(()=>globalThis.pressed),1);
 }finally{await close();}
});

test("a drag that is interrupted lets go where it began and says that it was",{timeout:60000},async()=>{
 const {page,ui,close}=await open({"/":`<style>div{position:absolute;width:100px;height:60px}</style><div id=a role=button tabindex=0 style="left:20px;top:20px" aria-label=Card>card</div>
  <div id=m role=button tabindex=0 aria-label=Trash style="left:300px;top:20px">trash</div><div id=b role=button tabindex=0 aria-label=Done style="left:600px;top:20px">done</div>
  <script>globalThis.dropped=[];let held=false;a.onpointerdown=()=>{held=true;};onpointerup=event=>{if(held)dropped.push(event.target.id);held=false;};
  let slow=0;onpointermove=event=>{if(held&&event.clientX>330&&event.clientX<420&&!slow){slow=1;const end=performance.now()+1500;while(performance.now()<end);}};</script>`});
 try{
  const seen=await ui.observe({view:"interactive"});
  const ref=name=>seen.data.items.find(item=>item.name===name).ref;
  const ended=new AbortController();
  setTimeout(()=>ended.abort(),700);
  const result=await serveUnder(ended.signal,()=>ui.act_ref({revision:seen.data.revision,ref:ref("Card"),kind:"drag",target_ref:ref("Done")}));
  const dropped=await page.evaluate(()=>globalThis.dropped);
  if(result.status==="OK")assert.deepEqual(dropped,["b"]);
  else{
   assert.deepEqual(dropped.filter(id=>id!=="a"&&id!=="b"),[],"never on what lay under it");
   assert.notEqual(result.data?.outcome_facts?.dispatched,false);
  }
 }finally{await close();}
});

test("typing stops at the key with which the page moved the focus on",{timeout:60000},async()=>{
 const {page,ui,close}=await open({"/":`<input aria-label="First" oninput="document.getElementById('second').focus()"><input id=second aria-label="Second">
  <textarea aria-label="Notes"></textarea>`});
 try{
  const seen=await ui.observe({view:"interactive"});
  const at=name=>({revision:seen.data.revision,ref:seen.data.items.find(item=>item.name===name).ref});
  const split=await ui.act_ref({...at("First"),kind:"type",text:"abcdefgh"});
  assert.deepEqual([split.status,split.data.characters,split.data.delivered],["PARTIAL",8,1],JSON.stringify(split));
  assert.deepEqual(await page.evaluate(()=>[...document.querySelectorAll("input")].map(node=>node.value)),["a",""]);
  assert.equal(await page.evaluate(()=>window.__isocTyping),undefined,"nothing is left on the page");
  const again=await ui.observe({view:"interactive"});
  const text="한글과 a long note. ".repeat(50),notes=again.data.items.find(item=>item.name==="Notes");
  const typed=await ui.act_ref({revision:again.data.revision,ref:notes.ref,kind:"type",text});
  assert.equal(typed.status,"OK",JSON.stringify(typed));
  assert.equal(await page.inputValue("textarea"),text);
 }finally{await close();}
});
