import assert from "node:assert/strict";
import test from "node:test";
import {chromium} from "playwright";
import {contentLinksDefault,contentPageSize,extractContent,extractOverview,extractRows} from "./page_extract.mjs";

const canary={password:"canary-password-value",otp:"canary-otp-123456",field:"canary-text-field-value"};
const article=`<!doctype html><title>Guide</title><base href="https://fixture.invalid/"><body>
<header><nav><a href="/home">Home</a></nav></header>
<main><h1>Install guide</h1><p>First paragraph with <a href="/more">a link</a>.</p>
<h2>Steps</h2><ul><li>Download</li><li>Install</li></ul>
<p style="display:none">hidden text</p><p hidden>hidden attribute</p><p aria-hidden="true">aria hidden</p>
<form><label>User <input id=u type=text value="${canary.field}"></label>
<label>Pass <input type=password value="${canary.password}"></label>
<input autocomplete="one-time-code" value="${canary.otp}"><textarea>${canary.field}</textarea>
<select><option>${canary.field}</option></select></form>
<table id=t><caption>Sensors</caption><tr><th>Name</th><th>State</th></tr>
<tr><td>sensor-1</td><td>up</td></tr><tr><td>sensor-2</td><td>down</td></tr></table>
<canvas width=10 height=10></canvas><iframe srcdoc="<p>in frame</p>"></iframe></main><footer>Footer text</footer>`;
const longTable=count=>`<!doctype html><table><tr><th>Id</th><th>Name</th></tr>${Array.from({length:count},(_,i)=>`<tr><td>${i}</td><td>row-${i}</td></tr>`).join("")}</table>`;

async function withPage(html,run){
 const browser=await chromium.launch({chromiumSandbox:true});
 try{
  const page=await (await browser.newContext()).newPage();
  await page.setContent(html);
  await run(page);
 }finally{await browser.close();}
}

test("overview counts structure, reports credential fields and never reads values", async()=>{
 await withPage(article,async page=>{
  const overview=await extractOverview(page);
  assert.equal(overview.title,"Guide");
  assert.equal(overview.counts.tables,1);assert.equal(overview.counts.canvases,1);
  assert.equal(overview.counts.frames,1);assert.equal(overview.counts.credential_fields,2);
  assert.ok(overview.counts.interactive>=4);
  assert.deepEqual(overview.headings.map(heading=>heading.text),["Install guide","Steps"]);
  assert.equal(JSON.stringify(overview).includes("canary"),false);
 });
});

test("content returns ordered visible text with headings and never form values", async()=>{
 await withPage(article,async page=>{
  const result=await extractContent(page,{links:true});
  assert.equal(result.status,"OK");assert.equal(result.complete,true);assert.equal(result.next_offset,null);
  assert.match(result.text,/^Home\n# Install guide\nFirst paragraph with a link\./u);
  assert.match(result.text,/## Steps\n- Download\n- Install/u);
  assert.match(result.text,/Name \| State\nsensor-1 \| up\nsensor-2 \| down/u);
  for(const hidden of ["hidden text","hidden attribute","aria hidden"])assert.equal(result.text.includes(hidden),false,hidden);
  for(const value of Object.values(canary))assert.equal(JSON.stringify(result).includes(value),false,value);
  assert.ok(result.links.some(link=>link.text==="a link"&&link.href==="https://fixture.invalid/more"));
  assert.equal(result.links_truncated,false);
  const {links,links_truncated,...textOnly}=result;
  const off=await extractContent(page,{links:false});
  assert.deepEqual(off,textOnly);
  assert.deepEqual(await extractContent(page),contentLinksDefault?result:off);
 });
});

test("content pagination is revision-checked and detects a changed page", async()=>{
 const paragraphs=Array.from({length:1200},(_,i)=>`<p>paragraph ${i} ${"x".repeat(40)}</p>`).join("");
 const anchors=Array.from({length:201},(_,i)=>`<a href="https://fixture.invalid/${i}">Link ${i}</a>`).join(" ");
 await withPage("<!doctype html><body>"+anchors+paragraphs,async page=>{
  const first=await extractContent(page,{links:true});
  assert.equal(first.links.length,200);
  assert.equal(first.links_truncated,true);
  const {links,links_truncated,...textOnly}=first;
  const off=await extractContent(page,{links:false});
  assert.deepEqual(off,textOnly);
  assert.equal(first.complete,false);assert.equal(first.next_offset,contentPageSize);
  const second=await extractContent(page,{offset:first.next_offset,revision:first.revision,links:false});
  assert.deepEqual(await extractContent(page,{offset:off.next_offset,revision:off.revision,links:true}),second);
  assert.equal(Object.hasOwn(second,"links"),false);
  assert.equal(Object.hasOwn(second,"links_truncated"),false);
  assert.equal(second.status,"OK");assert.equal(second.offset,contentPageSize);
  let joined=first.text+second.text,next=second.next_offset;
  while(next!==null){
   const page_=await extractContent(page,{offset:next,limit:contentPageSize,revision:first.revision});
   assert.equal(page_.status,"OK");
   joined+=page_.text;next=page_.next_offset;
  }
  assert.equal(joined.length,first.total_chars);
  await page.locator("a").first().evaluate(node=>node.href="https://fixture.invalid/changed");
  assert.equal((await extractContent(page,{offset:off.next_offset,revision:off.revision,links:false})).status,"REVISION_CHANGED");
  await page.locator("a").first().evaluate(node=>node.href="https://fixture.invalid/0");
  assert.equal((await extractContent(page,{offset:first.next_offset,revision:first.revision})).status,"OK");
  await page.evaluate(()=>{document.body.append(Object.assign(document.createElement("p"),{textContent:"new content"}));});
  assert.equal((await extractContent(page,{offset:contentPageSize,revision:first.revision})).status,"REVISION_CHANGED");
  const current=await extractContent(page);
  assert.equal((await extractContent(page,{offset:current.total_chars+1})).status,"INVALID_OFFSET");
  assert.equal((await extractContent(page,{limit:contentPageSize+1})).status,"INVALID_INPUT");
 });
});

test("rows returns columns, a cursor and the true total for a large table quickly", async()=>{
 await withPage(longTable(3000),async page=>{
  // On a machine that is busy the count of the rows after this page can run out of its time. The answer says so, and is right with
  // what it has. It is asked again here; the count of a table of this size has to come.
  let first,elapsed;
  for(let left=10;;left--){
   const started=performance.now();
   first=await extractRows(page,{limit:50});
   elapsed=performance.now()-started;
   if(!first.rows_at_least||!left)break;
   assert.equal(first.incomplete,"time_limit");assert.ok(first.total_rows>50&&first.total_rows<3000);assert.equal(first.next_cursor,50);
  }
  assert.deepEqual(first.columns,["Id","Name"]);
  assert.equal(first.rows.length,50);assert.equal(first.total_rows,3000);
  assert.deepEqual(first.rows[0],{row_index:0,cells:["0","row-0"]});
  assert.equal(first.next_cursor,50);assert.equal(first.complete,false);
  assert.ok(elapsed<2000,"50 rows of a 3000-row table took "+elapsed+" ms");
  const last=await extractRows(page,{cursor:2950,limit:200});
  assert.equal(last.rows.length,50);assert.equal(last.next_cursor,null);assert.equal(last.complete,true);
  assert.equal(last.rows.at(-1).cells[1],"row-2999");
  assert.equal((await extractRows(page,{limit:201})).status,"INVALID_INPUT");
  assert.equal((await extractRows(page,{table:4})).status,"NOT_FOUND");
 });
});

test("rows after the page of the answer are counted without reading all that is in them, by the same rule", async()=>{
 const wide=n=>`<tr>${Array.from({length:10},(_,c)=>`<td>r${n}c${c}</td>`).join("")}</tr>`;
 await withPage(`<!doctype html><table><tr>${"<th>H</th>".repeat(10)}</tr>${Array.from({length:600},(_,n)=>wide(n)).join("")}</table>`,async page=>{
  await page.evaluate(()=>{window.walks=0;const make=document.createTreeWalker;document.createTreeWalker=function(...given){window.walks++;return make.apply(this,given);};});
  const first=await extractRows(page,{limit:50});
  assert.equal(first.rows.length,50);assert.equal(first.total_rows,600);
  const walks=await page.evaluate(()=>window.walks);
  assert.ok(walks>0&&walks<1200,`${walks} cells were read to give 50 rows and count 550`);
 });
 // What counts as a row is the same whether it is given or only counted.
 const odd=['<td></td><td></td>','<td></td><td>late</td>','<td><button>Menu</button></td><td></td>','<td style="display:none">x</td><td></td>',
  '<td><span aria-label="named"></span></td><td></td>','<td hidden>x</td><td>y</td>','<td>  </td><td> </td>','<td><input value="typed"></td><td></td>','<td>0</td><td></td>'];
 for(const head of ["<tr><th>A</th><th>B</th></tr>",""])for(const span of ["",'<tr><td colspan="2">both</td></tr>']){
  await withPage(`<!doctype html><table>${head}<tr><td>one</td><td>1</td></tr>${odd.map(cells=>`<tr>${cells}</tr>`).join("")}${span}</table>`,async page=>{
   const all=await extractRows(page,{limit:200}),one=await extractRows(page,{limit:1});
   assert.equal(all.rows.length,all.total_rows);assert.equal(one.rows.length,1);
   assert.equal(one.total_rows,all.total_rows,head+span);
  });
 }
});

test("a virtualized grid reports that more rows exist than are rendered", async()=>{
 const html=`<!doctype html><div role=grid aria-rowcount=1001><div role=row aria-rowindex=1><span role=columnheader>Name</span></div>
${Array.from({length:8},(_,i)=>`<div role=row aria-rowindex=${i+2}><span role=gridcell>item-${i}</span></div>`).join("")}</div>`;
 await withPage(html,async page=>{
  const result=await extractRows(page,{limit:50});
  assert.equal(result.rows.length,8);assert.equal(result.total_rows,1000);
  assert.equal(result.virtualized,true);assert.equal(result.complete,false);
 });
});

test("rows of a table that contains form controls never include their values", async()=>{
 const html=`<!doctype html><table><tr><th>Field</th></tr><tr><td><input type=password value="${canary.password}"><input value="${canary.field}"><textarea>${canary.field}</textarea><select><option>${canary.field}</option></select> plain</td></tr></table>`;
 await withPage(html,async page=>{
  const result=await extractRows(page);
  assert.equal(JSON.stringify(result).includes("canary"),false);
  assert.equal(result.rows[0].cells[0],"plain");
 });
});

test("C22 aligned virtual grid panes share logical rows and headers",async()=>{
 const pane=(label,column,values)=>`<div role="grid" aria-rowcount="100" style="overflow:auto;height:100px">
 <div role="row" aria-rowindex="1" style="height:24px"><div role="columnheader" aria-colindex="${column}">${label}</div></div>
 ${values.map((value,i)=>`<div role="row" aria-rowindex="${i+40}" style="height:24px"><div role="gridcell" aria-colindex="${column}">${value}</div></div>`).join("")}</div>`;
 await withPage(`<div style="display:flex">${pane("ID",1,["39","40"])}${pane("Title",2,["Alpha","Beta"])}</div>`,async page=>{
  const result=await extractRows(page);
  assert.deepEqual(result.columns,["ID","Title"]);
  assert.deepEqual(result.rows.map(row=>row.cells),[["39","Alpha"],["40","Beta"]]);
  assert.equal(result.rendered_rows,2);
  assert.equal(result.virtualized,true);
 });
});
