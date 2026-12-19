// Docs long-document defect (E2E 2026-12-09): observe compact projected only the first 160 nodes and offered no
// continuation, so an image near the end of a long page never got a capture reference. Compact now continues with
// next_cursor like interactive does. Real Chromium, synthetic page.
import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserDiagnosticsFor} from "./playwright_semantics.mjs";

const origin="https://fixture.invalid";
const SECTIONS=200;
const png="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
const image=alt=>`<img src="${png}"${alt===null?"":` alt="${alt}"`} width="200" height="100">`;
const longDocument=()=>"<!doctype html><main>"+Array.from({length:SECTIONS},(_,i)=>
  `<h2>Section ${i}</h2><p>Text ${i} <a href="#s${i}">link ${i}</a></p>`+
  (i===2?image("Figure early"):"")+(i===100?image("Figure middle"):"")).join("")+
  image("Figure late")+image(null)+"</main>";

async function withPage(t,body,run,navigationOptions={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:1200,height:800}});
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body}));
  await page.goto(origin+"/doc");
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
    {effectGate:createEffectGate(),snapshotBudgetMs:30000,compactBudgetMs:30000,...navigationOptions});
  await run({page,ui});
 }finally{await browser.close();}
}
const readAll=async(ui,firstPage=null)=>{
 const pages=[firstPage??await ui.observe({view:"compact"})];
 assert.equal(pages[0].status,"OK",JSON.stringify(pages[0]).slice(0,300));
 while(pages.at(-1).data.next_cursor){
  assert.ok(pages.length<20,"the continuation must end");
  const next=await ui.observe({view:"compact",cursor:pages.at(-1).data.next_cursor});
  assert.equal(next.status,"OK",JSON.stringify(next).slice(0,300));
  pages.push(next);
 }
 return pages;
};

test("compact continues past 160 items with no omission, repeat or reordering",{timeout:90000},async t=>{
 await withPage(t,longDocument(),async({ui})=>{
  const pages=await readAll(ui);
  assert.ok(pages.length>=3,"a 200-section document needs several pages: "+pages.length);
  const all=pages.flatMap(page=>page.data.items);
  const names=role=>all.filter(item=>item.role===role).map(item=>item.name);
  assert.deepEqual(names("heading"),Array.from({length:SECTIONS},(_,i)=>"Section "+i),"every heading once, in order");
  assert.deepEqual(names("link"),Array.from({length:SECTIONS},(_,i)=>"link "+i),"every link once, in order");
  // The accessibility tree has no node for an image without a name, on any page; that is not part of this change.
  assert.deepEqual(all.filter(item=>item.role==="img").map(item=>item.name),["Figure early","Figure middle","Figure late"],
    "every named image is reachable, in document order");
  const refs=all.filter(item=>item.ref).map(item=>item.ref);
  assert.equal(new Set(refs).size,refs.length,"no reference is handed out twice");
  for(const page of pages){
   assert.ok(page.data.items.length<=160,"page of "+page.data.items.length);
   assert.ok(Buffer.byteLength(JSON.stringify(page.data))<=16*1024+2048,"page bytes "+Buffer.byteLength(JSON.stringify(page.data)));
   assert.equal(page.data.revision,pages[0].data.revision,"one revision across the continuation");
   assert.equal(page.data.view,"compact");
  }
  assert.ok(pages.slice(0,-1).every(page=>page.data.truncated===true&&typeof page.data.next_cursor==="string"));
  assert.equal(pages.at(-1).data.truncated,false);
  assert.equal(pages.at(-1).data.next_cursor,null);
 });
});

test("a capture reference from a later page works, and an earlier page's reference stays valid",{timeout:90000},async t=>{
 const stored=[];
 const artifacts={store:async bytes=>{stored.push(Buffer.from(bytes));return {status:"OK",data:{bytes:bytes.length}};}};
 await withPage(t,longDocument(),async({ui})=>{
  const pages=await readAll(ui);
  const {revision}=pages[0].data;
  const pick=name=>pages.flatMap(page=>page.data.items).find(item=>item.role==="img"&&item.name===name);
  const late=pick("Figure late"),middle=pick("Figure middle"),early=pick("Figure early");
  assert.ok(late?.ref&&middle?.ref&&early?.ref,"the images carry references");
  assert.ok(pages.findIndex(page=>page.data.items.includes(late))>0,"the late figure is not on the first page");
  for(const figure of [late,middle,early]){
   const captured=await ui.capture({kind:"element",revision,ref:figure.ref});
   assert.equal(captured.status,"OK",figure.name+": "+JSON.stringify(captured).slice(0,300));
  }
  assert.equal(stored.length,3,"each capture produced one image");
  for(const bytes of stored)assert.deepEqual([...bytes.subarray(0,4)],[0x89,0x50,0x4e,0x47],"the captured element is a PNG");
 },{captureAllowed:()=>true,artifacts});
});

test("a cursor goes stale when it is reused, when the page changes, after a new observation or in another view",{timeout:90000},async t=>{
 await withPage(t,longDocument(),async({ui,page})=>{
  const first=await ui.observe({view:"compact"});
  const cursor1=first.data.next_cursor;
  assert.equal(typeof cursor1,"string");
  const second=await ui.observe({view:"compact",cursor:cursor1});
  assert.equal(second.status,"OK");
  assert.equal((await ui.observe({view:"compact",cursor:cursor1})).status,"STALE_REFERENCE","a used cursor is not valid again");

  assert.equal(typeof second.data.next_cursor,"string","the document needs at least three pages");
  await page.evaluate(()=>document.querySelector("main").prepend(Object.assign(document.createElement("h2"),{textContent:"Inserted"})));
  assert.equal((await ui.observe({view:"compact",cursor:second.data.next_cursor})).status,"STALE_REFERENCE","the page changed under the continuation");
  // The refusal says what changed (counts by kind, never page text), so a stale continuation on a live page can be diagnosed.
  const cause=browserDiagnosticsFor(page).findLast(event=>event.kind==="cursor_stale");
  assert.equal(cause.cause,"observation_changed");
  assert.ok(cause.mutations.kinds.childList>0,JSON.stringify(cause));

  const fresh=await ui.observe({view:"compact"});
  const old=fresh.data.next_cursor;
  await ui.observe({view:"compact"});
  assert.equal((await ui.observe({view:"compact",cursor:old})).status,"STALE_REFERENCE","a newer observation replaces the older cursor");

  const compact=await ui.observe({view:"compact"});
  assert.equal((await ui.observe({view:"interactive",cursor:compact.data.next_cursor})).status,"STALE_REFERENCE","a compact cursor is not an interactive cursor");
 });
});

test("a short page still fits one compact response",{timeout:60000},async t=>{
 await withPage(t,"<!doctype html><main><h2>One</h2><h2>Two</h2>"+image("Only figure")+"</main>",async({ui})=>{
  const result=await ui.observe({view:"compact"});
  assert.equal(result.status,"OK");
  assert.equal(result.data.truncated,false);
  assert.equal(result.data.next_cursor,null);
  assert.deepEqual(result.data.items.filter(item=>item.role==="heading").map(item=>item.name),["One","Two"]);
 });
});

test("a very dense page keeps its existing compact answer",{timeout:90000},async t=>{
 await withPage(t,"<!doctype html>"+"<span></span>".repeat(7000)+"<main><h2>Dense</h2></main>",async({ui})=>{
  const result=await ui.observe({view:"compact"});
  assert.equal(result.status,"OK");
  assert.equal(result.data.reason,"dense_page");
  assert.deepEqual(result.data.items,[]);
  assert.equal(result.data.next_cursor,null);
 });
});

test("a compact observation of a very long page stays bounded in time and says it stopped",{timeout:90000},async t=>{
 // The smallest allowed compact budget on a page of about 4,500 nodes (still under the dense-page threshold): projecting it
 // all takes several seconds here, so the bound is hit with a wide margin even on a machine several times faster.
 const sections=1500;
 const body="<!doctype html><main>"+Array.from({length:sections},(_,i)=>`<h2>Section ${i}</h2><p>Text ${i} <a href="#s${i}">link ${i}</a></p>`).join("")+"</main>";
 await withPage(t,body,async({ui})=>{
  const started=Date.now();
  const first=await ui.observe({view:"compact"});
  const elapsed=Date.now()-started;
  assert.equal(first.status,"OK");
  assert.ok(elapsed<7000,"first compact answer took "+elapsed+" ms with a 1 s compact budget");
  const pages=await readAll(ui,first);
  const last=pages.at(-1).data;
  assert.equal(last.truncated,true,"the projection did not reach the end of the page");
  assert.equal(last.reason,"snapshot_budget","and it says why");
  assert.equal(last.next_cursor,null);
  const headings=pages.flatMap(page=>page.data.items).filter(item=>item.role==="heading").map(item=>item.name);
  assert.ok(headings.length>0&&headings.length<sections,"a partial answer: "+headings.length);
  assert.deepEqual(headings,Array.from({length:headings.length},(_,i)=>"Section "+i),"what was delivered is a gapless prefix of the page");
 },{snapshotBudgetMs:8000,compactBudgetMs:1000});
});

test("compact since compares the first page, keeps the continuation reachable and shows a change on that page",{timeout:90000},async t=>{
 await withPage(t,longDocument(),async({ui,page})=>{
  const first=await ui.observe({view:"compact"});
  assert.equal(first.status,"OK");
  const same=await ui.observe({view:"compact",since:first.data.revision});
  assert.equal(same.status,"OK");
  assert.equal(same.data.format,"delta");
  assert.equal(same.data.items.length,0,"nothing changed on the first page");
  assert.ok(same.data.next_cursor,"the rest of the document is still reachable");
  const pages=await readAll(ui,same);
  const all=[...first.data.items,...pages.slice(1).flatMap(entry=>entry.data.items)];
  assert.deepEqual(all.filter(item=>item.role==="heading").map(item=>item.name),Array.from({length:SECTIONS},(_,i)=>"Section "+i),
   "the first page plus the continuation of the delta answer is the whole document, in order");
  const base=await ui.observe({view:"compact"});
  await page.evaluate(()=>{const heading=document.createElement("h2");heading.textContent="Added section";document.querySelector("main").prepend(heading);});
  const changed=await ui.observe({view:"compact",since:base.data.revision});
  assert.equal(changed.status,"OK");
  assert.ok(changed.data.items.some(item=>item.name==="Added section"),"a change on the first page is reported");
  assert.ok(changed.data.next_cursor,"the continuation is still offered after a change");
 });
});

// A batch step carries the same cursor rules as a direct call: each cursor reads its page once, in order, and a
// consumed cursor is refused instead of replaying or skipping content.
test("compact pages can be read as batch steps with the same coverage and one-use cursors",{timeout:90000},async t=>{
 await withPage(t,longDocument(),async({ui})=>{
  const first=await ui.observe({view:"compact"});
  assert.equal(first.status,"OK");
  const pages=[first];
  let consumed;
  while(pages.at(-1).data.next_cursor){
   assert.ok(pages.length<20,"the continuation must end");
   const cursor=pages.at(-1).data.next_cursor;
   if(consumed===undefined)consumed=cursor;
   const step=await ui.batch({steps:[{op:"observe",args:{view:"compact",cursor}}]});
   assert.equal(step.status,"OK",JSON.stringify(step).slice(0,300));
   assert.equal(step.data.complete,true,JSON.stringify(step.data).slice(0,300));
   assert.equal(step.data.results[0].status,"OK");
   pages.push({status:"OK",data:step.data.results[0].data});
   if(cursor===consumed&&pages.at(-1).data.next_cursor){
    // The chain is still open here, so this refusal is about the used cursor itself, not about a finished chain.
    const midReplay=await ui.batch({steps:[{op:"observe",args:{view:"compact",cursor:consumed}}]});
    assert.notEqual(midReplay.data?.results?.[0]?.status,"OK","a consumed cursor is refused while the chain is still open");
    assert.equal(midReplay.data?.complete,false);
   }
  }
  const all=pages.flatMap(page=>page.data.items);
  assert.ok(pages.length>=3,"a 200-section document needs several pages: "+pages.length);
  const names=role=>all.filter(item=>item.role===role).map(item=>item.name);
  assert.deepEqual(names("heading"),Array.from({length:SECTIONS},(_,i)=>"Section "+i),"every heading once, in order");
  assert.deepEqual(names("img"),["Figure early","Figure middle","Figure late"],"every named image is reachable through batch steps");
  assert.equal(pages.at(-1).data.next_cursor,null);
  assert.equal(new Set(pages.map(page=>page.data.revision)).size,1,"one revision across the continuation");
  const replay=await ui.batch({steps:[{op:"observe",args:{view:"compact",cursor:consumed}}]});
  assert.notEqual(replay.data?.results?.[0]?.status,"OK","a consumed cursor is not replayed inside a batch");
  assert.equal(replay.data?.complete,false);
 });
});
