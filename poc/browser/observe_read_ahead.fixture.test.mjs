import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {AsyncLocalStorage} from "node:async_hooks";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Browser Harness Optimization (public-site E2E follow-up): the interactive observe reads every candidate node
// through its own selector resolution. Measured on Hacker News: about 200 sequential locator.evaluate calls of
// roughly 13 ms each, none of it counted in snapshot_ms. The reads are independent, so they run ahead of the
// projection with bounded concurrency while the projection itself still consumes them in document order.
// Small enough that reading it one node at a time ends well inside the budget of an observation: this compares what the two
// ways read, not how fast the machine is. It still holds more than the 100 items and reads the comparison asks for: links are read
// one by one, buttons and chips together.
const rows=Array.from({length:110},(_,index)=>`<tr><td>${index}.</td><td>${index<100?`<a href="#item-${index}" id="a${index}">Story title number ${index}</a>`:`Story title number ${index}`}</td>`+
 `<td><button type="button" class="vote" data-i="${index}" aria-label="Upvote ${index}"></button></td>`+
 `<td><span class="chip" id="c${index}" tabindex="0" style="cursor:pointer">chip ${index}</span></td></tr>`).join("");
const html=`<!doctype html><meta charset=utf-8><title>rows</title><body><h1>Rows</h1>
<label>Search <input id="q" value="hello"></label><select id="s" aria-label="Sort"><option>New</option><option>Top</option></select>
<table>${rows}</table>
<script>window.votes=[];for(const b of document.querySelectorAll(".vote"))b.onclick=()=>window.votes.push(b.dataset.i);</script>`;

async function withPage(body,options={},source=html){
 const server=createServer((request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(source);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),...options});
  await page.goto(origin+"/");
  await body({page,ui});
 }finally{await browser.close();server.close();}
}
// The widest number of reads of one element in flight at once while body runs. An element is read through its locator or
// through the handle that was resolved for it.
async function widest(page,body){
 const handle=await page.locator("html").elementHandle();
 const protos=[page.locator("html"),handle].map(object=>{
  let proto=Object.getPrototypeOf(object);
  while(!Object.hasOwn(proto,"evaluate"))proto=Object.getPrototypeOf(proto);
  return {proto,original:proto.evaluate};
 });
 await handle.dispose();
 let live=0,max=0,total=0;
 const inside=new AsyncLocalStorage();
 for(const {proto,original} of protos)proto.evaluate=function(...args){
  // A locator reads through a handle of its own: that is one read.
  if(inside.getStore())return original.apply(this,args);
  live++;total++;max=Math.max(max,live);
  return inside.run(true,()=>original.apply(this,args)).finally(()=>{live--;});
 };
 try{await body();}finally{for(const {proto,original} of protos)proto.evaluate=original;}
 return {max,total};
}
const shape=result=>({view:result.data.view,
 items:result.data.items.map(({ref,...item})=>({...item,ref:ref===undefined?undefined:true}))});
// A projection has a time budget, so on a loaded machine the slower run may stop earlier. What must hold whatever the
// read concurrency is that the items both runs produced are identical, in the same order.
function assertSameProjection(left,right,message,minimum=100){
 const [shorter,longer]=left.items.length<=right.items.length?[left,right]:[right,left];
 assert.equal(left.view,right.view);
 assert.ok(shorter.items.length>=minimum,"enough of the page was projected to compare: "+shorter.items.length);
 assert.deepEqual(shorter.items,longer.items.slice(0,shorter.items.length),message);
}

test("interactive observe reads candidate nodes concurrently and reports no fewer reads than the sequential path",{timeout:90000},async()=>{
 let sequential,parallel;
 await withPage(async({page,ui})=>{
  const stats=await widest(page,async()=>{sequential=await ui.observe({view:"interactive"});});
  assert.equal(sequential.status,"OK");
  assert.equal(stats.max,1,"readConcurrency 1 keeps the one-at-a-time behavior");
  assert.ok(stats.total>=100,"the page has many candidate reads, saw "+stats.total);
 },{readConcurrency:1});
 await withPage(async({page,ui})=>{
  const stats=await widest(page,async()=>{parallel=await ui.observe({view:"interactive"});});
  assert.equal(parallel.status,"OK");
  assert.ok(stats.max>1,"default observe overlaps its reads, widest was "+stats.max);
  assert.ok(stats.max<=16,"the overlap is bounded, widest was "+stats.max);
 });
 assertSameProjection(shape(parallel),shape(sequential),"the projection is identical whatever the read concurrency");
});

test("references from the concurrent projection are unique and act on exactly their own control",{timeout:90000},async()=>{
 await withPage(async({page,ui})=>{
  const seen=await ui.observe({view:"interactive"});
  assert.equal(seen.status,"OK");
  const refs=seen.data.items.filter(item=>item.ref).map(item=>item.ref);
  assert.equal(new Set(refs).size,refs.length);
  const vote=seen.data.items.find(item=>item.role==="button"&&item.name==="Upvote 3");
  assert.ok(vote?.ref,JSON.stringify(seen.data.items.slice(0,3)));
  const acted=await ui.act_ref({revision:seen.data.revision,ref:vote.ref,kind:"click"});
  assert.equal(acted.status,"OK",JSON.stringify(acted).slice(0,300));
  assert.deepEqual(await page.evaluate(()=>window.votes),["3"]);
 });
});

test("invalid readConcurrency is refused at construction",()=>{
 for(const bad of [0,-1,1.5,"4",33,null])
  assert.throws(()=>createBrowserNavigation({},"http://127.0.0.1:1",async()=>({authenticated:true}),{effectGate:createEffectGate(),readConcurrency:bad}),/readConcurrency/u,String(bad));
});

// Frames: advertisements and embedded widgets sit in iframes, each resolved through its owner element and read in
// turn. Their subtrees are read ahead as well, and a control inside a frame still acts on exactly itself.
const frameButtons=(frame,count)=>Array.from({length:count},(_,index)=>`<button type="button" data-i="f${frame}-${index}" onclick="parent.window.hits.push(this.dataset.i)">Frame ${frame} control ${index}</button>`).join("");
const framed=`<!doctype html><meta charset=utf-8><title>frames</title><body><h1>Frames</h1><button type="button">Top control</button>`+
 Array.from({length:3},(_,frame)=>`<iframe title="widget ${frame}" srcdoc='${frameButtons(frame,25)}'></iframe>`).join("")+
 `<script>window.hits=[];</script>`;

test("frame subtrees are read ahead, projected identically and act on their own controls",{timeout:90000},async()=>{
 let sequential,parallel,stats;
 await withPage(async({page,ui})=>{
  sequential=await ui.observe({view:"interactive"});
  assert.equal(sequential.status,"OK");
 },{readConcurrency:1},framed);
 await withPage(async({page,ui})=>{
  stats=await widest(page,async()=>{parallel=await ui.observe({view:"interactive"});});
  assert.equal(parallel.status,"OK");
  assert.ok(stats.max>1,"widest was "+stats.max);
  const target=parallel.data.items.find(item=>item.role==="button"&&item.name==="Frame 2 control 7");
  assert.ok(target?.ref,"the frame control is projected: "+parallel.data.items.length+" items");
  const acted=await ui.act_ref({revision:parallel.data.revision,ref:target.ref,kind:"click"});
  assert.equal(acted.status,"OK",JSON.stringify(acted).slice(0,300));
  assert.deepEqual(await page.evaluate(()=>window.hits),["f2-7"]);
 },{},framed);
 assert.ok(sequential.data.items.some(item=>item.name==="Frame 2 control 24"));
 assertSameProjection(shape(parallel),shape(sequential),"frame subtrees project identically whatever the read concurrency",40);
});

// A link's reference keeps the element it was read from. Links are resolved ahead of the projection, so a read that ends early
// has resolved some it never lists: those elements are given back, and only the listed links stay held.
for(const [name,options] of [["a whole page",{}],["a read that runs out of time",{snapshotBudgetMs:1000}]])
 test("links read ahead are held only while a reference names them: "+name,{timeout:90000},async()=>{
  const source=`<!doctype html><meta charset=utf-8><title>links</title><body>`+
   Array.from({length:700},(_,index)=>`<a href="#item-${index}">Story ${index}</a> `).join("");
  await withPage(async({page,ui})=>{
   const proto=Object.getPrototypeOf(page.locator("html")),original=proto.elementHandle;
   let held=0;
   proto.elementHandle=async function(...args){
    const handle=await original.apply(this,args);
    if(handle){
     held++;
     const dispose=handle.dispose.bind(handle);let gone=false;
     handle.dispose=async()=>{if(!gone){gone=true;held--;}return dispose();};
    }
    return handle;
   };
   try{
    let observed=await ui.observe({view:"interactive"}),links=0;
    for(;;){
     assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
     links+=observed.data.items.filter(item=>item.role==="link"&&item.ref).length;
     if(!observed.data.next_cursor)break;
     observed=await ui.observe({view:"interactive",cursor:observed.data.next_cursor});
    }
    assert.ok(links>0);
    for(let waited=0;held!==links&&waited<5000;waited+=50)await new Promise(resolve=>setTimeout(resolve,50));
    assert.equal(held,links,"every element that no reference names was given back");
   }finally{proto.elementHandle=original;}
  },options,source);
 });
