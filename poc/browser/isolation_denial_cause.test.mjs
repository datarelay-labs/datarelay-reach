import test from "node:test";
import assert from "node:assert/strict";
import {protectedBrowserView,setIsolationReporter} from "./playwright_protected_view.mjs";

// P0 diagnosis: a credential-isolation refusal used to carry no trace of which check ended the scan. Every refusal now
// reports one content-free event: a cause word, the stage the scan was in and a few counts. The refusal itself is unchanged.
const refusal={status:"FORBIDDEN",data:{credential_isolation:"unavailable"}};
const fakePage=(locator,frames)=>{
 const main={childFrames:()=>[],waitForLoadState:async()=>{}};
 return {mainFrame:()=>main,frames:frames??(()=>[main]),on:()=>{},locator};
};
const collect=page=>{const events=[];setIsolationReporter(page,event=>events.push(event));return events;};

test("an unreadable main document reports scan_unsettled and still refuses",async()=>{
 const page=fakePage(()=>({count:async()=>{throw Error("boom");},evaluateAll:async()=>5}));
 const events=collect(page);
 assert.deepEqual((await protectedBrowserView(page,{overview:true})).denial,refusal);
 assert.equal(events.length,1,JSON.stringify(events));
 assert.equal(events[0].kind,"isolation_denied");
 assert.equal(events[0].cause,"scan_unsettled");
 assert.equal(events[0].stage,"scan");
 assert.ok(Number.isSafeInteger(events[0].ms)&&events[0].ms>=0);
 assert.equal(JSON.stringify(events[0]).includes("boom"),false,"error text never reaches the event");
});

test("a main document that never answers reports scan_deadline with the stage it was stuck in",async()=>{
 const page=fakePage(()=>({count:()=>new Promise(()=>{}),evaluateAll:async()=>5}));
 const events=collect(page);
 const view=await protectedBrowserView(page,{overview:true,budgetMs:150});
 assert.deepEqual(view.denial,refusal);
 assert.equal(events.length,1,JSON.stringify(events));
 assert.equal(events[0].cause,"scan_deadline");
 assert.equal(events[0].stage,"scan");
 assert.equal(events[0].frames,1);
 assert.ok(events[0].ms>=100&&events[0].ms<2000,String(events[0].ms));
});

test("a frame tree that keeps changing reports tree_unproven",async()=>{
 let n=0;
 const main={childFrames:()=>[],waitForLoadState:async()=>{}};
 // Every enumeration sees a different set of live frames, so the final tree never matches what was read.
 const page={mainFrame:()=>main,frames:()=>[main,{n:n++}],on:()=>{},
  locator:()=>({count:async()=>1,evaluateAll:async()=>5})};
 const events=collect(page);
 const view=await protectedBrowserView(page,{overview:true,loginDominanceK:0,budgetMs:400});
 assert.deepEqual(view.denial,refusal);
 assert.equal(events.length,1,JSON.stringify(events));
 assert.ok(["tree_unproven","scan_unsettled","scan_deadline"].includes(events[0].cause),events[0].cause);
});

test("a view that is proven reports nothing and a page without a reporter behaves as before",async()=>{
 const good=fakePage(()=>({count:async()=>0,evaluateAll:async()=>0}));
 const events=collect(good);
 const view=await protectedBrowserView(good,{overview:true});
 assert.equal(view.denial,undefined);
 assert.deepEqual(events,[]);
 const bare=fakePage(()=>({count:async()=>{throw Error("boom");},evaluateAll:async()=>5}));
 assert.deepEqual((await protectedBrowserView(bare,{overview:true})).denial,refusal);
});

test("a reporter that throws never changes the answer",async()=>{
 const page=fakePage(()=>({count:async()=>{throw Error("boom");},evaluateAll:async()=>5}));
 setIsolationReporter(page,()=>{throw Error("reporter failed");});
 assert.deepEqual((await protectedBrowserView(page,{overview:true})).denial,refusal);
});

test("a page that fails outside the scan reports scan_error",async()=>{
 const page={mainFrame:()=>{throw Error("closed");},frames:()=>[],on:()=>{},locator:()=>({count:async()=>0})};
 const events=collect(page);
 assert.deepEqual((await protectedBrowserView(page,{overview:true})).denial,refusal);
 assert.equal(events.length,1,JSON.stringify(events));
 assert.equal(events[0].cause,"scan_error");
});

// At the deadline the main document is asked once, briefly, what state it is in, so a document that is still loading
// can be told from a renderer that does not answer at all.
test("scan_deadline names the state of the main document: loading, complete or unresponsive",async()=>{
 const hang=()=>({count:()=>new Promise(()=>{}),evaluateAll:async()=>5});
 const withState=evaluate=>{const page=fakePage(hang);page.mainFrame=()=>({childFrames:()=>[],waitForLoadState:async()=>{},evaluate});return page;};
 for(const [evaluate,expected] of [[async()=>"loading","loading"],[async()=>"interactive","interactive"],
   [async()=>"complete","complete"],[()=>new Promise(()=>{}),"unresponsive"],[async()=>{throw Error("gone");},"unresponsive"],
   [async()=>"anything else","unknown"],[undefined,"unknown"]]){
  const page=withState(evaluate);
  const events=collect(page);
  const view=await protectedBrowserView(page,{overview:true,budgetMs:100});
  assert.deepEqual(view.denial,refusal);
  assert.equal(events[0].cause,"scan_deadline");
  assert.equal(events[0].main,expected,String(expected));
 }
});
