import test from "node:test";
import assert from "node:assert/strict";
import {protectedBrowserView,setIsolationReporter,setNavigationProbe} from "./playwright_protected_view.mjs";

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
 const silent=()=>new Promise(()=>{});
 for(const [evaluate,expected] of [[async()=>"loading","loading"],[async()=>"interactive","interactive"],
   [async()=>"complete","complete"],[silent,"unresponsive"],[async()=>{throw Error("gone");},"unresponsive"],
   [async()=>"anything else","unknown"],[undefined,"unknown"]]){
  const page=withState(evaluate);
  const events=collect(page);
  const view=await protectedBrowserView(page,{overview:true,budgetMs:100});
  // A main document that does not answer is busy; one that cannot be asked at all is gone.
  const busy=evaluate===silent;
  if(busy){
   assert.equal(view.denial.status,"STILL_LOADING");assert.equal(view.denial.data.reason,"page_busy");
   assert.ok(Number.isInteger(view.denial.data.busy_ms)&&view.denial.data.busy_ms>=100,JSON.stringify(view.denial));
  }else assert.deepEqual(view.denial,expected==="unresponsive"?{status:"BROWSER_UNAVAILABLE",data:{reason:"page_unresponsive"}}:refusal,String(expected));
  assert.equal(view.entries,undefined);
  assert.equal(view.loginPage,undefined);
  assert.equal(events.length,1);
  assert.equal(events[0].cause,"scan_deadline");
  assert.equal(events[0].main,expected,String(expected));
 }
});

// C29: a page that keeps replacing its document leaves every one of them too little time to answer. Under load such a page was
// reported as one that does not answer, which tells the caller to wait or reopen the browser. Only one document that was left
// alone and still did not answer is that.
test("a main document that has only just replaced another is not called unresponsive",async()=>{
 const main={childFrames:()=>[],waitForLoadState:async()=>{},url:()=>"https://fixture.invalid/"+Math.random(),evaluate:()=>new Promise(()=>{})};
 const listeners=[];
 const page={mainFrame:()=>main,frames:()=>[main],on:(event,fn)=>{if(event==="framenavigated")listeners.push(fn);},
   locator:()=>({count:()=>new Promise(()=>{}),evaluateAll:async()=>5})};
 const events=collect(page),navigated=()=>listeners.forEach(fn=>fn(main));
 const churning=protectedBrowserView(page,{overview:true,budgetMs:400});
 const timer=setInterval(navigated,60);
 try{assert.deepEqual((await churning).denial,refusal);}finally{clearInterval(timer);}
 assert.equal(events[0].cause,"scan_deadline");assert.equal(events[0].main,"unresponsive");
 // The page stops changing and this one document does not answer for as long as any frame is given.
 navigated();
 const {status,data}=(await protectedBrowserView(page,{overview:true,budgetMs:1600})).denial;
 assert.deepEqual([status,data.reason],["STILL_LOADING","page_busy"]);
});

// P0 root cause (reproduced with a real browser in document_loading.fixture.test.mjs): while the main frame waits for the
// response headers of the next document, every read of the old one waits as well. The scan ran out of budget and the
// refusal said the sign-in check was unavailable. It now says the document is loading, still reads nothing, and the
// stricter wording stays for a document that is not navigating. The page's network tracker is the source of the fact.
const loadingRefusal={status:"STILL_LOADING",data:{reason:"document_loading",credential_isolation:"unavailable"}};
const hung=()=>({count:()=>new Promise(()=>{}),evaluateAll:async()=>5});
test("a main document that waits for the next document is reported as loading, not as unavailable isolation",async()=>{
 const page=fakePage(hung);
 const events=collect(page);
 setNavigationProbe(page,()=>7);
 const view=await protectedBrowserView(page,{overview:true,budgetMs:120});
 assert.deepEqual(view.denial,loadingRefusal);
 assert.equal(events.length,1,JSON.stringify(events));
 assert.equal(events[0].cause,"navigation_pending");
 assert.equal(view.entries,undefined,"nothing is read while the document is loading");
 assert.equal(view.loginPage,undefined);
});
test("while the document is not navigating a hung read is the plain isolation refusal",async()=>{
 for(const probe of [()=>false,()=>undefined,()=>true,()=>{throw Error("tracker gone");},null]){
  const page=fakePage(hung);
  const events=collect(page);
  setNavigationProbe(page,probe);
  assert.deepEqual((await protectedBrowserView(page,{overview:true,budgetMs:120})).denial,refusal);
  assert.equal(events[0].cause,"scan_deadline");
 }
});
test("a page that is navigating but reads fine is read: loading only explains a refusal, it never causes one",async()=>{
 const page=fakePage(()=>({count:async()=>0,evaluateAll:async()=>0}));
 setNavigationProbe(page,()=>7);
 const view=await protectedBrowserView(page,{overview:true});
 assert.equal(view.denial,undefined);
});
test("a page whose navigation keeps changing keeps the plain refusal; a navigation that began after the scan did is still one document",async()=>{
 let n=0;
 const reloading=fakePage(hung);
 const events=collect(reloading);
 setNavigationProbe(reloading,()=>++n);
 assert.deepEqual((await protectedBrowserView(reloading,{overview:true,budgetMs:120})).denial,refusal);
 assert.equal(events[0].cause,"scan_deadline");
 let late=undefined;
 const started=fakePage(hung);
 setNavigationProbe(started,()=>late);
 const pending=protectedBrowserView(started,{overview:true,budgetMs:120});
 late=3;
 assert.deepEqual((await pending).denial,loadingRefusal);
});
test("only a read that never answered is loading: an unreadable or ever-changing page and an error outside the scan keep the plain refusal",async()=>{
 const unreadable=fakePage(()=>({count:async()=>{throw Error("boom");},evaluateAll:async()=>5}));
 setNavigationProbe(unreadable,()=>7);
 assert.deepEqual((await protectedBrowserView(unreadable,{overview:true})).denial,refusal);
 const broken={mainFrame:()=>{throw Error("closed");},frames:()=>[],on:()=>{},locator:()=>({count:async()=>0})};
 setNavigationProbe(broken,()=>7);
 assert.deepEqual((await protectedBrowserView(broken,{overview:true})).denial,refusal);
});
