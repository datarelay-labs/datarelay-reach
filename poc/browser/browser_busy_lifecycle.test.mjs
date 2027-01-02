// BROWSER_BUSY lifecycle (spec C21: an overlapping action returns BROWSER_BUSY, reads wait). What this pins down: the
// page is held only while an operation really runs, every way an operation ends lets it go, the hold is bounded by the
// browser's own deadline, and a refusal says what holds the page and for how long, so a held operation can be told
// from short overlapping calls without reading the code. Fake page, no browser: the logic under test is the guard.
import {test} from "node:test";
import assert from "node:assert/strict";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

const origin="https://fixture.invalid";
const later=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function session(goto,verify=async()=>({authenticated:true})){
  const page={url:()=>origin+"/home",goto};
  return createBrowserNavigation(page,origin,verify,{effectGate:createEffectGate()});
}
const navigate=(browser,path="/cases")=>browser.navigate({surface:"page",path});

test("a refusal names what holds the page and for how long",async()=>{
  const started=Promise.withResolvers(),done=Promise.withResolvers();
  const browser=session(()=>{started.resolve();return done.promise;});
  const first=navigate(browser);
  await started.promise;
  await later(30);
  const refused=await navigate(browser,"/other");
  assert.equal(refused.status,"BROWSER_BUSY");
  assert.equal(refused.data.busy_by,"action");
  assert.ok(Number.isInteger(refused.data.busy_ms)&&refused.data.busy_ms>=25&&refused.data.busy_ms<5000,JSON.stringify(refused));
  assert.match(refused.data.hint,/reobserve/u);
  done.resolve({ok:()=>true,status:()=>200});
  await first;
});

test("a read that overlaps an action does not hold the page against the next action",async()=>{
  const started=Promise.withResolvers(),done=Promise.withResolvers();
  let calls=0;
  const browser=session(()=>{calls++;if(calls===1){started.resolve();return done.promise;}return Promise.reject(new Error("net::ERR_ABORTED"));});
  const first=navigate(browser);
  await started.promise;
  const reading=browser.snapshot();            // waits behind the action, never refuses it
  done.resolve({ok:()=>true,status:()=>200});
  await first;await reading;
  const next=await navigate(browser,"/again");
  assert.notEqual(next.status,"BROWSER_BUSY",JSON.stringify(next));
  assert.equal(calls,2,"the second action reached the page");
});

test("every way an action ends lets the page go",async()=>{
  const ways={
    "the page rejects":()=>Promise.reject(new Error("net::ERR_CONNECTION_RESET")),
    "the page throws at once":()=>{throw new Error("boom");},
    "the page answers with no response":()=>Promise.resolve(null),
  };
  for(const [name,goto] of Object.entries(ways)){
    let calls=0;
    const browser=session((...args)=>{calls++;return goto(...args);});
    const first=await navigate(browser,"/one");
    assert.notEqual(first.status,"BROWSER_BUSY",name);
    const second=await navigate(browser,"/two");
    assert.notEqual(second.status,"BROWSER_BUSY",name+": the page stayed held after the first call");
    assert.equal(calls,2,name);
  }
});

test("a check that throws lets the page go",async()=>{
  let calls=0;
  const browser=session(()=>{calls++;return Promise.resolve(null);},async()=>{throw new Error("verify unavailable");});
  for(let i=0;i<3;i++){
    const outcome=await navigate(browser,"/n"+i).then(result=>result,()=>({status:"THREW"}));
    assert.notEqual(outcome.status,"BROWSER_BUSY",`call ${i} found the page held`);
  }
});

test("the hold is bounded by the navigation's own deadline",async()=>{
  const seen=[];
  const browser=session((_url,options)=>{seen.push(options.timeout);return Promise.reject(new Error("Timeout "+options.timeout+"ms exceeded"));});
  await navigate(browser);
  assert.equal(seen.length,1);
  assert.ok(Number.isFinite(seen[0])&&seen[0]>0&&seen[0]<=15000,"goto gets a finite timeout of at most 15 s: "+seen[0]);
  assert.notEqual((await navigate(browser,"/next")).status,"BROWSER_BUSY");
});

test("a batch holds the page as a batch, refuses a second batch, and lets go when it ends",async()=>{
  const started=Promise.withResolvers(),done=Promise.withResolvers();
  let calls=0;
  const browser=session(()=>{calls++;if(calls===1){started.resolve();return done.promise;}return Promise.reject(new Error("net::ERR_ABORTED"));});
  const batch=browser.batch({steps:[{op:"navigate",args:{surface:"page",path:"/cases"}}]});
  await started.promise;
  await later(20);
  const action=await navigate(browser,"/other");
  assert.equal(action.status,"BROWSER_BUSY");
  const held=action.data.busy_by;
  assert.ok(held==="batch"||held==="action",JSON.stringify(action));
  const second=await browser.batch({steps:[{op:"navigate",args:{surface:"page",path:"/second"}}]});
  assert.equal(second.status,"BROWSER_BUSY");
  done.resolve({ok:()=>true,status:()=>200});
  await batch;
  const after=await navigate(browser,"/after");
  assert.notEqual(after.status,"BROWSER_BUSY",JSON.stringify(after));
});

test("two actions at once: one runs, the other is refused at once, and a third runs after both",async()=>{
  const started=Promise.withResolvers(),done=Promise.withResolvers();
  let calls=0;
  const browser=session(()=>{calls++;if(calls===1){started.resolve();return done.promise;}return Promise.reject(new Error("net::ERR_ABORTED"));});
  const a=navigate(browser,"/a");
  await started.promise;
  const t0=performance.now();
  const b=await navigate(browser,"/b");
  assert.equal(b.status,"BROWSER_BUSY");
  assert.ok(performance.now()-t0<500,"the refusal is immediate, it never queues");
  done.resolve({ok:()=>true,status:()=>200});
  await a;
  assert.notEqual((await navigate(browser,"/c")).status,"BROWSER_BUSY");
  assert.equal(calls,2,"the refused action never reached the page");
});
