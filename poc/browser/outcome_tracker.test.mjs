import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {createServer} from "node:http";
import test from "node:test";
import {chromium} from "playwright";
import {createOutcomeTracker} from "./outcome_tracker.mjs";
import {createCallTiming,finishCallTiming,measurePhase,runCallTiming,timedStep} from "../mcp/call_timing.mjs";

const html=`<!doctype html><meta charset=utf-8><title>t</title><body>
<button id=route>route</button><button id=hash>hash</button><button id=nav>nav</button><button id=dom>dom</button>
<button id=slow>slow</button><button id=noop>noop</button><button id=sse>sse</button><button id=spa>spa</button><a id=file href="/file">file</a><ul id=out></ul>
<script>
const out=document.getElementById("out");
document.getElementById("route").onclick=()=>history.pushState({},"","/app/next");
document.getElementById("hash").onclick=()=>{location.hash="#section";};
document.getElementById("nav").onclick=()=>{location.href="/second";};
document.getElementById("dom").onclick=()=>{const li=document.createElement("li");li.textContent="x";out.append(li);};
document.getElementById("slow").onclick=()=>fetch("/slow").then(r=>r.text()).then(t=>{const li=document.createElement("li");li.textContent=t;out.append(li);});
document.getElementById("spa").onclick=()=>{fetch("/slow").then(r=>r.text()).then(t=>{const li=document.createElement("li");li.textContent=t;out.append(li);});history.pushState({},"","/app/spa");};
document.getElementById("sse").onclick=()=>{new EventSource("/events");};
</script>`;
async function withPage(run){
 const server=createServer((request,response)=>{
  if(request.url==="/slow"){setTimeout(()=>{response.writeHead(200,{"content-type":"text/plain"});response.end("done");},700);return;}
  if(request.url==="/file"){response.writeHead(200,{"content-type":"application/zip","content-disposition":'attachment; filename="f.zip"'});response.end(Buffer.from([0x50,0x4b,3,4]));return;}
  if(request.url==="/events"){response.writeHead(200,{"content-type":"text/event-stream"});response.write("data: 1\n\n");return;}
  response.writeHead(200,{"content-type":"text/html"});response.end(request.url==="/second"?"<!doctype html><title>second</title><p>second":html);
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({chromiumSandbox:true});
 try{
  const page=await (await browser.newContext()).newPage();
  await page.goto(origin+"/app");
  await run({page,origin,tracker:createOutcomeTracker(page)});
 }finally{await browser.close();server.closeAllConnections?.();await new Promise(resolve=>server.close(resolve));}
}
const act=async(page,tracker,id,options)=>{
 const mark=await tracker.begin();
 await page.click("#"+id);
 return tracker.settle(mark,options);
};

test("a History API route change is a route change, not a document change", async()=>{
 await withPage(async({page,tracker})=>{
  const facts=await act(page,tracker,"route");
  assert.equal(facts.route_changed,true);assert.equal(facts.document_changed,false);
  assert.match(facts.url_after,/\/app\/next$/u);assert.equal(facts.loading,false);
 });
});

test("a hash change stays in the same document and is a route change", async()=>{
 await withPage(async({page,tracker})=>{
  const facts=await act(page,tracker,"hash");
  assert.equal(facts.route_changed,true);assert.equal(facts.document_changed,false);
 });
});

test("a real navigation is a document change", async()=>{
 await withPage(async({page,tracker})=>{
  const facts=await act(page,tracker,"nav");
  assert.equal(facts.document_changed,true);assert.equal(facts.route_changed,false);
  assert.match(facts.url_after,/\/second$/u);assert.equal(facts.loading,false);
 });
});

test("a DOM-only change and a no-op are told apart", async()=>{
 await withPage(async({page,tracker})=>{
  const dom=await act(page,tracker,"dom");
  assert.equal(dom.dom_changed,true);assert.equal(dom.route_changed,false);assert.equal(dom.document_changed,false);
  const none=await act(page,tracker,"noop");
  assert.deepEqual([none.dom_changed,none.route_changed,none.document_changed,none.loading],[false,false,false,false]);
 });
});

test("a slow request keeps the result loading until it finishes or the budget ends", async()=>{
 await withPage(async({page,tracker})=>{
  const early=await act(page,tracker,"slow",{quietMs:400,maxMs:200});
  assert.equal(early.loading,true,"still in flight after the budget");
  await new Promise(resolve=>setTimeout(resolve,900));
  const mark=await tracker.begin();
  const late=await tracker.settle(mark,{quietMs:300,maxMs:2000});
  assert.equal(late.loading,false);
  const full=await act(page,tracker,"slow",{quietMs:300,maxMs:3000});
  assert.equal(full.loading,false);assert.equal(full.dom_changed,true);
 });
});

test("streaming connections do not hold the loading state", async()=>{
 await withPage(async({page,tracker})=>{
  const facts=await act(page,tracker,"sse",{quietMs:300,maxMs:1500});
  assert.equal(facts.loading,false);
  assert.equal(tracker.inFlight(),0);
 });
});

test("dispose detaches the listeners", async()=>{
 await withPage(async({page,tracker})=>{
  tracker.dispose();
  await page.click("#slow");
  assert.equal(tracker.inFlight(),0);
 });
});

test("a navigating frame abandons its own unfinished subresource requests", async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter(),main={},other={};
 page.evaluate=async()=>({origin:1,count:0,idle:1000,loading:false});
 page.url=()=>"https://fixture.invalid/";
 const request=(type,frame)=>({resourceType:()=>type,frame:()=>frame,isNavigationRequest:()=>type==="document"});
 const tracker=createOutcomeTracker(page);
 const image=request("image",main),font=request("font",main),foreign=request("fetch",other),document=request("document",main);
 for(const item of [image,font,foreign,document])page.emit("request",item);
 assert.equal(tracker.inFlight(),4);
 page.emit("framenavigated",main);
 assert.equal(tracker.inFlight(),2,"only the navigating frame's subresources are dropped");
 page.emit("requestfinished",foreign);page.emit("requestfinished",document);
 assert.equal(tracker.inFlight(),0);
 tracker.dispose();
 assert.equal(page.listenerCount("framenavigated"),0);
});

test("main-document status follows the final response and never leaks into a later action",async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter(),origin="https://fixture.invalid";
 let url=origin+"/start",documentUrl=url,epoch=1,sequence=1;
 const responses=new Map([[documentUrl,{sequence,status:200}]]);
 page.url=()=>url;
 page.evaluate=async()=>({origin:epoch,documentUrl,count:0,idle:1000,loading:false});
 const tracker=createOutcomeTracker(page,{
  mainDocumentResponse:address=>address===undefined?{sequence}:responses.get(address)
 });
 const settle=mark=>tracker.settle(mark,{quietMs:0,maxMs:0});
 const respond=(address,status)=>responses.set(address,{sequence:++sequence,status});

 let mark=await tracker.begin();
 url=documentUrl=origin+"/teapot";
 respond(documentUrl,418);
 epoch++;
 const error=await settle(mark);
 assert.equal(error.document_changed,true);
 assert.equal(error.http_status,418);

 mark=await tracker.begin();
 respond(origin+"/redirect",302);
 url=documentUrl=origin+"/final";
 respond(documentUrl,200);
 epoch++;
 assert.equal((await settle(mark)).http_status,200);

 const noop=await settle(await tracker.begin());
 assert.equal(noop.document_changed,false);
 assert.equal(noop.http_status,null);

 mark=await tracker.begin();
 url=origin+"/spa";
 const route=await settle(mark);
 assert.equal(route.route_changed,true);
 assert.equal(route.http_status,null);

 mark=await tracker.begin();
 // A restored document can change the time origin without a fresh response.
 url=documentUrl=origin+"/teapot";
 epoch=2;
 const restored=await settle(mark);
 assert.equal(restored.document_changed,true);
 assert.equal(restored.http_status,null);
 tracker.dispose();
});

test("request quiet holds the settle until a late request has finished and stayed quiet; streams do not count",async()=>{
 const {EventEmitter}=await import("node:events");
 const run=async(requestQuiet,type="fetch")=>{
  const page=new EventEmitter();
  page.evaluate=async()=>({origin:1,count:0,idle:1000,loading:false});
  page.url=()=>"https://fixture.invalid/";
  const tracker=createOutcomeTracker(page);
  const mark=await tracker.begin();
  const late={resourceType:()=>type,frame:()=>({})};
  setTimeout(()=>page.emit("request",late),200);
  setTimeout(()=>page.emit("requestfinished",late),300);
  const facts=await tracker.settle(mark,{quietMs:300,maxMs:3000,requestQuiet});
  tracker.dispose();
  return facts;
 };
 const plain=await run(false);
 assert.ok(plain.waited_ms<250,"without request quiet the settle ends at its own floor, "+plain.waited_ms);
 const quiet=await run(true);
 assert.ok(quiet.waited_ms>=590,"the request ended at 300 ms and must stay quiet for 300 ms, "+quiet.waited_ms);
 assert.equal(quiet.loading,false);
 const stream=await run(true,"eventsource");
 assert.ok(stream.waited_ms>=290&&stream.waited_ms<420,"an event stream is not request activity, "+stream.waited_ms);
});

test("a same-document route change keeps the fetch its click started in flight",async()=>{
 await withPage(async({page,tracker})=>{
  const facts=await act(page,tracker,"spa",{quietMs:300,maxMs:3000,requestQuiet:true});
  assert.equal(facts.route_changed,true);
  assert.equal(facts.document_changed,false);
  assert.ok(facts.waited_ms>=690,"the loader fetch takes 700 ms and the route change must not forget it, "+facts.waited_ms);
  assert.equal(facts.loading,false);
  assert.equal(facts.dom_changed,true,"the fetch result was rendered before the result was reported");
 });
});

test("only a frame that requested a new document abandons its subresource requests",async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter(),main={};
 page.evaluate=async()=>({origin:1,count:0,idle:1000,loading:false});
 page.url=()=>"https://fixture.invalid/";
 const tracker=createOutcomeTracker(page);
 const fetchRequest={resourceType:()=>"fetch",frame:()=>main,isNavigationRequest:()=>false};
 page.emit("request",fetchRequest);
 page.emit("framenavigated",main);
 assert.equal(tracker.inFlight(),1,"a History API or hash change is a framenavigated event without a document request");
 const nav={resourceType:()=>"document",frame:()=>main,isNavigationRequest:()=>true};
 page.emit("request",nav);
 page.emit("framenavigated",main);
 assert.equal(tracker.inFlight(),1,"a real navigation drops the fetch and keeps its own document request");
 page.emit("requestfinished",nav);
 assert.equal(tracker.inFlight(),0);
 // The old document goes on asking until the new one takes its place, and nobody says what became of that (a font that was still wanted).
 const left={resourceType:()=>"document",frame:()=>main,isNavigationRequest:()=>true},other={};
 const late={resourceType:()=>"font",frame:()=>main,isNavigationRequest:()=>false},elsewhere={resourceType:()=>"font",frame:()=>other,isNavigationRequest:()=>false};
 for(const request of [left,late,elsewhere])page.emit("request",request);
 page.emit("requestfinished",left);
 assert.equal(tracker.inFlight(),2);
 page.emit("framenavigated",main);
 assert.equal(tracker.inFlight(),1,"what the document that is gone asked for last is not waited for, and another frame's is");
 page.emit("requestfinished",elsewhere);
 const own={resourceType:()=>"font",frame:()=>main,isNavigationRequest:()=>false};
 page.emit("request",own);
 assert.equal(tracker.inFlight(),1,"what the new document asks for is");
 page.emit("requestfinished",own);
 // A navigation that fails or is cancelled must not leave the frame marked for the next same-document change.
 const failed={resourceType:()=>"document",frame:()=>main,isNavigationRequest:()=>true};
 const again={resourceType:()=>"fetch",frame:()=>main,isNavigationRequest:()=>false};
 page.emit("request",failed);page.emit("requestfailed",failed);
 page.emit("request",again);page.emit("framenavigated",main);
 assert.equal(tracker.inFlight(),1);
 tracker.dispose();
});

test("requests that keep coming leave the result loading when the budget ends",async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter();
 page.evaluate=async()=>({origin:1,count:0,idle:1000,loading:false});
 page.url=()=>"https://fixture.invalid/";
 const tracker=createOutcomeTracker(page);
 const mark=await tracker.begin();
 // A poller that starts and finishes a request every 250 ms never leaves 400 ms of quiet.
 const timer=setInterval(()=>{const poll={resourceType:()=>"fetch",frame:()=>({}),isNavigationRequest:()=>false};page.emit("request",poll);setTimeout(()=>page.emit("requestfinished",poll),40);},250);
 try{
  const facts=await tracker.settle(mark,{quietMs:400,maxMs:1200,requestQuiet:true});
  assert.equal(facts.loading,true,"the page was not quiet when the budget ended");
 }finally{clearInterval(timer);tracker.dispose();}
});

test("a link answered with a file ends the destination wait once the download starts",async()=>{
 await withPage(async({page,origin,tracker})=>{
  const mark=await tracker.begin();
  const download=page.waitForEvent("download");
  await page.click("#file",{noWaitAfter:true});
  const settled=await tracker.settleDestination(mark,{maxMs:5000,dispatchMs:0,matches:url=>url===origin+"/file"});
  await download;
  assert.equal(settled.outcome,"outcome_unverified");
  assert.equal(settled.facts.url_after,origin+"/app");
  assert.ok(settled.facts.waited_ms<2500,JSON.stringify(settled.facts));
 });
});

test("C24 frame evidence and a completed app request settle a DOM change without the quiet floor",async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter();
 let count=0,clock=1000;
 page.url=()=>"https://fixture.invalid/";
 page.evaluate=async code=>({origin:1,count,lastMutation:clock,idle:0,loading:false,
  ...(code.includes("requestAnimationFrame")?{surface:{document:true,stable:true}}:{})});
 const tracker=createOutcomeTracker(page,{now:()=>clock});
 try{
  const mark=await tracker.begin();
  const request={resourceType:()=>"fetch",url:()=>page.url()};
  page.emit("request",request);
  page.emit("requestfinished",request);
  clock++;
  count++;
  const facts=await tracker.settle(mark,{maxMs:100,requestQuiet:true});
  assert.equal(facts.dom_changed,true);
  assert.equal(facts.loading,false);
 }finally{tracker.dispose();}
});

test("C24 frame evidence cannot settle an address behind a pending main-frame navigation",async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter(),main={};
 page.url=()=>"https://fixture.invalid/";
 page.mainFrame=()=>main;
 page.evaluate=async()=>({origin:1,count:0,idle:1000,loading:false,surface:{document:true,stable:true}});
 const tracker=createOutcomeTracker(page);
 try{
  const mark=await tracker.begin();
  const request={resourceType:()=>"document",isNavigationRequest:()=>true,frame:()=>main};
  page.emit("request",request);
  const result=await tracker.settleDestination(mark,{matches:()=>true,maxMs:20,dispatchMs:0,waitForReady:true});
  assert.equal(result.facts.loading,true);
  assert.equal(result.outcome,"destination_reached");
 }finally{tracker.dispose();}
});

test("C24 stable frames alone cannot settle a click with an unobserved effect",async()=>{
 const {EventEmitter}=await import("node:events");
 const page=new EventEmitter();
 page.url=()=>"https://fixture.invalid/";
 page.evaluate=async code=>{
  const frames=code.includes("requestAnimationFrame");
  if(frames)await new Promise(resolve=>setImmediate(resolve));
  return {origin:1,count:0,idle:1000,loading:false,
   ...(frames?{surface:{document:true,stable:true}}:{})};
 };
 const tracker=createOutcomeTracker(page);
 try{
  const mark=await tracker.begin();
  const facts=await tracker.settle(mark,{maxMs:450,requestQuiet:true});
  assert.equal(facts.dom_changed,false);
  assert.equal(facts.loading,true);
 }finally{tracker.dispose();}
});

test("a delayed application render survives an incidental click mutation",async()=>{
 await withPage(async({page,tracker})=>{
  await page.evaluate(()=>{
   document.querySelector("#dom").onclick=event=>{
    event.currentTarget.classList.add("pressed");
    setTimeout(()=>document.querySelector("#out").textContent="Real result",300);
   };
  });
  const facts=await act(page,tracker,"dom");
  assert.equal(facts.loading,false);
  assert.equal(await page.locator("#out").textContent(),"Real result");
 });
});

test("a renderer without animation frames can settle using quiet probes",async()=>{
 await withPage(async({page,tracker})=>{
  await page.evaluate(()=>{window.requestAnimationFrame=()=>0;});
  const facts=await act(page,tracker,"dom",{maxMs:1500});
  assert.equal(facts.dom_changed,true);
  assert.equal(facts.loading,false);
 });
});

test("a pre-existing infinite transform animation does not hold a click open",async()=>{
 await withPage(async({page,tracker})=>{
  await page.locator("#noop").evaluate(async node=>{
   await node.animate([{transform:"rotate(0deg)"},{transform:"rotate(360deg)"}],{duration:1000,iterations:Infinity}).ready;
  });
  const facts=await act(page,tracker,"dom",{maxMs:1500});
  assert.equal(facts.dom_changed,true);
  assert.equal(facts.loading,false);
 });
});

test("a finished navigation that did not commit clears only the latest request",async()=>{
 const {EventEmitter}=await import("node:events");
 const frame={},page=Object.assign(new EventEmitter(),{
  mainFrame:()=>frame,url:()=>"https://fixture.invalid/",
  evaluate:async()=>({origin:1,count:0,idle:1000,loading:false})
 });
 const tracker=createOutcomeTracker(page);
 try{
  const navigation=()=>({resourceType:()=>"document",isNavigationRequest:()=>true,frame:()=>frame,
   response:async()=>({status:()=>204})});
  const earlier=navigation(),latest=navigation();
  page.emit("request",earlier);
  page.emit("request",latest);
  page.emit("requestfinished",earlier);
  assert.equal((await tracker.readiness()).navigation,true);
  page.emit("requestfinished",latest);
  await Promise.resolve();
  assert.equal((await tracker.readiness()).navigation,false);
 }finally{tracker.dispose();}
});

test("settle reports a page closed during a wait",async()=>{
 const {EventEmitter}=await import("node:events");
 let closed=false;
 const page=Object.assign(new EventEmitter(),{
  url:()=>"https://fixture.invalid/",isClosed:()=>closed,
  evaluate:async()=>({origin:1,count:0,idle:1000,loading:false})
 });
 const tracker=createOutcomeTracker(page);
 try{
  const mark=await tracker.begin();
  setImmediate(()=>{closed=true;page.emit("close");});
  const facts=await tracker.settle(mark,{maxMs:1500});
  assert.equal(facts.page_closed,true);
  assert.equal(facts.loading,null);
 }finally{tracker.dispose();}
});

test("an incidental DOM mutation does not confirm an effect within a short action budget",async()=>{
 const {EventEmitter}=await import("node:events");
 let count=0;
 const page=Object.assign(new EventEmitter(),{
  url:()=>"https://fixture.invalid/",
  evaluate:async code=>{
   const frames=code.includes("requestAnimationFrame");
   if(frames)await new Promise(resolve=>setImmediate(resolve));
   return {origin:1,count,idle:0,loading:false,...(frames?{surface:{stable:true}}:{})};
  }
 });
 const tracker=createOutcomeTracker(page);
 try{
  const mark=await tracker.begin();
  count++;
  const facts=await tracker.settle(mark,{maxMs:80});
  assert.equal(facts.dom_changed,true);
  assert.equal(facts.loading,true);
  assert.equal((await tracker.readiness()).confirmedEffect,false);
 }finally{tracker.dispose();}
});

test("explicit navigation keeps observing a newly committed document during quiet",async()=>{
 const {EventEmitter}=await import("node:events");
 const main={};
 let count=0,epoch=1,now=1000,url="https://fixture.invalid/start";
 const page=Object.assign(new EventEmitter(),{
  mainFrame:()=>main,url:()=>url,
  evaluate:async()=>({origin:epoch,count,idle:1000,loading:false,surface:{stable:true}})
 });
 const tracker=createOutcomeTracker(page,{now:()=>now});
 try{
  const mark=await tracker.begin();
  url="https://fixture.invalid/destination";
  epoch++;
  page.emit("framenavigated",main);
  const render=setTimeout(()=>{
   count++;
   now+=500;
   page.emit("load");
  },25);
  try{
   const result=await tracker.settleDestination(mark,{matches:()=>true,maxMs:500,dispatchMs:0,waitForReady:true});
   assert.equal(result.outcome,"content_ready");
   assert.equal(count,1);
  }finally{clearTimeout(render);}
 }finally{tracker.dispose();}
});

async function rendererProbe({frames,animations=[]}){
 const {EventEmitter}=await import("node:events");
 const {runInNewContext}=await import("node:vm");
 const page=Object.assign(new EventEmitter(),{
  url:()=>"https://fixture.invalid/",
  evaluate:async code=>runInNewContext(code,{
   window:{},performance,innerHeight:100,innerWidth:100,setTimeout,clearTimeout,
   requestAnimationFrame:frames?callback=>setImmediate(callback):()=>0,
   cancelAnimationFrame:clearImmediate,
   MutationObserver:class {observe(){}},
   document:{
    readyState:"complete",visibilityState:"visible",images:[],querySelectorAll:()=>[],
    getAnimations:()=>animations
   }
  })
 });
 const tracker=createOutcomeTracker(page);
 try{return await tracker.readiness({maxMs:200});}
 finally{tracker.dispose();}
}

test("C33 activity remains readable without a location in the page context",async()=>{
 const signals=await rendererProbe({frames:true});
 assert.ok(signals.activity);
 assert.equal(signals.activity.address,undefined);
});

test("a suspended frame produces a readable surface probe",async()=>{
 const signals=await rendererProbe({frames:false});
 assert.equal(signals.surface?.framesAvailable,false);
 assert.equal(signals.activity?.loading,false);
});

test("the readiness probe counts an infinite transform on a visible element",async()=>{
 const target={getBoundingClientRect:()=>({width:10,height:10,top:0,left:0,right:10,bottom:10}),checkVisibility:()=>true};
 const effect={target,getComputedTiming:()=>({endTime:Infinity}),getKeyframes:()=>[{transform:"rotate(0deg)"}]};
 const signals=await rendererProbe({frames:true,animations:[{playState:"running",effect}]});
 assert.equal(signals.surface?.moving,true);
 assert.equal(signals.stable,false);
});

test("C24 navigation readiness waits while an unnamed infinite loader is moving",async()=>{
 await withPage(async({page,origin,tracker})=>{
  await page.route("**/loading",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
   <style>@keyframes spin{to{transform:rotate(360deg)}} #loader{animation:spin 1s linear infinite}</style>
   <p id="loader">Working</p>`}));
  const mark=await tracker.begin();
  await page.goto(origin+"/loading");
  const result=await tracker.settleDestination(mark,{maxMs:900,dispatchMs:0,
   matches:url=>url===origin+"/loading",waitForReady:true});
  assert.equal(result.outcome,"destination_reached");
  assert.equal(result.facts.loading,true);
 });
});

test("C24 navigation quiet ignores repeating third-party stylesheet requests",async()=>{
 await withPage(async({page,origin,tracker})=>{
  let styles=0;
  const start=Promise.withResolvers();
  await page.route("http://styles.fixture.invalid/**",route=>{
   assert.equal(route.request().resourceType(),"stylesheet");
   if(++styles===1)start.resolve();
   return route.fulfill({contentType:"text/css",body:""});
  });
  await page.route("**/beacons",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
   <h1>Report</h1><style></style><script>
   const sheet=document.querySelector("style").sheet;
   let n=0;
   setInterval(()=>{
    if(sheet.cssRules.length)sheet.deleteRule(0);
    sheet.insertRule('@import url("http://styles.fixture.invalid/s'+ ++n +'.css");',0);
   },100);
   </script>`}));
  const mark=await tracker.begin();
  await page.goto(origin+"/beacons");
  await start.promise;
  const result=await tracker.settleDestination(mark,{maxMs:1200,dispatchMs:0,
   matches:url=>url===origin+"/beacons",waitForReady:true});
  assert.ok(styles>=3,"stylesheet traffic continued during navigation settle");
  assert.equal(result.outcome,"content_ready");
  assert.equal(result.facts.loading,false);
 });
});

test("C24 a small Chromium document commit abandons an XHR even when finish arrives first",async()=>{
 await withPage(async({page,origin})=>{
  // Deliver the real browser's events in the audited order and omit the old
  // XHR's abort event, which is not guaranteed to reach the tracker.
  const events=Object.assign(new EventEmitter(),{
   url:()=>page.url(),mainFrame:()=>page.mainFrame(),evaluate:code=>page.evaluate(code)
  });
  const tracker=createOutcomeTracker(events);
  try{
   const started=page.waitForRequest(request=>request.url()===origin+"/held");
   await page.route("**/held",()=>{});
   await page.evaluate(()=>{const xhr=new XMLHttpRequest();xhr.open("GET","/held");xhr.send();});
   events.emit("request",await started);
   const mark=await tracker.begin();
   const commit=page.waitForEvent("framenavigated",frame=>frame===page.mainFrame());
   const finished=page.waitForEvent("requestfinished",request=>request.url()===origin+"/second");
   const response=await page.goto(origin+"/second");
   events.emit("request",response.request());
   events.emit("requestfinished",await finished);
   events.emit("framenavigated",await commit);
   assert.equal(tracker.inFlight(),0);
   const settled=await tracker.settleDestination(mark,{maxMs:1000,dispatchMs:0,
    matches:url=>url===origin+"/second",waitForReady:true});
   assert.equal(settled.outcome,"content_ready");
  }finally{tracker.dispose();}
 });
});

test("C24 an entrance that starts at zero opacity is moving",async()=>{
 const target={getBoundingClientRect:()=>({width:10,height:10,top:0,left:0,right:10,bottom:10}),
  checkVisibility:({opacityProperty})=>!opacityProperty};
 const effect={target,getComputedTiming:()=>({endTime:1000}),getKeyframes:()=>[{opacity:0},{opacity:1}]};
 const signals=await rendererProbe({frames:true,animations:[{playState:"running",effect}]});
 assert.equal(signals.surface?.moving,true);
 assert.equal(signals.stable,false);
});

test("C24 the tracker only confirms a mutation that follows the completed request",async()=>{
 const page=new EventEmitter();
 let clock=1000,count=0,lastMutation=clock;
 page.url=()=>"https://fixture.invalid/";
 page.evaluate=async code=>{
  const frames=code.includes("requestAnimationFrame");
  if(frames)await new Promise(resolve=>setImmediate(resolve));
  return {origin:1,count,lastMutation,idle:clock-lastMutation,loading:false,
   ...(frames?{surface:{stable:true}}:{})};
 };
 const tracker=createOutcomeTracker(page,{now:()=>clock});
 try{
  const mark=await tracker.begin();
  count++;
  lastMutation=++clock;
  const request={resourceType:()=>"fetch",url:()=>page.url()};
  page.emit("request",request);
  clock++;
  page.emit("requestfinished",request);
  const facts=await tracker.settle(mark,{maxMs:45,requestQuiet:true});
  assert.equal(facts.loading,true);
  assert.equal((await tracker.readiness()).confirmedEffect,false);
 }finally{tracker.dispose();}
});

test("C24 document finish does not clear a pending commit or spare abandoned requests",async()=>{
 const frame={},page=Object.assign(new EventEmitter(),{
  mainFrame:()=>frame,url:()=>"https://fixture.invalid/",
  evaluate:async()=>({origin:1,count:0,idle:1000,loading:false})
 });
 const tracker=createOutcomeTracker(page);
 try{
  const xhr={resourceType:()=>"xhr",frame:()=>frame};
  const document={resourceType:()=>"document",isNavigationRequest:()=>true,frame:()=>frame,
   response:async()=>({status:()=>200})};
  page.emit("request",xhr);
  page.emit("request",document);
  page.emit("requestfinished",document);
  assert.equal((await tracker.readiness()).navigation,true);
  page.emit("framenavigated",frame);
  assert.equal(tracker.inFlight(),0);
 }finally{tracker.dispose();}
});

test("C24 navigation quiet uses application requests",async()=>{
 const frame={},page=Object.assign(new EventEmitter(),{
  mainFrame:()=>frame,url:()=>"https://fixture.invalid/",
  evaluate:async()=>({origin:1,count:0,idle:1000,loading:false,surface:{stable:true}})
 });
 let clock=1000;
 const tracker=createOutcomeTracker(page,{now:()=>clock});
 try{
  const mark=await tracker.begin();
  const beacon={resourceType:()=>"stylesheet",url:()=>"https://third-party.invalid/beacon"};
  const traffic=setInterval(()=>{
   clock+=100;
   page.emit("request",beacon);
   page.emit("requestfinished",beacon);
  },15);
  try{
   const result=await tracker.settleDestination(mark,{maxMs:250,dispatchMs:0,
    matches:()=>true,waitForReady:true});
   assert.equal(result.outcome,"content_ready");
  }finally{clearInterval(traffic);}
 }finally{tracker.dispose();}
});

test("C24 action settle keeps waiting for an infinite animation started by the dispatch",async()=>{
 await withPage(async({page,tracker})=>{
  await page.locator("#dom").evaluate(button=>{
   button.addEventListener("click",()=>document.querySelector("#out").animate(
    [{transform:"rotate(0deg)"},{transform:"rotate(360deg)"}],{duration:1000,iterations:Infinity}));
  });
  const facts=await act(page,tracker,"dom",{maxMs:1200});
  assert.equal(facts.loading,true);
 });
});

function expectedFixture({visible=false, framesAvailable=true}={}){
 const page=new EventEmitter(),main={};
 let count=0,idle=0,clock=1000;
 const heading={role:"heading",name:"Saved"};
 page.url=()=>"https://fixture.invalid/";
 page.mainFrame=()=>main;
 page.evaluate=async code=>{
  const frames=code.includes("requestAnimationFrame");
  if(frames)await new Promise(resolve=>setImmediate(resolve));
  return {origin:1,count,idle,domLoaded:true,loading:false,
   ...(frames?{surface:{stable:true,framesAvailable}}:{})};
 };
 const tracker=createOutcomeTracker(page,{now:()=>clock});
 return {page,main,tracker,heading,
  expect:{witnesses:[heading],measure:async()=>[{absent:!visible,ready:visible}],inScope:()=>true},
  render(){visible=true;count++;},
  quiet(){idle=500;clock+=500;}
 };
}

test("C25 fake newly visible witness settles without confirming an effect",async()=>{
 const {tracker,expect,render}=expectedFixture();
 try{
  const mark=await tracker.begin(expect);
  render();
  const facts=await tracker.settle(mark,{maxMs:100,requestQuiet:true});
  assert.equal(facts.expected,true);
  assert.equal(facts.loading,false);
  assert.equal(facts.dom_changed,true);
  assert.equal((await tracker.readiness()).confirmedEffect,false);
 }finally{tracker.dispose();}
});

test("C25 fake a pre-existing witness or pending navigation cannot accelerate settle",async()=>{
 for(const alreadyPresent of [true,false]){
  const {tracker,expect,render,heading,page,main}=expectedFixture({visible:alreadyPresent});
  try{
   const mark=await tracker.begin(expect);
   if(!alreadyPresent){
    page.emit("request",{resourceType:()=>"document",isNavigationRequest:()=>true,frame:()=>main});
    render();
   }
   const facts=await tracker.settle(mark,{maxMs:35,requestQuiet:true});
   assert.equal(facts.expected,false);
   assert.deepEqual(facts.unmet_witnesses,[heading]);
   assert.equal(facts.loading,true);
  }finally{tracker.dispose();}
 }
});

test("C25 fake navigation accepts quiet probes when frames are unavailable",async()=>{
 const {tracker,expect,render,quiet,page}=expectedFixture({framesAvailable:false});
 try{
  const mark=await tracker.begin(expect);
  render();
  quiet();
  const result=await tracker.settleDestination(mark,{matches:url=>url===page.url(),maxMs:150,dispatchMs:0,waitForReady:true});
  assert.equal(result.outcome,"expected_result");
  assert.equal(result.facts.expected,true);
 }finally{tracker.dispose();}
});

// Real timers, so each case is told apart by when it ends. The right and the wrong ending of a case used to lie 25 to 45 ms
// apart, less than one pause of a busy host (217 ms once, against a limit of 205). They are now 180 ms and more apart, with
// the limit between them: a wait counted from the settle instead of the dispatch ends at 860, a missed witness at 1040.
for(const destination of [false,true]){
 for(const [label,waitMs,maxMs,delay,expected,minElapsed,maxElapsed] of [
  ["usual quiet exit",undefined,1280,560,false,0,400],
  ["late witness",1040,1280,560,true,540,900],
  ["dispatch-relative expiry",680,1280,null,false,660,800],
  ["shorter overall deadline",1040,220,null,false,380,860]
 ]){
  test("C35 fake "+label+" (destination="+destination+")",async()=>{
   const {tracker,expect,heading,render,quiet}=expectedFixture();
   const mark=await tracker.begin(waitMs===undefined?expect:{...expect,wait_ms:waitMs});
   const started=performance.now();
   quiet();
   const renderTimer=delay===null?null:setTimeout(render,delay);
   try{
    if(delay===null)await new Promise(resolve=>setTimeout(resolve,180));
    const facts=destination?
     (await tracker.settleDestination(mark,{matches:()=>true,maxMs,dispatchMs:0,waitForReady:true})).facts:
     await tracker.settle(mark,{quietMs:20,maxMs});
    const elapsed=performance.now()-started;
    assert.equal(facts.expected,expected);
    assert.deepEqual(facts.unmet_witnesses,expected?undefined:[heading]);
    assert.equal(Object.hasOwn(facts,"wait_ms"),false);
    assert.ok(elapsed>=minElapsed&&elapsed<maxElapsed,elapsed);
   }finally{clearTimeout(renderTimer);tracker.dispose();}
  });
 }
}

for(const [cause,{request=false,requestQuiet=false,images=false,idle=1000,quietMs,expect=false}] of [
 ["settle_requests",{request:true,requestQuiet:true,images:true,idle:0}],
 ["settle_request_quiet",{requestQuiet:true,idle:0}],
 ["settle_content",{images:true,idle:0}],
 ["settle_deferred",{idle:0}],
 ["settle_quiet",{idle:0,quietMs:100}],
 ["settle_witness",{quietMs:0,expect:true}]
]){
 test("C35 attributes the settle interval to "+cause,async()=>{
  const page=new EventEmitter();
  const activity={origin:1,count:0,idle,loading:false,domLoaded:true};
  page.url=()=>"https://fixture.invalid/";
  page.evaluate=async code=>{
   if(!code.includes("requestAnimationFrame"))return activity;
   await new Promise(resolve=>setTimeout(resolve,5));
   return {...activity,surface:{stable:true,framesAvailable:true,images}};
  };
  const tracker=createOutcomeTracker(page);
  try{
   const mark=await tracker.begin(expect?{
    witnesses:[{role:"heading",name:"Result"}],wait_ms:100,
    measure:async()=>[{absent:true,ready:false}],
    inScope:()=>true
   }:undefined);
   if(request)page.emit("request",{resourceType:()=>"fetch"});
   const call=createCallTiming();
   const step=await runCallTiming(call,()=>timedStep(()=>measurePhase("page_settle",
    ()=>tracker.settle(mark,{maxMs:45,quietMs,requestQuiet}))));
   const phases=finishCallTiming(call).phase_ms;
   const causes=Object.entries(phases).filter(([name])=>name.startsWith("settle_"));
   assert.ok(phases[cause]>phases.page_settle/2,JSON.stringify(phases));
   assert.ok(causes.reduce((sum,[,ms])=>sum+ms,0)<=phases.page_settle,JSON.stringify(phases));
   assert.deepEqual(Object.keys(step.phase_ms),["browser_dispatch","page_settle"]);
  }finally{tracker.dispose();}
 });
}

test("C35 destination wait attributes request and witness intervals without overlap",async()=>{
 const {tracker,expect,quiet,page,render}=expectedFixture();
 const mark=await tracker.begin({...expect,wait_ms:300});
 const request={resourceType:()=>"fetch"};
 page.emit("request",request);
 const timer=setTimeout(()=>{
  page.emit("requestfinished",request);
  quiet();
 },30);
 const renderTimer=setTimeout(render,150);
 try{
  quiet();
  const call=createCallTiming();
  const {facts}=await runCallTiming(call,()=>measurePhase("page_settle",()=>tracker.settleDestination(mark,{
   matches:()=>true,maxMs:300,dispatchMs:0,waitForReady:true
  })));
  assert.equal(facts.expected,true);
  const phases=finishCallTiming(call).phase_ms;
  assert.ok(phases.settle_requests>0&&phases.settle_witness>0,JSON.stringify(phases));
  const total=Object.entries(phases).filter(([name])=>name.startsWith("settle_")).reduce((sum,[,ms])=>sum+ms,0);
  assert.ok(total<=phases.page_settle,JSON.stringify(phases));
 }finally{clearTimeout(timer);clearTimeout(renderTimer);tracker.dispose();}
});
