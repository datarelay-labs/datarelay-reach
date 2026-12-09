import assert from "node:assert/strict";
import {createServer} from "node:http";
import test from "node:test";
import {chromium} from "playwright";
import {createOutcomeTracker} from "./outcome_tracker.mjs";

const html=`<!doctype html><meta charset=utf-8><title>t</title><body>
<button id=route>route</button><button id=hash>hash</button><button id=nav>nav</button><button id=dom>dom</button>
<button id=slow>slow</button><button id=noop>noop</button><button id=sse>sse</button><button id=spa>spa</button><ul id=out></ul>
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
