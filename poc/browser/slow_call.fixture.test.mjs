// Where the time of a slow call went, with a real Chromium: a server that answers late, a page that holds its own thread, and one that asks
// its server for ever. What Reach adds itself is told apart from each of them. The same numbers go to the journal, as counters only.
import {after,before,test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {watchedCall} from "../worker-host/slow_call.mjs";
import {explained} from "../worker-host/diagnostic_words.mjs";

let browser,server,origin;
const pages={
 "/late":{wait:1500,html:"<h1>Late</h1>"},
 "/held":{html:"<h1>Held</h1><script>setTimeout(()=>{const end=Date.now()+1500;while(Date.now()<end);},50)</script>"},
 "/asking":{html:"<h1>Asking</h1><script>setInterval(()=>fetch('/poll'),300)</script>"},
 "/quick":{html:"<h1>Quick</h1>"},"/poll":{html:"."}
};
before(async()=>{
 browser=await chromium.launch();
 server=http.createServer((request,response)=>{
  const page=pages[request.url];
  if(!page)return response.writeHead(404).end();
  setTimeout(()=>{response.writeHead(200,{"content-type":"text/html"});response.end(page.html);},page.wait??0);
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 origin="http://127.0.0.1:"+server.address().port;
});
after(async()=>{await browser?.close();server?.closeAllConnections();server?.close();});

test("a slow call says whose time it was, and what Reach adds itself stays small",{timeout:90000},async t=>{
 const page=await (await browser.newContext()).newPage();
 await page.goto(origin+"/quick");
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),registeredSite:true}),seen={};
 // What this machine needs for a page that keeps nobody waiting: a busy one needs longer for everything.
 const began=performance.now();
 await ui.navigate({surface:"page",path:"/quick"});
 const plain=performance.now()-began;
 for(const path of ["/late","/held","/asking","/quick"]){
  const notes=[],result=await watchedCall("navigate",()=>ui.navigate({surface:"page",path}),{page:()=>page,note:event=>notes.push(explained(event)),slowMs:Math.max(1200,2*plain)});
  assert.equal(result.status,"OK",path+JSON.stringify(result));
  seen[path]=result.data.timing_ms??null;
  if(!result.data.timing_ms){assert.deepEqual(notes,[]);continue;}
  assert.equal(notes.length,1);
  assert.deepEqual(Object.keys(notes[0]).sort(),["kind","loaded","ms","operation","read","response","waited"].filter(key=>Object.hasOwn(notes[0],key)).sort());
 }
 t.diagnostic(JSON.stringify(seen));
 assert.ok(seen["/late"].document_response>=1400,"the server's time is the server's");
 assert.ok(seen["/late"].waiting_for_page>=1400);
 for(const [path,timing] of Object.entries(seen))if(timing){
  const own=timing.total-timing.waiting_for_page;
  assert.ok(own<Math.max(700,2*plain),"what is not the page's: "+path+" "+JSON.stringify(timing));
 }
 assert.equal(seen["/quick"],null,"a quick call says nothing");
 const read=await watchedCall("observe",()=>ui.observe({view:"overview"}),{page:()=>page,slowMs:0});
 assert.ok(read.data.timing_ms.reading<=read.data.timing_ms.total);
 assert.equal(Object.hasOwn(read.data.timing_ms,"document_response"),false,"the document came with an earlier call");
});
