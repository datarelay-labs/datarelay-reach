import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Real use (POC APAC, 2026-12-19): [navigate -> ready -> observe] sent as one browser_batch stopped at SURFACE_NOT_OBSERVED
// (document_changed) because the application replaced its document once after the first load (a shell that reloads itself once, after the navigation has settled while the ready step is waiting).
const page=(title,body,script="")=>`<!doctype html><title>${title}</title><h1>${title}</h1>${body}<script>${script}</script>`;
const rows=`<table><tr><th>Case</th></tr><tr><td>Alpha</td></tr><tr><td>Beta</td></tr></table>`;

async function withSite(body,reload=`setTimeout(()=>location.reload(),900);`){
 const hits=[];
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  if(url.pathname==="/cases"){
   // The first document is a shell without the heading the caller waits for; it replaces itself once, after the navigation has
   // settled and while the ready step is waiting. The replacement carries the heading.
   const again=(request.headers.cookie??"").includes("shell=1");
   response.writeHead(200,{"content-type":"text/html",...(again?{}:{"set-cookie":"shell=1; Path=/"})});
   response.end(again?page("Cases",rows):page("Loading","",reload));
   return;
  }
  response.writeHead(200,{"content-type":"text/html"});
  response.end(page("Other",rows));
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),registeredSite:true});
  await tab.goto(origin+"/start");
  await body({tab,ui,origin,hits});
 }finally{await browser.close();server.close();}
}

for(const [name,ready] of [["unaddressed page target",{target:{surface:"page"}}],
  ["the navigated path as target",{target:{surface:"page",path:"/cases"}}]])
 for(const view of ["rows"])
  test(`a batch of navigate, ready and observe(${view}) carries on when the app reloads itself once (${name})`,{timeout:60000},async()=>{
   await withSite(async({ui,hits})=>{
    const result=await ui.batch({steps:[{op:"navigate",args:{surface:"page",path:"/cases"}},{op:"ready",args:{...ready,witnesses:[{role:"heading",name:"Cases"}],wait_ms:3000}},
     {op:"observe",args:{view}}]});
    assert.equal(hits.filter(path=>path==="/cases").length,2,"the shell replaced itself while the batch ran: "+hits);
    assert.equal(result.data.complete,true,JSON.stringify(result).slice(0,900));
   });
  });

test("the same ready on its own still reports the replacement and leaves it to the caller to look again",{timeout:60000},async()=>{
 await withSite(async({tab,ui,hits})=>{
  const navigated=await ui.navigate({surface:"page",path:"/cases"});
  assert.equal(navigated.status,"OK",JSON.stringify(navigated).slice(0,300));
  // The shell reloads itself once the ready step watches the page, whatever the machine is doing meanwhile.
  const on=tab.on.bind(tab);
  const watching=new Promise(resolve=>{tab.on=(event,listener)=>{on(event,listener);if(event==="framenavigated")resolve();return tab;};});
  const pending=ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Cases"}],wait_ms:3000});
  await watching;
  await tab.evaluate(()=>window.reloadShell());
  const result=await pending;
  assert.equal(hits.filter(path=>path==="/cases").length,2,hits.join());
  assert.deepEqual({status:result.status,reason:result.data?.reason},{status:"SURFACE_NOT_OBSERVED",reason:"document_changed"},JSON.stringify(result));
 },`window.reloadShell=()=>{setTimeout(()=>location.reload(),0);};`);
});

// Real use (POC APAC, 2026-12-19): a slow application shell that keeps replacing its document for longer than the ready step may
// wait. The step ran out of time while a replacement was landing and said "document_changed", which reads as if the page had gone
// elsewhere. In a batch the page is still the one asked for: the answer is the ordinary "not ready yet", so the caller waits again.
async function withBusyShell(body){
 const hits=[];
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  if(url.pathname==="/cases"){
   // The first document is quiet long enough for the navigation to settle. Then the shell never finishes: it reloads itself
   // every 150 ms for as long as the ready step waits.
   const again=(request.headers.cookie??"").includes("busy=1");
   response.writeHead(200,{"content-type":"text/html",...(again?{}:{"set-cookie":"busy=1; Path=/"})});
   response.end(page("Loading","",`setTimeout(()=>location.reload(),${again?150:1200});`));
   return;
  }
  response.writeHead(200,{"content-type":"text/html"});
  response.end(page("Other",rows));
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const tab=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),registeredSite:true});
  await tab.goto(origin+"/start");
  await body({tab,ui,origin,hits});
 }finally{await browser.close();server.close();}
}

for(const [name,ready] of [["unaddressed page target",{target:{surface:"page"}}],
  ["the navigated path as target",{target:{surface:"page",path:"/cases"}}]])
 test(`a batch ready that runs out of time while the app keeps replacing its document answers not ready, never document_changed (${name})`,{timeout:60000},async()=>{
  let proven=false;
  for(let attempt=0;attempt<3&&!proven;attempt++){
   await withBusyShell(async({ui,hits})=>{
    const result=await ui.batch({steps:[{op:"navigate",args:{surface:"page",path:"/cases"}},{op:"ready",args:{...ready,witnesses:[{role:"heading",name:"Cases"}],wait_ms:3000}},
     {op:"observe",args:{view:"rows"}}]});
    assert.equal(result.status,"PARTIAL",JSON.stringify(result).slice(0,600));
    // A machine so loaded that the navigation itself was not settled says nothing about the ready step: try again.
    if(result.data.results[0].status!=="OK")return;
    proven=true;
    assert.ok(hits.filter(path=>path==="/cases").length>=3,"the shell kept replacing itself: "+hits);
    const stopped=result.data.results.at(-1);
    assert.equal(stopped.op,"ready",JSON.stringify(result).slice(0,900));
    assert.notEqual(stopped.status,"SURFACE_NOT_OBSERVED",JSON.stringify(stopped).slice(0,600));
    assert.notEqual(stopped.data?.reason,"document_changed",JSON.stringify(stopped).slice(0,600));
   });
  }
  assert.ok(proven,"the navigation settled in none of three attempts");
 });
