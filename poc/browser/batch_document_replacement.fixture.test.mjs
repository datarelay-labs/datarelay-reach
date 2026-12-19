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

async function withSite(body){
 const hits=[];
 const server=http.createServer((request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname);
  if(url.pathname==="/cases"){
   // The first document is a shell without the heading the caller waits for; it replaces itself once, after the navigation has
   // settled and while the ready step is waiting. The replacement carries the heading.
   const again=(request.headers.cookie??"").includes("shell=1");
   response.writeHead(200,{"content-type":"text/html",...(again?{}:{"set-cookie":"shell=1; Path=/"})});
   response.end(again?page("Cases",rows):page("Loading","",`setTimeout(()=>location.reload(),900);`));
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
 await withSite(async({ui,hits})=>{
  const navigated=await ui.navigate({surface:"page",path:"/cases"});
  assert.equal(navigated.status,"OK",JSON.stringify(navigated).slice(0,300));
  const result=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Cases"}],wait_ms:3000});
  assert.equal(hits.filter(path=>path==="/cases").length,2,hits.join());
  assert.deepEqual({status:result.status,reason:result.data?.reason},{status:"SURFACE_NOT_OBSERVED",reason:"document_changed"},JSON.stringify(result));
 });
});
