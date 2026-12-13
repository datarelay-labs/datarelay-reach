import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

// C32 (Issue #2 P1-01, N-14): a web application often rewrites the address it was sent to inside the same page path: it adds
// default parameters (/cases -> /cases?status=open) or renames them (?view=cm -> ?fs=1&tf=cm). Reach reported both as
// wrong_destination, and an absolute-URL navigate that the site redirected inside its own path came back SURFACE_NOT_OBSERVED.
// Added parameters are the destination; renamed ones are not proof either way, so they are reported as unverified with the
// rewrite named, never as a wrong destination. A different path is still a wrong destination.
const shell=(title,body,script="")=>`<!doctype html><meta charset=utf-8><title>${title}</title><body>${body}<script>${script}</script>`;
const pages={
 "/start":shell("Start",'<h1>Start</h1><a id="spa" href="/cases">Cases</a> <a id="full" href="/cases">Cases full</a> <a href="/compose?view=cm">Compose</a> <a id="away" href="/cases">Cases away</a>',
  `document.getElementById("spa").onclick=e=>{e.preventDefault();history.pushState({},"","/cases?status=open");document.querySelector("h1").textContent="All open cases";};
document.getElementById("away").onclick=e=>{e.preventDefault();history.pushState({},"","/elsewhere");document.querySelector("h1").textContent="Elsewhere";};`),
 "/cases":shell("Cases","<h1>All open cases</h1>"),
 "/compose":shell("Compose","<h1>New message</h1>")
};
const foreign={origin:null};
async function withSite(body){
 const {key,cert}=await createRelayCertificate();
 const server=https.createServer({key,cert},(request,response)=>{
  const url=new URL(request.url,"https://fixture.invalid");
  if(url.pathname==="/cases"&&!url.searchParams.has("status")){response.writeHead(302,{location:"/cases?status=open"});response.end();return;}
  if(url.pathname==="/out"&&foreign.origin){response.writeHead(302,{location:foreign.origin+"/cases"});response.end();return;}
  if(url.pathname==="/cases"&&url.searchParams.get("status")==="closed"){response.writeHead(302,{location:"/cases?status=open"});response.end();return;}
  if(url.pathname==="/compose"&&url.searchParams.get("view")==="cm"){response.writeHead(302,{location:"/compose?fs=1&tf=cm"});response.end();return;}
  if(pages[url.pathname]){response.writeHead(200,{"content-type":"text/html"});response.end(pages[url.pathname]);return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="https://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  await page.goto(origin+"/start");
  await body({page,ui,origin});
 }finally{await browser.close();server.close();}
}
const link=async(ui,name)=>{
 const observed=await ui.observe({view:"interactive"});
 const found=observed.data.items.find(entry=>entry.name===name&&entry.ref);
 assert.ok(found,name);
 return ui.act_ref({revision:observed.data.revision,ref:found.ref,kind:"click"});
};
const reached=detail=>["destination_reached","content_ready"].includes(detail);

test("C32 a link whose page adds default parameters reaches its destination (same document and full load)",async()=>{
 await withSite(async({ui,page})=>{
  const spa=await link(ui,"Cases");
  assert.equal(spa.status,"OK",JSON.stringify(spa));
  assert.ok(reached(spa.data.outcome_detail),JSON.stringify(spa.data));
  await page.goBack();
  const full=await link(ui,"Cases full");
  assert.equal(full.status,"OK",JSON.stringify(full));
  assert.ok(reached(full.data.outcome_detail),JSON.stringify(full.data));
 });
});

test("C32 a link whose page renames its parameters is unverified with the rewrite named, not a wrong destination",async()=>{
 await withSite(async({ui,page})=>{
  const result=await link(ui,"Compose");
  assert.notEqual(result.data?.outcome_detail,"wrong_destination",JSON.stringify(result));
  assert.notEqual(result.data?.outcome_detail,"destination_reached");
  assert.equal(result.data?.outcome_facts?.address_rewritten??result.data?.address_rewritten,true,JSON.stringify(result));
  assert.equal(new URL(page.url()).search,"?fs=1&tf=cm");
 });
});

test("C32 a link that lands on another path is still a wrong destination",async()=>{
 await withSite(async({ui})=>{
  const result=await link(ui,"Cases away");
  assert.equal(result.data?.outcome_detail,"wrong_destination",JSON.stringify(result));
 });
});

test("C32 navigate by path or absolute URL follows a redirect inside the same page path and names it",async()=>{
 await withSite(async({ui,origin})=>{
  for(const target of [{surface:"page",path:"/cases"},{surface:"page",url:origin+"/cases"}]){
   const result=await ui.navigate(target);
   assert.equal(result.status,"OK",JSON.stringify([target,result]));
   assert.ok(reached(result.data.outcome_detail),JSON.stringify([target,result.data]));
  }
  for(const target of [{surface:"page",path:"/compose?view=cm"},{surface:"page",url:origin+"/compose?view=cm"}]){
   const result=await ui.navigate(target);
   assert.equal(result.status,"OK",JSON.stringify([target,result]));
   assert.equal(result.data.redirected,true);
   assert.notEqual(result.data.outcome_detail,"wrong_destination",JSON.stringify([target,result.data]));
   assert.equal(result.data.outcome_facts.address_rewritten,true);
  }
 });
});

test("C32 a redirect to another origin is still refused for path and absolute-URL navigation",async()=>{
 const {key,cert}=await createRelayCertificate();
 const other=https.createServer({key,cert},(request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(shell("Other","<h1>Other site</h1>"));});
 await new Promise(resolve=>other.listen(0,"127.0.0.1",resolve));
 foreign.origin="https://127.0.0.1:"+other.address().port;
 try{
  await withSite(async({ui,origin})=>{
   for(const target of [{surface:"page",path:"/out"},{surface:"page",url:origin+"/out"}]){
    const result=await ui.navigate(target);
    assert.equal(result.status,"SURFACE_NOT_OBSERVED",JSON.stringify([target,result]));
   }
  });
 }finally{foreign.origin=null;other.close();}
});

test("C32 a parameter the site re-values is unverified, never reached and never a wrong destination",async()=>{
 await withSite(async({ui,origin})=>{
  for(const target of [{surface:"page",path:"/cases?status=closed"},{surface:"page",url:origin+"/cases?status=closed"}]){
   const result=await ui.navigate(target);
   assert.equal(result.status,"OK",JSON.stringify([target,result]));
   assert.equal(result.data.redirected,true);
   assert.equal(result.data.outcome_detail,"outcome_unverified",JSON.stringify([target,result.data]));
   assert.equal(result.data.outcome_facts.address_rewritten,true);
  }
 });
});

test("C33 destination facts track the committed address across History API, hash and document navigation",async()=>{
 const {createOutcomeTracker}=await import("./outcome_tracker.mjs");
 await withSite(async({page,origin})=>{
  const tracker=createOutcomeTracker(page);
  try{
   for(const [variant,address,replaced] of [
    ["pushState","/cases?status=open",false],
    ["replaceState","/cases?status=open",false],
    ["hash","/start#/cases",false],
    ["push and reload","/cases?status=open",true],
    ["link","/cases?status=open",true]
   ]){
    await page.goto(origin+"/start");
    const mark=await tracker.begin();
    if(variant==="link"){
     await Promise.all([page.waitForURL(origin+address,{waitUntil:"load"}),page.locator("#full").click()]);
    }else if(variant==="push and reload"){
     await page.evaluate(path=>history.pushState(null,"",path),address);
     await page.reload();
    }else{
     await page.evaluate(({variant,address})=>{
      if(variant==="hash")location.hash=new URL(address,location.href).hash;
      else history[variant](null,"",address);
      document.querySelector("h1").textContent="Current route";
     },{variant,address});
    }
    const result=await tracker.settleDestination(mark,{matches:url=>url===origin+address,maxMs:1000,dispatchMs:0});
    assert.equal(result.facts.url_after,origin+address,variant);
    assert.equal(result.facts.document_changed,replaced,variant);
    assert.equal(result.facts.route_changed,true,variant);
   }
  }finally{tracker.dispose();}
 });
});

test("C33 readiness follows a same-address app reload and preserves existing refusals",async()=>{
 await withSite(async({page,ui,origin})=>{
  const foreign="https://other.fixture.invalid";
  let replacement=null;
  await page.route(foreign+"/**",route=>route.fulfill({contentType:"text/html",body:shell("Foreign","<h1>Replacement</h1>")}));
  await page.route(origin+"/bootstrap",route=>route.fulfill({contentType:"text/html",
   body:replacement==="credential"?shell("Sign in",'<input type="password" aria-label="Password">'):
    replacement?shell("Final",'<h1>Replacement</h1><button>Continue</button>'):
      shell("Initial",'<h1>Initial</h1><button>Continue</button>',
       'window.finishBootstrap=destination=>destination?location.assign(destination):location.reload();')}));
  await page.route(origin+"/different",route=>route.fulfill({contentType:"text/html",body:shell("Different","<h1>Replacement</h1>")}));
  for(const [destination,expected] of [[null,"READY"],["/different","document_changed"],[foreign+"/","document_changed"],[null,"FORBIDDEN"]]){
   replacement=null;
   await page.goto(origin+"/start");
   const target={surface:"page",path:"/bootstrap"};
   const navigation=await ui.navigate(target);
   assert.equal(navigation.status,"OK",JSON.stringify(navigation));
   assert.ok(reached(navigation.data.outcome_detail),JSON.stringify(navigation));
   const observation=await ui.observe({view:"interactive"});
   const ref=observation.data.items.find(item=>item.name==="Continue").ref;
   replacement=expected==="FORBIDDEN"?"credential":"ready";
   // Start the application's replacement after the readiness sample starts, while its witness is still missing.
   const evaluate=page.evaluate;
   page.evaluate=async function(expression,...args){
    if(typeof expression==="string"&&expression.includes("requestAnimationFrame")){
     page.evaluate=evaluate;
     const sample=evaluate.call(this,expression,...args);
     const trigger=evaluate.call(this,path=>{window.finishBootstrap(path);},destination);
     return (await Promise.all([sample,trigger]))[0];
    }
    return evaluate.call(this,expression,...args);
   };
   let result;
   try{
    result=await ui.ready({target,witnesses:[{role:"heading",name:"Replacement"}],wait_ms:3000});
   }finally{page.evaluate=evaluate;}
   assert.equal(result.data?.state??result.data?.reason??result.status,expected,JSON.stringify(result));
   if(expected==="READY"){
    const stale=await ui.act_ref({kind:"click",revision:observation.data.revision,ref});
    assert.equal(stale.status,"STALE_REFERENCE",JSON.stringify(stale));
   }
  }
 });
});
