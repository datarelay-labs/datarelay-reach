import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// A page with a clock on it is never at rest. Opening it used to take the whole limit, to say in the end that the page is there and
// still moves. It says the same now as soon as nothing else happens. What it may never do is take a page that is still being filled
// for one that only ticks.
async function open(body,routes={}){
 const server=createServer((request,response)=>{
  const route=routes[request.url];
  if(route)return route(response);
  response.writeHead(200,{"content-type":"text/html"});response.end(request.url==="/page"?`<!doctype html><title>x</title><h2>Top</h2>${body}`:"<!doctype html><title>start</title>");
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),downloadBrowserOriginal:async()=>assert.fail("nothing to fetch")});
  await page.goto(origin+"/");
  const began=performance.now(),result=await ui.navigate({surface:"page",path:"/page"});
  return {ms:performance.now()-began,result,text:await page.evaluate(()=>document.body.innerText)};
 }finally{await browser.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
}
const clock=`<p id=c>0</p><script>let n=0;setInterval(()=>{c.textContent=++n},100)</script>`;

test("a page on which only a clock ticks is opened without running into the limit, and said to be moving",{timeout:60000},async()=>{
 const {ms,result}=await open(clock);
 assert.equal(result.status,"OK",JSON.stringify(result));
 assert.ok(ms<2400,`${Math.round(ms)} ms`);
 assert.equal(result.data.outcome_facts.loading,true,"it is not said to be at rest");
 assert.equal(result.data.outcome_detail,"destination_reached");
});

test("beside a clock, a list that is filled, a loader and a request are still waited for",{timeout:60000},async()=>{
 const list=await open(clock+`<ul id=l></ul><script>let k=0;const t=setInterval(()=>{const li=document.createElement("li");li.textContent="row "+ ++k;l.append(li);if(k===9)clearInterval(t)},200)</script>`);
 assert.match(list.text,/row 9/u);
 const loader=await open(clock+`<div id=b aria-busy=true>wait</div><script>setTimeout(()=>{b.removeAttribute("aria-busy");b.textContent="there"},1900)</script>`);
 assert.match(loader.text,/there/u);
 const asked=await open(clock+`<p id=r>none</p><script>fetch("/late").then(x=>x.text()).then(x=>{r.textContent=x})</script>`,
  {"/late":response=>setTimeout(()=>{response.writeHead(200);response.end("answered");},1900)});
 assert.match(asked.text,/answered/u);
});
