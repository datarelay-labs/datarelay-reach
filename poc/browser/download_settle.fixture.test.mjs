import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createOutcomeTracker} from "./outcome_tracker.mjs";

// A click that starts a download has had its effect once the file begins to arrive. It used to be watched for as long as a click
// that seems to have done nothing. What the page itself does beside the download is still waited for and told.
async function click(name){
 const server=createServer((request,response)=>{
  if(request.url==="/report.csv"){response.writeHead(200,{"content-type":"text/csv","content-disposition":"attachment; filename=report.csv"});return response.end("id\n1\n");}
  response.writeHead(200,{"content-type":"text/html"});
  response.end(`<!doctype html><title>x</title><a id=plain href=/report.csv download>File</a><a id=told href=/report.csv download onclick="setTimeout(()=>{s.textContent='on its way'},250)">File and a word</a><button id=late onclick="setTimeout(()=>{s.textContent='late'},600)">Late</button><p id=s></p>`);
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({acceptDownloads:true})).newPage();
  const tracker=createOutcomeTracker(page);
  await page.goto("http://127.0.0.1:"+server.address().port+"/");
  await tracker.settle(await tracker.begin(),{requestQuiet:true});
  const mark=await tracker.begin();
  await page.click("#"+name);tracker.dispatched(mark);
  const facts=await tracker.settle(mark,{requestQuiet:true});
  const text=await page.locator("#s").innerText();
  tracker.dispose();
  return {facts,text};
 }finally{await browser.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
}

test("a click whose download has begun is not watched any longer than the page needs to be still",{timeout:30000},async()=>{
 const {facts}=await click("plain");
 assert.equal(facts.dispatched,true);
 assert.equal(facts.loading,false);
 assert.ok(facts.waited_ms<690,`${facts.waited_ms} ms`);
});

test("what the page does beside a download, and what a click does late without one, is still told",{timeout:30000},async()=>{
 const told=await click("told");
 assert.equal(told.text,"on its way");assert.equal(told.facts.dom_changed,true);
 const late=await click("late");
 assert.equal(late.text,"late");assert.equal(late.facts.dom_changed,true);
});
