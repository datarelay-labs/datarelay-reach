// What becomes of a person's input when the page goes away under it, with a real Chromium: a sign-in window that closes itself on Enter
// took the Enter, and what comes for a page that has gone on to another site is told as not sent. Neither is an input nobody can account for.
import {after,before,test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {randomUUID} from "node:crypto";
import {chromium} from "playwright";
import {createViewerDriverHost} from "./viewer_driver.mjs";

let browser,first,second;
const serve=html=>new Promise(resolve=>{const server=http.createServer((req,res)=>{res.setHeader("content-type","text/html");res.end(html(req));});server.listen(0,"127.0.0.1",()=>resolve(server));});
before(async()=>{
 browser=await chromium.launch();
 second=await serve(()=>"<h1>Signed in</h1>");
 first=await serve(req=>req.url==="/window"?"<form onsubmit='window.close();return false'><input id=code><button>Go</button></form>":
  `<form action="http://localhost:${second.address().port}/"><input id=user><button id=go>Sign in</button></form><button id=open onclick="open('/window','_blank','width=400,height=300')">Window</button>`);
});
after(async()=>{await browser?.close();first?.close();second?.close();});
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

async function person({returnControl=async()=>true}={}){
 const context=await browser.newContext(),page=await context.newPage();
 await page.goto("http://127.0.0.1:"+first.address().port);
 const listeners=new Set(),tell=(entry,removed)=>{for(const notify of listeners)notify(entry,removed);},list=[];
 const add=(candidate,opener)=>{
  const entry={id:randomUUID(),page:candidate,opener,get origin(){try{return new URL(candidate.url()).origin;}catch{return null;}}};
  list.push(entry);
  candidate.on("framenavigated",frame=>{if(frame===candidate.mainFrame())tell(entry,false);});
  candidate.on("close",()=>{list.splice(list.indexOf(entry),1);tell(entry,true);});
 };
 add(page,null);
 context.on("page",opened=>add(opened,list[0].id));
 const tabs={list:()=>list,find:candidate=>list.find(entry=>entry.page===candidate),get:id=>list.find(entry=>entry.id===id),subscribe:notify=>{listeners.add(notify);return()=>listeners.delete(notify);}};
 const driver=createViewerDriverHost().attach({page,tabs,signal:new AbortController().signal,returnControl});
 const look=async()=>{
  for(let attempt=0;attempt<60;attempt++){
   const seen=Promise.withResolvers(),answer=driver.openStream({onFrame:()=>seen.resolve(),onStopped(){}});
   if(answer.status!==200){await pause(50);continue;}
   answer.stream.wrote(1);
   await Promise.race([seen.promise,pause(3000)]);
   assert.equal(driver.paint({stream:answer.streamId,sequence:1}),204);
   return answer.streamId;
  }
  assert.fail("no picture");
 };
 return {context,page,list,driver,look};
}

test("a sign-in window that closes itself on Enter is told as closed, not as an input nobody can account for",{timeout:60000},async()=>{
 const {context,page,list,driver,look}=await person();
 await page.click("#open");
 for(let i=0;i<60&&list.length<2;i++)await pause(50);
 assert.equal(await driver.switchTab({id:list[1].id}),204);
 const stream=await look();
 await list[1].page.focus("#code");
 assert.deepEqual(await driver.input({kind:"key",key:"Enter"},stream),{status:202});
 assert.equal(list.length,1);
 await driver.end();await context.close();
});

test("what comes for a page that has gone on to another site is told as not sent, and is not sent",{timeout:60000},async()=>{
 const {context,page,driver,look}=await person();
 const stream=await look();
 await page.focus("#user");
 assert.deepEqual(await driver.input({kind:"text",text:"kim"},stream),{status:204});
 assert.deepEqual(await driver.input({kind:"key",key:"Enter"},stream),{status:204},"the Enter that sends the form arrived");
 await page.waitForURL(/localhost/u);
 for(const late of [{kind:"key",key:"Enter"},{kind:"text",text:"x"},{kind:"click",x:5,y:5}])
  assert.deepEqual(await driver.input(late,stream),{status:410},"not 409, which asks to try again, and not 502, which nobody can account for");
 const now=await look();
 assert.deepEqual(await driver.input({kind:"click",x:5,y:5},now),{status:204},"the new picture takes input");
 assert.deepEqual(await driver.input({kind:"click",x:5,y:5},randomUUID()),{status:409},"a stream nobody has given is no page that went on");
 await driver.end();await context.close();
});

for(const [given,returnControl] of [["refused",async()=>false],["broken",async()=>{throw Error("no answer");}],["clean",async()=>true]])
 test("the size a person gave the page stays after a hand-back only when it worked: "+given,{timeout:60000},async()=>{
  const {context,page,driver,look}=await person({returnControl});
  await look();
  const before=page.viewportSize();
  assert.equal(await driver.viewport({width:1600,height:900}),204);
  const seen=page.viewportSize();
  assert.notDeepEqual(seen,before);
  await look();
  assert.equal(await driver.giveBack(),given==="clean"?204:409);
  assert.deepEqual(page.viewportSize(),given==="clean"?seen:before);
  await context.close();
 });
