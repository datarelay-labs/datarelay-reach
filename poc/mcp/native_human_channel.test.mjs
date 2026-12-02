import {test} from "node:test";
import assert from "node:assert/strict";
import express from "express";
import {createNativeHumanChannel} from "./native_human_channel.mjs";

test("human frames and input are owner-scoped and the server revokes before hand-back",async()=>{
 const origin="https://fixture.invalid";
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 let handbacks=0,keys=0,startFrame,releaseFrame,block=false;
 const observedFrame=new Promise(resolve=>{startFrame=resolve;});
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>{
   if(block){
     startFrame();
     await new Promise(resolve=>{releaseFrame=resolve;});
   }
   return Buffer.from("credential-free fixture frame");
 },keyboard:{press:async()=>{keys++;}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>{
   handbacks++;
   return true;
 }});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
   await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
   const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id;
   const get=(route,owner)=>fetch(url+"/"+route,{headers:owner?{"x-fixture-owner":owner}:{}});
   const post=(route,owner,body,source=origin)=>fetch(url+"/"+route,{method:"POST",
     headers:{"x-fixture-owner":owner,origin:source,"content-type":"application/json"},body:JSON.stringify(body)});
   assert.equal((await get("","owner-b")).status,404);
   const viewer=await get("","owner-a");
   assert.equal(viewer.status,200);
   assert.match(viewer.headers.get("content-security-policy"),/frame-ancestors 'none'/);
   assert.match(await viewer.text(),/Return control/);
   assert.equal((await get("view.js","owner-b")).status,404);
   assert.equal((await get("view.js","owner-a")).status,200);
   assert.equal((await get("frame")).status,404);
   assert.equal((await get("frame","owner-b")).status,404);
   const frame=await get("frame","owner-a");
   assert.equal(frame.status,200);
   assert.equal(frame.headers.get("cache-control"),"no-store");
   assert.equal(await frame.text(),"credential-free fixture frame");
   assert.equal((await post("input","owner-a",{kind:"key",key:"Control+l"})).status,422);
   assert.equal((await post("input","owner-a",{kind:"key",key:"Enter"},"https://foreign.invalid")).status,403);
   assert.equal((await post("input","owner-a",{kind:"key",key:"Enter"})).status,204);
   assert.equal(keys,1);
   block=true;
   const pending=get("frame","owner-a");
   await observedFrame;
   const returning=post("return","owner-a",{});
   // A later read may precede the POST's admission, but must not get a frame.
   assert.ok([404,409].includes((await get("frame","owner-a")).status));
   assert.equal(handbacks,0);
   releaseFrame();
   assert.equal((await returning).status,204);
   assert.equal((await pending).status,404);
   assert.equal(handbacks,1);
   assert.equal((await post("input","owner-a",{kind:"key",key:"Enter"})).status,404);
   assert.equal((await post("return","owner-a",{})).status,404);
 }finally{
   controller.abort();
   await channel.close();
   await new Promise(resolve=>listener.close(resolve));
 }
});

test("the viewer continues the connection only when the deployment names a fixed same-origin path",async()=>{
 const origin="https://fixture.invalid";
 const script=async continueUrl=>{
   const channel=createNativeHumanChannel({origin,authorizeOwner:async()=>"owner-a",continueUrl});
   const controller=new AbortController();
   const lease=channel.attach({page:{viewportSize:()=>({width:1,height:1}),screenshot:async()=>Buffer.alloc(1)},owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
   const app=express();app.use("/native-login",channel.router);
   const listener=app.listen(0,"127.0.0.1");
   try{
     await new Promise(resolve=>listener.once("listening",resolve));
     const response=await fetch("http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/view.js");
     assert.equal(response.status,200);
     return await response.text();
   }finally{controller.abort();await channel.close();listener.closeAllConnections();await new Promise(resolve=>listener.close(resolve));}
 };
 const legacy=await script(null);
 assert.match(legacy,/const CONTINUE = null;/);
 assert.match(legacy,/Control returned\. Continue in your assistant\./);
 const member=await script("/authorize?continue=1&returned=1");
 assert.match(member,/const CONTINUE = "\/authorize\?continue=1&returned=1";/);
 // A hand-back that was refused also returns the tab, so the client hears the refusal.
 assert.match(member,/location\.assign\(CONTINUE\)/);
 for(const bad of ["https://evil.invalid/","//evil.invalid/x","javascript:alert(1)","/a b","/"+"a".repeat(80)])
   assert.throws(()=>createNativeHumanChannel({origin,authorizeOwner:async()=>"x",continueUrl:bad}),/continuation/i);
});

test("typing and clicking wait for a screen refresh in flight instead of being dropped",{timeout:15000},async()=>{
 const origin="https://fixture.invalid";
 const channel=createNativeHumanChannel({origin,authorizeOwner:async()=>"owner-a"});
 const controller=new AbortController();
 let keys=0,startFrame,releaseFrame;
 const observed=new Promise(resolve=>{startFrame=resolve;});
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>{startFrame();await new Promise(resolve=>{releaseFrame=resolve;});return Buffer.from("frame");},keyboard:{press:async()=>{keys++;}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const app=express();app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
   await new Promise(resolve=>listener.once("listening",resolve));
   const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/";
   const frame=fetch(url+"frame");
   await observed;
   // A second refresh while one is in flight simply skips.
   assert.equal((await fetch(url+"frame")).status,409);
   // The user's keystroke is held, not refused.
   const input=fetch(url+"input",{method:"POST",headers:{origin,"content-type":"application/json"},body:JSON.stringify({kind:"key",key:"Enter"})});
   const early=await Promise.race([input.then(()=>"answered"),new Promise(resolve=>setTimeout(()=>resolve("waiting"),150))]);
   assert.equal(early,"waiting");
   assert.equal(keys,0);
   releaseFrame();
   assert.equal((await input).status,204);
   assert.equal(keys,1);
   assert.equal((await frame).status,200);
 }finally{controller.abort();await channel.close();listener.closeAllConnections();await new Promise(resolve=>listener.close(resolve));}
});

test("typed text is delivered key by key; only plain text, allowed keys and in-screen clicks are accepted",{timeout:15000},async()=>{
 const origin="https://fixture.invalid",log=[];
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>Buffer.from("frame"),
   mouse:{click:async(x,y)=>{log.push(["click",x,y]);},wheel:async(x,y)=>{log.push(["wheel",x,y]);}},
   keyboard:{press:async key=>{log.push(["press",key]);},type:async text=>{log.push(["type",text]);},insertText:async()=>{log.push(["insertText"]);}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const app=express();app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/input";
  const post=async(body,{owner="owner-a",source=origin}={})=>(await fetch(url,{method:"POST",headers:{"x-fixture-owner":owner,origin:source,"content-type":"application/json"},body:JSON.stringify(body)})).status;

  // Accepted: printable text of any script, including spaces and symbols, as real key input.
  assert.equal(await post({kind:"text",text:"P@ss w0rd!é한"}),204);
  assert.equal(await post({kind:"text",text:"x".repeat(2048)}),204);
  for(const key of ["Tab","Shift+Tab","Enter","Backspace","Delete","Escape","ArrowLeft","Home","Space"])assert.equal(await post({kind:"key",key}),204,key);
  assert.equal(await post({kind:"click",x:639,y:479}),204);
  assert.deepEqual(log.filter(([kind])=>kind==="type").map(([,text])=>text.length),[12,2048]);
  assert.ok(!log.some(([kind])=>kind==="insertText"),"text is typed, not inserted as one block");

  // Refused, and nothing reaches the product page.
  const before=log.length;
  for(const body of [
    {kind:"text",text:"a\nb"},{kind:"text",text:"tab\there"},{kind:"text",text:"nul\u0000"},{kind:"text",text:"c1\u0085"},
    {kind:"text",text:"x".repeat(2049)},{kind:"text",text:5},{kind:"text",text:"ok",extra:1},{kind:"text"},
    {kind:"key",key:"Control+v"},{kind:"key",key:"Control+l"},{kind:"key",key:"F5"},{kind:"key",key:"a"},{kind:"key",key:"Meta+r"},
    {kind:"click",x:640,y:0},{kind:"click",x:0,y:480},{kind:"click",x:-1,y:3},{kind:"click",x:1.5,y:3},
    {kind:"scroll",pixels:1601},{kind:"paste",text:"x"},{kind:"eval",code:"1"}])
   assert.equal(await post(body),422,JSON.stringify(body).slice(0,60));
  assert.equal(log.length,before);

  // Other owners and foreign origins get nothing.
  assert.equal(await post({kind:"text",text:"x"},{owner:"owner-b"}),404);
  assert.equal(await post({kind:"text",text:"x"},{source:"https://foreign.invalid"}),403);
  assert.equal(log.length,before);
 }finally{controller.abort();await channel.close();await new Promise(resolve=>listener.close(resolve));}
});
