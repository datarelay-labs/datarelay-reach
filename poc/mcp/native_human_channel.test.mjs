import {readFileSync} from "node:fs";
import {test} from "node:test";
import assert from "node:assert/strict";
import express from "express";
import {once} from "node:events";
import {createNativeHumanChannel} from "./native_human_channel.mjs";
const jpeg=Buffer.from([0xff,0xd8,0xff,0xd9]);

test("human frames and input are owner-scoped and the server revokes before hand-back",async()=>{
 const origin="https://fixture.invalid";
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 let handbacks=0,keys=0,casts=0,stops=0,sendFrame,signedIn=false;
 const page={viewportSize:()=>({width:640,height:480}),screencast:{
   start:async({onFrame})=>{casts++;sendFrame=()=>onFrame({data:jpeg,viewportWidth:640,viewportHeight:480});sendFrame();},
   stop:async()=>{stops++;}},keyboard:{press:async()=>{keys++;}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,ready:async()=>signedIn,loadIssue:()=>true,returnControl:async()=>{
   assert.equal(lease.signal.aborted,true,"the listing link ends before hand-back");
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
   const unknown=url.replace(lease.id,"00000000-0000-4000-8000-000000000000");
   for(const route of ["","favicon.svg"]){
     const denied=await get(route,"owner-b");
     const missing=await fetch(unknown+"/"+route,{headers:{"x-fixture-owner":"owner-a"}});
     assert.equal(denied.status,404);
     assert.equal(missing.status,404);
     const text=await denied.text();
     assert.equal(text,await missing.text());
     if(!route){
       assert.match(text,/This sign-in link has expired or cannot be used/);
       assert.match(text,/DataRelay Reach address \(fixture\.invalid\)/);
       assert.doesNotMatch(text,/<script/);
     }
   }
   const icon=await get("favicon.svg","owner-a");
   assert.equal(icon.status,200);
   assert.match(icon.headers.get("content-type"),/^image\/svg\+xml/);
   assert.deepEqual(Buffer.from(await icon.arrayBuffer()),readFileSync(new URL("../reach-core/portal-ui/assets/brand/reach-favicon.svg",import.meta.url)));
   const viewer=await get("","owner-a");
   assert.equal(viewer.status,200);
   assert.match(viewer.headers.get("content-security-policy"),/frame-ancestors 'none'/);
   assert.match(await viewer.text(),/Return control/);
   assert.equal((await get("view.js","owner-b")).status,404);
   assert.equal((await get("view.js","owner-a")).status,200);
   const foreignReady=await get("ready","owner-b");
   assert.equal(foreignReady.status,404);
   assert.equal(foreignReady.headers.get("X-ISOC-Login-Load"),null);
   const pendingReady=await get("ready","owner-a");
   assert.equal(pendingReady.status,425);
   assert.equal(pendingReady.headers.get("X-ISOC-Login-Load"),"upstream-error");
   assert.equal((await post("return","owner-a",{})).status,425);
   assert.equal(handbacks,0);
   assert.equal((await get("stream")).status,404);
   assert.equal((await get("stream","owner-b")).status,404);
   const foreign=await fetch(url+"/stream",{headers:{"x-fixture-owner":"owner-a",origin:"https://foreign.invalid"}});
   assert.equal(foreign.status,403);
   const frame=await get("stream","owner-a");
   assert.equal(frame.status,200);
   assert.equal(frame.headers.get("cache-control"),"no-store");
   assert.equal(frame.headers.get("content-type"),"application/octet-stream");
   assert.equal((await get("stream","owner-a")).status,409);
   const reader=frame.body.getReader();
   const record=Buffer.from((await reader.read()).value);
   assert.equal(record.readUInt32BE(0),jpeg.length);
   assert.equal(record.readUInt32BE(4),1);
   assert.equal(record.readUInt16BE(8),640);
   assert.equal(record.readUInt16BE(10),480);
   assert.deepEqual(record.subarray(12),jpeg);
   assert.equal((await post("input","owner-a",{kind:"key",key:"Control+l"})).status,422);
   assert.equal((await post("input","owner-a",{kind:"key",key:"Enter"},"https://foreign.invalid")).status,403);
   assert.equal((await post("input","owner-a",{kind:"key",key:"Enter"})).status,204);
   assert.equal(keys,1);
   signedIn=true;
   await new Promise(r=>setTimeout(r,1100));
   const confirmed=await get("ready","owner-a");
   assert.equal(confirmed.status,204);
   assert.equal(confirmed.headers.get("X-ISOC-Login-Load"),null);
   assert.equal((await post("return","owner-a",{})).status,204);
   sendFrame();
   await assert.rejects(reader.read());
   assert.equal((await get("stream","owner-a")).status,404);
   assert.equal(casts,1);
   assert.equal(stops,1);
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
 assert.match(legacy,/You are signed in\. Go back to your assistant/);
 const member=await script("/authorize?continue=1&returned=1");
 assert.match(member,/const CONTINUE = "\/authorize\?continue=1&returned=1";/);
 // A hand-back that was refused also returns the tab, so the client hears the refusal.
 assert.match(member,/location\.assign\(CONTINUE\)/);
 for(const bad of ["https://evil.invalid/","//evil.invalid/x","javascript:alert(1)","/a b","/"+"a".repeat(80)])
   assert.throws(()=>createNativeHumanChannel({origin,authorizeOwner:async()=>"x",continueUrl:bad}),/continuation/i);
});

test("input is ordered independently of the frame producer",{timeout:15000},async()=>{
 const origin="https://fixture.invalid";
 const channel=createNativeHumanChannel({origin,authorizeOwner:async()=>"owner-a"});
 const controller=new AbortController();
 let releaseCast,releaseKey,keyEntered;
 const castGate=new Promise(resolve=>{releaseCast=resolve;});
 const keyGate=new Promise(resolve=>{releaseKey=resolve;});
 const firstInput=new Promise(resolve=>{keyEntered=resolve;});
 const actions=[];
 const page={viewportSize:()=>({width:640,height:480}),screencast:{
   start:async()=>await castGate,stop:async()=>{}},keyboard:{
   press:async key=>{actions.push(key);if(key==="Enter"){keyEntered();await keyGate;}}
 }};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
   await new Promise(resolve=>listener.once("listening",resolve));
   const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/";
   const stream=await fetch(url+"stream");
   assert.equal(stream.status,200);
   const send=key=>fetch(url+"input",{method:"POST",headers:{origin,"content-type":"application/json"},body:JSON.stringify({kind:"key",key})});
   const first=send("Enter");
   await firstInput;
   const second=send("Tab");
   const early=await Promise.race([second.then(()=>"answered"),new Promise(resolve=>setTimeout(()=>resolve("waiting"),100))]);
   assert.equal(early,"waiting");
   assert.deepEqual(actions,["Enter"]);
   releaseKey();
   assert.equal((await first).status,204);
   assert.equal((await second).status,204);
   assert.deepEqual(actions,["Enter","Tab"]);
   releaseCast();
   await stream.body.cancel();
 }finally{releaseKey();releaseCast();controller.abort();await channel.close();listener.closeAllConnections();await new Promise(resolve=>listener.close(resolve));}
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
  // A line feed or tab in a pasted text is text. As a key it would send the form or leave the field.
  for(const text of ["a\nb","tab\there"])assert.equal(await post({kind:"text",text}),204);
  assert.deepEqual(log.slice(-2),[["insertText"],["insertText"]]);

  // Refused, and nothing reaches the product page.
  const before=log.length;
  for(const body of [
    {kind:"text",text:"a\rb"},{kind:"text",text:"a\u001bb"},{kind:"text",text:"nul\u0000"},{kind:"text",text:"c1\u0085"},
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

test("slow viewer writes stay bounded while inputs flow and reconnect remains owner-bound",{timeout:10000},async()=>{
 const origin="https://fixture.invalid";
 let allowed=true,frame,starts=0,stops=0,inputs=0,peakPendingBytes=0;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>allowed?req.get("x-fixture-owner"):null});
 const owner={"x-fixture-owner":"owner-a"};
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),keyboard:{press:async()=>{inputs++;}},
   screencast:{start:async({onFrame})=>{frame=onFrame;starts++;},stop:async()=>{stops++;}}};
 const lease=channel.attach({page,signal:controller.signal,owner:"owner-a",returnControl:async()=>true});
 const app=express();
 let rejectedWrites=0;
 app.use((req,res,next)=>{
   if(req.path.endsWith("/stream")){
     const write=res.write;
     res.write=function(...args){
       const accepted=write.apply(this,args);
       if(!accepted)rejectedWrites++;
       peakPendingBytes=Math.max(peakPendingBytes,this.writableLength);
       return accepted;
     };
   }
   next();
 });
 app.use("/native-login",channel.router);
 const listening=app.listen(0,"127.0.0.1");
 const abort=new AbortController();
 const makeFrame=data=>frame({data,viewportWidth:640,viewportHeight:480});
 const latest=Buffer.alloc(768*1024);
 latest.writeUInt16BE(0xffd8);
 try{
   await once(listening,"listening");
   const url="http://127.0.0.1:"+listening.address().port+"/native-login/"+lease.id;
   const response=await fetch(url+"/stream",{headers:owner,signal:abort.signal});
   const oversized=Buffer.alloc(4*1024*1024+1);
   oversized.writeUInt16BE(0xffd8);
   makeFrame(oversized);
   await new Promise(resolve=>setImmediate(resolve));
   assert.equal(peakPendingBytes,0);
   for(let index=0;index<36;index++){
     makeFrame(latest);
     await new Promise(resolve=>setImmediate(resolve));
   }
   assert.ok(rejectedWrites>0,"actual response reached writable backpressure");
   assert.ok(peakPendingBytes<latest.length+200,"the app queued at most one frame on the response");
   const input=await fetch(url+"/input",{method:"POST",headers:{...owner,origin,"content-type":"application/json"},
     body:JSON.stringify({kind:"key",key:"Tab"})});
   assert.equal(input.status,204);
   assert.equal(inputs,1);
   assert.equal((await fetch(url+"/stream",{headers:owner})).status,409);
   abort.abort();
   await response.body.cancel().catch(()=>{});
   let resumed;
   for(let index=0;index<30;index++){
     resumed=await fetch(url+"/stream",{headers:owner});
     if(resumed.status===200)break;
     assert.equal(resumed.status,409);
     await new Promise(resolve=>setTimeout(resolve,10));
   }
   assert.equal(resumed.status,200);
   assert.equal(starts,2);
   assert.equal(stops,1);
   allowed=false;
   makeFrame(jpeg);
   // Revoked owner gets no next frame, even on an already-open stream.
   await assert.rejects(resumed.body.getReader().read());
   assert.equal((await fetch(url+"/stream",{headers:owner})).status,404);
 }finally{
   abort.abort();
   controller.abort();
   await channel.close();
   listening.closeAllConnections();
   await new Promise(resolve=>listening.close(resolve));
 }
 assert.equal(stops,2);
});

test("UB13 queued popup input cannot move to the opener after the popup closes",{timeout:10000},async t=>{
 const origin="https://fixture.invalid",controller=new AbortController();
 const channel=createNativeHumanChannel({origin,authorizeOwner:async()=>"owner"});
 const firstStarted=Promise.withResolvers(),release=Promise.withResolvers(),secondAdmitted=Promise.withResolvers();
 let listener,started=0,checks=0,openerInputs=0;
 const cast=()=>({start:async({onFrame})=>onFrame({data:jpeg,viewportWidth:640,viewportHeight:480}),stop:async()=>{}});
 const opener={id:crypto.randomUUID(),origin:"https://app.invalid",page:{screencast:cast(),
   viewportSize:()=>({width:640,height:480}),keyboard:{press:async()=>{openerInputs++;}}}};
 const popup={id:crypto.randomUUID(),origin:opener.origin,opener:opener.id,page:{screencast:cast(),
   viewportSize:()=>{
     if(++checks===2)secondAdmitted.resolve();
     return {width:640,height:480};
   },keyboard:{press:async()=>{
     started++;
     firstStarted.resolve();
     await release.promise;
   }}}};
 const entries=new Map([[opener.id,opener],[popup.id,popup]]);
 const tabs={find:page=>[...entries.values()].find(entry=>entry.page===page),get:id=>entries.get(id),
   list:()=>[...entries.values()],subscribe:fn=>{listener=fn;return ()=>{};}};
 const lease=channel.attach({page:opener.page,tabs,owner:"owner",signal:controller.signal,returnControl:async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const server=app.listen(0,"127.0.0.1");
 t.after(async()=>{
   release.resolve();
   await channel.close();
   server.closeAllConnections();
   await new Promise(resolve=>server.close(resolve));
 });
 await once(server,"listening");
 const base="http://127.0.0.1:"+server.address().port+"/native-login/"+lease.id+"/";
 const post=(path,body,stream)=>fetch(base+path,{method:"POST",
   headers:{origin,"content-type":"application/json",...(stream?{"x-isoc-viewer-stream":stream}:{})},body:JSON.stringify(body)});
 assert.equal((await post("switch",{id:popup.id})).status,204);
 const response=await fetch(base+"stream");
 const stream=response.headers.get("x-isoc-viewer-stream"),reader=response.body.getReader();
 await reader.read();
 assert.equal((await post("painted",{stream,sequence:1})).status,204);
 const first=post("input",{kind:"key",key:"Enter"},stream);
 await firstStarted.promise;
 const queued=post("input",{kind:"key",key:"Escape"},stream);
 await secondAdmitted.promise;
 entries.delete(popup.id);
 listener(popup,true);
 release.resolve();
 assert.equal((await first).status,204);
 assert.equal((await queued).status,409);
 assert.equal(started,1);
 assert.equal(openerInputs,0);
 assert.equal((await (await fetch(base+"tabs")).json()).selected,opener.id);
});

test("login load advisory reports bounded automatic retry without weakening readiness",async()=>{
 const channel=createNativeHumanChannel({origin:"https://fixture.invalid",authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 let issue="retry:2";
 const page={viewportSize:()=>({width:640,height:480}),screencast:{start:async()=>{},stop:async()=>{}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,ready:async()=>false,loadIssue:()=>issue,returnControl:async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
   await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
   const ready=async()=>fetch("http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/ready",{headers:{"x-fixture-owner":"owner-a"}});
   let response=await ready();
   assert.equal(response.status,425);
   assert.equal(response.headers.get("X-ISOC-Login-Load"),"upstream-retrying");
   assert.equal(response.headers.get("X-ISOC-Login-Retry"),"2");
   for(const bad of ["retry:0","retry:10","retry:x",false,null]){
     issue=bad;
     response=await ready();
     assert.equal(response.status,425);
     assert.equal(response.headers.get("X-ISOC-Login-Load"),null);
     assert.equal(response.headers.get("X-ISOC-Login-Retry"),null);
   }
 }finally{controller.abort();await new Promise(resolve=>listener.close(resolve));}
});

test("the sign-in screencast is requested at the page's own viewport pixels, not the engine's 800 px default",async()=>{
 const origin="https://fixture.invalid";
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const options=[];
 const page={viewportSize:()=>({width:1280,height:720}),screencast:{
   start:async(request)=>{options.push(request);request.onFrame({data:jpeg,viewportWidth:1280,viewportHeight:720});},
   stop:async()=>{}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,ready:async()=>false,loadIssue:()=>true,returnControl:async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
   await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
   const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id;
   const stream=await fetch(url+"/stream",{headers:{"x-fixture-owner":"owner-a"}});
   assert.equal(stream.status,200);
   await stream.body.getReader().read();
   assert.equal(options.length,1);
   assert.deepEqual(options[0].size,{width:1280,height:720},"frames must carry the viewport's full pixels");
   assert.equal(typeof options[0].onFrame,"function");
 }finally{controller.abort();await new Promise(resolve=>listener.close(resolve));}
});

async function viewportFixture(t,{viewport={width:1280,height:720},returnControl}={}){
 const origin="https://fixture.invalid";
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const state={view:{...viewport},sizes:[],casts:[],stops:0,clicks:[]};
 const page={viewportSize:()=>({...state.view}),setViewportSize:async size=>{state.sizes.push({...size});state.view={...size};},
   screencast:{start:async request=>{state.casts.push(request.size);request.onFrame({data:jpeg,viewportWidth:state.view.width,viewportHeight:state.view.height});},
     stop:async()=>{state.stops++;if(state.failStop)throw Error("screencast stop failed");}},
   mouse:{click:async(x,y)=>{state.clicks.push([x,y]);},move:async()=>{},wheel:async()=>{}},evaluate:async()=>null,keyboard:{press:async()=>{},type:async()=>{}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,ready:async()=>true,loadIssue:()=>true,
   returnControl:returnControl?()=>returnControl(state):async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
 t.after(async()=>{controller.abort();await new Promise(resolve=>listener.close(resolve));});
 const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id;
 const post=(route,body,source=origin)=>fetch(url+"/"+route,{method:"POST",
   headers:{"x-fixture-owner":"owner-a",origin:source,"content-type":"application/json"},body:JSON.stringify(body)});
 const stream=async()=>{const response=await fetch(url+"/stream",{headers:{"x-fixture-owner":"owner-a"}});
   assert.equal(response.status,200);await response.body.getReader().read();return response;};
 return {state,post,stream,origin};
}

test("the viewer can ask for a larger browser viewport, which is bounded, applied once and restored before hand-back",async t=>{
 const seen=[];
 const h=await viewportFixture(t,{returnControl:async state=>{seen.push({...state.view});return true;}});
 await h.stream();
 assert.deepEqual(h.state.casts,[{width:1280,height:720}]);
 assert.equal((await h.post("viewport",{width:1920,height:1080})).status,204);
 assert.deepEqual(h.state.sizes,[{width:1920,height:1080}],"the page is resized to the person's window");
 assert.ok(h.state.stops>=1,"the old stream ends so the next frames carry the new pixels");
 assert.equal((await h.post("viewport",{width:1920,height:1080})).status,204);
 assert.equal(h.state.sizes.length,1,"the same size is not applied twice");
 assert.equal((await h.post("viewport",{width:9000,height:9000})).status,204);
 assert.deepEqual(h.state.sizes.at(-1),{width:2560,height:1440},"never beyond QHD");
 assert.equal((await h.post("viewport",{width:1921,height:971})).status,204);
 assert.deepEqual(h.state.sizes.at(-1),{width:1920,height:970},"even pixels, so frames are exactly viewport-sized");
 assert.equal((await h.post("viewport",{width:200,height:100})).status,204);
 assert.deepEqual(h.state.sizes.at(-1),{width:1024,height:576},"never below the smallest desktop layout");
 for(const bad of [{width:"1920",height:1080},{width:1920.5,height:1080},{width:1920},{width:1920,height:1080,extra:1},{width:-1,height:5}])
   assert.equal((await h.post("viewport",bad)).status,422,JSON.stringify(bad));
 assert.equal((await h.post("viewport",{width:1920,height:1080},"https://evil.invalid")).status,403);
 const before=h.state.sizes.length;
 assert.equal((await h.post("return",{})).status,204);
 assert.deepEqual(h.state.sizes.at(-1),{width:1280,height:720},"the AI gets its original viewport back");
 assert.equal(h.state.sizes.length,before+1);
 assert.deepEqual(seen,[{width:1280,height:720}],"restored before the hand-back is verified");
});

test("a screencast that cannot stop still gives the AI its viewport back, and hand-back is refused",async t=>{
 let handedBack=0;
 const h=await viewportFixture(t,{returnControl:async()=>{handedBack++;return true;}});
 await h.stream();
 assert.equal((await h.post("viewport",{width:1920,height:1080})).status,204);
 assert.deepEqual(h.state.view,{width:1920,height:1080});
 await h.stream(); // the viewer reconnects with frames at the new size
 h.state.failStop=true;
 const result=await h.post("return",{});
 assert.notEqual(result.status,204,"a stream that did not stop cleanly is not a verified hand-back");
 assert.deepEqual(h.state.view,{width:1280,height:720},"the AI never keeps working on the person's large viewport");
});

test("a viewer that never resized leaves the page viewport alone",async t=>{
 const h=await viewportFixture(t);
 await h.stream();
 assert.equal((await h.post("return",{})).status,204);
 assert.deepEqual(h.state.sizes,[]);
});

test("a click carries the geometry the person saw, and one from a stale geometry is refused",async t=>{
 const h=await viewportFixture(t);
 await h.stream();
 assert.equal((await h.post("input",{kind:"click",x:600,y:300,w:1280,h:720})).status,204);
 assert.deepEqual(h.state.clicks,[[600,300]]);
 assert.equal((await h.post("input",{kind:"click",x:600,y:300})).status,204,"clients without geometry keep working");
 assert.equal((await h.post("viewport",{width:1920,height:1080})).status,204);
 assert.equal((await h.post("input",{kind:"click",x:600,y:300,w:1280,h:720})).status,412,"the picture was taken at 1280x720: refused as stale, not as busy, so it is never replayed");
 assert.equal(h.state.clicks.length,2,"no click landed at the wrong place");
 assert.equal((await h.post("input",{kind:"click",x:1500,y:900,w:1920,h:1080})).status,204);
 assert.deepEqual(h.state.clicks.at(-1),[1500,900]);
 assert.equal((await h.post("input",{kind:"move",x:5,y:5,w:1280,h:720})).status,412);
});

test("two control leases can never exist on the same page at once",async t=>{
 const channel=createNativeHumanChannel({origin:"https://fixture.invalid",authorizeOwner:async()=>"owner-a"});
 const page={viewportSize:()=>({width:1280,height:720})},other={viewportSize:()=>({width:1280,height:720})};
 const controller=new AbortController();
 t.after(()=>controller.abort());
 const options=target=>({page:target,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const first=channel.attach(options(page));
 assert.throws(()=>channel.attach(options(page)),/Trusted human lease required/,"a second lease on the same page is refused while the first is active");
 assert.doesNotThrow(()=>channel.attach(options(other)),"a lease on another page is independent");
 // The tab registry is the other way to reach the same page.
 const tabs={find:()=>null,list:()=>[{page}],subscribe:()=>()=>{},get:()=>null};
 assert.throws(()=>channel.attach({...options(other),tabs}),/Trusted human lease required/,"a lease whose tabs include a leased page is refused");
 await first.close();
 assert.doesNotThrow(()=>channel.attach(options(page)),"once the first lease ended the page can be leased again");
});

test("a viewer address that is not admitted records why, without identifiers",async()=>{
 const events=[];
 const channel=createNativeHumanChannel({origin:"https://fixture.invalid",authorizeOwner:async req=>req.get("x-fixture-owner"),onDiagnostic:event=>events.push(event)});
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),screencast:{start:async()=>{},stop:async()=>{}},keyboard:{press:async()=>{}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,ready:async()=>false,loadIssue:()=>null,returnControl:async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const base="http://127.0.0.1:"+listener.address().port+"/native-login/";
  const get=(id,owner)=>fetch(base+id+"/",{headers:owner?{"x-fixture-owner":owner}:{}});
  assert.equal((await get("00000000-0000-4000-8000-000000000000","owner-a")).status,404);
  assert.equal((await get(lease.id,"owner-b")).status,404);
  assert.equal((await get(lease.id,"owner-a")).status,200);
  assert.deepEqual(events.filter(event=>event.kind==="viewer"&&String(event.reason).startsWith("lease_")).map(event=>event.reason),["lease_unknown","lease_not_admitted"]);
  assert.doesNotMatch(JSON.stringify(events),new RegExp(lease.id));
 }finally{
  controller.abort();
  await new Promise(resolve=>listener.close(resolve));
  channel.close();
 }
});

test("malformed viewer addresses are not noted, and the note budget for real-looking ones is bounded",async()=>{
 const events=[];
 const channel=createNativeHumanChannel({origin:"https://fixture.invalid",authorizeOwner:async req=>req.get("x-fixture-owner"),onDiagnostic:event=>events.push(event)});
 const app=express();
 app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const base="http://127.0.0.1:"+listener.address().port+"/native-login/";
  const notes=()=>events.filter(event=>event.kind==="viewer"&&String(event.reason).startsWith("lease_"));
  for(let index=0;index<40;index++)assert.equal((await fetch(base+"junk-"+index+"/",{headers:{"x-fixture-owner":"owner-a"}})).status,404);
  assert.equal(notes().length,0,"ids that cannot be a lease are not diagnosed and do not use the budget");
  for(let index=0;index<40;index++)assert.equal((await fetch(base+"00000000-0000-4000-8000-"+String(index).padStart(12,"0")+"/",{headers:{"x-fixture-owner":"owner-a"}})).status,404);
  assert.equal(notes().length,32,"lease-shaped misses are noted up to a fixed bound");
 }finally{
  await new Promise(resolve=>listener.close(resolve));
  channel.close();
 }
});

test("a composition in progress is forwarded to the product's input method; only short plain text is accepted",{timeout:15000},async()=>{
 const origin="https://fixture.invalid",log=[];let sessions=0;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>Buffer.from("frame"),
   context:()=>({newCDPSession:async()=>{sessions++;return {send:async(method,params)=>{log.push(["cdp",method,params]);}};}}),
   keyboard:{press:async key=>{log.push(["press",key]);},type:async text=>{log.push(["type",text]);}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const app=express();app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/input";
  const post=async body=>(await fetch(url,{method:"POST",headers:{"x-fixture-owner":"owner-a",origin,"content-type":"application/json"},body:JSON.stringify(body)})).status;

  // The half-built syllable reaches the product as a real composition, in order with the commit that follows.
  assert.equal(await post({kind:"compose",text:"ㅎ"}),204);
  assert.equal(await post({kind:"compose",text:"한"}),204);
  assert.equal(await post({kind:"text",text:"한"}),204);
  assert.equal(await post({kind:"compose",text:""}),204);
  assert.deepEqual(log,[
   ["cdp","Input.imeSetComposition",{text:"ㅎ",selectionStart:1,selectionEnd:1}],
   ["cdp","Input.imeSetComposition",{text:"한",selectionStart:1,selectionEnd:1}],
   ["cdp","Input.insertText",{text:"한"}],
   ["cdp","Input.imeSetComposition",{text:"",selectionStart:0,selectionEnd:0}]]);
  assert.equal(sessions,1,"one input-method session per page");
  assert.equal(await post({kind:"compose",text:"x".repeat(512)}),204,"the limit itself is accepted");
  log.length=0;

  // Refused, and nothing reaches the product page.
  const before=log.length;
  for(const body of [
    {kind:"compose",text:"a\nb"},{kind:"compose",text:"tab\there"},{kind:"compose",text:"nul\u0000"},{kind:"compose",text:"c1\u0085"},
    {kind:"compose",text:"x".repeat(513)},{kind:"compose",text:5},{kind:"compose",text:"ok",extra:1},{kind:"compose"},{kind:"compose",text:null}])
   assert.equal(await post(body),422,JSON.stringify(body).slice(0,60));
  assert.equal(log.length,before);
 }finally{controller.abort();await channel.close();await new Promise(resolve=>listener.close(resolve));}
});

test("a product page without an input-method session still takes typed text; the composition preview is only refused",{timeout:15000},async()=>{
 const origin="https://fixture.invalid",log=[];
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>Buffer.from("frame"),
   context:()=>({newCDPSession:async()=>{throw Error("no session");}}),
   keyboard:{press:async key=>{log.push(["press",key]);},type:async text=>{log.push(["type",text]);}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const app=express();app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/input";
  const post=async body=>(await fetch(url,{method:"POST",headers:{"x-fixture-owner":"owner-a",origin,"content-type":"application/json"},body:JSON.stringify(body)})).status;
  assert.equal(await post({kind:"compose",text:"한"}),502);
  assert.equal(await post({kind:"text",text:"한"}),204);
  assert.equal(await post({kind:"key",key:"Backspace"}),204);
  assert.deepEqual(log,[["type","한"],["press","Backspace"]]);
 }finally{controller.abort();await channel.close();await new Promise(resolve=>listener.close(resolve));}
});

test("typed text replaces a preview that is showing, and is plain key input once none is",{timeout:15000},async()=>{
 const origin="https://fixture.invalid",log=[];let sessions=0,failNext=false;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>Buffer.from("frame"),
   context:()=>({newCDPSession:async()=>{sessions++;return {send:async(method,params)=>{
     if(failNext){failNext=false;throw Error("session closed");}
     log.push(["cdp",method,params]);}};}}),
   keyboard:{press:async key=>{log.push(["press",key]);},type:async text=>{log.push(["type",text]);}}};
 const lease=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
 const app=express();app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const url="http://127.0.0.1:"+listener.address().port+"/native-login/"+lease.id+"/input";
  const post=async body=>(await fetch(url,{method:"POST",headers:{"x-fixture-owner":"owner-a",origin,"content-type":"application/json"},body:JSON.stringify(body)})).status;
  // A Latin commit (pinyin, romaji, a virtual keyboard) must replace its preview, not follow it as key presses.
  assert.equal(await post({kind:"compose",text:"nihao"}),204);
  assert.equal(await post({kind:"text",text:"nihao"}),204);
  // Once committed, or cleared, the next text is ordinary typing again.
  assert.equal(await post({kind:"text",text:"a"}),204);
  assert.equal(await post({kind:"compose",text:"b"}),204);
  assert.equal(await post({kind:"compose",text:""}),204);
  assert.equal(await post({kind:"text",text:"c"}),204);
  assert.deepEqual(log.map(entry=>entry[0]==="cdp"?[entry[1],entry[2].text]:entry),[
   ["Input.imeSetComposition","nihao"],["Input.insertText","nihao"],["type","a"],
   ["Input.imeSetComposition","b"],["Input.imeSetComposition",""],["type","c"]]);
  // A session that died is replaced by the next preview instead of failing for the rest of the page's life.
  failNext=true;
  assert.equal(await post({kind:"compose",text:"d"}),502);
  assert.equal(await post({kind:"compose",text:"e"}),204);
  assert.equal(sessions,2);
 }finally{controller.abort();await channel.close();await new Promise(resolve=>listener.close(resolve));}
});

test("a composition left open when the lease ends is cleared, and the next lease starts with plain typing",{timeout:15000},async()=>{
 const origin="https://fixture.invalid",log=[];
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>req.get("x-fixture-owner")});
 const controller=new AbortController();
 const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>Buffer.from("frame"),
   context:()=>({newCDPSession:async()=>({send:async(method,params)=>{log.push(["cdp",method,params.text]);}})}),
   keyboard:{press:async key=>{log.push(["press",key]);},type:async text=>{log.push(["type",text]);}}};
 const app=express();app.use("/native-login",channel.router);
 const listener=app.listen(0,"127.0.0.1");
 try{
  await new Promise((resolve,reject)=>{listener.once("listening",resolve);listener.once("error",reject);});
  const first=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
  const post=async(id,body)=>(await fetch("http://127.0.0.1:"+listener.address().port+"/native-login/"+id+"/input",{method:"POST",headers:{"x-fixture-owner":"owner-a",origin,"content-type":"application/json"},body:JSON.stringify(body)})).status;
  assert.equal(await post(first.id,{kind:"compose",text:"한"}),204);
  await first.close();
  assert.deepEqual(log,[["cdp","Input.imeSetComposition","한"],["cdp","Input.imeSetComposition",""]]);
  log.length=0;
  const second=channel.attach({page,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
  assert.equal(await post(second.id,{kind:"text",text:"a"}),204);
  assert.deepEqual(log,[["type","a"]]);
 }finally{controller.abort();await channel.close();await new Promise(resolve=>listener.close(resolve));}
});

// C28: a sign-in that moves to its next step on the same origin (Gmail: name step, then password step) must not cut the
// picture or throw away input the person already sent. Leaving the origin still starts over.
async function c28Channel(t,{ready=async()=>true,hold=null}={}){
 const origin="https://fixture.invalid",controller=new AbortController();
 const channel=createNativeHumanChannel({origin,authorizeOwner:async()=>"owner"});
 let listener,stops=0;const keys=[];
 const cast={start:async({onFrame})=>onFrame({data:jpeg,viewportWidth:640,viewportHeight:480}),stop:async()=>{stops++;}};
 const tab={id:crypto.randomUUID(),origin:"https://accounts.example",opener:null,page:{screencast:cast,
   viewportSize:()=>({width:640,height:480}),keyboard:{press:async key=>{keys.push(key);},type:async text=>{if(hold&&text===hold.text)await hold.until;keys.push(text);}}}};
 const tabs={find:page=>page===tab.page?tab:null,get:id=>id===tab.id?tab:null,list:()=>[tab],app:()=>[tab],
   subscribe:fn=>{listener=fn;return ()=>{};}};
 const lease=channel.attach({page:tab.page,tabs,owner:"owner",signal:controller.signal,ready:()=>ready(()=>listener(tab,false)),
   returnControl:async()=>true});
 const app=express();
 app.use("/native-login",channel.router);
 const server=app.listen(0,"127.0.0.1");
 t.after(async()=>{
   await channel.close();
   server.closeAllConnections();
   await new Promise(resolve=>server.close(resolve));
 });
 await once(server,"listening");
 const base="http://127.0.0.1:"+server.address().port+"/native-login/"+lease.id+"/";
 const post=(path,body,stream)=>fetch(base+path,{method:"POST",
   headers:{origin,"content-type":"application/json",...(stream?{"x-isoc-viewer-stream":stream}:{})},body:JSON.stringify(body)});
 const open=async()=>{
   const response=await fetch(base+"stream");
   const stream=response.headers.get("x-isoc-viewer-stream"),reader=response.body.getReader();
   await reader.read();
   assert.equal((await post("painted",{stream,sequence:1})).status,204);
   return {stream,reader,shown:response.headers.get("x-isoc-viewer-origin")};
 };
 return {tab,keys,post,open,base,navigate:origin=>{tab.origin=origin;listener(tab,false);},stops:()=>stops};
}
test("C28 a same-origin step of the sign-in keeps the picture and the input already sent",{timeout:10000},async t=>{
 const fixture=await c28Channel(t);
 const {stream,shown}=await fixture.open();
 assert.equal(shown,"https://accounts.example");
 assert.equal((await fixture.post("input",{kind:"text",text:"name"},stream)).status,204);
 fixture.navigate("https://accounts.example");
 assert.equal((await fixture.post("input",{kind:"text",text:"secret"},stream)).status,204);
 assert.equal((await fixture.post("input",{kind:"key",key:"Enter"},stream)).status,204);
 assert.deepEqual(fixture.keys,["name","secret","Enter"]);
 assert.equal(fixture.stops(),0,"the stream was restarted on a same-origin step");
});
test("C28 a step to another origin still ends the picture and refuses input aimed at the old one",{timeout:10000},async t=>{
 const fixture=await c28Channel(t);
 const {stream,reader}=await fixture.open();
 fixture.navigate("https://other.example");
 assert.equal((await fixture.post("input",{kind:"text",text:"secret"},stream)).status,409);
 assert.deepEqual(fixture.keys,[]);
 try{for(;;){const {done}=await reader.read();if(done)break;}}catch{}
 const next=await fixture.open();
 assert.equal(next.shown,"https://other.example");
 assert.equal((await fixture.post("input",{kind:"text",text:"ok"},next.stream)).status,204);
 assert.deepEqual(fixture.keys,["ok"]);
});
test("C28 readiness that a same-origin step overtook does not count, so hand-back waits for a fresh answer",{timeout:10000},async t=>{
 let calls=0;
 const fixture=await c28Channel(t,{ready:async navigate=>{if(++calls===1)navigate();return true;}});
 await fixture.open();
 assert.equal((await fetch(fixture.base+"ready")).status,425);
 assert.equal((await fetch(fixture.base+"ready")).status,204);
});
test("C28 input queued behind a slow one while the sign-in takes a same-origin step is still delivered, in order",{timeout:10000},async t=>{
 let release;const until=new Promise(resolve=>{release=resolve;});
 const fixture=await c28Channel(t,{hold:{text:"name",until}});
 const {stream}=await fixture.open();
 const first=fixture.post("input",{kind:"text",text:"name"},stream);
 const second=fixture.post("input",{kind:"text",text:"secret"},stream);
 await new Promise(resolve=>setTimeout(resolve,100));
 fixture.navigate("https://accounts.example");
 release();
 assert.equal((await first).status,204);
 assert.equal((await second).status,204);
 assert.deepEqual(fixture.keys,["name","secret"]);
 assert.equal(fixture.stops(),0);
});
test("C28 input queued behind a slow one is refused when the sign-in leaves for another origin meanwhile",{timeout:10000},async t=>{
 let release;const until=new Promise(resolve=>{release=resolve;});
 const fixture=await c28Channel(t,{hold:{text:"name",until}});
 const {stream}=await fixture.open();
 const first=fixture.post("input",{kind:"text",text:"name"},stream);
 const second=fixture.post("input",{kind:"text",text:"secret"},stream);
 await new Promise(resolve=>setTimeout(resolve,100));
 fixture.navigate("https://other.example");
 release();
 await first;
 assert.equal((await second).status,409);
 assert.ok(!fixture.keys.includes("secret"),JSON.stringify(fixture.keys));
});
test("C28 a step to a page with no origin of its own (about:blank, data:) starts over",{timeout:10000},async t=>{
 const fixture=await c28Channel(t);
 const {stream}=await fixture.open();
 fixture.navigate(null);
 assert.equal((await fixture.post("input",{kind:"text",text:"secret"},stream)).status,409);
 assert.deepEqual(fixture.keys,[]);
 assert.equal(fixture.stops(),1);
});
