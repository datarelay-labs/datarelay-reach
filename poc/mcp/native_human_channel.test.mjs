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
