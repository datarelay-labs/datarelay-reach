import {test} from "node:test";
import assert from "node:assert/strict";
import {IncomingMessage,ServerResponse} from "node:http";
import {runInNewContext} from "node:vm";
import {PassThrough} from "node:stream";
import express from "express";
import {createMemberChannel,hashInvitation} from "./member_channel.mjs";

const origin="https://gateway.example.test",prefix="/native-login/member";
const invitation=member=>member.repeat(10);

test("member polling updates only the pending region and authenticates every read",async t=>{
 let now=1000;
 const profile={origin:"https://app.example.test",source:"ca"};
 const channel=createMemberChannel({origin,genericEnabled:true,
   members:["alice","bobby"].map(id=>({id,codeHash:hashInvitation(invitation(id))})),
   dpPolicy:{validate:async()=>profile,validateSite:async()=>profile},
   loginTtlMs:60000,maxSessions:2,consoleTtlMs:30000,clock:()=>now});
 t.after(()=>channel.close());
 const app=express();
 app.use("/native-login",channel.router);
 function call(path,{cookie,form}={}){
  const req=new IncomingMessage(new PassThrough());
  req.method=form?"POST":"GET";
  req.url=prefix+path;
  req.headers=cookie?{cookie}:{};
  if(form){
   const body=Buffer.from(new URLSearchParams(form).toString());
   Object.assign(req.headers,{origin,"content-type":"application/x-www-form-urlencoded","content-length":body.length});
   req.push(body);
   req.push(null);
  }
  return new Promise(resolve=>{
   const res=new ServerResponse(req);
   res.end=body=>resolve({status:res.statusCode,headers:res.getHeaders(),body:body?.toString()??""});
   app.handle(req,res);
  });
 }
 async function login(member){
  const result=await call("/session",{form:{member,code:invitation(member)}});
  assert.equal(result.status,303);
  return {cookie:[result.headers["set-cookie"]].flat()[0].split(";")[0]};
 }

 const alice=await login("alice"),bob=await login("bobby");
 assert.equal((await call("/target",{...alice,form:{genericOrigin:profile.origin}})).status,303);
 const before=await call("/",alice);
 assert.doesNotMatch(before.body,/http-equiv="refresh"/iu);
 assert.match(before.body,/<script defer src="\/native-login\/member\/pending\.js"/u);
 assert.match(before.headers["content-security-policy"],/default-src 'none'.*script-src 'self'; connect-src 'self'/u);
 const forms=html=>html.match(/<form\b.*?<\/form>/gu);
 assert.equal(forms(before.body).length,3);
 assert.equal((await call("/pending")).status,401);
 assert.equal((await call("/pending",{cookie:"__Host-isoc_member="+"x".repeat(43)})).status,401);
 assert.match((await call("/pending",alice)).body,/None/);
 const signal=new AbortController().signal;
 const aliceLink=origin+"/native-login/alice-request/",bobLink=origin+"/native-login/bobby-request/";
 assert.equal(await channel.publishLogin({owner:"alice",url:aliceLink,signal}),true);
 assert.equal(await channel.publishLogin({owner:"bobby",url:bobLink,signal}),true);
 const pending=await call("/pending",alice);
 assert.equal(pending.status,200);
 assert.equal(pending.headers["cache-control"],"no-store");
 assert.ok(pending.body.includes(aliceLink));
 assert.ok(!pending.body.includes(bobLink));
 assert.ok(!forms(pending.body));
 const bobPending=await call("/pending",bob);
 assert.ok(bobPending.body.includes(bobLink));
 assert.ok(!bobPending.body.includes(aliceLink));
 assert.deepEqual(forms((await call("/",alice)).body),forms(before.body));

 const script=await call("/pending.js"),region={innerHTML:""};
 assert.equal(script.status,200);
 const timers=[];
 runInNewContext(script.body,{
  document:{getElementById(id){assert.equal(id,"pending-logins");return region;}},
  fetch:async(path,options)=>{
   assert.equal(path,prefix+"/pending");
   assert.equal(options.cache,"no-store");
   const response=await call("/pending",alice);
   return {ok:response.status===200,status:response.status,text:async()=>response.body};
  },
  setTimeout(fn,delay){assert.equal(delay,3000);timers.push(fn);}
 });
 await timers.shift()();
 assert.equal(region.innerHTML,pending.body);
 now+=30000;
 await timers.shift()();
 assert.equal(timers.length,0);
 assert.equal((await call("/pending",alice)).status,401);
});
