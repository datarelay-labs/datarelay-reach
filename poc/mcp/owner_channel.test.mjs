import {test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import {createOwnerChannel} from "./owner_channel.mjs";
import {createPlaywrightController} from "../cert-verify/playwright_controller.mjs";

const origin="https://gateway.example.test",secret="s".repeat(24)+"-owner-secret-0123456789";
const pin="sha256//"+Buffer.alloc(32,7).toString("base64");
const target={origin:"https://dp.example.test",pin,account:"acct-1",captureSurfaces:["dashboard"]};
const loginUrl=id=>origin+"/native-login/"+id+"/";
const uuid="11111111-2222-3333-4444-555555555555";

function build(extra={}){
 let now=1000;
 const channel=createOwnerChannel({origin,secret,target,loginTtlMs:60000,sessionTtlMs:60000,clock:()=>now,...extra});
 return {channel,advance:ms=>{now+=ms;}};
}
async function serve(router){
 const app=express();
 app.use("/native-login",router);
 const server=http.createServer(app);
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const port=server.address().port;
 const call=(method,path,{headers={},body}={})=>new Promise((resolve,reject)=>{
   const req=http.request({host:"127.0.0.1",port,method,path,headers:{...headers,...(body?{"content-type":"application/x-www-form-urlencoded","content-length":Buffer.byteLength(body)}:{})}},res=>{
     const chunks=[];res.on("data",chunk=>chunks.push(chunk));
     res.on("end",()=>resolve({status:res.statusCode,headers:res.headers,text:Buffer.concat(chunks).toString()}));
   });
   req.on("error",reject);req.end(body);
 });
 return {call,close:()=>new Promise(resolve=>server.close(resolve))};
}
const signIn=(call,value=secret,headers={Origin:origin})=>call("POST","/native-login/owner/session",{headers,body:"secret="+encodeURIComponent(value)});
const cookieOf=response=>response.headers["set-cookie"][0].split(";")[0];

test("owner signs in once with the operator secret and only then is admitted and sees login links",async()=>{
 const {channel}=build(),web=await serve(channel.router);
 try{
   const request={resource:origin+"/mcp"};
   assert.equal(await channel.admit(request),null);
   assert.equal(await channel.publishLogin({owner:"owner",url:loginUrl(uuid),signal:new AbortController().signal}),false);
   const form=await web.call("GET","/native-login/owner/");
   assert.equal(form.status,200);
   assert.match(form.text,/<title>DataRelay Reach owner<\/title>/);
   assert.match(form.text,/type="password"/);
   assert.equal(form.headers["cache-control"],"no-store");
   // Form POSTs carry "Origin: null" under no-referrer, which the Origin check would refuse (seen in real Chromium).
   assert.equal(form.headers["referrer-policy"],"same-origin");
   assert.match(form.headers["content-security-policy"],/default-src 'none'/);
   assert.equal(await channel.authorizeOwner({headers:{}}),null);

   const refused=await signIn(web.call,"wrong-secret");
   assert.equal(refused.status,403);
   assert.equal(refused.headers["set-cookie"],undefined);
   assert.equal((await signIn(web.call,secret,{})).status,403);
   assert.equal((await signIn(web.call,secret,{Origin:"https://evil.example"})).status,403);

   const ok=await signIn(web.call);
   assert.equal(ok.status,303);
   const setCookie=ok.headers["set-cookie"][0];
   assert.match(setCookie,/^__Host-isoc_owner=[A-Za-z0-9_-]{43};/);
   for(const flag of ["Path=/","Secure","HttpOnly","SameSite=Strict"])assert.ok(setCookie.includes(flag),flag);
   assert.ok(!setCookie.includes(secret));
   const cookie=cookieOf(ok);
   assert.equal(await channel.authorizeOwner({headers:{cookie}}),"owner");
   assert.equal(await channel.authorizeOwner({headers:{cookie:"__Host-isoc_owner="+"A".repeat(43)}}),null);

   assert.deepEqual(await channel.admit(request),{origin:"https://dp.example.test",pin,owner:"owner",account:"acct-1",captureSurfaces:["dashboard"]});
   const abort=new AbortController();
   assert.equal(await channel.publishLogin({owner:"owner",url:loginUrl(uuid),signal:abort.signal}),true);
   const listed=await web.call("GET","/native-login/owner/",{headers:{cookie}});
   assert.ok(listed.text.includes('href="'+loginUrl(uuid)+'"'));
   assert.ok(!listed.text.includes(secret));
   abort.abort();
   assert.ok(!(await web.call("GET","/native-login/owner/",{headers:{cookie}})).text.includes(uuid));

   const closedForm=await web.call("POST","/native-login/owner/logout",{headers:{cookie,Origin:origin},body:"x=1"});
   assert.equal(closedForm.status,303);
   assert.equal(await channel.authorizeOwner({headers:{cookie}}),null);
   assert.equal(await channel.admit(request),null);
 }finally{await web.close();}
});

test("login links are bounded, same-origin trusted-login paths only and expire with the owner console",async()=>{
 const {channel,advance}=build({maxPending:2,consoleTtlMs:5000});
 const web=await serve(channel.router);
 try{
   const cookie=cookieOf(await signIn(web.call));
   const signal=new AbortController().signal;
   for(const url of [loginUrl(uuid)+"?x=1",loginUrl(uuid)+"#f","https://evil.example/native-login/"+uuid+"/",origin+"/other/"+uuid+"/","not a url"])
     assert.equal(await channel.publishLogin({owner:"owner",url,signal}),false,url);
   assert.equal(await channel.publishLogin({owner:"someone-else",url:loginUrl(uuid),signal}),false);
   assert.equal(await channel.publishLogin({owner:"owner",url:loginUrl(uuid),signal:{}}),false);
   assert.equal(await channel.publishLogin({owner:"owner",url:loginUrl(uuid),signal}),true);
   assert.equal(await channel.publishLogin({owner:"owner",url:loginUrl(uuid),signal}),true);
   assert.equal(await channel.publishLogin({owner:"owner",url:loginUrl(uuid),signal}),false);
   advance(6000);
   assert.equal(await channel.authorizeOwner({headers:{cookie}}),null);
   assert.equal(await channel.admit({}),null);
   assert.match((await web.call("GET","/native-login/owner/",{headers:{cookie}})).text,/type="password"/);
 }finally{await web.close();}
});

test("repeated wrong secrets lock sign-in temporarily, even for the correct secret",async()=>{
 const {channel,advance}=build({maxFailures:3,lockoutMs:10000}),web=await serve(channel.router);
 try{
   for(let i=0;i<3;i++)assert.equal((await signIn(web.call,"wrong-"+i)).status,403);
   assert.equal((await signIn(web.call)).status,429);
   advance(10001);
   assert.equal((await signIn(web.call)).status,303);
   assert.equal((await web.call("POST","/native-login/owner/session",{headers:{Origin:origin},body:"secret="+secret+"&extra=1"})).status,400);
 }finally{await web.close();}
});

test("the controller serves the owner console first and leaves the human login routes untouched",async()=>{
 const {channel}=build();
 const controller=createPlaywrightController({resource:origin+"/mcp",authorizeOwner:channel.authorizeOwner,admit:channel.admit,
   publishLogin:channel.publishLogin,ownerChannelReady:channel.ownerChannelReady,loginTtlMs:60000,sessionTtlMs:60000,
   router:channel.router,close:channel.close});
 const web=await serve(controller.nativeLoginRouter);
 try{
   assert.equal(await controller.ready({}),true);
   assert.match((await web.call("GET","/native-login/owner/")).text,/Owner sign-in/);
   const cookie=cookieOf(await signIn(web.call));
   assert.equal((await web.call("GET","/native-login/"+uuid+"/",{headers:{cookie}})).status,404);
   assert.equal((await web.call("POST","/native-login/"+uuid+"/input",{headers:{cookie}})).status,403);
   await controller.close();
   assert.equal(await controller.ready({}),false);
   assert.equal(await channel.authorizeOwner({headers:{cookie}}),null);
   assert.equal((await web.call("GET","/native-login/owner/")).status,503);
 }finally{await web.close();}
});

test("invalid owner channel configuration is refused",()=>{
 const good={origin,secret,target,loginTtlMs:1000,sessionTtlMs:1000};
 assert.doesNotThrow(()=>createOwnerChannel(good));
 for(const patch of [{secret:"short"},{origin:"http://gateway.example.test"},{origin:origin+"/"},{loginTtlMs:0},{owner:"a b"},
     {target:{...target,pin:"sha256//bad"}},{target:{...target,origin:"http://dp.example.test"}},{target:{...target,account:"a/b"}},
     {target:{...target,captureSurfaces:["Bad Surface"]}},{maxPending:0},{target:null}])
   assert.throws(()=>createOwnerChannel({...good,...patch}),/Trusted owner channel configuration required/,JSON.stringify(Object.keys(patch)));
});
