import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import {randomUUID} from "node:crypto";
import {once} from "node:events";
import {test} from "node:test";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {fixtureBrowserCa} from "./fixture_browser_ca.mjs";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {createBrowserMcpServer} from "../mcp/browser_mcp_server.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {landPublicFixture,publicAddress,publicAddress6} from "./public_fixture.mjs";

test("PC1 Chromium public browsing, isolation, registered coexistence and protected view",{timeout:90000},async t=>{
 const firstHost="public-one.test",otherHost="public-two.example";
 const resourceHosts=Array.from({length:12},(_,index)=>"public-resources-"+index+".test");
 const registeredHost="registered-app.example",untrustedHost="untrusted-public.example";
 const trust=fixtureBrowserCa(t);
 process.env.HOME=trust.home;
 const cert=trust.issue("127.0.0.1",[otherHost,registeredHost]);
 const bindings=new Set();
 const sockets=new Set();
 const cookie="public-fixture-cookie";
 const credential="synthetic-protected-value";
 const native=createDpTargetPolicy({resolve:async host=>{
   if([firstHost,otherHost,registeredHost,untrustedHost,...resourceHosts].includes(host))return ["127.0.0.1"];
   return ["169.254.169.254"];
 }});
 // The HTTP and HTTPS fixtures listen on IPv4 only. The first admitted
 // candidate must fail over before CONNECT or HTTP request bytes are sent.
 const fixturePolicy=createDpTargetPolicy({allowCidrs:["127.0.0.1/32","::1/128"],resolve:async host=>{
   if([firstHost,otherHost].includes(host))return [publicAddress6,publicAddress];
   if([untrustedHost,...resourceHosts].includes(host))return [publicAddress];
   if(host===registeredHost)return ["127.0.0.1"];
   return ["169.254.169.254"];
 }});
 const leave=landPublicFixture();
 let first,second,tlsOther,registeredOrigin,untrusted,thirdPartyHits=0,httpProxyAuthSeen=false,originAuthSeen=false;
 function serve(req,res){
   httpProxyAuthSeen||=Object.hasOwn(req.headers,"proxy-authorization");
   if(req.url==="/challenge"){
     originAuthSeen||=Object.hasOwn(req.headers,"authorization");
     res.writeHead(401,{"WWW-Authenticate":'Basic realm="public-fixture"'}).end("Sign in");
     return;
   }
   if(req.url==="/redirect"){res.writeHead(302,{Location:"http://169.254.169.254/latest/meta-data/"}).end();return;}
   if(req.url==="/upgrade"){res.writeHead(302,{Location:tlsOther}).end();return;}
   if(req.url==="/registered"){res.writeHead(302,{Location:registeredOrigin}).end();return;}
   if(req.url==="/asset.js"){
     thirdPartyHits++;
     res.writeHead(200,{"Content-Type":"text/javascript"}).end('document.querySelector("h1").textContent="Third-party script loaded";');
     return;
   }
   res.setHeader("Content-Type","text/html");
   const path=req.url;
   if(path==="/password")return res.end('<h1>Sign in</h1><form><input type="password" value="'+credential+'"><button>Continue</button></form>');
   if(path==="/cookie"){
     const found=req.headers.cookie?.includes(cookie);
     res.setHeader("Set-Cookie","isoc_fixture="+cookie+"; HttpOnly; SameSite=Lax; Path=/");
     return res.end("<h1>"+(found?"Returning fixture browser":"Fresh fixture browser")+"</h1>");
   }
   if(req.headers.host===new URL(first).host)
     return res.end('<h1>First public page</h1><a href="'+second+'">Follow HTTP</a> <a href="'+tlsOther+'">Follow HTTPS</a>'+
       resourceHosts.map(host=>'<script src="http://'+host+':'+new URL(first).port+'/asset.js"></script>').join(""));
   res.end("<h1>Other fixture page</h1>");
 }
 const plain=http.createServer(serve),secure=https.createServer(cert,serve);
 for(const server of [plain,secure]){
   server.on("connection",socket=>{sockets.add(socket);socket.once("close",()=>sockets.delete(socket));});
   server.listen(0,"127.0.0.1");await once(server,"listening");
 }
 first="http://"+firstHost+":"+plain.address().port;
 second="http://"+otherHost+":"+plain.address().port;
 tlsOther="https://"+otherHost+":"+secure.address().port;
 registeredOrigin="https://"+registeredHost+":"+secure.address().port;
 untrusted="https://"+untrustedHost+":"+secure.address().port;
 const site_id=randomUUID(),record={origin:registeredOrigin,site_id,alias:"Registered",kind:"generic",generic:true};
 const registry={list:()=>[record],select:(_member,id)=>id===site_id?{status:"OK",site:record}:{status:"SITE_UNAVAILABLE"},changing:()=>false};
 let idle;
 const preparePublic=async(args)=>{
   const binding=await openPlaywrightBinding({publicContext:true,generic:true,resolveDestination:fixturePolicy.resolveDestination,loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:idle??30000,
     signal:args.signal,onClosed:args.onEnded,registeredOrigin:args.registeredOrigin});
   assert.equal(binding.captureState,undefined);
   assert.equal(binding.restoreSession,undefined);
   bindings.add(binding);
   return binding;
 };
 const alice=createBrowserWorkspace({owner:"grant-a",member:"a",resource:"https://gateway.test/mcp",registry,preparePublic});
 const bob=createBrowserWorkspace({owner:"grant-b",member:"b",resource:"https://gateway.test/mcp",registry,preparePublic});
 const servers=[alice,bob].map(workspace=>createBrowserMcpServer(null,{
   workspace,browserControlAvailable:()=>false
 }));
 const call=async(server,name,args={})=>JSON.parse((await servers[server].handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 const navigate=url=>call(0,"browser_navigate",{url});
 const observe=(page_id,server=0)=>call(server,"browser_observe",{view:"compact",page_id});
 async function follow(page_id,name){
   const seen=await observe(page_id),item=seen.data.items.find(item=>item.role==="link"&&item.name===name);
   assert.ok(item?.ref,JSON.stringify(seen));
   return call(0,"browser_act_ref",{kind:"open",page_id,ref:item.ref,revision:seen.data.revision});
 }
 try{
   await assert.rejects(native.resolveDestination(firstHost,{publicContext:true}),{code:"DP_ADDRESS_FORBIDDEN"});
   const initial=await navigate(first);
   assert.equal(initial.status,"OK",JSON.stringify(initial));
   assert.equal(initial.facts.http_status,200);
   const page=initial.page_id;
   assert.ok((await observe(page)).data.items.some(item=>item.name==="Third-party script loaded"));
   assert.ok(thirdPartyHits>=resourceHosts.length);
   assert.equal((await follow(page,"Follow HTTP")).status,"OK");
   assert.equal((await navigate(first)).page_id,page);
   assert.equal((await follow(page,"Follow HTTPS")).status,"OK");
   assert.equal((await navigate(first+"/upgrade")).status,"OK");
   const denied=await navigate(first+"/redirect");
   assert.equal(denied.status,"FORBIDDEN",JSON.stringify(denied));
   assert.equal(denied.reason,"destination_not_permitted");
   const certError=await navigate(untrusted);
   assert.equal(certError.status,"UPSTREAM_ERROR",JSON.stringify(certError));
   assert.match(certError.reason,/^ERR_CERT_/u);
   const protectedPage=await navigate(second+"/password");
   assert.equal(protectedPage.status,"AUTH_REQUIRED",JSON.stringify(protectedPage));
   assert.equal(protectedPage.reason,"site_registration_required");
   assert.doesNotMatch(JSON.stringify([protectedPage,await observe(page)]),new RegExp(credential));

   assert.equal((await navigate(first+"/cookie")).status,"OK");
   assert.equal((await navigate(first+"/cookie")).status,"OK");
   assert.ok((await observe(page)).data.items.some(item=>item.name==="Returning fixture browser"));
   const other=await call(1,"browser_navigate",{url:first+"/cookie"});
   assert.notEqual(other.page_id,page);
   assert.ok((await observe(other.page_id,1)).data.items.some(item=>item.name==="Fresh fixture browser"));
   assert.notEqual((await observe(page,1)).status,"OK");
   assert.equal(httpProxyAuthSeen,false);
   for(const origin of [second,tlsOther]){
     const challenge=await navigate(origin+"/challenge");
     assert.equal(challenge.status,"AUTH_REQUIRED",JSON.stringify(challenge));
     assert.equal(challenge.reason,"site_registration_required");
   }
   assert.equal(originAuthSeen,false,"Chromium must not replay proxy auth to an origin challenge");

   const handoff=await navigate(first+"/registered");
   assert.equal(handoff.status,"AUTH_REQUIRED");
   assert.equal(handoff.site_id,site_id);
   let viewer,registered;
   registered=await openPlaywrightBinding({origin:registeredOrigin,pin:"sha256//"+cert.pin,generic:true,registeredSite:true,
     nativeCertificateException:false,connectAddress:"127.0.0.1",resolveDestination:fixturePolicy.resolveDestination,
     loginTtlMs:30000,sessionTtlMs:30000,attachHuman:async input=>{
       viewer=input;await input.page.waitForLoadState("domcontentloaded");
       return {revoke:async()=>true,close:async()=>{}};
     }});
   bindings.add(registered);
   assert.equal(await viewer.returnControl(),true);
   // Complete the registered workspace ticket through its ordinary binding hand-back contract.
   assert.equal(handoff.login_url,alice.registered.loginLink(site_id),"the answer carries the stable link");
   const ticket=new URL((await alice.registered.activate(site_id)).login_url).searchParams.get("request");
   const opened=alice.beginSite({connection:"grant-a",member:"a",request:ticket,profile:record,prepare:async()=>registered});
   assert.equal(await opened.verify(),true);
   const registeredNavigation=await call(0,"browser_navigate",{site_id,url:registeredOrigin});
   assert.equal(registeredNavigation.status,"OK",JSON.stringify(registeredNavigation));
   assert.notEqual(registeredNavigation.page_id,page);
   const routed=await navigate(first+"/registered");
   assert.equal(routed.status,"OK",JSON.stringify(routed));
   assert.equal(routed.page_id,registeredNavigation.page_id);
   const listing=await call(0,"site_list");
   assert.equal(listing.sites[0].site_id,site_id);
   assert.equal(listing.public_context.context_id,initial.context_id);
   assert.equal(listing.pages.length,2);

   assert.equal((await call(0,"site_close",{site_id:initial.context_id})).status,"OK");
   idle=1200;
   const fresh=await navigate(first+"/cookie");
   assert.notEqual(fresh.page_id,page);
   assert.ok((await observe(fresh.page_id)).data.items.some(item=>item.name==="Fresh fixture browser"));
   const until=Date.now()+6000;
   while((await call(0,"site_list")).public_context.state!=="idle"&&Date.now()<until)
     await new Promise(resolve=>setTimeout(resolve,100));
   assert.equal((await call(0,"site_list")).public_context.state,"idle");
   idle=30000;
   assert.notEqual((await navigate(first)).page_id,fresh.page_id);
 }finally{
   await Promise.allSettled(servers.map(({server})=>server.close()));
   await Promise.allSettled([alice.close(),bob.close()]);
   await Promise.allSettled([...bindings].map(binding=>binding.dispose()));
   for(const socket of sockets)socket.destroy();
   await Promise.all([plain,secure].map(server=>new Promise(resolve=>server.close(resolve))));
   leave();
 }
});
