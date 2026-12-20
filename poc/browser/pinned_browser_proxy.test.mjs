import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import http from "node:http";
import {createHash} from "node:crypto";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {chromium} from "playwright";
import {allowUniversalRequest} from "./universal_policy.mjs";
import {createRelayCertificate,openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";

const createPageNavigation=(page,origin,verify,options)=>
 createBrowserNavigation(page,origin,verify,{effectGate:createEffectGate(),...options});

test("direct Chromium uses the pin-checked relay for cookies, redirects and request effects",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const paths=[],diagnostics=[],requests=[];
 const server=https.createServer({key,cert},(req,res)=>{
   paths.push(req.method+" "+req.url);
   if(req.url==="/"){
     res.writeHead(302,{location:"/home","set-cookie":["fixture=a; Path=/; Secure; HttpOnly","fixture2=b; Path=/; Secure; HttpOnly"]}).end();
   }else if(req.url==="/external")res.writeHead(302,{location:"https://other.invalid/"}).end();
   else if(req.url==="/fixture-reset")req.socket.destroy();
   else if(req.url==="/native-denied")res.writeHead(403).end();
   else if(req.url==="/fixture-attachment")res.writeHead(200,{"Content-Disposition":'attachment; filename="fixture.txt"',
     "Content-Type":"application/octet-stream"}).end("attachment bytes");
   else if(req.url==="/unexpected")res.writeHead(302,{location:"/unreviewed"}).end();
   else if(req.url==="/home"){
     assert.equal(req.headers.cookie,"fixture=a; fixture2=b");
     res.writeHead(200,{"content-type":"text/html"}).end("<main>DP fixture</main><button>Search</button>");
   }else res.writeHead(204).end();
 });
 let relay,browser;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   relay=await openPinnedBrowserProxy({origin,pin:"sha256//"+pin,requestMode:()=>"HUMAN_VERIFIED",onDiagnostic:event=>(event.kind==="browser_request"?requests:diagnostics).push(event),allowRequest:({url,method,body})=>
     method==="GET"&&["/","/home","/external","/unexpected","/fixture-reset","/fixture-attachment","/native-denied"].includes(url.pathname)||
     method==="POST"&&url.pathname==="/search"&&body.toString()==='{"query":"fixture"}'});
   browser=await chromium.launch({headless:true,chromiumSandbox:true,proxy:relay.proxy,args:[...relay.args]});
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   const page=await context.newPage();
   const response=await page.goto(origin+"/");
   assert.equal(response.status(),200);
   assert.equal(page.url(),origin+"/home");
   assert.equal(await page.locator("main").textContent(),"DP fixture");
   assert.equal(await page.evaluate(()=>document.cookie),"");
   assert.equal((await page.goto(origin+"/external")).status(),403);
   assert.equal((await page.goto(origin+"/unexpected")).status(),403);
   assert.equal((await page.goto(origin+"/home")).status(),200);
   const statuses=await page.evaluate(async()=>{
     const search=await fetch("/search",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({query:"fixture"})});
     const unsafe=await fetch("/search",{method:"POST",body:"unreviewed"});
     const write=await fetch("/write",{method:"PUT",body:"fixture"});
     const native=await fetch("/native-denied");
     return [search.status,unsafe.status,write.status,native.status];
   });
   assert.deepEqual(statuses,[204,403,403,403]);
   assert.ok(requests.some(e=>e.source==="policy"&&e.status===403&&e.mode==="HUMAN_VERIFIED"));
   assert.ok(requests.some(e=>e.source==="upstream"&&e.status===403&&e.mode==="HUMAN_VERIFIED"));
   assert.equal(new Set(requests.map(e=>e.binding)).size,1);
   const attachment=await page.evaluate(async()=>{
     const response=await fetch("/fixture-attachment");
     return {status:response.status,disposition:response.headers.get("content-disposition"),
       bytes:(await response.arrayBuffer()).byteLength};
   });
   assert.deepEqual(attachment,{status:403,disposition:null,bytes:0});
   const verify=async()=>({authenticated:true});
   const artifacts=createSessionArtifacts({origin,verify});
   try{
     const ui=createPageNavigation(page,origin,verify,{artifacts,captureAllowed:()=>true});
     const seen=await ui.observe({view:"compact"});
     assert.equal(seen.status,"OK");
     const search=seen.data.items.find(item=>item.name==="Search");
     assert.ok(search?.ref,JSON.stringify(seen));
     for(const input of [{kind:"viewport"},{kind:"element",revision:seen.data.revision,ref:search.ref}]){
       const capture=await ui.capture(input);
       assert.equal(capture.status,"OK");
       const {metadata,bytes}= (await artifacts.read(capture.data.id)).data;
       assert.equal(metadata.sha256,createHash("sha256").update(bytes).digest("hex"));
       assert.equal(metadata.bytes,bytes.length);
       assert.equal(bytes.readUInt32BE(16),metadata.width);
       assert.equal(bytes.readUInt32BE(20),metadata.height);
     }
   }finally{artifacts.close();}
   assert.equal((await page.goto(origin+"/fixture-reset")).status(),502);
   const upstreamFaults=diagnostics.filter(event=>event.phase==="upstream");
   assert.equal(upstreamFaults.length,1);
   const [{ms,...fault}]=upstreamFaults;
   assert.deepEqual(fault,{kind:"browser_relay",phase:"upstream",reason:"connection_reset"});
   assert.ok(Number.isInteger(ms)&&ms>=0);
   assert.deepEqual(paths,["GET /","GET /home","GET /external","GET /unexpected","GET /home","POST /search","GET /native-denied","GET /fixture-attachment","GET /fixture-reset"]);
 }finally{
   try{await browser?.close();}finally{
     await relay?.close();
     if(server.listening)await new Promise(resolve=>server.close(resolve));
   }
 }
});

test("G04 Chromium async application requests pass through every live mode and stop outside them",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const hits=[];
 const server=https.createServer({key,cert},(req,res)=>{
   hits.push(req.method+" "+req.url);
   if(req.url==="/home")res.writeHead(200,{"content-type":"text/html"}).end('<main id="chart">Loading</main>');
   else res.writeHead(200,{"content-type":"application/json"}).end('{"value":42}');
 });
 let relay,browser,mode="CLOSED";
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   relay=await openPinnedBrowserProxy({origin,pin:"sha256//"+pin,requestMode:()=>mode,
     allowRequest:()=>allowUniversalRequest({mode})});
   browser=await chromium.launch({headless:true,chromiumSandbox:true,proxy:relay.proxy,args:[...relay.args]});
   const page=await browser.newPage({serviceWorkers:"block",acceptDownloads:false});
   mode="HUMAN_AUTHENTICATED";
   await page.goto(origin+"/home");
   mode="CLOSED";
   const render=()=>page.evaluate(async()=>{
     const results=await Promise.all([
       fetch("/api/system_info"),
       fetch("/api/dashboard/chart-data",{method:"POST",headers:{"Content-Type":"application/json"},body:'{"chart":"fixture"}'}),
       fetch("/api/unknown",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})]);
     if(results.slice(0,2).every(r=>r.ok))document.querySelector("#chart").textContent=String((await results[1].json()).value);
     return results.map(r=>r.status);
   });
   assert.deepEqual(await render(),[403,403,403],"outside a live mode nothing reaches the application");
   assert.equal(await page.locator("#chart").textContent(),"Loading");
   assert.equal(hits.filter(x=>x.startsWith("GET /api")||x.startsWith("POST /api")).length,0);
   for(const next of ["HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI"]){
     mode=next;
     assert.deepEqual(await render(),[200,200,200]);
     assert.equal(await page.locator("#chart").textContent(),"42");
   }
   assert.equal(hits.filter(x=>x==="GET /api/system_info").length,4);
   assert.equal(hits.filter(x=>x==="POST /api/dashboard/chart-data").length,4);
   assert.equal(hits.filter(x=>x==="POST /api/unknown").length,4,"the Universal Browser forwards the application's own request instead of judging it");
 }finally{
   try{await browser?.close();}finally{
     await relay?.close();
     if(server.listening)await new Promise(resolve=>server.close(resolve));
   }
 }
});

test("G04 proxy destination denial is bounded and does not disclose foreign origins", {timeout:10000}, async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 let hits=0,relay;
 const upstream=https.createServer({key,cert},(_q,r)=>{hits++;r.end("fixture");});
 const diagnostics=[];
 try{
  await new Promise(resolve=>upstream.listen(0,"127.0.0.1",resolve));
  const origin="https://127.0.0.1:"+upstream.address().port;
  relay=await openPinnedBrowserProxy({origin,pin:"sha256//"+pin,allowRequest:()=>true,onDiagnostic:e=>diagnostics.push(e)});
  const proxy=new URL(relay.proxy.server);
  const request=(method,path)=>new Promise((resolve,reject)=>{
   const q=http.request({hostname:proxy.hostname,port:proxy.port,method,path},r=>{r.resume();resolve(r.statusCode);});
   q.on("connect",(r,socket)=>{socket.destroy();resolve(r.statusCode);});
   q.on("error",reject);q.end();
  });
  for(let i=0;i<5;i++)assert.equal(await request("CONNECT","private-fixture-"+i+".invalid:443"),403);
  assert.equal(await request("GET","http://private-fixture.invalid/secret"),403);
  assert.equal(hits,0);
  assert.deepEqual(diagnostics.map(({ms,...e})=>e),[
   {kind:"browser_relay",phase:"proxy",reason:"destination_denied"},
   {kind:"browser_relay",phase:"proxy",reason:"protocol_denied"}]);
  assert.doesNotMatch(JSON.stringify(diagnostics),/private-fixture|secret/);
 }finally{
  await relay?.close();
  upstream.closeAllConnections();
  if(upstream.listening)await new Promise(resolve=>upstream.close(resolve));
 }
});

test("G04 experimental read pool denies queued requests after human authority changes",{timeout:15000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 let relay,browser,mode="HUMAN",admitted=0,upstream=0;
 const held=[],diagnostics=[];
 const server=https.createServer({key,cert},(q,r)=>{
   if(q.url==="/"){r.writeHead(200,{"content-type":"text/html"}).end("<main>fixture</main>");return;}
   if(q.url.startsWith("/hold?")){upstream++;held.push(()=>r.end("ok"));return;}
   r.writeHead(404).end();
 });
 try{
   await new Promise(r=>server.listen(0,"127.0.0.1",r));
   const origin="https://127.0.0.1:"+server.address().port;
   relay=await openPinnedBrowserProxy({origin,pin:"sha256//"+pin,readPool:true,requestMode:()=>mode,onDiagnostic:e=>diagnostics.push(e),allowRequest:req=>{
     if(req.url.pathname==="/")return req.method==="GET";
     if(req.url.pathname==="/hold"&&mode==="HUMAN"&&req.method==="GET"){admitted++;return true;}
     return false;
   }});
   browser=await chromium.launch({headless:true,chromiumSandbox:true,proxy:relay.proxy,args:relay.args,timeout:5000});
   const contexts=await Promise.all([browser.newContext({serviceWorkers:"block"}),browser.newContext({serviceWorkers:"block"})]);
   const pages=await Promise.all(contexts.map(c=>c.newPage()));
   await Promise.all(pages.map(p=>p.goto(origin+"/")));
   const results=Promise.all(pages.map((p,n)=>p.evaluate(n=>Promise.all(Array.from({length:6},(_,i)=>fetch("/hold?fixture="+n+"-"+i).then(r=>r.status))),n)));
   results.catch(()=>{});
   const until=Date.now()+10000;
   while((admitted!==12||upstream!==8)&&Date.now()<until)await new Promise(r=>setTimeout(r,20));
   assert.equal(admitted,12);assert.equal(upstream,8);
   mode="AI";held.splice(0).forEach(done=>done());
   const statuses=(await results).flat();
   assert.equal(statuses.filter(x=>x===200).length,8);
   assert.equal(statuses.filter(x=>x===403).length,4);
   assert.equal(upstream,8);
   assert.equal(diagnostics.filter(e=>e.kind==="browser_request"&&e.source==="policy"&&e.status===403&&e.mode==="HUMAN").length,1);
 }finally{
   held.splice(0).forEach(done=>done());await browser?.close();await relay?.close();server.closeAllConnections();await new Promise(r=>server.close(r));
 }
});
