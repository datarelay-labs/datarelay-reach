import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {createHash} from "node:crypto";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {dpBrowserSurfaces} from "./dp_browser_surfaces.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {chromium} from "playwright";
import {createRelayCertificate,openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";

const createDpNavigation=(page,origin,verify,options)=>
 createBrowserNavigation(page,origin,verify,{...options,product:dpBrowserSurfaces});

test("direct Chromium uses the pin-checked relay for cookies, redirects and request effects",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const paths=[],diagnostics=[];
 const server=https.createServer({key,cert},(req,res)=>{
   paths.push(req.method+" "+req.url);
   if(req.url==="/"){
     res.writeHead(302,{location:"/home","set-cookie":["fixture=a; Path=/; Secure; HttpOnly","fixture2=b; Path=/; Secure; HttpOnly"]}).end();
   }else if(req.url==="/external")res.writeHead(302,{location:"https://other.invalid/"}).end();
   else if(req.url==="/fixture-reset")req.socket.destroy();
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
   relay=await openPinnedBrowserProxy({origin,pin:"sha256//"+pin,onDiagnostic:event=>diagnostics.push(event),allowRequest:({url,method,body})=>
     method==="GET"&&["/","/home","/external","/unexpected","/fixture-reset","/fixture-attachment"].includes(url.pathname)||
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
     return [search.status,unsafe.status,write.status];
   });
   assert.deepEqual(statuses,[204,403,403]);
   const attachment=await page.evaluate(async()=>{
     const response=await fetch("/fixture-attachment");
     return {status:response.status,disposition:response.headers.get("content-disposition"),
       bytes:(await response.arrayBuffer()).byteLength};
   });
   assert.deepEqual(attachment,{status:403,disposition:null,bytes:0});
   const verify=async()=>({authenticated:true});
   const artifacts=createSessionArtifacts({origin,verify});
   try{
     const ui=createDpNavigation(page,origin,verify,{artifacts,captureAllowed:surface=>surface==="dashboard"});
     for(const input of [{kind:"viewport"},{kind:"element",control:"search"}]){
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
   assert.equal(diagnostics.length,1);
   const [{ms,...fault}]=diagnostics;
   assert.deepEqual(fault,{kind:"browser_relay",phase:"upstream",reason:"connection_reset"});
   assert.ok(Number.isInteger(ms)&&ms>=0);
   assert.deepEqual(paths,["GET /","GET /home","GET /external","GET /unexpected","GET /home","POST /search","GET /fixture-attachment","GET /fixture-reset"]);
 }finally{
   try{await browser?.close();}finally{
     await relay?.close();
     if(server.listening)await new Promise(resolve=>server.close(resolve));
   }
 }
});
