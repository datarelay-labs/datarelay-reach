import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {readdir,readFile} from "node:fs/promises";
import {ownerMarker,processStart} from "./browser_runtime_cleanup.mjs";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

test("direct Playwright opens one pinned private page for the trusted login channel",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const requests=[];
 const server=https.createServer({key,cert},(req,res)=>{
   requests.push(req.url);
   if(req.url==="/")res.writeHead(302,{location:"/login"}).end();
   else if(req.url==="/login")res.writeHead(200,{"content-type":"text/html"}).end("<main>Fixture sign in</main>");
   else res.writeHead(404).end();
 });
 // Other test files run concurrently and allocate their own profiles; only count ours (by owner PID).
 const ours=async()=>{
   const found=[];
   for(const name of (await readdir("/dev/shm")).filter(entry=>/^isoc-playwright-/.test(entry))){
     try{
       if((await readFile("/dev/shm/"+name+"/"+ownerMarker,"utf8")).split(" ")[0]===String(process.pid))found.push(name);
     }catch{}
   }
   return found;
 };
 let binding,page,closed=0,revocations=0,channelSignal;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:5000,sessionTtlMs:5000,
     allowRequest:({url,method,mode})=>mode==="HUMAN"&&method==="GET"&&["/","/login"].includes(url.pathname),
     attachHuman:async input=>{
       ({page,signal:channelSignal}=input);
       assert.equal(page.url(),origin+"/login");
       assert.equal(await page.locator("main").textContent(),"Fixture sign in");
       return {revoke:async()=>{revocations++;return false;},close:async()=>{closed++;}};
     }});
   assert.deepEqual(await binding.proof.status(),{authenticated:false});
   assert.deepEqual(requests,["/","/login"]);
   const created=await ours();
   assert.equal(created.length,1);
   assert.equal((await readFile("/dev/shm/"+created[0]+"/"+ownerMarker,"utf8")).trim(),process.pid+" "+await processStart(process.pid));
   assert.equal(await binding.returnControl(),false);
   await binding.dispose();
   assert.equal(revocations,1);
   assert.equal(closed,1);
   assert.equal(channelSignal.aborted,true);
   assert.equal(page.isClosed(),true);
   assert.deepEqual(await ours(),[]);
   assert.deepEqual(await binding.proof.status(),{authenticated:false,binding_invalid:true});
 }finally{
   await binding?.dispose();
   if(server.listening)await new Promise(resolve=>server.close(resolve));
 }
});
