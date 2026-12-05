import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {once} from "node:events";
import {mkdtemp,readdir,rm} from "node:fs/promises";
import https from "node:https";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";

test("UB11 native file quota cancels partial downloads while ordinary HTTP bodies stream",{timeout:60000},async()=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-native-quota-"));
 const KiB=1024,bodySize=2*1024*1024;
 const env={ISOC_FILE_SPOOL_ROOT:root,ISOC_FILE_MAX_BYTES:String(16*KiB),
   ISOC_FILE_BINDING_BYTES:String(24*KiB),ISOC_FILE_GLOBAL_BYTES:String(36*KiB),ISOC_FILE_RELAY_BYTES:String(32*KiB)};
 const previous=Object.fromEntries(Object.keys(env).map(key=>[key,process.env[key]]));
 Object.assign(process.env,env);
 const bindings=[],aborted=new Set();
 let server;
 try{
   const {createRelayCertificate}=await import("./pinned_browser_proxy.mjs");
   const {openPlaywrightBinding}=await import("./playwright_binding.mjs");
   const {key,cert,pin}=await createRelayCertificate();
   const downloads=new Map([["/too-large",17*KiB],["/binding-over",10*KiB],["/global-over",6*KiB]]);
   server=https.createServer({key,cert},async(req,res)=>{
     if(req.url==="/")return res.writeHead(200,{"content-type":"text/html"}).end("<h1>Fixture</h1>");
     if(req.url==="/round-trip"){
       let received=0;
       for await(const bytes of req)received+=bytes.length;
       if(received!==bodySize)return res.writeHead(400).end();
       return res.writeHead(200,{"content-type":"application/octet-stream"}).end(Buffer.alloc(bodySize));
     }
     const size=downloads.get(req.url);
     if(size===undefined)return res.writeHead(404).end();
     res.once("close",()=>{if(!res.writableFinished)aborted.add(req.url);});
     res.writeHead(200,{"content-disposition":'attachment; filename="partial.bin"',
       "content-type":"application/octet-stream"});
     res.write(Buffer.alloc(size));
   });
   server.listen(0,"127.0.0.1");
   await once(server,"listening");
   const origin="https://127.0.0.1:"+server.address().port;
   async function open(){
     let viewer;
     const binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,connectAddress:"127.0.0.1",
       generic:true,policyProfile:"universal",loginTtlMs:20000,sessionTtlMs:50000,
       attachHuman:async input=>{viewer=input;return {revoke:async()=>true,close:async()=>{}};}});
     bindings.push(binding);
     assert.equal(await viewer.returnControl(),true);
     return {ui:binding.ui,page:viewer.page};
   }
   const first=await open();
   assert.deepEqual(await first.page.evaluate(async size=>{
     const result=await fetch("/round-trip",{method:"POST",body:new Uint8Array(size)});
     return [result.status,(await result.arrayBuffer()).byteLength];
   },bodySize),[200,bodySize]);

   async function denied(path,status){
     const result=await first.ui.navigate({surface:"page",path});
     assert.equal(result.status,status,JSON.stringify(result));
     assert.deepEqual(result.data.download_failures,[status]);
     const until=Date.now()+2000;
     while(!aborted.has(path)&&Date.now()<until)await new Promise(resolve=>setTimeout(resolve,25));
     assert.ok(aborted.has(path),"the unfinished response was canceled");
     for(const name of await readdir(root))
       assert.deepEqual(await readdir(join(root,name,"browser")),[]);
   }
   async function stage(ui){
     const bytes=Buffer.alloc(16*KiB);
     const result=await ui.file_put({upload_id:randomUUID(),name:"staged.bin",mime_type:"application/octet-stream",
       total_bytes:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),offset:0,
       data_base64:bytes.toString("base64")});
     assert.equal(result.status,"OK");
   }
   await denied("/too-large","FILE_TOO_LARGE");
   await stage(first.ui);
   await denied("/binding-over","FILE_QUOTA");
   await stage((await open()).ui);
   await denied("/global-over","FILE_QUOTA");
 }finally{
   try{await Promise.all(bindings.map(binding=>binding.dispose()));}
   finally{
     if(server){
       server.closeAllConnections();
       await new Promise(resolve=>server.close(resolve));
     }
     await rm(root,{recursive:true,force:true});
     for(const [key,value] of Object.entries(previous)){
       if(value===undefined)delete process.env[key];
       else process.env[key]=value;
     }
   }
 }
});
