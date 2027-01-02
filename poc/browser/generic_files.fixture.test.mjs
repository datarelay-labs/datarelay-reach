import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {test} from "node:test";
import {readdir} from "node:fs/promises";
import {join} from "node:path";
import assert from "node:assert/strict";
import https from "node:https";
import {createHash,randomUUID} from "node:crypto";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {startApp} from "./generic_fixture_app.mjs";
import {createReadMcpServer} from "../mcp/native_read_batch.mjs";
import {openBinding,startPartner,act,withUniversalBinding} from "./generic_browser_session.mjs";

test("UB10 universal native download variants and upload fidelity on two applications",{timeout:120000},async()=>{
 for(const revision of ["a","b"]){
  const app=await startApp(revision);
  let binding;
  try{
   binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,
    loginTtlMs:30000,sessionTtlMs:110000,
    attachHuman:async({page})=>{await page.waitForLoadState("domcontentloaded");return {revoke:async()=>true,close:async()=>{}};}});
   assert.equal(await binding.returnControl(),true);
   const {ui}=binding;
   const target={surface:"page",path:app.cfg.base+"/transfer"};
   assert.equal((await ui.navigate(target)).status,"OK");
   const zipBytes=Buffer.from([0x50,0x4b,3,4,0,255,0,128]);
   const packetBytes=Buffer.from([0xd4,0xc3,0xb2,0xa1,2,0,4,0,255,0]);
   for(const [role,name,expected] of [
     ["link","Attachment",zipBytes],["button","POST attachment",packetBytes],["button","Popup attachment",zipBytes],
     ["link","Network download",packetBytes],["button","Blob",packetBytes],["button","Fetch blob",packetBytes],
     ["button","XHR blob",packetBytes],["button","Data URL",zipBytes],["link","Non-renderable",zipBytes],
     ["link","CSV",Buffer.from("id,name\n1,café\n")],["link","JSON",Buffer.from('{"name":"café"}')],
     ["link","PDF",Buffer.from("%PDF-1.7\n%fixture\n")]
   ]){
    const result=await act(ui,role,name,"click");
    assert.equal(result.status,"OK",JSON.stringify(result));
    const downloaded=result.data.downloads?.[0];
    assert.ok(downloaded,name);
    const file=await binding.readArtifact(downloaded.id,{offset:0,deferDelivery:true});
    assert.deepEqual(file.data.bytes,expected,name);
    assert.equal(createHash("sha256").update(expected).digest("hex"),downloaded.sha256);
   }
   const listed=await ui.artifact_list({});
   const zip=listed.data.artifacts.find(item=>item.name==="résumé report.zip");
   assert.equal(zip.mime_source,"response");
   for(const [role,name,ids] of [["file","Visible file",[zip.id]],["file","Hidden file",[zip.id]],
     ["button","Choose files",[zip.id,zip.id]]]){
    const before=app.state.receivedCount??0;
    const outcome=await act(ui,role,name,"upload",{file_ids:ids});
    for(const deadline=Date.now()+15000;(app.state.receivedCount??0)<before+1&&Date.now()<deadline;)await new Promise(resolve=>setTimeout(resolve,50));
    assert.equal(app.state.receivedCount,before+1);
    assert.equal(outcome.status,"OK",JSON.stringify(outcome));
    assert.deepEqual(app.state.received.map(file=>file.sha256),ids.map(()=>zip.sha256));
    assert.equal(app.state.received[0].name,zip.name);
    assert.equal(app.state.received[0].mime_type,zip.mime_type);
    assert.equal(app.state.received[0].bytes,zip.bytes);
   }
   const large=await ui.navigate({surface:"page",path:app.cfg.base+"/transfer/large"});
   let item=large.data.downloads?.[0];
   if(!item){
     // A transfer of 51 MiB can outlast the call's wait on a busy machine. The call must then say that a download is
     // still running (never leave it unmentioned), and the artifact is listed once it has finished.
     assert.ok(large.data.downloads_pending>=1,"neither a download nor a pending download: "+JSON.stringify(large).slice(0,400));
     for(const deadline=Date.now()+90000;!item&&Date.now()<deadline;){
       await new Promise(resolve=>setTimeout(resolve,100));
       item=(await ui.artifact_list({})).data.artifacts.find(entry=>entry.bytes===51*1024*1024);
     }
   }
   assert.equal(item?.bytes,51*1024*1024);
   if(revision==="a"){
     const {handlers}=await createReadMcpServer(binding.proof,{browserUi:ui,
       browserControlAvailable:binding.browserControlAvailable,readArtifact:binding.readArtifact});
     const fetchChunk=async offset=>{
       const result=await handlers.callTool({params:{name:"artifact_fetch",arguments:{id:item.id,offset}}},{});
       assert.equal(result.isError,false);
       return JSON.parse(result.content[1].text);
     };
     // The first and final responses keep the same opaque chunk format.
     const first=await fetchChunk(0);
     assert.equal(first.transfer_complete,false);
     const lastOffset=item.bytes-first.chunk_bytes;
     const last=await fetchChunk(lastOffset);
     assert.equal(last.transfer_complete,true);
     assert.equal((await fetchChunk(lastOffset)).chunk_sha256,last.chunk_sha256);
   }
   const stage={upload_id:randomUUID(),name:item.name,mime_type:item.mime_type,
     total_bytes:item.bytes,sha256:item.sha256};
   let staged;
   for(let offset=0;offset<item.bytes;){
     const range=await binding.readArtifact(item.id,{offset,deferDelivery:true});
     assert.equal(range.status,"OK");
     const {bytes,range_start}=range.data;
     assert.equal(range_start,offset);
     assert.ok(bytes.length>0);
     const put=await ui.file_put({...stage,offset,data_base64:bytes.toString("base64")});
     assert.equal(put.status,"OK",JSON.stringify(put));
     offset+=bytes.length;
     if(offset<item.bytes)assert.equal(put.data.next_offset,offset);
     else staged=put.data;
   }
   assert.equal(staged.sha256,item.sha256);
   const before=app.state.receivedCount;
   const outcome=await act(ui,"file","Visible file","upload",{file_ids:[staged.id]});
   assert.equal(outcome.status,"OK",JSON.stringify(outcome));
   const until=Date.now()+12000;
   while(app.state.receivedCount===before&&Date.now()<until)await new Promise(resolve=>setTimeout(resolve,50));
   assert.equal(app.state.receivedCount,before+1);
   assert.equal(outcome.data.files[0].mime_source,"browser_path_inference");
   assert.equal(outcome.data.files[0].attached_mime_type,"application/zip");
   assert.equal(app.state.received[0].mime_type,"application/zip");
   assert.equal(app.state.received[0].sha256,item.sha256);
  }finally{try{await binding?.dispose();}finally{await app.close();}}
 }
});

test("UB10 original image and PDF refs preserve bytes across ten private bindings",{timeout:180000},async t=>{
 const root="127.0.0.1",foreign="cdn.original-fixture.test";
 const credentials=await createRelayCertificate();
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==","base64");
 const jpeg=Buffer.from("/9j/4AAQSkZJRgABAQAAAQABAAD//gAYb3JpZ2luYWwgZml4dHVyZSBieXRlc//bAEMABgQFBgUEBgYFBgcHBggKEAoKCQkKFA4PDBAXFBgYFxQWFhodJR8aGyMcFhYgLCAjJicpKikZHy0wLSgwJSgpKP/bAEMBBwcHCggKEwoKEygaFhooKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKP/AABEIAAIAAwMBIgACEQEDEQH/xAAfAAABBQEBAQEBAQAAAAAAAAAAAQIDBAUGBwgJCgv/xAC1EAACAQMDAgQDBQUEBAAAAX0BAgMABBEFEiExQQYTUWEHInEUMoGRoQgjQrHBFVLR8CQzYnKCCQoWFxgZGiUmJygpKjQ1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4eLj5OXm5+jp6vHy8/T19vf4+fr/xAAfAQADAQEBAQEBAQEBAAAAAAAAAQIDBAUGBwgJCgv/xAC1EQACAQIEBAMEBwUEBAABAncAAQIDEQQFITEGEkFRB2FxEyIygQgUQpGhscEJIzNS8BVictEKFiQ04SXxFxgZGiYnKCkqNTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqCg4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2dri4+Tl5ufo6ery8/T19vf4+fr/2gAMAwEAAhEDEQA/AOYooorE+AP/2Q==","base64");
 const pdf=Buffer.from("%PDF-1.7\n%original fixture\n%%EOF\n");
 const uniquePdfs=Array.from({length:10},(_,index)=>Buffer.concat([pdf,Buffer.from("% binding "+index)]));
 const digest=bytes=>createHash("sha256").update(bytes).digest("hex");
 let cdnHits=0,redirectHits=0,port;
 const server=await startPartner(root,credentials,0,(req,res)=>{
   const url=new URL(req.url,"https://"+req.headers.host);
   const send=(mime,bytes)=>res.writeHead(200,{"Content-Type":mime,"Content-Length":bytes.length}).end(bytes);
   if(url.hostname===foreign){cdnHits++;return send("image/png",png);}
   if(url.pathname==="/"){
     res.setHeader("Set-Cookie","original_fixture=authorized; Secure; HttpOnly; SameSite=Strict; Path=/");
     return send("text/html",Buffer.from(`<!doctype html><base href="/docs/"><h1>Original resources</h1><p id="ticker"></p>
       <img width="40" height="30" alt="Original PNG" src="/original.png">
       <img width="40" height="30" alt="Original JPEG" src="/original.png" srcset="/original.jpg?v=version-canary 1x">
       <figure aria-label="Single image figure"><img width="40" height="30" alt="Figure source" src="/original.png"></figure>
       <img width="40" height="30" alt="Inline image" src="data:image/png;base64,${png.toString("base64")}">
       <img width="40" height="30" alt="Foreign image" src="https://${foreign}:${port}/external.png">
       <a href="/original.pdf">Inline PDF</a><a href="/html">HTML file</a>
       <a href="../original.pdf">Relative PDF</a><a href="../download/">Trailing slash</a>
       <a href="/encoded%20file.pdf">Encoded PDF</a><a href="/attachment.pdf">Attachment PDF</a>
       <a href="/original.pdf" target="_blank">New tab PDF</a>
       <a href="/original.pdf?a=1&amp;b=2">Query PDF</a>
       <a href="/original.png" target="_blank">Open image tab</a>
       <a href="/truncated.pdf">Truncated PDF</a><a href="/redirect.pdf">Redirect PDF</a>
       <a href="/original.pdf#page">Hash PDF</a>
       ${uniquePdfs.map((_,index)=>`<a href="/original-${index}.pdf">PDF ${index}</a>`).join("")}`));
   }
   if(url.pathname==="/login")return send("text/html",Buffer.from(
     '<h1>Sign in</h1><form><label>Email <input type="email"></label><label>Password <input type="password"></label><button>Sign in</button></form>'));
   if(!req.headers.cookie?.includes("original_fixture=authorized"))return res.writeHead(401).end();
   if(url.pathname==="/original.png")return send("image/png",png);
   if(url.pathname==="/original.jpg"&&url.search==="?v=version-canary")return send("image/jpeg",jpeg);
   if(["/original.pdf","/download/","/encoded%20file.pdf","/attachment.pdf"].includes(url.pathname)){
    if(url.pathname==="/attachment.pdf")res.setHeader("Content-Disposition",'attachment; filename="manual.pdf"');
    return send("application/pdf",pdf);
   }
   const selected=/^\/original-(\d)\.pdf$/u.exec(url.pathname);
   if(selected)return send("application/pdf",uniquePdfs[Number(selected[1])]);
   if(url.pathname==="/html")return send("text/html",Buffer.from("<h1>HTML must be refused</h1>"));
   if(url.pathname==="/truncated.pdf")return res.writeHead(200,
     {"Content-Type":"application/pdf","Content-Length":pdf.length+4096,"Connection":"close"}).end(pdf);
   if(url.pathname==="/redirect.pdf")return res.writeHead(302,{"Location":"/redirect-target.pdf"}).end();
   if(url.pathname==="/redirect-target.pdf"){redirectHits++;return send("application/pdf",pdf);}
   res.writeHead(404).end();
 });
 port=new URL(server.url).port;
 const origin="https://"+root+":"+port;
 const policy=createDpTargetPolicy({allowCidrs:["127.0.0.0/8"],resolve:async name=>name===foreign?[root]:[]});
 const bindings=[];
 t.after(async()=>{
   try{await Promise.all(bindings.map(({binding})=>binding.dispose()));}
   finally{await server.close();}
 });
 for(let index=0;index<10;index++){
   let page;
   const binding=await openBinding({origin,pin:"sha256//"+credentials.pin,generic:true,registeredSite:true,
     resolveDestination:policy.resolveDestination,
     loginTtlMs:30000,sessionTtlMs:170000,attachHuman:async viewer=>{
       page=viewer.page;
       await page.waitForLoadState("load");
       return {revoke:async()=>true,close:async()=>{}};
     }});
   bindings.push({binding,page});
 }
 assert.ok((await Promise.all(bindings.map(({binding})=>binding.returnControl()))).every(Boolean));
 const originals=[
   ["img","Original PNG",png,"image/png","/original.png"],
   ["img","Original JPEG",jpeg,"image/jpeg","/original.jpg"],
   ["link","Inline PDF",pdf,"application/pdf","/original.pdf"],
   ["link","Relative PDF",pdf,"application/pdf","/original.pdf"],
   ["link","New tab PDF",pdf,"application/pdf","/original.pdf"],
   ["link","Trailing slash",pdf,"application/pdf","/download/"],
   ["link","Encoded PDF",pdf,"application/pdf","/encoded%20file.pdf"],
   ["link","Attachment PDF",pdf,"application/pdf","/attachment.pdf"],
   ["figure","Single image figure",png,"image/png","/original.png"]
 ];
 async function reference(ui,role,name){
   // The compact view is bounded by a time budget: a machine that is busy sees fewer items in one look and says so
   // (truncated, reason snapshot_budget). That is the contract, so the test looks again instead of assuming a full view.
   let observed,item;
   for(let attempt=0;attempt<60;attempt++){
     observed=await ui.observe({view:"compact"});
     assert.equal(observed.status,"OK",JSON.stringify(observed));
     item=observed.data.items.find(entry=>entry.role===role&&entry.name===name);
     if(item?.ref||!(observed.data.truncated&&observed.data.reason==="snapshot_budget"))break;
   }
   assert.ok(item?.ref,name+" "+JSON.stringify({...observed.data,items:observed.data.items.length,names:observed.data.items.map(entry=>entry.name).slice(0,60)}).slice(0,1500));
   return {revision:observed.data.revision,ref:item.ref,kind:"download"};
 }
 async function retrieve(binding,[role,name,bytes,mime,path],mutate=async()=>{}){
   const ref=await reference(binding.ui,role,name);
   await mutate();
   const result=await binding.ui.act_ref(ref);
   assert.equal(result.status,"OK",JSON.stringify(result));
   const item=result.data;
   assert.equal(item.sha256,digest(bytes));
   assert.equal(item.complete,true);
   assert.equal(item.mime_type,mime);
   assert.equal(item.source,origin+path);
   assert.equal(item.source_kind,role==="link"?"link":"image");
   assert.doesNotMatch(JSON.stringify(item),/version-canary|original_fixture|authorized/u);
   assert.equal(item.bytes,bytes.length);
   const first=await binding.readArtifact(item.id,{offset:0,limit:8});
   const last=await binding.readArtifact(item.id,{offset:8});
   assert.deepEqual(Buffer.concat([first.data.bytes,last.data.bytes]),bytes);
   return item.id;
 }
 const ids=await Promise.all(bindings.map(({binding},index)=>
   retrieve(binding,["link","PDF "+index,uniquePdfs[index],"application/pdf","/original-"+index+".pdf"])));
 assert.equal(new Set(ids).size,10);
 const {binding,page}=bindings[0],{ui}=binding;
 const numberOfTabs=binding.listPages().length;
 for(const original of originals)await retrieve(binding,original);
 assert.equal(binding.listPages().length,numberOfTabs,"downloads do not activate their anchors");
 const relative=originals.find(([,name])=>name==="Relative PDF");
 await retrieve(binding,relative,()=>page.evaluate(()=>{
   document.querySelector("#ticker").textContent="tick";
   location.hash="details";
 }));
 await retrieve(binding,relative,()=>page.evaluate(()=>history.pushState({},"","/spa/route")));
 await page.evaluate(()=>history.replaceState({},"","/"));
 const rebased=await reference(ui,"link","Relative PDF");
 await page.locator("base").evaluate(node=>node.href="/other/path/");
 assert.deepEqual(await ui.act_ref(rebased),{status:"STALE_REFERENCE",data:{reason:"link_changed"}});
 await page.locator("base").evaluate(node=>node.href="/docs/");
 const query=await reference(ui,"link","Query PDF");
 assert.equal((await ui.act_ref(query)).status,"FILE_TRANSFER_UNAVAILABLE");
 await page.getByRole("link",{name:"Query PDF"}).evaluate(node=>node.search="?b=2&a=1");
 assert.deepEqual(await ui.act_ref(query),{status:"STALE_REFERENCE",data:{reason:"link_changed"}});
 const removed=await reference(ui,"link","Relative PDF");
 await page.getByRole("link",{name:"Relative PDF"}).evaluate(node=>node.replaceWith(node.cloneNode(true)));
 assert.deepEqual(await ui.act_ref(removed),{status:"STALE_REFERENCE",data:{reason:"element_gone"}});
 const reloaded=await reference(ui,"link","Inline PDF");
 await page.reload();
 assert.deepEqual(await ui.act_ref(reloaded),{status:"STALE_REFERENCE",data:{reason:"document_changed"}});
 const opened=await act(ui,"link","Open image tab","click");
 assert.equal(opened.status,"OK",JSON.stringify(opened));
 const popup=binding.listPages().find(entry=>entry.id===opened.data.page_ids?.[0]);
 assert.ok(popup,"the approved image document is listed as a tab");
 const imageTab=await popup.ui.observe({view:"compact"});
 assert.equal(imageTab.status,"OK",JSON.stringify(imageTab));
 assert.deepEqual(imageTab.data.images.map(({kind,width,height})=>[kind,width,height]),[["image_document",1,1]]);

 assert.equal((await binding.readArtifact(ids[1],{offset:0})).status,"NOT_OBSERVED");
 assert.deepEqual(await ui.act_ref(await reference(ui,"img","Inline image")),
   {status:"FILE_TRANSFER_UNAVAILABLE",data:{source_kind:"data"}});
 assert.equal(await page.locator('img[alt="Foreign image"]').evaluate(img=>img.naturalWidth>0),true);
 const loadedCdnHits=cdnHits;
 assert.deepEqual(await ui.act_ref(await reference(ui,"img","Foreign image")),
   {status:"FILE_TRANSFER_UNAVAILABLE",data:{reason:"origin_not_approved"}});
 assert.equal(cdnHits,loadedCdnHits);
 assert.equal((await ui.act_ref(await reference(ui,"link","Hash PDF"))).status,"FILE_TRANSFER_UNAVAILABLE");
 for(const name of ["HTML file","Truncated PDF","Redirect PDF"])
   assert.equal((await ui.act_ref(await reference(ui,"link",name))).status,"DOWNLOAD_FAILED",name);
 assert.equal(redirectHits,0);
 const stale=await reference(ui,"img","Original PNG");
 await page.locator('img[alt="Original PNG"]').evaluate(img=>img.replaceWith(img.cloneNode()));
 assert.equal((await ui.act_ref(stale)).status,"STALE_REFERENCE");
 const signedOut=await reference(ui,"link","Inline PDF");
 await page.context().clearCookies();
 assert.equal((await ui.act_ref(signedOut)).status,"AUTH_REQUIRED");
 await page.goto(origin+"/login");
 assert.equal((await ui.act_ref(signedOut)).status,"AUTH_REQUIRED");
});

test("UB10 registered popup downloads and explicit file drops preserve original bytes",{timeout:60000},async t=>{
 const app=await startApp("a");
 t.after(()=>app.close());
 const binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:"127.0.0.1",generic:true,
   loginTtlMs:30000,sessionTtlMs:55000,
   attachHuman:async({page})=>{await page.waitForLoadState("domcontentloaded");return {revoke:async()=>true,close:async()=>{}};}});
 try{
   assert.equal(await binding.returnControl(),true);
   assert.equal((await binding.ui.navigate({surface:"page",path:app.cfg.base+"/transfer"})).status,"OK");
   const opened=await act(binding.ui,"link","Open transfer tab","click");
   assert.equal(opened.status,"OK");
   const [pageId]=opened.data.page_ids;
   const popup=binding.listPages().find(entry=>entry.id===pageId);
   assert.ok(popup);
   const download=await act(popup.ui,"link","Attachment","click");
   assert.equal(download.status,"OK");
   const [file]=download.data.downloads;
   const original=Buffer.from([0x50,0x4b,3,4,0,255,0,128]);
   assert.equal(file.name,"résumé report.zip");
   assert.equal(file.mime_type,"application/zip");
   assert.equal(file.bytes,original.length);
   assert.equal(file.sha256,createHash("sha256").update(original).digest("hex"));
   const read=await binding.readArtifact(file.id,{offset:0,deferDelivery:true});
   assert.deepEqual(read.data.bytes,original);
   const args={file_ids:[file.id,file.id],drop:true};
   const accepted=await act(popup.ui,"button","Drop files here","upload",args);
   assert.equal(accepted.status,"OK",JSON.stringify(accepted));
   assert.equal(accepted.data.outcome,"FILES_DROPPED");
   assert.deepEqual(app.state.received,Array.from({length:2},()=>({
     name:file.name,mime_type:file.mime_type,bytes:file.bytes,sha256:file.sha256
   })));
   const before=app.state.receivedCount;
   assert.equal((await act(popup.ui,"button","Reject file drops","upload",args)).status,"UPLOAD_FAILED");
   assert.equal((await act(popup.ui,"file","Choose folder","upload",{file_ids:[file.id]})).status,"UPLOAD_TARGET_UNSUPPORTED");
   assert.equal(app.state.receivedCount,before);
 }finally{await binding.dispose();}
});

test("UB10 ten universal bindings transfer concurrently with isolated spool budgets",{timeout:120000},async t=>{
 const {readdir,readFile,stat}=await import("node:fs/promises");
 const {join}=await import("node:path");
 const app=await startApp("a"),bindings=[];
 const before=process.memoryUsage().rss;
 const root=process.env.ISOC_FILE_SPOOL_ROOT??"/dev/shm";
 const owned=async()=>{
   const dirs=await readdir(root);
   const mine=[];
   for(const dir of dirs.filter(name=>name.startsWith("isoc-files-"))){
     const path=join(root,dir);
     if((await readFile(join(path,".isoc-owner"),"utf8").catch(()=>"")).startsWith(process.pid+" "))mine.push(path);
   }
   return mine;
 };
 const initial=await owned();
 try{
  for(let index=0;index<10;index++){
   bindings.push(await openBinding({origin:app.origin,pin:app.pin,generic:true,resolveDestination:createDpTargetPolicy({allowCidrs:["127.0.0.0/8"]}).resolveDestination,
     loginTtlMs:30000,sessionTtlMs:100000,attachHuman:async({page})=>{await page.waitForLoadState("domcontentloaded");return {revoke:async()=>true,close:async()=>{}};}}));
  }
  assert.ok((await Promise.all(bindings.map(binding=>binding.returnControl()))).every(Boolean));
  const results=await Promise.all(bindings.map(binding=>binding.ui.navigate({surface:"page",path:app.cfg.base+"/transfer/medium"})));
  const items=results.map(result=>result.data.downloads[0]);
  assert.equal(new Set(items.map(item=>item.id)).size,10);
  assert.ok(items.every(item=>item.bytes===2*1024*1024&&item.sha256===items[0].sha256));
  const directories=(await owned()).filter(path=>!initial.includes(path));
  assert.equal(directories.length,10);
  let spoolBytes=0;
  for(const directory of directories){
   for(const item of items){
    spoolBytes+=(await stat(join(directory,item.id,"medium.bin")).catch(()=>null))?.size??0;
   }
  }
  assert.equal(spoolBytes,20*1024*1024);
  let peakRss=process.memoryUsage().rss;
  const sample=setInterval(()=>{peakRss=Math.max(peakRss,process.memoryUsage().rss);},20);
  try{
   const uploads=await Promise.all(bindings.map(async(binding,index)=>{
    const {ui}=binding;
    assert.equal((await ui.navigate({surface:"page",path:app.cfg.base+"/transfer"})).status,"OK");
    return act(ui,"file","Visible file","upload",{file_ids:[items[index].id]});
   }));
   assert.ok(uploads.every(result=>result.status==="OK"));
   // An OK upload means the file was attached to the page's input. The page's own change handler posts it afterwards,
   // so the fixture server receives each request on the page's schedule, not on the tool's.
   for(const deadline=Date.now()+30000;(app.state.receivedCount??0)<10&&Date.now()<deadline;)await new Promise(resolve=>setTimeout(resolve,50));
   assert.equal(app.state.receivedCount,10);
   assert.equal(app.state.received[0].sha256,items[0].sha256);
  }finally{clearInterval(sample);}
  t.diagnostic(JSON.stringify({bindings:10,spoolBytes,nodeRssBefore:before,nodeRssUploadPeak:peakRss}));
  const wrong=await Promise.all(bindings.map((binding,index)=>binding.readArtifact(items[(index+1)%10].id,{offset:0})));
  assert.ok(wrong.every(result=>result.status==="NOT_OBSERVED"));
  await Promise.all(bindings.map(async(binding,index)=>{
   const {id,sha256}=items[index];
   const digest=createHash("sha256");
   for(let offset=0;offset<items[index].bytes;offset+=512*1024){
    const file=await binding.readArtifact(id,{offset});
    assert.equal(file.status,"OK");
    digest.update(file.data.bytes);
   }
   assert.equal(digest.digest("hex"),sha256);
   // A fully read file stays listed for a bounded retry window, so a client whose response was lost can fetch again.
   assert.deepEqual((await binding.ui.artifact_list({})).data.artifacts.map(item=>item.id),[id]);
  }));
 }finally{
  try{await Promise.allSettled(bindings.map(binding=>binding.dispose()));}finally{await app.close();}
 }
 assert.deepEqual((await owned()).sort(),initial.sort());
});

test("UB11 universal binding streams SSE, echoes WebSocket, downloads attachments and denies foreign redirects",{timeout:120000},async()=>{
 const partner=await startPartner();
 let app;
 try{
   app=await startApp("a",partner.url);
   await withUniversalBinding(app,async(binding,viewer)=>{
     const {page}=viewer;
     await page.goto(app.origin+"/preferences");
     const streamed=await page.evaluate(()=>Promise.all([
       new Promise((resolve,reject)=>{
         const stream=new EventSource("/fixture-events"),messages=[];
         stream.onmessage=event=>{
           messages.push(event.data);
           if(messages.length===2){stream.close();resolve(messages);}
         };
         stream.onerror=()=>{stream.close();reject(Error("SSE failed"));};
       }),
       new Promise((resolve,reject)=>{
         const socket=new WebSocket(location.origin.replace(/^https:/u,"wss:")+"/fixture-echo");
         socket.onopen=()=>socket.send("tunnel echo");
         socket.onmessage=event=>resolve(event.data);
         socket.onerror=()=>reject(Error("WebSocket failed"));
       })
     ]));
     assert.deepEqual(streamed,[["first","second"],"tunnel echo"]);
     assert.equal(await viewer.returnControl(),true);
     const ui=binding.ui;
     assert.equal((await ui.navigate({surface:"page",path:app.cfg.base+"/transfer"})).status,"OK");
     const downloaded=await act(ui,"link","Attachment","click");
     assert.equal(downloaded.status,"OK",JSON.stringify(downloaded));
     const [item]=downloaded.data.downloads;
     assert.equal(item.name,"résumé report.zip");
     assert.equal(item.mime_source,"response");
     assert.deepEqual((await binding.readArtifact(item.id,{offset:0})).data.bytes,
       Buffer.from([0x50,0x4b,3,4,0,255,0,128]));

     const [redirect]=await Promise.all([
       page.waitForResponse(response=>response.url()===app.origin+"/go"),
       assert.rejects(page.goto(app.origin+"/go"),/ERR_TUNNEL_CONNECTION_FAILED/u)
     ]);
     assert.equal(redirect.status(),302);
     assert.equal(partner.hits(),0);
   });
 }finally{
   await Promise.all([app?.close(),partner.close()]);
 }
});

test("UB11 a native event stream stays usable beyond the former relay deadline",{timeout:100000},async()=>{
 const app=await startApp("a",undefined,{eventDelay:61500});
 try{
   await withUniversalBinding(app,async(_binding,viewer)=>{
     await viewer.page.goto(app.origin+"/preferences");
     assert.equal(await viewer.returnControl(),true);
     const messages=await viewer.page.evaluate(()=>new Promise((resolve,reject)=>{
       const stream=new EventSource("/fixture-events"),received=[];
       stream.onmessage=event=>{
         received.push(event.data);
         if(received.length===2){stream.close();resolve(received);}
       };
       stream.onerror=()=>{stream.close();reject(Error("event stream disconnected"));};
     }));
     assert.deepEqual(messages,["first","second"]);
   },{sessionTtlMs:90000});
 }finally{await app.close();}
});

test("UB11 native login viewer records upstream script errors and masked network failures",{timeout:45000},async()=>{
 const app=await startApp("a"),events=[];
 try{
   await withUniversalBinding(app,async(_binding,viewer)=>{
     await viewer.page.goto(app.origin+"/fixture-boot-error");
     assert.ok(viewer.loadIssue());
     assert.ok(events.some(event=>event.kind==="browser_request"&&event.source==="upstream"&&
       event.status===522&&event.destination==="script"));
     await viewer.page.evaluate(()=>fetch("/fixture-network-error?secret=fixture-secret").catch(()=>null));
     const relayFailure=events.find(event=>event.kind==="browser_request"&&event.source==="relay"&&event.status===502);
     assert.equal(relayFailure?.reason,"upstream_closed",JSON.stringify(events.filter(event=>event.source==="relay")));
     assert.doesNotMatch(JSON.stringify(events),/fixture-network-error|fixture-secret/u);
   },{onDiagnostic:event=>events.push(event)});
 }finally{await app.close();}
});
