import {test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {once} from "node:events";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createBrowserMcpServer} from "../mcp/browser_mcp_server.mjs";

const marker="untrusted fixture payload";
const unusual=Buffer.concat([Buffer.from("\ufeff"+marker+" 😀\r\n\u2028\u2029"),Buffer.from([0xff]),Buffer.from(" end")]);
const long="x".repeat(10*1024*1024);
const paged="part 😀\r\n\u2028\u2029".repeat(1900);
const html='<!doctype html><title>Fixture</title><main><h1>Fixture</h1><button>Action</button>'+
 '<table aria-label="Values"><tr><th>Number</th></tr><tr><td>One</td></tr></table></main>';
const documents=new Map([
 ["/json",["application/json",' {"field":[1,2]}\n']],
 ["/xml",["application/xml",'<?xml version="1.0"?><value>one &amp; two</value>']],
 ["/vendor",["application/vnd.api+json",'{"data":[]}']],
 ["/markdown",["text/markdown","# Title\n\n**Body**"]],
 ["/unusual",["text/plain",unusual]],
 ["/long",["text/plain",long]],
 ["/paged",["text/plain",paged]],
 ["/deep",["application/json","[".repeat(7000)+"]".repeat(7000)]],
 ["/empty",["text/plain",""]],
 ["/attachment",["application/json",'{"attachment":true}']]
]);

async function withSite(run){
 let finishStream;
 const server=http.createServer((request,response)=>{
   if(request.url==="/stream"){
     response.writeHead(200,{"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"});
     response.write("first ");
     finishStream=()=>{if(!response.writableEnded)response.end("last");};
     return;
   }
   const [type,source]=documents.get(request.url)??["text/html",html];
   const body=Buffer.from(source);
   response.writeHead(200,{"content-type":type+"; charset=utf-8","content-length":body.length,
     ...(request.url==="/attachment"?{"content-disposition":"attachment; filename=fixture.json"}:{})});
   response.end(body);
 });
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 const origin="http://127.0.0.1:"+server.address().port;
 let browser,mcp;
 try{
   browser=await chromium.launch({headless:true,chromiumSandbox:true});
   const tab=await browser.newPage({viewport:{width:1280,height:720}});
   const ui=createBrowserNavigation(tab,origin,async()=>({authenticated:true}),{
     effectGate:createEffectGate(),publicContext:true
   });
   const audit=[];
   mcp=createBrowserMcpServer(null,{browserUi:ui,browserControlAvailable:()=>true,onAudit:event=>audit.push(event)});
   const call=async args=>JSON.parse((await mcp.handlers.callTool({
     params:{name:"browser_observe",arguments:args}
   },{})).content[0].text);
   const observe=args=>call({view:"text",...args});
   const go=(path,options)=>tab.goto(origin+path,options);
   await run({ui,tab,go,call,observe,audit,finish:()=>finishStream()});
 }finally{
   await mcp?.server.close();
   await browser?.close();
   server.closeAllConnections();
   await new Promise(resolve=>server.close(resolve));
 }
}

test("C45 MCP reads generic JSON, vendor JSON, XML and Markdown exactly and keeps text out of audit",{timeout:60000},async()=>{
 await withSite(async({go,observe,audit})=>{
   for(const path of ["/json","/xml","/vendor","/markdown","/unusual","/deep","/empty"]){
     await go(path);
     const [type,source]=documents.get(path);
     const expected=new TextDecoder().decode(Buffer.from(source));
     const result=await observe({page_size:16384});
     assert.equal(result.status,"OK",JSON.stringify(result).slice(0,300));
     assert.equal(result.data.media_type,type);
     assert.equal(result.data.text,expected);
     assert.equal(result.data.count,[...expected].length);
     assert.equal(result.data.byte_count,Buffer.byteLength(source));
     assert.equal(result.data.next_cursor,null);
     assert.equal(result.data.truncated,false);
     if(path==="/json")assert.deepEqual(result.data.structure,{kind:"object",keys:["field"]});
     else if(path==="/vendor")assert.deepEqual(result.data.structure,{kind:"object",keys:["data"]});
     else if(path==="/deep")assert.deepEqual(result.data.structure,{kind:"array",length:1});
     else assert.equal(result.data.structure,undefined);
   }
   assert.ok(audit.length>0);
   assert.ok(!JSON.stringify(audit).includes(marker));
 });
});

test("C45 MCP pages without losing decoded bytes and rejects an old revision after same-URL reload",{timeout:60000},async()=>{
 await withSite(async({go,observe})=>{
   await go("/paged");
   const first=await observe();
   assert.equal(first.status,"OK",JSON.stringify(first).slice(0,300));
   const {revision}=first.data;
   assert.equal(first.data.next_cursor,4096);
   assert.equal(first.data.count,[...paged].length);
   assert.equal((await observe()).data.revision,revision);
   const parts=[first.data.text];
   let offset=first.data.next_cursor;
   while(offset!==null){
     const result=await observe({revision,offset,page_size:8191});
     assert.equal(result.status,"OK",JSON.stringify(result).slice(0,300));
     assert.equal(result.data.revision,revision);
     parts.push(result.data.text);
     assert.equal(result.data.truncated,result.data.next_cursor!==null);
     assert.ok(result.data.next_cursor===null||result.data.next_cursor>offset);
     offset=result.data.next_cursor;
   }
   assert.deepEqual(Buffer.from(parts.join("")),Buffer.from(paged));
   assert.equal((await observe({page_size:16385})).status,"INVALID_INPUT");
   assert.equal((await observe({offset:1})).status,"INVALID_INPUT");
   await go("/paged");
   assert.equal((await observe({revision,offset:4096})).status,"STALE_REFERENCE");
 });
});

test("C45 bounds a 10 MiB single line and replaces a viewer's lone surrogate before MCP serialization",{timeout:60000},async()=>{
 await withSite(async({tab,go,observe})=>{
   await go("/long");
   const first=await observe({page_size:16384});
   assert.equal(first.status,"OK",JSON.stringify(first).slice(0,300));
   assert.equal(first.data.count,long.length);
   assert.equal(first.data.byte_count,long.length);
   assert.equal(first.data.text,long.slice(0,16384));
   const end=await observe({revision:first.data.revision,offset:long.length-5});
   assert.equal(end.data.text,"xxxxx");
   assert.equal(end.data.next_cursor,null);
   await go("/empty");
   await tab.evaluate(()=>{
     const pre=document.createElement("pre");
     pre.textContent="a\ud800b";
     document.body.replaceChildren(pre);
   });
   // A separate observer attached after the response only has the viewer node.
   const viewer=createBrowserNavigation(tab,new URL(tab.url()).origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
   const mcp=createBrowserMcpServer(null,{browserUi:viewer,browserControlAvailable:()=>true});
   try{
     const result=await mcp.handlers.callTool({params:{name:"browser_observe",arguments:{view:"text"}}},{});
     assert.equal(JSON.parse(result.content[0].text).data.text,"a�b");
   }finally{await mcp.server.close();}
 });
});

test("C45 a document that finishes during the read returns stale and can be read again",{timeout:60000},async t=>{
 await withSite(async({tab,go,observe,finish})=>{
   await go("/stream",{waitUntil:"commit"});
   const evaluate=tab.evaluate.bind(tab);
   const patch=t.mock.method(tab,"evaluate",async(fn,...rest)=>{
     const result=await evaluate(fn,...rest);
     if(typeof fn==="string"&&fn.includes('"read":false')){
       assert.notEqual(result.state,"complete");
       finish();
       await tab.waitForLoadState("load");
     }
     return result;
   });
   try{assert.equal((await observe()).status,"STALE_REFERENCE");}
   finally{patch.mock.restore();finish();}
   assert.equal((await observe()).data.text,"first last");
 });
});

test("C45 text is withheld when the isolation scan cannot prove the document",{timeout:60000},async t=>{
 await withSite(async({tab,go,observe})=>{
   await go("/unusual");
   assert.ok((await observe()).data.text.includes(marker));
   const locator=tab.locator.bind(tab);
   const patch=t.mock.method(tab,"locator",(...args)=>{
     const found=locator(...args);
     const fail=async()=>{throw Error("fixture isolation scan failure");};
     return {count:args[0].startsWith("reach_any_of=")&&!args[0].includes("iframe")?fail:()=>found.count(),evaluateAll:fail};
   });
   try{
     const denied=await observe();
     assert.equal(denied.status,"FORBIDDEN");
     assert.equal(denied.data.credential_isolation,"unavailable");
     assert.equal(denied.data.text,undefined);
   }finally{patch.mock.restore();}
 });
});

test("C45 attachments still download and the current text document stays readable",{timeout:60000},async()=>{
 await withSite(async({tab,go,observe})=>{
   await go("/json");
   const original=await observe();
   const downloaded=tab.waitForEvent("download");
   await assert.rejects(go("/attachment"),/Download is starting|ERR_ABORTED/iu);
   const download=await downloaded;
   assert.equal(download.suggestedFilename(),"fixture.json");
   assert.equal(await download.failure(),null);
   assert.deepEqual(await observe(),original);
 });
});

test("C45 HTML text is unavailable and every existing view keeps its response bytes",{timeout:60000},async()=>{
 await withSite(async({go,call,observe})=>{
   await go("/html");
   const read=async()=>{
     const views=[];
     for(const view of ["overview","content","rows","target","interactive","compact"]){
       const result=await call({view,...(view==="target"?{target:{role:"button",name:"Action"}}:{})});
       assert.equal(result.status,"OK",JSON.stringify(result).slice(0,300));
       views.push(result);
     }
     const compact=views.at(-1).data;
     const ref=compact.items.find(item=>item.role==="table"&&item.ref)?.ref;
     assert.ok(ref);
     const region=await call({view:"region",ref,revision:compact.revision});
     assert.equal(region.status,"OK",JSON.stringify(region).slice(0,300));
     return JSON.stringify([...views,region],(key,value)=>{
       if(key==="snapshot_ms")return 0;
       // How long it took is no part of what was read, and is told only when it was long.
       if(key==="phase_ms")return undefined;
       if(typeof value==="string"&&/^[a-f0-9-]{36}$/u.test(value))return "<opaque>";
       return value;
     });
   };
   const before=await read();
   assert.equal((await observe()).status,"SURFACE_NOT_OBSERVED");
   assert.equal(await read(),before);
 });
});
