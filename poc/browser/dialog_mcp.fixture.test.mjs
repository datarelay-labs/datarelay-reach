import assert from "node:assert/strict";
import http from "node:http";
import {once} from "node:events";
import {test} from "node:test";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {createBrowserMcpServer} from "../mcp/browser_mcp_server.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {landPublicFixture,publicAddress} from "./public_fixture.mjs";

// D1 through the real MCP surface: the call that opens a confirm returns with it, the next calls say a dialog is
// waiting instead of hanging, browser_dialog answers it, and a page's dialog_id is not valid for another page.
const host="dialog-one.test";
const html=`<!doctype html><meta charset=utf-8><title>Dialog page</title><h1>Dialog page</h1>
<button type="button" id="del">Delete record</button> <button type="button" id="note">Show notice</button>
<a href="/" target="_blank">Open copy</a><p id="log">idle</p>
<script>const log=t=>{document.getElementById("log").textContent=t;};
document.getElementById("del").onclick=()=>log(confirm("Delete record 42?")?"deleted":"kept");
document.getElementById("note").onclick=()=>{alert("Saved draft");log("noticed");};</script>`;

async function withBrowser(body){
  const policy=createDpTargetPolicy({resolve:async name=>name===host?[publicAddress]:["169.254.169.254"]});
  const leave=landPublicFixture();
  const sockets=new Set(),bindings=new Set();
  const server=http.createServer((request,response)=>{response.setHeader("Content-Type","text/html");response.end(html);});
  server.on("connection",socket=>{sockets.add(socket);socket.once("close",()=>sockets.delete(socket));});
  server.listen(0,"127.0.0.1");await once(server,"listening");
  const origin="http://"+host+":"+server.address().port;
  const registry={list:()=>[],select:()=>({status:"SITE_UNAVAILABLE"}),changing:()=>false};
  const workspace=createBrowserWorkspace({owner:"grant-dialog",member:"dialog",resource:"https://gateway.test/mcp",registry,
    preparePublic:async args=>{
      const binding=await openPlaywrightBinding({publicContext:true,generic:true,resolveDestination:policy.resolveDestination,loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:30000,
        signal:args.signal,onClosed:args.onEnded,registeredOrigin:args.registeredOrigin});
      bindings.add(binding);
      return binding;
    }});
  const mcp=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false});
  const call=async(name,args={})=>JSON.parse((await mcp.handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
  const press=async(page_id,role,name)=>{
    const seen=await call("browser_observe",{view:"target",target:{role,name},page_id});
    assert.equal(seen.status,"OK",JSON.stringify(seen).slice(0,300));
    return call("browser_act_ref",{kind:"click",page_id,ref:seen.data.items[0].ref,revision:seen.data.revision});
  };
  try{
    const nav=await call("browser_navigate",{url:origin+"/"});
    assert.equal(nav.status,"OK",JSON.stringify(nav));
    await body({call,press,page_id:nav.page_id});
  }finally{
    await Promise.allSettled([mcp.server.close(),workspace.close()]);
    await Promise.allSettled([...bindings].map(binding=>binding.dispose()));
    for(const socket of sockets)socket.destroy();
    await new Promise(resolve=>server.close(resolve));
    leave();
  }
}

test("D1 MCP a confirm returns with the opening call, blocks nothing, and is answered by browser_dialog",{timeout:90000},async()=>{
  await withBrowser(async({call,press,page_id})=>{
    const started=Date.now();
    const clicked=await press(page_id,"button","Delete record");
    assert.ok(Date.now()-started<15000,"the call that opened the confirm must return: "+(Date.now()-started));
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    const dialog=clicked.data.dialog;
    assert.equal(dialog.type,"confirm");
    assert.equal(dialog.message,"Delete record 42?");
    const waiting=await call("browser_observe",{view:"overview",page_id});
    assert.equal(waiting.status,"DIALOG_PENDING",JSON.stringify(waiting).slice(0,300));
    assert.equal(waiting.data.dialog.dialog_id,dialog.dialog_id);
    const status=await call("browser_dialog",{action:"status",page_id});
    assert.equal(status.data.pending.dialog_id,dialog.dialog_id);
    const answered=await call("browser_dialog",{action:"accept",dialog_id:dialog.dialog_id,page_id});
    assert.equal(answered.status,"OK",JSON.stringify(answered).slice(0,300));
    assert.equal(answered.data.dialog.state,"accepted");
    const after=await call("browser_observe",{view:"content",page_id});
    assert.equal(after.status,"OK",JSON.stringify(after).slice(0,300));
    assert.ok(JSON.stringify(after.data).includes("deleted"),"the page saw the accepted confirm: "+JSON.stringify(after.data).slice(0,400));
  });
});

test("D1 MCP an alert is reported by the call that opened it",{timeout:90000},async()=>{
  await withBrowser(async({press,page_id})=>{
    const clicked=await press(page_id,"button","Show notice");
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    assert.equal(clicked.data.dialog,undefined);
    assert.deepEqual(clicked.data.dialogs.map(({type,message,state})=>({type,message,state})),
      [{type:"alert",message:"Saved draft",state:"auto_accepted"}]);
  });
});

test("D1 MCP a dialog id is only valid for the page that opened it, and a malformed answer is refused",{timeout:90000},async()=>{
  await withBrowser(async({call,press,page_id})=>{
    const copy=await press(page_id,"link","Open copy");
    assert.equal(copy.status,"OK",JSON.stringify(copy).slice(0,300));
    const [other]=copy.data.page_ids;
    assert.ok(other&&other!==page_id,JSON.stringify(copy.data).slice(0,300));
    const clicked=await press(page_id,"button","Delete record");
    const {dialog_id}=clicked.data.dialog;
    const foreign=await call("browser_dialog",{action:"accept",dialog_id,page_id:other});
    assert.equal(foreign.status,"DIALOG_UNKNOWN",JSON.stringify(foreign));
    assert.equal((await call("browser_dialog",{action:"status",page_id})).data.pending.dialog_id,dialog_id);
    assert.equal((await call("browser_dialog",{action:"accept",page_id})).status,"INVALID_INPUT");
    assert.equal((await call("browser_dialog",{action:"dismiss",dialog_id,page_id})).status,"OK");
  });
});

test("D1 MCP a batch stops at the step that opened a dialog and says how to continue",{timeout:90000},async()=>{
  await withBrowser(async({call,page_id})=>{
    const opened=await call("browser_batch",{page_id,steps:[
      {op:"observe",args:{view:"interactive"}},
      {op:"act_target",args:{target:{role:"button",name:"Delete record"},kind:"click"}},
      {op:"observe",args:{view:"overview"}}
    ]});
    assert.equal(opened.status,"PARTIAL",JSON.stringify(opened).slice(0,400));
    assert.equal(opened.data.complete,false);
    assert.equal(opened.data.stop_reason,"DIALOG_PENDING");
    assert.equal(opened.data.stopped_at,1,"the step that opened the dialog is the last one that ran");
    assert.equal(opened.data.not_executed,1);
    assert.equal(opened.data.results[1].dispatched,true);
    const {dialog}=opened.data.results[1].data;
    assert.equal(dialog.type,"confirm");
    assert.match(opened.data.recovery,/browser_dialog/u);
    // A batch started while the dialog waits runs nothing, and says that nothing was dispatched.
    const refused=await call("browser_batch",{page_id,steps:[{op:"observe",args:{view:"overview"}}]});
    assert.equal(refused.data.stop_reason,"DIALOG_PENDING");
    assert.equal(refused.data.stopped_at,0);
    assert.equal(refused.data.results[0].data.dialog.dialog_id,dialog.dialog_id);
    assert.equal((await call("browser_dialog",{action:"dismiss",dialog_id:dialog.dialog_id,page_id})).status,"OK");
    const after=await call("browser_batch",{page_id,steps:[{op:"observe",args:{view:"overview"}}]});
    assert.equal(after.data.complete,true,JSON.stringify(after).slice(0,300));
  });
});
