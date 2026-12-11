import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createDialogControl} from "./dialog_control.mjs";

// D1 JavaScript dialogs. A page dialog stops the page's script and every browser command that needs the page, so a
// dialog the caller cannot see makes the next call hang. The contract pinned here, against a real browser:
// - alert and beforeunload are accepted at once (alert has nothing to decide; accepting beforeunload keeps the
//   navigation the caller asked for) and the caller is told what was said;
// - confirm and prompt are never decided on the caller's behalf: the action that opened one returns at once with
//   the dialog, and only an explicit accept or dismiss answers it;
// - while a dialog is waiting every other call says so at once instead of hanging;
// - a dialog nobody answers is cancelled safely after a deadline and the caller can read that it was;
// - a dialog belongs to the session that saw it: a repeated answer or another session's id changes nothing.
const shell=(body,script)=>"<!doctype html><meta charset=utf-8><title>dialogs</title><body>"+body+"<script>"+script+"</script>";
const pages={
 "/dialogs":shell('<h1>Dialogs</h1><button id="del">Delete record</button><button id="note">Show notice</button><button id="ask">Rename item</button><p id="log">idle</p>',
  `const log=t=>{document.getElementById("log").textContent=t;};
document.getElementById("del").onclick=()=>log(confirm("Delete record 42?")?"deleted":"kept");
document.getElementById("note").onclick=()=>{alert("Saved draft");log("noticed");};
document.getElementById("ask").onclick=()=>{const v=prompt("New name","untitled");log(v===null?"cancelled":"renamed:"+v);};`),
 "/dirty":shell('<h1>Unsaved</h1><button id="edit">Edit</button>',
  `document.getElementById("edit").onclick=()=>{window.onbeforeunload=event=>{event.preventDefault();event.returnValue="";};};`),
 "/plain":shell("<h1>Plain</h1>","")
};

async function withSession(path,options,body){
 const server=createServer((request,response)=>{
  const route=request.url.split("?")[0];
  if(pages[route]){response.writeHead(200,{"content-type":"text/html"});response.end(pages[route]);return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const open=async()=>{
   const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
   const {dialogTimeoutMs,...rest}=options;
   const dialogs=createDialogControl(page,dialogTimeoutMs===undefined?{}:{timeoutMs:dialogTimeoutMs});
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{policyProfile:"universal",effectGate:createEffectGate(),dialogs,...rest});
   await page.goto(origin+path);
   return {page,ui};
  };
  await body({origin,open,...(await open())});
 }finally{await browser.close();server.close();}
}
const item=(observed,name)=>{
 const found=observed.data?.items?.find(entry=>entry.name===name&&entry.ref);
 assert.ok(found,"missing "+name+" in "+JSON.stringify(observed.data?.items?.map(entry=>entry.name)));
 return found;
};
async function press(ui,name){
 const observed=await ui.observe({view:"interactive"});
 const started=performance.now();
 const result=await ui.act_ref({revision:observed.data.revision,ref:item(observed,name).ref,kind:"click"});
 return {result,elapsed:performance.now()-started};
}
const logText=page=>page.locator("#log").textContent();

test("D1 a confirm waits for an explicit answer and the action that opened it returns at once",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({page,ui})=>{
  const {result,elapsed}=await press(ui,"Delete record");
  assert.ok(elapsed<8000,"the click must not wait for the dialog: "+elapsed);
  assert.equal(result.status,"OK",JSON.stringify(result));
  const dialog=result.data.dialog;
  assert.equal(dialog.type,"confirm");
  assert.equal(dialog.message,"Delete record 42?");
  assert.equal(dialog.state,"pending");
  assert.match(dialog.dialog_id,/^[0-9a-f-]{36}$/u);
  assert.equal(result.data.outcome_facts?.dialog_pending,true);
  // Nothing was decided for the caller.
  const status=await ui.dialog({action:"status"});
  assert.equal(status.status,"OK");
  assert.equal(status.data.pending.dialog_id,dialog.dialog_id);
  const answered=await ui.dialog({action:"accept",dialog_id:dialog.dialog_id});
  assert.equal(answered.status,"OK",JSON.stringify(answered));
  assert.equal(answered.data.dialog.state,"accepted");
  assert.equal(await logText(page),"deleted");
 });
});

test("D1 dismissing a confirm tells the page it was refused",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({page,ui})=>{
  const {result}=await press(ui,"Delete record");
  const answered=await ui.dialog({action:"dismiss",dialog_id:result.data.dialog.dialog_id});
  assert.equal(answered.status,"OK");
  assert.equal(answered.data.dialog.state,"dismissed");
  assert.equal(await logText(page),"kept");
 });
});

test("D1 while a dialog waits every other call says so at once",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({ui})=>{
  const {result}=await press(ui,"Delete record");
  const started=performance.now();
  const observed=await ui.observe({view:"overview"});
  assert.ok(performance.now()-started<3000,"observe must not hang behind the dialog");
  assert.equal(observed.status,"DIALOG_PENDING");
  assert.equal(observed.data.dialog.dialog_id,result.data.dialog.dialog_id);
  await ui.dialog({action:"dismiss",dialog_id:result.data.dialog.dialog_id});
  const after=await ui.observe({view:"overview"});
  assert.equal(after.status,"OK",JSON.stringify(after).slice(0,300));
 });
});

test("D1 an alert is accepted at once and reported with its text",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({page,ui})=>{
  const {result,elapsed}=await press(ui,"Show notice");
  assert.ok(elapsed<8000);
  assert.equal(result.status,"OK",JSON.stringify(result));
  assert.equal(result.data.dialog,undefined,"an alert leaves nothing to answer");
  assert.deepEqual(result.data.dialogs.map(({type,message,state})=>({type,message,state})),
   [{type:"alert",message:"Saved draft",state:"auto_accepted"}]);
  assert.equal(await logText(page),"noticed");
 });
});

test("D1 a prompt takes the caller's text, or is cancelled",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({page,ui})=>{
  const first=await press(ui,"Rename item");
  assert.equal(first.result.data.dialog.type,"prompt");
  assert.equal(first.result.data.dialog.default_value,"untitled");
  const typed=await ui.dialog({action:"accept",dialog_id:first.result.data.dialog.dialog_id,text:"Q4 plan"});
  assert.equal(typed.status,"OK",JSON.stringify(typed));
  assert.equal(await logText(page),"renamed:Q4 plan");
  const second=await press(ui,"Rename item");
  const cancelled=await ui.dialog({action:"dismiss",dialog_id:second.result.data.dialog.dialog_id});
  assert.equal(cancelled.data.dialog.state,"dismissed");
  assert.equal(await logText(page),"cancelled");
 });
});

test("D1 a repeated answer and an unknown id change nothing",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({page,open,ui})=>{
  const {result}=await press(ui,"Delete record");
  const id=result.data.dialog.dialog_id;
  const stranger=await open();
  const foreign=await stranger.ui.dialog({action:"accept",dialog_id:id});
  assert.equal(foreign.status,"DIALOG_UNKNOWN");
  assert.equal((await ui.dialog({action:"accept",dialog_id:"00000000-0000-4000-8000-000000000000"})).status,"DIALOG_UNKNOWN");
  assert.equal((await ui.dialog({action:"status"})).data.pending.dialog_id,id,"the dialog is still waiting");
  assert.equal((await ui.dialog({action:"dismiss",dialog_id:id})).status,"OK");
  const repeat=await ui.dialog({action:"accept",dialog_id:id});
  assert.equal(repeat.status,"DIALOG_NOT_PENDING");
  assert.equal(repeat.data.dialog.state,"dismissed");
  assert.equal(await logText(page),"kept");
 });
});

test("D1 a dialog nobody answers is cancelled and the caller can read that it was",{timeout:60000},async()=>{
 await withSession("/dialogs",{dialogTimeoutMs:400},async({page,ui})=>{
  const {result}=await press(ui,"Delete record");
  assert.equal(result.data.dialog.state,"pending");
  await new Promise(resolve=>setTimeout(resolve,1200));
  const status=await ui.dialog({action:"status"});
  assert.equal(status.data.pending,null);
  assert.equal(status.data.recent[0].dialog_id,result.data.dialog.dialog_id);
  assert.equal(status.data.recent[0].state,"timed_out_dismissed");
  assert.equal(await logText(page),"kept");
  assert.equal((await ui.observe({view:"overview"})).status,"OK");
  const late=await ui.dialog({action:"accept",dialog_id:result.data.dialog.dialog_id});
  assert.equal(late.status,"DIALOG_NOT_PENDING");
 });
});

test("D1 a beforeunload prompt keeps the navigation and is reported",{timeout:60000},async()=>{
 await withSession("/dirty",{},async({page,origin,ui})=>{
  await press(ui,"Edit");
  await page.goto(origin+"/plain",{timeout:15000});
  assert.equal(new URL(page.url()).pathname,"/plain");
  const status=await ui.dialog({action:"status"});
  assert.equal(status.data.pending,null);
  assert.deepEqual(status.data.recent.map(({type,state})=>({type,state})),[{type:"beforeunload",state:"auto_accepted"}]);
 });
});

test("D1 input that is not a dialog request is refused",{timeout:60000},async()=>{
 await withSession("/dialogs",{},async({ui})=>{
  for(const input of [{},{action:"maybe"},{action:"accept"},{action:"accept",dialog_id:"x"},{action:"status",text:"a"},
    {action:"status",extra:1},{action:"accept",dialog_id:"00000000-0000-4000-8000-000000000000",text:5}])
   assert.equal((await ui.dialog(input)).status,"INVALID_INPUT",JSON.stringify(input));
 });
});
