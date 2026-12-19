// D8: at the per-connection session bound, a same-identity initialize supersedes the old MCP session when
// every session is busy. A tools/call still running on the old session must be answered (never left hanging)
// and must not leak its late result. The connection's native binding is kept for the new session (C20).
// Real SDK Streamable HTTP transport, synthetic loopback fixture only.
import {test} from "node:test";
import assert from "node:assert/strict";
import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {openBrowserHttp} from "./browser_http.mjs";

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const INIT={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"d8",version:"1"}}};

async function harness(options={}){
 let release,entered,disposed=0,bindings=0;
 const gate=new Promise(resolve=>{release=resolve;});
 const inTool=new Promise(resolve=>{entered=resolve;});
 const events=[];
 const h=await openBrowserHttp({
  authorize:async()=>"owner",
  onReject:event=>events.push(event),
  createBinding:async()=>{bindings++;return {proof:{},dispose:async()=>{disposed++;}};},
  createProductMcpServer:async()=>{
   const server=new McpServer({name:"d8",version:"1"});
   server.registerTool("slow",{description:"d",inputSchema:{}},async()=>{entered();await gate;return {content:[{type:"text",text:"LATE-RESULT"}]};});
   server.registerTool("fast",{description:"d",inputSchema:{}},async()=>({content:[{type:"text",text:"fast"}]}));
   return {server,gateway:{close(){}}};
  },
  ...options
 });
 const post=(body,sid)=>fetch(h.url,{method:"POST",headers:{"content-type":"application/json",accept:"application/json, text/event-stream",
  authorization:"Bearer fixture",...(sid?{"mcp-session-id":sid}:{})},body:JSON.stringify(body)});
 const open=async()=>{
  const response=await post(INIT);const sid=response.headers.get("mcp-session-id");await response.text();
  assert.equal((await post({jsonrpc:"2.0",method:"notifications/initialized"},sid).then(r=>r.status)),202);
  return sid;
 };
 return {h,post,open,inTool,release,events,counts:()=>({bindings,disposed})};
}

test("D8 a tools/call in flight when the same identity re-initializes at its bound is answered with its own result and the newcomer is refused with retry guidance",{timeout:20000},async()=>{
 const {h,post,open,inTool,release,events,counts}=await harness({maxSessionsPerOwner:1});
 try{
  const first=await open();
  const slow=post({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}},first)
   .then(async r=>({status:r.status,body:await r.text()}),error=>({error:String(error.cause?.code||error.message)}));
  await inTool;

  // A1-3: the working session is not superseded. The newcomer is refused before any session or binding is made.
  const second=await post(INIT);
  assert.equal(second.status,429);
  assert.equal(second.headers.get("mcp-session-id"),null);
  assert.ok(Number(second.headers.get("retry-after"))>=1);
  assert.match(await second.text(),/retry initialize/);
  assert.deepEqual(counts(),{bindings:1,disposed:0});

  // The running call is never left hanging and is answered with its own result, not a stale-session answer.
  release();
  const answered=await Promise.race([slow,sleep(2000).then(()=>({hung:true}))]);
  assert.equal(answered.hung,undefined,"in-flight tools/call stayed pending");
  assert.equal(answered.status,200);
  assert.match(answered.body,/LATE-RESULT/);

  // Once the call is done nobody is waiting on the session, so a retried initialize makes room for itself and keeps the binding (C20).
  const retried=await post(INIT);
  assert.equal(retried.status,200);
  const next=retried.headers.get("mcp-session-id");
  await retried.text();
  assert.notEqual(next,first);
  assert.deepEqual(counts(),{bindings:1,disposed:0});
  assert.equal((await post({jsonrpc:"2.0",method:"notifications/initialized"},next).then(r=>r.status)),202);
  const fast=await post({jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"fast",arguments:{}}},next);
  assert.equal(fast.status,200);
  assert.match(await fast.text(),/"text":"fast"/);
  assert.equal(h.cleanupStatus().active_transports,1);
  assert.equal(events.some(event=>event.reason==="superseded"),false);
 }finally{release();await h.close();}
});

test("per-call cost: initialize and making room report the server time they took, so a client's own cost can be told apart",{timeout:20000},async t=>{
 const {h,open,events}=await harness({maxSessionsPerOwner:1});
 try{
  const samples=[];
  for(let i=0;i<12;i++){
   const before=events.length,started=performance.now();
   await open();
   const session=events.slice(before).filter(event=>event.kind==="mcp_session");
   const initialized=session.find(event=>event.reason==="initialized");
   assert.ok(Number.isSafeInteger(initialized?.ms)&&initialized.ms>=0,"every initialized session carries its server time");
   assert.ok(initialized.ms<=Math.ceil(performance.now()-started),"and it is not longer than the whole exchange");
   if(i>0){
    const superseded=session.find(event=>event.reason==="evicted");
    assert.ok(Number.isSafeInteger(superseded?.ms)&&superseded.ms>=0&&superseded.ms<=initialized.ms,"a supersede is a step inside the initialize that caused it");
   }
   samples.push(initialized.ms);
  }
  t.diagnostic(JSON.stringify({initialize_server_ms:samples}));
 }finally{await h.close();}
});
