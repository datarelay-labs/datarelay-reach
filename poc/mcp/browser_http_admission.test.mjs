// A1-3 admission control: at the per-connection session bound a newcomer never takes a working session away.
// Idle sessions (and busy ones whose client connection is gone) make room; when every session is held by a
// connected client the newcomer gets a capacity answer with retry guidance and the running calls finish.
// Real SDK Streamable HTTP transport, synthetic loopback fixture only.
import {test} from "node:test";
import assert from "node:assert/strict";
import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {openBrowserHttp} from "./browser_http.mjs";

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const INIT={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"a13",version:"1"}}};

async function harness(options={}){
 let release,entered;
 const gate=new Promise(resolve=>{release=resolve;});
 const inTool=new Promise(resolve=>{entered=resolve;});
 const events=[];
 const h=await openBrowserHttp({
  authorize:async()=>"owner",
  onReject:event=>events.push(event),
  createBinding:async()=>({proof:{},dispose:async()=>{}}),
  createProductMcpServer:async()=>{
   const server=new McpServer({name:"a13",version:"1"});
   server.registerTool("slow",{description:"d",inputSchema:{}},async()=>{entered();await gate;return {content:[{type:"text",text:"SLOW-DONE"}]};});
   server.registerTool("fast",{description:"d",inputSchema:{}},async()=>({content:[{type:"text",text:"fast"}]}));
   return {server,gateway:{close(){}}};
  },
  ...options
 });
 const post=(body,sid,signal)=>fetch(h.url,{method:"POST",signal,headers:{"content-type":"application/json",accept:"application/json, text/event-stream",
  authorization:"Bearer fixture",...(sid?{"mcp-session-id":sid}:{})},body:JSON.stringify(body)});
 const open=async()=>{
  const response=await post(INIT);const sid=response.headers.get("mcp-session-id");await response.text();
  assert.equal((await post({jsonrpc:"2.0",method:"notifications/initialized"},sid).then(r=>r.status)),202);
  return sid;
 };
 const callSlow=(sid,signal)=>post({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}},sid,signal)
  .then(async r=>({status:r.status,body:await r.text()}),error=>({error:String(error.name||error.message)}));
 return {h,post,open,callSlow,inTool,release,events};
}

test("A1-3 every session held by a connected client: the newcomer is told the service is at capacity and the working call finishes",{timeout:20000},async()=>{
 const {h,post,open,callSlow,inTool,release,events}=await harness({maxSessionsPerOwner:1});
 try{
  const first=await open();
  const running=callSlow(first);
  await inTool;

  const second=await post(INIT);
  assert.equal(second.status,429);
  assert.ok(Number(second.headers.get("retry-after"))>=1,"capacity answer carries retry guidance");
  const text=await second.text();
  assert.match(text,/capacity/i);
  assert.match(text,/retry/i);
  assert.equal(second.headers.get("mcp-session-id"),null,"no session was created for the refused newcomer");
  assert.equal(events.some(event=>event.reason==="superseded"),false,"a working session is never superseded");
  assert.equal(events.some(event=>event.status===429&&event.reason==="session_capacity"),true);

  release();
  const done=await running;
  assert.equal(done.status,200);
  assert.match(done.body,/SLOW-DONE/);
  assert.equal((await post({jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"fast",arguments:{}}},first).then(r=>r.status)),200,"the kept session still works");
 }finally{release();await h.close();}
});

test("A1-3 a busy session whose client connection is gone counts as idle and makes room",{timeout:20000},async()=>{
 const {h,post,open,callSlow,inTool,release,events}=await harness({maxSessionsPerOwner:1});
 try{
  const first=await open();
  const abort=new AbortController();
  const running=callSlow(first,abort.signal);
  await inTool;
  abort.abort();
  assert.equal((await running).error,"AbortError");
  await sleep(50);

  const second=await post(INIT);
  assert.equal(second.status,200);
  assert.ok(second.headers.get("mcp-session-id"));
  await second.text();
  assert.equal(events.some(event=>event.kind==="mcp_session"&&event.reason==="evicted"),true);
  assert.equal(events.some(event=>event.reason==="superseded"),false);
 }finally{release();await h.close();}
});

test("A1-3 an idle session still makes room, and a free bound refuses nobody",{timeout:20000},async()=>{
 const {h,post,open,events}=await harness({maxSessionsPerOwner:2});
 try{
  const a=await open(),b=await open();
  assert.notEqual(a,b);
  const c=await post(INIT);
  assert.equal(c.status,200);
  await c.text();
  assert.equal(events.some(event=>event.kind==="mcp_session"&&event.reason==="evicted"),true);
  assert.equal(events.some(event=>event.reason==="session_capacity"),false);
 }finally{await h.close();}
});
