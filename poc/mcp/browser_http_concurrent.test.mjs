// C20: one OAuth connection may hold several MCP sessions at once (a client such as ChatGPT opens a few in
// parallel). They share the connection's one native binding, none of them closes another while it is in use,
// and the binding ends only with the connection's last session. Real SDK Streamable HTTP transport, loopback fixture.
import {test} from "node:test";
import assert from "node:assert/strict";
import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {openBrowserHttp} from "./browser_http.mjs";

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const INIT={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"c20",version:"1"}}};

async function harness(options={}){
 let release,entered,disposed=0,bindings=0;
 const gate=new Promise(resolve=>{release=resolve;});
 const inTool=new Promise(resolve=>{entered=resolve;});
 const events=[];
 const h=await openBrowserHttp({
  authorize:async token=>token==="fixture"?"owner":/^[a-z]+$/u.test(token)?token:null,
  onReject:event=>events.push(event),
  createBinding:async()=>{bindings++;await sleep(20);return {proof:{},dispose:async()=>{disposed++;}};},
  createProductMcpServer:async()=>{
   const server=new McpServer({name:"c20",version:"1"});
   server.registerTool("slow",{description:"d",inputSchema:{}},async()=>{entered();await gate;return {content:[{type:"text",text:"LATE-RESULT"}]};});
   server.registerTool("fast",{description:"d",inputSchema:{}},async()=>({content:[{type:"text",text:"fast"}]}));
   return {server,gateway:{close(){}}};
  },
  ...options
 });
 const post=(body,sid,token="fixture",signal)=>fetch(h.url,{method:"POST",signal,headers:{"content-type":"application/json",accept:"application/json, text/event-stream",
  authorization:"Bearer "+token,...(sid?{"mcp-session-id":sid}:{})},body:JSON.stringify(body)});
 const open=async(token="fixture")=>{
  const response=await post(INIT,undefined,token);assert.equal(response.status,200);
  const sid=response.headers.get("mcp-session-id");await response.text();
  assert.equal((await post({jsonrpc:"2.0",method:"notifications/initialized"},sid,token).then(r=>r.status)),202);
  return sid;
 };
 const fast=async(sid,token="fixture")=>{
  const r=await post({jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"fast",arguments:{}}},sid,token);
  return {status:r.status,body:await r.text()};
 };
 const end=sid=>fetch(h.url,{method:"DELETE",headers:{authorization:"Bearer fixture","mcp-session-id":sid}}).then(async r=>{await r.text();return r.status;});
 return {h,post,open,fast,end,inTool,release,events,counts:()=>({bindings,disposed})};
}

test("C20 a second MCP session on the same connection leaves the first one usable and shares its binding",{timeout:20000},async()=>{
 const {h,open,fast,events,counts}=await harness();
 try{
  const one=await open(),two=await open();
  assert.notEqual(one,two);
  assert.equal((await fast(one)).status,200,"the first session is not closed by the second");
  assert.equal((await fast(two)).status,200);
  assert.deepEqual(counts(),{bindings:1,disposed:0},"both sessions use the connection's one binding");
  assert.equal(h.cleanupStatus().active_transports,2);
  assert.equal(events.some(event=>event.reason==="superseded"),false);
  const initialized=events.filter(event=>event.kind==="mcp_session"&&event.reason==="initialized");
  assert.equal(initialized.length,2);
  assert.equal(initialized[1].concurrent,2,"the second session is reported as a concurrent one");
 }finally{await h.close();}
});

test("C20 a call still running on one session finishes normally when the same connection opens another",{timeout:20000},async()=>{
 const {h,post,open,fast,inTool,release,counts}=await harness();
 try{
  const first=await open();
  const slow=post({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}},first).then(async r=>({status:r.status,body:await r.text()}));
  await inTool;
  const second=await open();
  assert.equal((await fast(second)).status,200);
  release();
  const answered=await slow;
  assert.equal(answered.status,200);
  assert.match(answered.body,/LATE-RESULT/,"the running call delivers its own result");
  assert.deepEqual(counts(),{bindings:1,disposed:0});
 }finally{release();await h.close();}
});

test("C20 a burst of initializes from a new connection all succeed on one binding",{timeout:20000},async()=>{
 const {h,post,fast,counts}=await harness();
 try{
  const responses=await Promise.all([1,2,3,4].map(()=>post(INIT)));
  assert.deepEqual(responses.map(r=>r.status),[200,200,200,200]);
  const sids=responses.map(r=>r.headers.get("mcp-session-id"));
  await Promise.all(responses.map(r=>r.text()));
  assert.equal(new Set(sids).size,4);
  for(const sid of sids){
   assert.equal((await post({jsonrpc:"2.0",method:"notifications/initialized"},sid).then(r=>r.status)),202);
   assert.equal((await fast(sid)).status,200);
  }
  assert.deepEqual(counts(),{bindings:1,disposed:0});
 }finally{await h.close();}
});

test("C20 past the per-connection bound the least recently used idle session is closed, never a busy one",{timeout:20000},async()=>{
 const {h,post,open,fast,inTool,release,events,counts}=await harness({maxSessionsPerOwner:2});
 try{
  const busy=await open();
  const slow=post({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}},busy).then(async r=>({status:r.status,body:await r.text()}));
  await inTool;
  const idle=await open();
  const third=await open();
  assert.equal((await fast(idle)).status,404,"the idle session made room");
  assert.equal((await fast(third)).status,200);
  release();
  const answered=await slow;
  assert.equal(answered.status,200,"the busy session was kept");
  assert.match(answered.body,/LATE-RESULT/);
  assert.equal(events.some(event=>event.kind==="mcp_session"&&event.reason==="evicted"),true);
  assert.deepEqual(counts(),{bindings:1,disposed:0});
  assert.equal(h.cleanupStatus().active_transports,2);
 }finally{release();await h.close();}
});

test("C20 when every session is busy at the bound, the newcomer is refused with retry guidance and the working call finishes (A1-3)",{timeout:20000},async()=>{
 const {h,post,open,fast,inTool,release,counts}=await harness({maxSessionsPerOwner:1});
 try{
  const first=await open();
  const slow=post({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}},first).then(async r=>({status:r.status,body:await r.text()}));
  await inTool;
  const refused=await post(INIT);
  assert.equal(refused.status,429);
  assert.match(await refused.text(),/retry initialize/);
  release();
  const answered=await Promise.race([slow,sleep(2000).then(()=>({hung:true}))]);
  assert.equal(answered.hung,undefined);
  assert.equal(answered.status,200);
  assert.equal((await fast(first)).status,200);
  const second=await open();
  assert.notEqual(second,first);
  assert.equal((await fast(second)).status,200);
  assert.deepEqual(counts(),{bindings:1,disposed:0},"replacing a session keeps the connection's binding");
 }finally{release();await h.close();}
});

test("C20 the binding ends only with the connection's last session, and a new session afterwards gets a new one",{timeout:20000},async()=>{
 const {h,open,fast,end,counts}=await harness();
 try{
  const one=await open(),two=await open();
  assert.equal(await end(one),200);
  await sleep(50);
  assert.deepEqual(counts(),{bindings:1,disposed:0});
  assert.equal((await fast(two)).status,200);
  assert.equal(await end(two),200);
  await sleep(50);
  assert.deepEqual(counts(),{bindings:1,disposed:1});
  const three=await open();
  assert.equal((await fast(three)).status,200);
  assert.deepEqual(counts(),{bindings:2,disposed:1});
 }finally{await h.close();}
 assert.equal(h.cleanupStatus().complete,true);
});

test("C20 revoking the connection ends all its sessions and disposes the shared binding once",{timeout:20000},async()=>{
 const {h,open,fast,counts}=await harness();
 try{
  const sids=[await open(),await open(),await open()];
  await h.revokeOwner("owner");
  for(const sid of sids)assert.equal((await fast(sid)).status,404);
  assert.deepEqual(counts(),{bindings:1,disposed:1});
  assert.equal(h.cleanupStatus().active_transports,0);
 }finally{await h.close();}
 assert.equal(h.cleanupStatus().complete,true);
});

test("C20 capacity still counts connections, not MCP sessions",{timeout:20000},async()=>{
 const {h,post,open,fast}=await harness({maxSessions:1});
 try{
  const one=await open(),two=await open();
  assert.equal((await fast(one)).status,200);
  assert.equal((await fast(two)).status,200);
  const other=await post(INIT,undefined,"other");
  assert.equal(other.status,429,"another connection cannot take the single slot");
  await other.text();
 }finally{await h.close();}
});

test("C20 sessions of one connection never reach another connection's sessions",{timeout:20000},async()=>{
 const {h,open,fast,counts}=await harness();
 try{
  const mine=await open(),theirs=await open("other");
  assert.equal((await fast(theirs,"fixture")).status,404);
  assert.equal((await fast(mine,"other")).status,404);
  assert.equal((await fast(theirs,"other")).status,200);
  assert.deepEqual(counts(),{bindings:2,disposed:0});
 }finally{await h.close();}
});

// Independent audit follow-ups (C20).
test("C20 a session whose request is still being authorized counts as busy and is not evicted",{timeout:20000},async()=>{
 let calls=0,blockAt=-1,unblock,blocked;
 const gate=new Promise(resolve=>{unblock=resolve;}),waiting=new Promise(resolve=>{blocked=resolve;});
 const {h,open,fast,events}=await harness({maxSessionsPerOwner:2,authorize:async token=>{
  if(++calls===blockAt){blocked();await gate;}
  return token==="fixture"?"owner":null;
 }});
 try{
  const older=await open(),newer=await open();
  await fast(newer);
  // The older session's next call stops in its second authorization, after the session was matched.
  blockAt=calls+2;
  const pendingCall=fast(older);
  await waiting;
  const third=await open();
  assert.ok(third);
  unblock();
  assert.equal((await pendingCall).status,200,"the session with a request in progress was kept");
  assert.equal((await fast(newer)).status,404,"the idle session was the one evicted");
  assert.equal(events.filter(event=>event.reason==="superseded").length,0);
 }finally{unblock();await h.close();}
});

test("C20 initializes that arrive while the connection's binding is ending all join its next binding",{timeout:20000},async()=>{
 let bindings=0,disposed=0,letGo;
 const slowDispose=new Promise(resolve=>{letGo=resolve;});
 const {h,post,open,end}=await harness({createBinding:async()=>{bindings++;await sleep(20);
  return {proof:{},dispose:async()=>{await slowDispose;disposed++;}};}});
 try{
  const only=await open();
  assert.equal(await end(only),200);
  const burst=[0,1,2].map(()=>post(INIT).then(async r=>{await r.text();return r.status;}));
  await sleep(50);
  letGo();
  assert.deepEqual(await Promise.all(burst),[200,200,200]);
  assert.equal(bindings,2,"the ended binding is replaced once, not once per request");
  assert.equal(disposed,1);
  assert.equal(h.cleanupStatus().active_transports,3);
 }finally{letGo();await h.close();}
});

test("C20 parallel initializes at the bound never leave more sessions than the bound",{timeout:20000},async()=>{
 const {h,post,open}=await harness({maxSessionsPerOwner:2});
 try{
  await open();await open();
  const statuses=await Promise.all([0,1,2,3].map(()=>post(INIT).then(async r=>{await r.text();return r.status;})));
  assert.ok(statuses.every(status=>status===200||status===429),String(statuses));
  assert.ok(statuses.includes(200));
  await sleep(50);
  assert.ok(h.cleanupStatus().active_transports<=2,"sessions: "+h.cleanupStatus().active_transports);
 }finally{await h.close();}
});

test("C20 a session cannot join a connection while its revocation drains responses",{timeout:20000},async()=>{
 const {h,post,open,inTool,release,counts}=await harness();
 try{
  const first=await open();
  const slow=post({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}},first).then(async r=>{await r.text();return r.status;});
  await inTool;
  const revoking=h.revokeOwner("owner",{drainResponses:true});
  const late=await post(INIT);await late.text();
  assert.notEqual(late.status,200,"no new session joins a connection being revoked");
  release();
  assert.equal(await slow,200,"the draining call still delivers its result");
  await revoking;
  assert.equal(h.cleanupStatus().active_transports,0);
  assert.equal(counts().disposed,1);
 }finally{release();await h.close();}
});

test("C23 aborting a dispatched response leaves both sessions usable and never replays",{timeout:20000},async()=>{
 const {h,post,open,fast,inTool,release,events,counts}=await harness();
 try{
   const one=await open(),two=await open();
   const abort=new AbortController();
   const slow={jsonrpc:"2.0",id:"slow-id",method:"tools/call",params:{name:"slow",arguments:{}}};
   const pending=post(slow,one,"fixture",abort.signal);
   const abandoned=assert.rejects(pending,{name:"AbortError"});
   await inTool;
   abort.abort();
   await abandoned;
   const duplicate=await post(slow,one);
   assert.equal(duplicate.status,409);
   const refusal=await duplicate.json();
   // The original call is still running and may have acted, so the refusal never says nothing happened.
   assert.deepEqual(refusal.error.data,{status:"REQUEST_ID_IN_USE",effect:"unknown"});
   assert.match(refusal.error.message,/do not resend/);
   assert.equal(refusal.id,null);
   release();
   assert.equal((await fast(one)).status,200);
   // The abandoned call finished after its client left: the journal must not count it as delivered.
   const timed=()=>events.filter(event=>event.kind==="mcp_call_timing"&&event.status!=="OK"||
     event.kind==="mcp_call_timing"&&event.correlation_id===undefined);
   for(const until=Date.now()+5000;!events.some(event=>event.status==="RESPONSE_UNDELIVERED")&&Date.now()<until;)
     await new Promise(resolve=>setImmediate(resolve));
   assert.equal(events.filter(event=>event.kind==="mcp_call_timing"&&event.status==="RESPONSE_UNDELIVERED").length,1,JSON.stringify(timed()));
   assert.equal((await fast(two)).status,200);
   assert.deepEqual(counts(),{bindings:1,disposed:0});
 }finally{release();await h.close();}
});

test("C23 tool correlation records match the wire metadata across parallel sessions",{timeout:20000},async()=>{
 const {h,open,post,events}=await harness({createBinding:async()=>({
   proof:{},dispose:async()=>{},browserControlAvailable:()=>true,
   browserUi:{observe:async()=>({status:"OK",data:{view:"overview"}})}
 })});
 try{
   const sessions=[await open(),await open()];
   const records=await Promise.all(sessions.map((sid,index)=>post({
     jsonrpc:"2.0",id:index===0?2:"private-request-id",method:"tools/call",
     params:{name:"browser_observe",arguments:{view:"overview"}}
   },sid).then(async response=>{
     assert.equal(response.status,200);
     return (await response.json()).result._meta;
   })));
   assert.notEqual(records[0].correlation_id,records[1].correlation_id);
   const matched=records.map(record=>events.find(event=>event.correlation_id===record.correlation_id));
   assert.notEqual(matched[0].session_hash,matched[1].session_hash);
   assert.deepEqual(matched.map(event=>event.request_id_kind),["number","string"]);
   for(const event of matched){
     assert.equal(event.protocol_version,"2025-06-18");
     assert.equal(event.tool,"browser_observe");
     assert.equal(event.status,"OK");
     assert.match(event.session_hash,/^[a-f0-9]{12}$/);
     assert.ok(Number.isInteger(event.phase_ms.response_serialize));
   }
   for(const value of [...sessions,"private-request-id"])assert.ok(!JSON.stringify(matched).includes(value));
 }finally{await h.close();}
});

test("C23 a revoked connection reports its running call as an authorization end with an unknown effect",{timeout:20000},async()=>{
 const {h,post,open,inTool,release}=await harness();
 try{
   const one=await open();
   const running=post({jsonrpc:"2.0",id:7,method:"tools/call",params:{name:"slow",arguments:{}}},one);
   await inTool;
   await h.revokeOwner("owner");
   const res=await running;
   assert.equal(res.status,401);
   const body=await res.json();
   assert.deepEqual(body.error.data,{status:"AUTH_REQUIRED",effect:"unknown"});
   assert.equal(body.id,7);
   assert.match(body.error.message,/authorize again/);
 }finally{release();await h.close();}
});
