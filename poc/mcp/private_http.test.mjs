import {test} from "node:test";
import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {connect as connectSocket} from "node:net";
import {once} from "node:events";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {openPrivateHttp} from "./private_http.mjs";
test("reusable HTTP boundary validates each request and disposes isolated binding",{timeout:15000},async()=>{
 const keys=[randomUUID(),randomUUID(),randomUUID()],active=new Set(keys);
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 const id=randomUUID(),uri="isoc-artifact://capture/"+id;
 let creates=0,disposes=0;
 const h=await openPrivateHttp({maxSessions:2,authorize:async token=>active.has(token)?"owner-"+keys.indexOf(token):null,
   createBinding:async owner=>{creates++;return {proof:{status:async()=>({authenticated:owner==="owner-0"}),
      compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
      readArtifact:async requested=>owner==="owner-0"&&requested===id?
        {status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:png.length},bytes:Buffer.from(png)}}:{status:"NOT_OBSERVED"},
      dispose:async()=>{disposes++;}};}});
 const url=new URL(h.url),clients=[];
 async function connect(key){
   const c=new Client({name:"test",version:"0.0.1"}),t=new StreamableHTTPClientTransport(url,{requestInit:{headers:{Authorization:"Bearer "+key}}});
   clients.push(c);await c.connect(t);return {c,t};
 }
 async function request(token,sid,data,status){
   const r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json",Accept:"application/json, text/event-stream",
      ...(token?{Authorization:"Bearer "+token}:{}),...(sid?{"Mcp-Session-Id":sid,"MCP-Protocol-Version":"2025-06-18"}:{})},body:JSON.stringify(data)});
   assert.equal(r.status,status);await r.body.cancel();
 }
 const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
 const list={jsonrpc:"2.0",id:1,method:"tools/list"};
 try{
   const a=await connect(keys[0]),b=await connect(keys[1]);
   assert.equal(creates,2);
   assert.equal(JSON.parse((await a.c.callTool({name:"auth_status",arguments:{}})).content[0].text).authenticated,true);
   assert.equal(JSON.parse((await b.c.callTool({name:"auth_status",arguments:{}})).content[0].text).authenticated,false);
   assert.deepEqual((await a.c.readResource({uri})).contents,[{uri,mimeType:"image/png",blob:png.toString("base64")}]);
   await assert.rejects(b.c.readResource({uri}),/Artifact unavailable/);
   const read={jsonrpc:"2.0",id:2,method:"resources/read",params:{uri}};
   await request(keys[1],a.t.sessionId,read,404);
   await request(null,a.t.sessionId,list,401);
   await request(keys[1],a.t.sessionId,list,404);
   // A second initialize for the same connection now supersedes its session (see protocol_compat.test.mjs).
   await request(keys[2],null,init,429);
   await request(keys[0],a.t.sessionId,{...list,extra:"x".repeat(65536)},413);
   active.delete(keys[0]);await request(keys[0],a.t.sessionId,list,401);
   await request(keys[0],a.t.sessionId,read,401);
   active.add(keys[0]);
   const ended=a.t.sessionId;await a.t.terminateSession();
   await request(keys[0],ended,list,404);
   assert.equal(disposes,1);
   assert.equal(creates,2);
 }finally{await h.close();for(const c of clients)await c.close().catch(()=>{});}
 assert.equal(disposes,2);
});

test("authorization is rechecked before initializing newly allocated binding",async()=>{
 let authorized=true,disposed=0;
 const h=await openPrivateHttp({authorize:async()=>authorized?"owner-a":null,
   createBinding:async()=>{authorized=false;return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>null},dispose:async()=>{disposed++;}};}});
 try{
   const r=await fetch(h.url,{method:"POST",headers:{Authorization:"Bearer fixture",Accept:"application/json, text/event-stream","Content-Type":"application/json"},
     body:JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}})});
   assert.equal(r.status,401);await r.body.cancel();assert.equal(disposed,1);
 }finally{await h.close();}
});

test("allocation timeout holds capacity until late adapter disposal, never initializes a late context",{timeout:10000},async()=>{
 let release,created=0,disposed=0,signal;
 const h=await openPrivateHttp({maxSessions:1,allocationTimeoutMs:40,cleanupTimeoutMs:30,
   authorize:async t=>t==="fixture-a"?"owner-a":t==="fixture-b"?"owner-b":null,
   createBinding:async(_owner,ctx)=>{
     created++;signal=ctx.signal;
     if(created===1)await new Promise(r=>{release=r;});
     return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>null},dispose:async()=>{disposed++;}};
   }});
 const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
 const request=async token=>{
   const r=await fetch(h.url,{method:"POST",headers:{Authorization:"Bearer "+token,Accept:"application/json, text/event-stream","Content-Type":"application/json"},body:JSON.stringify(init)});
   const status=r.status;await r.body.cancel();return status;
 };
 try{
   assert.equal(await request("fixture-a"),504);assert.equal(signal.aborted,true);
   assert.equal(await request("fixture-a"),409);assert.equal(await request("fixture-b"),429);
   assert.equal(created,1);assert.equal(disposed,0);
   release();await new Promise(r=>setImmediate(r));assert.equal(disposed,1);
   const c=new Client({name:"after-timeout",version:"1"});
   const t=new StreamableHTTPClientTransport(new URL(h.url),{requestInit:{headers:{Authorization:"Bearer fixture-b"}}});
   try{await c.connect(t);assert.equal(created,2);await t.terminateSession();}finally{await c.close();}
 }finally{release?.();await h.close();}
 assert.equal(disposed,2);
});
test("shutdown cancels pending allocation and disposes a late context without waiting indefinitely",{timeout:10000},async()=>{
 let release,started,disposed=0,signal;
 const ready=new Promise(r=>{started=r;});
 const h=await openPrivateHttp({maxSessions:1,allocationTimeoutMs:10000,cleanupTimeoutMs:30,authorize:async()=>"owner-a",
   createBinding:async(_owner,ctx)=>{
     signal=ctx.signal;
     await new Promise(r=>{release=r;started();});
     return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>null},dispose:async()=>{disposed++;}};
   }});
 const pending=fetch(h.url,{method:"POST",headers:{Authorization:"Bearer fixture",Accept:"application/json, text/event-stream","Content-Type":"application/json"},
   body:JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}})})
   .then(async r=>{await r.body.cancel();return r.status;},()=>null);
 try{
   await ready;await h.close();assert.equal(signal.aborted,true);
   assert.ok([503,null].includes(await pending));
   release();await new Promise(r=>setImmediate(r));assert.equal(disposed,1);
 }finally{release?.();await h.close();}
});

test("owner revocation cancels an in-flight factory and discards its eventual result",{timeout:10000},async()=>{
 let active=true,release,started,disposed=0,signal;
 const ready=new Promise(r=>{started=r;});
 const h=await openPrivateHttp({maxSessions:1,allocationTimeoutMs:10000,cleanupTimeoutMs:30,
   authorize:async()=>active?"owner-a":null,
   createBinding:async(_owner,ctx)=>{
     signal=ctx.signal;await new Promise(r=>{release=r;started();});
     return {proof:{status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>null},dispose:async()=>{disposed++;}};
   }});
 const req=()=>fetch(h.url,{method:"POST",headers:{Authorization:"Bearer fixture",Accept:"application/json, text/event-stream","Content-Type":"application/json"},
   body:JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}})});
 const pending=req();
 try{
   await ready;active=false;await h.revokeOwner("owner-a");assert.equal(signal.aborted,true);
   const denied=await pending;assert.equal(denied.status,401);await denied.body.cancel();
   release();await new Promise(r=>setImmediate(r));assert.equal(disposed,1);
   const stale=await req();assert.equal(stale.status,401);await stale.body.cancel();
 }finally{release?.();await h.close();}
});


test("active stalled disposal cannot delay shutdown or other binding invalidation",{timeout:5000},async()=>{
 let release,disposed=[];
 const h=await openPrivateHttp({maxSessions:2,cleanupTimeoutMs:30,authorize:async t=>t,
   createBinding:async owner=>({proof:{status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>null},dispose:async()=>{
     disposed.push(owner);if(owner==="fixture-a")await new Promise(r=>release=r);
   }})});
 const clients=[];
 try{
   for(const owner of ["fixture-a","fixture-b"]){
     const c=new Client({name:owner,version:"1"});clients.push(c);
     await c.connect(new StreamableHTTPClientTransport(new URL(h.url),{requestInit:{headers:{Authorization:"Bearer "+owner}}}));
   }
   const result=await Promise.race([h.close().then(()=>"closed"),new Promise(r=>setTimeout(()=>r("stalled"),500))]);
   assert.equal(result,"closed");assert.deepEqual(disposed.sort(),["fixture-a","fixture-b"]);
   await assert.rejects(fetch(h.url));
   release();await new Promise(r=>setImmediate(r));assert.equal(disposed.length,2);
 }finally{release?.();await h.close();for(const c of clients)await c.close().catch(()=>{});}
});

test("active revocation removes session immediately but reserves stalled cleanup capacity",{timeout:5000},async()=>{
 let release,disposed=0;
 const h=await openPrivateHttp({maxSessions:1,cleanupTimeoutMs:30,authorize:async t=>t,
   createBinding:async owner=>({proof:{status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>null},dispose:async()=>{
     disposed++;if(owner==="fixture-a")await new Promise(r=>release=r);
   }})});
 const c=new Client({name:"fixture-a",version:"1"}),t=new StreamableHTTPClientTransport(new URL(h.url),{requestInit:{headers:{Authorization:"Bearer fixture-a"}}});
 const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
 const req=async(owner,sid,data)=>{const r=await fetch(h.url,{method:"POST",headers:{Authorization:"Bearer "+owner,Accept:"application/json, text/event-stream","Content-Type":"application/json",...(sid?{"Mcp-Session-Id":sid}: {})},body:JSON.stringify(data)});const status=r.status;await r.body.cancel();return status;};
 try{
   await c.connect(t);const sid=t.sessionId;
   assert.equal(await Promise.race([h.revokeOwner("fixture-a").then(()=>"done"),new Promise(r=>setTimeout(()=>r("stalled"),500))]),"done");
   assert.equal(await req("fixture-a",sid,{jsonrpc:"2.0",id:2,method:"tools/list"}),404);
   assert.equal(await req("fixture-b",null,init),429);assert.equal(disposed,1);
   release();await new Promise(r=>setImmediate(r));
   const b=new Client({name:"fixture-b",version:"1"}),bt=new StreamableHTTPClientTransport(new URL(h.url),{requestInit:{headers:{Authorization:"Bearer fixture-b"}}});
   try{await b.connect(bt);await bt.terminateSession();}finally{await b.close();}
   assert.equal(disposed,2);
 }finally{release?.();await h.close();await c.close().catch(()=>{});}
});


test("failed active disposal permanently reserves capacity",{timeout:5000},async()=>{
 let attempts=0,created=0;
 const h=await openPrivateHttp({maxSessions:1,cleanupTimeoutMs:30,authorize:async t=>t,
  createBinding:async()=>{created++;return {proof:{status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>null},dispose:async()=>{attempts++;throw Error("fixture disposal failure");}};}});
 const c=new Client({name:"fixture-a",version:"1"}),t=new StreamableHTTPClientTransport(new URL(h.url),{requestInit:{headers:{Authorization:"Bearer fixture-a"}}});
 const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
 const req=async owner=>{const r=await fetch(h.url,{method:"POST",headers:{Authorization:"Bearer "+owner,Accept:"application/json, text/event-stream","Content-Type":"application/json"},body:JSON.stringify(init)});const n=r.status;await r.body.cancel();return n;};
 try{await c.connect(t);await h.revokeOwner("fixture-a");assert.equal(attempts,1);assert.equal(await req("fixture-a"),409);assert.equal(await req("fixture-b"),429);assert.equal(created,1);}
 finally{await h.close();await c.close().catch(()=>{});}
});

test("late failed allocation cleanup and missing disposal retain reservations",{timeout:5000},async()=>{
 for(const missing of [false,true]){
  let release,created=0,attempts=0;
  const h=await openPrivateHttp({maxSessions:1,allocationTimeoutMs:30,cleanupTimeoutMs:30,authorize:async t=>t,
    createBinding:async()=>{created++;if(!missing)await new Promise(r=>release=r);return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>null},...(!missing?{dispose:async()=>{attempts++;throw Error("fixture disposal failure");}}:{})};}});
  const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
  const req=async owner=>{const r=await fetch(h.url,{method:"POST",headers:{Authorization:"Bearer "+owner,Accept:"application/json, text/event-stream","Content-Type":"application/json"},body:JSON.stringify(init)});const n=r.status;await r.body.cancel();return n;};
  try{assert.equal(await req("fixture-a"),missing?500:504);if(!missing){release();await new Promise(r=>setImmediate(r));assert.equal(attempts,1);}assert.equal(await req("fixture-a"),409);assert.equal(await req("fixture-b"),429);assert.equal(created,1);}
  finally{release?.();await h.close();}
 }
});

test("revocation during post-factory and SDK initialization reauthorization cannot publish a session",{timeout:5000},async()=>{
 for(const pauseAt of [2,3]){
  let checks=0,release,started,disposals=0,created=0;
  const ready=new Promise(r=>started=r);
  const h=await openPrivateHttp({maxSessions:1,allocationTimeoutMs:1000,cleanupTimeoutMs:50,
   authorize:async token=>{if(++checks===pauseAt){await new Promise(r=>{release=r;started();});}return token;},
   createBinding:async()=>{created++;return {proof:{status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>null},dispose:async()=>{disposals++;}};}});
  const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
  const pending=fetch(h.url,{method:"POST",headers:{Authorization:"Bearer fixture-a",Accept:"application/json, text/event-stream","Content-Type":"application/json"},body:JSON.stringify(init)});
  try{await ready;await h.revokeOwner("fixture-a");const r=await pending;assert.equal(r.headers.has("mcp-session-id"),false);assert.ok(r.status>=400);await r.body.cancel();assert.equal(disposals,1);release();await new Promise(r=>setImmediate(r));assert.equal(created,1);assert.equal(disposals,1);}
  finally{release?.();await h.close();}
 }
});

test("the trusted router receives only OAuth paths and the native-login subtree",async()=>{
 const seen=[];
 const h=await openPrivateHttp({authorize:async()=>null,createBinding:async()=>({dispose:async()=>{}}),
   authRouter:(req,res)=>{seen.push(req.url.split("?")[0]);res.statusCode=200;res.end("trusted");}});
 try{
   const base=new URL(h.url).origin;
   const status=async path=>{const r=await fetch(base+path);await r.body.cancel();return r.status;};
   assert.equal(await status("/native-login/owner/"),200);
   assert.equal(await status("/native-login/11111111-2222-3333-4444-555555555555/frame"),200);
   assert.equal(await status("/authorize"),200);
   for(const path of ["/native-login","/native-login-evil/x","/other","/native-login%2f../x"])assert.equal(await status(path),404,path);
   assert.deepEqual(seen,["/native-login/owner/","/native-login/11111111-2222-3333-4444-555555555555/frame","/authorize"]);
 }finally{await h.close();}
});


test("reset during an incomplete MCP POST logs its transport stage without request material",{timeout:5000},async()=>{
 let authorizeSeen,bodyClosed;
 const authorized=new Promise(resolve=>{authorizeSeen=resolve;});
 const observed=new Promise(resolve=>{bodyClosed=resolve;});
 const h=await openPrivateHttp({authorize:async()=>{authorizeSeen();return "owner";},
   createBinding:async()=>assert.fail("partial request must never allocate"),
   onReject:event=>{if(event.kind==="mcp_transport"&&event.phase==="body")bodyClosed(event);}});
 const url=new URL(h.url),socket=connectSocket({host:url.hostname,port:Number(url.port)});
 try{
   await once(socket,"connect");
   socket.write("POST /mcp HTTP/1.1\r\nHost: "+url.host+"\r\nAuthorization: Bearer fixture-private\r\n"+
     "Content-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"token\":\"fixture-private");
   await authorized;
   socket.resetAndDestroy();
   const {ms,...event}=await observed;
   assert.ok(Number.isInteger(ms)&&ms>=0);
   assert.deepEqual(event,{kind:"mcp_transport",phase:"body",reason:"response_incomplete",method:"POST",headers_sent:false},"the log says what kind of request the client abandoned and whether any answer had started");
 }finally{socket.destroy();await h.close();}
});

test("C05 a client that disconnects while it opens another session on its connection never allocates a replacement binding",{timeout:8000},async()=>{
 let created=0,releaseDispose,disposeStarted,block=false;
 const started=new Promise(resolve=>{disposeStarted=resolve;});
 const h=await openPrivateHttp({maxSessions:2,authorize:async()=>{
     if(block&&!releaseDispose){disposeStarted();await new Promise(resolve=>{releaseDispose=resolve;});}
     return "owner-a";
   },
   createBinding:async()=>{
     ++created;
     return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>null},dispose:async()=>{}};
   }});
 const headers={Authorization:"Bearer fixture",Accept:"application/json, text/event-stream","Content-Type":"application/json"};
 const body=JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}});
 try{
   const first=await fetch(h.url,{method:"POST",headers,body});
   assert.equal(first.status,200);await first.body.cancel();assert.equal(created,1);block=true;
   const abort=new AbortController();
   const second=fetch(h.url,{method:"POST",headers,body,signal:abort.signal}).then(r=>r.status,()=>"aborted");
   await started;abort.abort();assert.equal(await second,"aborted");
   await new Promise(resolve=>setTimeout(resolve,50));
   releaseDispose();
   await new Promise(resolve=>setTimeout(resolve,150));
   assert.equal(created,1,"a client that is already gone must not cause a replacement allocation");
   assert.equal(h.cleanupStatus().pending_allocations,0);
 }finally{releaseDispose?.();await h.close();}
});
