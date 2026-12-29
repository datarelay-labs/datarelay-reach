import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {Readable} from "node:stream";
import http from "node:http";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {openBrowserHttp} from "./browser_http.mjs";

async function fixture(t,options={}){
 let request,dispatched=0;
 t.mock.method(http,"createServer",(_options,handler)=>{
   request=handler;
   const server=new EventEmitter();
   server.listen=(_port,_host,ready)=>ready();
   server.address=()=>({port:1234});
   server.close=done=>done();
   return server;
 });
 t.mock.method(StreamableHTTPServerTransport.prototype,"handleRequest",async function(_req,res){
   dispatched++;
   if(dispatched===1){
     this._webStandardTransport.sessionId="fixture-session";
     await this._webStandardTransport._onsessioninitialized(this.sessionId);
     res.writableFinished=true;
     res.emit("finish");
   }
 });
 const h=await openBrowserHttp({
   authorize:async()=>"owner",
   createBinding:async()=>({proof:{},dispose:async()=>{}}),
   createProductMcpServer:async()=>({server:{connect:async()=>{},close:async()=>{}},gateway:{close(){}}}),
   ...options
 });
 function send(body,session){
   const req=Readable.from([Buffer.from(JSON.stringify(body))]);
   Object.assign(req,{url:"/mcp",method:"POST",headers:{host:"127.0.0.1:1234",authorization:"Bearer fixture",
     "content-type":"application/json",...(session?{"mcp-session-id":session}:{})}});
   const res=Object.assign(new EventEmitter(),{
     setHeader(){},writeHead(status){this.status=status;},end(body){this.body=body;this.emit("finish");}
   });
   return {res,done:request(req,res)};
 }
 return {h,send,dispatched:()=>dispatched};
}

test("a disconnected existing request leaves no response to drain after reauthorization",async t=>{
 let checks=0,release,checking;
 const reauthorizing=new Promise(resolve=>{checking=resolve;});
 const {h,send,dispatched}=await fixture(t,{authorize:async()=>{
   if(++checks===5){checking();await new Promise(resolve=>{release=resolve;});}
   return "owner";
 }});
 try{
   await send({method:"initialize"}).done;
   assert.equal(h.cleanupStatus().active_transports,1);
   const {res,done}=send({method:"tools/list"},"fixture-session");
   await reauthorizing;
   res.destroyed=true;
   res.emit("close");
   release();
   await done;
   assert.equal(res.listenerCount("finish"),0);
   assert.equal(res.listenerCount("close"),0);
   assert.equal(dispatched(),1);
 }finally{release?.();await h.close();}
});


test("a session retired during reauthorization gets the same JSON-RPC guidance as a stale session ID",async t=>{
 let checks=0,release,checking;
 const reauthorizing=new Promise(resolve=>{checking=resolve;});
 const {h,send}=await fixture(t,{authorize:async()=>{
   if(++checks===5){checking();await new Promise(resolve=>{release=resolve;});}
   return "owner";
 }});
 try{
   await send({method:"initialize"}).done;
   const {res,done}=send({method:"tools/list"},"fixture-session");
   await reauthorizing;
   await h.revokeOwner("owner");
   release();
   await done;
   assert.equal(res.status,404);
   const error=JSON.parse(res.body);
   assert.equal(error.jsonrpc,"2.0");
   assert.equal(error.id,null);
   assert.match(error.error.message,/send a new initialize request/);
 }finally{release?.();await h.close();}
});

for(const reason of ["disconnect","shutdown","revocation"]){
 test("supersession does not allocate after "+reason,async t=>{
   let allocations=0,release,cleanupEntered,authorized=true;
   const cleaning=new Promise(resolve=>{cleanupEntered=resolve;});
   // At the per-connection bound the old session is closed to make room; the replacement joins the
   // connection's binding and never allocates one, whatever ends the request while the old session closes.
   let servers=0;
   const {h,send}=await fixture(t,{maxSessionsPerOwner:1,authorize:async()=>authorized?"owner":null,createBinding:async()=>{
     ++allocations;return {proof:{},dispose:async()=>{}};
   },createProductMcpServer:async()=>{
     const first=++servers===1;let blocked=false;
     return {server:{connect:async()=>{},close:async()=>{
       if(first&&!blocked){blocked=true;cleanupEntered();await new Promise(resolve=>{release=resolve;});}
     }},gateway:{close(){}}};
   }});
   try{
     await send({method:"initialize"}).done;
     const replacement=send({method:"initialize"});
     await cleaning;
     if(reason==="disconnect"){
       replacement.res.destroyed=true;
       replacement.res.emit("close");
     }else if(reason==="shutdown")void h.close();
     else{authorized=false;await h.revokeOwner("owner");}
     release();
     await replacement.done;
     if(reason==="revocation")assert.equal(replacement.res.status,401);
     assert.equal(allocations,1);
     assert.equal(h.cleanupStatus().pending_allocations,0);
   }finally{release?.();await h.close();}
 });
}

test("the private HTTP listener passes the configured browser operation deadline to its MCP server",async t=>{
 let observed;
 const {h,send}=await fixture(t,{browserOperationTimeoutMs:1500,createProductMcpServer:async(_proof,options)=>{
   observed=options.browserOperationTimeoutMs;
   return {server:{connect:async()=>{},close:async()=>{}},gateway:{close(){}}};
 }});
 try{
   await send({method:"initialize"}).done;
   assert.equal(h.cleanupStatus().active_transports,1);
   assert.equal(observed,1500);
 }finally{await h.close();}
});

test("session diagnostics name only initialization, making room and closure",async t=>{
 const events=[];
 const {h,send}=await fixture(t,{maxSessionsPerOwner:1,onReject:event=>events.push(event)});
 try{
   await send({method:"initialize"}).done;
   await send({method:"initialize"}).done;
 }finally{await h.close();}
 const sessions=events.filter(event=>event.kind==="mcp_session");
 // At the bound the idle session is closed to make room for the new one, which closes in turn.
 assert.deepEqual(sessions.map(event=>event.reason),["initialized","evicted","closed","closed"]);
 for(const event of sessions){
   assert.deepEqual(Object.keys(event).filter(key=>key!=="ms").sort(),["kind","reason"]);
   if("ms" in event)assert.ok(Number.isSafeInteger(event.ms)&&event.ms>=0);
 }
});

test("unknown sessions return fixed guidance and no effect",async t=>{
 const {h,send,dispatched}=await fixture(t);
 try{
   const {res,done}=send({method:"tools/call",id:1},"unknown-session");
   await done;
   assert.equal(res.status,404);
   assert.deepEqual(JSON.parse(res.body).error.data,{status:"SESSION_GONE",effect:"none"});
   assert.equal(dispatched(),0);
 }finally{await h.close();}
});

test("shutdown during admission returns a typed pre-dispatch response",async t=>{
 let release;
 const entered=Promise.withResolvers();
 const {h,send,dispatched}=await fixture(t,{authorize:async()=>{
   entered.resolve();
   await new Promise(resolve=>{release=resolve;});
   return "owner";
 }});
 const {res,done}=send({method:"tools/call",id:1},"fixture-session");
 await entered.promise;
 await h.close();
 release();
 await done;
 assert.equal(res.status,503);
 assert.deepEqual(JSON.parse(res.body).error.data,{status:"TRANSPORT_CLOSING",effect:"none"});
 assert.equal(dispatched(),0);
});

test("an early response close does not retire its session",async t=>{
 const {h,send,dispatched}=await fixture(t);
 try{
   await send({method:"initialize"}).done;
   const first=send({method:"tools/call",id:1},"fixture-session");
   await first.done;
   first.res.emit("close");
   assert.equal(h.cleanupStatus().active_transports,1);
   await send({method:"tools/call",id:2},"fixture-session").done;
   assert.equal(dispatched(),3);
 }finally{await h.close();}
});

test("shutdown during an admitted request reports an unknown effect",async t=>{
 const {h,send}=await fixture(t);
 await send({method:"initialize"}).done;
 const running=send({method:"tools/call",id:2},"fixture-session");
 await running.done;
 await h.close();
 assert.equal(running.res.status,503);
 assert.deepEqual(JSON.parse(running.res.body).error.data,{status:"TRANSPORT_CLOSING",effect:"unknown"});
});
