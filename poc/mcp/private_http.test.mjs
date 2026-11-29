import {test} from "node:test";
import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {openPrivateHttp} from "./private_http.mjs";
test("reusable HTTP boundary validates each request and disposes isolated binding",{timeout:15000},async()=>{
 const keys=[randomUUID(),randomUUID(),randomUUID()],active=new Set(keys);
 let creates=0,disposes=0;
 const h=await openPrivateHttp({maxSessions:2,authorize:async token=>active.has(token)?"owner-"+keys.indexOf(token):null,
   createBinding:async owner=>{creates++;return {proof:{status:async()=>({authenticated:owner==="owner-0"}),
      compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{disposes++;}};}});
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
   await request(null,a.t.sessionId,list,401);
   await request(keys[1],a.t.sessionId,list,404);
   await request(keys[0],null,init,409);
   await request(keys[2],null,init,429);
   await request(keys[0],a.t.sessionId,{...list,extra:"x".repeat(65536)},413);
   active.delete(keys[0]);await request(keys[0],a.t.sessionId,list,401);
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
