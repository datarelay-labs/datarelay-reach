import {errorContract} from "./error_contract.mjs";
// P10: actual SDK Streamable HTTP, isolated synthetic loopback fixture.
// No DP access, OAuth implementation, live credentials or exported listener.
import {test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {randomUUID} from "node:crypto";
import {createReadMcpServer} from "./native_read_batch.mjs";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";

test("Streamable HTTP SDK handshake and per-request connection binding", {timeout:30000},async()=>{
 const profiles=[{key:randomUUID(),label:"fixture-A",dpActive:true},{key:randomUUID(),label:"fixture-B",dpActive:false}];
 const entries=new Map();
 const clients=[];
 let bound,accepted=0;
 const reject=(res,status)=>{res.writeHead(status,{"Content-Type":"application/json","Connection":"close"});res.end('{"error":"fixture request rejected"}');};
 const listener=http.createServer(async(req,res)=>{
   try{
     if(req.headers.host!==bound.host|| (req.headers.origin!==undefined&&req.headers.origin!==bound.origin))return reject(res,403);
     if(req.url!=="/mcp")return reject(res,404);
     const owner=profiles.find(p=>req.headers.authorization==="Bearer "+p.key);
     if(!owner)return reject(res,401);
     const sid=req.headers["mcp-session-id"];
     let entry=sid?entries.get(sid):undefined;
     if(sid&&(!entry||entry.owner!==owner))return reject(res,404);
     if(!entry){
       if(req.method!=="POST")return reject(res,400);
       const transport=new StreamableHTTPServerTransport({sessionIdGenerator:()=>randomUUID(),enableJsonResponse:true,
         onsessioninitialized:id=>entries.set(id,{owner,transport,server})});
       // Same read Gateway and MCP handlers as the native browser proof;
       // this transport test binds synthetic adapters only.
       const {server,gateway}=await createReadMcpServer({
         status:async()=>({authenticated:owner.dpActive}),
         compareVisibleIdentifier:async()=>({authenticated:owner.dpActive,current_user_read:owner.dpActive})
       },{name:"isoc-http-synthetic-poc"});
       transport.onclose=()=>{gateway.close();if(transport.sessionId)entries.delete(transport.sessionId);};
       await server.connect(transport);
       entry={owner,transport,server};
       try{accepted++;await transport.handleRequest(req,res);}finally{if(!transport.sessionId)await server.close();}
       return;
     }
     accepted++;
     await entry.transport.handleRequest(req,res);
     if(req.method==="DELETE"&&!entries.has(sid))await entry.server.close();
   }catch{if(!res.headersSent)reject(res,500);else res.end();}
 });
 try{
   await new Promise((ok,fail)=>{listener.once("error",fail);listener.listen(0,"127.0.0.1",ok);});
   bound=new URL("http://127.0.0.1:"+listener.address().port+"/mcp");
   async function connect(p){
     const client=new Client({name:"isoc-http-fixture-client",version:"0.0.1"});
     const transport=new StreamableHTTPClientTransport(bound,{requestInit:{headers:{Authorization:"Bearer "+p.key}}});
     clients.push({client,transport});
     await client.connect(transport);
     assert.equal(client.getServerVersion().name,"isoc-http-synthetic-poc");
     return {client,transport};
   }
   const a=await connect(profiles[0]), b=await connect(profiles[1]);
   assert.ok(a.transport.sessionId&&b.transport.sessionId);
   assert.notEqual(a.transport.sessionId,b.transport.sessionId);
   assert.deepEqual((await a.client.listTools()).tools.map(t=>t.name),["auth_status","search_operations","describe_operation","execute_operation"]);
   async function state(x){const r=await x.client.callTool({name:"auth_status",arguments:{}});return JSON.parse(r.content[0].text);}
   assert.deepEqual(await state(a),{status:"OK",authenticated:true});
   assert.deepEqual(await state(b),{status:"OK",authenticated:false});
   async function read(x){const r=await x.client.callTool({name:"execute_operation",arguments:{operation_id:"user.current",parameters:{}}});return JSON.parse(r.content[0].text);}
   assert.deepEqual(await read(a),{status:"OK",current_user_read:true});
   assert.deepEqual(await read(b),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
   const before=accepted;
   const headers={"Content-Type":"application/json",Accept:"application/json, text/event-stream","MCP-Protocol-Version":"2025-06-18","Mcp-Session-Id":a.transport.sessionId};
   const body=JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"});
   async function denial(extra,status,url=bound){
     const r=await fetch(url,{method:"POST",headers:{...headers,...extra},body,redirect:"error"});
     assert.equal(r.status,status);await r.body.cancel();
   }
   await denial({},401);
   await denial({Authorization:"Bearer "+profiles[1].key},404);
   await denial({Authorization:"Bearer "+profiles[0].key,Origin:"https://fixture.invalid"},403);
   await denial({Authorization:"Bearer "+profiles[0].key},404,new URL("/other",bound));
   const hostStatus=await new Promise((ok,fail)=>{
     const req=http.request(bound,{method:"POST",headers:{...headers,Host:"fixture.invalid",
       Authorization:"Bearer "+profiles[0].key}},res=>{res.resume();res.on("end",()=>ok(res.statusCode));});
     req.on("error",fail);req.end(body);
   });
   assert.equal(hostStatus,403);
   assert.equal(accepted,before);
   profiles[0].dpActive=false;
   assert.deepEqual(await read(a),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
   profiles[0].dpActive=true;
   assert.deepEqual(await read(a),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
   const ended=a.transport.sessionId;
   await a.transport.terminateSession();
   assert.equal(entries.has(ended),false);
   await denial({Authorization:"Bearer "+profiles[0].key},404);
   assert.deepEqual(await state(b),{status:"OK",authenticated:false});
   const c=await connect(profiles[0]);
   assert.notEqual(c.transport.sessionId,b.transport.sessionId);
   assert.notEqual(c.transport.sessionId,ended);
   assert.deepEqual(await state(c),{status:"OK",authenticated:true});
 }finally{
   for(const {client,transport} of clients){
     if(transport.sessionId)await transport.terminateSession().catch(()=>{});
     await client.close().catch(()=>{});
   }
   for(const {server} of [...entries.values()])await server.close().catch(()=>{});
   listener.closeAllConnections();
   await new Promise(ok=>listener.close(ok));
 }
});
