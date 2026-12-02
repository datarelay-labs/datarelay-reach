import {test} from "node:test";
import assert from "node:assert/strict";
import {runNativeReadBatch,createReadMcpServer} from "./native_read_batch.mjs";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
test("one authenticated session, SDK calls, once-only logout and post-logout denial",async()=>{
 let active=true,reads=0,logouts=0;
 const p={status:async()=>({authenticated:active}),compareVisibleIdentifier:async(value)=>{
   assert.equal(value,null);
   if(!active)return {authenticated:false};
   reads++;
   return {authenticated:true,current_user_read:true,private_fixture:"must not be returned"};
 }};
 const r=await runNativeReadBatch(p,async()=>{logouts++;active=false;return "HTTP_SUCCESS";},
   async()=>({native_logout_verified:!active,post_logout_read_denied:!active,logout_check:"PASS"}));
 assert.equal(logouts,1);assert.equal(reads,1);
 assert.deepEqual(r,{mcp_sdk_connected:true,mcp_tools_verified:true,mcp_native_read:true,
  mcp_invalid_input_denied:true,mcp_unknown_operation_denied:true,logout_request:"HTTP_SUCCESS",
  native_logout_verified:true,post_logout_read_denied:true,mcp_post_logout_denied:true,logout_check:"PASS"});
});
test("read failure does not skip cleanup, logout is not replayed",async()=>{
 let calls=0;
 const p={status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>{throw Error("fixture error")}};
 const r=await runNativeReadBatch(p,async()=>{calls++;throw Error("unknown");},
   async()=>({native_logout_verified:false,post_logout_read_denied:false,logout_check:"STATUS_UNAVAILABLE"}));
 assert.equal(calls,1);assert.equal(r.mcp_native_read,false);assert.equal(r.logout_request,"OUTCOME_UNKNOWN");
 assert.equal(r.native_logout_verified,false);assert.equal(r.mcp_post_logout_denied,false);
});

test("logout deadline is unknown, local binding closed, and duplicate call never replays",async()=>{
 let calls=0,release;
 const {server,gateway}=createReadMcpServer({status:async()=>({authenticated:true}),
   compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
   {logoutCurrent:()=>{calls++;return new Promise(r=>{release=r;});},logoutTimeoutMs:15});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"fixture",version:"0.0.1"});
 const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
 try{
   await server.connect(st);await client.connect(ct);
   assert.equal((await call("authenticate")).authenticated,true);
   assert.equal((await call("logout")).status,"OUTCOME_UNKNOWN");
   assert.equal(gateway.state(),"CLOSED");
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).status,"AUTH_REQUIRED");
   release({native_logout_verified:true,post_logout_read_denied:true});
   assert.equal((await call("logout")).status,"OUTCOME_UNKNOWN");
   assert.equal(calls,1);
   const events=gateway.audit().filter(x=>x.tool==="logout");
   assert.equal(events.length,2);assert.ok(events.every(e=>e.status==="OUTCOME_UNKNOWN"));
 }finally{await client.close();await server.close();}
});

test("authenticated MCP resource delivery preserves original PNG bytes and does not enumerate files",async()=>{
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 const id="12345678-aaaa-bbbb-cccc-123456789000",uri="isoc-artifact://capture/"+id;
 let auth=true,calls=0;
 const proof={status:async()=>({authenticated:auth}),compareVisibleIdentifier:async()=>({authenticated:auth,current_user_read:auth})};
 const {server}=createReadMcpServer(proof,{readArtifact:async requested=>{
   calls++;
   return requested===id&&auth?{status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:png.length},bytes:Buffer.from(png)}}:
     {status:"NOT_OBSERVED"};
 }});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-fixture",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   assert.deepEqual(await client.listResources(),{resources:[]});
   assert.deepEqual(await client.readResource({uri}),{contents:[{uri,mimeType:"image/png",blob:png.toString("base64")}]});
   const byTool=await client.callTool({name:"artifact_fetch",arguments:{id}});
   assert.deepEqual(byTool,{isError:false,content:[{type:"resource",resource:{uri,mimeType:"image/png",blob:png.toString("base64")}}]});
   await assert.rejects(client.readResource({uri:"https://fixture.invalid/other"}),/Artifact unavailable/);
   assert.equal(calls,2);
   await assert.rejects(client.readResource({uri:"isoc-artifact://capture/12345678-aaaa-bbbb-cccc-123456789001"}),/Artifact unavailable/);
   auth=false;
   await assert.rejects(client.readResource({uri}),/Artifact unavailable/);
   assert.equal(calls,4);
 }finally{await client.close();await server.close();}
});

test("optional browser tools expose fixed schemas without raw evaluate",async()=>{
 const actions=[];
 const proof={status:async()=>({authenticated:true}),
   compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})};
 const browserUi={snapshot:async()=>({status:"OK",data:{surface:"dashboard",controls:[]}}),navigate:async input=>{
   actions.push(input);
   return input.surface==="cases"?{status:"OK",data:{surface:"cases"}}:{status:"INVALID_INPUT"};
 },evaluate:async()=>{throw Error("must never be exposed");}};
 const {server}=createReadMcpServer(proof,{browserUi});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"browser-fixture",version:"0.0.1"});
 const call=async(name,arguments_={})=>JSON.parse((await client.callTool({name,arguments:arguments_})).content[0].text);
 try{
   await server.connect(st);
   await client.connect(ct);
   const listed=(await client.listTools()).tools;
   assert.deepEqual(listed.filter(tool=>tool.name.startsWith("browser_")).map(tool=>tool.name),["browser_snapshot","browser_navigate"]);
   assert.deepEqual(await call("browser_snapshot"),{status:"OK",data:{surface:"dashboard",controls:[]}});
   assert.deepEqual(await call("browser_navigate",{surface:"cases"}),{status:"OK",data:{surface:"cases"}});
   assert.deepEqual(await call("browser_navigate",{surface:"https://foreign.invalid"}),{status:"INVALID_INPUT"});
   assert.notEqual((await call("browser_evaluate",{code:"fixture"})).status,"OK");
   assert.deepEqual(actions,[{surface:"cases"},{surface:"https://foreign.invalid"}]);
 }finally{await client.close();await server.close();}
});
