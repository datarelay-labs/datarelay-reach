import {test} from "node:test";
import assert from "node:assert/strict";
import {fileURLToPath} from "node:url";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StdioClientTransport} from "@modelcontextprotocol/sdk/client/stdio.js";
const script=fileURLToPath(new URL("./fixture_server.mjs",import.meta.url));
async function withClient(active,run){
 const client=new Client({name:"isoc-local-sdk-test",version:"0.0.1"});
 const transport=new StdioClientTransport({command:process.execPath,args:[script,...(active?["--synthetic-active"]:[])],stderr:"pipe",maxBufferSize:65536,env:{PATH:process.env.PATH||"/usr/bin:/bin"}});
 try{
   await client.connect(transport);
   assert.equal(client.getServerVersion().name,"isoc-synthetic-transport-poc");
   const call=async(name,args={})=>{
     const result=await client.callTool({name,arguments:args},undefined,{timeout:5000});
     assert.equal(result.content.length,1);
     const body=JSON.parse(result.content[0].text);
     assert.equal(typeof body.status,"string");
     return {error:result.isError===true,...body};
   };
   await run(client,call);
 }finally{await client.close();}
}
test("actual SDK initialize, tool discovery, and fail-closed unauthenticated call",async()=>{
 await withClient(false,async(client,call)=>{
   const list=await client.listTools();
   assert.deepEqual(list.tools.map(t=>t.name),["auth_status","search_operations","describe_operation","execute_operation","authenticate","logout"]);
   assert.deepEqual(await call("auth_status"),{error:false,status:"OK",authenticated:false});
   assert.equal((await call("search_operations")).operations.length,2);
   assert.deepEqual((await call("search_operations",{query:"current",page_size:1})).operations.map(x=>x.operation_id),["user.current"]);
   assert.equal((await call("search_operations",{include_unverified:true})).status,"INVALID_INPUT");
   assert.equal((await call("describe_operation",{operation_id:"user.current"})).operation.verification,"poc-only");
   assert.deepEqual(await call("authenticate"),{error:false,status:"OK",authenticated:false,action:"SIGN_IN_VIA_TRUSTED_WEB"});
   assert.equal((await call("authenticate",{password:"fixture"})).status,"INVALID_INPUT");
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).status,"AUTH_REQUIRED");
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{url:"https://fixture.invalid"}})).status,"INVALID_INPUT");
   assert.equal((await call("execute_operation",{operation_id:"unknown",parameters:{}})).status,"UNVERIFIED_OPERATION");
   assert.equal((await call("auth_status",{token:"synthetic"})).status,"INVALID_INPUT");
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{},override:true})).status,"INVALID_INPUT");
 });
});
test("synthetic active child does not transfer identity to fresh child",async()=>{
 await withClient(true,async(_,call)=>{
   assert.equal((await call("auth_status")).authenticated,true);
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).current_user_read,true);
   assert.equal((await call("logout",{clear_all_user_sessions:true})).status,"INVALID_INPUT");
   assert.deepEqual(await call("logout"),{error:false,status:"OK",native_logout_verified:true,post_logout_read_denied:true});
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).status,"AUTH_REQUIRED");
   assert.equal((await call("authenticate")).action,"RECONNECT_VIA_WEB_LOGIN");
   assert.deepEqual(await call("logout"),{error:false,status:"OK",native_logout_verified:true,post_logout_read_denied:true});
 });
 await withClient(false,async(_,call)=>{
   assert.equal((await call("auth_status")).authenticated,false);
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).status,"AUTH_REQUIRED");
 });
});
