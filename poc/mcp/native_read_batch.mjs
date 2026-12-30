// Compose the SDK dispatcher with its optional product tools.
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";

export async function createReadMcpServer(proof,options={}){
 const generic=typeof options.browserControlAvailable==="function";
 // The Native API carrier is composed whenever a trusted dispatcher is supplied; a Browser binding alone carries no product module.
 const adapter=!generic||typeof options.executeNativeOperation==="function"?(await import("./dp_mcp_tools.mjs")).dpMcpTools:null;
 return createBrowserMcpServer(proof,options,adapter);
}
export async function withNativeReadClient(proof,run){
 const {server,gateway}=await createReadMcpServer(proof);
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"isoc-native-batch-runner",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const call=async(name,args={})=>{
     const r=await client.callTool({name,arguments:args},undefined,{timeout:30000});
     return JSON.parse(r.content[0].text);
   };
   return await run(client,call);
 }finally{gateway.close();await client.close().catch(()=>{});await server.close().catch(()=>{});}
}

export async function runNativeReadBatch(proof,logoutOnce,verifyLogout){
 const out={mcp_sdk_connected:false,mcp_tools_verified:false,mcp_native_read:false,
   mcp_invalid_input_denied:false,mcp_unknown_operation_denied:false,
   logout_request:"NOT_RUN",native_logout_verified:false,post_logout_read_denied:false,
   mcp_post_logout_denied:false};
 let logoutDone=false;
 async function finish(){
   if(logoutDone)return;
   logoutDone=true;
   try{out.logout_request=await logoutOnce();}catch{out.logout_request="OUTCOME_UNKNOWN";}
   try{Object.assign(out,await verifyLogout(proof));}catch{out.logout_check="STATUS_UNAVAILABLE";}
 }
 try{
   await withNativeReadClient(proof,async(client,call)=>{
     out.mcp_sdk_connected=true;
     try {
       const list=await client.listTools();
       const discovered=await call("search_operations");
       const described=await call("describe_operation",{operation_id:"user.current"});
       out.mcp_tools_verified=list.tools.map(t=>t.name).join(",")==="auth_status,search_operations,describe_operation,execute_operation"&&
         discovered.status==="OK"&&discovered.operations?.map(x=>x.operation_id).join(",")==="auth.status,user.current"&&
         described.status==="OK"&&described.operation?.verification==="poc-only";
       const status=await call("auth_status");
       if(status.status==="OK"&&status.authenticated===true){
         const read=await call("execute_operation",{operation_id:"user.current",parameters:{}});
         out.mcp_native_read=read.status==="OK"&&read.current_user_read===true;
       }
       out.mcp_invalid_input_denied=(await call("execute_operation",{operation_id:"user.current",parameters:{unexpected:true}})).status==="INVALID_INPUT";
       out.mcp_unknown_operation_denied=(await call("execute_operation",{operation_id:"unregistered",parameters:{}})).status==="UNVERIFIED_OPERATION";
     }finally{await finish();}
     if(out.native_logout_verified){
       out.mcp_post_logout_denied=(await call("execute_operation",{operation_id:"user.current",parameters:{}})).status==="AUTH_REQUIRED";
     }
   });
 }catch{out.batch_error="MCP_BATCH_INCOMPLETE";}
 finally{await finish();}
 return out;
}
