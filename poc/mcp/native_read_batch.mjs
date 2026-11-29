// Private in-process SDK feasibility probe. No listener or session export.
import {Server} from "@modelcontextprotocol/sdk/server/index.js";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {CallToolRequestSchema,ListToolsRequestSchema} from "@modelcontextprotocol/sdk/types.js";

const ids=Object.freeze(["auth.status","user.current"]);
const empty={type:"object",properties:{},additionalProperties:false};
const tools=[
 {name:"auth_status",description:"Read native authentication state",inputSchema:empty},
 {name:"execute_operation",description:"Run a fixed read-only PoC operation",inputSchema:{
   type:"object",properties:{operation_id:{type:"string",enum:ids},parameters:empty},
   required:["operation_id","parameters"],additionalProperties:false}}
];
const exact=(v,keys)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const reply=(status,data={},error=false)=>({isError:error,content:[{type:"text",text:JSON.stringify({status,...data})}]});

export async function withNativeReadClient(proof,run){
 const server=new Server({name:"isoc-native-session-poc",version:"0.0.1"},{capabilities:{tools:{}}});
 server.setRequestHandler(ListToolsRequestSchema,async()=>({tools}));
 server.setRequestHandler(CallToolRequestSchema,async({params})=>{
   const {name,arguments:args={}}=params;
   if(name==="auth_status"){
     if(!exact(args,[]))return reply("INVALID_INPUT",{},true);
   }else if(name==="execute_operation"){
     if(!exact(args,["operation_id","parameters"])||!exact(args.parameters,[]))
       return reply("INVALID_INPUT",{},true);
     if(!ids.includes(args.operation_id))return reply("UNVERIFIED_OPERATION",{},true);
   }else return reply("UNVERIFIED_OPERATION",{},true);
   try {
     if(name==="auth_status"||args.operation_id==="auth.status"){
       const v=await proof.status();
       if(typeof v.authenticated!=="boolean")return reply("UPSTREAM_ERROR",{},true);
       return reply("OK",{authenticated:v.authenticated});
     }
     const v=await proof.compareVisibleIdentifier(null);
     if(v.authenticated===false)return reply("AUTH_REQUIRED",{},true);
     if(v.authenticated!==true||v.current_user_read!==true)return reply("UPSTREAM_ERROR",{},true);
     return reply("OK",{current_user_read:true});
   }catch{return reply("UPSTREAM_ERROR",{},true);}
 });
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
 }finally{await client.close().catch(()=>{});await server.close().catch(()=>{});}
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
       out.mcp_tools_verified=list.tools.map(t=>t.name).join(",")==="auth_status,execute_operation";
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
