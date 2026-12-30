// Shared fixture contract generated only explicitly; normal test never rewrites it.
import {readFileSync,writeFileSync} from "node:fs";
import assert from "node:assert/strict";
import {createReadMcpServer} from "../mcp/native_read_batch.mjs";
import {errorContract} from "../mcp/error_contract.mjs";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {InMemoryTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js";
const file=new URL("./tool-contract-cases.json",import.meta.url);
const call=(tool,args={})=>({tool,args});
const read=call("execute_operation",{operation_id:"user.current",parameters:{}});
const sequences=[
 {name:"anonymous-to-active-and-logout",initial:false,steps:[call("auth_status"),call("authenticate"),read,call("execute_operation",{operation_id:"auth.status",parameters:{}}),call("search_operations"),call("search_operations",{query:"native",page_size:1}),call("describe_operation",{operation_id:"user.current"}),{mode:"active"},call("auth_status"),call("authenticate"),read,call("logout"),call("logout"),call("authenticate"),read]},
 {name:"strict-input-and-catalog",initial:true,steps:[call("auth_status",{unexpected:true}),call("authenticate",{unexpected:true}),call("logout",{unexpected:true}),call("search_operations",{page:0}),call("search_operations",{query:"a".repeat(129)}),call("search_operations",{include_unverified:true}),call("describe_operation",{}),call("describe_operation",{operation_id:"system.info"}),call("describe_operation",{operation_id:"auth.status",extra:true}),call("execute_operation",{operation_id:"user.current"}),call("execute_operation",{operation_id:"user.current",parameters:{url:"fixture"}}),call("execute_operation",{operation_id:"system.info",parameters:{}}),call("unknown_tool",{}),call("auth_status"),read,call("logout")]},
 {name:"terminal-native-expiry",initial:true,steps:[call("auth_status"),{mode:"anonymous"},call("auth_status"),{mode:"active"},call("authenticate"),read,{...call("search_operations"),rust_expected:{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")},reason:"Rust refuses metadata after native binding invalidation"},{...call("describe_operation",{operation_id:"auth.status"}),rust_expected:{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")},reason:"Rust refuses metadata after native binding invalidation"}]},
 {name:"native-read-error-and-unverified-logout",initial:true,logout_verified:false,steps:[{mode:"invalid"},call("auth_status"),read,{mode:"active"},read,call("logout"),call("logout"),call("authenticate")]}
];
async function run(seq){
 let mode=seq.initial?"active":"anonymous",logoutCalls=0;
 const proof={status:async()=>mode==="invalid"?{}:{authenticated:mode==="active"},compareVisibleIdentifier:async()=>({authenticated:mode==="active",current_user_read:mode==="active"})};
 const {server}=await createReadMcpServer(proof,{initiallyAuthenticated:seq.initial,logoutCurrent:async()=>{logoutCalls++;mode="anonymous";return {native_logout_verified:seq.logout_verified!==false,post_logout_read_denied:seq.logout_verified!==false};}});
 const [c,s]=InMemoryTransport.createLinkedPair();const client=new Client({name:"contract-fixture",version:"1"});
 try{await server.connect(s);await client.connect(c);const tools=(await client.listTools()).tools.map(({name,description,inputSchema})=>({name,description,inputSchema}));
  const results=[];for(const step of seq.steps){if(step.mode){mode=step.mode;continue;}const r=await client.callTool({name:step.tool,arguments:step.args});const v=JSON.parse(r.content[0].text);assert.equal(r.isError===true,v.status!=="OK");results.push(v);}
  return {tools,results,logout_calls:logoutCalls};
 }finally{await client.close();await server.close();}
}
if(process.argv[2]==="--generate"){
 const output=[];let tools;for(const seq of sequences){const r=await run(seq);if(tools)assert.deepEqual(r.tools,tools);else tools=r.tools;let i=0;output.push({...seq,steps:seq.steps.map(s=>s.mode?s:{...s,expected:r.results[i++]}),logout_calls:r.logout_calls});}
 writeFileSync(file,JSON.stringify({tools,sequences:output},null,2)+"\n");
}else{
 const data=JSON.parse(readFileSync(file,"utf8"));let calls=0;for(const seq of data.sequences){const r=await run(seq);assert.deepEqual(r.tools,data.tools);assert.deepEqual(r.results,seq.steps.filter(s=>s.tool).map(s=>s.expected),seq.name);assert.equal(r.logout_calls,seq.logout_calls);calls+=r.results.length;}console.log(`JS tool contract: ${calls}/${calls} PASS; six tool schemas`);
}
