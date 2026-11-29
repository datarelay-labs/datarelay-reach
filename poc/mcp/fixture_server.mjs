// P10 protocol-only fixture. No DP connection, live identity or credentials.
import {Server} from "@modelcontextprotocol/sdk/server/index.js";
import {StdioServerTransport} from "@modelcontextprotocol/sdk/server/stdio.js";
import {CallToolRequestSchema,ListToolsRequestSchema} from "@modelcontextprotocol/sdk/types.js";

const fixtureActive=process.argv.length===3&&process.argv[2]==="--synthetic-active";
if(process.argv.length>2&&!fixtureActive)process.exit(2);
const server=new Server({name:"isoc-synthetic-transport-poc",version:"0.0.1"},
  {capabilities:{tools:{}}});
const ids=Object.freeze(["auth.status","user.current"]);
const empty={type:"object",properties:{},additionalProperties:false};
const tools=[
  {name:"auth_status",description:"Synthetic session status; NOT real DP authentication",inputSchema:empty},
  {name:"search_operations",description:"List fixture operation IDs only",inputSchema:empty},
  {name:"execute_operation",description:"Execute fixed synthetic read operation; no network access",
   inputSchema:{type:"object",properties:{operation_id:{type:"string",enum:ids},parameters:empty},
     required:["operation_id","parameters"],additionalProperties:false}}
];
const exact=(v,keys)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
  Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const reply=(status,data={},error=false)=>({isError:error,
  content:[{type:"text",text:JSON.stringify({fixture:true,status,...data})}]});
server.setRequestHandler(ListToolsRequestSchema,async()=>({tools}));
server.setRequestHandler(CallToolRequestSchema,async({params})=>{
  const {name,arguments:args={}}=params;
  if(name==="auth_status"||name==="search_operations"){
    if(!exact(args,[]))return reply("INVALID_INPUT",{},true);
    return name==="auth_status"?reply("OK",{authenticated:fixtureActive}):
      reply("OK",{operations:ids});
  }
  if(name!=="execute_operation")return reply("UNVERIFIED_OPERATION",{},true);
  if(!exact(args,["operation_id","parameters"])||!exact(args.parameters,[]))
    return reply("INVALID_INPUT",{},true);
  if(!ids.includes(args.operation_id))return reply("UNVERIFIED_OPERATION",{},true);
  if(args.operation_id==="auth.status")return reply("OK",{authenticated:fixtureActive});
  if(!fixtureActive)return reply("AUTH_REQUIRED",{},true);
  return reply("OK",{current_user_read:true});
});
await server.connect(new StdioServerTransport());
