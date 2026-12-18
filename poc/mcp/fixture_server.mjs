// Test-only synthetic adapter for actual stdio SDK child process.
// No DP connection, real identity or credentials. Never deploy.
import {createReadMcpServer} from "./native_read_batch.mjs";
import {StdioServerTransport} from "@modelcontextprotocol/sdk/server/stdio.js";
const activeAtStart=process.argv.length===3&&process.argv[2]==="--synthetic-active";
if(process.argv.length>2&&!activeAtStart)process.exit(2);
let active=activeAtStart;
const {server}=await createReadMcpServer({
 status:async()=>({authenticated:active}),
 compareVisibleIdentifier:async()=>({authenticated:active,current_user_read:active})
},{name:"isoc-synthetic-transport-poc",logoutCurrent:async()=>{
 active=false;
 return {native_logout_verified:true,post_logout_read_denied:true};
}});
await server.connect(new StdioServerTransport(process.stdin,process.stdout,{maxBufferSize:65536}));
