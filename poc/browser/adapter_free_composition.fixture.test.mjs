// UB09: the production generic composition loads and lists its tools with every adapter file refused. It imports the
// launcher, the MCP SDK and Playwright together, so it runs with the fixture suites, which install all three packages.
import {test} from "node:test";
import assert from "node:assert/strict";
import {adapterFile,withoutAdapter} from "./adapter_boundary_fixture.mjs";

test("UB09 production generic composition starts and lists tools without adapter files",async()=>{
 const {registerHooks}=await import("node:module");
 const hook=registerHooks(withoutAdapter(adapterFile));
 try{
   await import("../cert-verify/launcher.mjs");
   const {createPlaywrightController}=await import("../cert-verify/playwright_controller.mjs");
   const {openPlaywrightBinding}=await import("./playwright_binding.mjs");
   const {createReadMcpServer}=await import("../mcp/native_read_batch.mjs");
   const {Client}=await import("../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js");
   const {InMemoryTransport}=await import("../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js");
   const controller=createPlaywrightController({resource:"https://gateway.invalid/mcp",authorizeOwner:async()=>null,
     admit:async()=>null,publishLogin:async()=>false,ownerChannelReady:async()=>true,loginTtlMs:1000,sessionTtlMs:1000,policyProfile:"universal"});
   assert.equal(await controller.ready(),true);
   assert.equal(typeof openPlaywrightBinding,"function");
   const {server}=await createReadMcpServer(null,{policyProfile:"universal",browserControlAvailable:()=>true,
     browserUi:{observe:async()=>{},act_ref:async()=>{},capture:async()=>{}}});
   const client=new Client({name:"generic-test",version:"1"}),[ct,st]=InMemoryTransport.createLinkedPair();
   try{
     await server.connect(st);
     await client.connect(ct);
     assert.deepEqual((await client.listTools()).tools.map(tool=>tool.name),
       ["auth_status","authenticate","browser_observe","browser_act_ref","browser_capture"]);
   }finally{await client.close();await server.close();await controller.close();}
 }finally{hook.deregister();}
});
