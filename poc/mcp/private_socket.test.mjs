import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,rm,lstat,chmod} from "node:fs/promises";
import {fileURLToPath} from "node:url";
import net from "node:net";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StdioClientTransport} from "@modelcontextprotocol/sdk/client/stdio.js";
import {StdioServerTransport} from "@modelcontextprotocol/sdk/server/stdio.js";
import {openPrivateSocket,verifySocket,verifyWrapperWorkspace} from "./private_socket.mjs";
import {createReadMcpServer} from "./native_read_batch.mjs";
const attach=fileURLToPath(new URL("./attach_private.mjs",import.meta.url));
test("real SDK child attaches once through private Unix socket; no second binding",{timeout:15000},async()=>{
 const dir=await mkdtemp("/dev/shm/isoc-personal-");
 let connected=0,disconnected=0,listener,client;
 let done;const ended=new Promise(r=>{done=r;});
 const {server,gateway}=createReadMcpServer({status:async()=>({authenticated:false}),
   compareVisibleIdentifier:async()=>{throw Error("read must be gated");}},{name:"private-socket-fixture"});
 try{
   listener=await openPrivateSocket(dir,async socket=>{
     connected++;
     await server.connect(new StdioServerTransport(socket,socket,{maxBufferSize:65536}));
   },async()=>{disconnected++;gateway.close();await server.close();done();});
   assert.equal((await lstat(listener.path)).mode&0o777,0o600);
   assert.equal(await verifySocket(listener.path),listener.path);
   await assert.rejects(verifySocket("/tmp/mcp.sock"));
   await assert.rejects(openPrivateSocket(dir,()=>{},()=>{}));
   client=new Client({name:"private-socket-client",version:"0.0.1"});
   const transport=new StdioClientTransport({command:process.execPath,args:[attach,listener.path],stderr:"pipe",maxBufferSize:65536});
   await client.connect(transport);
   assert.equal(client.getServerVersion().name,"private-socket-fixture");
   assert.equal((await client.listTools()).tools.length,4);
   const r=await client.callTool({name:"execute_operation",arguments:{operation_id:"user.current",parameters:{}}});
   assert.deepEqual(JSON.parse(r.content[0].text),{status:"AUTH_REQUIRED"});
   async function rejectSecond(){
     await new Promise((resolve,reject)=>{
       const s=net.createConnection(listener.path);
       const timer=setTimeout(()=>{s.destroy();reject(Error("Unexpected persistent second peer"));},2000);
       s.on("error",()=>{});
       s.once("close",()=>{clearTimeout(timer);resolve();});
     });
   }
   await rejectSecond();
   assert.equal(connected,1);
   await client.close();client=null;
   await ended;
   await rejectSecond();
   assert.equal(connected,1);assert.equal(disconnected,1);assert.equal(gateway.state(),"CLOSED");
   await listener.close();listener=null;
   await assert.rejects(lstat(dir+"/mcp.sock"),{code:"ENOENT"});
 }finally{await client?.close().catch(()=>{});await listener?.close();await server.close().catch(()=>{});await rm(dir,{recursive:true,force:true});}
});
test("reject workspace without private permissions before opening socket",async()=>{
 const dir=await mkdtemp("/dev/shm/isoc-personal-");
 try{await chmod(dir,0o755);await assert.rejects(openPrivateSocket(dir,()=>{},()=>{}),/Private owned tmpfs/);}
 finally{await rm(dir,{recursive:true,force:true});}
});

test("nested noVNC workspace must remain private and is cleaned",async()=>{
 // mkdtemp uses six random characters; create an eight-character wrapper
 // exactly matching the real shell launcher's private workspace convention.
 const {randomBytes}=await import("node:crypto");
 const {mkdir}=await import("node:fs/promises");
 const outer="/dev/shm/isoc-novnc."+randomBytes(4).toString("hex");
 await mkdir(outer,{mode:0o700});
 let listener;
 try{
   assert.equal(await verifyWrapperWorkspace(outer),outer);
   const dir=await mkdtemp(outer+"/isoc-personal-");
   listener=await openPrivateSocket(dir,()=>{},()=>{});
   assert.equal(await verifySocket(listener.path),listener.path);
   await chmod(outer,0o755);
   await assert.rejects(verifySocket(listener.path),/Private owned tmpfs/);
   await chmod(outer,0o700);
   await listener.close();listener=null;
   await assert.rejects(lstat(dir+"/mcp.sock"),{code:"ENOENT"});
 }finally{await listener?.close();await rm(outer,{recursive:true,force:true});}
});
