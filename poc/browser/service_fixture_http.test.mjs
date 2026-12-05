import assert from "node:assert/strict";
import http from "node:http";
import {test} from "node:test";
import {fixtureMcpPostHeaders} from "./service_fixture_http.mjs";

async function idleBoundary(t,headers){
 const agent=new http.Agent({keepAlive:true,maxSockets:1,agentKeepAliveTimeoutBuffer:0});
 const boundary=Promise.withResolvers();
 let accepted=0,completed=0,early=0,sawTimeout=false;
 const server=http.createServer({keepAliveTimeout:100,keepAliveTimeoutBuffer:0},(req,res)=>{
   if(++accepted===1){
     // Node's HTTP timeout handler destroys the idle socket. Submit the
     // next POST in the same callback, before the agent can process the FIN.
     req.socket.once("timeout",()=>{
       sawTimeout=true;
       boundary.resolve(send());
     });
     req.socket.once("close",()=>{
       if(!sawTimeout)boundary.resolve(send());
     });
   }
   // A forwarding proxy can copy a longer upstream hint onto this hop.
   if(req.headers.connection!=="close")res.setHeader("Keep-Alive","timeout=5");
   res.once("finish",()=>completed++);
   res.once("close",()=>{if(!res.writableFinished)early++;});
   req.resume();
   req.once("end",()=>res.end("ok"));
 });
 t.after(async()=>{
   agent.destroy();
   server.closeAllConnections();
   await new Promise(resolve=>server.close(resolve));
 });
 await new Promise((resolve,reject)=>{
   server.once("error",reject);
   server.listen(0,"127.0.0.1",resolve);
 });
 function send(){
   return new Promise(resolve=>{
     const req=http.request({host:"127.0.0.1",port:server.address().port,path:"/mcp",
       method:"POST",agent,headers},res=>{
         res.resume();
         res.once("end",()=>resolve({status:res.statusCode,reused:req.reusedSocket}));
       });
     req.once("error",error=>resolve({code:error.code,reused:req.reusedSocket}));
     req.end("{}");
   });
 }
 assert.deepEqual(await send(),{status:200,reused:false});
 const next=await boundary.promise;
 return {next,accepted,completed,early,sawTimeout};
}

test("D09 an idle close can reset a reused POST before the server sees a request",{timeout:5000},async t=>{
 assert.deepEqual(await idleBoundary(t,{}),{
   next:{code:"ECONNRESET",reused:true},accepted:1,completed:1,early:0,sawTimeout:true
 });
});

test("D09 fixture MCP POSTs use fresh sockets at the same idle boundary",{timeout:5000},async t=>{
 assert.deepEqual(await idleBoundary(t,fixtureMcpPostHeaders),{
   next:{status:200,reused:false},accepted:2,completed:2,early:0,sawTimeout:false
 });
});
