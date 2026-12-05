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

test("D09 a POST at the server idle boundary either resets on the reused socket or opens a fresh one",{timeout:5000},async t=>{
 // Whether the agent still holds the closing socket depends on the Node version and timing: the dev host
 // reproduces ECONNRESET on the reused socket, GitHub's runner opened a fresh one. Both outcomes are legal
 // for a keep-alive client. What must never happen is the server abandoning a request it accepted.
 const outcome=await idleBoundary(t,{});
 assert.equal(outcome.early,0);
 assert.equal(outcome.sawTimeout,true);
 const reset=outcome.next.code==="ECONNRESET"&&outcome.next.reused===true&&outcome.accepted===1&&outcome.completed===1;
 const fresh=outcome.next.status===200&&outcome.next.reused===false&&outcome.accepted===2&&outcome.completed===2;
 assert.ok(reset||fresh,JSON.stringify(outcome));
});

test("D09 fixture MCP POSTs use fresh sockets at the same idle boundary",{timeout:5000},async t=>{
 assert.deepEqual(await idleBoundary(t,fixtureMcpPostHeaders),{
   next:{status:200,reused:false},accepted:2,completed:2,early:0,sawTimeout:false
 });
});
