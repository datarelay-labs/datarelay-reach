import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {openNativeRuntime} from "./runtime_service.mjs";
import {checkDeploymentHealth} from "./deployment_health.mjs";
const resource="https://fixture.invalid/mcp",redirects=["https://client.invalid/callback"];
const cfg=port=>({version:1,mode:"personal",resource,redirects,port,maxSessions:1});
test("real private runtime passes anonymous transport health; shutdown is explicit",async()=>{
 let closed=0,prepared=0;
 const service=await openNativeRuntime({resource,redirects,controller:{ready:async()=>true,approve:async()=>false,prepareNativeBinding:async()=>{prepared++;},close:async()=>{closed++;}}});
 const port=Number(new URL(service.url).port);
 try{
  const result=await checkDeploymentHealth(cfg(port));
  assert.deepEqual(result,{mode:"personal",port,resource_metadata:true,issuer_metadata:true,anonymous_denied:true,transport_ready:true,native_login_verified:false});
  assert.equal(prepared,0);
  assert.equal((await checkDeploymentHealth({...cfg(port),resource:"https://different.invalid/mcp"})).transport_ready,false);
  assert.equal(service.health().state,"RUNNING");
 }finally{
  const a=service.close();assert.equal(service.health().state,"STOPPING");assert.equal(a,service.close());await a;
 }
 assert.equal(closed,1);assert.equal(service.health().state,"STOPPED");
 assert.equal((await checkDeploymentHealth(cfg(port))).transport_ready,false);
});
test("foreign service or redirect cannot be considered healthy",async()=>{
 const paths=[];
 const s=createServer((req,res)=>{paths.push(req.url);assert.equal(req.headers.authorization,undefined);res.writeHead(302,{Location:"http://127.0.0.1:1/never"});res.end();});
 await new Promise(r=>s.listen(0,"127.0.0.1",r));
 try{
  const result=await checkDeploymentHealth(cfg(s.address().port));
  assert.equal(result.transport_ready,false);assert.equal(result.native_login_verified,false);assert.equal(paths.length,3);
 }finally{await new Promise(r=>s.close(r));}
});
test("controller close failure is not reported as clean shutdown",async()=>{
 const service=await openNativeRuntime({resource,redirects,controller:{ready:async()=>true,approve:async()=>false,prepareNativeBinding:async()=>{},close:async()=>{throw Error("fixture");}}});
 await assert.rejects(service.close());assert.equal(service.health().state,"STOP_FAILED");
});
