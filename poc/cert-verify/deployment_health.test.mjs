import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {randomBytes,createHash} from "node:crypto";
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
 assert.equal(closed,1);assert.equal(service.health().state,"STOPPED");assert.equal(service.health().cleanup.complete,true);assert.equal(service.health().controller_cleanup,"ACKNOWLEDGED");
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

test("stalled controller close is bounded and never attested as stopped",async()=>{
 let finish;
 const service=await openNativeRuntime({resource,redirects,cleanupTimeoutMs:30,controller:{ready:async()=>true,approve:async()=>false,prepareNativeBinding:async()=>{},close:()=>new Promise(r=>finish=r)}});
 try{
  await assert.rejects(service.close(),{code:"TRUSTED_CONTROLLER_CLEANUP_INCOMPLETE"});
  assert.equal(service.health().state,"STOP_INCOMPLETE");
  assert.equal(service.health().controller_cleanup,"INCOMPLETE");
  assert.equal(service.health().cleanup.transport.listener_closed,true);
 }finally{finish?.();}
});
test("native reservation with failed disposal is visible after shutdown without identifiers",async()=>{
 let disposed=0;
 const service=await openNativeRuntime({resource,redirects,cleanupTimeoutMs:50,controller:{ready:async()=>true,approve:async()=>true,prepareNativeBinding:async()=>({
  proof:{status:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{disposed++;throw Error("fixture cleanup failure");}
 }),close:async()=>{}}});
 const base=new URL(service.url).origin;
 try{
  const registration=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:redirects,token_endpoint_auth_method:"none"})});
  assert.equal(registration.status,201);const c=await registration.json();
  const challenge=createHash("sha256").update(randomBytes(32).toString("base64url")).digest("base64url");
  const authorize=await fetch(base+"/authorize?"+new URLSearchParams({client_id:c.client_id,redirect_uri:redirects[0],response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource}),{redirect:"manual"});
  assert.equal(authorize.status,302);assert.ok(new URL(authorize.headers.get("location")).searchParams.has("code"));await authorize.body.cancel();
  await assert.rejects(service.close(),{code:"RUNTIME_CLEANUP_INCOMPLETE"});
  const health=service.health();assert.equal(health.state,"STOP_INCOMPLETE");assert.equal(health.cleanup.native_reservations,1);
  assert.equal(health.cleanup.transport.listener_closed,true);assert.equal(health.cleanup.complete,false);assert.equal(disposed,1);
  assert.equal(JSON.stringify(health).includes(c.client_id),false);
 }finally{await service.close().catch(()=>{});}
});
