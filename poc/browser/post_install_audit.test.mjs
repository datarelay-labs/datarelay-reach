import {test} from "node:test";
import assert from "node:assert/strict";
import {inspectPostInstall} from "./post_install_audit.mjs";

test("post-install observations distinguish scoped configuration from untested effects",async()=>{
 const proof={status:async()=>({authenticated:true}),inspectSystemCandidate:async id=>{
   assert.equal(id,"system.version");
   return {status:"OK",data:{software_version:"7.0.0"}};
 },inspectInventoryCandidate:async id=>{
   if(id==="system.cluster_health")return {status:"OK",data:{connected:2,disconnected:1,completeness:"unverified"}};
   if(id==="license.overview")return {status:"FORBIDDEN",data:{private:"discard"}};
   if(id==="system.notification.settings")return {status:"OK",data:{use_recipient:true,private:"discard"}};
   if(id==="event.recent")return {status:"OK",data:{items:[{private:"discard"}],completeness:"unverified",window_start:1,window_end:2}};
   return {status:"OK",data:{items:[{private:"discard"}],completeness:"unverified"}};
 }};
 const result=await inspectPostInstall(proof);
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.observations.cluster,{status:"OBSERVED",connected:2,disconnected:1,completeness:"unverified"});
 assert.deepEqual(result.data.observations.license,{status:"FORBIDDEN"});
 assert.deepEqual(result.data.observations.recent_ingestion,{status:"OBSERVED",observed:1,completeness:"unverified",window_start:1,window_end:2});
 assert.deepEqual(result.data.verification,{configuration_readback:"PARTIAL",ingestion:"NOT_RUN",detection:"NOT_RUN",notification_delivery:"NOT_RUN"});
 assert.ok(!JSON.stringify(result).includes("private"));
});

test("post-install audit discards partial evidence after native authentication loss",async()=>{
 let active=true,calls=0;
 const proof={status:async()=>({authenticated:active}),inspectSystemCandidate:async()=>({status:"NOT_OBSERVED"}),
   inspectInventoryCandidate:async()=>{calls++;active=false;return {status:"AUTH_REQUIRED"};}};
 assert.deepEqual(await inspectPostInstall(proof),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
 assert.deepEqual(await inspectPostInstall(proof),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
});
