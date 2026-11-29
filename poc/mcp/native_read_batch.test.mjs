import {test} from "node:test";
import assert from "node:assert/strict";
import {runNativeReadBatch} from "./native_read_batch.mjs";
test("one authenticated session, SDK calls, once-only logout and post-logout denial",async()=>{
 let active=true,reads=0,logouts=0;
 const p={status:async()=>({authenticated:active}),compareVisibleIdentifier:async(value)=>{
   assert.equal(value,null);
   if(!active)return {authenticated:false};
   reads++;
   return {authenticated:true,current_user_read:true,private_fixture:"must not be returned"};
 }};
 const r=await runNativeReadBatch(p,async()=>{logouts++;active=false;return "HTTP_SUCCESS";},
   async()=>({native_logout_verified:!active,post_logout_read_denied:!active,logout_check:"PASS"}));
 assert.equal(logouts,1);assert.equal(reads,1);
 assert.deepEqual(r,{mcp_sdk_connected:true,mcp_tools_verified:true,mcp_native_read:true,
  mcp_invalid_input_denied:true,mcp_unknown_operation_denied:true,logout_request:"HTTP_SUCCESS",
  native_logout_verified:true,post_logout_read_denied:true,mcp_post_logout_denied:true,logout_check:"PASS"});
});
test("read failure does not skip cleanup, logout is not replayed",async()=>{
 let calls=0;
 const p={status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>{throw Error("fixture error")}};
 const r=await runNativeReadBatch(p,async()=>{calls++;throw Error("unknown");},
   async()=>({native_logout_verified:false,post_logout_read_denied:false,logout_check:"STATUS_UNAVAILABLE"}));
 assert.equal(calls,1);assert.equal(r.mcp_native_read,false);assert.equal(r.logout_request,"OUTCOME_UNKNOWN");
 assert.equal(r.native_logout_verified,false);assert.equal(r.mcp_post_logout_denied,false);
});
