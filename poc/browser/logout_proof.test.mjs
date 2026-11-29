import {test} from "node:test";
import assert from "node:assert/strict";
import {verifyNativeLogout} from "./logout_proof.mjs";
const pause=async()=>{};
test("transient navigation followed by native anonymous state and denial",async()=>{
 let calls=0;
 const p={status:async()=>{if(++calls===1)throw Error("navigation");return {authenticated:false}},verifyLoggedOutDenial:async()=>({denied:true})};
 assert.deepEqual(await verifyNativeLogout(p,{pause}),{native_logout_verified:true,post_logout_read_denied:true,logout_check:"PASS"});
 assert.equal(calls,2);
});
test("still authenticated never calls protected denial",async()=>{
 let calls=0;
 const p={status:async()=>{calls++;return {authenticated:true}},verifyLoggedOutDenial:async()=>{throw Error("unexpected")}};
 assert.deepEqual(await verifyNativeLogout(p,{pause}),{native_logout_verified:false,post_logout_read_denied:false,logout_check:"STILL_AUTHENTICATED"});
 assert.equal(calls,3);
});
test("unavailable status or denial are not PASS",async()=>{
 const p={status:async()=>{throw Error("navigation")},verifyLoggedOutDenial:async()=>({denied:true})};
 assert.equal((await verifyNativeLogout(p,{pause})).logout_check,"STATUS_UNAVAILABLE");
 p.status=async()=>({authenticated:false});p.verifyLoggedOutDenial=async()=>{throw Error("unavailable")};
 assert.deepEqual(await verifyNativeLogout(p,{pause}),{native_logout_verified:true,post_logout_read_denied:false,logout_check:"DENIAL_CHECK_UNAVAILABLE"});
});
test("anonymous state alone does not prove protected read denied",async()=>{
 const p={status:async()=>({authenticated:false}),verifyLoggedOutDenial:async()=>({denied:false})};
 assert.deepEqual(await verifyNativeLogout(p,{pause}),{native_logout_verified:true,post_logout_read_denied:false,logout_check:"PROTECTED_READ_NOT_DENIED"});
});

test("later authenticated state cannot inherit earlier anonymous result",async()=>{
 let calls=0;
 const p={status:async()=>({authenticated:++calls!==1}),verifyLoggedOutDenial:async()=>{throw Error("unavailable")}};
 assert.deepEqual(await verifyNativeLogout(p,{pause}),{native_logout_verified:false,post_logout_read_denied:false,logout_check:"STILL_AUTHENTICATED"});
});
