import {test} from "node:test";import assert from "node:assert/strict";import {createProofCommands} from "./proof_commands.mjs";
test("fixed proof outcomes only; no user values or identity fingerprint",async()=>{
 let current=0,disposed=0;const c=createProofCommands({proof:{status:async()=>({authenticated:true,current_user_read:true,binding:"private",name:"private"}),compareVisibleIdentifier:async()=>{current++;return {authenticated:true,current_user_read:true,secret:"fixture"};}},dispose:async()=>{disposed++;},logoutCurrent:async()=>({native_logout_verified:true,post_logout_read_denied:true})});
 assert.equal(await c.command("status"),"authenticated");assert.equal(await c.command("current_user"),"current_user_verified");assert.equal(current,1);await assert.rejects(c.command("arbitrary"));assert.equal(await c.command("logout"),"logout_verified");assert.equal(await c.command("status"),"identity_lost");assert.equal(await c.dispose(),"disposed");assert.equal(await c.dispose(),"disposed");assert.equal(disposed,1);
});
test("anonymous, invalid proof and cleanup failure are distinct",async()=>{
 let state={authenticated:false};const c=createProofCommands({proof:{status:async()=>state,compareVisibleIdentifier:async()=>{throw Error("must not read");}},dispose:async()=>{throw Error("cleanup failed");}});
 assert.equal(await c.command("current_user"),"anonymous");state={authenticated:true,current_user_read:false};assert.equal(await c.command("status"),"identity_lost");state={authenticated:true,current_user_read:true};assert.equal(await c.command("status"),"identity_lost");assert.equal(await c.dispose(),"disposal_failed");
});

import {verifyRustProofFixture} from "./rust_proof_fixture.mjs";
test("actual Rust child with trusted synthetic anonymous binding",{timeout:20000},async()=>{
 let disposed=0,status=0;
 assert.equal(await verifyRustProofFixture({proof:{status:async()=>{status++;return {authenticated:false};},compareVisibleIdentifier:async()=>{throw Error("unexpected protected read");}},dispose:async()=>{disposed++;}}),true);
 assert.equal(status,2);assert.equal(disposed,1);
});

test("C02 a transient upstream failure of the probe is a retryable outcome that keeps the binding; any other failure stays terminal",async()=>{
 let mode="ok";
 const binding={proof:{
   status:async()=>{
     if(mode==="transient")throw Object.assign(Error("Upstream unavailable"),{code:"UPSTREAM_UNAVAILABLE"});
     if(mode==="broken")throw Error("Execution context was destroyed");
     return {authenticated:true,current_user_read:true};
   },
   compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},dispose:async()=>{}};
 const c=createProofCommands(binding);
 assert.equal(await c.command("status"),"authenticated");
 mode="transient";
 // The Rust gateway maps this outcome to UPSTREAM_ERROR without invalidating the lease.
 assert.equal(await c.command("status"),"invalid");
 assert.equal(await c.command("current_user"),"invalid");
 mode="ok";
 assert.equal(await c.command("status"),"authenticated","the same binding recovers");
 assert.equal(await c.command("current_user"),"current_user_verified");
 mode="broken";
 assert.equal(await c.command("status"),"identity_lost");
 mode="ok";
 assert.equal(await c.command("status"),"identity_lost","an unclassified failure stays terminal");
});
