import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter,once} from "node:events";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {browserRead} from "./read_catalog.mjs";
import {browserLogout} from "./native_logout.mjs";

const origin="https://fixture.invalid",fingerprint="a".repeat(64);
function fixture(overrides={}){
 const page=new EventEmitter();
 const state={auth:true,identity:true,origin,closed:0,evaluations:[],notifications:new EventEmitter()};
 page.url=()=>state.origin;
 page.evaluate=async(fn,args)=>{
   state.evaluations.push(fn===browserLogout?"logout":args.op.id);
   if(fn===browserLogout){state.auth=false;return "HTTP_SUCCESS";}
   assert.equal(fn,browserRead);
   if(args.op.id==="auth.status")return {authenticated:state.auth};
   if(args.denial)return {denied:!state.auth};
   assert.equal(args.op.id,"user.current");
   return {authenticated:state.auth,current_user_read:state.auth,identity_match:state.identity,
     ...(args.binding===null?{binding:fingerprint}:{})};
 };
 const binding=bindPlaywrightSession({page,origin,account:"fixture",
   revokeHuman:async()=>true,closeBrowser:async()=>{state.closed++;state.notifications.emit("cleanup");},
   onClosed:()=>state.notifications.emit("revoked"),loginTtlMs:30000,sessionTtlMs:30000,...overrides});
 return {binding,page,state};
}

test("Playwright proof stays dark until one human revocation is acknowledged",async()=>{
 let release,calls=0;
 const {binding,state}=fixture({revokeHuman:()=>{calls++;return new Promise(resolve=>{release=resolve;});}});
 assert.deepEqual(await binding.proof.status(),{authenticated:false});
 assert.equal(binding.evaluate,undefined);
 assert.equal(binding.proof.evaluate,undefined);
 assert.equal(binding.ui.evaluate,undefined);
 assert.deepEqual(await binding.ui.snapshot(),{status:"AUTH_REQUIRED"});
 const first=binding.returnControl(),second=binding.returnControl();
 assert.equal(first,second);
 await Promise.resolve();
 assert.equal(calls,1);
 assert.deepEqual(await binding.proof.status(),{authenticated:false});
 assert.deepEqual(state.evaluations,[]);
 release(true);
 assert.equal(await first,true);
 assert.deepEqual(await binding.proof.status(),{authenticated:true,current_user_read:true});
 assert.deepEqual(await binding.logoutCurrent(),{native_logout_verified:true,post_logout_read_denied:true,logout_check:"PASS"});
 assert.deepEqual(await binding.proof.status(),{authenticated:false,binding_invalid:true});
 assert.equal(state.evaluations.filter(item=>item==="logout").length,1);
 await binding.dispose();
 assert.equal(state.closed,1);
});

test("identity mismatch, failed hand-back and unexpected page origin deny or revoke authority",async()=>{
 const failed=fixture({revokeHuman:async()=>false});
 assert.equal(await failed.binding.returnControl(),false);
 await failed.binding.dispose();
 assert.deepEqual(failed.state.evaluations,[]);
 const changed=fixture();
 assert.equal(await changed.binding.returnControl(),true);
 changed.state.identity=false;
 assert.deepEqual(await changed.binding.proof.status(),{authenticated:false,binding_invalid:true});
 await changed.binding.dispose();
 assert.ok(!changed.state.evaluations.includes("logout"));
 const foreign=fixture();
 assert.equal(await foreign.binding.returnControl(),true);
 foreign.state.origin="https://other.invalid";
 assert.deepEqual(await foreign.binding.proof.status(),{authenticated:false,binding_invalid:true});
 await foreign.binding.dispose();
 assert.ok(!foreign.state.evaluations.includes("logout"));
});

test("login and session expiration close the private browser and reject late hand-back",async()=>{
 let release;
 const login=fixture({loginTtlMs:10,sessionTtlMs:1000,revokeHuman:()=>new Promise(resolve=>{release=resolve;})});
 const returned=login.binding.returnControl();
 const loginCleanup=once(login.state.notifications,"cleanup");
 const keepAlive=setTimeout(()=>{},1000);
 try{
   await loginCleanup;
   release(true);
   assert.equal(await returned,false);
   assert.deepEqual(login.state.evaluations,[]);
   const session=fixture({loginTtlMs:1000,sessionTtlMs:10});
   const sessionCleanup=once(session.state.notifications,"cleanup");
   assert.equal(await session.binding.returnControl(),true);
   await sessionCleanup;
   assert.deepEqual(await session.binding.proof.status(),{authenticated:false,binding_invalid:true});
   assert.ok(session.state.evaluations.includes("logout"));
 }finally{clearTimeout(keepAlive);}
});
