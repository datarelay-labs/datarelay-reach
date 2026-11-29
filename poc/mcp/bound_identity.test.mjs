import {test} from "node:test";
import assert from "node:assert/strict";
import {bindNativeIdentity} from "./bound_identity.mjs";
import {createReadGateway} from "./read_gateway.mjs";
test("bound identity never follows account switch or logout",async()=>{
 let active=false,identity="a".repeat(64),name="admin";
 const p={status:async()=>({authenticated:active}),identityBinding:async(expected,binding)=>active?
  {authenticated:true,current_user_read:true,identity_match:name===expected&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}:{authenticated:false}};
 const g=createReadGateway(bindNativeIdentity(p,"admin"));
 const args={operation_id:"user.current",parameters:{}};
 assert.equal((await g.invoke("execute_operation",args)).status,"AUTH_REQUIRED");
 active=true;
 assert.deepEqual(await g.invoke("execute_operation",args),{status:"OK",current_user_read:true});
 identity="b".repeat(64);
 assert.equal((await g.invoke("execute_operation",args)).status,"AUTH_REQUIRED");
 identity="a".repeat(64);
 assert.equal((await g.invoke("execute_operation",args)).status,"AUTH_REQUIRED");
 assert.ok(!JSON.stringify(g.audit()).includes(identity));
 const fresh=createReadGateway(bindNativeIdentity(p,"admin"));
 assert.equal((await fresh.invoke("execute_operation",args)).status,"OK");
 active=false;
 assert.equal((await fresh.invoke("execute_operation",args)).status,"AUTH_REQUIRED");
 active=true;
 assert.equal((await fresh.invoke("execute_operation",args)).status,"AUTH_REQUIRED");
});
test("wrong operator-selected account cannot become an active binding",async()=>{
 const g=createReadGateway(bindNativeIdentity({status:async()=>({authenticated:true}),
 identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:false})},"admin"));
 assert.deepEqual(await g.invoke("auth_status"),{status:"OK",authenticated:false});
 assert.equal(g.state(),"EXPIRED");
 assert.equal((await g.invoke("execute_operation",{operation_id:"user.current",parameters:{}})).status,"AUTH_REQUIRED");
});
