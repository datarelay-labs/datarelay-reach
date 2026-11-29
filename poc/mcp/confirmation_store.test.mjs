import {test} from "node:test";
import assert from "node:assert/strict";
import {createConfirmationStore} from "./confirmation_store.mjs";
const target=()=>({connection_id:"connection-A",account_id:"user-A",dp_id:"dp-A",operation_id:"fixture.reset",
 build_sha256:"a".repeat(64),parameters:{target:"fixture-only",options:{b:true,a:1}},impact:"RESET"});
test("confirmation binds normalized parameters, identity, DP, version, operation and effect; one use only",()=>{
 const s=createConfirmationStore(),t=target(),r=s.request(t);
 assert.equal(r.state,"PENDING");assert.equal(s.consume(r.confirmation_id,t),false);
 assert.equal(Object.hasOwn(r,"parameters"),false);assert.equal(Object.hasOwn(r,"digest"),false);
 for(const patch of [{connection_id:"connection-B"},{account_id:"user-B"},{dp_id:"dp-B"},{operation_id:"fixture.other"},
 {build_sha256:"b".repeat(64)},{impact:"UPGRADE"},{parameters:{target:"other"}}]){
   assert.equal(s.decideFromTrustedUi(r.confirmation_id,{...t,...patch},"APPROVE"),false);
 }
 const reordered={...t,parameters:{options:{a:1,b:true},target:"fixture-only"}};
 assert.equal(s.decideFromTrustedUi(r.confirmation_id,reordered,"APPROVE"),true);
 assert.equal(s.decideFromTrustedUi(r.confirmation_id,t,"APPROVE"),false);
 assert.equal(s.consume(r.confirmation_id,{...t,dp_id:"dp-B"}),false);
 assert.equal(s.consume(r.confirmation_id,t),true);
 assert.equal(s.consume(r.confirmation_id,t),false);s.close();
});
test("denied, expired, canceled and restarted approvals never authorize execution",()=>{
 let now=0;const s=createConfirmationStore({clock:()=>now,ttlMs:100});
 const t=target(),a=s.request(t);
 assert.equal(s.decideFromTrustedUi(a.confirmation_id,t,"DENY"),true);
 assert.equal(s.consume(a.confirmation_id,t),false);
 const b=s.request(t);assert.equal(s.decideFromTrustedUi(b.confirmation_id,t,"APPROVE"),true);
 now=100;assert.equal(s.consume(b.confirmation_id,t),false);
 const c=s.request(t);assert.equal(s.decideFromTrustedUi(c.confirmation_id,t,"APPROVE"),true);
 const other={...t,connection_id:"other"},d=s.request(other);assert.equal(s.decideFromTrustedUi(d.confirmation_id,other,"APPROVE"),true);
 s.cancelConnection(t.connection_id);assert.equal(s.consume(c.confirmation_id,t),false);
 assert.equal(s.consume(d.confirmation_id,other),true);
 const e=s.request(t);s.close();assert.equal(s.consume(e.confirmation_id,t),false);
 assert.equal(createConfirmationStore().consume(e.confirmation_id,t),false);
 assert.throws(()=>s.request(t));
});
test("unknown risk, ambiguous parameters, excessive size and capacity fail closed",()=>{
 const s=createConfirmationStore({capacity:1}),t=target();
 for(const parameters of [{value:undefined},{value:NaN},{value:Infinity},{value:BigInt(1)},JSON.parse('{"__proto__":{}}'),{value:"x".repeat(4097)}]){
   assert.throws(()=>s.request({...t,parameters}));
 }
 assert.throws(()=>s.request({...t,impact:"ALLOW"}));assert.throws(()=>s.request({...t,extra:true}));
 s.request(t);assert.throws(()=>s.request(t));s.close();
});
