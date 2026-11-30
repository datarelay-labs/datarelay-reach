import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {verifyRoleAcceptance} from "./role_acceptance.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createNativeLifecycle} from "./native_lifecycle.mjs";
import {browserRoleRead} from "../browser/tenant_role_proof.mjs";
const good={authenticated:true,identity_match:true,scope_match:true,privilege_match:true,list_http:200,list_unambiguous:true,tenant_a_listed:true,tenant_b_listed:true,tenant_a_matched:true,tenant_b_matched:true,tenant_b_http:200};
const refs=["fixture-A","fixture-B"];
const tenant={...good,tenant_b_listed:false,tenant_b_matched:false,tenant_b_http:403};
function bindings(admin={status:"OK",report:good,targets:refs}){
 let calls=[];const make=(role,value)=>({proof:{inspectRoleCandidate:async t=>{calls.push([role,t]);return value;}}});
 return {calls,values:{admin:make("admin",admin),"mcp-reader":make("reader",{status:"OK",report:good}),"mcp-tenant":make("tenant",{status:"OK",report:tenant})}};
}
test("three private role bindings reuse only admin-observed lab references; evidence excludes identifiers",async()=>{
 const f=bindings(),r=await verifyRoleAcceptance(f.values);assert.deepEqual(f.calls,[["admin",null],["reader",refs],["tenant",refs]]);assert.equal(r.summary.admin_reference,true);assert.equal(r.summary.root_user_read,true);assert.equal(r.summary.tenant_other_metadata_denied,true);assert.equal(r.summary.write_test,"NOT_RUN");assert.equal(r.summary.business_data_scope,"NOT_RUN");assert.doesNotMatch(JSON.stringify(r),/fixture-A|fixture-B/);
});
test("anonymous or incomplete admin does not initiate other reads; duplicate binding rejected",async()=>{
 for(const input of [{status:"AUTH_REQUIRED"},{status:"OK",report:{...good,privilege_match:false},targets:refs},{status:"OK",report:good,targets:["fixture-A","fixture-A"]}]){
  const f=bindings(input);await verifyRoleAcceptance(f.values);assert.deepEqual(f.calls,[["admin",null]]);
 }
 const f=bindings();f.values["mcp-tenant"]=f.values["mcp-reader"];const r=await verifyRoleAcceptance(f.values);assert.equal(r.observations.admin,"NOT_RUN");assert.equal(f.calls.length,0);
});
test("private candidate requires native identity and suppresses late results after close",async()=>{
 let active=false,calls=0,release;const b=bindNativeIdentity({status:async()=>({authenticated:active}),identityBinding:async()=>({authenticated:true,identity_match:true,current_user_read:true,binding:"a".repeat(64)}),inspectRole:async(role,fp,targets)=>{calls++;assert.equal(role,"admin");assert.equal(fp,"a".repeat(64));assert.equal(targets,null);return new Promise(r=>release=r);}},"admin");
 const l=createNativeLifecycle({cleanup:async()=>{}}),p=l.wrapProof(b);assert.deepEqual(await p.inspectRoleCandidate(),{status:"AUTH_REQUIRED"});assert.equal(calls,0);active=true;const read=p.inspectRoleCandidate();while(!release)await new Promise(r=>setImmediate(r));await l.dispose();release({report:good,targets:refs});assert.deepEqual(await read,{status:"AUTH_REQUIRED"});
});
test("actual browser evaluator checks bound identity before and after fixed tenant reads",async()=>{
 const origin="https://fixture.invalid",build="fixture-build",digest=createHash("sha256").update(build).digest("hex");const user={name:"admin",user_id:"fixture-user",user_role:"root",profile_info:{name:"super_admin"}};const fp=createHash("sha256").update(JSON.stringify([user.user_id,user.name,user.user_role,null,null])).digest("hex");let reads=0,identities=0,change=false;
 const prevFetch=globalThis.fetch,prevLocation=globalThis.location;globalThis.location={origin};
 globalThis.fetch=async(path,opts)=>{assert.equal(opts.method,"GET");let data;if(path==="/auth/build_hash")data={data:build};else if(path==="/auth/is_authenticated")data={isAuthenticated:true};else if(path==="/auth/getcurrentuser"){identities++;data={data:{...user,user_id:change&&identities>1?"other":user.user_id}};}else {reads++;const A={cust_name:"MCP-Test-A",cust_id:refs[0]},B={cust_name:"MCP-Test-B",cust_id:refs[1]};data={data:path==="/api/tenants?fields=cust_name,cust_id"?[A,B]:path.endsWith("fixture-A")?A:B};}return new Response(JSON.stringify(data),{headers:{"content-type":"application/json"}});};
 try{const run=binding=>browserRoleRead({origin,digest,role:"admin",targets:null,binding});const denied=await run("b".repeat(64));assert.equal(denied.report.binding_invalid,true);assert.equal(reads,0);identities=0;const result=await run(fp);assert.deepEqual(result.targets,refs);assert.equal(reads,3);change=true;identities=0;const lost=await run(fp);assert.equal(lost.report.binding_invalid,true);assert.equal(lost.targets,null);}finally{globalThis.fetch=prevFetch;if(prevLocation===undefined)delete globalThis.location;else globalThis.location=prevLocation;}
});
