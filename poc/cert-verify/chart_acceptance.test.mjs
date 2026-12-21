import {approvedBuilds} from "../browser/read_catalog.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {verifyChartAcceptance} from "./chart_acceptance.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createNativeLifecycle} from "./native_lifecycle.mjs";
import {browserChart} from "../browser/native_chart_proof.mjs";
const origin="https://fixture.invalid",build="1d34e22e",hash=s=>createHash("sha256").update(s).digest("hex");
const refs=["fixture-A","fixture-B"],target={id:"fixture-chart",cust_id:refs[0]};
const base={...target,name:"MCP-Test-Chart",object_type:"chart",data:{title:"Synthetic"},permissions:{edit:true}};
const reference={status:"OK",targets:refs,report:{authenticated:true,identity_match:true,scope_match:true,privilege_match:true,list_http:200,list_unambiguous:true,tenant_a_listed:true,tenant_b_listed:true,tenant_a_matched:true,tenant_b_matched:true}};
const identity=role=>({name:role,user_id:"fixture-"+role,user_role:"root",profile_info:{name:role==="admin"?"super_admin":"user"}});
const fingerprint=d=>hash(JSON.stringify([d.user_id,d.name,d.user_role,null,null]));
// Synthetic native evaluator and coordinator, no actual network.
test("fixed chart coordinator performs only designated reversible actions and returns no IDs",async()=>{
 let state=structuredClone(base),writes=[],calls=[],activeRole="admin",mode="normal",idReads=0;
 const prevFetch=globalThis.fetch,prevLocation=globalThis.location;globalThis.location={origin};
 globalThis.fetch=async(path,opts)=>{
   const u=new URL(path,origin),role=activeRole,d=identity(role);let body,status=200;
   if(u.pathname==="/auth/build_hash")body={data:build};
   else if(u.pathname==="/auth/is_authenticated")body={isAuthenticated:true};
   else if(u.pathname==="/auth/getcurrentuser"){idReads++;body={data:{...d,user_id:mode==="switch"&&idReads>1?"changed-user":d.user_id}};}
   else if(u.pathname==="/api/tenants/fixture-A")body={data:{cust_id:refs[0],cust_name:"MCP-Test-A"}};
   else if(u.pathname==="/api/custom_objects/chart"&&opts.method==="GET")body={data:[state]};
   else if(u.pathname==="/api/custom_objects/chart/fixture-chart"&&opts.method==="GET")body={data:{...state,permissions:{edit:role==="admin"}}};
   else if(u.pathname==="/api/custom_objects/chart/fixture-chart"&&opts.method==="PUT"){
     const data=JSON.parse(opts.body);assert.deepEqual(Object.keys(data),["name"]);writes.push([role,u.searchParams.get("validate_only")==="true",data.name]);
     if(role==="mcp-reader"){status=403;body={};}else{if(!u.searchParams.has("validate_only"))state={...state,name:data.name};body={data:state};}
   }else throw Error("Unexpected route");
   return new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 };
 const make=role=>({proof:{inspectRoleCandidate:async()=>reference,inspectChartCandidate:async(action,custId,t,b)=>{calls.push([role,action]);assert.equal(custId,refs[0]);activeRole=role;return browserChart({origin,approvedBuilds,role,action,custId,target:t,baseline:b,binding:fingerprint(identity(role))});}}});
 try{
   const admin=make("admin"),reader=make("mcp-reader");
   assert.equal((await verifyChartAcceptance({admin,reader})).target,"NOT_RUN");assert.equal(calls.length,0);
   assert.equal((await verifyChartAcceptance({admin,reader:admin,labObjectConfirmed:true})).target,"NOT_RUN");assert.equal(calls.length,0);
   const result=await verifyChartAcceptance({admin,reader,labObjectConfirmed:true});assert.deepEqual(result,{target:"OK",baseline:"PASS",validate_only:"PASS",admin_change:"PASS",reader_denial:"PASS",unchanged_after_denial:"PASS",restore:"PASS"});assert.deepEqual(state,base);assert.doesNotMatch(JSON.stringify(result),/fixture-/);
   assert.deepEqual(writes,[["admin",true,"MCP-Test-Chart-Renamed"],["admin",false,"MCP-Test-Chart-Renamed"],["mcp-reader",false,"MCP-Test-Chart-Denied"],["admin",false,"MCP-Test-Chart"]]);
   activeRole="admin";const b=await browserChart({origin,approvedBuilds,role:"admin",action:"read",custId:refs[0],target,binding:fingerprint(identity("admin"))});assert.equal(b.status,"OK");
   mode="switch";idReads=0;const rejected=await browserChart({origin,approvedBuilds,role:"admin",action:"change",custId:refs[0],target,baseline:b,binding:fingerprint(identity("admin"))});assert.equal(rejected.status,"AUTH_REQUIRED");assert.equal(writes.length,4);assert.deepEqual(state,base);
 }finally{globalThis.fetch=prevFetch;if(prevLocation===undefined)delete globalThis.location;else globalThis.location=prevLocation;}
});
test("anonymous binding never calls chart evaluator; closing after dispatched write is unknown",async()=>{
 let active=false,calls=0,release;
 const p=bindNativeIdentity({status:async()=>({authenticated:active}),identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:"a".repeat(64)}),inspectChart:async()=>{calls++;return new Promise(r=>release=r);}},"admin");
 const l=createNativeLifecycle({cleanup:async()=>{}}),proof=l.wrapProof(p);
 assert.deepEqual(await proof.inspectChartCandidate("change",refs[0],target,{}),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
 active=true;const pending=proof.inspectChartCandidate("change",refs[0],target,{});while(!release)await new Promise(r=>setImmediate(r));await l.dispose();release({status:"HTTP",http:200});assert.deepEqual(await pending,{status:"OUTCOME_UNKNOWN"});assert.deepEqual(await proof.inspectChartCandidate("restore",refs[0],target,{}),{status:"AUTH_REQUIRED"});
});
test("invalid administrator reference blocks all chart actions",async()=>{
 let calls=0;const admin={proof:{inspectRoleCandidate:async()=>({...reference,targets:[refs[0],refs[0]]}),inspectChartCandidate:async()=>{calls++;}}};const reader={proof:{inspectChartCandidate:async()=>{calls++;}}};assert.equal((await verifyChartAcceptance({admin,reader,labObjectConfirmed:true})).target,"NOT_RUN");assert.equal(calls,0);
});

test("chart baseline changed since discovery blocks validation and mutation",async()=>{
 const actions=[];
 const admin={proof:{inspectRoleCandidate:async()=>reference,inspectChartCandidate:async(action)=>{
   actions.push(action);
   return action==="discover"?{status:"OK",target}:{status:"OK",name:"MCP-Test-Chart-Renamed"};
 }}};
 const reader={proof:{inspectChartCandidate:async()=>{throw Error("Unexpected reader action");}}};
 const result=await verifyChartAcceptance({admin,reader,labObjectConfirmed:true});
 assert.deepEqual(actions,["discover","read"]);
 assert.equal(result.baseline,"TARGET_CHANGED");
 assert.equal(result.validate_only,"NOT_RUN");
 assert.equal(result.admin_change,"NOT_RUN");
});
