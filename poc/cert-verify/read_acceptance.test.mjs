import {test} from "node:test";
import assert from "node:assert/strict";
import {verifyReadCandidates} from "./read_acceptance.mjs";
const ids=["system.version","system.info","tenant.list","connector.list","parser.list","ids.custom.exists","case.list","report.config.list","detection.list","sensor.record","user.preferences","event.recent","data.enrichment.dns_tracking","data.enrichment.private_ip_ranges","data.enrichment.custom_geo","event.search","system.cluster_health","license.phishing_usage","sensor.profile.defaults","receiver.list","sensor.profile.template.default","query.saved.list","alert.watcher.list","ingestion.port.list","storage.external.list","system.dhcp_lease_period","system.notification.settings","sensor.profile.list","alert.view_filter.list"];
function fixture(){
 let calls=[],active=true,failAt=null;
 const outcome=id=>{calls.push(id);if(failAt===id){active=false;return {status:"AUTH_REQUIRED",data:"fixture-secret"};}
   return {status:["parser.list","data.enrichment.dns_tracking","storage.external.list"].includes(id)?"FORBIDDEN":id==="sensor.record"?"LIMIT_EXCEEDED":["sensor.profile.template.default","system.dhcp_lease_period"].includes(id)?"NOT_OBSERVED":"OK",data:"fixture-secret"};};
 const proof={status:async()=>({authenticated:active,current_user_read:active}),inspectSystemCandidate:async id=>outcome(id),
   inspectTenantCandidate:async()=>outcome("tenant.list"),inspectInventoryCandidate:async (id,params)=>{if(id==="event.search"){assert.ok(Object.isFrozen(params));assert.equal(params.end-params.start,900000);assert.equal(params.limit,20);assert.equal(params.offset,0);assert.equal(params.min_score,70);assert.ok(params.end<=Date.now());}else if(id==="data.enrichment"){assert.deepEqual(Object.keys(params),["type"]);return outcome(`${id}.${params.type}`);}else assert.equal(params,undefined);return outcome(id);}};
 return {calls,binding:{proof},setActive:v=>active=v,failAt:id=>failAt=id};
}
test("fixed private read batch records only observations, not product acceptance",async()=>{
 const f=fixture(),r=await verifyReadCandidates({binding:f.binding,labConfirmed:true});
 assert.deepEqual(f.calls,ids);assert.deepEqual(Object.keys(r.observations),ids);
 assert.equal(r.initial_identity,"OBSERVED");assert.equal(r.final_identity,"OBSERVED");
 assert.equal(r.observations["parser.list"],"FORBIDDEN");assert.equal(r.observations["sensor.record"],"LIMIT_EXCEEDED");
 assert.equal(r.observations["event.search"],"OK");
 assert.equal(r.observations["data.enrichment.dns_tracking"],"FORBIDDEN");
 assert.equal(r.observations["data.enrichment.private_ip_ranges"],"OK");
 assert.equal(r.observations["data.enrichment.custom_geo"],"OK");
 for(const id of ["system.cluster_health","license.phishing_usage","sensor.profile.defaults","receiver.list"])assert.equal(r.observations[id],"OK");
 assert.equal(r.observations["sensor.profile.template.default"],"NOT_OBSERVED");
 for(const id of ["query.saved.list","alert.watcher.list","ingestion.port.list"])assert.equal(r.observations[id],"OK");
 assert.equal(r.observations["storage.external.list"],"FORBIDDEN");
 assert.equal(r.observations["system.dhcp_lease_period"],"NOT_OBSERVED");
 assert.equal(r.observations["system.notification.settings"],"OK");
 assert.equal(r.observations["sensor.profile.list"],"OK");
 assert.equal(r.observations["alert.view_filter.list"],"OK");
 assert.equal(r.product_acceptance,"NOT_RUN");assert.equal(r.role_scope,"NOT_RUN");
 assert.doesNotMatch(JSON.stringify(r),/fixture-secret/);
});
test("no opt-in or anonymous binding cannot initiate any read",async()=>{
 const f=fixture();assert.equal((await verifyReadCandidates({binding:f.binding})).initial_identity,"NOT_RUN");
 f.setActive(false);const r=await verifyReadCandidates({binding:f.binding,labConfirmed:true});
 assert.equal(r.initial_identity,"AUTH_REQUIRED");assert.deepEqual(f.calls,[]);
 assert.ok(Object.values(r.observations).every(v=>v==="NOT_RUN"));
});
test("identity loss stops batch and remaining operations stay not run",async()=>{
 const f=fixture();f.failAt("connector.list");const r=await verifyReadCandidates({binding:f.binding,labConfirmed:true});
 assert.deepEqual(f.calls,ids.slice(0,4));assert.equal(r.final_identity,"AUTH_REQUIRED");
 assert.equal(r.observations["connector.list"],"AUTH_REQUIRED");assert.equal(r.observations["parser.list"],"NOT_RUN");
});
test("identity loss during enrichment suppresses the remaining typed reads",async()=>{
 const f=fixture();f.failAt("data.enrichment.private_ip_ranges");
 const r=await verifyReadCandidates({binding:f.binding,labConfirmed:true});
 assert.equal(r.final_identity,"AUTH_REQUIRED");
 assert.equal(r.observations["data.enrichment.private_ip_ranges"],"AUTH_REQUIRED");
 assert.equal(r.observations["data.enrichment.custom_geo"],"NOT_RUN");
 assert.equal(r.observations["event.search"],"NOT_RUN");
 assert.equal(f.calls.at(-1),"data.enrichment.private_ip_ranges");
});
test("unexpected response and exception are sanitized and post-call identity is checked",async()=>{
 const f=fixture();f.binding.proof.inspectSystemCandidate=async()=>{f.setActive(false);throw Error("fixture-secret");};
 const r=await verifyReadCandidates({binding:f.binding,labConfirmed:true});
 assert.equal(r.observations["system.version"],"UPSTREAM_ERROR");assert.equal(r.final_identity,"AUTH_REQUIRED");
 assert.equal(r.observations["system.info"],"NOT_RUN");assert.doesNotMatch(JSON.stringify(r),/fixture-secret/);
});
