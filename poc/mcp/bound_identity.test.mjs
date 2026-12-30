import {aioRoster,invalidRosters} from "../browser/tenant_roster.fixture.mjs";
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


test("trusted system candidate read uses exact bound identity and never exposes additional fields",async()=>{
 let active=false,identity="a".repeat(64),calls=0,mode="ok";
 const proof={status:async()=>({authenticated:active}),identityBinding:async(expected,binding)=>active?{authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}:{authenticated:false},
 inspectSystem:async(id,expected,binding)=>{calls++;assert.equal(expected,"fixture");assert.equal(binding,"a".repeat(64));if(mode==="lost"){identity="b".repeat(64);return {status:"OK",data:{is_dark_site:true}};}if(mode==="denied")return {status:"FORBIDDEN",detail:"fixture-hidden"};return id==="system.version"?{status:"OK",data:{software_version:"7.0.0",extra:"fixture-hidden"},extra:"fixture-hidden"}:{status:"OK",data:{is_dark_site:false,extra:"fixture-hidden"}};}};
 const bound=bindNativeIdentity(proof,"fixture");assert.deepEqual(await bound.inspectSystemCandidate("system.version"),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
 active=true;assert.deepEqual(await bound.inspectSystemCandidate("arbitrary"),{status:"UNVERIFIED_OPERATION"});assert.equal(calls,0);
 assert.deepEqual(await bound.inspectSystemCandidate("system.version"),{status:"OK",data:{software_version:"7.0.0"}});
 assert.deepEqual(await bound.inspectSystemCandidate("system.info"),{status:"OK",data:{is_dark_site:false}});
 mode="denied";assert.deepEqual(await bound.inspectSystemCandidate("system.info"),{status:"FORBIDDEN"});
 mode="lost";assert.deepEqual(await bound.inspectSystemCandidate("system.info"),{status:"AUTH_REQUIRED"});identity="a".repeat(64);assert.deepEqual(await bound.inspectSystemCandidate("system.info"),{status:"AUTH_REQUIRED"});assert.equal(calls,4);
 const gateway=createReadGateway(bound);assert.equal((await gateway.invoke("execute_operation",{operation_id:"system.info",parameters:{}})).status,"UNVERIFIED_OPERATION");
});


test("overlapping initial proofs cannot accept different fingerprints or revive invalidated identity",async()=>{
 const pending=[];const proof={status:async()=>({authenticated:true}),identityBinding:async(_expected,binding)=>new Promise(resolve=>pending.push({binding,resolve}))};
 const p=bindNativeIdentity(proof,"fixture");const first=p.compareVisibleIdentifier(),second=p.compareVisibleIdentifier(),third=p.compareVisibleIdentifier();
 assert.deepEqual(pending.map(x=>x.binding),[null,null,null]);
 const response=binding=>({authenticated:true,identity_match:true,current_user_read:true,binding});
 pending[0].resolve(response("a".repeat(64)));assert.equal((await first).authenticated,true);
 pending[1].resolve(response("b".repeat(64)));assert.deepEqual(await second,{authenticated:false,binding_invalid:true});
 pending[2].resolve(response("a".repeat(64)));assert.deepEqual(await third,{authenticated:false,binding_invalid:true});
 assert.deepEqual(await p.status(),{authenticated:false,binding_invalid:true});assert.equal(pending.length,3);
});
test("overlapping same-identity initial proofs are accepted",async()=>{
 const pending=[];const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async()=>new Promise(resolve=>pending.push(resolve))},"fixture");
 const a=p.compareVisibleIdentifier(),b=p.compareVisibleIdentifier();for(const resolve of pending)resolve({authenticated:true,identity_match:true,current_user_read:true,binding:"a".repeat(64)});
 assert.equal((await a).authenticated,true);assert.equal((await b).authenticated,true);
});

test("tenant candidate requires existing native identity and denies stale result",async()=>{
 let active=false,mode="ok",identity="a".repeat(64),calls=0;
 const b=bindNativeIdentity({status:async()=>({authenticated:active}),identityBinding:async(expected,binding)=>({authenticated:active,current_user_read:active,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectTenants:async(expected,binding)=>{
   calls++;assert.equal(expected,"fixture");assert.equal(binding,"a".repeat(64));
   if(mode==="lost")identity="b".repeat(64);
   if(mode==="limit")return {status:"LIMIT_EXCEEDED",detail:"discard"};
   return {status:"OK",data:{items:[{cust_id:"fixture-a",cust_name:"Fixture",secret:"discard"}],completeness:"unverified"}};
 }},"fixture");
 assert.deepEqual(await b.inspectTenantCandidate(),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
 active=true;assert.deepEqual(await b.inspectTenantCandidate(),{status:"OK",data:{items:[{cust_id:"fixture-a",cust_name:"Fixture"}],completeness:"unverified"}});
 mode="limit";assert.deepEqual(await b.inspectTenantCandidate(),{status:"LIMIT_EXCEEDED"});
 mode="lost";assert.deepEqual(await b.inspectTenantCandidate(),{status:"AUTH_REQUIRED"});
 identity="a".repeat(64);assert.deepEqual(await b.inspectTenantCandidate(),{status:"AUTH_REQUIRED"});assert.equal(calls,3);
 assert.equal((await createReadGateway(b).invoke("execute_operation",{operation_id:"tenant.list",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("selected tenant candidate rejects substituted scope and never grants operation authority",async()=>{
 let mode="ok",calls=0,identity="a".repeat(64);
 const b=bindNativeIdentity({status:async()=>({authenticated:true}),
  identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,
   identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),
  inspectTenants:async(expected,binding,p)=>{
   calls++;assert.equal(expected,"fixture");assert.equal(binding,"a".repeat(64));assert.ok(Object.isFrozen(p));
   if(mode==="missing")return {status:"NOT_OBSERVED"};
   if(mode==="lost")identity="b".repeat(64);
   return {status:"OK",data:{selected_tenant_id:mode==="foreign"?"other":p.selected_tenant_id,
     role:"root",source:"native_roster",authorization:mode==="grant"?"granted":"unverified"}};
  }},"fixture");
 for(const p of [{selected_tenant_id:"all-tenants"},{selected_tenant_id:"tenant-a",role:"root"},{},[]])
  assert.deepEqual(await b.inspectTenantCandidate(p),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 const p={selected_tenant_id:"tenant-a"};
 assert.deepEqual(await b.inspectTenantCandidate(p),{status:"OK",data:{...p,role:"root",source:"native_roster",authorization:"unverified"}});
 for(const [m,status] of [["foreign","UPSTREAM_ERROR"],["grant","UPSTREAM_ERROR"],["missing","NOT_OBSERVED"],["lost","AUTH_REQUIRED"]]){
  mode=m;assert.deepEqual(await b.inspectTenantCandidate(p),{status});
 }
 assert.equal((await createReadGateway(b).invoke("execute_operation",{operation_id:"tenant.list",parameters:p})).status,"INVALID_INPUT");
});

test("inventory reads are trusted-only and preserve native identity and strict projections",async()=>{
 let active=false,identity="a".repeat(64),mode="ok",calls=0;
 const p=bindNativeIdentity({status:async()=>({authenticated:active}),identityBinding:async(expected,binding)=>({authenticated:active,current_user_read:active,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id,expected,binding)=>{
  calls++;assert.equal(expected,"fixture");assert.equal(binding,"a".repeat(64));
  if(mode==="lost")identity="b".repeat(64);
  if(mode==="denied")return {status:"FORBIDDEN",data:"discard"};
  const row=id==="connector.list"?{_id:"fixture",name:"Connector",is_collect:true,secret:"discard"}:{parser_name:"Parser",port:6801,secret:"discard"};
  return {status:"OK",data:{items:[mode==="bad"?{...row,port:-1,is_collect:7}:row],completeness:"unverified"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("connector.list"),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
 active=true;assert.deepEqual(await p.inspectInventoryCandidate("arbitrary"),{status:"UNVERIFIED_OPERATION"});assert.equal(calls,0);
 assert.deepEqual(await p.inspectInventoryCandidate("connector.list"),{status:"OK",data:{items:[{_id:"fixture",name:"Connector",is_collect:true}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("connector.readback",{id:"fixture"}),{status:"OK",data:{_id:"fixture",name:"Connector",is_collect:true}});
 assert.deepEqual(await p.inspectInventoryCandidate("connector.readback",{id:"missing"}),{status:"NOT_OBSERVED"});
 assert.deepEqual(await p.inspectInventoryCandidate("connector.readback",{id:"fixture",cust_id:"other"}),{status:"INVALID_INPUT"});
 assert.deepEqual(await p.inspectInventoryCandidate("parser.list"),{status:"OK",data:{items:[{parser_name:"Parser",port:6801}],completeness:"unverified"}});
 mode="bad";for(const id of ["connector.list","parser.list"])assert.deepEqual(await p.inspectInventoryCandidate(id),{status:"UPSTREAM_ERROR"});
 mode="denied";assert.deepEqual(await p.inspectInventoryCandidate("connector.list"),{status:"FORBIDDEN"});
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("parser.list"),{status:"AUTH_REQUIRED"});
 identity="a".repeat(64);assert.deepEqual(await p.inspectInventoryCandidate("connector.list"),{status:"AUTH_REQUIRED"});assert.equal(calls,8);
 for(const id of ["connector.list","parser.list"])assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:id,parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("IDS existence is privately projected after native proof, upload remains unverified",async()=>{
 let value=true,calls=0;
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(_expected,binding)=>({authenticated:true,current_user_read:true,identity_match:true,...(binding===null?{binding:"a".repeat(64)}:{})}),inspectInventory:async(id)=>{
   calls++;assert.equal(id,"ids.custom.exists");return {status:"OK",data:{exists:value,extra:"discard"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("ids.custom.upload"),{status:"UNVERIFIED_OPERATION"});
 for(const exists of [true,false]){value=exists;assert.deepEqual(await p.inspectInventoryCandidate("ids.custom.exists"),{status:"OK",data:{exists}});}
 value=1;assert.deepEqual(await p.inspectInventoryCandidate("ids.custom.exists"),{status:"UPSTREAM_ERROR"});assert.equal(calls,3);
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"ids.custom.exists",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("case and report metadata is revalidated inside the bound native adapter",async()=>{
 let active=true,mode="ok",identity="a".repeat(64);
 const p=bindNativeIdentity({status:async()=>({authenticated:active}),identityBinding:async(expected,binding)=>({authenticated:active,current_user_read:active,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id)=>{
  if(mode==="lost")identity="b".repeat(64);
  const row=id==="case.list"?{_id:"case-1",name:"Case",status:"New",severity:"High",score:85,created_at:123,secret:"discard"}:{name:"Report",_id:"report-1",processing_status:"fixture",secret:"discard"};
  return {status:"OK",data:{items:[mode==="bad"?{...row,name:9}:row],reported_total:mode==="total"?0:7,completeness:"unverified"}};
 }},"fixture");
 for(const bounds of [{},{from_created_at:0},{to_created_at:2000}])
  assert.deepEqual(await p.inspectInventoryCandidate("case.list",{selected_tenant_id:"tenant-a",offset:1,...bounds}),{status:"INVALID_INPUT"});
 assert.deepEqual(await p.inspectInventoryCandidate("case.list"),{status:"OK",data:{items:[{_id:"case-1",name:"Case",status:"New",severity:"High",score:85,created_at:123}],reported_total:7,completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("report.config.list"),{status:"OK",data:{items:[{_id:"report-1",name:"Report",processing_status:"fixture"}],reported_total:7,completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("report.config.readback",{id:"report-1"}),{status:"OK",data:{_id:"report-1",name:"Report",processing_status:"fixture"}});
 assert.deepEqual(await p.inspectInventoryCandidate("report.config.readback",{id:"missing"}),{status:"NOT_OBSERVED"});
 assert.deepEqual(await p.inspectInventoryCandidate("report.config.readback",{id:"../report-1"}),{status:"INVALID_INPUT"});
 assert.deepEqual(await p.inspectInventoryCandidate("report.config.readback",{id:"report-1",cust_id:"other"}),{status:"INVALID_INPUT"});
 for(const m of ["bad","total"]){mode=m;for(const id of ["case.list","report.config.list"])assert.deepEqual(await p.inspectInventoryCandidate(id),{status:"UPSTREAM_ERROR"});}
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("case.list"),{status:"AUTH_REQUIRED"});
 identity="a".repeat(64);assert.deepEqual(await p.inspectInventoryCandidate("report.config.list"),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await p.inspectInventoryCandidate("report.config.readback",{id:"report-1"}),{status:"AUTH_REQUIRED"});
 for(const id of ["case.list","report.config.list"])assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:id,parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("detection candidate retains native authorization and rejects malformed or stale results",async()=>{
 let identity="a".repeat(64),mode="ok";
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async()=>{
  if(mode==="lost")identity="b".repeat(64);
  const row={detection_id:"fixture",name:"Detection",status:mode==="bad"?"Other":"Disabled",type:"RULE",secret:"discard"};
  return {status:"OK",data:{items:[row],reported_total:mode==="total"?0:1,completeness:"unverified"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("detection.list"),{status:"OK",data:{items:[{detection_id:"fixture",name:"Detection",status:"Disabled",type:"RULE"}],reported_total:1,completeness:"unverified"}});
 for(const m of ["bad","total"]){mode=m;assert.deepEqual(await p.inspectInventoryCandidate("detection.list"),{status:"UPSTREAM_ERROR"});}
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("detection.list"),{status:"AUTH_REQUIRED"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"detection.list",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("sensor candidate revalidates aggregate rows and drops stale native results",async()=>{
 let identity="a".repeat(64),mode="ok";
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id,_expected,_binding,parameters)=>{
   if(mode==="lost")identity="b".repeat(64);
   if(id==="sensor.profile.assigned"){
     assert.deepEqual(parameters,{id:"sensor-1"});
     return {status:"OK",data:{engid:mode==="bad"?"other":"sensor-1",profile_id:"profile-1",policy_group:"group-1",conf:"discard"}};
   }
   if(id==="system.cluster_health")return {status:"OK",data:{connected:mode==="bad"?-1:1,disconnected:1,completeness:"unverified",raw:"discard"}};
   if(id==="sensor.profile.template.default")return mode==="missing"?{status:"NOT_OBSERVED"}:{status:"OK",data:{version:"1",release:"r1",volume_level:"normal",raw:"discard"}};
   if(id==="sensor.profile.defaults")return {status:"OK",data:{mt_max_file_size:mode==="bad"?-1:42,raw:"discard"}};
   assert.equal(id,"sensor.record");
   return {status:"OK",data:{items:[{engid:"sensor-1",observed_records:mode==="bad"?-1:42,raw:"discard"}],completeness:"unverified"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("sensor.record"),{status:"OK",data:{items:[{engid:"sensor-1",observed_records:42}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("sensor.profile.defaults"),{status:"OK",data:{mt_max_file_size:42}});
 assert.deepEqual(await p.inspectInventoryCandidate("system.cluster_health"),{status:"OK",data:{connected:1,disconnected:1,completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("sensor.profile.template.default"),{status:"OK",data:{version:"1",release:"r1",volume_level:"normal"}});
 mode="missing";assert.deepEqual(await p.inspectInventoryCandidate("sensor.profile.template.default"),{status:"NOT_OBSERVED"});
 assert.deepEqual(await p.inspectInventoryCandidate("sensor.profile.assigned",{id:"sensor-1"}),{status:"OK",data:{engid:"sensor-1",profile_id:"profile-1",policy_group:"group-1"}});
 mode="bad";assert.deepEqual(await p.inspectInventoryCandidate("sensor.profile.assigned",{id:"sensor-1"}),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("system.cluster_health"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("sensor.record"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("sensor.profile.defaults"),{status:"UPSTREAM_ERROR"});
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("sensor.record"),{status:"AUTH_REQUIRED"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"sensor.record",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("preference candidate only returns own bound locale and rejects stale results",async()=>{
 let identity="a".repeat(64),mode="ok";
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id)=>{
   assert.equal(id,"user.preferences");if(mode==="lost")identity="b".repeat(64);
   return {status:"OK",data:{timezone:"Asia/Seoul",language:"ko",use24HourTime:true,startOfWeek:mode==="bad"?3:1,settings:"discard"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("user.preferences"),{status:"OK",data:{timezone:"Asia/Seoul",language:"ko",use24HourTime:true,startOfWeek:1}});
 mode="bad";assert.deepEqual(await p.inspectInventoryCandidate("user.preferences"),{status:"UPSTREAM_ERROR"});
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("user.preferences"),{status:"AUTH_REQUIRED"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"user.preferences",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("recent event read revalidates time bounds, schema and native identity",async()=>{
 let identity="a".repeat(64),mode="ok";
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id)=>{
  assert.equal(id,"event.recent");if(mode==="lost")identity="b".repeat(64);
  return {status:"OK",data:{window_start:1000000,window_end:mode==="window"?2000000:1900000,items:[{timestamp:mode==="outside"?999999:1100000,event_type:"fixture",severity:mode==="bad"?"bad":3,hidden:"discard"}],completeness:"unverified"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("event.recent"),{status:"OK",data:{items:[{timestamp:1100000,event_type:"fixture",severity:3}],window_start:1000000,window_end:1900000,completeness:"unverified"}});
 for(const m of ["window","outside","bad"]){mode=m;assert.deepEqual(await p.inspectInventoryCandidate("event.recent"),{status:"UPSTREAM_ERROR"});}
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("event.recent"),{status:"AUTH_REQUIRED"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"event.recent",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("enrichment candidate exposes only validated aggregate counts and rejects stale results",async()=>{
 let identity="a".repeat(64),mode="ok";
 const types=["dns_tracking","private_ip_ranges","custom_geo"];
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id,_expected,_binding,input)=>{
  assert.equal(id,"data.enrichment");if(mode==="lost")identity="b".repeat(64);
  const selected=input&&mode!=="wrong-type"?[input.type]:types;
  return {status:"OK",data:{items:selected.map(type=>({type,configuration_rows:mode==="bad"?101:1,detail:"discard"})),completeness:"unverified"}};
 }},"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("data.enrichment"),{status:"OK",data:{items:types.map(type=>({type,configuration_rows:1})),completeness:"unverified"}});
 const input={type:"private_ip_ranges"};
 assert.deepEqual(await p.inspectInventoryCandidate("data.enrichment",input),{status:"OK",data:{items:[{type:input.type,configuration_rows:1}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("data.enrichment",{...input,cust_id:"other"}),{status:"INVALID_INPUT"});
 mode="wrong-type";assert.deepEqual(await p.inspectInventoryCandidate("data.enrichment",input),{status:"UPSTREAM_ERROR"});
 mode="bad";assert.deepEqual(await p.inspectInventoryCandidate("data.enrichment"),{status:"UPSTREAM_ERROR"});
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("data.enrichment"),{status:"AUTH_REQUIRED"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"data.enrichment",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("structured event search snapshots inputs and verifies returned page and filter",async()=>{
 let identity="a".repeat(64),mode="ok",calls=0;
 const end=Date.now()-1000,start=end-10000,params={start,end,limit:2,offset:1,min_score:70};
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),identityBinding:async(expected,binding)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(binding===null||binding===identity),...(binding===null?{binding:identity}:{})}),inspectInventory:async(id,_expected,_binding,input)=>{
   calls++;assert.equal(id,"event.search");assert.ok(Object.isFrozen(input));assert.deepEqual(input,params);
   if(mode==="lost")identity="b".repeat(64);
   return {status:"OK",data:{items:[{timestamp:start,score:mode==="below"?69:75,hidden:"discard"}],window_start:start,window_end:end,limit:2,offset:mode==="wrongpage"?2:1,pagination:"unstable_snapshot",completeness:"unverified"}};
 }},"fixture");
 for(const x of [null,{...params,offset:-1},{...params,query:{}},{...params,limit:100}])assert.deepEqual(await p.inspectInventoryCandidate("event.search",x),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 assert.deepEqual(await p.inspectInventoryCandidate("event.search",params),{status:"OK",data:{items:[{timestamp:start,score:75}],window_start:start,window_end:end,offset:1,limit:2,pagination:"unstable_snapshot",completeness:"unverified"}});
 for(const m of ["below","wrongpage"]){mode=m;assert.deepEqual(await p.inspectInventoryCandidate("event.search",params),{status:"UPSTREAM_ERROR"});}
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("event.search",params),{status:"AUTH_REQUIRED"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"event.search",parameters:params})).status,"INVALID_INPUT");
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"event.search",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("native phishing license summary rejects malformed counts and strips metadata",async()=>{
 const fingerprint="a".repeat(64);
 let total=8;
 const p=bindNativeIdentity({
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   inspectInventory:async(id)=>{
     assert.equal(id,"license.phishing_usage");
     return {status:"OK",data:{total_usage:total,enabled_tenant_count:2,tenants:["discard"]}};
   }
 },"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("license.phishing_usage"),{status:"OK",data:{total_usage:8,enabled_tenant_count:2}});
 total=-1;
 assert.deepEqual(await p.inspectInventoryCandidate("license.phishing_usage"),{status:"UPSTREAM_ERROR"});
 assert.equal((await createReadGateway(p).invoke("execute_operation",{operation_id:"license.phishing_usage",parameters:{}})).status,"UNVERIFIED_OPERATION");
});

test("bound receiver list validates native metadata and suppresses stale results",async()=>{
 const fingerprint="a".repeat(64);
 let active=true,mode="ok";
 const row={id:"receiver-1",name:"Receiver",type:"fixture",connection_status:"connected"};
 const p=bindNativeIdentity({
   status:async()=>({authenticated:active}),
   identityBinding:async(_expected,current)=>({authenticated:active,current_user_read:active,identity_match:active,...(current===null?{binding:fingerprint}:{})}),
   inspectInventory:async(id,_expected,_binding,parameters)=>{
     if(id==="alert.view_filter.list")return {status:"OK",data:{items:[{_id:"filter-1",name:"Filter",context:mode==="other"?0:"alerts",config:{discard:true}}],completeness:"unverified"}};
     if(id==="system.notification.settings")return {status:"OK",data:{use_recipient:false,license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:mode==="other"?0:false,recipients:["discard"]}};
     if(id==="system.dhcp_lease_period")return {status:"OK",data:{val_num:mode==="other"?"73":73,val_str:"discard"}};
     if(id==="storage.external.list")return {status:"OK",data:{items:[{name:"Storage",type:"s3",mode:"cs",disk_used_in_percent:mode==="other"?101:12,params:{secret:"discard"}}],completeness:"unverified"}};
     if(id==="ingestion.port.list")return {status:"OK",data:{items:[{ingestion_port:mode==="other"?123:6514,parser_port:6801,tls:true,udp:false,addresses:["discard"]}],completeness:"unverified"}};
     if(id==="alert.watcher.detail"){
       assert.deepEqual(parameters,{id:"watcher-1"});
       return {status:"OK",data:{id:"watcher-1",name:"Watcher",active:false,conf:"discard"}};
     }
     if(id==="alert.watcher.list")return {status:"OK",data:{items:[{id:"watcher-1",name:"Watcher",active:mode==="other"?0:false,recipients:["discard"]}],completeness:"unverified"}};
     if(id==="query.saved.detail"){
       assert.deepEqual(parameters,{id:"query-1"});
       return {status:"OK",data:{id:mode==="other"?"other":"query-1",name:"Saved query",conditions:"discard"}};
     }
     if(id==="query.saved.list")return {status:"OK",data:{items:[{id:"query-1",name:"Saved query",conditions:"discard"}],completeness:"unverified"}};
     if(id==="receiver.detail"){
       assert.deepEqual(parameters,{id:row.id});
       return mode==="missing"?{status:"NOT_OBSERVED"}:{status:"OK",data:{...row,id:mode==="other"?"other":row.id,receiver_conf:"discard"}};
     }
     assert.equal(id,"receiver.list");
     if(mode==="lost")active=false;
     return {status:"OK",data:{items:mode==="duplicate"?[row,row]:[{...row,receiver_conf:"discard"}],completeness:"unverified"}};
   }
 },"fixture");
 assert.deepEqual(await p.inspectInventoryCandidate("receiver.list"),{status:"OK",data:{items:[row],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("query.saved.list"),{status:"OK",data:{items:[{id:"query-1",name:"Saved query"}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.watcher.list"),{status:"OK",data:{items:[{id:"watcher-1",name:"Watcher",active:false}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("query.saved.detail",{id:"query-1"}),{status:"OK",data:{id:"query-1",name:"Saved query"}});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.watcher.detail",{id:"watcher-1"}),{status:"OK",data:{id:"watcher-1",name:"Watcher",active:false}});
 assert.deepEqual(await p.inspectInventoryCandidate("ingestion.port.list"),{status:"OK",data:{items:[{ingestion_port:6514,parser_port:6801,tls:true,udp:false}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("storage.external.list"),{status:"OK",data:{items:[{name:"Storage",type:"s3",mode:"cs",disk_used_in_percent:12}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("system.dhcp_lease_period"),{status:"OK",data:{val_num:73}});
 assert.deepEqual(await p.inspectInventoryCandidate("system.notification.settings"),{status:"OK",data:{use_recipient:false,license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false}});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.view_filter.list"),{status:"OK",data:{items:[{_id:"filter-1",name:"Filter",context:"alerts"}],completeness:"unverified"}});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.view_filter.readback",{id:"filter-1"}),{status:"OK",data:{_id:"filter-1",name:"Filter",context:"alerts"}});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.view_filter.readback",{id:"unknown"}),{status:"NOT_OBSERVED"});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.view_filter.readback",{id:"filter-1",ownerId:"other"}),{status:"INVALID_INPUT"});
 const input={id:row.id};
 assert.deepEqual(await p.inspectInventoryCandidate("receiver.detail",input),{status:"OK",data:row});
 mode="missing";assert.deepEqual(await p.inspectInventoryCandidate("receiver.detail",input),{status:"NOT_OBSERVED"});
 mode="other";assert.deepEqual(await p.inspectInventoryCandidate("receiver.detail",input),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.watcher.list"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("query.saved.detail",{id:"query-1"}),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("receiver.detail",{...input,cust_id:"other"}),{status:"INVALID_INPUT"});
 assert.deepEqual(await p.inspectInventoryCandidate("ingestion.port.list"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("storage.external.list"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("system.dhcp_lease_period"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("system.notification.settings"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await p.inspectInventoryCandidate("alert.view_filter.list"),{status:"UPSTREAM_ERROR"});
 mode="duplicate";assert.deepEqual(await p.inspectInventoryCandidate("receiver.list"),{status:"UPSTREAM_ERROR"});
 mode="lost";assert.deepEqual(await p.inspectInventoryCandidate("receiver.list"),{status:"AUTH_REQUIRED"});
});

test("private DHCP update snapshots input and rejects uncertain outcomes",async()=>{
 const fingerprint="a".repeat(64);
 let calls=0,active=true,mode="ok";
 const native={
   status:async()=>({authenticated:active}),
   identityBinding:async(_expected,current)=>({authenticated:active,current_user_read:active,identity_match:active,...(current===null?{binding:fingerprint}:{})}),
   updateDhcpLease:async(account,binding,input)=>{
     calls++;
     assert.equal(account,"fixture");assert.equal(binding,fingerprint);
     assert.deepEqual(input,{expected:73,value:74});assert.ok(Object.isFrozen(input));
     if(mode==="lost")active=false;
     return {status:"OK",data:{val_num:mode==="wrong"?75:74,raw:"discard"}};
   }
 };
 assert.equal(bindNativeIdentity({...native,updateDhcpLease:undefined},"fixture").updateDhcpLeaseCandidate,undefined);
 const p=bindNativeIdentity(native,"fixture");
 const input={expected:73,value:74};
 assert.deepEqual(await p.updateDhcpLeaseCandidate({...input,cust_id:"other"}),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 const pending=p.updateDhcpLeaseCandidate(input);input.value=90;
 assert.deepEqual(await pending,{status:"OK",data:{val_num:74}});
 mode="wrong";assert.deepEqual(await p.updateDhcpLeaseCandidate({expected:73,value:74}),{status:"OUTCOME_UNKNOWN"});
 mode="lost";assert.deepEqual(await p.updateDhcpLeaseCandidate({expected:73,value:74}),{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await p.updateDhcpLeaseCandidate({expected:73,value:74}),{status:"AUTH_REQUIRED"});
 assert.equal(calls,3);
});

test("private saved-query rename validates the exact readback under the bound identity",async()=>{
 const fingerprint="a".repeat(64);
 let mode="ok",calls=0;
 const native={
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   renameSavedQuery:async(account,binding,input)=>{
     calls++;assert.equal(account,"fixture");assert.equal(binding,fingerprint);
     assert.deepEqual(input,{id:"q1",expected:"Before",name:"After"});assert.ok(Object.isFrozen(input));
     return {status:"OK",data:{id:mode==="wrong"?"q2":"q1",name:"After",raw:"discard"}};
   }
 };
 assert.equal(bindNativeIdentity({...native,renameSavedQuery:undefined},"fixture").renameSavedQueryCandidate,undefined);
 const proof=bindNativeIdentity(native,"fixture"),input={id:"q1",expected:" Before ",name:" After "};
 assert.deepEqual(await proof.renameSavedQueryCandidate({...input,cust_id:"other"}),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 const pending=proof.renameSavedQueryCandidate(input);input.id="q2";
 assert.deepEqual(await pending,{status:"OK",data:{id:"q1",name:"After"}});
 mode="wrong";
 assert.deepEqual(await proof.renameSavedQueryCandidate({...input,id:"q1"}),{status:"OUTCOME_UNKNOWN"});
});

test("private saved-query create returns only a verified ID and name",async()=>{
 const fingerprint="a".repeat(64);
 let calls=0,mode="ok";
 const native={
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   createSavedQuery:async(account,binding,input)=>{
     calls++;assert.equal(account,"fixture");assert.equal(binding,fingerprint);
     assert.deepEqual(input,{name:"Fixture query",event_type:"fixture_event"});assert.ok(Object.isFrozen(input));
     return {status:"OK",data:{id:mode==="wrong"?"../q1":"q1",name:input.name,conditions:"discard"}};
   }
 };
 assert.equal(bindNativeIdentity({...native,createSavedQuery:undefined},"fixture").createSavedQueryCandidate,undefined);
 const proof=bindNativeIdentity(native,"fixture"),input={name:" Fixture query ",event_type:"fixture_event"};
 assert.deepEqual(await proof.createSavedQueryCandidate({...input,cust_id:"other"}),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 const pending=proof.createSavedQueryCandidate(input);input.event_type="changed";
 assert.deepEqual(await pending,{status:"OK",data:{id:"q1",name:"Fixture query"}});
 mode="wrong";
 assert.deepEqual(await proof.createSavedQueryCandidate({...input,event_type:"fixture_event"}),{status:"OUTCOME_UNKNOWN"});
 assert.equal(calls,2);
});

test("private native writes cannot overlap preconditions on one binding",async()=>{
 const fingerprint="a".repeat(64),input={name:"Fixture query",event_type:"fixture_event"};
 let finish,notifyDispatched,calls=0,saved=false;
 const dispatched=new Promise(resolve=>{notifyDispatched=resolve;});
 const proof=bindNativeIdentity({
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   createSavedQuery:async()=>{
     calls++;
     if(saved)return {status:"CONFLICT"};
     notifyDispatched();
     await new Promise(resolve=>{finish=resolve;});
     saved=true;
     return {status:"OK",data:{id:"q1",name:input.name}};
   }
 },"fixture");
 const first=proof.createSavedQueryCandidate(input);
 await dispatched;
 assert.deepEqual(await proof.createSavedQueryCandidate(input),{status:"WRITE_IN_PROGRESS"});
 assert.equal(calls,1);
 finish();assert.deepEqual(await first,{status:"OK",data:{id:"q1",name:input.name}});
 assert.deepEqual(await proof.createSavedQueryCandidate(input),{status:"CONFLICT"});
 assert.equal(calls,2);
});

test("private dashboard create validates the exact projected readback",async()=>{
 const fingerprint="a".repeat(64),id="b".repeat(32);
 let calls=0;
 const proof=bindNativeIdentity({
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   inspectInventory:async(op,_account,_binding,input)=>{
     assert.equal(op,"dashboard.custom.detail");assert.deepEqual(input,{id});
     return {status:"OK",data:{id,name:"Fixture dashboard",chart_count:1,layout:"v2",raw:"discard"}};
   },
   createDashboard:async(account,binding,input)=>{
     calls++;assert.equal(account,"fixture");assert.equal(binding,fingerprint);
     assert.deepEqual(input,{name:"Fixture dashboard"});assert.ok(Object.isFrozen(input));
     return {status:"OK",data:{id:calls===1?id:"elsewhere",name:input.name,acls:["discard"]}};
   }
 },"fixture");
 assert.deepEqual(await proof.createDashboardCandidate({name:"Fixture dashboard",acls:[]}),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 assert.deepEqual(await proof.createDashboardCandidate({name:" Fixture dashboard "}),{status:"OK",data:{id,name:"Fixture dashboard"}});
 assert.deepEqual(await proof.createDashboardCandidate({name:"Fixture dashboard"}),{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await proof.inspectInventoryCandidate("dashboard.custom.detail",{id}),{status:"OK",data:{id,name:"Fixture dashboard",chart_count:1,layout:"v2"}});
});

test("private dashboard chart move snapshots the requested placement and checks readback",async()=>{
 const fingerprint="a".repeat(64);
 const expected={col_start:0,col_end:2,row_start:0,row_end:2};
 const placement={...expected,col_start:2,col_end:4};
 let calls=0;
 const native={
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   moveDashboardChart:async(account,binding,input)=>{
     calls++;assert.equal(account,"fixture");assert.equal(binding,fingerprint);
     assert.deepEqual(input,{id:"d1",chart_id:"c1",expected,placement});
     assert.ok(Object.isFrozen(input.placement));
     return {status:"OK",data:{id:"d1",chart_id:"c1",placement:calls===1?input.placement:expected,acls:["discard"]}};
   }
 };
 assert.equal(bindNativeIdentity({...native,moveDashboardChart:undefined},"fixture").moveDashboardChartCandidate,undefined);
 const p=bindNativeIdentity(native,"fixture"),input={id:"d1",chart_id:"c1",expected,placement:{...placement}};
 assert.deepEqual(await p.moveDashboardChartCandidate({...input,placement:{...placement,col_end:2}}),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 const pending=p.moveDashboardChartCandidate(input);input.placement.col_end=9;
 assert.deepEqual(await pending,{status:"OK",data:{id:"d1",chart_id:"c1",placement}});
 assert.deepEqual(await p.moveDashboardChartCandidate({...input,placement}),{status:"OUTCOME_UNKNOWN"});
});

test("private text chart creation validates input and emits only verified metadata",async()=>{
 const fingerprint="a".repeat(64),id="b".repeat(32);
 let calls=0;
 const native={
   status:async()=>({authenticated:true}),
   identityBinding:async(_expected,current)=>({authenticated:true,current_user_read:true,identity_match:true,...(current===null?{binding:fingerprint}:{})}),
   createTextChart:async(account,binding,input)=>{
     calls++;assert.equal(account,"fixture");assert.equal(binding,fingerprint);
     assert.deepEqual(input,{title:"Fixture text",text:"Line one\nLine two"});assert.ok(Object.isFrozen(input));
     return {status:"OK",data:{id,title:calls===1?input.title:"other",text:"discard"}};
   }
 };
 assert.equal(bindNativeIdentity({...native,createTextChart:undefined},"fixture").createTextChartCandidate,undefined);
 const p=bindNativeIdentity(native,"fixture"),input={title:"Fixture text",text:"Line one\nLine two"};
 assert.deepEqual(await p.createTextChartCandidate({...input,text:"<b>markup</b>"}),{status:"INVALID_INPUT"});
 assert.equal(calls,0);
 assert.deepEqual(await p.createTextChartCandidate(input),{status:"OK",data:{id,title:input.title}});
 assert.deepEqual(await p.createTextChartCandidate(input),{status:"OUTCOME_UNKNOWN"});
});

test("selected case relation is exact and does not widen the bound proof",async()=>{
 const binding="a".repeat(64),tenant="tenant-a",ref={id:"alert-1",index:"aella-ser-fixture"};
 let mode="normal",calls=0;
 const p=bindNativeIdentity({status:async()=>({authenticated:true}),
  identityBinding:async(expected,pin)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(pin===null||pin===binding),...(pin===null?{binding}:{})}),
  inspectInventory:async(op,account,pin,args)=>{
   calls++;assert.equal(op,"case.detail");assert.equal(account,"fixture");assert.equal(pin,binding);
   assert.equal(args.selected_tenant_id,tenant);assert.equal(args.id,"case-1");
   const related=mode==="wrong"?{...ref,id:"other"}:ref;
   return {status:"OK",data:{id:"case-1",cust_id:mode==="foreign"?"tenant-b":tenant,status:"New",severity:"Low",
      alert_count:mode==="empty"?0:1,selected_tenant_id:tenant,organization_evidence:"not_returned",execution_authority:"unverified",
      ...(args.alert&&mode!=="missing"?{related_alert:related}:{})}};
  }},"fixture");
 const input={selected_tenant_id:tenant,id:"case-1",alert:ref};
 const run=()=>p.inspectInventoryCandidate("case.detail",input);
 const good=await run();assert.equal(good.status,"OK");assert.deepEqual(good.data.related_alert,ref);
 for(const m of ["wrong","foreign","empty","missing"]){mode=m;assert.deepEqual(await run(),{status:"UPSTREAM_ERROR"});}
 mode="normal";
 assert.equal((await p.inspectInventoryCandidate("case.detail",{...input,alert:{...ref,index:"../other"}})).status,"INVALID_INPUT");
 assert.equal((await p.inspectInventoryCandidate("case.detail",{...input,selected_tenant_id:"all-tenants"})).status,"INVALID_INPUT");
 assert.equal(calls,5);
 const summary=await p.inspectInventoryCandidate("case.detail",{selected_tenant_id:tenant,id:"case-1"});
 assert.equal(summary.status,"OK");assert.equal(Object.hasOwn(summary.data,"related_alert"),false);
});
test("bound selected case alerts preserves pinned pages and rejects forged coverage",async()=>{
 const binding="a".repeat(64),tenant="tenant-a",revision="b".repeat(64);
 let mode="normal",calls=0;
 const proof={status:async()=>({authenticated:true}),
  identityBinding:async(expected,pin)=>({authenticated:true,current_user_read:true,identity_match:expected==="fixture"&&(pin===null||pin===binding),...(pin===null?{binding}:{})}),
  inspectInventory:async(op,account,pin,args)=>{
   calls++;assert.equal(op,"case.detail");assert.equal(account,"fixture");assert.equal(pin,binding);
   assert.deepEqual(args,{id:"case-1",selected_tenant_id:tenant,include_alerts:true,offset:20,expected_revision:revision});
   if(mode==="drift")return {status:"REVISION_CHANGED"};
   return {status:"OK",data:{id:"case-1",cust_id:tenant,status:"New",severity:"High",alert_count:21,
     selected_tenant_id:tenant,organization_evidence:"matched",execution_authority:"unverified",
     associated_alerts:[{id:"a20",index:"aella-ser-fixture",timestamp:1000,selected_tenant_id:tenant,tenantid:mode==="foreign"?"other":tenant,execution_authority:"unverified"}],
     observed_association_count:21,association_coverage:mode==="coverage"?"count_matched":"partial",
     offset:20,relation_revision:mode==="wrong-revision"?binding:revision,next_offset:null,snapshot:"non_atomic",completeness:"unverified"}};
  }};
 const p=bindNativeIdentity(proof,"fixture");
 const input={id:"case-1",selected_tenant_id:tenant,include_alerts:true,offset:20,expected_revision:revision};
 assert.equal((await p.inspectInventoryCandidate("case.detail",input)).status,"OK");
 for(const m of ["foreign","coverage","wrong-revision"]){mode=m;assert.deepEqual(await p.inspectInventoryCandidate("case.detail",input),{status:"UPSTREAM_ERROR"});}
 mode="drift";assert.deepEqual(await p.inspectInventoryCandidate("case.detail",input),{status:"REVISION_CHANGED"});
 const before=calls;
 assert.deepEqual(await p.inspectInventoryCandidate("case.detail",{...input,offset:0}),{status:"INVALID_INPUT"});
 assert.deepEqual(await p.inspectInventoryCandidate("case.detail",{...input,include_alerts:false}),{status:"INVALID_INPUT"});
 assert.equal(calls,before);
});

test("selected SOC bound proof preserves exact composite SER identity and explicitly requested source",async()=>{
 const fingerprint="a".repeat(64),tenant="tenant-a",revision="b".repeat(64),index="aella-ser-fixture";
 const ref={id:"12345678-1234-1234-1234-123456789abc1700000000000-"+btoa(index),index};
 const source={tenantid:tenant,timestamp:1000,score:90,message:"fixture"};
 const base={...ref,selected_tenant_id:tenant,tenantid:tenant,timestamp:1000,score:90,execution_authority:"unverified"};
 let mode="normal",calls=0;
 const proof=bindNativeIdentity({status:async()=>({authenticated:true}),
   identityBinding:async(_account,pin)=>({authenticated:true,current_user_read:true,identity_match:true,...(pin===null?{binding:fingerprint}:{})}),
   inspectInventory:async(op,_account,_pin,args)=>{
     calls++;
     const row={...base,...(args.include_source||mode==="unsolicited"?{source:{...source,...(mode==="foreign"?{tenantid:"other"}:{})},source_fidelity:"native_json"}:{})};
     if(op==="alert.detail")return {status:"OK",data:row};
     if(op==="event.search")return {status:"OK",data:{items:[{timestamp:1000,tenantid:tenant,alert:ref}],window_start:args.start,window_end:args.end,offset:args.offset,limit:args.limit,pagination:"unstable_snapshot",completeness:"unverified",selected_tenant_id:tenant,execution_authority:"unverified"}};
     assert.equal(op,"case.detail");
     return {status:"OK",data:{id:"case-1",cust_id:tenant,status:"New",severity:"High",alert_count:1,selected_tenant_id:tenant,organization_evidence:"matched",execution_authority:"unverified",...(args.include_alerts?{associated_alerts:[row],observed_association_count:1,association_coverage:"count_matched",offset:0,relation_revision:revision,next_offset:null,snapshot:"non_atomic",completeness:"unverified"}:{related_alert:ref})}};
   }},"fixture");
 const selected={...ref,selected_tenant_id:tenant};
 assert.deepEqual(await proof.inspectInventoryCandidate("alert.detail",{...selected,include_source:true}),{status:"OK",data:{...base,source,source_fidelity:"native_json"}});
 assert.deepEqual(await proof.inspectInventoryCandidate("alert.detail",selected),{status:"OK",data:base});
 mode="unsolicited";assert.equal((await proof.inspectInventoryCandidate("alert.detail",selected)).status,"UPSTREAM_ERROR");
 mode="foreign";assert.equal((await proof.inspectInventoryCandidate("alert.detail",{...selected,include_source:true})).status,"UPSTREAM_ERROR");
 mode="normal";
 const before=calls;
 for(const args of [{...selected,index:"aella-ser-other"},{...selected,include_source:false},{...ref,include_source:true}])
   assert.equal((await proof.inspectInventoryCandidate("alert.detail",args)).status,"INVALID_INPUT");
 assert.equal(calls,before);
 assert.equal((await proof.inspectInventoryCandidate("case.detail",{id:"case-1",selected_tenant_id:tenant,alert:ref})).status,"OK");
 const page={id:"case-1",selected_tenant_id:tenant,include_alerts:true,include_source:true,offset:0,expected_revision:revision};
 assert.equal((await proof.inspectInventoryCandidate("case.detail",page)).status,"OK");
 mode="foreign";assert.equal((await proof.inspectInventoryCandidate("case.detail",page)).status,"UPSTREAM_ERROR");
 mode="normal";
 assert.equal((await proof.inspectInventoryCandidate("case.detail",{...page,include_source:false})).status,"INVALID_INPUT");
 assert.equal((await proof.inspectInventoryCandidate("event.search",{selected_tenant_id:tenant,start:0,end:2000,limit:10,offset:0})).status,"OK");
});

test("AIO bound roster projects only ordinary tenants",async()=>{
 let items=aioRoster.data;
 const b=bindNativeIdentity({
  status:async()=>({authenticated:true}),
  identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:"a".repeat(64)}),
  inspectTenants:async()=>({status:"OK",data:{items,completeness:"unverified"}})
 },"fixture");
 assert.deepEqual(await b.inspectTenantCandidate(),{status:"OK",data:{items:items.slice(1),completeness:"unverified"}});
 for(items of invalidRosters)assert.deepEqual(await b.inspectTenantCandidate(),{status:"UPSTREAM_ERROR"});
 for(const selected_tenant_id of ["","root","all","all-tenants","root_tenant"])
  assert.deepEqual(await b.inspectTenantCandidate({selected_tenant_id}),{status:"INVALID_INPUT"});
});
