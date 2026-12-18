import {test} from "node:test";
import assert from "node:assert/strict";
import {inspectPostInstall} from "./post_install_audit.mjs";

test("post-install observations distinguish scoped configuration from untested effects",async()=>{
 const proof={status:async()=>({authenticated:true}),inspectSystemCandidate:async id=>{
   assert.equal(id,"system.version");
   return {status:"OK",data:{software_version:"7.0.0"}};
 },inspectInventoryCandidate:async id=>{
   if(id==="system.cluster_health")return {status:"OK",data:{connected:2,disconnected:1,completeness:"unverified"}};
   if(id==="license.overview")return {status:"FORBIDDEN",data:{private:"discard"}};
   if(id==="system.notification.settings")return {status:"OK",data:{use_recipient:true,license_expired:false,dp_disk_space_usage:true,
     license_expiring:true,exceeds_license_limit:false,private:"discard"}};
   if(id==="event.recent")return {status:"OK",data:{items:[{private:"discard"}],completeness:"unverified",window_start:1,window_end:2}};
   return {status:"OK",data:{items:[{private:"discard"}],completeness:"unverified"}};
 }};
 const result=await inspectPostInstall(proof);
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.observations.cluster,{status:"OBSERVED",connected:2,disconnected:1,completeness:"unverified"});
 assert.deepEqual(result.data.observations.license,{status:"FORBIDDEN"});
 assert.deepEqual(result.data.observations.notifications,{status:"OBSERVED",system_recipients_enabled:true,
   triggers:{license_expired:false,dp_disk_space_usage:true,license_expiring:true,exceeds_license_limit:false}});
 assert.deepEqual(result.data.observations.custom_dashboards,{status:"OBSERVED",observed:1,completeness:"unverified"});
 for(const key of ["traffic_applications","traffic_groups"])
   assert.deepEqual(result.data.observations[key],{status:"OBSERVED",observed:1,completeness:"unverified"});
 assert.deepEqual(result.data.observations.recent_ingestion,{status:"OBSERVED",observed:1,completeness:"unverified",window_start:1,window_end:2});
 assert.deepEqual(result.data.verification,{configuration_readback:"PARTIAL",ingestion:"NOT_RUN",detection:"NOT_RUN",notification_delivery:"NOT_RUN"});
 assert.ok(!JSON.stringify(result).includes("private"));
});

test("post-install audit discards partial evidence after native authentication loss",async()=>{
 let active=true,calls=0;
 const proof={status:async()=>({authenticated:active}),inspectSystemCandidate:async()=>({status:"NOT_OBSERVED"}),
   inspectInventoryCandidate:async()=>{calls++;active=false;return {status:"AUTH_REQUIRED"};}};
 assert.deepEqual(await inspectPostInstall(proof),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
 assert.deepEqual(await inspectPostInstall(proof),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
});

test("post-install audit records explicit parsing and current ATH observations without claiming detection or delivery",async()=>{
 const syslog={source:"designated-source",parser:"designated-parser",event_type:"expected-event",start:100,end:200};
 const ath={id:"designated-ath",kind:"manual",since:180};
 let sample="normalized_match",runStarted=200,active=true;
 const proof={
  status:async()=>({authenticated:active}),
  inspectSystemCandidate:async()=>({status:"FORBIDDEN"}),
  inspectInventoryCandidate:async(id,parameters)=>{
   if(id==="event.recent")return {status:"OK",data:{items:[],completeness:"unverified",window_start:1,window_end:2}};
   if(id==="parser.list")throw Error("private upstream content");
   if(id==="ingestion.syslog.verify"){
    assert.deepEqual(parameters,syslog);
    return {status:"OK",data:{window_start:100,window_end:200,reported_total:sample==="not_observed"?0:1,
      sample,completeness:"unverified",raw_line:"private"}};
   }
   if(id==="ath.run.history"){
    assert.deepEqual(parameters,{id:ath.id,kind:ath.kind});
    if(runStarted===0)active=false;
    return {status:"OK",data:{id:ath.id,start_ts:runStarted,end_ts:201,stages:{condition:"success"}}};
   }
   return {status:"FORBIDDEN"};
  }
 };
 const result=await inspectPostInstall(proof,{syslog,ath});
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.observations.parsing,{status:"NORMALIZED_SAMPLE_OBSERVED",window_start:100,window_end:200,
   reported_total:1,completeness:"unverified"});
 assert.deepEqual(result.data.observations.ath_run,{status:"HISTORY_OBSERVED",start_ts:200,end_ts:201,stages:{condition:"success"}});
 assert.deepEqual(result.data.observations.parsers,{status:"UPSTREAM_ERROR"});
 assert.deepEqual(result.data.verification,{configuration_readback:"NOT_OBSERVED",ingestion:"NORMALIZED_SAMPLE_OBSERVED",
   detection:"NOT_RUN",notification_delivery:"NOT_RUN"});
 assert.doesNotMatch(JSON.stringify(result),/designated|private|raw_line/);
 [sample,runStarted]=["parser_error",160];
 const error=await inspectPostInstall(proof,{syslog,ath});
 assert.equal(error.data.verification.ingestion,"PARSER_ERROR_OBSERVED");
 assert.deepEqual(error.data.observations.ath_run,{status:"NOT_OBSERVED"});
 sample="not_observed";
 assert.equal((await inspectPostInstall(proof,{syslog})).data.verification.ingestion,"NOT_OBSERVED");
 runStarted=0;
 assert.deepEqual(await inspectPostInstall(proof,{ath}),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await inspectPostInstall(proof,{ath:{...ath,cust_id:"foreign"}}),{status:"INVALID_INPUT"});
 assert.deepEqual(await inspectPostInstall(proof,{syslog:null}),{status:"INVALID_INPUT"});
});

test("post-install detection checks observe only the exact scoped alert within its requested window",async()=>{
 const alert={id:"fixture-alert",index:"aella-ser-2026.12.01",start:100,end:200};
 let state="OK",sample=150,returnedId=alert.id,active=true,checked=0;
 const proof={
   status:async()=>({authenticated:active}),
   inspectSystemCandidate:async()=>({status:"FORBIDDEN"}),
   inspectInventoryCandidate:async(id,args)=>{
     if(id!=="alert.detail")return {status:"FORBIDDEN"};
     assert.deepEqual(args,{id:alert.id,index:alert.index});
     checked++;
     if(state==="AUTH_REQUIRED")active=false;
     return {status:state,data:{id:returnedId,index:alert.index,timestamp:sample,tenantid:"discard",score:100}};
   }
 };
 for(const invalid of [{...alert,cust_id:"foreign"},{...alert,index:"unapproved"},{...alert,end:alert.start}]){
   assert.deepEqual(await inspectPostInstall(proof,{alert:invalid}),{status:"INVALID_INPUT"});
 }
 assert.equal(checked,0);
 assert.deepEqual(await inspectPostInstall(proof,{inventory:false}),{status:"INVALID_INPUT"});
 const observed=await inspectPostInstall(proof,{inventory:false,alert});
 assert.equal(observed.data.verification.detection,"ALERT_OBSERVED");
 assert.equal(observed.data.verification.configuration_readback,"NOT_RUN");
 assert.deepEqual(Object.keys(observed.data.observations),["version","detection"]);
 assert.deepEqual(observed.data.observations.detection,{status:"ALERT_OBSERVED",window_start:100,window_end:200,timestamp:150});
 assert.doesNotMatch(JSON.stringify(observed),/fixture-alert|tenantid|discard|score/);
 sample=201;
 assert.equal((await inspectPostInstall(proof,{alert})).data.verification.detection,"NOT_OBSERVED");
 returnedId="different-alert";
 assert.equal((await inspectPostInstall(proof,{alert})).data.verification.detection,"UPSTREAM_ERROR");
 state="FORBIDDEN";
 assert.equal((await inspectPostInstall(proof,{alert})).data.verification.detection,"FORBIDDEN");
 state="AUTH_REQUIRED";
 assert.deepEqual(await inspectPostInstall(proof,{alert}),{status:"AUTH_REQUIRED"});
});

test("IDS audit discloses saved networks only while the expected sensor assignment holds",async()=>{
 const sensor_ids={sensor_id:"sensor-1",profile_id:"profile-1"};
 const networks={home:{mode:"specific",cidrs:["192.0.2.0/24"]},external:{mode:"any",cidrs:[]}};
 let checks=[],mode;
 const proof={status:async()=>({authenticated:true}),inspectSystemCandidate:async()=>({status:"NOT_OBSERVED"}),
   inspectInventoryCandidate:async(operation,input)=>{
     checks.push(operation);
     if(operation==="sensor.profile.assigned"){
       assert.deepEqual(input,{id:sensor_ids.sensor_id});
       const changed=mode==="stale"||mode==="reassigned"&&checks.length===3;
       return {status:"OK",data:{engid:sensor_ids.sensor_id,profile_id:changed?"different":sensor_ids.profile_id}};
     }
     assert.equal(operation,"sensor.ids.networks.read");
     assert.deepEqual(input,{id:sensor_ids.profile_id});
     return mode==="denied"?{status:"FORBIDDEN"}:{status:"OK",data:{id:sensor_ids.profile_id,networks,propagation:"NOT_VERIFIED"}};
   }};
 const audit=()=>inspectPostInstall(proof,{inventory:false,sensor_ids});
 const saved=await audit();
 assert.deepEqual(saved.data.observations.sensor_ids,{status:"SAVED_AND_ASSIGNED",...sensor_ids,networks,propagation:"NOT_VERIFIED"});
 assert.equal(saved.data.verification.configuration_readback,"PARTIAL");
 for(const [scenario,status,count] of [["stale","ASSIGNMENT_MISMATCH",1],["denied","FORBIDDEN",2],["reassigned","ASSIGNMENT_MISMATCH",3]]){
   mode=scenario;
   checks=[];
   assert.deepEqual((await audit()).data.observations.sensor_ids,{status});
   assert.equal(checks.length,count);
 }
 assert.deepEqual(await inspectPostInstall(proof,{sensor_ids:{...sensor_ids,cust_id:"foreign"}}),{status:"INVALID_INPUT"});
});
