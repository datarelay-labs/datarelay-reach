import {aioRoster,invalidRosters} from "./tenant_roster.fixture.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createNativeLifecycle} from "../cert-verify/native_lifecycle.mjs";
import {operation,createReadProof,buildDigest,approvedBuilds,browserRead as evaluateRead} from "./read_catalog.mjs";

// Reuse the valid synthetic AIO vectors. Capture only inputs that actually
// reached build discovery, never invalid parameter cases or response data.
const buildVectors=new Map();
async function browserRead(input){
 const original=globalThis.fetch;
 const mode=input.nativePlan?"plan":input.nativeEffect?"execute":input.nativeCaseCommentPlan?.mode??"base";
 const key=[input.op.id,input.op.method,mode].join(" ");
 // The branches are tested on their own here. That none of them sends without a mark has a test of its own.
 input={unmarkedWrites:true,...input};
 if(buildVectors.has(key))return evaluateRead(input);
 try{
  globalThis.fetch=(url,options)=>{
   if(url==="/auth/build_hash")buildVectors.set(key,structuredClone(input));
   return original(url,options);
  };
  return await evaluateRead(input);
 }finally{globalThis.fetch=original;}
}
function evaluateFixture(fn,input){
 assert.equal(fn,evaluateRead);
 return browserRead(input);
}

// The same auth endpoints are used by standalone proof reads and by in-operation checks.
function assertFixtureRedirect(url,options){
 if(["/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser"].includes(url))
   assert.ok(["manual","error"].includes(options.redirect));
 else assert.equal(options.redirect,"error");
}
test("catalog is fixed to two read-only operations",()=>{
  assert.deepEqual(operation("auth.status"),{id:"auth.status",path:"/auth/is_authenticated",method:"GET",requiresAuth:false});
  assert.equal(operation("user.current").requiresAuth,true);
  for(const id of ["user.delete","candidate.user.preferences","__proto__","constructor","https://other.example","/auth/getcurrentuser"])
    assert.throws(()=>operation(id));
  for(const input of [{path:"/other"},{method:"POST"},{headers:{}},{body:{}},null,[]])
    assert.throws(()=>operation("user.current",input));
  assert.match(buildDigest,/^[a-f0-9]{64}$/);
});
test("wrong browser origin fails before browser evaluation",async()=>{
  const p={url:()=>"https://other.example/",evaluate:()=>{throw Error("must not evaluate")}};
  const proof=createReadProof(p,"https://dp.example");
  await assert.rejects(proof.status(),/Wrong browser origin/);
  await assert.rejects(proof.verifyLoggedOutDenial(),/Wrong browser origin/);
  assert.throws(()=>proof.compare("password","x"));
});

test("native tenant candidate projects the actual fixed list contract, never arbitrary scope",async()=>{
 const origin="https://fixture.invalid",path="/api/tenants?fields=cust_name,cust_id";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"tenant.list",path,method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let calls=0,mode="ok",active=true;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assert.equal(options.method,"GET");assert.equal(options.redirect,"error");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,path);calls++;
   if(mode==="denied")return response({},403);
   if(mode==="limit")return response({data:Array.from({length:101},(_,i)=>({cust_id:"t"+i,cust_name:"Fixture"}))});
   if(mode==="duplicate")return response({data:[{cust_id:"a",cust_name:"Fixture"},{cust_id:"a",cust_name:"Other"}]});
   if(mode==="malformed")return response({data:[{cust_id:"a",cust_name:7}]});
   if(mode==="lost")active=false;
   return response({data:[{cust_id:"tenant-a",cust_name:"Fixture",secret:"discard"}]});
 };
 try{
  active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
  active=true;assert.deepEqual(await browserRead(args),{status:"OK",data:{items:[{cust_id:"tenant-a",cust_name:"Fixture"}],completeness:"unverified"}});
  for(const [m,status] of [["denied","FORBIDDEN"],["limit","LIMIT_EXCEEDED"],["duplicate","UPSTREAM_ERROR"],["malformed","UPSTREAM_ERROR"],["lost","AUTH_REQUIRED"]]){
    mode=m;assert.deepEqual(await browserRead(args),{status});
  }
  const count=calls;
  await assert.rejects(browserRead({...args,op:{...args.op,path:"/api/tenants?cust_id=other"}}));
  assert.equal(calls,count);assert.throws(()=>operation("tenant.list"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("AIO roster",async t=>{
 const origin="https://fixture.invalid",path="/api/tenants?fields=cust_name,cust_id";
 const sha=v=>createHash("sha256").update(v).digest("hex");
 let identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"},body=aioRoster;
 const args=(id)=>({origin,op:{id:"tenant.list",path,method:"GET"},field:"trusted_binding",
  expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id??null,identity.cust_id??null])),
  parameters:{selected_tenant_id:id}});
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser"){
   return response({data:identity});
  }
  assert.equal(url,path);return response(body);
 };
 try{
  const id=aioRoster.data[4].cust_id;
  const list=()=>browserRead({...args(id),parameters:null});
  await t.test("list",async()=>assert.deepEqual(await list(),{status:"OK",data:{items:aioRoster.data.slice(1),completeness:"unverified"}}));
  await t.test("selection",async()=>assert.deepEqual(await browserRead(args(id)),{status:"OK",data:{selected_tenant_id:id,role:"root",source:"native_roster",authorization:"unverified"}}));
  await t.test("absent",async()=>assert.deepEqual(await browserRead(args("missing")),{status:"NOT_OBSERVED"}));
  await t.test("reserved",async()=>{
   for(const value of ["","root","all","all-tenants","root_tenant"])
    assert.deepEqual(await browserRead(args(value)),{status:"INVALID_INPUT"});
  });
  await t.test("malformed",async()=>{
   for(const data of invalidRosters){
    body={data};
    assert.deepEqual(await list(),{status:"UPSTREAM_ERROR"});
    assert.deepEqual(await browserRead(args(id)),{status:"UPSTREAM_ERROR"});
   }
  });
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("explicit tenant selection is roster evidence only across root, partner and tenant roles",async()=>{
 const origin="https://fixture.invalid",path="/api/tenants?fields=cust_name,cust_id";
 const sha=v=>createHash("sha256").update(v).digest("hex");
 let identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"},mode="ok",calls=0,reads=0;
 const args=(id)=>({origin,op:{id:"tenant.list",path,method:"GET"},field:"trusted_binding",
  expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id??null,identity.cust_id??null])),
  parameters:{selected_tenant_id:id}});
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser"){
   reads++;return response({data:mode==="drift"&&reads===2?{...identity,org_id:"other-org"}:identity});
  }
  assert.equal(url,path);calls++;
  if(mode==="denied")return response({},403);
  if(mode==="duplicate")return response({data:[{cust_id:"tenant-a",cust_name:"A"},{cust_id:"tenant-a",cust_name:"A2"}]});
  return response({data:[{cust_id:"tenant-a",cust_name:"A"},{cust_id:"tenant-b",cust_name:"B"}]});
 };
 const evidence=(role,id)=>({status:"OK",data:{selected_tenant_id:id,role,source:"native_roster",authorization:"unverified"}});
 try{
  for(const id of ["all-tenants","ALL","root","all_tenants","", "../other"])
   assert.deepEqual(await browserRead(args(id)),{status:"INVALID_INPUT"});
  assert.equal(calls,0);
  assert.deepEqual(await browserRead(args("tenant-a")),evidence("root","tenant-a"));
  assert.deepEqual(await browserRead(args("tenant-b")),evidence("root","tenant-b"));
  assert.deepEqual(await browserRead(args("missing")),{status:"NOT_OBSERVED"});
  identity={...identity,user_role:"partner"};
  assert.deepEqual(await browserRead(args("tenant-b")),evidence("partner","tenant-b"));
  mode="denied";assert.deepEqual(await browserRead(args("tenant-b")),{status:"FORBIDDEN"});
  mode="duplicate";assert.deepEqual(await browserRead(args("tenant-a")),{status:"UPSTREAM_ERROR"});
  mode="drift";reads=0;assert.deepEqual(await browserRead(args("tenant-a")),{status:"AUTH_REQUIRED"});
  mode="ok";identity={...identity,user_role:"tenant",cust_id:"tenant-a"};
  assert.deepEqual(await browserRead(args("tenant-a")),evidence("tenant","tenant-a"));
  const count=calls;assert.deepEqual(await browserRead(args("tenant-b")),{status:"FORBIDDEN"});
  assert.equal(calls,count);
  identity={...identity,user_role:"root",org_id:null,cust_id:null};
  assert.deepEqual(await browserRead(args("tenant-a")),{status:"FORBIDDEN"});assert.equal(calls,count);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("reviewed connector and parser inventory candidates expose only bounded display fields",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const paths={"connector.list":"/api/connectors","parser.list":"/api/cust_log/parsers"};
 const op=id=>({id,path:paths[id],method:"GET"});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,calls=0,mode="ok";
 const connector={_id:"fixture-id",name:"Fixture Connector",category:"Security",type:"fixture",is_collect:true,is_respond:false,credentials:"discard",config:{secret:"discard"}};
 const parser={parser_name:"Fixture Parser",port:6801,config:"discard"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");assert.equal(options.redirect,"error");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  assert.ok(Object.values(paths).includes(url));calls++;
  const row=url===paths["connector.list"]?connector:parser;
  if(mode==="forbidden")return response({},403);
  if(mode==="limit")return response({data:Array.from({length:101},()=>row)});
  if(mode==="malformed")return response({data:[{...row,port:65536,is_collect:"true"}]});
  if(mode==="duplicate")return response({data:[row,row]});
  if(mode==="lost")active=false;
  return response({data:[row]});
 };
 try{
  active=false;assert.deepEqual(await browserRead({...args,op:op("connector.list")}),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
  active=true;
  assert.deepEqual(await browserRead({...args,op:op("connector.list")}),{status:"OK",data:{items:[{_id:"fixture-id",name:"Fixture Connector",category:"Security",type:"fixture",is_collect:true,is_respond:false}],completeness:"unverified"}});
  assert.deepEqual(await browserRead({...args,op:op("parser.list")}),{status:"OK",data:{items:[{parser_name:"Fixture Parser",port:6801}],completeness:"unverified"}});
  for(const [m,status] of [["forbidden","FORBIDDEN"],["limit","LIMIT_EXCEEDED"],["malformed","UPSTREAM_ERROR"]]){
   mode=m;for(const id of Object.keys(paths))assert.deepEqual(await browserRead({...args,op:op(id)}),{status});
  }
  mode="duplicate";assert.deepEqual(await browserRead({...args,op:op("connector.list")}),{status:"UPSTREAM_ERROR"});
  mode="lost";assert.deepEqual(await browserRead({...args,op:op("parser.list")}),{status:"AUTH_REQUIRED"});
  const count=calls;await assert.rejects(browserRead({...args,op:{...op("connector.list"),path:paths["connector.list"]+"?cust_id=other"}}));assert.equal(calls,count);
  for(const id of Object.keys(paths))assert.throws(()=>operation(id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("reviewed IDS rule existence contract is boolean only and never a write",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"ids.custom.exists",path:"/api/custom-rules/exists",method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,value=true,calls=0;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assert.equal(options.method,"GET");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,args.op.path);calls++;return response({data:{exists:value,extra:"discard"}});
 };
 try{
   for(const exists of [true,false]){value=exists;assert.deepEqual(await browserRead(args),{status:"OK",data:{exists}});}
   value="true";assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,3);
   await assert.rejects(browserRead({...args,op:{...args.op,method:"POST"}}));assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("case and report candidates use reviewed response envelopes and bounded display metadata",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const paths={"case.list":"/api/cases?limit=50&include_details=false","report.config.list":"/api/report-configs"};
 const op=id=>({id,path:paths[id],method:"GET"});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,calls=0,mode="ok";
 const caseRow={_id:"case-1",name:"Fixture Case",status:"New",severity:"High",score:85.5,created_at:123,details:"discard"};
 const reportRow={_id:"report-1",name:"Fixture Report",processing_status:"fixture-status",version:"fixture-version",recipients:"discard"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");assert.equal(options.redirect,"error");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  assert.ok(Object.values(paths).includes(url));calls++;
  if(mode==="forbidden")return response({},403);
  const isCase=url===paths["case.list"],row=isCase?caseRow:reportRow;
  const rows=mode==="limit"?Array.from({length:isCase?51:101},()=>row):mode==="malformed"?[{...row,name:7}]:mode==="duplicate"?[row,row]:[row];
  const total=mode==="bad_total"?0:rows.length+5;
  if(mode==="lost")active=false;
  return response(isCase?{data:{cases:rows,total,cursor:"discard"}}:{data:rows,total,extra:"discard"});
 };
 try{
  active=false;assert.deepEqual(await browserRead({...args,op:op("case.list")}),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
  active=true;
  const {_id,name,status,severity,score,created_at}=caseRow;
  assert.deepEqual(await browserRead({...args,op:op("case.list")}),{status:"OK",data:{items:[{_id,name,status,severity,score,created_at}],reported_total:6,completeness:"unverified"}});
  assert.deepEqual(await browserRead({...args,op:op("report.config.list")}),{status:"OK",data:{items:[{_id:"report-1",name:"Fixture Report",processing_status:"fixture-status",version:"fixture-version"}],reported_total:6,completeness:"unverified"}});
  for(const [m,status] of [["forbidden","FORBIDDEN"],["limit","LIMIT_EXCEEDED"],["malformed","UPSTREAM_ERROR"],["duplicate","UPSTREAM_ERROR"],["bad_total","UPSTREAM_ERROR"]]){
   mode=m;for(const id of Object.keys(paths))assert.deepEqual(await browserRead({...args,op:op(id)}),{status});
  }
  mode="lost";assert.deepEqual(await browserRead({...args,op:op("case.list")}),{status:"AUTH_REQUIRED"});
  const count=calls;await assert.rejects(browserRead({...args,op:{...op("case.list"),path:"/api/cases?limit=5000"}}));assert.equal(calls,count);
  for(const id of Object.keys(paths))assert.throws(()=>operation(id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("detection list uses reviewed bounded read envelope and only display metadata",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"detection.list",path:"/api/dms/v2/detections?limit=50",method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,mode="ok",calls=0;
 const row={detection_id:"fixture-id",name:"Fixture Detection",status:"Ready",type:"RULE",description:"discard"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");assert.equal(options.redirect,"error");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  assert.equal(url,args.op.path);calls++;
  if(mode==="forbidden")return response({},403);
  const detections=mode==="limit"?Array.from({length:51},()=>row):mode==="invalid"?[{...row,status:"Other"}]:mode==="duplicate"?[row,row]:[row];
  if(mode==="lost")active=false;
  return response({data:{detections,total:mode==="total"?0:100,cursor:"discard"}});
 };
 try{
  active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
  active=true;assert.deepEqual(await browserRead(args),{status:"OK",data:{items:[{detection_id:"fixture-id",name:"Fixture Detection",status:"Ready",type:"RULE"}],reported_total:100,completeness:"unverified"}});
  for(const [m,status] of [["forbidden","FORBIDDEN"],["limit","LIMIT_EXCEEDED"],["invalid","UPSTREAM_ERROR"],["duplicate","UPSTREAM_ERROR"],["total","UPSTREAM_ERROR"],["lost","AUTH_REQUIRED"]]){
    mode=m;assert.deepEqual(await browserRead(args),{status});
  }
  const count=calls;await assert.rejects(browserRead({...args,op:{...args.op,path:"/api/dms/v2/detections?profile_id=other"}}));assert.equal(calls,count);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("sensor records project bounded observation buckets, not raw nested records",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"sensor.record",path:"/api/get_sensor_record",method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,mode="ok",calls=0;
 const row={key:"sensor-1",doc_count:42,last_timestamp:{hits:{hits:[{_source:{hidden:"discard"}}]}}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assert.equal(options.method,"GET");assert.equal(options.redirect,"error");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   calls++;
   if(url==="/api/devices/sensor-1")return response({data:{engid:mode==="wrong-id"?"other":"sensor-1",sifter_policy_id:"profile-1",sifter_policy:"group-1",conf:"discard"}});
   if(url==="/api/cluster_resources")return response({data:[
     {_id:"node-a",status:"connected",host_conf:"discard"},
     {_id:mode==="duplicate"?"node-a":"node-b",status:"disconnected"}
   ]});
   if(url==="/api/sensor-profiles/_templates/default")return response({data:mode==="missing"?null:{event_logs:{builtin_profile:{version:"1",release:"r1",volume_level:mode==="invalid"?7:"normal"},Others:["discard"]}}});
   if(url==="/api/sensor-profiles/_default_policy_value")return response({data:{mt_max_file_size:mode==="invalid"?-1:42,dev_conf:"discard"}});
   assert.equal(url,args.op.path);
   if(mode==="forbidden")return response({},403);
   if(mode==="lost")active=false;
   return response({data:mode==="limit"?Array.from({length:501},()=>row):mode==="duplicate"?[row,row]:mode==="invalid"?[{...row,doc_count:-1}]:[row]});
 };
 try{
   active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
   active=true;assert.deepEqual(await browserRead(args),{status:"OK",data:{items:[{engid:"sensor-1",observed_records:42}],completeness:"unverified"}});
   for(const [m,status] of [["forbidden","FORBIDDEN"],["limit","LIMIT_EXCEEDED"],["duplicate","UPSTREAM_ERROR"],["invalid","UPSTREAM_ERROR"],["lost","AUTH_REQUIRED"]]){
     mode=m;assert.deepEqual(await browserRead(args),{status});
   }
   const defaults={...args,op:{id:"sensor.profile.defaults",path:"/api/sensor-profiles/_default_policy_value",method:"GET"}};
   active=true;mode="ok";
   assert.deepEqual(await browserRead(defaults),{status:"OK",data:{mt_max_file_size:42}});
   mode="invalid";assert.deepEqual(await browserRead(defaults),{status:"UPSTREAM_ERROR"});
   assert.throws(()=>operation(defaults.op.id));
   const template={...args,op:{id:"sensor.profile.template.default",path:"/api/sensor-profiles/_templates/default",method:"GET"}};
   mode="ok";assert.deepEqual(await browserRead(template),{status:"OK",data:{version:"1",release:"r1",volume_level:"normal"}});
   mode="missing";assert.deepEqual(await browserRead(template),{status:"NOT_OBSERVED"});
   mode="invalid";assert.deepEqual(await browserRead(template),{status:"UPSTREAM_ERROR"});
   const cluster={...args,op:{id:"system.cluster_health",path:"/api/cluster_resources",method:"GET"}};
   mode="ok";assert.deepEqual(await browserRead(cluster),{status:"OK",data:{connected:1,disconnected:1,completeness:"unverified"}});
   mode="duplicate";assert.deepEqual(await browserRead(cluster),{status:"UPSTREAM_ERROR"});
   const assigned={...args,op:{id:"sensor.profile.assigned",path:"/api/devices",method:"GET"},parameters:{id:"sensor-1"}};
   mode="ok";assert.deepEqual(await browserRead(assigned),{status:"OK",data:{engid:"sensor-1",profile_id:"profile-1",policy_group:"group-1"}});
   mode="wrong-id";assert.deepEqual(await browserRead(assigned),{status:"UPSTREAM_ERROR"});
   const count=calls;await assert.rejects(browserRead({...args,op:{...args.op,path:args.op.path+"?cust_id=other"}}));assert.equal(calls,count);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("bound user preference candidate reads only root locale display fields",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"user.preferences",path:"/api/user-settings",method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,mode="ok",calls=0;
 const locale={timezone:"Asia/Seoul",language:"ko",use24HourTime:true,startOfWeek:1,extra:"discard"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assert.equal(options.method,"GET");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,args.op.path);calls++;
   if(mode==="denied")return response({},403);
   if(mode==="lost")active=false;
   if(mode==="envelope")return response({data:{locale}});
   return response({locale:mode==="invalid"?{...locale,startOfWeek:2}:locale,settings:{secret:"discard"}});
 };
 try{
   active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
   active=true;assert.deepEqual(await browserRead(args),{status:"OK",data:{timezone:"Asia/Seoul",language:"ko",use24HourTime:true,startOfWeek:1}});
   for(const [m,status] of [["denied","FORBIDDEN"],["invalid","UPSTREAM_ERROR"],["envelope","UPSTREAM_ERROR"],["lost","AUTH_REQUIRED"]]){
     mode=m;assert.deepEqual(await browserRead(args),{status});
   }
   await assert.rejects(browserRead({...args,op:{...args.op,method:"PUT"}}));assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("recent event candidate sends only one fixed bounded native read query",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"event.recent",path:"/api/asset_events",method:"POST"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let active=true,mode="ok",calls=0,window;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash"){assert.equal(options.method,"GET");return response({data:"1d34e22e"});}
   if(url==="/auth/is_authenticated"){assert.equal(options.method,"GET");return response({isAuthenticated:active});}
   if(url==="/auth/getcurrentuser"){assert.equal(options.method,"GET");return response({data:identity});}
   assert.equal(url,args.op.path);assert.equal(options.method,"POST");assert.equal(options.credentials,"same-origin");assert.equal(options.redirect,"error");calls++;
   const body=JSON.parse(options.body);assert.deepEqual(Object.keys(body),["query"]);
   const q=body.query;assert.equal(q.size,50);assert.equal(q.timeout,"2s");assert.equal(q.track_total_hits,false);
   assert.deepEqual(q._source,["timestamp","event_name","event_type","score","severity"]);
   assert.deepEqual(q.sort,[{timestamp:{order:"desc"}}]);
   window=q.query.constant_score.filter.bool.must[0].range.timestamp;
   assert.equal(window.lte-window.gte,900000);assert.ok(Math.abs(Date.now()-window.lte)<5000);
   assert.deepEqual(q.query,{constant_score:{filter:{bool:{must:[{range:{timestamp:window}}]}}}});
   if(mode==="denied")return response({},403);
   if(mode==="lost")active=false;
   const row={_source:{timestamp:mode==="out_of_range"?window.gte-1:window.gte,event_name:"Fixture event",score:42,hidden:"discard"}};
   return response({data:{timed_out:mode==="timeout",_shards:{failed:mode==="shard"?1:0},hits:{hits:mode==="limit"?Array.from({length:51},()=>row):[row]}}});
 };
 try{
   active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
   active=true;const ok=await browserRead(args);
   assert.deepEqual(ok,{status:"OK",data:{items:[{timestamp:window.gte,event_name:"Fixture event",score:42}],window_start:window.gte,window_end:window.lte,completeness:"unverified"}});
   for(const [m,status] of [["denied","FORBIDDEN"],["timeout","DEADLINE_REACHED"],["shard","UPSTREAM_ERROR"],["limit","LIMIT_EXCEEDED"],["out_of_range","UPSTREAM_ERROR"],["lost","AUTH_REQUIRED"]]){
     mode=m;assert.deepEqual(await browserRead(args),{status});
   }
   const count=calls;
   for(const op of [{...args.op,path:"/api/scroll_search"},{...args.op,method:"GET"},{...args.op,body:{query:"arbitrary"}}])await assert.rejects(browserRead({...args,op}));
   assert.equal(calls,count);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("enrichment reads only fixed types for the authenticated tenant and returns counts",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"data.enrichment",path:"/api/enrich",method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id]))};
 const types=["dns_tracking","private_ip_ranges","custom_geo"];
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let mode="ok",active=true,calls=[];
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");assert.equal(options.credentials,"same-origin");assert.equal(options.redirect,"error");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  assert.ok(types.map(t=>"/api/enrich/"+t+"?cust_id=tenant-a").includes(url));calls.push(url);
  if(mode==="denied")return response({},403);
  if(mode==="lost")active=false;
  const row={cust_id:mode==="mixed"?"other":"tenant-a",detail:"discard",
    ...(url.includes("/private_ip_ranges")?{cidr:mode==="duplicate-cidr"?["192.0.2.0/24","192.0.2.0/24"]:["192.0.2.0/24","198.51.100.0/24"]}:{}),
    ...(url.includes("/custom_geo")?{ip:"2001:db8::7",latitude:mode==="bad-point"?999:"10.5",longitude:"-22",city:"Lab",countryName:"",countryCode:"",region:""}:{})};
  return response({data:mode==="limit"?Array.from({length:101},()=>row):mode==="duplicate-point"?[row,row]:[row]});
 };
 try{
  active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls.length,0);
  active=true;assert.deepEqual(await browserRead(args),{status:"OK",data:{items:types.map(type=>({type,configuration_rows:1})),completeness:"unverified"}});
  assert.deepEqual(calls,types.map(t=>"/api/enrich/"+t+"?cust_id=tenant-a"));
  calls=[];
  assert.deepEqual(await browserRead({...args,parameters:{type:"custom_geo"}}),{status:"OK",data:{items:[{type:"custom_geo",configuration_rows:1}],completeness:"unverified"}});
  assert.deepEqual(calls,["/api/enrich/custom_geo?cust_id=tenant-a"]);
  calls=[];
  assert.deepEqual(await browserRead({...args,parameters:{type:"custom_geo",cust_id:"other"}}),{status:"INVALID_INPUT"});
  assert.equal(calls.length,0);
  const check=cidr=>browserRead({...args,parameters:{type:"private_ip_ranges",cidr}});
  for(const [cidr,range_saved] of [["192.0.2.0/24",true],["203.0.113.0/24",false]]){
    assert.deepEqual(await check(cidr),{status:"OK",data:{cidr,range_saved}});
  }
  assert.deepEqual(await check("192.0.2.0/33"),{status:"INVALID_INPUT"});
  mode="mixed";assert.deepEqual(await check("192.0.2.0/24"),{status:"FORBIDDEN"});
  mode="duplicate-cidr";assert.deepEqual(await check("192.0.2.0/24"),{status:"UPSTREAM_ERROR"});
  const geo=ip=>browserRead({...args,parameters:{type:"custom_geo",ip}});
  mode="ok";
  const ip="2001:0db8:0:0:0:0:0:7";
  assert.deepEqual(await geo(ip),{status:"OK",data:{ip,override:{latitude:10.5,longitude:-22,city:"Lab",countryName:"",countryCode:"",region:""}}});
  assert.deepEqual(await geo("192.0.2.7"),{status:"OK",data:{ip:"192.0.2.7",override:null}});
  assert.deepEqual(await geo("2001:db8::7/128"),{status:"INVALID_INPUT"});
  mode="duplicate-point";assert.deepEqual(await geo(ip),{status:"UPSTREAM_ERROR"});
  mode="bad-point";assert.deepEqual(await geo(ip),{status:"UPSTREAM_ERROR"});
  mode="mixed";assert.deepEqual(await geo(ip),{status:"FORBIDDEN"});
  for(const [m,status] of [["denied","FORBIDDEN"],["mixed","UPSTREAM_ERROR"],["limit","LIMIT_EXCEEDED"],["lost","AUTH_REQUIRED"]]){
    mode=m;calls=[];assert.deepEqual(await browserRead(args),{status});assert.equal(calls.length,1);
  }
  active=true;calls=[];identity.user_role="root";
  assert.deepEqual(await browserRead({...args,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id]))}),{status:"FORBIDDEN"});assert.equal(calls.length,0);
  await assert.rejects(browserRead({...args,op:{...args.op,path:"/api/enrich/dns_tracking?cust_id=other"}}));
  assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("structured event search validates parameters and retains native scope",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const end=Date.now()-1000,start=end-3600000,parameters={start,end,limit:2,offset:4,min_score:70};
 const args={origin,op:{id:"event.search",path:"/api/asset_events",method:"POST"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id])),parameters};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let mode="ok",active=true,calls=0,allCalls=0;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   allCalls++;
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,args.op.path);assert.equal(options.method,"POST");calls++;
   const q=JSON.parse(options.body).query;
   assert.equal(q.size,2);assert.equal(q.from,4);assert.equal(q.timeout,"2s");
   assert.deepEqual(q.query.constant_score.filter.bool.must,[{range:{timestamp:{gte:start,lte:end}}},{range:{score:{gte:70}}},{term:{"tenantid.keyword":"tenant-a"}}]);
   if(mode==="lost")active=false;
   if(mode==="denied")return response({},403);
   const row={_id:"alert-1",_index:"aella-ser-2026.12.01",
     _source:{tenantid:mode==="foreign"?"tenant-b":"tenant-a",timestamp:start,score:mode==="below"?69:80,hidden:"discard"}};
   return response({data:{timed_out:false,_shards:{failed:0},hits:{hits:mode==="limit"?[row,row,row]:[row]}}});
 };
 try{
   for(const p of [null,{...parameters,index:"other"},{...parameters,cust_id:"other"},{...parameters,query:{}},{...parameters,limit:51},{...parameters,offset:499},{...parameters,start:start-1},{...parameters,end:Date.now()+100000},{...parameters,min_score:-1},{...parameters,min_score:"70"}]){
     assert.deepEqual(await browserRead({...args,parameters:p}),{status:"INVALID_INPUT"});
   }
   assert.equal(allCalls,0);
   active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
   active=true;
   assert.deepEqual(await browserRead(args),{status:"OK",data:{items:[{timestamp:start,score:80,alert:{id:"alert-1",index:"aella-ser-2026.12.01"}}],window_start:start,window_end:end,offset:4,limit:2,pagination:"unstable_snapshot",completeness:"unverified"}});
   for(const [m,status] of [["below","UPSTREAM_ERROR"],["limit","LIMIT_EXCEEDED"],["foreign","FORBIDDEN"],["denied","FORBIDDEN"],["lost","AUTH_REQUIRED"]]){
     mode=m;assert.deepEqual(await browserRead(args),{status});
   }
   assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("phishing license usage projects only counts from the bound organization",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const path="/api/license/usage/tenants?license_type=phishing_email_users";
 const args={origin,op:{id:"license.phishing_usage",path,method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let org="org-a",active=true;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   assert.equal(url,path);assert.equal(options.method,"GET");
   if(org===null)return json({},403);
   return json({data:{org_id:org,type:"phishing_email_users",summary:{total_usage:8,enabled_tenant_count:2},tenants:[{tenant_id:"discard"}]}});
 };
 try{
   assert.deepEqual(await browserRead(args),{status:"OK",data:{total_usage:8,enabled_tenant_count:2}});
   org="other";assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   org=null;assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});
   await assert.rejects(browserRead({...args,op:{...args.op,path:path+"&org_id=other"}}));
   assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("receiver list uses native tenant scope and drops receiver configuration",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const path="/api/receivers";
 const args={origin,op:{id:"receiver.list",path,method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let tenant="tenant-a",calls=0,missing=false;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   calls++;assert.equal(options.method,"GET");
   const row={id:"fixture-receiver",name:"Receiver",type:"fixture",connection_status:"connected",cust_id:tenant,receiver_conf:"discard"};
   if(url==="/api/view_configs")return json({data:[{_id:"filter-1",name:"Filter",context:"alerts",ownerId:missing?"other":identity.user_id,config:{discard:true}}]});
   if(url==="/api/alert_watchers/watcher-1")return json({data:{id:missing?"other":"watcher-1",name:"Watcher",active:false,conf:"discard"}});
   if(url==="/api/alert_watchers")return json({data:[{id:"watcher-1",name:"Watcher",active:missing?"yes":false,recipients:["discard"]}]});
   if(url==="/api/system-config/system_notification?cust_id=tenant-a")return json({data:{key:"system_notification",cust_id:tenant,val_str:missing?"{":JSON.stringify({
     recipient:{use_recipient:false,recipients:["discard"]},
     configuration:{license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false}
   })}});
   if(url==="/api/system-config/dhcp_lease_period?cust_id=tenant-a")return json({data:{key:"dhcp_lease_period",val_num:73,cust_id:tenant,org_id:"default-organization",val_str:"discard"}});
   if(url==="/api/external_storages")return json({data:[{name:"Storage",type:"s3",mode:"cs",disk_free_in_bytes:-1,cust_id:tenant,params:{secret:"discard"}}]});
   if(url==="/api/logfwd_ingestion_ports?cust_id=tenant-a")return json({data:[{_id:"port-1",ingestion_port:6514,parser_port:6801,tls:true,udp:false,cust_id:tenant,addresses:["discard"]}]});
   if(url==="/api/queries/query-1")return json({data:{id:"query-1",name:"Saved query",type:"query",cust_id:tenant,conditions:"discard"}});
   if(url==="/api/queries?cust_id=tenant-a")return json({data:[{id:"query-1",name:"Saved query",type:"query",cust_id:tenant,conditions:"discard"}]});
   if(url===path+"/fixture-receiver?cust_id=tenant-a")return missing?json({},404):json({data:row});
   assert.equal(url,path+"?cust_id=tenant-a");return json({data:[row]});
 };
 try{
   assert.deepEqual(await browserRead(args),{status:"OK",data:{items:[{id:"fixture-receiver",name:"Receiver",type:"fixture",connection_status:"connected"}],completeness:"unverified"}});
   tenant="other";assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   await assert.rejects(browserRead({...args,op:{...args.op,path:path+"?cust_id=other"}}));
   const detail={...args,op:{...args.op,id:"receiver.detail"},parameters:{id:"fixture-receiver"}};
   assert.deepEqual(await browserRead(detail),{status:"UPSTREAM_ERROR"});
   tenant="tenant-a";assert.deepEqual(await browserRead(detail),{status:"OK",data:{id:"fixture-receiver",name:"Receiver",type:"fixture",connection_status:"connected"}});
   missing=true;assert.deepEqual(await browserRead(detail),{status:"NOT_OBSERVED"});
   assert.deepEqual(await browserRead({...detail,parameters:{id:"../other"}}),{status:"INVALID_INPUT"});
   const query={...args,op:{id:"query.saved.list",path:"/api/queries",method:"GET"}};
   assert.deepEqual(await browserRead(query),{status:"OK",data:{items:[{id:"query-1",name:"Saved query"}],completeness:"unverified"}});
   tenant="other";assert.deepEqual(await browserRead(query),{status:"UPSTREAM_ERROR"});
   const watcher={...args,op:{id:"alert.watcher.list",path:"/api/alert_watchers",method:"GET"}};
   missing=false;assert.deepEqual(await browserRead(watcher),{status:"OK",data:{items:[{id:"watcher-1",name:"Watcher",active:false}],completeness:"unverified"}});
   missing=true;assert.deepEqual(await browserRead(watcher),{status:"UPSTREAM_ERROR"});
   const queryDetail={...query,op:{...query.op,id:"query.saved.detail"},parameters:{id:"query-1"}};
   assert.deepEqual(await browserRead(queryDetail),{status:"UPSTREAM_ERROR"});
   tenant="tenant-a";assert.deepEqual(await browserRead(queryDetail),{status:"OK",data:{id:"query-1",name:"Saved query"}});
   assert.deepEqual(await browserRead({...queryDetail,parameters:{id:"query-1",cust_id:"other"}}),{status:"INVALID_INPUT"});
   const watcherDetail={...watcher,op:{...watcher.op,id:"alert.watcher.detail"},parameters:{id:"watcher-1"}};
   missing=false;assert.deepEqual(await browserRead(watcherDetail),{status:"OK",data:{id:"watcher-1",name:"Watcher",active:false}});
   missing=true;assert.deepEqual(await browserRead(watcherDetail),{status:"UPSTREAM_ERROR"});
   const ingestion={...args,op:{id:"ingestion.port.list",path:"/api/logfwd_ingestion_ports",method:"GET"}};
   assert.deepEqual(await browserRead(ingestion),{status:"OK",data:{items:[{ingestion_port:6514,parser_port:6801,tls:true,udp:false}],completeness:"unverified"}});
   tenant="other";assert.deepEqual(await browserRead(ingestion),{status:"FORBIDDEN"});
   const storage={...args,op:{id:"storage.external.list",path:"/api/external_storages",method:"GET"}};
   assert.deepEqual(await browserRead(storage),{status:"UPSTREAM_ERROR"});
   tenant="tenant-a";assert.deepEqual(await browserRead(storage),{status:"OK",data:{items:[{name:"Storage",type:"s3",mode:"cs",disk_free_in_bytes:-1}],completeness:"unverified"}});
   const lease={...args,op:{id:"system.dhcp_lease_period",path:"/api/system-config/dhcp_lease_period",method:"GET"}};
   assert.deepEqual(await browserRead(lease),{status:"OK",data:{val_num:73}});
   tenant="other";assert.deepEqual(await browserRead(lease),{status:"UPSTREAM_ERROR"});
   const notification={...args,op:{id:"system.notification.settings",path:"/api/system-config/system_notification",method:"GET"}};
   tenant="tenant-a";missing=false;
   assert.deepEqual(await browserRead(notification),{status:"OK",data:{use_recipient:false,license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false}});
   missing=true;assert.deepEqual(await browserRead(notification),{status:"UPSTREAM_ERROR"});
   const filter={...args,op:{id:"alert.view_filter.list",path:"/api/view_configs",method:"GET"}};
   missing=false;assert.deepEqual(await browserRead(filter),{status:"OK",data:{items:[{_id:"filter-1",name:"Filter",context:"alerts"}],completeness:"unverified"}});
   missing=true;assert.deepEqual(await browserRead(filter),{status:"UPSTREAM_ERROR"});
   assert.equal(calls,23);
   assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("native DHCP update is tenant-bound, verifies readback, and never retries",async()=>{
 const origin="https://fixture.invalid",path="/api/system-config/dhcp_lease_period";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"system.dhcp_lease_period.update",method:"PUT",path},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id])),parameters:{expected:73,value:74}};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let saved=73,writes=0,mode="ok";
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(options.method==="GET"){
     assert.equal(url,path+"?cust_id=tenant-a");
     return json({data:{key:"dhcp_lease_period",cust_id:"tenant-a",val_num:saved}});
   }
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   assert.deepEqual(JSON.parse(options.body),{key:"dhcp_lease_period",cust_id:"tenant-a",val_num:74});
   if(mode==="denied")return json({},403);
   if(mode==="ok")saved=74;
   return json({});
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{expected:70,value:74}}),{status:"CONFLICT"});
   assert.deepEqual(await browserRead({...args,parameters:{expected:73,value:73}}),{status:"UNCHANGED",data:{val_num:73}});
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,cust_id:"other"}}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});assert.equal(saved,73);
   mode="stale";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});assert.equal(writes,2);
   mode="ok";assert.deepEqual(await browserRead(args),{status:"OK",data:{val_num:74}});assert.equal(writes,3);
   assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("DHCP write adapter requires an explicit trusted opt-in",async()=>{
 const origin="https://fixture.invalid",binding="a".repeat(64),parameters={expected:73,value:74};
 const page={url:()=>origin+"/home",evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   assert.deepEqual(args.op,{id:"system.dhcp_lease_period.update",path:"/api/system-config/dhcp_lease_period",method:"PUT"});
   assert.equal(args.binding,binding);assert.deepEqual(args.parameters,parameters);
   return {status:"OK",data:{val_num:74}};
 }};
 assert.equal(createReadProof(page,origin).updateDhcpLease,undefined);
 const p=createReadProof(page,origin,{allowDhcpUpdate:true});
 assert.deepEqual(await p.updateDhcpLease("fixture",binding,parameters),{status:"OK",data:{val_num:74}});
 page.url=()=>"https://other.invalid/";
 await assert.rejects(p.updateDhcpLease("fixture",binding,parameters),/Wrong browser origin/);
});

test("saved-query rename sends only the name and verifies the saved definition",async()=>{
 const origin="https://fixture.invalid",path="/api/queries",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"query.saved.rename",method:"PUT",path},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters:{id:"q1",expected:" Before ",name:" After "}};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const saved={id:"q1",type:"query",name:"Before",cust_id:"tenant-a",conditions:{operator:"and",items:["first","second"]}};
 let writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   assert.equal(url,path+"/q1");
   if(options.method==="GET")return json({data:saved});
   assert.equal(options.method,"PUT");writes++;
   assert.deepEqual(JSON.parse(options.body),{name:"After"});
   if(mode==="denied")return json({},403);
   saved.name="After";
   if(mode==="collateral")saved.conditions={operator:"and",items:["second","first"]};
   if(mode==="ok")saved.conditions={items:[...saved.conditions.items],operator:saved.conditions.operator};
   return json({});
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,expected:"Stale"}}),{status:"CONFLICT"});
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,name:"Before"}}),{status:"UNCHANGED",data:{id:"q1",name:"Before"}});
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,cust_id:"other"}}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="collateral";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   saved.name="Before";mode="ok";
   assert.deepEqual(await browserRead(args),{status:"OK",data:{id:"q1",name:"After"}});
   assert.equal(writes,3);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("saved-query rename adapter requires its own trusted opt-in",async()=>{
 const origin="https://fixture.invalid",binding="a".repeat(64),parameters={id:"q1",expected:"Before",name:"After"};
 const page={url:()=>origin+"/home",evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   assert.deepEqual(args.op,{id:"query.saved.rename",path:"/api/queries",method:"PUT"});
   assert.equal(args.binding,binding);assert.deepEqual(args.parameters,parameters);
   return {status:"OK",data:{id:"q1",name:"After"}};
 }};
 assert.equal(createReadProof(page,origin,{allowDhcpUpdate:true}).renameSavedQuery,undefined);
 const proof=createReadProof(page,origin,{allowSavedQueryRename:true});
 assert.equal(proof.updateDhcpLease,undefined);
 assert.deepEqual(await proof.renameSavedQuery("fixture",binding,parameters),{status:"OK",data:{id:"q1",name:"After"}});
});

test("saved-query create posts one structured condition and verifies native readback",async()=>{
 const origin="https://fixture.invalid",path="/api/queries",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"query.saved.create",path,method:"POST"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters:{name:" Fixture query ",event_type:"fixture_event"}};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let mode="duplicate",writes=0,saved;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:mode==="duplicate"?[{name:"Fixture query",cust_id:"tenant-a",type:"query"}]:[]});
   if(url===path+"/q1")return json({data:mode==="mismatch"?{...saved,cust_id:"other"}:saved});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const input=JSON.parse(options.body);
   assert.deepEqual(input,{name:"Fixture query",cust_id:"tenant-a",conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[
     {field:"event_type",type:"string",op:"==",value:["fixture_event"]}
   ]}]}});
   if(mode==="denied")return json({},403);
   saved={...input,id:"q1",type:"query"};
   return json({data:{id:"q1"}},201);
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,cust_id:"other"}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead(args),{status:"CONFLICT"});assert.equal(writes,0);
   mode="ok";
   const planned=await browserRead({...args,nativePlan:true,nativeCreationInspection:true});
   assert.equal(planned.status,"NATIVE_PLAN");assert.equal(planned.data.tenant_id,"tenant-a");
   assert.equal(planned.data.organization_id,"default-organization");assert.equal(planned.data.build_revision,buildDigest);
   assert.equal(planned.data.body.name,"Fixture query");assert.equal(writes,0);
   assert.deepEqual(await browserRead({...args,nativeCreationInspection:true}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead({...args,nativePlan:true,nativeCreationInspection:true,nativeEffect:"marker"}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   mode="ok";assert.deepEqual(await browserRead(args),{status:"OK",data:{id:"q1",name:"Fixture query"}});
   assert.equal(writes,3);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("saved-query create requires an independent trusted adapter opt-in",async()=>{
 const origin="https://fixture.invalid",binding="a".repeat(64),parameters={name:"Fixture query",event_type:"fixture_event"};
 const page={url:()=>origin+"/home",evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   assert.deepEqual(args.op,{id:"query.saved.create",path:"/api/queries",method:"POST"});
   assert.equal(args.binding,binding);assert.deepEqual(args.parameters,parameters);
   return {status:"OK",data:{id:"q1",name:parameters.name}};
 }};
 assert.equal(createReadProof(page,origin,{allowSavedQueryRename:true}).createSavedQuery,undefined);
 const proof=createReadProof(page,origin,{allowSavedQueryCreate:true});
 assert.equal(proof.renameSavedQuery,undefined);
 assert.deepEqual(await proof.createSavedQuery("fixture",binding,parameters),{status:"OK",data:{id:"q1",name:parameters.name}});
});

test("custom dashboard create verifies the tenant and saved blank layout",async()=>{
 const origin="https://fixture.invalid",path="/api/custom_objects/dashboard",scope="?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"dashboard.custom.create",path,method:"POST"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters:{name:"Fixture dashboard"}};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let mode="duplicate",writes=0,saved;
 const chart={id:"chart-1",col_start:0,col_end:2,row_start:0,row_end:3};
 const second={...chart,id:"chart-2",col_start:2,col_end:4};
 const v2={id:chart.id,density_layouts:{"12":{x:0,y:0,w:6,h:3},"16":{x:0,y:0,w:8,h:3},"24":{x:0,y:0,w:12,h:3}}};
 const widget=placement=>({...placement,templateID:placement.id,chart_title:"Fixture chart",chart_type:"counter",type:"custom"});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url==="/api/custom_objects/chart/chart-1"+scope)return json({data:{id:chart.id,name:"Fixture chart",object_type:"chart",cust_id:mode==="foreign"?"other":"tenant-a",data:{chart_type:"counter"}}});
   if(url==="/api/custom_objects/chart/chart-2"+scope)return json({data:{id:second.id,name:"Fixture chart",object_type:"chart",cust_id:mode==="second-foreign"?"other":"tenant-a",data:{config:{chart_type:"counter"},...(mode==="conflicting-chart-type"?{chart_type:"line"}:{})}}});
   if(url===path+scope)return json({data:mode==="duplicate"?[{name:"Fixture dashboard",cust_id:"tenant-a",object_type:"dashboard"}]:[]});
   if(saved&&url===path+"/"+saved.id+scope)return json({data:mode==="mismatch"?{...saved,data:{...saved.data,width:1}}:mode==="v2-mismatch"?{...saved,data:{...saved.data,charts:[{...saved.data.charts[0],density_layouts:{}}]}}:saved});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const input=JSON.parse(options.body);
   assert.match(input.id,/^[a-f0-9]{32}$/);
   const isV2=mode.startsWith("v2");
   assert.deepEqual(input,{id:input.id,name:"Fixture dashboard",object_type:"dashboard",cust_id:"tenant-a",data:{
     id:input.id,title:"Fixture dashboard",charts:isV2?[widget(v2)]:mode==="multi"?[widget(chart),widget(second)]:mode==="chart"?[widget(chart)]:[],...(isV2?{version:"v2"}:{}),cust_id:0,description:null,width:1164,height:800,padding:0,custom:isV2||["chart","multi"].includes(mode),new:false
   }});
   if(mode==="denied")return json({},403);
   saved=input;return json({data:{id:input.id}},201);
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,acls:[]}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead(args),{status:"CONFLICT"});assert.equal(writes,0);
   mode="denied";assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   mode="ok";const result=await browserRead(args);
   assert.deepEqual(result,{status:"OK",data:{id:saved.id,name:"Fixture dashboard"}});
   mode="foreign";assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,chart}}),{status:"UPSTREAM_ERROR"});
   assert.equal(writes,3);
   mode="chart";const withChart=await browserRead({...args,parameters:{...args.parameters,chart}});
   assert.deepEqual(withChart,{status:"OK",data:{id:saved.id,name:"Fixture dashboard"}});
   const multiple={...args,parameters:{...args.parameters,charts:[chart,second]}};
   assert.deepEqual(await browserRead({...multiple,parameters:{...args.parameters,charts:[chart,chart]}}),{status:"INVALID_INPUT"});
   mode="second-foreign";assert.deepEqual(await browserRead(multiple),{status:"UPSTREAM_ERROR"});
   mode="conflicting-chart-type";assert.deepEqual(await browserRead(multiple),{status:"UPSTREAM_ERROR"});
   assert.equal(writes,4);
   mode="multi";const withMultiple=await browserRead(multiple);
   assert.deepEqual(withMultiple,{status:"OK",data:{id:saved.id,name:"Fixture dashboard"}});
   const newLayout={...args,parameters:{...args.parameters,layout:"v2",charts:[v2]}};
   assert.deepEqual(await browserRead({...newLayout,parameters:{...newLayout.parameters,charts:[{id:v2.id,density_layouts:{"12":v2.density_layouts["12"]}}]}}),{status:"INVALID_INPUT"});
   mode="v2-mismatch";assert.deepEqual(await browserRead(newLayout),{status:"OUTCOME_UNKNOWN"});
   mode="v2";const withNewLayout=await browserRead(newLayout);
   assert.deepEqual(withNewLayout,{status:"OK",data:{id:saved.id,name:"Fixture dashboard"}});
   const detail={...args,op:{id:"dashboard.custom.detail",path,method:"GET"},parameters:{id:saved.id}};
   assert.deepEqual(await browserRead(detail),{status:"OK",data:{id:saved.id,name:"Fixture dashboard",chart_count:1,layout:"v2"}});
   saved.cust_id="other";assert.deepEqual(await browserRead(detail),{status:"UPSTREAM_ERROR"});
   assert.equal(writes,7);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("custom dashboard create requires an independent trusted adapter opt-in",async()=>{
 const origin="https://fixture.invalid",binding="a".repeat(64),parameters={name:"Fixture dashboard"};
 const page={url:()=>origin+"/home",evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   assert.deepEqual(args.op,{id:"dashboard.custom.create",path:"/api/custom_objects/dashboard",method:"POST"});
   assert.equal(args.binding,binding);assert.deepEqual(args.parameters,parameters);
   return {status:"FORBIDDEN"};
 }};
 assert.equal(createReadProof(page,origin,{allowSavedQueryCreate:true}).createDashboard,undefined);
 assert.deepEqual(await createReadProof(page,origin,{allowDashboardCreate:true}).createDashboard("fixture",binding,parameters),{status:"FORBIDDEN"});
});

test("dashboard chart move preserves saved content and authorization metadata",async()=>{
 const origin="https://fixture.invalid",path="/api/custom_objects/dashboard",target=path+"/d1?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const expected={col_start:0,col_end:2,row_start:0,row_end:2};
 const placement={...expected,col_start:2,col_end:4};
 const grid={x:0,y:0,w:4,h:2},movedGrid={...grid,x:6};
 const args={origin,op:{id:"dashboard.custom.move_chart",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters:{id:"d1",chart_id:"c1",expected,placement}};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const original={id:"d1",object_type:"dashboard",cust_id:"tenant-a",name:"Dashboard",acls:[{subject_type:"user"}],
   data:{id:"d1",title:"Dashboard",height:800,charts:[{id:"c1",templateID:"c1",type:"custom",...expected},{id:"c2",templateID:"c2",type:"custom"}]}};
 let saved=structuredClone(original),mode="denied",writes=0;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   assert.equal(url,target);
   if(options.method==="GET")return json({data:saved});
   assert.equal(options.method,"PUT");writes++;
   const next=structuredClone(mode==="v2"?saved.data:original.data);
   if(mode==="v2")next.charts[0].density_layouts["12"]=movedGrid;
   else Object.assign(next.charts[0],placement);
   assert.deepEqual(JSON.parse(options.body),{name:original.name,data:next});
   if(mode==="denied")return json({},403);
   saved={...saved,data:next,acls:mode==="acl-change"?[]:saved.acls};
   return json({});
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,expected:placement}}),{status:"CONFLICT"});
   assert.deepEqual(await browserRead({...args,parameters:{...args.parameters,placement:expected}}),{status:"UNCHANGED",data:{id:"d1",chart_id:"c1",placement:expected}});
   assert.equal(writes,0);
   assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="acl-change";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   saved=structuredClone(original);mode="ok";
   assert.deepEqual(await browserRead(args),{status:"OK",data:{id:"d1",chart_id:"c1",placement}});
   mode="v2";saved=structuredClone(original);
   saved.data.version="v2";
   saved.data.charts[0].density_layouts={"12":grid,"16":{...grid,w:6}};
   const v2={...args,parameters:{...args.parameters,density:12,expected:grid,placement:movedGrid}};
   assert.deepEqual(await browserRead({...v2,parameters:{...v2.parameters,placement:{...movedGrid,x:11}}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead(v2),{status:"OK",data:{id:"d1",chart_id:"c1",density:12,placement:movedGrid}});
   assert.deepEqual(saved.data.charts[0].density_layouts["16"],{...grid,w:6});
   assert.equal(writes,4);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("dashboard chart move requires an independent trusted opt-in",async()=>{
 const origin="https://fixture.invalid",binding="a".repeat(64);
 const page={url:()=>origin+"/home",evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   assert.deepEqual(args.op,{id:"dashboard.custom.move_chart",path:"/api/custom_objects/dashboard",method:"PUT"});
   assert.equal(args.binding,binding);
   return {status:"FORBIDDEN"};
 }};
 assert.equal(createReadProof(page,origin,{allowDashboardCreate:true}).moveDashboardChart,undefined);
 assert.deepEqual(await createReadProof(page,origin,{allowDashboardMove:true}).moveDashboardChart("fixture",binding,{}),{status:"FORBIDDEN"});
});

test("native text chart creation verifies stored title and plain text without replay",async()=>{
 const origin="https://fixture.invalid",path="/api/custom_objects/chart";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const parameters={title:"Fixture text",text:"First line\nSecond line"};
 const args={origin,op:{id:"chart.text.create",path,method:"POST"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let saved,writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(saved&&url===path+"/"+saved.id+"?cust_id=tenant-a")return json({data:mode==="mismatch"?{...saved,cust_id:"other"}:saved});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const input=JSON.parse(options.body);
   assert.match(input.id,/^[a-f0-9]{32}$/);
   assert.deepEqual(input,{id:input.id,name:"Text Chart",object_type:"chart",cust_id:"tenant-a",data:{chart_type:"text",config:parameters}});
   if(mode==="denied")return json({},403);
   saved=input;return json({data:{id:input.id}},201);
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...parameters,text:"<b>markup</b>"}}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   mode="ok";const result=await browserRead(args);
   assert.deepEqual(result,{status:"OK",data:{id:saved.id,title:parameters.title}});
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowTextChartCreate:true}),identity.name));
   const bound=await proof.createTextChartCandidate(parameters);
   assert.deepEqual(bound,{status:"OK",data:{id:saved.id,title:parameters.title}});
   await lifecycle.dispose();
   assert.deepEqual(await proof.createTextChartCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,4);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("text chart creation requires a separate trusted adapter opt-in",async()=>{
 const origin="https://fixture.invalid",binding="a".repeat(64),parameters={title:"Fixture",text:"Plain text"};
 const page={url:()=>origin+"/home",evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   assert.deepEqual(args.op,{id:"chart.text.create",path:"/api/custom_objects/chart",method:"POST"});
   assert.equal(args.binding,binding);assert.deepEqual(args.parameters,parameters);
   return {status:"FORBIDDEN"};
 }};
 assert.equal(createReadProof(page,origin,{allowDashboardCreate:true}).createTextChart,undefined);
 const proof=createReadProof(page,origin,{allowTextChartCreate:true});
 assert.deepEqual(await proof.createTextChart("fixture",binding,parameters),{status:"FORBIDDEN"});
});

test("view-filter clone uses the bound account inventory and verifies the saved copy",async()=>{
 const origin="https://fixture.invalid",path="/api/view_configs";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const digest=createHash("sha256").update("1d34e22e").digest("hex");
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const source={_id:"source",ownerId:"u1",name:"Original",type:"table",context:"alerts",config:{visible:["name"]}};
 let mode="foreign",writes=0,saved;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   assert.equal(url,path);
   if(options.method==="GET")return json({data:mode==="foreign"?[{...source,ownerId:"other"}]:[source,...(saved?[saved]:[])]});
   assert.equal(options.method,"POST");writes++;
   assert.deepEqual(JSON.parse(options.body),{name:"Copy",type:"table",context:"alerts",config:source.config,is_clone:true});
   if(mode==="denied")return json({},403);
   saved={...source,_id:"copy",name:"Copy",config:mode==="mismatch"?{}:source.config};
   return json({data:{_id:"copy"}},201);
 };
 const page={url:()=>origin+"/home",evaluate:evaluateFixture};
 const proof=bindNativeIdentity(createReadProof(page,origin,{allowViewFilterClone:true}),identity.name);
 const input={id:"source",name:"Copy"};
 try{
   assert.deepEqual(await proof.cloneViewFilterCandidate({...input,ownerId:"other"}),{status:"INVALID_INPUT"});
   assert.notEqual((await proof.cloneViewFilterCandidate(input)).status,"OK");assert.equal(writes,0);
   mode="denied";assert.deepEqual(await proof.cloneViewFilterCandidate(input),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.cloneViewFilterCandidate(input),{status:"OUTCOME_UNKNOWN"});
   saved=undefined;mode="ok";
   assert.deepEqual(await proof.cloneViewFilterCandidate(input),{status:"OK",data:{id:"copy",name:"Copy",context:"alerts"}});
   assert.deepEqual(await proof.cloneViewFilterCandidate(input),{status:"CONFLICT"});assert.equal(writes,3);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("view-filter rename preserves account-owned configuration and verifies the saved name",async()=>{
 const origin="https://fixture.invalid",path="/api/view_configs";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const digest=createHash("sha256").update("1d34e22e").digest("hex");
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const original={_id:"source",ownerId:"u1",name:"Original",type:"table",context:"alerts",config:{visible:["name"]}};
 let saved=original,writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path&&options.method==="GET")return json({data:[saved]});
   assert.equal(url,path+"/source");assert.equal(options.method,"PUT");writes++;
   assert.deepEqual(JSON.parse(options.body),{name:"Renamed",type:"table",context:"alerts",config:original.config});
   if(mode==="denied")return json({},403);
   saved={...original,name:"Renamed",config:mode==="mismatch"?{}:original.config};
   return json({});
 };
 const page={url:()=>origin+"/home",evaluate:evaluateFixture};
 const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
 const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowViewFilterRename:true}),identity.name));
 const input={id:"source",expected:"Original",name:"Renamed"};
 try{
   assert.deepEqual(await proof.renameViewFilterCandidate({...input,expected:"Stale"}),{status:"CONFLICT"});
   assert.deepEqual(await proof.renameViewFilterCandidate({...input,name:"Original"}),{status:"UNCHANGED",data:{id:"source",name:"Original",context:"alerts"}});
   assert.equal(writes,0);
   assert.deepEqual(await proof.renameViewFilterCandidate(input),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.renameViewFilterCandidate(input),{status:"OUTCOME_UNKNOWN"});
   saved=original;mode="ok";
   assert.deepEqual(await proof.renameViewFilterCandidate(input),{status:"OK",data:{id:"source",name:"Renamed",context:"alerts"}});
   await lifecycle.dispose();
   assert.deepEqual(await proof.renameViewFilterCandidate(input),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("native ATH creation verifies an inactive definition without actions",async()=>{
 const origin="https://fixture.invalid",path="/api/alert_watchers";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const parameters={name:"Lab definition",query_id:"q1",interval_minutes:5,minimum_hits:2};
 const args={origin,op:{id:"ath.definition.create",path,method:"POST"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let mode="foreign",writes=0,saved;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url==="/api/queries/q1")return json({data:{id:"q1",type:"query",cust_id:mode==="foreign"?"other":"tenant-a"}});
   if(url===path+"?cust_id=tenant-a")return json({data:mode==="duplicate"?[{name:parameters.name}]:[]});
   if(url===path+"/ath-1"&&options.method==="GET")return json({data:mode==="active"?{...saved,active:true}:saved});
   if(url===path+"/ath-1"){
     assert.equal(options.method,"PUT");writes++;
     const update=JSON.parse(options.body),conf=JSON.parse(update.conf);
     assert.equal(update.active,false);assert.deepEqual(conf.actions,{});
     assert.deepEqual(conf.trigger.schedule,{interval:"8m"});
     assert.equal(conf.metadata.interval.value,8);
     saved={...saved,...update};return json({});
   }
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const input=JSON.parse(options.body),conf=JSON.parse(input.conf);
   assert.equal(input.active,false);assert.deepEqual(input.tenants,["tenant-a"]);
   assert.deepEqual(conf.actions,{});assert.equal(conf.input.search.reference,"q1");
   assert.deepEqual(conf.trigger.schedule,{interval:"5m"});
   assert.deepEqual(conf.condition,{compare:{"ctx.payload.hits.total.value":{gte:2}}});
   if(mode==="denied")return json({},403);
   saved={...input,id:"ath-1"};return json({data:{id:"ath-1"}},201);
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...parameters,actions:{}}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   mode="duplicate";assert.deepEqual(await browserRead(args),{status:"CONFLICT"});assert.equal(writes,0);
   assert.equal((await browserRead({...args,nativePlan:true,nativeCreationInspection:true})).status,"NOT_OBSERVED");
   mode="ok";
   const planned=await browserRead({...args,nativePlan:true,nativeCreationInspection:true});
   assert.equal(planned.status,"NATIVE_PLAN");assert.equal(planned.data.tenant_id,"tenant-a");
   assert.equal(planned.data.organization_id,"default-organization");assert.match(planned.data.query_revision,/^[a-f0-9]{64}$/);
   assert.equal(planned.data.body.active,false);assert.deepEqual(JSON.parse(planned.data.body.conf).actions,{});
   assert.equal(writes,0);
   assert.deepEqual(await browserRead({...args,nativeCreationInspection:true}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="active";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   mode="ok";assert.deepEqual(await browserRead(args),{status:"OK",data:{id:"ath-1",name:parameters.name,active:false}});
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createAthDefinition,undefined);
   assert.equal(createReadProof(page,origin,{allowAthCreate:true}).updateAthSchedule,undefined);
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowAthCreate:true,allowAthSchedule:true}),identity.name));
   assert.deepEqual(await proof.createAthDefinitionCandidate({...parameters,active:true}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.createAthDefinitionCandidate({...parameters,name:" Lab definition "}),{status:"OK",data:{id:"ath-1",name:parameters.name,active:false}});
   const schedule={...args,op:{id:"ath.definition.schedule",path,method:"PUT"},parameters:{...parameters,id:"ath-1",expected_minutes:5,interval_minutes:8}};
   mode="active";assert.deepEqual(await browserRead(schedule),{status:"CONFLICT"});assert.equal(writes,4);
   mode="ok";assert.deepEqual(await proof.updateAthScheduleCandidate(schedule.parameters),{status:"OK",data:{id:"ath-1",name:parameters.name,active:false,interval_minutes:8}});
   assert.deepEqual(await browserRead(schedule),{status:"CONFLICT"});
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateAthScheduleCandidate(schedule.parameters),{status:"AUTH_REQUIRED"});
   assert.deepEqual(await proof.createAthDefinitionCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,5);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("ATH schedule plan fences query revision and reconciles a lost response without replay",async()=>{
 const origin="https://fixture.invalid",path="/api/alert_watchers";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const parameters={id:"ath-1",name:"Lab definition",query_id:"q1",interval_minutes:8,minimum_hits:2,expected_minutes:5};
 const args={origin,op:{id:"ath.definition.schedule",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters};
 const body=minutes=>{
   const interval=minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}";
   const conf={input:{search:{indices:["aella-ser-*"],reference:"q1",aggs:{},
     time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
     trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},
     actions:{},metadata:{name:parameters.name,query_id:"q1",interval:{type:"m",value:minutes},actions:{}}};
   return {id:"ath-1",name:parameters.name,conf:JSON.stringify(conf),cust_id:"tenant-a",
     tenants:["tenant-a"],tenant_grps:[],per_tenant:false,active:false};
 };
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 let saved=body(5),query={id:"q1",type:"query",cust_id:"tenant-a",conditions:{fixture:"before"}},writes=0,mode="lost";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url==="/api/queries/q1")return json({data:query});
   assert.equal(url,path+"/ath-1");
   if(options.method==="GET")return json({data:saved});
   assert.equal(options.method,"PUT");writes++;
   saved={id:"ath-1",...JSON.parse(options.body)};
   if(mode==="lost")throw Error("response lost after commit");
   if(mode==="drift")query={...query,conditions:{fixture:"after-effect"}};
   return json({});
 };
 try{
   const original=structuredClone(query);
   const plan=await browserRead({...args,nativePlan:true});
   assert.equal(plan.status,"NATIVE_PLAN");
   assert.match(plan.data.query_revision,/^[a-f0-9]{64}$/);
   assert.equal(plan.data.build_revision,buildDigest);
   assert.equal(plan.data.tenant_id,"tenant-a");
   assert.equal(plan.data.organization_id,"default-organization");
   assert.equal(writes,0);
   const revision=plan.data.query_revision;
   const execute={...args,nativeAthQueryRevision:revision,nativeEffect:"fixture-permit"};
   const recovery={...args,nativeAthQueryRevision:revision,nativeAthReconcile:true};
   assert.deepEqual(await browserRead(recovery),{status:"NOT_OBSERVED"});
   assert.equal(writes,0);
   query={...query,conditions:{fixture:"changed"}};
   assert.deepEqual(await browserRead(execute),{status:"REVISION_CHANGED"});
   assert.equal(writes,0);
   query=original;
   // The same actionless definition recognition must gate planning, effect
   // recheck and post-commit recovery, not only explicit whole-object edits.
   const drift=[
     {recipients:["fixture@example.invalid"]},
     {custom_sec_events:[{id:"fixture"}]},
     {default:true},
     {query_ids:["another-query"]},
     {query_ids:[]},
     {recipients:null}
   ];
   for(const extra of drift){
     saved={...body(5),...extra};
     assert.deepEqual(await browserRead({...args,nativePlan:true}),{status:"CONFLICT"},JSON.stringify(extra));
     assert.deepEqual(await browserRead(execute),{status:"CONFLICT"},JSON.stringify(extra));
     assert.equal(writes,0);
   }
   saved=body(5);
   assert.deepEqual(await browserRead({...args,nativeEffect:"fixture-permit"}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead({...recovery,nativeEffect:"fixture-permit"}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead(execute),{status:"OUTCOME_UNKNOWN"});
   assert.equal(writes,1);
   assert.deepEqual(await browserRead(recovery),{status:"OK",data:{id:"ath-1",name:parameters.name,active:false,
     interval_minutes:8,query_revision:revision,build_revision:buildDigest,tenant_id:"tenant-a",organization_id:"default-organization"}});
   assert.equal(writes,1);
   const committed=structuredClone(saved);
   for(const extra of drift){
     saved={...committed,...extra};
     assert.deepEqual(await browserRead(recovery),{status:"NOT_OBSERVED"},JSON.stringify(extra));
     assert.equal(writes,1);
   }
   saved={...committed,default:false,recipients:[],custom_sec_events:[],query_ids:["q1"]};
   assert.equal((await browserRead(recovery)).status,"OK");
   saved=committed;
   assert.deepEqual(await browserRead(execute),{status:"CONFLICT"});
   assert.equal(writes,1);
   saved={...saved,active:true};
   assert.deepEqual(await browserRead(recovery),{status:"NOT_OBSERVED"});
   saved=body(5);mode="drift";
   assert.deepEqual(await browserRead(execute),{status:"OUTCOME_UNKNOWN"});
   assert.deepEqual(await browserRead(recovery),{status:"REVISION_CHANGED"});
   assert.equal(writes,2);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("ATH schedule transport fault matrix: 5 classes x 200 distinct intents, no evaluator replay",async()=>{
 const origin="https://fixture.invalid",path="/api/alert_watchers";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const query={id:"q1",type:"query",cust_id:"tenant-a",conditions:{fixture:"stable"}};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const definition=(name,minutes)=>{
   const interval=minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}";
   return {input:{search:{indices:["aella-ser-*"],reference:"q1",aggs:{},
     time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
     trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},
     actions:{},metadata:{name,query_id:"q1",interval:{type:"m",value:minutes},actions:{}}};
 };
 const classes=["lost","abort","post-commit-503","readback-html","readback-schema"];
 let run=null;
 const totals=Object.fromEntries(classes.map(key=>[key,0]));
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url==="/api/queries/q1")return json({data:query});
   assert.equal(url,path+"/"+run.id);
   if(options.method==="GET"){
     if(run.committed&&run.fault==="readback-html")return new Response("<html>changed gateway response</html>",{
       status:200,headers:{"content-type":"text/html"}});
     if(run.committed&&run.fault==="readback-schema")return json({data:{...run.saved,active:"false"}});
     return json({data:run.saved});
   }
   assert.equal(options.method,"PUT");
   run.writes++;
   assert.equal(run.writes,1,"unexpected repeat dispatch");
   const changed=JSON.parse(options.body);
   assert.deepEqual(changed,{name:run.name,conf:JSON.stringify(definition(run.name,8)),cust_id:"tenant-a",
     tenants:["tenant-a"],tenant_grps:[],per_tenant:false,active:false});
   // All five inject faults AFTER recording an upstream state change.
   run.saved={id:run.id,...changed};
   run.committed=true;
   if(run.fault==="lost")throw Error("injected lost response");
   // Inject the same error type delivered by an aborted fetch, without
   // making the regression suite wait 200 real eight-second deadlines.
   if(run.fault==="abort")throw new DOMException("injected fetch abort","AbortError");
   if(run.fault==="post-commit-503")return json({},503);
   return json({});
 };
 try{
   for(const fault of classes){
     for(let sequence=0;sequence<200;sequence++){
       const id=fault+"-"+sequence,name="Fixture "+id;
       run={id,name,fault,writes:0,committed:false,saved:{id,name,conf:JSON.stringify(definition(name,5)),
         cust_id:"tenant-a",tenants:["tenant-a"],tenant_grps:[],per_tenant:false,active:false}};
       const parameters={id,name,query_id:"q1",expected_minutes:5,interval_minutes:8,minimum_hits:2};
       const args={origin,op:{id:"ath.definition.schedule",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
         approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters};
       const plan=await browserRead({...args,nativePlan:true});
       assert.equal(plan.status,"NATIVE_PLAN",id);
       assert.equal(run.writes,0,id);
       const revision=plan.data.query_revision;
       assert.deepEqual(await browserRead({...args,nativeEffect:"fixture-permit",nativeAthQueryRevision:revision}),
         {status:"OUTCOME_UNKNOWN"},id);
       assert.equal(run.writes,1,id);
       run.fault=null;
       // Recovery uses a GET-only observation. No write permit is provided.
       const witness=await browserRead({...args,nativeAthQueryRevision:revision,nativeAthReconcile:true});
       assert.deepEqual(witness,{status:"OK",data:{id,name,active:false,interval_minutes:8,query_revision:revision,
         build_revision:buildDigest,tenant_id:"tenant-a",organization_id:"default-organization"}},id);
       assert.equal(run.writes,1,id);
       // Even a stale old-state preflight must refuse a new attempt.
       const stale=await browserRead({...args,nativePlan:true});
       assert.deepEqual(stale,{status:"CONFLICT"},id);
       assert.equal(run.writes,1,id);
       totals[fault]++;
     }
   }
   assert.deepEqual(totals,Object.fromEntries(classes.map(key=>[key,200])));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("native sensor assignment writes one scoped device and verifies saved policy",async()=>{
 const origin="https://fixture.invalid",path="/api/devices/_assign_policy_to_engine";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const expected={profile_id:"old",policy_group:"group-old"},assignment={profile_id:"new",policy_group:"group-new"};
 const parameters={id:"sensor-1",expected,assignment};
 const args={origin,op:{id:"sensor.profile.assign",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let mode="foreign",saved=expected,writes=0;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url==="/api/devices/sensor-1")return json({data:{engid:"sensor-1",hostname:"fixture-sensor",cust_id:mode==="foreign"?"other":"tenant-a",
     sifter_policy_id:saved.profile_id,sifter_policy:saved.policy_group}});
   if(url==="/api/sifter_policies/new?cust_id=tenant-a")return json({data:{id:"new",cust_id:mode==="foreign-profile"?"other":"tenant-a",dev_conf:"discard"}});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   assert.deepEqual(JSON.parse(options.body),{policy_grp:"group-new",entities:[{engid:"sensor-1",name:"fixture-sensor",data:{
     cust_id:"tenant-a",sifter_policy_id:"new",sifter_policy:"group-new"
   }}]});
   if(mode==="denied")return json({},403);
   if(mode==="ok")saved=assignment;
   return json({});
 };
 try{
   assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   mode="foreign-profile";assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   mode="denied";
   assert.deepEqual(await browserRead({...args,parameters:{...parameters,expected:assignment}}),{status:"CONFLICT"});
   assert.deepEqual(await browserRead({...args,parameters:{...parameters,assignment:expected}}),{status:"UNCHANGED",data:{engid:"sensor-1",...expected,propagation:"NOT_VERIFIED"}});
   assert.equal(writes,0);
   assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).assignSensorProfile,undefined);
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowSensorAssignment:true}),identity.name));
   mode="ok";assert.deepEqual(await proof.assignSensorProfileCandidate(parameters),{status:"OK",data:{engid:"sensor-1",...assignment,propagation:"NOT_VERIFIED"}});
   await lifecycle.dispose();
   assert.deepEqual(await proof.assignSensorProfileCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("native sensor profile creation verifies receiver ownership and saved membership",async()=>{
 const origin="https://fixture.invalid",path="/api/sifter_policies",query="?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const parameters={name:"Fixture profile",receiver_ids:["r1","r2"]};
 const args={origin,op:{id:"sensor.profile.create",path,method:"POST"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant",null,"tenant-a"])),parameters};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let mode="foreign",writes=0,saved;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:mode==="rebound"?{...identity,user_id:"u2"}:identity});
   if(url==="/api/receivers"+query){
     if(mode==="rebind")mode="rebound";
     return json({data:[{id:"r1",cust_id:"tenant-a"},{id:"r2",cust_id:mode==="foreign"?"other":"tenant-a"},...(mode==="ambiguous"?[{id:"r2",cust_id:"tenant-a"}]:[])]});
   }
   if(url===path+query){
     const rows=mode==="duplicate"?[{id:"old",name:parameters.name,cust_id:"tenant-a"}]:
       mode==="list"||mode==="list-foreign"?[{...saved,cust_id:mode==="list"?"tenant-a":"other",dev_conf:"discard"}]:[];
     return json({data:rows});
   }
   if(url===path+"/profile-1"+query)return json({data:{...saved,receiver_ids:mode==="mismatch"?["r1"]:mode==="repeated-readback"?["r1","r1"]:["r2","r1"]}});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{...parameters,cust_id:"tenant-a",type:""});
   if(mode==="denied")return json({},403);
   saved={id:"profile-1",...body};return json({data:{id:saved.id}},201);
 };
 try{
   assert.deepEqual(await browserRead({...args,parameters:{...parameters,receiver_ids:["r1","r1"]}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await browserRead(args),{status:"UPSTREAM_ERROR"});
   mode="rebind";assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});
   mode="ambiguous";assert.deepEqual(await browserRead(args),{status:"NOT_OBSERVED"});
   mode="duplicate";assert.deepEqual(await browserRead(args),{status:"CONFLICT"});assert.equal(writes,0);
   mode="denied";assert.deepEqual(await browserRead(args),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   mode="repeated-readback";assert.deepEqual(await browserRead(args),{status:"OUTCOME_UNKNOWN"});
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin,{allowSensorAssignment:true}).createSensorProfile,undefined);
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowSensorProfileCreate:true}),identity.name));
   mode="ok";assert.deepEqual(await proof.createSensorProfileCandidate(parameters),{status:"OK",data:{id:"profile-1",...parameters}});
   mode="list";
   assert.deepEqual(await proof.inspectInventoryCandidate("sensor.profile.list"),{status:"OK",data:{
     items:[{id:"profile-1",name:parameters.name,type:"",receiver_count:2}],completeness:"unverified"
   }});
   mode="list-foreign";assert.deepEqual(await proof.inspectInventoryCandidate("sensor.profile.list"),{status:"UPSTREAM_ERROR"});
   await lifecycle.dispose();
   assert.deepEqual(await proof.createSensorProfileCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,4);assert.throws(()=>operation(args.op.id));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private watchlist creation verifies typed tenant readback",async()=>{
 const origin="https://fixture.invalid",path="/api/lookups";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={name:"Fixture watchlist",type:"number",values:[1,2]};
 let mode="ok",saved,writes=0;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"/watch-1")return json({data:{...saved,cust_id:mode==="foreign"?"tenant-b":saved.cust_id,values:mode==="mismatch"?[1,1]:[2,1]}});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{...parameters,cust_id:"tenant-a"});
   if(mode==="denied")return json({},403);
   if(mode==="invalid")return json({},422);
   saved={_id:"watch-1",...body};return json({data:{_id:saved._id}},201);
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createWatchlist,undefined);
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowWatchlistCreate:true}),identity.name));
   assert.deepEqual(await proof.createWatchlistCandidate({...parameters,values:[1,"2"]}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.createWatchlistCandidate({...parameters,cust_id:"tenant-b"}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   assert.deepEqual(await proof.createWatchlistCandidate(parameters),{status:"OK",data:{id:"watch-1",name:parameters.name,type:"number",value_count:2}});
   for(const [next,status] of [["foreign","OUTCOME_UNKNOWN"],["mismatch","OUTCOME_UNKNOWN"],["denied","FORBIDDEN"],["invalid","INVALID_INPUT"]]){
     mode=next;
     assert.deepEqual(await proof.createWatchlistCandidate(parameters),{status});
   }
   await lifecycle.dispose();
   assert.deepEqual(await proof.createWatchlistCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,5);
   assert.throws(()=>operation("watchlist.create"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private watchlist rename checks prior name and verifies unchanged entries",async()=>{
 const origin="https://fixture.invalid",target="/api/lookups/watch-1";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={id:"watch-1",expected:"Old name",name:"New name"};
 const initial={_id:parameters.id,name:parameters.expected,type:"number",values:[1,2],cust_id:"tenant-a"};
 let saved=initial,writes=0,mode="foreign";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   assert.equal(url,target);
   if(options.method==="GET")return json({data:mode==="foreign"?{...saved,cust_id:"tenant-b"}:saved});
   assert.equal(options.method,"PUT");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{name:parameters.name,type:"number",values:[1,2],cust_id:"tenant-a"});
   if(mode==="denied")return json({},403);
   saved={_id:parameters.id,...body,values:mode==="mismatch"?[1,3]:[2,1]};
   return json({data:saved});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowWatchlistRename:true}),identity.name));
   assert.deepEqual(await proof.renameWatchlistCandidate(parameters),{status:"FORBIDDEN"});
   mode="ok";
   assert.deepEqual(await proof.renameWatchlistCandidate({...parameters,expected:"Stale name"}),{status:"CONFLICT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await proof.renameWatchlistCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.renameWatchlistCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   saved=initial;mode="ok";
   const data={id:parameters.id,name:parameters.name,type:"number",value_count:2};
   assert.deepEqual(await proof.renameWatchlistCandidate(parameters),{status:"OK",data});
   assert.deepEqual(await proof.renameWatchlistCandidate({...parameters,expected:parameters.name}),{status:"UNCHANGED",data});
   await lifecycle.dispose();
   assert.deepEqual(await proof.renameWatchlistCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
   assert.throws(()=>operation("watchlist.rename"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("configured Watchlist value changes run only through the delta permit",async()=>{
 const origin="https://fixture.invalid";
 const calls=[];
 const page={url:()=>origin,evaluate:async(fn,args)=>{
   assert.equal(fn,evaluateRead);
   calls.push(args);
   return {status:args.nativePlan?"NATIVE_PLAN":"OK"};
 }};
 const proof=createReadProof(page,origin,{allowWatchlistValuesUpdate:true,authorizeWatchlistValuesUpdate:async(parameters,run)=>{
   assert.equal(parameters.mode,"add");
   assert.equal((await run(null,true)).status,"NATIVE_PLAN");
   return run("fixture-effect");
 }});
 assert.deepEqual(await proof.updateWatchlistValues("fixture","binding",{id:"fixture",type:"string",expected:["old"],values:["replacement"]}),
   {status:"INVALID_INPUT"});
 assert.equal(calls.length,0);
 assert.deepEqual(await proof.updateWatchlistValues("fixture","binding",{id:"fixture",type:"string",mode:"add",values:["new"]}),
   {status:"OK"});
 assert.deepEqual(calls.map(({nativePlan,nativeEffect})=>[nativePlan,nativeEffect]),[[true,null],[false,"fixture-effect"]]);
});

test("private watchlist value update checks expected entries and saved values",async()=>{
 const origin="https://fixture.invalid",target="/api/lookups/watch-1";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={id:"watch-1",type:"string",expected:["old","keep"],values:["keep","new"]};
 const initial={_id:parameters.id,name:"Watchlist",type:parameters.type,values:parameters.expected,cust_id:"tenant-a"};
 let saved=initial,writes=0,mode="ok";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   assert.equal(url,target);
   if(options.method==="GET")return json({data:saved});
   assert.equal(options.method,"PUT");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{name:initial.name,type:initial.type,cust_id:initial.cust_id,values:parameters.values});
   if(mode==="denied")return json({},403);
   saved={_id:initial._id,...body,values:mode==="mismatch"?["new","new"]:["new","keep"]};
   return json({data:saved});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowWatchlistValuesUpdate:true}),identity.name));
   assert.deepEqual(await proof.updateWatchlistValuesCandidate({...parameters,values:["new","new"]}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.updateWatchlistValuesCandidate({...parameters,expected:["old","stale"]}),{status:"CONFLICT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await proof.updateWatchlistValuesCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.updateWatchlistValuesCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";saved=initial;
   const data={id:initial._id,name:initial.name,type:initial.type,value_count:2};
   assert.deepEqual(await proof.updateWatchlistValuesCandidate(parameters),{status:"OK",data});
   assert.deepEqual(await proof.updateWatchlistValuesCandidate({...parameters,expected:["new","keep"]}),{status:"UNCHANGED",data});
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateWatchlistValuesCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
   assert.throws(()=>operation("watchlist.values.update"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("native sensor profile clone verifies visible configuration and blocks a masked key",async()=>{
 const origin="https://fixture.invalid",path="/api/sifter_policies",scope="?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const source={id:"source",name:"Original",cust_id:"tenant-a",receiver_ids:["r1"],type:"",
   dev_conf:'{"sensor":{"ids":true,"port":514}}',mt_max_file_size:1024,prefilter_disable:false};
 let mode="masked",writes=0,saved;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"/source"+scope)return json({data:{...source,
     dev_conf:mode==="masked"?'{"tenable":{"is_linking_key_configured":true}}':source.dev_conf}});
   if(url==="/api/receivers"+scope)return json({data:[{id:"r1",cust_id:"tenant-a"}]});
   if(url===path+scope)return json({data:[source]});
   if(url===path+"/copy"+scope)return json({data:{...saved,dev_conf:mode==="mismatch"?
     '{"sensor":{"port":515,"ids":true}}':'{"sensor":{"port":514,"ids":true}}'}});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const {id,name,...settings}=source;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{...settings,name:"Copy"});
   saved={id:"copy",...body};
   return json({data:{id:saved.id}},201);
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowSensorProfileClone:true}),identity.name));
   const parameters={source_id:"source",name:"Copy"};
   assert.deepEqual(await proof.cloneSensorProfileCandidate(parameters),{status:"NOT_OBSERVED"});
   assert.equal(writes,0);
   mode="mismatch";assert.deepEqual(await proof.cloneSensorProfileCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";assert.deepEqual(await proof.cloneSensorProfileCandidate(parameters),{
     status:"OK",data:{id:"copy",...parameters,receiver_count:1}
   });
   await lifecycle.dispose();
   assert.deepEqual(await proof.cloneSensorProfileCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,2);
   assert.throws(()=>operation("sensor.profile.clone"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("receiver create requires native root and verifies saved destination",async()=>{
 const origin="https://fixture.invalid",path="/api/receivers";
 const root={name:"fixture",user_id:"u1",user_role:"root"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location,oldDocument=globalThis.document;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={name:"Lab receiver",type:"json",host:"receiver.example",port:8889,transport:"https"};
 let mode="tenant",writes=0,saved;
 globalThis.location={origin};
 globalThis.document={querySelector:()=>({getAttribute:()=>mode==="saas"?"true":"false"})};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:mode==="tenant"?{...root,user_role:"tenant",cust_id:"tenant-a"}:root});
   if(url===path+"/new-receiver")return json({data:{...saved,port:mode==="mismatch"?8888:saved.port}});
   assert.equal(url,path);
   if(options.method==="GET")return json({data:mode==="duplicate"?[{id:"prior",name:parameters.name}]:[]});
   assert.equal(options.method,"POST");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{name:parameters.name,type:"json",ip:parameters.host,port:parameters.port,dr_name:"",receiver_conf:'{"transport":"https"}'});
   if(mode==="denied")return json({},403);
   saved={id:"new-receiver",...body};
   return json({data:saved},201);
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const newProof=()=>bindNativeIdentity(createReadProof(page,origin,{allowReceiverCreate:true}),root.name);
   assert.deepEqual(await newProof().createReceiverCandidate(parameters),{status:"FORBIDDEN"});
   mode="saas";assert.deepEqual(await newProof().createReceiverCandidate(parameters),{status:"FORBIDDEN"});
   mode="duplicate";assert.deepEqual(await newProof().createReceiverCandidate(parameters),{status:"CONFLICT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await newProof().createReceiverCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await newProof().createReceiverCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(newProof());
   assert.deepEqual(await proof.createReceiverCandidate(parameters),{status:"OK",data:{id:"new-receiver",...parameters}});
   await lifecycle.dispose();
   assert.deepEqual(await proof.createReceiverCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
   assert.throws(()=>operation("receiver.create"));
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;
   if(oldDocument===undefined)delete globalThis.document;else globalThis.document=oldDocument;
 }
});

test("native log source creation verifies saved parser routing and tenant",async()=>{
 const origin="https://fixture.invalid",path="/api/logfwd_ingestion_ports";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={addresses:["192.0.2.1","192.0.2.2"],ingestion_port:6514,parser_port:5523,parser_port_name:"AIX",tls:true,udp:true};
 let saved,writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:saved?[{...saved,cust_id:mode==="foreign"?"other":saved.cust_id}]:[]});
   assert.equal(url,path);assert.equal(options.method,"POST");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{...parameters,_id:"",cust_id:"tenant-a"});
   if(mode==="denied")return json({},403);
   saved={...body,_id:"log-1",addresses:[...body.addresses].reverse()};
   return json({data:saved},201);
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowLogSourceCreate:true}),identity.name));
   assert.deepEqual(await proof.createLogSourceCandidate({...parameters,tls:false}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   assert.deepEqual(await proof.createLogSourceCandidate(parameters),{status:"FORBIDDEN"});
   mode="foreign";assert.deepEqual(await proof.createLogSourceCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   saved=undefined;mode="ok";
   const {addresses,...configuration}=parameters;
   assert.deepEqual(await proof.createLogSourceCandidate(parameters),{status:"OK",data:{id:"log-1",...configuration,address_count:2}});
   assert.deepEqual(await proof.createLogSourceCandidate(parameters),{status:"CONFLICT"});
   await lifecycle.dispose();
   assert.deepEqual(await proof.createLogSourceCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
   assert.throws(()=>operation("log_source.create"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("log source parser update preserves routing fields and verifies saved parser",async()=>{
 const origin="https://fixture.invalid",path="/api/logfwd_ingestion_ports";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={id:"log-1",expected_port:5523,expected_name:"AIX",parser_port:5568,parser_port_name:"Versa"};
 const original={_id:"log-1",cust_id:"tenant-a",addresses:["192.0.2.1"],ingestion_port:514,tls:false,udp:true,
   parser_port:parameters.expected_port,parser_port_name:parameters.expected_name};
 let saved=original,writes=0,mode="foreign";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:[{...saved,cust_id:mode==="foreign"?"other":"tenant-a"}]});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   const expected={...original,parser_port:parameters.parser_port,parser_port_name:parameters.parser_port_name};
   assert.deepEqual(JSON.parse(options.body),[expected]);
   if(mode==="denied")return json({},403);
   saved={...expected,addresses:mode==="mismatch"?["192.0.2.2"]:expected.addresses};
   return json({data:[saved]});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowLogSourceParserUpdate:true}),identity.name));
   assert.deepEqual(await proof.updateLogSourceParserCandidate(parameters),{status:"FORBIDDEN"});
   mode="ok";assert.deepEqual(await proof.updateLogSourceParserCandidate({...parameters,expected_port:5555}),{status:"CONFLICT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await proof.updateLogSourceParserCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.updateLogSourceParserCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   saved=original;mode="ok";
   const {expected_port,expected_name,...data}=parameters;
   assert.deepEqual(await proof.updateLogSourceParserCandidate(parameters),{status:"OK",data});
   assert.deepEqual(await proof.updateLogSourceParserCandidate({...data,expected_port:data.parser_port,expected_name:data.parser_port_name}),{status:"UNCHANGED",data});
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateLogSourceParserCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
   assert.throws(()=>operation("log_source.parser.update"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("native notification update verifies one flag and retains recipients",async()=>{
 const origin="https://fixture.invalid",path="/api/system-config/system_notification";
 const identity={name:"fixture",user_id:"u1",user_role:"root"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={flag:"license_expiring",expected:false,value:true};
 const prior={configuration:{license_expiring:false,dp_disk_space_usage:true},recipient:{use_recipient:true,recipients:["fixture@example.invalid"]}};
 let saved=prior,writes=0,mode="stale";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=all-tenants")return json({data:{key:"system_notification",cust_id:"all-tenants",val_str:JSON.stringify(saved)}});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   const body=JSON.parse(options.body);
   assert.equal(body.key,"system_notification");assert.equal(body.cust_id,"all-tenants");
   const updated=JSON.parse(body.val_str);
   const expected=mode==="recipient"?{...prior,recipient:{...prior.recipient,use_recipient:false}}:
     {...prior,configuration:{...prior.configuration,license_expiring:true}};
   assert.deepEqual(updated,expected);
   if(mode==="denied")return json({},403);
   saved=mode==="mismatch"?{...updated,recipient:{use_recipient:false}}:updated;
   return json({data:{}});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowNotificationFlagUpdate:true}),identity.name));
   assert.deepEqual(await proof.updateNotificationFlagCandidate({...parameters,flag:"recipients"}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.updateNotificationFlagCandidate({...parameters,expected:true}),{status:"CONFLICT"});
   assert.equal(writes,0);
   mode="denied";assert.deepEqual(await proof.updateNotificationFlagCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.updateNotificationFlagCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";saved=prior;
   const data={flag:parameters.flag,value:true};
   assert.deepEqual(await proof.updateNotificationFlagCandidate(parameters),{status:"OK",data});
   assert.deepEqual(await proof.updateNotificationFlagCandidate({...parameters,expected:true}),{status:"UNCHANGED",data});
   mode="recipient";saved=prior;
   assert.deepEqual(await proof.updateNotificationFlagCandidate({flag:"use_recipient",expected:true,value:false}),
     {status:"OK",data:{flag:"use_recipient",value:false}});
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateNotificationFlagCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,4);
   assert.throws(()=>operation("system.notification.flag.update"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("notification recipient update preserves native representation and verifies saved recipients",async()=>{
 const origin="https://fixture.invalid",path="/api/system-config/system_notification";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={expected:["old@example.invalid"],recipients:["new@example.invalid","next@example.invalid"]};
 const config={license_expired:true},arrayMode={configuration:config,recipient:{use_recipient:true,recipients:parameters.expected}};
 let saved=arrayMode,writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:{key:"system_notification",cust_id:"tenant-a",val_str:JSON.stringify(saved)}});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   const body=JSON.parse(options.body),updated=JSON.parse(body.val_str);
   assert.equal(body.cust_id,"tenant-a");
   const expected=mode==="string"?parameters.recipients.join(","):parameters.recipients;
   assert.deepEqual(updated,{configuration:config,recipient:{use_recipient:true,recipients:expected}});
   if(mode==="denied")return json({},403);
   saved=mode==="mismatch"?{...updated,configuration:{license_expired:false}}:updated;
   return json({data:{}});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowNotificationRecipientsUpdate:true}),identity.name));
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate({...parameters,recipients:["invalid"]}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate({...parameters,expected:[]}),{status:"CONFLICT"});
   assert.equal(writes,0);
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.updateNotificationRecipientsCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";saved=arrayMode;
   const result={status:"OK",data:{recipient_count:2}};
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate(parameters),result);
   mode="string";saved={...arrayMode,recipient:{...arrayMode.recipient,recipients:parameters.expected[0]}};
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate(parameters),result);
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate({...parameters,expected:parameters.recipients}),{...result,status:"UNCHANGED"});
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateNotificationRecipientsCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,4);
   assert.throws(()=>operation("system.notification.recipients.update"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

for(const fixture of [
 {type:"private_ip_ranges",field:"cidr",count:"range_count",op:"enrichment.private_ip.add",
   option:"allowPrivateIpAdd",method:"addPrivateIpRangesCandidate",existing:"198.51.100.0/24",entry:"192.0.2.0/24",invalid:"192.0.2.256/24"},
 {type:"dns_tracking",field:"domains",count:"domain_count",op:"enrichment.dns_tracking.add",
   option:"allowDnsTrackingAdd",method:"addDnsTrackingDomainsCandidate",existing:"old.example",entry:"new.example",invalid:"https://new.example"},
]){
test(`${fixture.type} verifies the complete saved tenant list`,async()=>{
 const {type,field,count,op,option,method}=fixture;
 const origin="https://fixture.invalid",path="/api/enrich/"+type;
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={[field]:[fixture.entry]};
 const existing=[fixture.existing];
 let saved=existing,writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:[{cust_id:"tenant-a",[field]:saved}]});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{upsert:[{cust_id:"tenant-a",[field]:[...existing,...parameters[field]]}]});
   if(mode==="denied")return json({},403);
   saved=mode==="mismatch"?parameters[field]:[...body.upsert[0][field]].reverse();
   return new Response("OK",{status:200});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{[option]:true}),identity.name));
   assert.deepEqual(await proof[method]({[field]:[fixture.invalid]}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   assert.deepEqual(await proof[method](parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof[method](parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";saved=existing;
   assert.deepEqual(await proof[method](parameters),{status:"OK",data:{[count]:2,added_count:1}});
   assert.deepEqual(await proof[method](parameters),{status:"UNCHANGED",data:{[count]:2,added_count:0}});
   await lifecycle.dispose();
   assert.deepEqual(await proof[method](parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,3);
   assert.throws(()=>operation(op));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});
}

test("Custom Geo creation checks coordinates and reads back the tenant override",async()=>{
 const origin="https://fixture.invalid",path="/api/enrich/custom_geo";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const parameters={ip:"2001:db8::1",latitude:0,longitude:-40,city:"Fixture"};
 let saved=[],writes=0,mode="denied";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:saved});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   const [body]=JSON.parse(options.body).upsert;
   const country=mode==="country"?{countryName:"Åland",countryCode:"AX "}:{countryName:"",countryCode:""};
   assert.deepEqual(body,{...parameters,cust_id:"tenant-a",latitude:"0",longitude:"-40",...country,region:""});
   if(mode==="denied")return json({},403);
   saved=[{...body,ip:"2001:0db8::1",city:mode==="mismatch"?"Other":body.city}];
   return new Response("OK",{status:200});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowCustomGeoCreate:true}),identity.name));
   assert.deepEqual(await proof.createCustomGeoOverrideCandidate({...parameters,latitude:91}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   assert.deepEqual(await proof.createCustomGeoOverrideCandidate(parameters),{status:"FORBIDDEN"});
   mode="mismatch";assert.deepEqual(await proof.createCustomGeoOverrideCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   saved=[];mode="ok";
   const {ip,latitude,longitude}=parameters;
   assert.deepEqual(await proof.createCustomGeoOverrideCandidate(parameters),{status:"OK",data:{ip,latitude,longitude}});
   assert.deepEqual(await proof.createCustomGeoOverrideCandidate(parameters),{status:"CONFLICT"});
   saved=[];
   mode="country";
   for(const invalid of [{countryName:"Atlantis"},{countryName:"Canada",countryCode:"US"},{countryCode:"CA"}])
     assert.deepEqual(await proof.createCustomGeoOverrideCandidate({...parameters,...invalid}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.createCustomGeoOverrideCandidate({...parameters,countryName:"Åland"}),{status:"OK",data:{ip,latitude,longitude}});
   await lifecycle.dispose();
   assert.deepEqual(await proof.createCustomGeoOverrideCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,4);
   assert.throws(()=>operation("enrichment.custom_geo.create"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("Custom Geo coordinates update checks prior location and preserves metadata",async()=>{
 const origin="https://fixture.invalid",path="/api/enrich/custom_geo";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a"};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=body=>new Response(JSON.stringify(body),{headers:{"content-type":"application/json"}});
 const parameters={ip:"2001:db8::1",expected_latitude:10,expected_longitude:20,latitude:30,longitude:40};
 const initial={ip:"2001:0db8::1",latitude:"10",longitude:"20",city:"Fixture",countryName:"Canada",countryCode:"CA",cust_id:"tenant-a",_id:"prior"};
 let saved=initial,writes=0,mode="mismatch";
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return json({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return json({data:identity});
   if(url===path+"?cust_id=tenant-a")return json({data:[saved]});
   assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
   const body=JSON.parse(options.body),{_id,...fields}=initial;
   if(mode.startsWith("labels")){
     assert.deepEqual(body,{upsert:[{...fields,city:"",region:"Ontario"}]});
   }else if(mode.startsWith("country")){
     const country=mode==="country-clear"?{countryName:"",countryCode:""}:
       {countryName:"Cocos [Keeling] Islands",countryCode:"CC"};
     assert.deepEqual(body,{upsert:[{...fields,...country}]});
   }else assert.deepEqual(body,{upsert:[{...fields,latitude:"30",longitude:"40"}]});
   if(mode==="labels-denied")return new Response(null,{status:403});
   saved={...body.upsert[0]};
   if(mode==="mismatch")saved.city="Unexpected";
   if(mode==="labels-mismatch")saved.longitude="41";
   if(mode==="country-mismatch")saved.countryCode="CA";
   return new Response("OK",{status:200});
 };
 try{
   const page={url:()=>origin+"/home",evaluate:evaluateFixture};
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowCustomGeoUpdate:true}),identity.name));
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate({...parameters,expected_longitude:19}),{status:"CONFLICT"});
   assert.equal(writes,0);
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(parameters),{status:"OUTCOME_UNKNOWN"});
   mode="ok";saved=initial;
   const {ip,latitude,longitude}=parameters,data={ip,latitude,longitude};
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(parameters),{status:"OK",data});
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate({...data,expected_latitude:latitude,expected_longitude:longitude}),{status:"UNCHANGED",data});
   const labeled={ip,latitude:10,longitude:20,expected_latitude:10,expected_longitude:20,
     labels:{city:"",region:"Ontario"},expected_labels:{city:"Fixture",region:""}};
   const labeledData={ip,latitude:10,longitude:20,labels:labeled.labels};
   mode="labels";
   saved=initial;
   for(const invalid of [
     {...labeled,expected_labels:{city:"Fixture"}},
     {...labeled,labels:{city:"\u0000",region:"Ontario"}},
     {...labeled,labels:{...labeled.labels,countryCode:"US"}},
     {...labeled,labels:undefined}
   ])assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(invalid),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate({...labeled,expected_labels:{city:"Other",region:""}}),{status:"CONFLICT"});
   assert.equal(writes,2);
   mode="labels-denied";
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(labeled),{status:"FORBIDDEN"});
   mode="labels-mismatch";
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(labeled),{status:"OUTCOME_UNKNOWN"});
   mode="labels";
   saved=initial;
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(labeled),{status:"OK",data:labeledData});
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate({...labeled,expected_labels:labeled.labels}),{status:"UNCHANGED",data:labeledData});
   const countryEdit={...labeled,labels:{countryName:"Cocos [Keeling] Islands"},expected_labels:{countryName:"Canada"}};
   const countryData={...labeledData,labels:countryEdit.labels};
   for(const [scenario,status] of [["country-save","OK"],["country-mismatch","OUTCOME_UNKNOWN"],["country-clear","OK"]]){
     mode=scenario;
     saved=initial;
     const input=mode==="country-clear"?{...countryEdit,labels:{countryName:""}}:countryEdit;
     assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(input),
       status==="OK"?{status,data:{...countryData,labels:input.labels}}:{status});
   }
   mode="country-save";
   saved=initial;
   for(const [labels,expected_labels,status] of [
     [{countryName:"Atlantis"},{countryName:"Canada"},"INVALID_INPUT"],
     [{countryName:"Cocos [Keeling] Islands"},{countryName:"France"},"CONFLICT"],
     [{countryName:"Canada"},{countryName:"Canada"},"UNCHANGED"]
   ])assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate({...countryEdit,labels,expected_labels}),
     status==="UNCHANGED"?{status,data:{...countryData,labels}}:{status});
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateCustomGeoCoordinatesCandidate(parameters),{status:"AUTH_REQUIRED"});
   assert.equal(writes,8);
   assert.throws(()=>operation("enrichment.custom_geo.coordinates.update"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("connector activation checks identity, tenant, unique native target and saved state",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const row={_id:"connector-1",name:"Collector & Logs",category:"asset",cust_id:"tenant-a",active:false,
   is_collect:true,is_respond:false,type:"fixture",conf:"discard"};
 const parameters={id:row._id,expected_active:false};
 const query="?"+new URLSearchParams({name:row.name,category:row.category,cust_id:row.cust_id});
 let mode,writeCount,stored,loggedIn;
 const reset=value=>{mode=value;writeCount=0;stored={...row};loggedIn=true;};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   if(url==="/api/connectors/"+row._id){
     assert.equal(options.method,"GET");
     return mode==="missing"?response({},404):response({data:stored});
   }
   if(url==="/api/connectors"+query){
     assert.equal(options.method,"GET");
     return response({data:mode==="ambiguous"?[stored,{...stored,_id:"other"}]:[stored]});
   }
   assert.equal(url,"/api/connectors/activate"+query);
   assert.equal(options.method,"PUT");
   assert.equal(options.body,undefined);
   writeCount++;
   if(mode==="denied")return response({},403);
   if(mode==="lost")loggedIn=false;
   if(mode!=="mismatch")stored={...stored,active:true};
   return response({data:"success"});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).activateConnector,undefined);
   assert.throws(()=>operation("connector.activate"));
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin,{allowConnectorActivate:true}),identity.name);
   for(const [scenario,expected,writes] of [
     ["ok","OK",1],["denied","FORBIDDEN",1],["mismatch","OUTCOME_UNKNOWN",1],
     ["lost","OUTCOME_UNKNOWN",1],["ambiguous","CONFLICT",0],["missing","NOT_OBSERVED",0]
   ]){
     reset(scenario);
     const value=await candidate().activateConnectorCandidate(parameters);
     assert.deepEqual(value,expected==="OK"?{status:expected,data:{id:row._id,active:true}}:{status:expected});
     assert.equal(writeCount,writes,scenario);
   }
   reset("ok");
   const bound=candidate();
   assert.deepEqual(await bound.activateConnectorCandidate({...parameters,cust_id:"other"}),{status:"INVALID_INPUT"});
   stored.cust_id="other";
   assert.deepEqual(await bound.activateConnectorCandidate(parameters),{status:"FORBIDDEN"});
   stored={...row,is_respond:true};
   assert.deepEqual(await bound.activateConnectorCandidate(parameters),{status:"FORBIDDEN"});
   stored={...row,active:true};
   assert.deepEqual(await bound.activateConnectorCandidate(parameters),{status:"CONFLICT"});
   assert.deepEqual(await bound.activateConnectorCandidate({...parameters,expected_active:true}),
     {status:"UNCHANGED",data:{id:row._id,active:true}});
   assert.equal(writeCount,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("report schedule uses an approved tenant destination and verifies saved delivery settings",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const address="report@example.invalid";
 const parameters={
   name:"  Weekly review  ",dashboard_id:"dashboard-1",recipients:[address],report_frequency:"weekly",
   week_day:"Monday",report_time_range:"1w",send_time:8.25,utc_offset:60,page_orientation:"l",send_csv:false,table_size:"100"
 };
 let mode,posts,stored,loggedIn;
 const reset=value=>{mode=value;posts=0;stored=null;loggedIn=true;};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   if(url==="/api/custom_objects/dashboard/dashboard-1?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     return response({data:{id:"dashboard-1",object_type:"dashboard",name:"Tenant chart",
       cust_id:mode==="wrong-tenant"?"other":"tenant-a"}});
   }
   if(url==="/api/report-configs"){
     assert.equal(options.method,"POST");
     posts++;
     const {dashboard_id,recipients,...settings}=parameters;
     const body=JSON.parse(options.body);
     assert.deepEqual(body,{...settings,name:"Weekly review",cust_id:"tenant-a",object_list:"REPORT",
       object_data_list:"custom_"+dashboard_id,object_template_name:"Tenant chart",receiver_email:recipients.join(","),
       asset_tag:"",query_id:null,schedule_type:"schedule"});
     if(mode==="denied")return response({},403);
     if(mode==="rejected")return response({},422);
     const {schedule_type,...saved}=body;
     stored={...saved,_id:"report-1"};
     if(mode==="readback")stored.send_time=9;
     if(mode==="lost")loggedIn=false;
     return response({data:{_id:"report-1"}});
   }
   assert.equal(url,"/api/report-configs/report-1");
   assert.equal(options.method,"GET");
   return response({data:stored});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createReportSchedule,undefined);
   assert.throws(()=>operation("report.schedule.create"));
   const approvedReportDestinations=[{cust_id:"tenant-a",email:address},{cust_id:"other",email:"other@example.invalid"}];
   const proof=createReadProof(page,origin,{approvedReportDestinations});
   const candidate=()=>bindNativeIdentity(proof,identity.name);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],
     ["readback","OUTCOME_UNKNOWN",1],["lost","OUTCOME_UNKNOWN",1],["wrong-tenant","FORBIDDEN",0]
   ]){
     reset(scenario);
     const result=await candidate().createReportScheduleCandidate(parameters);
     assert.deepEqual(result,status==="OK"?{status,data:{id:"report-1",name:"Weekly review",
       dashboard_id:"dashboard-1",report_frequency:"weekly"}}:{status});
     assert.equal(posts,count,scenario);
   }
   reset("ok");
   const bound=candidate();
   assert.deepEqual(await bound.createReportScheduleCandidate({...parameters,schedule_type:"run-now"}),{status:"INVALID_INPUT"});
   assert.deepEqual(await bound.createReportScheduleCandidate({...parameters,send_time:8.1}),{status:"INVALID_INPUT"});
   assert.deepEqual(await bound.createReportScheduleCandidate({...parameters,recipients:["other@example.invalid"]}),{status:"FORBIDDEN"});
   assert.equal(posts,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("IDS network update uses native presets and preserves the rest of the sensor profile",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const group={HOME_NET:"[192.168.0.0\\/16,10.0.0.0\\/8,172.16.0.0\\/12]",EXTERNAL_NET:"any",OTHER_NET:"any"};
 const conf={ipport_groups:group,ids:{payload_printable:1},enabled_modules:{module_list:["ids"]}};
 const profile={id:"profile-1",name:"Network sensor",cust_id:"tenant-a",type:"",receiver_ids:["receiver-1"],
   dev_conf:JSON.stringify(conf),prefilter_disable:false,mt_excl_mime:"{}",mt_sig_categories:"{}",mt_max_file_size:10};
 const network=(mode,...cidrs)=>({mode,cidrs});
 const parameters={id:profile.id,expected:{home:network("private"),external:network("any")},
   networks:{home:network("specific","192.0.2.0/24","198.51.100.7"),external:network("public")}};
 const expectedPublic="![192.168.0.0\\/16,10.0.0.0\\/8,172.16.0.0\\/12,169.254.0.0\\/16]";
 let mode,writes,saved,signedIn;
 const reset=value=>{mode=value;writes=0;signedIn=true;saved={...profile};};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:signedIn});
   if(url==="/auth/getcurrentuser")return signedIn?response({data:identity}):response({},401);
   if(url==="/api/sifter_policies/profile-1?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     return response({data:saved});
   }
   assert.equal(url,"/api/sifter_policies/profile-1");
   assert.equal(options.method,"PUT");
   writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{...profile,dev_conf:JSON.stringify({...conf,ipport_groups:{
     ...group,HOME_NET:"[192.0.2.0\\/24,198.51.100.7]",EXTERNAL_NET:expectedPublic
   }})});
   if(mode==="denied")return response({},403);
   saved={...body};
   if(mode==="lost")signedIn=false;
   if(mode==="corrupt")saved.prefilter_disable=true;
   return response({data:{id:body.id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorIdsNetworks,undefined);
   assert.throws(()=>operation("sensor.ids.networks.update"));
   const proof=createReadProof(page,origin,{allowSensorIdsNetworks:true});
   const candidate=()=>bindNativeIdentity(proof,identity.name);
   for(const [scenario,status] of [["ok","OK"],["denied","FORBIDDEN"],["lost","OUTCOME_UNKNOWN"],["corrupt","OUTCOME_UNKNOWN"]]){
     reset(scenario);
     const result=await candidate().updateSensorIdsNetworksCandidate(parameters);
     assert.deepEqual(result,status==="OK"?{status,data:{id:profile.id,networks:parameters.networks,
       propagation:"NOT_VERIFIED"}}:{status});
     assert.equal(writes,1,scenario);
   }
   reset("ok");
   const bound=candidate();
   const update=value=>bound.updateSensorIdsNetworksCandidate(value);
   const inspect=()=>bound.inspectInventoryCandidate("sensor.ids.networks.read",{id:profile.id});
   assert.deepEqual(await inspect(),{status:"OK",data:{id:profile.id,networks:parameters.expected,propagation:"NOT_VERIFIED"}});
   saved.dev_conf=JSON.stringify({ipport_groups:{HOME_NET:"[arbitrary-token]"}});
   assert.deepEqual(await inspect(),{status:"NOT_OBSERVED"});
   saved.dev_conf=JSON.stringify({});
   assert.deepEqual(await inspect(),{status:"OK",data:{id:profile.id,
     networks:{home:network("private"),external:network("public")},propagation:"NOT_VERIFIED"}});
   saved.dev_conf=profile.dev_conf;
   assert.equal((await update({...parameters,expected:parameters.networks})).status,"CONFLICT");
   assert.equal((await update({...parameters,networks:parameters.expected})).status,"UNCHANGED");
   for(const home of [network("specific","192.0.2.0/33"),network("specific","2001:db8::/32"),
     network("specific","192.168.0.0/16","10.0.0.0/8","172.16.0.0/12"),network("private","192.0.2.0/24")]){
     assert.equal((await update({...parameters,networks:{...parameters.networks,home}})).status,"INVALID_INPUT");
   }
   saved.dev_conf=JSON.stringify({...conf,tenable:{is_linking_key_configured:true}});
   assert.equal((await update(parameters)).status,"NOT_OBSERVED");
   saved.cust_id="other";
   assert.equal((await update(parameters)).status,"FORBIDDEN");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("log filter creation resolves the tenant and source, then verifies unassigned rules",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const parameters={name:"  Lab filter  ",cust_id:"tenant-a",source:{value:"syslog",label:"Syslog"},rules:[
   {field:"srcport",type:"number",op:"==",value:[5560]},
   {field:"srcip",type:"ip",op:"matches",value:"2001:db8::/32"},
   {field:"app",type:"string",op:"exists",value:null},
   {field:"known",type:"boolean",op:"!=",value:false}
 ]};
 let mode,posts,stored,signedIn;
 const reset=value=>{mode=value;posts=0;signedIn=true;stored=null;};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:signedIn});
   if(url==="/auth/getcurrentuser")return signedIn?
     response({data:mode==="tenant"?{...identity,user_role:"tenant",cust_id:"tenant-a"}:identity}):response({},401);
   if(url==="/api/tenants?fields=cust_name,cust_id")return response({data:mode==="no-tenant"?[]:[{cust_id:"tenant-a"}]});
   if(url==="/api/log_filter_sources")return response({data:mode==="no-source"?[]:[parameters.source]});
   if(url==="/api/logfwd_filters"){
     assert.equal(options.method,"POST");
     posts++;
     const body=JSON.parse(options.body);
     const useSource=mode!=="no-source-request";
     assert.deepEqual({...body,content:JSON.parse(body.content)},{name:"Lab filter",cust_id:"tenant-a",content:{
       dev_type:useSource?"syslog":"",dev_type_label:useSource?"Syslog":"",rules:{
         srcport:{type:"number",op:"==",value:[5560]},
         srcip:{type:"ip",op:"matches",value:"2001:db8::/32"},
         app:{type:"string",op:"exists",value:""},
         known:{type:"boolean",op:"!=",value:false}
       }
     }});
     if(mode==="deny")return response({},403);
     if(mode==="invalid-native")return response({},422);
     if(mode==="lost")signedIn=false;
     stored={...body,_id:"filter-1",in_use:mode==="assigned"?{connector:["unexpected"]}:"{}"};
     if(mode==="modified")stored.content=JSON.stringify({...JSON.parse(body.content),rules:{}});
     return response({data:{_id:"filter-1"}});
   }
   assert.equal(url,"/api/logfwd_filters/filter-1");
   assert.equal(options.method,"GET");
   return response({data:stored});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createLogFilter,undefined);
   assert.throws(()=>operation("log_filter.create"));
   const proof=createReadProof(page,origin,{allowLogFilterCreate:true});
   const candidate=()=>bindNativeIdentity(proof,identity.name);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["no-source-request","OK",1],["deny","FORBIDDEN",1],
     ["invalid-native","INVALID_INPUT",1],["assigned","OUTCOME_UNKNOWN",1],["modified","OUTCOME_UNKNOWN",1],
     ["lost","OUTCOME_UNKNOWN",1],["no-tenant","NOT_OBSERVED",0],["no-source","NOT_OBSERVED",0],["tenant","FORBIDDEN",0]
   ]){
     reset(scenario);
     const result=await candidate().createLogFilterCandidate(scenario==="no-source-request"?{...parameters,source:null}:parameters);
     assert.deepEqual(result,status==="OK"?{status,data:{id:"filter-1",name:"Lab filter",
       cust_id:"tenant-a",rule_count:4,assigned:false}}:{status});
     assert.equal(posts,count,scenario);
   }
   reset("ok");
   const bound=candidate();
   for(const rules of [[parameters.rules[0],parameters.rules[0]],
     [{...parameters.rules[0],op:"unsupported"}],[{...parameters.rules[1],value:"2001:db8::/129"}],
     [{...parameters.rules[0],field:"__proto__"}]])
     assert.equal((await bound.createLogFilterCandidate({...parameters,rules})).status,"INVALID_INPUT");
   assert.equal((await bound.createLogFilterCandidate({...parameters,attach:"sensor"})).status,"INVALID_INPUT");
   assert.equal(posts,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("Cluster Health rule creation verifies the organization rule and configured action list",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const input={name:"  Cluster red  ",description:"Lab cluster health",enabled:true};
 const path="/api/rules",query="?cust_id=all-tenants";
 const body={...input,name:"Cluster red",category:"Cluster Health",type:"Cluster health is red",
   cust_id:"all-tenants",actions:[]};
 let mode,writes,saved,signedIn;
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const reset=value=>{mode=value;writes=0;saved=null;signedIn=true;};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:signedIn});
   if(url==="/auth/getcurrentuser")return signedIn?response({data:mode==="tenant"?
     {...identity,user_role:"tenant",cust_id:"tenant-a"}:identity}):response({},401);
   if(url===path+query&&options.method==="GET"){
     return response({data:mode==="duplicate"?[{id:"existing",name:body.name}]:[]});
   }
   if(url===path+query){
     assert.equal(options.method,"POST");
     writes++;
     assert.deepEqual(JSON.parse(options.body),mode==="disabled"?{...body,enabled:false}:body);
     if(mode==="deny")return response({},403);
     if(mode==="reject")return response({},422);
     if(mode==="lost")signedIn=false;
     saved={...JSON.parse(options.body),id:"rule-1",org_id:"org-a"};
     if(mode==="other-org")saved.org_id="org-b";
     if(mode==="unexpected-action")saved.actions=[{type:"TYPE_EMAIL"}];
     return response({data:{id:saved.id}});
   }
   assert.equal(url,path+"/rule-1"+query);
   assert.equal(options.method,"GET");
   return response({data:saved});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createClusterHealthRule,undefined);
   assert.throws(()=>operation("system_action.cluster_health.create"));
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin,{allowClusterHealthRuleCreate:true}),identity.name);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["disabled","OK",1],["deny","FORBIDDEN",1],["reject","INVALID_INPUT",1],
     ["other-org","OUTCOME_UNKNOWN",1],["unexpected-action","OUTCOME_UNKNOWN",1],["lost","OUTCOME_UNKNOWN",1],
     ["duplicate","CONFLICT",0],["tenant","FORBIDDEN",0]
   ]){
     reset(scenario);
     const enabled=scenario!=="disabled";
     assert.deepEqual(await candidate().createClusterHealthRuleCandidate({...input,enabled}),
       status==="OK"?{status,data:{id:"rule-1",name:body.name,enabled}}:{status});
     assert.equal(writes,count,scenario);
   }
   reset("ok");
   const bound=candidate();
   assert.equal((await bound.createClusterHealthRuleCandidate({...input,actions:[{type:"TYPE_EMAIL"}]})).status,"INVALID_INPUT");
   assert.equal((await bound.createClusterHealthRuleCandidate({...input,description:"x".repeat(1025)})).status,"INVALID_INPUT");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("Auto Triage rename preserves scope, credentials and operational configuration",async()=>{
 const origin="https://fixture.invalid",path="/api/auto_triage_management";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const feature_type="auto_triage_phishing_email";
 const parameters={id:"triage-1",cust_id:"tenant-a",expected:"Old name",name:"  New name  "};
 const record={_id:parameters.id,org_id:"org-a",tenant_id:"tenant-a",name:"Old name",feature_type,
   disabled:false,status:{state:"success"},conf:{workflow_id:"private-workflow"},credentials:[{credential_id:"private-id"}]};
 let mode,saved,writes,active;
 const reset=scenario=>{mode=scenario;saved=structuredClone(record);writes=0;active=true;};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:identity}):response({},401);
   if(url===path+"?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     if(mode==="missing")return response({data:[]});
     return response({data:[mode==="cross-tenant"?{...saved,tenant_id:"other"}:saved]});
   }
   assert.equal(url,path+"/triage-1");
   assert.equal(options.method,"PUT");
   writes++;
   assert.deepEqual(JSON.parse(options.body),{tenant_id:"tenant-a",feature_type,name:"New name",status:{}});
   if(mode==="denied")return response({},403);
   if(mode==="invalid-native")return response({},422);
   if(mode==="lost")active=false;
   saved.name="New name";
   if(mode==="changed-conf")saved.conf.workflow_id="other-workflow";
   if(mode==="changed-credentials")saved.credentials=[];
   if(mode==="changed-disabled")saved.disabled=true;
   return response({data:saved});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).renameAutoTriage,undefined);
   assert.throws(()=>operation("auto_triage.rename"));
   const bind=()=>bindNativeIdentity(createReadProof(page,origin,{allowAutoTriageRename:true}),identity.name);
   for(const [scenario,status,count] of [["ok","OK",1],["denied","FORBIDDEN",1],["invalid-native","INVALID_INPUT",1],
     ["lost","OUTCOME_UNKNOWN",1],["changed-conf","OUTCOME_UNKNOWN",1],["changed-credentials","OUTCOME_UNKNOWN",1],
     ["changed-disabled","OUTCOME_UNKNOWN",1],["missing","NOT_OBSERVED",0],["cross-tenant","FORBIDDEN",0]]){
     reset(scenario);
     assert.deepEqual(await bind().renameAutoTriageCandidate(parameters),status==="OK"?{status,data:{
       id:parameters.id,cust_id:parameters.cust_id,name:"New name",disabled:false
     }}:{status});
     assert.equal(writes,count,scenario);
   }
   reset("ok");
   const candidate=bind();
   assert.equal((await candidate.renameAutoTriageCandidate({...parameters,expected:"Stale name"})).status,"CONFLICT");
   assert.equal((await candidate.renameAutoTriageCandidate({...parameters,name:"Old name"})).status,"UNCHANGED");
   assert.equal((await candidate.renameAutoTriageCandidate({...parameters,disabled:true})).status,"INVALID_INPUT");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("detection profile writes verify settings and preserve tenant assignments",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const settings={suppression_timeout:12,new_detection_preference:{
   ml:"on","3rd party":"on",rule:{tier1:"on",tier2:"on",experimental:"silent"}
 }};
 const profile={_id:"profile-1",name:"Lab profile",org_id:"org-a",tenants:[],settings};
 const input={id:profile._id,preference:"experimental",expected:"silent",mode:"off"};
 let mode,writes,saved,active;
 const reset=value=>{
   mode=value;
   writes=0;
   saved=value.startsWith("create")?null:structuredClone(profile);
   if(value.startsWith("rename"))saved.tenants=["tenant-b","tenant-a"];
   active=true;
 };
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:mode==="tenant"?
     {...identity,user_role:"tenant",cust_id:"tenant-a"}:identity}):response({},401);
   if(url==="/api/dms/profile"&&options.method==="GET")return response({data:saved?[saved]:[]});
   writes++;
   const body=JSON.parse(options.body);
   if(options.method==="POST"){
     assert.equal(url,"/api/dms/profile");
     assert.deepEqual(body,{name:profile.name});
     if(mode==="create-denied")return response({},403);
     saved=structuredClone(profile);
     if(mode==="create-assigned")saved.tenants=["tenant-a"];
     return response({data:{_id:profile._id}});
   }
   assert.equal(url,"/api/dms/profile_settings");
   assert.equal(options.method,"PUT");
   if(mode.startsWith("rename")){
     assert.deepEqual(body,{_id:profile._id,profile_id:profile._id,name:"Renamed profile",settings});
     if(mode==="rename-conflict")return response({},409);
     saved.name=body.name;
     if(mode==="rename-assignment-changed")saved.tenants=[];
     else saved.tenants.reverse();
     return response({data:{_id:profile._id}});
   }
   assert.deepEqual(body,{_id:profile._id,profile_id:profile._id,name:profile.name,settings:{
     ...settings,new_detection_preference:{...settings.new_detection_preference,rule:{
       ...settings.new_detection_preference.rule,experimental:mode==="to-on"?"on":mode==="to-silent"?"silent":"off"
     }}
   }});
   if(mode==="denied")return response({},403);
   if(mode==="lost")active=false;
   saved.settings=body.settings;
   if(mode==="unexpected")saved.settings.suppression_timeout=0;
   return response({data:{_id:profile._id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createDetectionProfile,undefined);
   assert.equal(createReadProof(page,origin).updateDetectionPreference,undefined);
   assert.equal(createReadProof(page,origin).renameDetectionProfile,undefined);
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin,{
     allowDetectionProfileCreate:true,allowDetectionPreferenceUpdate:true,allowDetectionProfileRename:true
   }),identity.name);
   for(const [scenario,status] of [["create","OK"],["create-assigned","OUTCOME_UNKNOWN"],["create-denied","FORBIDDEN"]]){
     reset(scenario);
     assert.deepEqual(await candidate().createDetectionProfileCandidate({name:" Lab profile "}),
       status==="OK"?{status,data:{id:profile._id,name:profile.name,tenant_count:0}}:{status});
     assert.equal(writes,1);
   }
   for(const [scenario,status,count] of [["ok","OK",1],["denied","FORBIDDEN",1],["lost","OUTCOME_UNKNOWN",1],
     ["unexpected","OUTCOME_UNKNOWN",1],["tenant","FORBIDDEN",0]]){
     reset(scenario);
     assert.deepEqual(await candidate().updateDetectionPreferenceCandidate(input),status==="OK"?
       {status,data:{id:profile._id,preference:input.preference,mode:input.mode,tenant_count:0}}:{status});
     assert.equal(writes,count);
   }
   for(const [scenario,requested,baseline] of [["to-on","on","silent"],["to-silent","silent","off"]]){
     reset(scenario);
     saved.settings.new_detection_preference.rule.experimental=baseline;
     assert.deepEqual(await candidate().updateDetectionPreferenceCandidate({...input,expected:baseline,mode:requested}),
       {status:"OK",data:{id:profile._id,preference:input.preference,mode:requested,tenant_count:0}});
     assert.equal(writes,1);
   }
   const rename={id:profile._id,expected:profile.name,name:" Renamed profile "};
   for(const [scenario,status] of [["rename","OK"],["rename-conflict","CONFLICT"],["rename-assignment-changed","OUTCOME_UNKNOWN"]]){
     reset(scenario);
     assert.deepEqual(await candidate().renameDetectionProfileCandidate(rename),status==="OK"?
       {status,data:{id:profile._id,name:"Renamed profile",tenant_count:2}}:{status});
     assert.equal(writes,1);
   }
   reset("ok");
   const bound=candidate();
   assert.equal((await bound.renameDetectionProfileCandidate({...rename,expected:"stale"})).status,"CONFLICT");
   assert.equal((await bound.renameDetectionProfileCandidate({...rename,name:profile.name})).status,"UNCHANGED");
   assert.equal((await bound.renameDetectionProfileCandidate({...rename,name:"Default Profile"})).status,"INVALID_INPUT");
   assert.equal((await bound.createDetectionProfileCandidate({name:profile.name})).status,"CONFLICT");
   assert.equal((await bound.updateDetectionPreferenceCandidate({...input,expected:"on"})).status,"CONFLICT");
   assert.equal((await bound.updateDetectionPreferenceCandidate({...input,mode:"silent"})).status,"UNCHANGED");
   assert.equal((await bound.updateDetectionPreferenceCandidate({...input,mode:"arbitrary"})).status,"INVALID_INPUT");
   saved.tenants=["tenant-a"];
   assert.equal((await bound.updateDetectionPreferenceCandidate(input)).status,"FORBIDDEN");
   saved.tenants=[];
   saved.name="Default Profile";
   assert.equal((await bound.renameDetectionProfileCandidate(rename)).status,"FORBIDDEN");
   assert.equal((await bound.updateDetectionPreferenceCandidate(input)).status,"FORBIDDEN");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("saved query test uses native execution and returns scoped match evidence only",async()=>{
 const origin="https://fixture.invalid",path="/api/queries/_test";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const end=Math.floor(Date.now()/1000)*1000,start=end-60000;
 const parameters={id:"query-1",start,end};
 const conditions={modifier:"or",conditions:[{modifier:"and",conditions:[
   {field:"event_type",type:"string",op:"==",value:["fixture-event"]}
 ]}]};
 const query={name:"Lab query",id:parameters.id,cust_id:"tenant-a",type:"query",conditions};
 let mode,executions,active;
 const reset=value=>{mode=value;executions=0;active=true;};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:identity}):response({},401);
   if(url==="/api/queries/query-1"){
     assert.equal(options.method,"GET");
     if(mode==="missing")return response({},404);
     if(mode==="cross-tenant")return response({data:{...query,cust_id:"other"}});
     if(mode==="unsupported")return response({data:{...query,conditions:{modifier:"or",conditions:[]}}});
     if(mode==="extra-group")return response({data:{...query,conditions:{...conditions,negated:true}}});
     if(mode==="extra-branch"||mode==="extra-leaf"||mode==="changed-condition"&&executions){
       const changed=structuredClone(conditions);
       if(mode==="extra-branch")changed.conditions[0].negated=true;
       else if(mode==="extra-leaf")changed.conditions[0].conditions[0].negated=true;
       else changed.conditions[0].conditions[0].value=["changed-event"];
       return response({data:{...query,conditions:changed}});
     }
     if(mode==="changed-source"&&executions)return response({data:{...query,data_source:["other"]}});
     if(mode==="post-denied"&&executions)return response({},403);
     if(mode==="post-missing"&&executions)return response({},404);
     if(mode==="post-foreign"&&executions)return response({data:{...query,cust_id:"other"}});
     if(mode==="post-reordered"&&executions)return response({data:{conditions,type:query.type,cust_id:query.cust_id,id:query.id,name:query.name}});
     return response({data:query});
   }
   assert.equal(url,path);
   assert.equal(options.method,"POST");
   executions++;
   assert.deepEqual(JSON.parse(options.body),{type:"query",cust_id:"tenant-a",data_source:["aella-ser-*"],
     time_range:{type:"absolute",from:start/1000,to:end/1000},conditions,limit:1});
   if(mode==="denied")return response({},403);
   if(mode==="lost")active=false;
   if(mode==="zero")return response({data:{total:0,results:[]}});
   if(mode==="partial")return response({data:{total:7,results:[]}});
   const row={tenantid:mode==="wrong-row"?"other":"tenant-a",event_type:"fixture-event",
     timestamp:mode==="outside-window"?end+1:start,secret:"discard"};
   return response({data:{total:7,results:[{_source:row}]}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin),identity.name);
   assert.throws(()=>operation("query.saved.test"));
   for(const [scenario,status,count] of [["ok","OK",1],["zero","OK",1],["denied","FORBIDDEN",1],["lost","AUTH_REQUIRED",1],
     ["partial","UPSTREAM_ERROR",1],["wrong-row","FORBIDDEN",1],["outside-window","UPSTREAM_ERROR",1],
     ["missing","NOT_OBSERVED",0],["unsupported","DEFINITION_UNSUPPORTED",0],["cross-tenant","FORBIDDEN",0],
     ["extra-group","DEFINITION_UNSUPPORTED",0],["extra-branch","DEFINITION_UNSUPPORTED",0],["extra-leaf","DEFINITION_UNSUPPORTED",0],
     ["changed-condition","NOT_OBSERVED",1],["changed-source","NOT_OBSERVED",1],["post-denied","FORBIDDEN",1],
     ["post-missing","NOT_OBSERVED",1],["post-foreign","FORBIDDEN",1],["post-reordered","OK",1]]){
     reset(scenario);
     const actual=await candidate().inspectInventoryCandidate("query.saved.test",parameters);
     assert.deepEqual(actual,status==="OK"?{status,data:{id:parameters.id,window_start:start,window_end:end,
       reported_total:scenario==="zero"?0:7,match_observed:scenario!=="zero",completeness:"unverified"}}:{status});
     assert.equal(executions,count,scenario);
   }
   reset("ok");
   const inspect=args=>candidate().inspectInventoryCandidate("query.saved.test",args);
   assert.equal((await inspect({...parameters,conditions})).status,"INVALID_INPUT");
   assert.equal((await inspect({...parameters,start:end-3600001})).status,"INVALID_INPUT");
   assert.equal(executions,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("syslog verification checks the parser and normalized sample without releasing raw data",async()=>{
 const origin="https://fixture.invalid",path="/api/queries/_test";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const end=Math.floor(Date.now()/1000)*1000,start=end-60000;
 const parameters={source:"fixture_source",parser:"fixture_parser",event_type:"fixture_event",start,end};
 const pairs=[["msg_origin.source",parameters.source],["msg_origin.processor.type","log_forwarder"],
   ["msg_origin.processor.name",parameters.parser],["event_type",parameters.event_type]];
 const nativeConditions={modifier:"or",conditions:[{modifier:"and",conditions:pairs.map(([field,value])=>
   ({field,type:"string",op:"==",value:[value]}))}]};
 let mode,calls,active;
 const reset=value=>{mode=value;calls=0;active=true;};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:identity}):response({},401);
   assert.equal(url,path);
   assert.equal(options.method,"POST");
   calls++;
   const errors=mode.startsWith("errors-");
   const expectedConditions=errors?{modifier:"or",conditions:[{modifier:"and",conditions:[
     ...nativeConditions.conditions[0].conditions.slice(0,-1),{field:"parser_err_msg",type:"string",op:"exists"}
   ]}]}:nativeConditions;
   assert.deepEqual(JSON.parse(options.body),{type:"query",cust_id:identity.cust_id,data_source:["aella-syslog-*"],
     time_range:{type:"absolute",from:start/1000,to:end/1000},conditions:expectedConditions,limit:1});
   if(mode==="denied")return response({},403);
   if(mode==="lost")active=false;
   if(mode==="empty"||mode==="errors-none")return response({data:{total:0,results:[]}});
   const row={tenantid:mode==="cross-tenant"?"other":identity.cust_id,timestamp:start,event_type:parameters.event_type,
     msg_origin:{source:parameters.source,processor:{type:"log_forwarder",name:mode==="wrong-parser"?"other":parameters.parser}},
     message:"original log must be discarded",...(mode==="parse-error"?{parser_err_msg:"private diagnostics"}:{})};
   if(errors){
     delete row.event_type;
     if(mode==="errors-observed")row.parser_err_msg="private error detail";
     if(mode==="errors-empty-field")row.parser_err_msg="";
   }
   return response({data:{total:12,results:[{_source:row}]}});

 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin),identity.name);
   assert.throws(()=>operation("ingestion.syslog.verify"));
   for(const [scenario,sample] of [["match","normalized_match"],["parse-error","parser_error"],["empty","not_observed"]]){
     reset(scenario);
     assert.deepEqual(await candidate().inspectInventoryCandidate("ingestion.syslog.verify",parameters),
       {status:"OK",data:{window_start:start,window_end:end,reported_total:scenario==="empty"?0:12,
         completeness:"unverified",sample}});
     assert.equal(calls,1);
   }
   for(const [scenario,status] of [["cross-tenant","UPSTREAM_ERROR"],["wrong-parser","UPSTREAM_ERROR"],
     ["denied","FORBIDDEN"],["lost","AUTH_REQUIRED"]]){
     reset(scenario);
     assert.deepEqual(await candidate().inspectInventoryCandidate("ingestion.syslog.verify",parameters),{status});
     assert.equal(calls,1);
   }
   const {event_type,...errorParameters}=parameters;
   for(const [scenario,sample] of [["errors-observed","parser_error"],["errors-empty-field","empty_error_field"],
     ["errors-none","not_observed"],["errors-missing-field",null]]){
     reset(scenario);
     const result=await candidate().inspectInventoryCandidate("ingestion.syslog.errors",errorParameters);
     assert.deepEqual(result,sample?{status:"OK",data:{window_start:start,window_end:end,
       reported_total:sample==="not_observed"?0:12,completeness:"unverified",sample}}:{status:"UPSTREAM_ERROR"});
     assert.equal(calls,1);
   }
   reset("match");
   assert.deepEqual(await candidate().inspectInventoryCandidate("ingestion.syslog.errors",parameters),{status:"INVALID_INPUT"});
   assert.deepEqual(await candidate().inspectInventoryCandidate("ingestion.syslog.verify",
     {...parameters,data_source:["other-index"]}),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("adding log source addresses preserves routing and verifies the full saved address set",async()=>{
 const origin="https://fixture.invalid",path="/api/logfwd_ingestion_ports";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const row={_id:"source-1",cust_id:"tenant-a",addresses:["192.0.2.2","2001:db8::1"],ingestion_port:514,
   tls:false,udp:true,parser_port:5523,parser_port_name:"AIX"};
 const input={id:row._id,expected:["2001:0db8:0:0:0:0:0:1","192.0.2.2"],addresses:["192.0.2.3"]};
 let mode,writes,saved,active;
 const reset=value=>{mode=value;writes=0;saved=structuredClone(row);active=true;};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:identity}):response({},401);
   if(url===path+"?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     return response({data:[saved]});
   }
   assert.equal(url,path);
   assert.equal(options.method,"PUT");
   writes++;
   const payload=JSON.parse(options.body);
   assert.deepEqual(payload,[{...row,addresses:[...row.addresses,"192.0.2.3"]}]);
   if(mode==="denied")return response({},403);
   if(mode==="lost")active=false;
   saved={...payload[0],addresses:["192.0.2.3","2001:0db8::1","192.0.2.2"]};
   if(mode==="route-changed")saved.parser_port++;
   if(mode==="missing-address")saved.addresses.pop();
   return response({data:[saved]});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).addLogSourceAddresses,undefined);
   assert.throws(()=>operation("log_source.addresses.add"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const candidate=()=>lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowLogSourceAddressesAdd:true}),identity.name));
   for(const [scenario,status] of [["ok","OK"],["denied","FORBIDDEN"],["lost","OUTCOME_UNKNOWN"],
     ["route-changed","OUTCOME_UNKNOWN"],["missing-address","OUTCOME_UNKNOWN"]]){
     reset(scenario);
     assert.deepEqual(await candidate().addLogSourceAddressesCandidate(input),status==="OK"?
       {status,data:{id:row._id,address_count:3,added_count:1}}:{status});
     assert.equal(writes,1,scenario);
   }
   reset("ok");
   const bound=candidate();
   assert.deepEqual(await bound.addLogSourceAddressesCandidate({...input,addresses:["2001:0db8::1"]}),
     {status:"UNCHANGED",data:{id:row._id,address_count:2,added_count:0}});
   assert.equal((await bound.addLogSourceAddressesCandidate({...input,expected:["192.0.2.2"]})).status,"CONFLICT");
   for(const addresses of [["Any"],["192.0.2.0/24"],["2001:db8::1","2001:0db8::1"]])
     assert.equal((await bound.addLogSourceAddressesCandidate({...input,addresses})).status,"INVALID_INPUT");
   saved.addresses=["Any"];
   assert.equal((await bound.addLogSourceAddressesCandidate(input)).status,"CONFLICT");
   saved.cust_id="other";
   assert.equal((await bound.addLogSourceAddressesCandidate(input)).status,"FORBIDDEN");
   await lifecycle.dispose();
   assert.equal((await bound.addLogSourceAddressesCandidate(input)).status,"AUTH_REQUIRED");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("built-in parser activation checks native success and stable identity without resending parser code",async()=>{
 const origin="https://fixture.invalid",path="/api/connector-dl/api/v1/parsers";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const query="?org_id=org-a&cust_id=tenant-a";
 const input={id:"modular_builtin_conf-1",cust_id:"tenant-a",expected:"inactive"};
 const record={id:input.id,org_id:"org-a",cust_id:"tenant-a",mode:"modular",type:"built-in",
   parser_name:"Fixture parser",version:"1.0",parser_conf_id:"conf-1",status:"inactive",config_json:{private:"discard"}};
 let mode,writes,saved,active,expectedInput;
 const reset=value=>{
   mode=value;writes=0;active=true;saved={...record};expectedInput=input;
   if(mode==="legacy"){
     saved={...saved,id:"legacy_builtin_fixture",mode:"legacy",port:5523};
     expectedInput={...input,id:saved.id};
   }
 };
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:mode==="tenant"?
     {...identity,user_role:"tenant",cust_id:"tenant-a"}:identity}):response({},401);
   if(url===path+"/"+expectedInput.id+query){
     assert.equal(options.method,"GET");
     return mode==="missing"?response({},404):response(saved);
   }
   assert.equal(url,path+"/bulk"+query);
   assert.equal(options.method,"PUT");
   writes++;
   assert.deepEqual(JSON.parse(options.body),[{parser_id:expectedInput.id,data:{
     org_id:"org-a",cust_id:"tenant-a",type:"built-in",mode:saved.mode,parser_name:record.parser_name,version:"1.0",status:"active"
   }}]);
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},400);
   if(mode==="lost")active=false;
   if(mode==="failed-item")return response({results:[{status:"failed",error:"private details"}],
     summary:{total:1,success_count:0,failure_count:1}});
   if(mode!=="not-active")saved={...saved,id:mode==="legacy"?saved.id:"new-parser-id",status:"active"};
   if(mode==="wrong-config")saved.parser_conf_id="other-conf";
   return response({results:[{status:"success",data:{id:saved.id}}],
     summary:{total:1,success_count:1,failure_count:0}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).activateBuiltinParser,undefined);
   assert.throws(()=>operation("parser.builtin.activate"));
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin,{allowBuiltinParserActivate:true}),identity.name);
   for(const [scenario,status,count] of [["success","OK",1],["legacy","OK",1],["denied","FORBIDDEN",1],
     ["rejected","INVALID_INPUT",1],["lost","OUTCOME_UNKNOWN",1],["failed-item","OUTCOME_UNKNOWN",1],
     ["wrong-config","OUTCOME_UNKNOWN",1],["not-active","OUTCOME_UNKNOWN",1],["missing","NOT_OBSERVED",0],
     ["tenant","FORBIDDEN",0]]){
     reset(scenario);
     assert.deepEqual(await candidate().activateBuiltinParserCandidate(expectedInput),status==="OK"?{status,data:{
       id:scenario==="legacy"?expectedInput.id:"new-parser-id",cust_id:"tenant-a",mode:scenario==="legacy"?"legacy":"modular",
       status:"active",propagation:"NOT_VERIFIED"
     }}:{status});
     assert.equal(writes,count,scenario);
   }
   reset("success");
   const bound=candidate();
   assert.equal((await bound.activateBuiltinParserCandidate({...input,config_json:{}})).status,"INVALID_INPUT");
   assert.equal((await bound.activateBuiltinParserCandidate({...input,cust_id:"all-tenants"})).status,"INVALID_INPUT");
   saved={...record,cust_id:"other"};
   assert.equal((await bound.activateBuiltinParserCandidate(input)).status,"FORBIDDEN");
   saved={...record,type:"custom"};
   assert.equal((await bound.activateBuiltinParserCandidate(input)).status,"FORBIDDEN");
   saved={...record,id:"active-id",status:"active"};
   assert.equal((await bound.activateBuiltinParserCandidate(input)).status,"CONFLICT");
   assert.deepEqual(await bound.activateBuiltinParserCandidate({...input,expected:"active"}),
     {status:"UNCHANGED",data:{id:"active-id",cust_id:"tenant-a",mode:"modular",status:"active",propagation:"NOT_VERIFIED"}});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("custom traffic application creation verifies native criteria and no assignments",async()=>{
 const origin="https://fixture.invalid",path="/api/user_apps";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const http={app_name:" Test app ",cust_id:"tenant-a",proto:"https",attribute:"common_name",
   operate:"ends_with",pattern:"example.invalid",is_src:false,src_ip:"any",dst_ip:"any",dst_port:"any"};
 const transport={app_name:"Test app",cust_id:"tenant-a",proto:"udp",is_src:false,
   src_ip:"192.0.2.0/24",dst_ip:"any",dst_port:"1514"};
 let mode,writes,saved,input;
 const reset=value=>{mode=value;writes=0;saved=null;input=mode==="udp"?transport:http;};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:mode==="tenant"?
     {...identity,user_role:"tenant",cust_id:"tenant-a"}:identity});
   if(url==="/api/tenants?fields=cust_name,cust_id")return response({data:mode==="missing-tenant"?[]:[{cust_id:"tenant-a"}]});
   if(url===path+"?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     return response({data:mode==="duplicate"?[{app_name:"Test app",cust_id:"tenant-a"}]:[]});
   }
   if(url===path){
     assert.equal(options.method,"POST");
     writes++;
     const body=JSON.parse(options.body);
     assert.deepEqual(body,{...input,app_name:"Test app"});
     if(mode==="denial")return response({},403);
     if(mode==="invalid")return response({},422);
     saved={...body,_id:"app-1",app_id:20027,org_id:"org-a",in_use:[]};
     if(mode==="assigned")saved.in_use=["unexpected group"];
     if(mode==="drift")saved.pattern="changed";
     return response({data:{_id:saved._id}});
   }
   assert.equal(url,path+"/app-1?cust_id=tenant-a");
   assert.equal(options.method,"GET");
   return response({data:saved});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createTrafficApplication,undefined);
   assert.throws(()=>operation("traffic.application.create"));
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin,{allowTrafficApplicationCreate:true}),identity.name);
   for(const [scenario,status,count] of [["https","OK",1],["udp","OK",1],["denial","FORBIDDEN",1],
     ["invalid","INVALID_INPUT",1],["assigned","OUTCOME_UNKNOWN",1],["drift","OUTCOME_UNKNOWN",1],
     ["duplicate","CONFLICT",0],["tenant","FORBIDDEN",0],["missing-tenant","NOT_OBSERVED",0]]){
     reset(scenario);
     assert.deepEqual(await candidate().createTrafficApplicationCandidate(input),status==="OK"?
       {status,data:{id:"app-1",app_id:20027,app_name:"Test app",cust_id:"tenant-a",proto:input.proto,assigned:false}}:{status});
     assert.equal(writes,count,scenario);
   }
   reset("https");
   const bound=candidate();
   for(const invalid of [{...http,attribute:"uri"},{...http,dst_port:"443"},{...http,attach:"sensor-1"},
     {...transport,dst_port:"65536"},{...transport,src_ip:"192.0.2.0/33"}])
     assert.equal((await bound.createTrafficApplicationCandidate(invalid)).status,"INVALID_INPUT");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("traffic group creation and updates verify tenant-visible applications and complete membership",async()=>{
 const origin="https://fixture.invalid",path="/api/traffic_filter_tags",scope="?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=value=>createHash("sha256").update(value).digest("hex");
 const input={name:" New group ",cust_id:"tenant-a",apps:["1","20027"]};
 const original={_id:"group-1",name:"Old group",cust_id:"tenant-a",org_id:"org-a",system:false,apps:["1"],in_use:[]};
 const update={...input,id:original._id,expected:{name:original.name,apps:original.apps}};
 let mode,writes,stored,active;
 const reset=value=>{
   mode=value;writes=0;active=true;
   stored=value.startsWith("update")?structuredClone(original):null;
   if(mode==="update-assigned")stored.in_use=["sensor-profile"];
   if(mode==="update-cross-tenant")stored.cust_id="other";
 };
 const response=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assertFixtureRedirect(url,options);
   assert.equal(options.credentials,"same-origin");
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return active?response({data:mode==="tenant"?
     {...identity,user_role:"tenant",cust_id:"tenant-a"}:identity}):response({},401);
   if(url==="/api/tenants?fields=cust_name,cust_id")return response({data:mode==="missing-tenant"?[]:[{cust_id:"tenant-a"}]});
   if(url==="/api/app_list"+scope){
     assert.equal(options.method,"GET");
     return response({data:mode==="missing-app"?{"1":"HTTP"}:{"1":"HTTP","20027":"Custom app"}});
   }
   if(url===path+"/"+original._id+scope&&options.method==="GET")return stored?response({data:stored}):response({},404);
   if(mode.startsWith("update")){
     assert.equal(url,path+"/"+original._id+scope);
     assert.equal(options.method,"PUT");
   }else{
     assert.equal(url,path);
     assert.equal(options.method,"POST");
   }
   writes++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{...input,name:"New group"});
   if(mode==="denied"||mode==="update-denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="lost")active=false;
   stored={...original,...body,apps:[...body.apps].reverse()};
   if(mode==="incomplete")stored.apps.pop();
   if(mode==="update-unexpected-usage")stored.in_use=["sensor-profile"];
   return response({data:{_id:original._id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createTrafficGroup,undefined);
   assert.equal(createReadProof(page,origin).updateTrafficGroup,undefined);
   assert.throws(()=>operation("traffic.group.create"));
   assert.throws(()=>operation("traffic.group.update"));
   const candidate=()=>bindNativeIdentity(createReadProof(page,origin,{
     allowTrafficGroupCreate:true,allowTrafficGroupUpdate:true
   }),identity.name);
   const expected={id:original._id,name:"New group",cust_id:"tenant-a",app_count:2,assigned:false};
   for(const [scenario,status,count] of [["create","OK",1],["denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],
     ["lost","OUTCOME_UNKNOWN",1],["incomplete","OUTCOME_UNKNOWN",1],["missing-app","NOT_OBSERVED",0],
     ["missing-tenant","NOT_OBSERVED",0],["tenant","FORBIDDEN",0]]){
     reset(scenario);
     assert.deepEqual(await candidate().createTrafficGroupCandidate(input),status==="OK"?{status,data:expected}:{status});
     assert.equal(writes,count,scenario);
   }
   for(const [scenario,status,count] of [["update","OK",1],["update-denied","FORBIDDEN",1],
     ["update-unexpected-usage","OUTCOME_UNKNOWN",1],["update-assigned","FORBIDDEN",0],["update-cross-tenant","FORBIDDEN",0]]){
     reset(scenario);
     assert.deepEqual(await candidate().updateTrafficGroupCandidate(update),status==="OK"?{status,data:expected}:{status});
     assert.equal(writes,count,scenario);
   }
   reset("update");
   const bound=candidate();
   assert.equal((await bound.updateTrafficGroupCandidate({...update,expected:{...update.expected,name:"stale"}})).status,"CONFLICT");
   assert.equal((await bound.updateTrafficGroupCandidate({...update,name:original.name,apps:original.apps})).status,"UNCHANGED");
   assert.equal((await bound.createTrafficGroupCandidate({...input,apps:["1","1"]})).status,"INVALID_INPUT");
   assert.equal((await bound.createTrafficGroupCandidate({...input,attach:"sensor-profile"})).status,"INVALID_INPUT");
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("email recipient creation uses native tenant scope and verifies the stored destination",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={name:" Alert mailbox ",email:"alerts@example.invalid",timezone:"Asia/Tokyo"};
 const body={name:"Alert mailbox",type:"email",param:request.email,cust_id:"tenant-a",timezone:request.timezone};
 const row={...body,_id:"recipient-1",org_id:"org-a"};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,posts,stored,role;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:{...identity,user_role:role}});
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(url==="/api/alert_recipients?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     if(mode==="read-denied")return response({},403);
     const rows=stored?[stored]:mode==="duplicate"?[row]:mode==="foreign"?[{...row,org_id:"org-b"}]:[];
     return response({data:rows});
   }
   assert.equal(url,"/api/alert_recipients");
   assert.equal(options.method,"POST");
   posts++;
   const input=JSON.parse(options.body);
   const {timezone,...withoutTimezone}=body;
   assert.deepEqual(input,mode==="no-timezone"?withoutTimezone:body);
   if(mode==="write-denied")return response({},403);
   if(mode==="write-invalid")return response({},422);
   stored={...input,_id:row._id,org_id:row.org_id};
   if(mode==="wrong-destination")stored.param="other@example.invalid";
   if(mode==="wrong-timezone")stored.timezone="UTC";
   if(mode==="session-change")role="partner";
   return response({data:{_id:row._id}},201);
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createEmailRecipient,undefined);
   assert.throws(()=>operation("recipient.email.create"));
   const proof=createReadProof(page,origin,{allowEmailRecipientCreate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).createEmailRecipientCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["no-timezone","OK",1],["duplicate","CONFLICT",0],["foreign","OUTCOME_UNKNOWN",0],
     ["read-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],["write-invalid","INVALID_INPUT",1],
     ["wrong-destination","OUTCOME_UNKNOWN",1],["wrong-timezone","OUTCOME_UNKNOWN",1],
     ["session-change","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     posts=0;
     stored=null;
     role="tenant";
     const {timezone,...withoutTimezone}=request;
     assert.deepEqual(await invoke(mode==="no-timezone"?withoutTimezone:request),status==="OK"?
       {status,data:{id:row._id,name:row.name,type:"email"}}:{status});
     assert.equal(posts,count,scenario);
   }
   mode="ok";
   posts=0;
   role="tenant";
   for(const invalid of [
     {...request,cust_id:"tenant-b"},{...request,type:"webhook"},{...request,email:"alerts@example.invalid,cc@example.invalid"},
     {...request,timezone:"+01:00"},{...request,timezone:"Unknown/Zone"},{...request,name:"x".repeat(51)}
   ])assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   role="root";
   assert.deepEqual(await invoke(request),{status:"FORBIDDEN"});
   assert.equal(posts,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;
   else globalThis.location=previousLocation;
 }
});

test("AD connector test resolves the saved target and projects only connectivity",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const row={_id:"ad-1",name:"Directory & Logs",category:"asset",cust_id:"tenant-a",org_id:"org-a",active:true,
   is_collect:true,is_respond:false,type:"ad",run_on:"sensor-1",conf:"private configuration"};
 const parameters={id:row._id};
 const detail="/api/connectors/"+row._id;
 const target={name:row.name,category:row.category,cust_id:row.cust_id};
 const list="/api/connectors?"+new URLSearchParams(target);
 const run="/api/connectors/connection_test?"+new URLSearchParams({...target,type:"ad",id:row._id});
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,tests,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   assert.equal(options.method,"GET");
   assert.equal(options.body,undefined);
   if(url===detail){
     if(mode==="missing")return response({},404);
     if(mode==="wrong-tenant")return response({data:{...row,cust_id:"tenant-b"}});
     if(mode==="wrong-type")return response({data:{...row,type:"custom"}});
     if(mode==="changed"&&tests)return response({data:{...row,run_on:"sensor-2"}});
     return response({data:row});
   }
   if(url===list){
     if(mode==="ambiguous")return response({data:[row,{...row,_id:"ad-2"}]});
     if(mode==="mismatch")return response({data:[{...row,run_on:"sensor-2"}]});
     return response({data:[row]});
   }
   assert.equal(url,run);
   tests++;
   if(mode==="denied")return response({},403);
   if(mode==="expired")loggedIn=false;
   if(mode==="interrupted")throw Error("fixture connection interrupted");
   const status=mode==="failed"?401:mode==="missing-result"?undefined:200;
   return response({data:{status,log:"private LDAP response",msg:"private destination"}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).testAdConnector,undefined);
   assert.throws(()=>operation("connector.ad.test"));
   const proof=createReadProof(page,origin,{allowAdConnectorTest:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).testAdConnectorCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["failed","OK",1],["denied","FORBIDDEN",1],["expired","OUTCOME_UNKNOWN",1],
     ["missing-result","OUTCOME_UNKNOWN",1],["changed","OUTCOME_UNKNOWN",1],["interrupted","OUTCOME_UNKNOWN",1],
     ["wrong-tenant","FORBIDDEN",0],["wrong-type","FORBIDDEN",0],["missing","NOT_OBSERVED",0],
     ["ambiguous","CONFLICT",0],["mismatch","CONFLICT",0]
   ]){
     mode=scenario;
     tests=0;
     loggedIn=true;
     const data={id:row._id,connectivity:scenario==="failed"?"FAILED":"PASSED",ingestion:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(parameters),status==="OK"?{status,data}:{status},scenario);
     assert.equal(tests,count,scenario);
   }
   tests=0;
   assert.deepEqual(await invoke({...parameters,host:"ldap.example.invalid"}),{status:"INVALID_INPUT"});
   assert.equal(tests,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("connector log filter update preserves saved configuration and verifies native assignments",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:"connector-1",expected:["filter-1"],filter_ids:["filter-1","filter-2"]};
 const row={_id:request.id,name:"Directory logs",category:"asset",type:"ad",cust_id:"tenant-a",org_id:"org-a",
   active:true,run_on:"sensor-1",is_collect:true,is_respond:false,modified_at:3,
   conf:JSON.stringify({domain:"example.invalid",tls:true}),filter_list:[{id:"filter-1",label:"First filter"}]};
 const schema={common_fields:[{field_name:"domain",type:"text",children:[
   {field_name:"tls",type:"boolean",dependency:"advanced_setting"},
   {field_name:"password",type:"password"}
 ]}]};
 const filters=request.filter_ids.map(_id=>({_id,cust_id:"tenant-a",org_id:"org-a",content:'{"dev_type":"","rules":{}}'}));
 const path="/api/connectors",list=path+"?"+new URLSearchParams({name:row.name,category:row.category,cust_id:row.cust_id});
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,stored,updates,details,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(options.method==="GET"){
     if(url===list)return response({data:mode==="ambiguous"?[stored,{...stored,_id:"other"}]:[stored]});
     if(url===path+"/"+row._id){
       details++;
       return response({data:mode==="stale"&&details===2?{...stored,modified_at:4}:stored});
     }
     if(url===path+"/configurations"){
       if(mode==="unsupported")return response({data:{}});
       if(mode==="disabled-setting")return response({data:{asset:{ad:{common_fields:[
         {field_name:"domain",type:"text"},
         {field_name:"tls",type:"boolean",dependency:"parent_value",parent_field:"domain",parent_value:"elsewhere"}
       ]}}}});
       return response({data:{asset:{ad:schema}}});
     }
     assert.equal(url,"/api/logfwd_filters?cust_id=tenant-a");
     if(mode==="wrong-tenant")return response({data:[filters[0],{...filters[1],cust_id:"tenant-b"}]});
     if(mode==="wrong-source")return response({data:[filters[0],{...filters[1],content:'{"dev_type":"syslog"}'}]});
     return response({data:filters});
   }
   assert.equal(url,path);
   assert.equal(options.method,"PUT");
   updates++;
   const submitted=JSON.parse(options.body);
   assert.deepEqual(submitted,{
     cust_id:row.cust_id,name:row.name,category:row.category,type:row.type,run_on:row.run_on,
     is_collect:row.is_collect,is_respond:row.is_respond,conf:row.conf,advanced_setting:true,
     filter_list:mode==="clear"?[]:request.filter_ids
   });
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="wrong-readback")stored={...stored,filter_list:submitted.filter_list.map(id=>({id,label:id}))};
   if(mode==="changed-config")stored.conf='{"domain":"elsewhere","tls":true}';
   return response({data:{conf:"ignored"}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateConnectorFilters,undefined);
   assert.throws(()=>operation("connector.filters.update"));
   const proof=createReadProof(page,origin,{allowConnectorFiltersUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateConnectorFiltersCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["clear","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["baseline","CONFLICT",0],["ambiguous","CONFLICT",0],["unsupported","NOT_OBSERVED",0],
     ["disabled-setting","CONFLICT",0],["secret","FORBIDDEN",0],["wrong-tenant","FORBIDDEN",0],
     ["wrong-source","INVALID_INPUT",0],["denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],
     ["wrong-readback","OUTCOME_UNKNOWN",1],["changed-config","OUTCOME_UNKNOWN",1],["lost","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     updates=details=0;
     loggedIn=true;
     stored={...row};
     if(mode==="secret")stored.conf=JSON.stringify({domain:"example.invalid",tls:true,password:"masked"});
     const input=mode==="clear"?{...request,filter_ids:[]}:mode==="unchanged"?{...request,filter_ids:request.expected}:
       mode==="baseline"?{...request,expected:[]}:request;
     const data={id:row._id,filter_ids:input.filter_ids,propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(updates,count,scenario);
   }
   loggedIn=true;
   updates=0;
   for(const input of [{...request,conf:{}},{...request,filter_ids:["filter-1","filter-1"]}]){
     assert.deepEqual(await invoke(input),{status:"INVALID_INPUT"});
   }
   assert.equal(updates,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;
   else globalThis.location=previousLocation;
 }
});

test("JSON receiver endpoint update uses native transport configuration and verifies readback",async()=>{
 const origin="https://fixture.invalid",path="/api/receivers/receiver-1";
 const root={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const request={id:"receiver-1",expected:{host:"old.example.invalid",port:8088,transport:"http"},
   endpoint:{host:"new.example.invalid",port:8889,transport:"https"}};
 const conf={transport:"http",retained_option:"preserve"};
 const row={id:request.id,name:"Collector receiver",cust_id:"customer-a",org_id:"org-a",
   type:"json",dr_name:"",ip:request.expected.host,port:request.expected.port,receiver_conf:JSON.stringify(conf)};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch,previousDocument=globalThis.document;
 let mode,writes,stored,loggedIn;
 globalThis.location={origin};
 globalThis.document={querySelector:selector=>{
   assert.equal(selector,'meta[name="saasEnabled"]');
   return {getAttribute:attribute=>{
     assert.equal(attribute,"data-value");
     return mode==="saas"?"true":"false";
   }};
 }};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:mode==="tenant"?{...root,user_role:"tenant"}:root}):response({},401);
   assert.equal(url,path);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(mode==="missing")return response({},404);
     if(mode==="read-denied")return response({},403);
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   writes++;
   const body=JSON.parse(options.body),{host,port,transport}=request.endpoint;
   assert.deepEqual(body,{cust_id:"customer-a",type:"json",dr_name:"",ip:host,port,
     receiver_conf:JSON.stringify({...conf,transport})});
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="lost")loggedIn=false;
   stored={...stored,...body};
   if(mode==="wrong-transport")stored.receiver_conf=JSON.stringify(conf);
   if(mode==="dropped-field")stored.receiver_conf=JSON.stringify({transport});
   if(mode==="wrong-tenant")stored.cust_id="other";
   return response({data:{id:stored.id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateReceiverEndpoint,undefined);
   assert.throws(()=>operation("receiver.endpoint.update"));
   const proof=createReadProof(page,origin,{allowReceiverEndpointUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,root.name).updateReceiverEndpointCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["unchanged","UNCHANGED",0],["conflict","CONFLICT",0],["managed","CONFLICT",0],
     ["packet","FORBIDDEN",0],["tenant","FORBIDDEN",0],["saas","FORBIDDEN",0],["missing","NOT_OBSERVED",0],
     ["read-denied","FORBIDDEN",0],["denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],
     ["wrong-transport","OUTCOME_UNKNOWN",1],["dropped-field","OUTCOME_UNKNOWN",1],
     ["wrong-tenant","OUTCOME_UNKNOWN",1],["lost","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     writes=0;
     loggedIn=true;
     stored={...row};
     if(mode==="managed")stored.dr_name="managed";
     if(mode==="packet")stored.type="packet";
     if(mode==="conflict")stored.port=1234;
     const input=mode==="unchanged"?{...request,endpoint:request.expected}:request;
     const data={id:row.id,endpoint:input.endpoint,propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   loggedIn=true;
   writes=0;
   for(const input of [
     {...request,cust_id:"customer-b"},{...request,endpoint:{...request.endpoint,port:0}},
     {...request,endpoint:{...request.endpoint,host:"https://example.invalid"}}
   ])assert.deepEqual(await invoke(input),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
   if(previousDocument===undefined)delete globalThis.document;else globalThis.document=previousDocument;
 }
});

test("packet receiver uses a supported native sensor and verifies saved VXLAN settings",async()=>{
 const origin="https://fixture.invalid",path="/api/receivers";
 const root={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const request={name:"Packet receiver",type:"packet",host:"Sensor.Example.invalid.",port:4789,
   transport:"vxlan",engine_id:"sensor-1",vxlan1_id:200};
 const device={engid:"sensor-1",hostname:"sensor.example.invalid",ip_address:"192.0.2.10",feature:"sds",
   cust_id:"tenant-a",org_id:"org-a"};
 const expectedConf={transport:"vxlan",local_file:false,engine_id:request.engine_id,vxlan1_id:request.vxlan1_id};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch,previousDocument=globalThis.document;
 let mode,posts,stored;
 globalThis.location={origin};
 globalThis.document={querySelector:()=>({getAttribute:()=>mode==="saas"?"true":"false"})};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:root});
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(url==="/api/devices"){
     assert.equal(options.method,"GET");
     if(mode==="inventory-denied")return response({},403);
     if(mode==="missing")return response({data:[]});
     if(mode==="ambiguous")return response({data:[device,{...device,cust_id:"other"}]});
     if(mode==="modular")return response({data:[{...device,feature:"modular"}]});
     if(mode==="wrong-org")return response({data:[{...device,org_id:"org-b"}]});
     return response({data:[device]});
   }
   if(url===path+"/packet-1"){
     assert.equal(options.method,"GET");
     return response({data:stored});
   }
   assert.equal(url,path);
   if(options.method==="GET")return response({data:[]});
   assert.equal(options.method,"POST");
   posts++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{name:request.name,type:"packet",ip:request.host,port:request.port,
     cust_id:device.cust_id,dr_name:"",receiver_conf:JSON.stringify(expectedConf)});
   if(mode==="write-denied")return response({},403);
   stored={...body,id:"packet-1",org_id:"org-a"};
   if(mode==="wrong-vni")stored.receiver_conf=JSON.stringify({...expectedConf,vxlan1_id:1});
   if(mode==="wrong-engine")stored.receiver_conf=JSON.stringify({...expectedConf,engine_id:"other"});
   if(mode==="wrong-scope")stored.cust_id="tenant-b";
   return response({data:{id:stored.id}},201);
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   const proof=createReadProof(page,origin,{allowReceiverCreate:true});
   const invoke=parameters=>bindNativeIdentity(proof,root.name).createReceiverCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["missing","NOT_OBSERVED",0],["ambiguous","CONFLICT",0],["modular","FORBIDDEN",0],
     ["wrong-org","FORBIDDEN",0],["wrong-host","CONFLICT",0],["saas","FORBIDDEN",0],
     ["inventory-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],
     ["wrong-vni","OUTCOME_UNKNOWN",1],["wrong-engine","OUTCOME_UNKNOWN",1],["wrong-scope","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     posts=0;
     stored=null;
     const input=mode==="wrong-host"?{...request,host:"unrelated.example.invalid"}:request;
     assert.deepEqual(await invoke(input),status==="OK"?{status,data:{id:"packet-1",...request}}:{status},scenario);
     assert.equal(posts,count,scenario);
   }
   posts=0;
   const {engine_id,...incomplete}=request;
   for(const input of [incomplete,{...request,vxlan1_id:0},{...request,vxlan1_id:16777216},
     {...request,upload_pwd:"fictional"},{...request,cust_id:"tenant-b"}])
     assert.deepEqual(await invoke(input),{status:"INVALID_INPUT"});
   assert.equal(posts,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
   if(previousDocument===undefined)delete globalThis.document;else globalThis.document=previousDocument;
 }
});

test("Data Analyzer receiver creation and reassignment use native analyzer associations",async()=>{
 const origin="https://fixture.invalid",path="/api/receivers";
 const root={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const selected="DA Master B",endpoint={data_analyzer:selected,transport:"https"};
 const source={id:"receiver-1",name:"Existing receiver",type:"json",cust_id:"tenant-a",org_id:"org-a",
   dr_name:"DA Master A",ip:"192.0.2.1",receiver_conf:'{"transport":"http","retained_option":true}'};
 const desired={name:"New receiver",type:"json",...endpoint};
 const update={id:source.id,expected:{data_analyzer:source.dr_name,transport:"http"},endpoint};
 const analyzer={dr_name:selected,ip_address:"192.0.2.2",org_id:"org-a"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch,previousDocument=globalThis.document;
 let mode,writing,stored,calls,detailCalls;
 globalThis.location={origin};
 globalThis.document={querySelector:()=>({getAttribute:()=>mode==="saas"?"true":"false"})};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:root});
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(options.method==="GET"){
     if(url==="/api/data_refinery"){
       if(mode==="denied")return response({},403);
       if(mode==="missing")return response({data:[]});
       if(mode==="ambiguous")return response({data:[analyzer,analyzer]});
       if(mode==="foreign")return response({data:[{...analyzer,org_id:"org-b"}]});
       return response({data:[analyzer]});
     }
     if(url===path)return response({data:[]});
     assert.equal(url,path+"/"+(writing==="create"?"new-1":source.id));
     detailCalls++;
     if(writing==="update"&&mode==="stale"&&detailCalls===2)return response({data:{...stored,dr_name:"DA Master C"}});
     return response({data:stored});
   }
   calls++;
   const body=JSON.parse(options.body);
   if(writing==="create"){
     assert.equal(url,path);
     assert.equal(options.method,"POST");
     assert.deepEqual(body,{name:desired.name,type:"json",dr_name:selected,receiver_conf:'{"transport":"https"}'});
     stored={...body,id:"new-1"};
   }else{
     assert.equal(url,path+"/"+source.id);
     assert.equal(options.method,"PUT");
     assert.deepEqual(body,{cust_id:source.cust_id,type:"json",dr_name:selected,
       receiver_conf:'{"transport":"https","retained_option":true}'});
     stored={...source,...body,ip:analyzer.ip_address};
   }
   if(mode==="wrong-name")stored.dr_name=source.dr_name;
   if(mode==="wrong-address")stored.ip="192.0.2.3";
   return response({data:{id:stored.id}},writing==="create"?201:200);
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   const proof=createReadProof(page,origin,{allowReceiverCreate:true,allowReceiverEndpointUpdate:true});
   for(const action of ["create","update"]){
     writing=action;
     for(const [scenario,status,count] of [
       ["ok","OK",1],["saas","FORBIDDEN",0],["denied","FORBIDDEN",0],["missing","NOT_OBSERVED",0],
       ["ambiguous","CONFLICT",0],["foreign","FORBIDDEN",0],["wrong-name","OUTCOME_UNKNOWN",1],
       ["wrong-address","OUTCOME_UNKNOWN",1],...(action==="update"?[["stale","CONFLICT",0]]:[])
     ]){
       mode=scenario;
       calls=detailCalls=0;
       stored=action==="update"?{...source}:null;
       const bound=bindNativeIdentity(proof,root.name);
       const result=action==="create"?await bound.createReceiverCandidate(desired):await bound.updateReceiverEndpointCandidate(update);
       const data=action==="create"?{id:"new-1",...desired}:{id:source.id,endpoint,propagation:"NOT_VERIFIED"};
       assert.deepEqual(result,status==="OK"?{status,data}:{status},action+" "+scenario);
       assert.equal(calls,count,action+" "+scenario);
     }
   }
   mode="ok";
   calls=0;
   const bound=bindNativeIdentity(proof,root.name);
   assert.deepEqual(await bound.createReceiverCandidate({...desired,host:"other.example.invalid"}),{status:"INVALID_INPUT"});
   assert.deepEqual(await bound.updateReceiverEndpointCandidate({...update,endpoint:{...endpoint,port:1234}}),
     {status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
   if(previousDocument===undefined)delete globalThis.document;else globalThis.document=previousDocument;
 }
});

test("modular sensor Log Forwarder settings preserve the rest of the active profile",async()=>{
 const origin="https://fixture.invalid",base="/api/sifter_policies/profile-1",detail=base+"?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const expected={enabled:false,worker_count:4,batch_size:100};
 const settings={enabled:true,worker_count:8,batch_size:1000};
 const request={id:"profile-1",expected,settings};
 const withSwitches={...request,expected:{...expected,compression_enabled:true,raw_log_capture:false},
   settings:{...settings,compression_enabled:false,raw_log_capture:true}};
 const original={enabled_modules:{module_list:["network traffic","ids"],extra:true},
   sensor:{log_forwarder:{worker_num:4,batch_size:100,compression_enabled:1},another_setting:7},
   ipport_groups:{HOME_NET:"any"}};
 const row={id:request.id,cust_id:"tenant-a",org_id:"org-a",name:"Lab modular",type:"modular_sensor",
   receiver_ids:["receiver-1"],prefilter_disable:false,mt_max_file_size:10,dev_conf:JSON.stringify(original)};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,calls,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     assert.equal(url,detail);
     return mode==="read-denied"?response({},403):response({data:stored});
   }
   assert.equal(url,base);
   assert.equal(options.method,"PUT");
   calls++;
   const {dev_conf,...sent}=JSON.parse(options.body),next=JSON.parse(dev_conf);
   assert.deepEqual(sent,{id:row.id,cust_id:row.cust_id,name:row.name,type:row.type,
     receiver_ids:row.receiver_ids,prefilter_disable:false,mt_max_file_size:10});
   const disabling=mode==="disable";
   const moduleList=disabling?original.enabled_modules.module_list:[...original.enabled_modules.module_list,"log forwarder"];
   assert.deepEqual(next,{...original,enabled_modules:{...original.enabled_modules,module_list:moduleList},
     sensor:{...original.sensor,log_forwarder:{...original.sensor.log_forwarder,
       worker_num:disabling?8:settings.worker_count,batch_size:disabling?1000:settings.batch_size,
       ...(mode.startsWith("switch-")?{compression_enabled:0,raw_log_capture:1}:{})}}});
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode==="wrong-setting")next.sensor.log_forwarder.batch_size=99;
   if(mode==="switch-readback")next.sensor.log_forwarder.raw_log_capture=0;
   if(mode==="dropped-field")delete next.sensor.another_setting;
   stored={...stored,dev_conf:JSON.stringify(next)};
   return response({data:{id:row.id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorLogForwarder,undefined);
   assert.throws(()=>operation("sensor.profile.log_forwarder.update"));
   const proof=createReadProof(page,origin,{allowSensorLogForwarderUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateSensorLogForwarderCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["switch-save","OK",1],["switch-readback","OUTCOME_UNKNOWN",1],
     ["switch-stale","CONFLICT",0],["switch-unknown","NOT_OBSERVED",0],["disable","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["standard","FORBIDDEN",0],["cross-tenant","FORBIDDEN",0],["masked","NOT_OBSERVED",0],
     ["read-denied","FORBIDDEN",0],["denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],
     ["lost","OUTCOME_UNKNOWN",1],["wrong-setting","OUTCOME_UNKNOWN",1],["dropped-field","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     calls=0;
     loggedIn=true;
     stored={...row};
     if(mode==="standard")stored.type="";
     if(mode==="cross-tenant")stored.cust_id="other";
     if(mode==="switch-unknown"){
       const conf=structuredClone(original);
       conf.sensor.log_forwarder.raw_log_capture=true;
       stored.dev_conf=JSON.stringify(conf);
     }
     if(mode==="masked")stored.dev_conf=JSON.stringify({...original,tenable:{is_linking_key_configured:true}});
     if(mode==="disable")stored.dev_conf=JSON.stringify({...original,
       enabled_modules:{...original.enabled_modules,module_list:[...original.enabled_modules.module_list,"log forwarder"]},
       sensor:{...original.sensor,log_forwarder:{...original.sensor.log_forwarder,worker_num:8,batch_size:1000}}});
     const input=mode==="unchanged"?{...request,settings:expected}:
       mode==="stale"?{...request,expected:{...expected,batch_size:101}}:
       mode==="disable"?{...request,expected:settings,settings:{...settings,enabled:false}}:
       mode==="switch-stale"?{...withSwitches,expected:{...withSwitches.expected,compression_enabled:false}}:
       mode.startsWith("switch-")?withSwitches:request;
     const data={id:row.id,settings:input.settings,propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(calls,count,scenario);
   }
   calls=0;
   loggedIn=true;
   for(const invalid of [{...settings,worker_count:33},{...settings,batch_size:1001},{...settings,batch_size:null}])
     assert.deepEqual(await invoke({...request,settings:invalid}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({...withSwitches,settings:{...withSwitches.settings,raw_log_capture:1}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({...withSwitches,expected}),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const guarded=lifecycle.wrapProof(bindNativeIdentity(proof,identity.name));
   await lifecycle.dispose();
   assert.deepEqual(await guarded.updateSensorLogForwarderCandidate(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("sensor profile log filters use native IDs and preserve other profile settings",async()=>{
 const origin="https://fixture.invalid",path="/api/sifter_policies/profile-1",detail=path+"?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:"profile-1",expected:["first"],filter_ids:["second","global-filter"]};
 const initial={enabled_modules:{module_list:["log forwarder","ids"]},
   sensor:{log_forwarder:{filter_list:["first"],worker_num:4,batch_size:100},other_setting:2},
   ipport_groups:{HOME_NET:"any"}};
 const row={id:request.id,cust_id:"tenant-a",org_id:"org-a",name:"Log profile",type:"modular_sensor",
   receiver_ids:["receiver-1"],prefilter_disable:false,modified_at:4,dev_conf:JSON.stringify(initial)};
 const records=[{_id:"second",cust_id:"tenant-a",org_id:"org-a",content:'{"dev_type":"syslog"}'},
   {_id:"global-filter",cust_id:"all-tenants",org_id:"org-a",content:'{"dev_type":""}'}];
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,calls,stored,reads,inventoryReads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(url==="/api/logfwd_filters?cust_id=tenant-a"){
       inventoryReads++;
       if(mode==="inventory-denied")return response({},403);
       if(mode==="unavailable")return response({data:records.slice(1)});
       if(mode==="ambiguous")return response({data:[...records,records[0]]});
       if(mode==="foreign")return response({data:[{...records[0],cust_id:"tenant-b"},records[1]]});
       if(mode==="foreign-global")return response({data:[records[0],{...records[1],org_id:"org-b"}]});
       return response({data:records});
     }
     assert.equal(url,detail);
     reads++;
     return response({data:mode==="stale"&&reads===2?{...stored,modified_at:5}:stored});
   }
   assert.equal(url,path);
   assert.equal(options.method,"PUT");
   calls++;
   const {dev_conf,...fields}=JSON.parse(options.body),updated=JSON.parse(dev_conf);
   assert.deepEqual(fields,{id:row.id,cust_id:row.cust_id,name:row.name,type:stored.type,
     receiver_ids:row.receiver_ids,prefilter_disable:false});
   const config=JSON.parse(stored.dev_conf);
   assert.deepEqual(updated,{...config,sensor:{...config.sensor,log_forwarder:{...config.sensor.log_forwarder,
     filter_list:mode==="clear"?[]:request.filter_ids}}});
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="wrong-order")updated.sensor.log_forwarder.filter_list.reverse();
   if(mode==="dropped-field")delete updated.sensor.other_setting;
   stored={...stored,dev_conf:JSON.stringify(updated)};
   return response({data:{id:row.id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorLogFilters,undefined);
   assert.throws(()=>operation("sensor.profile.log_filters.update"));
   const proof=createReadProof(page,origin,{allowSensorLogFiltersUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateSensorLogFiltersCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["standard","OK",1],["clear","OK",1],["unchanged","UNCHANGED",0],
     ["baseline","CONFLICT",0],["stale","CONFLICT",0],["disabled","CONFLICT",0],["wrong-profile","FORBIDDEN",0],
     ["inventory-denied","FORBIDDEN",0],["unavailable","NOT_OBSERVED",0],["ambiguous","CONFLICT",0],
     ["foreign","FORBIDDEN",0],["foreign-global","FORBIDDEN",0],["denied","FORBIDDEN",1],
     ["rejected","INVALID_INPUT",1],["wrong-order","OUTCOME_UNKNOWN",1],["dropped-field","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     calls=reads=inventoryReads=0;
     stored={...row};
     if(mode==="standard")stored={...stored,type:"",dev_conf:JSON.stringify({...initial,enabled_modules:{module_list:[]}})};
     if(mode==="wrong-profile")stored.type="linux_agent";
     if(mode==="disabled")stored.dev_conf=JSON.stringify({...initial,enabled_modules:{module_list:["ids"]}});
     const input=mode==="clear"?{...request,filter_ids:[]}:mode==="unchanged"?{...request,filter_ids:request.expected}:
       mode==="baseline"?{...request,expected:[]}:request;
     const data={id:row.id,filter_ids:input.filter_ids,propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(calls,count,scenario);
     if(["clear","unchanged","disabled","wrong-profile","baseline"].includes(mode))assert.equal(inventoryReads,0,scenario);
   }
   calls=0;
   assert.deepEqual(await invoke({...request,filter_ids:["second","second"]}),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("DMS tenant assignment moves only selected tenants and verifies native membership",async()=>{
 const origin="https://fixture.invalid",profiles="/api/dms/profile",roster="/api/dms/tenants";
 const root={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const request={profile_id:"destination",tenants:[
   {tenant_id:"tenant-a",expected_profile_id:"default"},{tenant_id:"tenant-b",expected_profile_id:"destination"},
   {tenant_id:"tenant-c",expected_profile_id:"another"}
 ]};
 const previous=[{tenant_id:"tenant-a",profile_id:"default"},{tenant_id:"tenant-b",profile_id:"destination"},
   {tenant_id:"tenant-c",profile_id:"another"},{tenant_id:"untouched",profile_id:"another"}];
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,puts,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:mode==="tenant"?{...root,user_role:"tenant"}:root}):response({},401);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(url===profiles){
       if(mode==="profile-missing")return response({data:[]});
       return response({data:[{_id:"destination",org_id:"org-a",name:"Target profile"}]});
     }
     assert.equal(url,roster);
     if(mode==="roster-denied")return response({},403);
     if(mode==="ambiguous")return response({data:{tenants:[...stored,stored[0]]}});
     if(mode==="tenant-missing")return response({data:{tenants:stored.slice(1)}});
     return response({data:{tenants:stored}});
   }
   assert.equal(url,profiles);
   assert.equal(options.method,"PUT");
   puts++;
   assert.deepEqual(JSON.parse(options.body),{profile_id:"destination",tenants:["tenant-a","tenant-c"]});
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="lost")loggedIn=false;
   stored=stored.map(row=>{
     if(row.tenant_id==="tenant-a")return {...row,profile_id:"destination"};
     if(row.tenant_id==="tenant-c"&&mode!=="partial")return {...row,profile_id:"destination"};
     if(row.tenant_id==="untouched"&&mode==="stray-update")return {...row,profile_id:"destination"};
     return row;
   });
   return response({data:{}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).assignDetectionProfile,undefined);
   assert.throws(()=>operation("detection.profile.assign_tenants"));
   const proof=createReadProof(page,origin,{allowDetectionTenantAssignment:true});
   const invoke=parameters=>bindNativeIdentity(proof,root.name).assignDetectionProfileCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],["tenant","FORBIDDEN",0],
     ["profile-missing","NOT_OBSERVED",0],["tenant-missing","NOT_OBSERVED",0],["roster-denied","FORBIDDEN",0],
     ["ambiguous","OUTCOME_UNKNOWN",0],["denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],
     ["lost","OUTCOME_UNKNOWN",1],["partial","OUTCOME_UNKNOWN",1],["stray-update","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     puts=0;
     loggedIn=true;
     stored=previous.map(row=>mode==="stale"&&row.tenant_id==="tenant-a"?{...row,profile_id:"moved"}:row);
     const input=mode==="unchanged"?{...request,tenants:[request.tenants[1]]}:request;
     const data={profile_id:request.profile_id,tenant_count:input.tenants.length,
       changed_count:mode==="unchanged"?0:2,propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(puts,count,scenario);
   }
   puts=0;
   assert.deepEqual(await invoke({...request,tenants:[request.tenants[0],request.tenants[0]]}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({...request,org_id:"org-b"}),{status:"INVALID_INPUT"});
   assert.equal(puts,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("alert suppression selects the deployed native scope and verifies saved settings",async()=>{
 const origin="https://fixture.invalid",globalPath="/api/dms/v2/detections/global-settings";
 const profilePath="/api/dms/profile",profileWrite="/api/dms/profile_settings";
 const flag="ff-release-profile-based-alert-timeout-suppression-v1";
 const flagPath="/api/feature-flag?ff="+flag;
 const root={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const defaultProfile={_id:"default",name:"Default Profile",org_id:"org-a",tenants:["tenant-a","tenant-b"],
   settings:{new_detection_preference:{ml:"on"},another_setting:true}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,perProfile,calls,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:mode==="tenant"?{...root,user_role:"tenant"}:root}):response({},401);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(url===flagPath){
       if(mode==="flag-denied")return response({},403);
       const value=mode==="missing-flag"?"unavailable":mode==="other-mode"||mode==="flipped"&&calls>0?!perProfile:perProfile;
       return response({flag,value});
     }
     assert.equal(url,perProfile?profilePath:globalPath);
     if(mode==="read-denied")return response({},403);
     return response({data:perProfile?(mode==="missing-profile"?[]:[stored]):stored});
   }
   assert.equal(options.method,"PUT");
   assert.equal(url,perProfile?profileWrite:globalPath);
   calls++;
   const body=JSON.parse(options.body),hours=mode==="disable"?0:8;
   if(perProfile){
     assert.deepEqual(body,{_id:defaultProfile._id,profile_id:defaultProfile._id,name:defaultProfile.name,
       settings:{...defaultProfile.settings,suppression_timeout:hours}});
   }else assert.deepEqual(body,{alert_suppression:hours});
   if(mode==="denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="stale-readback")stored=perProfile?{...stored,settings:body.settings}:{...stored,...body};
   if(mode==="lost-setting")delete stored.settings.another_setting;
   if(mode==="lost-tenant")stored.tenants=[];
   return response({data:{}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateAlertSuppression,undefined);
   assert.throws(()=>operation("detection.alert_suppression.update"));
   const proof=createReadProof(page,origin,{allowAlertSuppressionUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,root.name).updateAlertSuppressionCandidate(parameters);
   for(const scope of ["profile","organization"]){
     perProfile=scope==="profile";
     const target={scope,...(perProfile?{profile_id:defaultProfile._id}:{})};
     const data={...target,hours:8,propagation:"NOT_VERIFIED"};
     const scenarios=[
       ["ok","OK",1],["disable","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
       ["other-mode","NOT_OBSERVED",0],["missing-flag","NOT_OBSERVED",0],["tenant","FORBIDDEN",0],
       ["flag-denied","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["denied","FORBIDDEN",1],
       ["rejected","INVALID_INPUT",1],["stale-readback","OUTCOME_UNKNOWN",1],["lost","OUTCOME_UNKNOWN",1],
       ["flipped","OUTCOME_UNKNOWN",1]
     ];
     if(perProfile)scenarios.push(["missing-profile","NOT_OBSERVED",0],["lost-setting","OUTCOME_UNKNOWN",1],
       ["lost-tenant","OUTCOME_UNKNOWN",1]);
     for(const [scenario,status,count] of scenarios){
       mode=scenario;
       calls=0;
       loggedIn=true;
       const current=mode==="unchanged"?8:mode==="disable"?24:mode==="stale"?6:0;
       stored=perProfile?{...defaultProfile,settings:{...defaultProfile.settings,...(current?{suppression_timeout:current}:{})}}:
         {org_id:root.org_id,alert_suppression:current};
       const hours=mode==="disable"?0:8,expected_hours=mode==="disable"?24:mode==="unchanged"?8:0;
       const result=await invoke({...target,hours,expected_hours});
       assert.deepEqual(result,["OK","UNCHANGED"].includes(status)?{status,data:{...data,hours}}:{status},scope+" "+scenario);
       assert.equal(calls,count,scope+" "+scenario);
     }
   }
   calls=0;
   const invalid={scope:"organization",hours:25,expected_hours:0};
   assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({...invalid,hours:8,profile_id:"default"}),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("ATH preview evaluates only the saved query and hit threshold through the native query test",async()=>{
 const origin="https://fixture.invalid",watch="/api/alert_watchers/watcher-1",query="/api/queries/query-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const start=Date.UTC(2025,0,1),end=start+60000,parameters={id:"watcher-1",start,end};
 const conditions={modifier:"or",conditions:[{modifier:"and",conditions:[
   {field:"event_type",type:"string",op:"==",value:["fixture-event"]}
 ]}]};
 const definition={input:{search:{indices:["aella-ser-*"],reference:"query-1",aggs:{},time_range:{range:{}}}},
   condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},actions:{configured:{email:{}}}};
 const watcher={id:parameters.id,name:"Lab rule",cust_id:"tenant-a",org_id:"org-a",tenants:["tenant-a"],
   tenant_grps:[],conf:JSON.stringify(definition)};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,tests;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(url===watch){
     assert.equal(options.method,"GET");
     if(mode==="foreign")return response({data:{...watcher,tenants:["tenant-a","tenant-b"]}});
     if(mode==="group")return response({data:{...watcher,tenant_grps:["group-a"]}});
     if(mode==="missing")return response({},404);
     if(mode==="unsupported"||mode==="changed"&&tests)
       return response({data:{...watcher,conf:JSON.stringify({...definition,condition:{always:{}}})}});
     return response({data:watcher});
   }
   if(url===query){
     assert.equal(options.method,"GET");
     const changed=structuredClone(conditions);
     if(mode==="query-changed"&&tests)changed.conditions[0].conditions[0].value=["changed-event"];
     if(mode==="query-extra")changed.conditions[0].conditions[0].negated=true;
     return response({data:{id:"query-1",type:"query",cust_id:mode==="foreign-query"?"tenant-b":"tenant-a",
       org_id:"org-a",conditions:changed}});
   }
   assert.equal(url,"/api/queries/_test");
   assert.equal(options.method,"POST");
   tests++;
   assert.deepEqual(JSON.parse(options.body),{type:"query",cust_id:"tenant-a",data_source:["aella-ser-*"],
     time_range:{type:"absolute",from:start/1000,to:end/1000},conditions,limit:1});
   if(mode==="denied")return response({},403);
   const total=mode==="none"?0:mode==="below"?1:3;
   return response({data:{total,results:total?[{_source:{tenantid:mode==="wrong-hit"?"tenant-b":"tenant-a",
     event_type:"fixture-event",timestamp:start,secrets:"discard"}}]:[]}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("ath.query.preview"));
   const proof=createReadProof(page,origin);
   const invoke=()=>bindNativeIdentity(proof,identity.name).inspectInventoryCandidate("ath.query.preview",parameters);
   for(const [scenario,status,count,total] of [
     ["ok","OK",1,3],["below","OK",1,1],["none","OK",1,0],["foreign","FORBIDDEN",0],["group","FORBIDDEN",0],
     ["missing","NOT_OBSERVED",0],["unsupported","DEFINITION_UNSUPPORTED",0],["foreign-query","FORBIDDEN",0],
     ["changed","NOT_OBSERVED",1],["query-changed","NOT_OBSERVED",1],["query-extra","DEFINITION_UNSUPPORTED",0],
     ["denied","FORBIDDEN",1],["wrong-hit","FORBIDDEN",1]
   ]){
     mode=scenario;
     tests=0;
     const data={id:parameters.id,window_start:start,window_end:end,reported_total:total,match_observed:total>0,
       completeness:"unverified",minimum_hits:2,threshold_met:total>=2};
     assert.deepEqual(await invoke(),status==="OK"?{status,data}:{status},scenario);
     assert.equal(tests,count,scenario);
   }
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("ATH run history projects only scoped native manual or scheduled stage results",async()=>{
 const origin="https://fixture.invalid",id="watcher-1",name="Lab watcher";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const watcher={id,name,cust_id:"tenant-a",org_id:"org-a",tenants:["tenant-a"],tenant_grps:[]};
 const row={track_rule_id:id,track_rule_name:name,org_id:"org-a",cust_id:"tenant-a"};
 const run={track_rule_id:id,track_rule_name:name,org_id:"org-a",run_type:"manual",start_ts:1740000000000,end_ts:1740000001250,stages:{
   input:{summary:{status:"success",message:"private input",total_hits:9}},
   condition:{summary:{status:"skipped",errors:"private diagnostics"}},
   action:{summary:{status:"skipped",message:"private address"}}
 }};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.method,"GET");
   if(url==="/api/alert_watchers/"+id){
     return response({data:mode==="foreign-watcher"?{...watcher,cust_id:"tenant-b"}:watcher});
   }
   assert.equal(url,"/api/watch_status?cust_id=tenant-a");
   if(mode==="denied")return response({},403);
   const manual=mode==="foreign-run"?{...run,org_id:"org-b"}:mode==="missing-manual"?undefined:
     mode==="broken-run"?{...run,end_ts:run.start_ts-1}:run;
   const record={...row,cust_id:mode==="foreign-row"?"tenant-b":row.cust_id,
     history:[{...run,run_type:"scheduled",start_ts:run.start_ts-10}],
     last_manual:mode==="wrong-kind"?{...run,run_type:"scheduled"}:
       mode==="foreign-run-tenant"?{...run,cust_id:"tenant-b"}:manual};
   const run_history=mode==="no-history"?[]:mode==="wrong-id"?[{...record,track_rule_id:"other"}]:
     mode==="ambiguous"?[record,record]:[record];
   return response({data:{run_history,watch_status:[{private:"discard"}]}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("ath.run.history"));
   const proof=createReadProof(page,origin);
   const invoke=kind=>bindNativeIdentity(proof,identity.name).inspectInventoryCandidate("ath.run.history",{id,kind});
   for(const [scenario,status] of [
     ["ok","OK"],["foreign-watcher","FORBIDDEN"],["foreign-run","FORBIDDEN"],["foreign-row","FORBIDDEN"],["foreign-run-tenant","FORBIDDEN"],["wrong-kind","UPSTREAM_ERROR"],["denied","FORBIDDEN"],
     ["no-history","NOT_OBSERVED"],["wrong-id","NOT_OBSERVED"],["missing-manual","NOT_OBSERVED"],
     ["ambiguous","UPSTREAM_ERROR"],["broken-run","UPSTREAM_ERROR"]
   ]){
     mode=scenario;
     const data={id,kind:"manual",start_ts:run.start_ts,end_ts:run.end_ts,
       stages:{input:"success",condition:"skipped",action:"skipped"}};
     assert.deepEqual(await invoke("manual"),status==="OK"?{status,data}:{status},scenario);
   }
   mode="ok";
   assert.deepEqual(await invoke("scheduled"),{status:"OK",data:{id,kind:"scheduled",start_ts:run.start_ts-10,
     end_ts:run.end_ts,stages:{input:"success",condition:"skipped",action:"skipped"}}});
   assert.deepEqual(await invoke("arbitrary"),{status:"INVALID_INPUT"});
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("saved counter creation and dashboard data rendering verify native configuration and scope",async()=>{
 const origin="https://fixture.invalid",chartPath="/api/custom_objects/chart",renderPath="/api/dashboard/chart-data";
 const tenant="tenant-a",scope="?cust_id="+tenant,dashboardId="dashboard-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:tenant,org_id:"org-a"};
 const start=Date.UTC(2025,0,1),end=start+60000;
 const config={title:"Lab alerts",filter_by_event_status:false};
 const data={chart_type:"counter",config:{index:"aella-ser-*",title:config.title,isSplit:false,isInline:false,
   value_field:"doc_count",disableFilters:["event_status"]},aggs:[]};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,stored,saves,renders;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(url===chartPath){
     assert.equal(options.method,"POST");
     saves++;
     const object=JSON.parse(options.body);
     assert.match(object.id,/^counter_[a-f0-9]{32}$/);
     assert.deepEqual(object,{id:object.id,cust_id:tenant,name:config.title,object_type:"chart",data});
     if(mode==="save-denied")return response({},403);
     stored=object;
     if(mode==="bad-save")stored.data.config.index="other-*";
     return response({data:{id:object.id}},201);
   }
   if(url===chartPath+"/"+stored.id+scope){
     assert.equal(options.method,"GET");
     if(mode==="chart-denied")return response({},403);
     return response({data:mode==="foreign-chart"?{...stored,cust_id:"tenant-b"}:stored});
   }
   if(url==="/api/custom_objects/dashboard/"+dashboardId+scope){
     assert.equal(options.method,"GET");
     const widget={templateID:mode==="unattached"?"other":stored.id,type:"custom",chart_type:"counter",
       col_start:2,col_end:6,row_start:3,row_end:5,density_layouts:{12:{x:1,y:0,w:3,h:1}}};
     return response({data:{id:dashboardId,object_type:"dashboard",cust_id:mode==="foreign-dashboard"?"tenant-b":tenant,
       data:{id:dashboardId,version:mode==="v2"?"v2":undefined,charts:[widget]}}});
   }
   assert.equal(url,renderPath);
   assert.equal(options.method,"POST");
   renders++;
   const body=JSON.parse(options.body);
   assert.deepEqual(body,{chart_id:stored.id,dashboard_id:dashboardId,cust_id:tenant,chart_dashboard_type:"custom",
     dimensions:mode==="v2"?{x:1,y:0,w:3,h:1}:{x:2,y:3,w:4,h:2},
     filters:{timeObj:{type:"absolute",from:start,to:end}},output_params:{data:true}});
   if(mode==="render-denied")return response({},403);
   if(mode==="unsupported")return response({},501);
   return response({tracking:{dashboard_id:dashboardId,chart_id:mode==="tracking"?"other":stored.id},
     data:{value:mode==="zero"?0:mode==="invalid-count"?"17":17,raw:"discard"}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createCounterChart,undefined);
   assert.throws(()=>operation("chart.counter.create"));
   assert.throws(()=>operation("dashboard.counter.render"));
   const proof=createReadProof(page,origin,{allowCounterChartCreate:true});
   const bound=()=>bindNativeIdentity(proof,identity.name);
   for(const [scenario,status] of [["save-denied","FORBIDDEN"],["bad-save","OUTCOME_UNKNOWN"],["ok","OK"]]){
     mode=scenario;
     saves=0;
     const result=await bound().createCounterChartCandidate(config);
     assert.deepEqual(result,status==="OK"?{status,data:{id:stored.id,title:config.title,chart_type:"counter"}}:{status});
     assert.equal(saves,1);
   }
   const input={chart_id:stored.id,dashboard_id:dashboardId,start,end};
   for(const [scenario,status,count] of [
     ["ok","OK",1],["zero","OK",1],["v2","OK",1],["unattached","NOT_OBSERVED",0],
     ["foreign-dashboard","FORBIDDEN",0],["foreign-chart","FORBIDDEN",0],["chart-denied","FORBIDDEN",0],
     ["render-denied","FORBIDDEN",1],["unsupported","NOT_OBSERVED",1],["tracking","UPSTREAM_ERROR",1],
     ["invalid-count","UPSTREAM_ERROR",1]
   ]){
     mode=scenario;
     renders=0;
     const parameters=mode==="v2"?{...input,density:12}:input;
     const result=await bound().inspectInventoryCandidate("dashboard.counter.render",parameters);
     assert.deepEqual(result,status==="OK"?{status,data:{chart_id:stored.id,dashboard_id:dashboardId,
       value:mode==="zero"?0:17,window_start:start,window_end:end}}:{status},scenario);
     assert.equal(renders,count,scenario);
   }
   renders=0;
   assert.deepEqual(await bound().inspectInventoryCandidate("dashboard.counter.render",{...input,cust_id:"tenant-b"}),
     {status:"INVALID_INPUT"});
   mode="v2";
   assert.deepEqual(await bound().inspectInventoryCandidate("dashboard.counter.render",input),{status:"INVALID_INPUT"});
   assert.equal(renders,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("log source metadata upsert checks native scope and verifies label and tags",async()=>{
 const origin="https://fixture.invalid",path="/api/enrich/log_source_tags";
 const flag="ff-release-log-source-enrichment",tenant="tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:tenant,org_id:"org-a"};
 const metadata={label:"Lab event source",tags:["logging","lab"]},previous={label:"Prior",tags:["logging"]};
 const source={ip:"2001:db8::4",port:514,cust_id:tenant,org_id:"org-a",...previous};
 const untouched={...source,ip:"",port:6514,label:"Other"};
 const input={ip:"2001:0db8::4",port:source.port,expected:previous,metadata};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,writes,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(url==="/api/feature-flag?ff="+flag){
     assert.equal(options.method,"GET");
     return response({flag,value:mode!=="disabled"});
   }
   assert.equal(url,path);
   if(options.method==="GET"){
     if(mode==="read-denied")return response({},403);
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   writes++;
   const creating=mode==="create";
   const {upsert,delete:removed}=JSON.parse(options.body);
   assert.deepEqual(removed,[]);
   assert.deepEqual(upsert,[{ip:creating?"":source.ip,port:creating?6515:source.port,cust_id:tenant,...metadata}]);
   if(mode==="write-denied")return response({},403);
   if(mode==="invalid-native")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="mismatch"){
     if(!creating)stored=stored.filter(row=>row.ip!==source.ip);
     stored.push({...upsert[0],org_id:source.org_id});
   }
   if(mode==="collateral")stored.shift();
   return response({data:{}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateLogSourceMetadata,undefined);
   assert.throws(()=>operation("enrichment.log_source_metadata.upsert"));
   const proof=createReadProof(page,origin,{allowLogSourceMetadataUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateLogSourceMetadataCandidate(parameters);
   for(const [scenario,status,count] of [
     ["update","OK",1],["create","OK",1],["unchanged","UNCHANGED",0],["disabled","NOT_OBSERVED",0],
     ["stale","CONFLICT",0],["wildcard-overlap","CONFLICT",0],["is-present","CONFLICT",0],
     ["foreign","OUTCOME_UNKNOWN",0],["read-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],
     ["invalid-native","INVALID_INPUT",1],["lost","OUTCOME_UNKNOWN",1],["mismatch","OUTCOME_UNKNOWN",1],
     ["collateral","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     writes=0;
     loggedIn=true;
     stored=[untouched,mode==="foreign"?{...source,cust_id:"tenant-b"}:source];
     const request=mode==="create"?{...input,ip:"",port:6515,expected:null}:
       mode==="wildcard-overlap"?{...input,ip:"",expected:null}:
       mode==="is-present"?{...input,expected:null}:
       mode==="stale"?{...input,expected:{...previous,label:"Unexpected"}}:
       mode==="unchanged"?{...input,metadata:previous}:input;
     const data={ip:request.ip,port:request.port,label:request.metadata.label,tag_count:request.metadata.tags.length,
       propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(request),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   loggedIn=true;
   for(const request of [{...input,ip:"192.0.2.0/24"},{...input,port:0},{...input,metadata:{...metadata,tags:["bad tag"]}},
     {...input,metadata:{...metadata,tags:Array.from({length:11},(_,index)=>String(index))}}])
     assert.deepEqual(await invoke(request),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("asset tag updates verify native scope and distinguish delayed readback",async()=>{
 const origin="https://fixture.invalid",path="/api/assets",id="tenant-a_02:00:00:00:00:01";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const parameters={id,expected:["lab","telemetry"],tags:["telemetry","asset-review"]};
 const initial={id,tenantid:"tenant-a",org_id:"org-a",tag:["telemetry","lab"],desc:"private",ip:["192.0.2.3"]};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,puts,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(options.method==="GET"){
     assert.equal(url,path+"/"+encodeURIComponent(id));
     if(mode==="read-denied")return response({},403);
     if(mode==="missing")return response({},404);
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   assert.equal(url,path+"/update/"+encodeURIComponent(id));
   puts++;
   assert.deepEqual(JSON.parse(options.body),{tag:mode==="clear"?[]:parameters.tags});
   if(mode==="write-denied")return response({},403);
   if(mode==="invalid-native")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="pending")stored={...stored,tag:mode==="unexpected"?["unexpected"]:
     mode==="clear"?[]:[...parameters.tags].reverse()};
   return response({data:{id,tag:parameters.tags}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateAssetTags,undefined);
   assert.throws(()=>operation("asset.tags.update"));
   assert.throws(()=>operation("asset.tags.read"));
   const proof=createReadProof(page,origin,{allowAssetTagsUpdate:true});
   const bound=()=>bindNativeIdentity(proof,identity.name);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["clear","OK",1],["unchanged","UNCHANGED",0],["pending","PENDING_READBACK",1],
     ["stale","CONFLICT",0],["cross-tenant","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["missing","NOT_OBSERVED",0],
     ["write-denied","FORBIDDEN",1],["invalid-native","INVALID_INPUT",1],["lost","OUTCOME_UNKNOWN",1],
     ["unexpected","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     puts=0;
     loggedIn=true;
     stored=mode==="cross-tenant"?{...initial,tenantid:"tenant-b"}:mode==="stale"?{...initial,tag:["other"]}:initial;
     const input=mode==="clear"?{...parameters,tags:[]}:mode==="unchanged"?{...parameters,tags:parameters.expected}:parameters;
     const candidate=bound();
     const result=await candidate.updateAssetTagsCandidate(input);
     const data=status==="PENDING_READBACK"?{id}:{id,tags:input.tags};
     assert.deepEqual(result,["OK","UNCHANGED","PENDING_READBACK"].includes(status)?{status,data}:{status},scenario);
     assert.equal(puts,count,scenario);
     if(mode==="pending"){
       stored={...stored,tag:input.tags};
       assert.deepEqual(await candidate.inspectInventoryCandidate("asset.tags.read",{id}),{status:"OK",data:{id,tags:input.tags}});
       assert.equal(puts,1);
     }
   }
   puts=0;
   loggedIn=true;
   for(const invalid of [{...parameters,tags:["dup","dup"]},{...parameters,id:".."},
     {...parameters,id:"a/b"},{...parameters,tenantid:"tenant-b"}])
     assert.deepEqual(await bound().updateAssetTagsCandidate(invalid),{status:"INVALID_INPUT"});
   assert.equal(puts,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("TIP feed enablement uses the native toggle and preserves saved configuration",async()=>{
 const origin="https://fixture.invalid",path="/api/tips/enable_feed",id="feed-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a",feature_flags:{enableTIP2:true}};
 const feed={name:"Configured feed",type:"Custom",connector:{type:"TAXII",url:"https://feed.example.invalid",
   username:"lab-fixture",password:"fixture secret"}};
 const initial={_id:id,org_id:"org-a",enabled:false,display_type:"Custom",feed};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,puts,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser"){
     const current=mode==="tenant"?{...identity,user_role:"tenant"}:
       mode==="unlicensed"?{...identity,feature_flags:{enableTIP2:false}}:identity;
     return loggedIn?response({data:current}):response({},401);
   }
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(options.method==="GET"){
     assert.equal(url,"/api/tips/feeds");
     if(mode==="read-denied")return response({},403);
     if(mode==="missing")return response({data:[]});
     return response({data:mode==="ambiguous"?[stored,stored]:[stored]});
   }
   assert.equal(options.method,"PUT");
   assert.equal(url,path);
   puts++;
   assert.deepEqual(JSON.parse(options.body),{id,value:true});
   if(mode==="write-denied")return response({},403);
   if(mode==="native-invalid")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="mismatch")stored={...stored,enabled:true};
   if(mode==="configuration")stored={...stored,feed:{...feed,connector:{...feed.connector,password:"changed"}}};
   return response({data:{}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).enableTipFeed,undefined);
   assert.throws(()=>operation("tip.feed.enable"));
   const proof=createReadProof(page,origin,{allowTipFeedEnable:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).enableTipFeedCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["unchanged","UNCHANGED",0],["conflict","CONFLICT",0],["unlicensed","NOT_OBSERVED",0],
     ["missing","NOT_OBSERVED",0],["ambiguous","CONFLICT",0],["foreign","FORBIDDEN",0],
     ["tenant","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["reserved","FORBIDDEN",0],
     ["unconfigured","NOT_OBSERVED",0],["write-denied","FORBIDDEN",1],["native-invalid","INVALID_INPUT",1],
     ["lost","OUTCOME_UNKNOWN",1],["mismatch","OUTCOME_UNKNOWN",1],["configuration","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     puts=0;
     loggedIn=true;
     stored={...initial};
     if(["unchanged","conflict"].includes(mode))stored.enabled=true;
     if(mode==="foreign")stored.org_id="org-b";
     if(mode==="reserved")stored.reserved=true;
     if(mode==="unconfigured")stored.feed={...feed,connector:{type:"Anomali",username:"",api_token:""}};
     const data={id,enabled:true,ingestion:"NOT_VERIFIED"};
     assert.deepEqual(await invoke({id,expected_enabled:mode==="unchanged"}),
       ["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(puts,count,scenario);
   }
   puts=0;
   assert.deepEqual(await invoke({id,expected_enabled:false,value:false}),{status:"INVALID_INPUT"});
   assert.equal(puts,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("TIP feed status returns observed ingestion time without exposing feed secrets",async()=>{
 const origin="https://fixture.invalid",id="feed-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a",feature_flags:{enableTIP2:true}};
 const instant="2026-01-15T08:24:00-05:00",observed=Date.parse(instant);
 const row={_id:id,org_id:"org-a",enabled:true,feed:{connector:{password:"never publish"}},
   status:{status:"Running",last_ingestion:instant,status_msg:"private endpoint diagnostics"}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,reads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser"){
     const current=mode==="unlicensed"?{...identity,feature_flags:{enableTIP2:false}}:
       mode==="tenant"?{...identity,user_role:"tenant"}:identity;
     return response({data:current});
   }
   assert.equal(url,"/api/tips/feeds");
   assert.equal(options.method,"GET");
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   reads++;
   if(mode==="denied")return response({},403);
   if(mode==="missing")return response({data:[]});
   const entry=mode==="foreign"?{...row,org_id:"org-b"}:mode==="disabled"?{...row,enabled:false,
     status:{status:"Disabled",last_ingestion:null}}:mode==="error"?{...row,status:{status:"Stopped",last_ingestion:"unparseable"}}:
     mode==="no-status"?{...row,status:undefined}:row;
   return response({data:[entry]});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("tip.feed.status"));
   const proof=createReadProof(page,origin);
   const inspect=parameters=>bindNativeIdentity(proof,identity.name).inspectInventoryCandidate("tip.feed.status",parameters);
   const success={id,enabled:true,feed_status:"success",last_ingestion:observed};
   mode="ok";
   assert.deepEqual(await inspect({id}),{status:"OK",data:success});
   for(const [scenario,status,count,data] of [
     ["ok","OK",1,success],["disabled","OK",1,{id,enabled:false,feed_status:"disabled",last_ingestion:null}],
     ["error","OK",1,{id,enabled:true,feed_status:"error",last_ingestion:null}],
     ["no-status","OK",1,{id,enabled:true,feed_status:"unavailable",last_ingestion:null}],
     ["unlicensed","NOT_OBSERVED",0],["tenant","FORBIDDEN",0],["foreign","FORBIDDEN",1],
     ["denied","FORBIDDEN",1],["missing","NOT_OBSERVED",1]
   ]){
     mode=scenario;
     reads=0;
     const since=observed-1;
     assert.deepEqual(await inspect({id,since}),status==="OK"?{status,data:{...data,since,
       ingestion_after_since:scenario==="ok"?"OBSERVED":"NOT_OBSERVED"}}:{status},scenario);
     assert.equal(reads,count,scenario);
   }
   mode="ok";
   assert.deepEqual(await inspect({id,since:observed}),{status:"OK",
     data:{...success,since:observed,ingestion_after_since:"NOT_OBSERVED"}});
   reads=0;
   assert.deepEqual(await inspect({id,since:Date.now()+60000}),{status:"INVALID_INPUT"});
   assert.deepEqual(await inspect({id,org_id:"org-b"}),{status:"INVALID_INPUT"});
   assert.equal(reads,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("scheduled report time and day edits preserve native delivery configuration",async()=>{
 const origin="https://fixture.invalid",path="/api/report-configs/report-1";
 const tenant="tenant-a",address="lab@example.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:tenant,org_id:"org-a"};
 const report={_id:"report-1",org_id:"org-a",cust_id:tenant,object_list:"REPORT",object_data_list:"custom_dashboard-1",
   object_template_name:"Original dashboard",name:"Lab report",asset_tag:"",query_id:null,receiver_email:address,
   report_frequency:"weekly",report_time_range:"1w",page_orientation:"d",table_size:"100",send_csv:false,send_time:7.25,
   utc_offset:60,week_day:"Wednesday",timezone:{label:"Europe/Paris",value:"Europe/Paris"},theme:null,
   processing_status:"fixture-private",modified_by:"ignored"};
 const input={id:report._id,expected_send_time:7.25,send_time:12.5};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,puts,stored,loggedIn,expectedUpdate={send_time:input.send_time},scheduleBaseline=report;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:identity}):response({},401);
   assert.equal(url,path);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(mode==="missing")return response({},404);
     if(mode==="read-denied")return response({},403);
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   puts++;
   const body=JSON.parse(options.body),{_id,org_id,processing_status,modified_by,...configuration}=scheduleBaseline;
   assert.deepEqual(body,{...configuration,...expectedUpdate,schedule_type:"schedule"});
   if(mode==="write-denied")return response({},403);
   if(mode==="native-invalid")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="not-saved")stored={...stored,...body};
   if(mode==="changed-recipient")stored.receiver_email="other@example.invalid";
   if(mode==="changed-layout")stored.page_orientation="p";
   return response({data:{_id:report._id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).rescheduleReport,undefined);
   assert.throws(()=>operation("report.schedule.reschedule"));
   const proof=createReadProof(page,origin,{approvedReportDestinations:[{cust_id:tenant,email:address}]});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).rescheduleReportCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],["unapproved","FORBIDDEN",0],
     ["cross-tenant","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["missing","NOT_OBSERVED",0],
     ["run-now","NOT_OBSERVED",0],["v2","NOT_OBSERVED",0],["group","NOT_OBSERVED",0],
     ["write-denied","FORBIDDEN",1],["native-invalid","INVALID_INPUT",1],["lost","OUTCOME_UNKNOWN",1],
     ["not-saved","OUTCOME_UNKNOWN",1],["changed-recipient","OUTCOME_UNKNOWN",1],["changed-layout","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     puts=0;
     loggedIn=true;
     stored={...report};
     if(mode==="stale")stored.send_time=9;
     if(mode==="unapproved")stored.receiver_email="other@example.invalid";
     if(mode==="cross-tenant")stored.cust_id="tenant-b";
     if(mode==="run-now")stored.schedule_type="run-now";
     if(mode==="v2")stored.version="v2";
     if(mode==="group")stored.tenant_grps=["group-a"];
     const request=mode==="unchanged"?{...input,send_time:input.expected_send_time}:input;
     const data={id:report._id,send_time:request.send_time,delivery:"NOT_VERIFIED"};
     assert.deepEqual(await invoke(request),["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(puts,count,scenario);
   }
   puts=0;
   for(const request of [{...input,send_time:12.1},{...input,schedule_type:"run-now"},{...input,receiver_email:address}])
     assert.deepEqual(await invoke(request),{status:"INVALID_INPUT"});
   assert.equal(puts,0);

   assert.equal(createReadProof(page,origin).changeReportScheduleDay,undefined);
   assert.throws(()=>operation("report.schedule.change_day"));
   const changeDay=parameters=>bindNativeIdentity(proof,identity.name).changeReportScheduleDayCandidate(parameters);
   for(const [frequency,field,oldDay,newDay] of [
     ["weekly","week_day","Wednesday","Friday"],["monthly","month_day","First Day","Last Day"]
   ]){
     const {week_day,...common}=report;
     scheduleBaseline={...common,report_frequency:frequency,[field]:oldDay};
     expectedUpdate={[field]:newDay};
     const request={id:report._id,frequency,expected_day:oldDay,day:newDay};
     for(const [scenario,status,count] of [["ok","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
       ["other-frequency","CONFLICT",0],["unapproved","FORBIDDEN",0],["run-now","NOT_OBSERVED",0],
       ["write-denied","FORBIDDEN",1],["changed-recipient","OUTCOME_UNKNOWN",1],["not-saved","OUTCOME_UNKNOWN",1]]){
       [mode,puts,loggedIn,stored]=[scenario,0,true,{...scheduleBaseline}];
       if(mode==="stale")stored[field]=newDay;
       if(mode==="other-frequency")stored.report_frequency="daily";
       if(mode==="unapproved")stored.receiver_email="other@example.invalid";
       if(mode==="run-now")stored.schedule_type="run-now";
       const arg=mode==="unchanged"?{...request,day:oldDay}:request;
       assert.deepEqual(await changeDay(arg),["OK","UNCHANGED"].includes(status)?
         {status,data:{id:request.id,frequency,day:arg.day,delivery:"NOT_VERIFIED"}}:{status},scenario);
       assert.equal(puts,count,scenario);
     }
     puts=0;
     for(const arg of [{...request,day:"specific calendar day"},{...request,schedule_type:"run-now"},{...request,frequency:"daily"}])
       assert.deepEqual(await changeDay(arg),{status:"INVALID_INPUT"});
     assert.equal(puts,0);
   }
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("self-managed AI settings update submits only the selected native field",async()=>{
 const origin="https://fixture.invalid",path="/api/ui-settings",deployment="/api/running_mode/deployment_mode";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a",profile_info:{name:"super_admin"}};
 const prior={org_id:"org-a",enable_ai_investigator:false,enable_autosoc:false,session_timeout:120,
   login_message:"Accès réservé",login_config:{mfa_method:"enabled",private:"discard"}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const encode=value=>Buffer.from(JSON.stringify(value),"utf8").toString("base64");
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch,previousDocument=globalThis.document;
 let mode,setting,puts,stored,loggedIn;
 globalThis.location={origin};
 globalThis.document={querySelector:selector=>{
   assert.equal(selector,'meta[name="saasEnabled"]');
   return {getAttribute:()=>mode==="saas"?"true":"false"};
 }};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser"){
     const current=mode==="limited"||mode==="lost-privilege"&&puts>0?{...identity,profile_info:{name:"platform_admin"}}:
       mode==="template"?{...identity,profile_info:{name:"custom",template:"super_admin"}}:identity;
     return loggedIn?response({data:current}):response({},401);
   }
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(url===deployment){
     assert.equal(options.method,"GET");
     return mode==="deployment-missing"?response({},404):response({data:"onprem"});
   }
   assert.equal(url,path);
   if(options.method==="GET"){
     if(mode==="read-denied")return response({},403);
     return response({data:encode(stored)});
   }
   assert.equal(options.method,"PUT");
   puts++;
   assert.deepEqual(JSON.parse(options.body),{settings:encode({[setting]:true})});
   if(mode==="write-denied")return response({},403);
   if(mode==="rejected")return response({},422);
   if(mode==="logout")loggedIn=false;
   if(mode!=="unchanged-readback")stored={...stored,[setting]:true};
   if(mode==="session-change")stored.session_timeout=60;
   return response({data:"updated"});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateOrganizationAiSetting,undefined);
   assert.throws(()=>operation("organization.ai_setting.update"));
   const proof=createReadProof(page,origin,{allowOrganizationAiSettings:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateOrganizationAiSettingCandidate(parameters);
   for(const field of ["enable_ai_investigator","enable_autosoc"]){
     setting=field;
     for(const [scenario,status,count] of [
       ["ok","OK",1],["template","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
       ["limited","FORBIDDEN",0],["saas","NOT_OBSERVED",0],["deployment-missing","NOT_OBSERVED",0],
       ["absent","NOT_OBSERVED",0],["foreign","FORBIDDEN",0],["read-denied","FORBIDDEN",0],
       ["write-denied","FORBIDDEN",1],["rejected","INVALID_INPUT",1],["logout","OUTCOME_UNKNOWN",1],
       ["lost-privilege","OUTCOME_UNKNOWN",1],["unchanged-readback","OUTCOME_UNKNOWN",1],["session-change","OUTCOME_UNKNOWN",1]
     ]){
       mode=scenario;
       puts=0;
       loggedIn=true;
       stored={...prior};
       if(mode==="absent")delete stored[setting];
       if(mode==="foreign")stored.org_id="org-b";
       if(mode==="unchanged"||mode==="stale")stored[setting]=true;
       const request={setting,expected:mode==="unchanged",value:true};
       const data={setting,value:true,propagation:"NOT_VERIFIED"};
       assert.deepEqual(await invoke(request),["OK","UNCHANGED"].includes(status)?{status,data}:{status},field+" "+scenario);
       assert.equal(puts,count,field+" "+scenario);
     }
   }
   loggedIn=true;
   puts=0;
   assert.deepEqual(await invoke({setting:"login_config",expected:false,value:true}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({setting,expected:false,value:true,session_timeout:3}),{status:"INVALID_INPUT"});
   assert.equal(puts,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
   if(previousDocument===undefined)delete globalThis.document;else globalThis.document=previousDocument;
 }
});

test("self-managed timezone saves the native UTC lag and verifies dedicated readback",async()=>{
 const origin="https://fixture.invalid",path="/api/ui-settings";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a",profile_info:{name:"super_admin"}};
 const encode=value=>Buffer.from(JSON.stringify(value),"utf8").toString("base64");
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch,previousDocument=globalThis.document;
 let mode,writes,stored,projectionReads;
 globalThis.location={origin};
 globalThis.document={querySelector:()=>({getAttribute:()=>mode==="saas"?"true":"false"})};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   if(url==="/api/running_mode/deployment_mode")return response({data:"onprem"});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(url===path+"/time-zone"){
     assert.equal(options.method,"GET");
     projectionReads++;
     return response({data:{lag:mode==="stale-view"?360:stored.lag}});
   }
   assert.equal(url,path);
   if(options.method==="GET")return response({data:encode(stored)});
   assert.equal(options.method,"PUT");
   writes++;
   const lag=mode==="zero"?0:-345;
   assert.deepEqual(JSON.parse(options.body),{settings:encode({lag})});
   if(mode==="denied")return response({},403);
   stored={...stored,lag,...(mode==="changed-ai"?{enable_ai_investigator:false}:{})};
   return response({data:"updated"});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSystemTimezone,undefined);
   assert.throws(()=>operation("system.timezone.update"));
   const proof=createReadProof(page,origin,{allowSystemTimezoneUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateSystemTimezoneCandidate(parameters);
   for(const [scenario,status,count,readCount] of [
     ["ok","OK",1,1],["first","OK",1,1],["zero","OK",1,1],["unchanged","UNCHANGED",0,0],
     ["stale","CONFLICT",0,0],["saas","NOT_OBSERVED",0,0],["denied","FORBIDDEN",1,0],
     ["stale-view","OUTCOME_UNKNOWN",1,1],["changed-ai","OUTCOME_UNKNOWN",1,0]
   ]){
     mode=scenario;
     writes=projectionReads=0;
     stored={org_id:"org-a",lag:mode==="stale"?300:mode==="unchanged"?-345:360,
       enable_ai_investigator:true,login_config:{mfa_method:"enabled"}};
     if(mode==="first")delete stored.lag;
     const offset=mode==="zero"?0:345;
     const expected_offset_minutes=mode==="first"?null:mode==="unchanged"?345:-360;
     const data={utc_offset_minutes:offset,propagation:"NOT_VERIFIED"};
     assert.deepEqual(await invoke({expected_offset_minutes,utc_offset_minutes:offset}),
       ["OK","UNCHANGED"].includes(status)?{status,data}:{status},scenario);
     assert.equal(writes,count,scenario);
     assert.equal(projectionReads,readCount,scenario);
   }
   writes=0;
   assert.deepEqual(await invoke({expected_offset_minutes:-360,utc_offset_minutes:15}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({expected_offset_minutes:-360,utc_offset_minutes:"345"}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
   if(previousDocument===undefined)delete globalThis.document;else globalThis.document=previousDocument;
 }
});

test("license overview projects expiration and capacity without activation data",async()=>{
 const origin="https://fixture.invalid";
 const root={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const license={org_id:"org-a",name:"Private account",expiration_state:"1001",expiration:"2027-06-30",
   is_trial:true,sensor_license:[{count:5,key:"private"},{count:2}],activation_key:"secret fixture",
   addon_licenses:[{expiration_state:1000,name:"Private product"},{expiration_state:1003},{expiration_state:7000}]};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,reads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:mode==="tenant"?{...root,user_role:"tenant"}:root});
   assert.equal(url,"/api/license");
   assert.equal(options.method,"GET");
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   reads++;
   if(mode==="denied")return response({},403);
   if(mode==="missing")return response({},404);
   if(mode==="foreign")return response({data:{...license,org_id:"other"}});
   if(mode==="unknown")return response({data:{...license,expiration_state:3000}});
   if(mode==="bad-sensor")return response({data:{...license,sensor_license:[{count:-1}]}});
   return response({data:mode==="minimal"?{expiration_state:1000}:license});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("license.overview"));
   const proof=createReadProof(page,origin);
   const inspect=parameters=>bindNativeIdentity(proof,root.name).inspectInventoryCandidate("license.overview",parameters);
   const expected={platform_status:"expiring",edition:"trial",expiration:Date.parse(license.expiration),
     purchased_sensors:7,add_on_status_counts:{valid:1,expiring:0,expired:0,stopped:1,unknown:1}};
   const minimal={platform_status:"valid",edition:"production",expiration:null,purchased_sensors:null,
     add_on_status_counts:{valid:0,expiring:0,expired:0,stopped:0,unknown:0}};
   for(const [scenario,status,count,data] of [
     ["ok","OK",1,expected],["minimal","OK",1,minimal],["tenant","FORBIDDEN",0],
     ["denied","FORBIDDEN",1],["foreign","FORBIDDEN",1],["unknown","NOT_OBSERVED",1],
     ["missing","NOT_OBSERVED",1],["bad-sensor","UPSTREAM_ERROR",1]
   ]){
     mode=scenario;
     reads=0;
     assert.deepEqual(await inspect(),status==="OK"?{status,data}:{status},scenario);
     assert.equal(reads,count,scenario);
   }
   reads=0;
   assert.deepEqual(await inspect({cust_id:"other"}),{status:"INVALID_INPUT"});
   assert.equal(reads,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("System Action Center description edit preserves the rule check and notification actions",async()=>{
 const origin="https://fixture.invalid",id="rule-1",cust_id="all-tenants",path="/api/rules/"+id+"?cust_id="+cust_id;
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const row={id,cust_id,org_id:"org-a",name:"Lab no data rule",category:"Log Source Monitoring",type:"No data",
   enabled:true,description:"Existing",check:{interval:300},actions:[{type:"email",recipients:["fixture@example.invalid"]}]};
 const input={id,cust_id,expected:row.description,description:"Updated description"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,writes,stored,loggedIn;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:loggedIn});
   if(url==="/auth/getcurrentuser")return loggedIn?response({data:mode==="tenant"?{...identity,user_role:"tenant"}:identity}):
     response({},401);
   assert.equal(url,path);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(mode==="missing")return response({},404);
     if(mode==="read-denied")return response({},403);
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   writes++;
   assert.deepEqual(JSON.parse(options.body),{id,description:input.description});
   if(mode==="write-denied")return response({},403);
   if(mode==="native-invalid")return response({},422);
   if(mode==="lost")loggedIn=false;
   if(mode!=="stale-view")stored={...stored,description:input.description};
   if(mode==="changed-action")stored.actions=[];
   if(mode==="changed-check")stored.check={interval:200};
   return response({data:{id}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSystemRuleDescription,undefined);
   assert.throws(()=>operation("system_action.rule.description.update"));
   const proof=createReadProof(page,origin,{allowSystemRuleDescriptionUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateSystemRuleDescriptionCandidate(parameters);
   for(const [scenario,status,count] of [
     ["ok","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],["tenant","FORBIDDEN",0],
     ["foreign","FORBIDDEN",0],["built-in","FORBIDDEN",0],["missing","NOT_OBSERVED",0],["read-denied","FORBIDDEN",0],
     ["write-denied","FORBIDDEN",1],["native-invalid","INVALID_INPUT",1],["lost","OUTCOME_UNKNOWN",1],
     ["stale-view","OUTCOME_UNKNOWN",1],["changed-action","OUTCOME_UNKNOWN",1],["changed-check","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     writes=0;
     loggedIn=true;
     stored={...row};
     if(mode==="foreign")stored.cust_id="other";
     if(mode==="built-in")stored.built_in=true;
     if(mode==="stale")stored.description="Someone edited it";
     const request=mode==="unchanged"?{...input,description:row.description}:input;
     assert.deepEqual(await invoke(request),["OK","UNCHANGED"].includes(status)?
       {status,data:{id,cust_id,description:request.description}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   assert.deepEqual(await invoke({...input,enabled:false}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({...input,description:"x".repeat(1025)}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;else globalThis.location=previousLocation;
 }
});

test("email recipient timezone edits preserve the native destination and tenant",async()=>{
 const origin="https://fixture.invalid";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const row={_id:"recipient-1",cust_id:"tenant-a",org_id:"org-a",name:"Alert mailbox",type:"email",
   param:"alerts@example.invalid",timezone:"UTC"};
 const request={id:row._id,expected:"UTC",timezone:"Asia/Tokyo"};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const previousLocation=globalThis.location,previousFetch=globalThis.fetch;
 let mode,stored,writes,reads,role;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:{...identity,user_role:role}});
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(url==="/api/alert_recipients?cust_id=tenant-a"){
     assert.equal(options.method,"GET");
     reads++;
     if(mode==="read-denied")return response({},403);
     return response({data:mode==="duplicate"?[stored,stored]:mode==="missing"?[]:[stored]});
   }
   assert.equal(url,"/api/alert_recipients/recipient-1");
   assert.equal(options.method,"PUT");
   writes++;
   const input=JSON.parse(options.body);
   assert.deepEqual(input,{cust_id:row.cust_id,name:row.name,type:"email",param:row.param,
     timezone:mode==="clear"?null:request.timezone});
   if(mode==="write-denied")return response({},403);
   stored={...stored,...input};
   if(mode==="changed-email")stored.param="other@example.invalid";
   if(mode==="wrong-zone")stored.timezone="UTC";
   if(mode==="session-change")role="partner";
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateRecipientTimezone,undefined);
   assert.throws(()=>operation("recipient.email.timezone.update"));
   const proof=createReadProof(page,origin,{allowRecipientTimezoneUpdate:true});
   const invoke=parameters=>bindNativeIdentity(proof,identity.name).updateRecipientTimezoneCandidate(parameters);
   for(const [scenario,status,count] of [
     ["save","OK",1],["clear","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["duplicate","CONFLICT",0],["missing","NOT_OBSERVED",0],["foreign","OUTCOME_UNKNOWN",0],
     ["non-email","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],
     ["changed-email","OUTCOME_UNKNOWN",1],["wrong-zone","OUTCOME_UNKNOWN",1],["session-change","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     stored={...row};
     role="tenant";
     writes=reads=0;
     if(scenario==="non-email")stored.type="webhook";
     if(scenario==="foreign")stored.org_id="org-b";
     if(scenario==="stale")stored.timezone=null;
     const timezone=scenario==="clear"?null:scenario==="unchanged"?request.expected:request.timezone;
     const result=await invoke({...request,timezone});
     assert.deepEqual(result,status==="OK"||status==="UNCHANGED"?
       {status,data:{id:request.id,timezone,delivery:"NOT_VERIFIED"}}:{status},scenario);
     assert.equal(writes,count,scenario);
     if(status==="OK")assert.equal(reads,2,scenario);
   }
   writes=reads=0;
   role="tenant";
   for(const invalid of [{...request,email:row.param},{...request,expected:undefined},
     {...request,timezone:"+01:00"},{...request,timezone:"Unknown/Zone"}])
     assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes+reads,0);
 }finally{
   globalThis.fetch=previousFetch;
   if(previousLocation===undefined)delete globalThis.location;
   else globalThis.location=previousLocation;
 }
});

test("Modular Sensor network tuning checks native flags, ranges and complete profile readback",async()=>{
 const origin="https://fixture.invalid",base="/api/sifter_policies/profile-1",detail=base+"?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const expected={packet_deduplication:{enabled:false,window_ms:5},stream_slicing:{enabled:false,max_size_bytes:null}};
 const settings={packet_deduplication:{enabled:true,window_ms:1000},stream_slicing:{enabled:true,max_size_bytes:4294967295}};
 const request={id:"profile-1",expected,settings};
 const scan={portscan_enabled:1,time:30,threshold:2000,report_interval:10,portscan_memory_limit:15,other:true};
 const flood={flood_enabled:1,flood_threshold_src:1000,flood_threshold_dst:10000,flood_expire_time:60,
   flood_report_interval:120,flood_memory_limit:3,flood_tcp_syn_only:1};
 const dpi={classify_enabled:1,metadata_enabled:1,metadata_list_type:"include",metadata_level:2,smb_reduction_enabled:1};
 const original={enabled_modules:{module_list:["ids","network traffic"]},dedupe:{dedupe_enabled:0,timewindow:5,other:42},
   scan,flood,dpi,sensor:{log_forwarder:{worker_num:4}}};
 const row={id:request.id,cust_id:"tenant-a",org_id:"org-a",name:"Modular lab",type:"modular_sensor",
   receiver_ids:["receiver-1"],prefilter_disable:false,dev_conf:JSON.stringify(original)};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let stored,mode,writes,desired;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     assert.equal(url,detail);
     return mode==="read-denied"?response({},403):response({data:stored});
   }
   assert.equal(url,base);
   assert.equal(options.method,"PUT");
   writes++;
   const {dev_conf,...body}=JSON.parse(options.body),{dev_conf:prior,org_id,...metadata}=row;
   assert.deepEqual(body,metadata);
   const next=JSON.parse(dev_conf);
   assert.deepEqual(next,desired);
   if(mode==="write-denied")return response({},403);
   if(mode==="mismatch")delete next.dedupe.other;
   if(mode==="detection-mismatch")next.flood.flood_tcp_syn_only=1;
   if(mode==="metadata-mismatch")next.dpi.metadata_enabled=0;
   stored={...stored,dev_conf:JSON.stringify(next)};
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorNetworkTuning,undefined);
   assert.throws(()=>operation("sensor.profile.network_tuning.update"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowSensorNetworkTuning:true}),identity.name));
   const invoke=parameters=>proof.updateSensorNetworkTuningCandidate(parameters);
   const data={id:row.id,settings,propagation:"NOT_VERIFIED"};
   for(const [scenario,status,count] of [
     ["save","OK",1],["legacy-flag","OK",1],["dedupe-only","OK",1],["unchanged","UNCHANGED",0],
     ["stale","CONFLICT",0],["inactive","CONFLICT",0],["standard","FORBIDDEN",0],["foreign","FORBIDDEN",0],
     ["unknown-flag","NOT_OBSERVED",0],["read-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],
     ["mismatch","OUTCOME_UNKNOWN",1]
   ]){
     mode=scenario;
     writes=0;
     const initial=structuredClone(original);
     if(mode==="inactive"||mode==="legacy-flag")initial.enabled_modules.module_list=["ids"];
     if(mode==="legacy-flag")initial.network_traffic_setting={network_traffic_enabled:1};
     if(mode==="unknown-flag")initial.dedupe.dedupe_enabled=true;
     stored={...row,dev_conf:JSON.stringify(initial)};
     if(mode==="standard")stored.type="";
     if(mode==="foreign")stored.cust_id="tenant-b";
     desired={...initial,dedupe:{...initial.dedupe,dedupe_enabled:1,timewindow:1000}};
     if(mode!=="dedupe-only")desired.stream_slicing={stream_slicing_enabled:1,stream_slicing_max_size:4294967295};
     const input=mode==="unchanged"?{...request,settings:expected}:mode==="stale"?
       {...request,expected:{...expected,packet_deduplication:{enabled:false,window_ms:6}}}:mode==="dedupe-only"?
         {...request,expected:{packet_deduplication:expected.packet_deduplication},settings:{packet_deduplication:settings.packet_deduplication}}:request;
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?{status,data:{...data,settings:input.settings}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   mode="disable";
   stored={...row,dev_conf:JSON.stringify({...original,dedupe:{...original.dedupe,dedupe_enabled:1,timewindow:1000},
     stream_slicing:{stream_slicing_enabled:1,stream_slicing_max_size:4294967295}})};
   desired={...original,dedupe:{...original.dedupe,timewindow:1000},stream_slicing:{stream_slicing_enabled:0}};
   writes=0;
   const disabled={packet_deduplication:{enabled:false,window_ms:1000},stream_slicing:{enabled:false,max_size_bytes:null}};
   assert.deepEqual(await invoke({...request,expected:settings,settings:disabled}),
     {status:"OK",data:{...data,settings:disabled}});
   assert.equal(writes,1);
   writes=0;
   for(const invalid of [
     {...request,expected:{}},
     {...request,settings:{...settings,stream_slicing:{enabled:true,max_size_bytes:2047}}},
     {...request,settings:{...settings,stream_slicing:{enabled:true,max_size_bytes:4294967296}}},
     {...request,settings:{...settings,packet_deduplication:{enabled:true,window_ms:1001}}},
     {...request,settings:{...settings,packet_deduplication:{enabled:true,window_ms:null}}}
   ])assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   const detections={id:row.id,
     expected:{
       handshake_failure:{enabled:true,time_seconds:30,threshold:2000,report_interval_seconds:10,memory_limit_percent:15},
       flood_detection:{enabled:true,source_threshold:1000,destination_threshold:10000,expire_time_seconds:60,
         report_interval_seconds:120,memory_limit_percent:3,tcp_syn_only:true}
     },
     settings:{
       handshake_failure:{enabled:false,time_seconds:30,threshold:4294967296,report_interval_seconds:10,memory_limit_percent:15},
       flood_detection:{enabled:true,source_threshold:1000,destination_threshold:4294967295,expire_time_seconds:60,
         report_interval_seconds:1,memory_limit_percent:10,tcp_syn_only:false}
     }};
   const detectionData={id:row.id,settings:detections.settings,propagation:"NOT_VERIFIED"};
   for(const [scenario,status,count] of [["detection-save","OK",1],["detection-mismatch","OUTCOME_UNKNOWN",1],
     ["detection-stale","CONFLICT",0],["write-denied","FORBIDDEN",1]]){
     mode=scenario;
     writes=0;
     stored={...row};
     if(mode==="detection-stale")
       stored.dev_conf=JSON.stringify({...original,scan:{...scan,report_interval:11}});
     desired={...original,scan:{...scan,portscan_enabled:0,threshold:4294967296},
       flood:{...flood,flood_threshold_dst:4294967295,flood_report_interval:1,flood_memory_limit:10,flood_tcp_syn_only:0}};
     assert.deepEqual(await invoke(detections),status==="OK"?{status,data:detectionData}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   for(const invalid of [
     {handshake_failure:{...detections.settings.handshake_failure,report_interval_seconds:61}},
     {handshake_failure:{...detections.settings.handshake_failure,threshold:4294967297}},
     {flood_detection:{...detections.settings.flood_detection,destination_threshold:4294967296}},
     {flood_detection:{...detections.settings.flood_detection,tcp_syn_only:0}},
     {flood_detection:{...detections.settings.flood_detection,memory_limit_percent:null}}
   ]){
     assert.deepEqual(await invoke({...detections,settings:{...detections.settings,...invalid}}),{status:"INVALID_INPUT"});
   }
   assert.equal(writes,0);
   const metadata={id:row.id,expected:{metadata_summarization:{enabled:false}},settings:{metadata_summarization:{enabled:true}}};
   for(const [scenario,status,count] of [["metadata-save","OK",1],["metadata-off","OK",1],
     ["metadata-mismatch","OUTCOME_UNKNOWN",1],["identification-disabled","CONFLICT",0],["metadata-disabled","CONFLICT",0],
     ["metadata-flag-unknown","NOT_OBSERVED",0],["write-denied","FORBIDDEN",1]]){
     mode=scenario;
     writes=0;
     const initial=structuredClone(original);
     if(mode==="identification-disabled")initial.dpi.classify_enabled=0;
     if(mode==="metadata-disabled")initial.dpi.metadata_enabled=0;
     if(mode==="metadata-flag-unknown")initial.dpi.metadata_enabled="1";
     if(mode==="metadata-off")initial.dpi.metadata_summarization_enabled=1;
     stored={...row,dev_conf:JSON.stringify(initial)};
     const input=mode==="metadata-off"?{...metadata,expected:metadata.settings,settings:metadata.expected}:metadata;
     desired={...initial,dpi:{...initial.dpi,metadata_summarization_enabled:Number(input.settings.metadata_summarization.enabled)}};
     assert.deepEqual(await invoke(input),status==="OK"?{status,data:{id:row.id,settings:input.settings,propagation:"NOT_VERIFIED"}}:
       {status},scenario);
     assert.equal(writes,count,scenario);
   }
   await lifecycle.dispose();
   assert.deepEqual(await invoke(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("Modular Sensor buffering enables and resizes selected buffers without a cleanup request",async()=>{
 const origin="https://fixture.invalid",base="/api/sifter_policies/profile-1",detail=base+"?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:"profile-1",expected:{log_forwarder:{enabled:false,size_mb:null},
   network_traffic:{enabled:true,size_mb:1024},sandbox:{enabled:false,size_mb:2048}},
   sizes:{log_forwarder:1024,network_traffic:32768,sandbox:2048}};
 const original={enabled_modules:{module_list:["ids","log forwarder","sandbox"]},network_traffic_setting:{network_traffic_enabled:1},
   sensor:{log_forwarder:{raw_log_capture:1},metadata_buffer:{
     traffic_metadata_buffer:{metadata_buffer_enabled:1,traffic_metadata_size:1024,other:42},
     maltrace_metadata_buffer:{metadata_buffer_enabled:0,maltrace_buffer_size:2048},other:true}}};
 const row={id:request.id,cust_id:"tenant-a",org_id:"org-a",name:"Lab",type:"modular_sensor",
   receiver_ids:["receiver-1"],dev_conf:JSON.stringify(original)};
 const desired={...original,sensor:{...original.sensor,metadata_buffer:{...original.sensor.metadata_buffer,
   log_forwarder_metadata_buffer:{metadata_buffer_enabled:1,log_forwarder_metadata_size:1024},
   traffic_metadata_buffer:{metadata_buffer_enabled:1,traffic_metadata_size:32768,other:42},
   maltrace_metadata_buffer:{metadata_buffer_enabled:1,maltrace_buffer_size:2048}}}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let stored,mode,writes;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     assert.equal(url,detail);
     return mode==="read-denied"?response({},403):response({data:stored});
   }
   assert.equal(url,base);
   assert.equal(options.method,"PUT");
   writes++;
   const {dev_conf,...body}=JSON.parse(options.body);
   assert.deepEqual(body,{id:row.id,cust_id:row.cust_id,name:row.name,type:row.type,receiver_ids:row.receiver_ids});
   const next=JSON.parse(dev_conf);
   assert.deepEqual(next,desired);
   if(mode==="write-denied")return response({},403);
   if(mode==="mismatch")delete next.sensor.metadata_buffer.other;
   stored={...stored,dev_conf:JSON.stringify(next)};
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorBuffers,undefined);
   assert.throws(()=>operation("sensor.profile.buffering.update"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowSensorBufferUpdate:true}),identity.name));
   const invoke=input=>proof.updateSensorBuffersCandidate(input);
   for(const [scenario,status,count] of [["save","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["missing-module","CONFLICT",0],["cleanup","CONFLICT",0],["malformed","NOT_OBSERVED",0],
     ["foreign","FORBIDDEN",0],["standard","FORBIDDEN",0],["read-denied","FORBIDDEN",0],
     ["write-denied","FORBIDDEN",1],["mismatch","OUTCOME_UNKNOWN",1]]){
     mode=scenario;
     writes=0;
     const initial=structuredClone(mode==="unchanged"?desired:original);
     if(mode==="missing-module")initial.enabled_modules.module_list.splice(1,1);
     if(mode==="cleanup")initial.network_traffic_setting.clean_buffer=true;
     if(mode==="malformed")initial.sensor.metadata_buffer.traffic_metadata_buffer.metadata_buffer_enabled=true;
     if(mode==="stale")initial.sensor.metadata_buffer.traffic_metadata_buffer.traffic_metadata_size=4096;
     stored={...row,dev_conf:JSON.stringify(initial)};
     if(mode==="foreign")stored.cust_id="tenant-b";
     if(mode==="standard")stored.type="";
     const input=mode==="unchanged"?{...request,expected:Object.fromEntries(Object.entries(request.sizes).map(([key,size])=>
       [key,{enabled:true,size_mb:size}]))}:request;
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:row.id,sizes:request.sizes,propagation:"NOT_VERIFIED"}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   for(const invalid of [
     {...request,sizes:{...request.sizes,sandbox:0}},{...request,sizes:{...request.sizes,network_traffic:32769}},
     {...request,sizes:{...request.sizes,log_forwarder:false}},{...request,sizes:{...request.sizes,log_forwarder:1024.5}},
     {...request,sizes:{...request.sizes,other:1024}},{...request,clean_buffer:true}
   ])assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   await lifecycle.dispose();
   assert.deepEqual(await invoke(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("AD connector interval edit preserves masked credentials, configuration and active scope",async()=>{
 const origin="https://fixture.invalid",path="/api/connectors";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:"connector-1",expected_minutes:5,interval_minutes:15};
 const conf={interval:"5",ad_domain:"example.invalid",use_ssl:true};
 const row={_id:request.id,name:"Directory logs",category:"idp",type:"ad",cust_id:"tenant-a",org_id:"org-a",active:true,
   run_on:"sensor-1",is_collect:true,is_respond:false,modified_at:3,conf:JSON.stringify(conf),filter_list:[{id:"filter-1"}]};
 const schema={common_fields:[{field_name:"interval",type:"number",backend_validator:"positive_integer"},
   {field_name:"ad_domain",type:"text"},{field_name:"use_ssl",type:"boolean",dependency:"advanced_setting"},
   {field_name:"password",type:"password"}]};
 const list=path+"?"+new URLSearchParams({name:row.name,category:row.category,cust_id:row.cust_id});
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,stored,writes,reads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(options.method==="GET"){
     if(url===list)return response({data:mode==="ambiguous"?[stored,{...stored,_id:"other"}]:[stored]});
     if(url===path+"/configurations")return response({data:mode==="unsupported"?{}:{idp:{ad:schema}}});
     assert.equal(url,path+"/"+row._id);
     reads++;
     return mode==="read-denied"?response({},403):response({data:mode==="stale"&&reads===2?{...stored,modified_at:4}:stored});
   }
   assert.equal(url,path);
   assert.equal(options.method,"PUT");
   writes++;
   const submitted=JSON.parse(options.body);
   assert.deepEqual(submitted,{name:row.name,cust_id:row.cust_id,category:row.category,type:row.type,run_on:row.run_on,
     is_collect:true,is_respond:false,filter_list:["filter-1"],advanced_setting:true,conf:JSON.stringify({...conf,interval:15})});
   if(mode==="write-denied")return response({},403);
   stored={...stored,conf:submitted.conf};
   if(mode==="wrong-interval")stored.conf=JSON.stringify({...conf,interval:6});
   if(mode==="changed-config")stored.conf=JSON.stringify({...conf,interval:15,use_ssl:false});
   if(mode==="changed-filter")stored.filter_list=[];
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateAdInterval,undefined);
   assert.throws(()=>operation("connector.ad.interval.update"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowAdIntervalUpdate:true}),identity.name));
   for(const [scenario,status,count] of [["save","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["unsupported","NOT_OBSERVED",0],["ambiguous","CONFLICT",0],["unmasked","FORBIDDEN",0],["foreign","FORBIDDEN",0],
     ["non-ad","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],
     ["wrong-interval","OUTCOME_UNKNOWN",1],["changed-config","OUTCOME_UNKNOWN",1],["changed-filter","OUTCOME_UNKNOWN",1]]){
     mode=scenario;
     reads=writes=0;
     stored={...row};
     if(mode==="foreign")stored.cust_id="tenant-b";
     if(mode==="non-ad")stored.type="demo";
     if(mode==="unmasked")stored.conf=JSON.stringify({...conf,password:"fixture-only"});
     const input=mode==="unchanged"?{...request,interval_minutes:5}:request;
     assert.deepEqual(await proof.updateAdIntervalCandidate(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:row._id,interval_minutes:input.interval_minutes,propagation:"NOT_VERIFIED"}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   for(const invalid of [{...request,interval_minutes:0},{...request,interval_minutes:1.5},{...request,password:"fixture-only"}])
     assert.deepEqual(await proof.updateAdIntervalCandidate(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   await lifecycle.dispose();
   assert.deepEqual(await proof.updateAdIntervalCandidate(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("case rename changes only the name of a case in the native tenant",async()=>{
 const origin="https://fixture.invalid",detail="/api/cases/case-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:"case-1",expected_name:"Old name",name:"  Reviewed case  "};
 const row={_id:request.id,cust_id:"tenant-a",name:request.expected_name,status:"New",severity:"Low",
   assignee:"analyst",tags:["investigation"],size:2,ticket_id:12,version:3};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,stored,writes,role;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:{...identity,user_role:role}});
   assert.equal(url,detail);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     if(mode==="missing")return response({},404);
     if(mode==="read-denied")return response({},403);
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   assert.deepEqual(JSON.parse(options.body),{name:request.name.trim()});
   writes++;
   if(mode==="write-denied")return response({},403);
   if(mode==="write-conflict")return response({},409);
   stored={...stored,name:request.name.trim(),version:4};
   if(mode==="wrong-name")stored.name="Other";
   if(mode==="changed-status")stored.status="Resolved";
   if(mode==="changed-scope")stored.cust_id="tenant-b";
   if(mode==="session-change")role="partner";
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).renameCase,undefined);
   assert.throws(()=>operation("case.rename"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=createReadProof(page,origin,{allowCaseRename:true});
   const invoke=input=>lifecycle.wrapProof(bindNativeIdentity(proof,identity.name)).renameCaseCandidate(input);
   for(const [scenario,status,count] of [["save","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["foreign","FORBIDDEN",0],["other-org","FORBIDDEN",0],["missing","NOT_OBSERVED",0],["read-denied","FORBIDDEN",0],
     ["write-denied","FORBIDDEN",1],["write-conflict","CONFLICT",1],["wrong-name","OUTCOME_UNKNOWN",1],
     ["changed-status","OUTCOME_UNKNOWN",1],["changed-scope","OUTCOME_UNKNOWN",1],["session-change","OUTCOME_UNKNOWN",1]]){
     mode=scenario;
     writes=0;
     role="tenant";
     stored={...row};
     if(mode==="foreign")stored.cust_id="tenant-b";
     if(mode==="other-org")stored.org_id="org-b";
     if(mode==="stale")stored.name="Already changed";
     const input=mode==="unchanged"?{...request,name:request.expected_name}:request;
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:row._id,name:input.name.trim()}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   role="tenant";
   writes=0;
   for(const invalid of [{...request,name:" "},{...request,name:"x".repeat(201)},
     {...request,id:"../other"},{...request,name:"Invalid\nname"},{...request,update_alerts:true}])
     assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   await lifecycle.dispose();
   assert.deepEqual(await invoke(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("ATH manual run sends only a scoped actionless definition and checks manual history advancement",async()=>{
 const origin="https://fixture.invalid",id="watcher-1",name="Lab watcher",queryId="query-1";
 const history="/api/watch_status?cust_id=tenant-a",target="/api/alert_watchers/run_playbook/"+id;
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const definition={input:{search:{indices:["aella-ser-*"],reference:queryId,aggs:{},
   time_range:{range:{write_time:{gte:"{{ctx.trigger.scheduled_time}}||-5m",lte:"{{ctx.trigger.scheduled_time}}"}}}}},
   trigger:{schedule:{interval:"5m"}},condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},
   actions:{},metadata:{name,query_id:queryId,interval:{type:"m",value:5},actions:{}}};
 const watcher={_id:"native-1",id,name,active:false,default:false,cust_id:"tenant-a",org_id:"org-a",tenants:["tenant-a"],
   tenant_grps:[],query_ids:[queryId],per_tenant:false,created_user:"fixture",created_timestamp:1,last_modified_timestamp:2,
   conf:JSON.stringify(definition)};
 const track={track_rule_id:id,track_rule_name:name,org_id:"org-a",cust_id:"tenant-a"};
 const run={...track,run_type:"manual",start_ts:1740000000000,end_ts:1740000001250,stages:{
   input:{summary:{status:"success",message:"private input"}},
   action:{summary:{status:"skipped",errors:"private diagnostics"}}}};
 const data={id,kind:"manual",start_ts:run.start_ts,end_ts:run.end_ts,stages:{input:"success",action:"skipped"},history:"ADVANCED"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,writes,reads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.redirect,"error");
   assert.equal(options.credentials,"same-origin");
   if(url==="/api/alert_watchers/"+id){
     reads++;
     if(mode==="foreign")return response({data:{...watcher,cust_id:"tenant-b"}});
     if(mode==="active")return response({data:{...watcher,active:true}});
     if(mode==="changed"&&reads===2)return response({data:{...watcher,last_modified_timestamp:3}});
     if(mode==="actions")return response({data:{...watcher,conf:JSON.stringify({...definition,actions:{email:{}}})}});
     return response({data:{...watcher,ui_only:"ignored"}});
   }
   if(url==="/api/queries/"+queryId)
     return response({data:{id:queryId,name:"Fixture query",type:"query",cust_id:mode==="other-query"?"tenant-b":"tenant-a"}});
   if(url===history){
     if(mode==="history-denied")return response({},403);
     if(mode==="new-history"&&!writes)return response({data:{run_history:[]}});
     const previous={...run,start_ts:run.start_ts-100, end_ts:run.start_ts-10};
     const last_manual=writes&&mode!=="pending"?{...run,org_id:mode==="foreign-history"?"org-b":"org-a"}:
       mode==="old-run-completes"?{...run,stages:{}}:previous;
     return response({data:{run_history:[{...track,last_manual}]}});
   }
   assert.equal(url,target);
   assert.equal(options.method,"POST");
   writes++;
   const {created_timestamp,last_modified_timestamp,...expected}=watcher;
   assert.deepEqual(JSON.parse(options.body),{...expected,data:definition,disp_status:"Inactive",last_checked:"",last_triggered:"",
     query_id:queryId,query_name:"Fixture query",is_using_built_in_detection:false});
   if(mode==="write-denied")return response({},403);
   return response({data:{status:mode==="error"?500:200,response:"private diagnostic",mimetype:"text/plain"}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).runAthManual,undefined);
   assert.throws(()=>operation("ath.run.manual"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowAthManualRun:true}),identity.name));
   const request={id,expected_name:name};
   for(const [scenario,status,count] of [["ok","OK",1],["new-history","OK",1],["pending","PENDING_READBACK",1],["old-run-completes","PENDING_READBACK",1],
     ["error","EXECUTION_FAILED",1],["write-denied","FORBIDDEN",1],["foreign-history","OUTCOME_UNKNOWN",1],
     ["history-denied","FORBIDDEN",0],["foreign","FORBIDDEN",0],["other-query","FORBIDDEN",0],
     ["active","NOT_OBSERVED",0],["actions","NOT_OBSERVED",0],["changed","CONFLICT",0]]){
     mode=scenario;
     reads=writes=0;
     assert.deepEqual(await proof.runAthManualCandidate(request),status==="OK"?{status,data}:
       status==="PENDING_READBACK"?{status,data:{id}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   assert.deepEqual(await proof.runAthManualCandidate({...request,conf:definition}),{status:"INVALID_INPUT"});
   await lifecycle.dispose();
   assert.deepEqual(await proof.runAthManualCandidate(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("case status changes use the native resolution values and leave linked alert states unrequested",async()=>{
 const origin="https://fixture.invalid",detail="/api/cases/case-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const row={_id:"case-1",cust_id:"tenant-a",name:"Lab case",status:"New",severity:"Low",assignee:"analyst",
   tags:["investigation"],size:2,ticket_id:12,version:3};
 const request={id:row._id,expected_status:"New",expected_resolution:"",status:"Resolved",resolution:"Benign"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,stored,writes,desired;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,detail);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET")return mode==="read-denied"?response({},403):response({data:stored});
   assert.equal(options.method,"PUT");
   writes++;
   const input=JSON.parse(options.body);
   assert.deepEqual(input,desired);
   if(mode==="write-denied")return response({},403);
   const {update_alerts,...fields}=input;
   stored={...stored,...fields,version:4};
   if(mode==="wrong-status")stored.status="Cancelled";
   if(mode==="wrong-resolution")stored.resolution="True Positive";
   if(mode==="changed-case")stored.tags=[];
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateCaseStatus,undefined);
   assert.throws(()=>operation("case.status.update"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowCaseStatusUpdate:true}),identity.name));
   const invoke=input=>proof.updateCaseStatusCandidate(input);
   for(const [scenario,status,count] of [["resolve","OK",1],["cancel","OK",1],["reopen","OK",1],["escalate","OK",1],
     ["progress","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],["stale-resolution","CONFLICT",0],
     ["foreign","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["write-denied","FORBIDDEN",1],
     ["wrong-status","OUTCOME_UNKNOWN",1],["wrong-resolution","OUTCOME_UNKNOWN",1],["changed-case","OUTCOME_UNKNOWN",1]]){
     mode=scenario;
     writes=0;
     stored={...row};
     let input=request;
     desired={status:"Resolved",resolution:"Benign",update_alerts:false};
     if(mode==="cancel"){
       input={...request,status:"Cancelled",resolution:""};
       desired={status:"Cancelled",resolution:"",update_alerts:false};
     }
     if(mode==="reopen"){
       stored={...stored,status:"Resolved",resolution:"True Positive"};
       input={...request,expected_status:"Resolved",expected_resolution:"True Positive",status:"New",resolution:""};
       desired={status:"New",resolution:""};
     }
     if(mode==="escalate"||mode==="progress"){
       input={...request,status:mode==="escalate"?"Escalated":"In Progress",resolution:""};
       desired={status:input.status};
     }
     if(mode==="unchanged")input={...request,status:"New",resolution:""};
     if(mode==="foreign")stored.cust_id="tenant-b";
     if(mode==="stale")stored.status="In Progress";
     if(mode==="stale-resolution")stored.resolution="False Positive";
     assert.deepEqual(await invoke(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:row._id,status:input.status,resolution:input.resolution,alert_update_requested:false}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   for(const invalid of [{...request,status:"Closed"},{...request,resolution:"None"},{...request,status:"New"},
     {...request,update_alerts:true},{...request,comment:"extra"}])
     assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   await lifecycle.dispose();
   assert.deepEqual(await invoke(request),{status:"AUTH_REQUIRED"});
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("tenant RBAC inventory projects only scoped user assignments and referenced profile names",async()=>{
 const origin="https://fixture.invalid",cust_id="tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id,org_id:"org-a"};
 const user={user_id:"user-1",cust_id,org_id:"org-a",user_role:"tenant",priv_profile_id:"profile-1",email:"private@example.invalid"};
 const profile={profile_id:"profile-1",display_name:"Analyst",privileges:{private:true}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,requests,role;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:{...identity,user_role:role}});
   assert.equal(options.method,"GET");
   assert.equal(options.redirect,"error");
   requests.push(url);
   if(url==="/api/tenants/tenant-a"){
     if(mode==="missing-tenant")return response({},404);
     if(mode==="tenant-denied")return response({},403);
     return response({data:{cust_id,org_id:mode==="foreign-tenant"?"org-b":"org-a"}});
   }
   if(url==="/api/users?cust_id=tenant-a"){
     if(mode==="user-denied")return response({},403);
     const rows={empty:[],duplicate:[user,user],foreign:[{...user,cust_id:"tenant-b"}],
       root:[{...user,user_role:"root"}],malformed:[{...user,user_id:null}]};
     return response({data:rows[mode]??[user]});
   }
   assert.equal(url,"/api/privilege_profiles/_names");
   if(mode==="profile-denied")return response({},403);
   if(mode==="session-change")role="partner";
   return response({data:mode==="missing-profile"?[]:mode==="duplicate-profile"?[profile,profile]:
     [profile,{profile_id:"unused",display_name:"Private profile"}]});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   const proof=createReadProof(page,origin);
   const invoke=p=>bindNativeIdentity(proof,identity.name).inspectInventoryCandidate("tenant.rbac.inventory",p);
   const common={cust_id,completeness:"unverified"},items=[{user_id:user.user_id,profile_id:profile.profile_id}];
   for(const [scenario,status,count] of [["ok","OK",3],["missing-profile","OK",3],["empty","OK",2],
     ["missing-tenant","NOT_OBSERVED",1],["tenant-denied","FORBIDDEN",1],["foreign-tenant","FORBIDDEN",1],
     ["user-denied","FORBIDDEN",2],["foreign","FORBIDDEN",2],["root","FORBIDDEN",2],
     ["duplicate","UPSTREAM_ERROR",2],["malformed","UPSTREAM_ERROR",2],["profile-denied","FORBIDDEN",3],
     ["duplicate-profile","UPSTREAM_ERROR",3],["session-change","AUTH_REQUIRED",3]]){
     mode=scenario;
     role="tenant";
     requests=[];
     const profiles=mode==="empty"?[]:[{profile_id:profile.profile_id,display_name:mode==="missing-profile"?null:profile.display_name}];
     assert.deepEqual(await invoke({cust_id}),status==="OK"?
       {status,data:{...common,items:mode==="empty"?[]:items,profiles}}:{status},scenario);
     assert.equal(requests.length,count,scenario);
   }
   mode="ok";
   role="tenant";
   requests=[];
   assert.deepEqual(await invoke({cust_id:"tenant-b"}),{status:"FORBIDDEN"});
   assert.deepEqual(await invoke({cust_id,include_credentials:true}),{status:"INVALID_INPUT"});
   assert.equal(requests.length,0);
   role="root";
   assert.equal((await invoke({cust_id})).status,"OK");
   assert.throws(()=>operation("tenant.rbac.inventory"));
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("pre-DPI filter edits preserve the scoped native profile and verify saved expressions",async()=>{
 const origin="https://fixture.invalid",detail="/api/sifter_policies/filter-profile";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:"filter-profile",expected:{enabled:false,action:"accept",expressions:[]},
   settings:{enabled:true,action:"drop",expressions:["src host 192.0.2.1 and dst port 443","dst host 198.51.100.2"]}};
 const initial={network_traffic_setting:{network_traffic_enabled:1},pre_dpi:{traffic_filtering_enabled:0,other:true},
   sensor:{log_forwarder:{raw_log_capture:1}}};
 const row={id:request.id,cust_id:"tenant-a",org_id:"org-a",name:"Lab",type:"modular_sensor",
   receiver_ids:["receiver-1"],dev_conf:JSON.stringify(initial)};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,writes,stored;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.redirect,"error");
   if(options.method==="GET"){
     assert.equal(url,detail+"?cust_id=tenant-a");
     return response({data:stored});
   }
   assert.equal(options.method,"PUT");
   assert.equal(url,detail);
   writes++;
   const next=JSON.parse(JSON.parse(options.body).dev_conf);
   assert.deepEqual(next,{...initial,pre_dpi:{...initial.pre_dpi,traffic_filtering_enabled:1,traffic_filtering_select:"drop",
     traffic_filtering_expression:request.settings.expressions}});
   if(mode==="denied")return response({},403);
   if(mode==="mismatch")next.pre_dpi.traffic_filtering_expression.reverse();
   stored={...stored,dev_conf:JSON.stringify(next)};
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorTrafficFilter,undefined);
   assert.throws(()=>operation("sensor.profile.traffic_filter.update"));
   const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
   const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowSensorTrafficFilter:true}),identity.name));
   for(const [scenario,status,count] of [["modular","OK",1],["standard","OK",1],["stale","CONFLICT",0],["inactive","CONFLICT",0],
     ["foreign","FORBIDDEN",0],["denied","FORBIDDEN",1],["mismatch","OUTCOME_UNKNOWN",1],["unchanged","UNCHANGED",0]]){
     mode=scenario;
     writes=0;
     stored={...row};
     if(mode==="standard")stored.type="";
     if(mode==="inactive")stored.dev_conf=JSON.stringify({...initial,network_traffic_setting:{network_traffic_enabled:0}});
     if(mode==="foreign")stored.cust_id="tenant-b";
     let input=mode==="unchanged"?{...request,settings:request.expected}:request;
     if(mode==="stale")input={...input,expected:{...input.expected,action:"drop"}};
     assert.deepEqual(await proof.updateSensorTrafficFilterCandidate(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:request.id,settings:input.settings,propagation:"NOT_VERIFIED"}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   for(const invalid of [{enabled:true,action:"drop",expressions:[]},
     {...request.settings,expressions:["tcp","tcp"]},{...request.settings,expressions:["tcp\n"]},
     {...request.settings,expressions:[" tcp"]},{...request.settings,action:"reject"}])
     assert.deepEqual(await proof.updateSensorTrafficFilterCandidate({...request,settings:invalid}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
   await lifecycle.dispose();
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("packet forwarding uses the native VXLAN fields and a fixed approved receiver destination",async()=>{
 const origin="https://fixture.invalid",detail="/api/sifter_policies/forwarding-profile";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const approval={id:"packet-1",ip:"192.0.2.10",port:4789,engine_id:"sensor-1",vxlan1_id:7};
 const request={id:"forwarding-profile",expected:{enabled:false,ingress_bytes:2048,egress_bytes:512},
   settings:{enabled:true,ingress_bytes:4096,egress_bytes:1024}};
 const initial={enabled_modules:{module_list:["network traffic"]},vxlan:{vxlan_enabled:0,other:7},
   nic:{max_rx_pktlen:2048,max_tx_pktlen:512},sensor:{log_forwarder:{raw_log_capture:1}}};
 const row={id:request.id,cust_id:"tenant-a",org_id:"org-a",name:"Lab",type:"modular_sensor",
   receiver_ids:[approval.id],dev_conf:JSON.stringify(initial)};
 const receiver={...approval,cust_id:"tenant-a",org_id:"org-a",type:"packet",
   receiver_conf:JSON.stringify({transport:"vxlan",engine_id:approval.engine_id,vxlan1_id:approval.vxlan1_id})};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,writes,reads,stored;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   if(url==="/api/receivers/"+approval.id){
     assert.equal(options.method,"GET");
     if(mode==="foreign")return response({data:{...receiver,cust_id:"tenant-b"}});
     if(mode==="changed-target")return response({data:{...receiver,ip:"192.0.2.11"}});
     if(mode==="json")return response({data:{...receiver,type:"json"}});
     return response({data:receiver});
   }
   if(options.method==="GET"){
     assert.equal(url,detail+"?cust_id=tenant-a");
     reads++;
     return response({data:mode==="profile-changed"&&reads===2?{...stored,modified_at:99}:stored});
   }
   assert.equal(options.method,"PUT");
   assert.equal(url,detail);
   writes++;
   const body=JSON.parse(options.body),config=JSON.parse(body.dev_conf);
   assert.deepEqual(body.receiver_ids,[approval.id]);
   assert.deepEqual(config,{...initial,vxlan:{vxlan_enabled:1,other:7},nic:{max_rx_pktlen:4096,max_tx_pktlen:1024}});
   if(mode==="denied")return response({},403);
   if(mode==="mismatch")config.vxlan.vxlan_enabled=0;
   stored={...stored,dev_conf:JSON.stringify(config)};
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateSensorForwarding,undefined);
   assert.throws(()=>operation("sensor.profile.forwarding.update"));
   const invoke=(input,approved=approval)=>bindNativeIdentity(
     createReadProof(page,origin,{approvedPacketReceivers:[approved]}),identity.name).updateSensorForwardingCandidate(input);
   for(const [scenario,status,count] of [["save","OK",1],["foreign","FORBIDDEN",0],["changed-target","FORBIDDEN",0],
     ["unapproved","FORBIDDEN",0],["json","NOT_OBSERVED",0],["profile-changed","CONFLICT",0],
     ["denied","FORBIDDEN",1],["mismatch","OUTCOME_UNKNOWN",1],["unchanged","UNCHANGED",0]]){
     mode=scenario;
     reads=writes=0;
     stored={...row};
     const input=mode==="unchanged"?{...request,settings:request.expected}:request;
     const approved=mode==="unapproved"?{...approval,id:"packet-2"}:approval;
     assert.deepEqual(await invoke(input,approved),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:row.id,settings:input.settings,propagation:"NOT_VERIFIED"}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   for(const invalid of [{...request,receiver_ids:["packet-2"]},
     {...request,settings:{...request.settings,ingress_bytes:4097}},
     {...request,settings:{...request.settings,egress_bytes:63}}])
     assert.deepEqual(await invoke(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("Parser Studio draft creation requires exact approval, native sample validation and draft readback",async()=>{
 const origin="https://fixture.invalid",path="/api/connector-dl/api/v1/parsers",query="?org_id=org-a&cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const config_json={steps:[
   {module_id:"in_http_v2",step_type:"routing",enabled:true,parameters:{protocol:"http",port:7000}},
   {module_id:"generic_parsing_v1",step_type:"parsing",enabled:true,parameters:{parsing:[],store_raw_msg:false}},
   {module_id:"output_v1",step_type:"output",enabled:true,parameters:{}}
 ]};
 const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
   Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
 const request={cust_id:"tenant-a",parser_name:"Fixture parser",raw_log:"fixture sample",config_json};
 const approval={cust_id:request.cust_id,parser_name:request.parser_name,
   sha256:createHash("sha256").update(JSON.stringify(canonical(config_json))).digest("hex")};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,role,previews,writes,saved,detailReads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:{...identity,user_role:role}});
   assert.equal(options.redirect,"error");
   if(url==="/api/tenants/tenant-a")return response({data:{cust_id:request.cust_id,org_id:mode==="foreign"?"other":"org-a"}});
   if(url.startsWith(path+query+"&")){
     assert.equal(options.method,"GET");
     const matching=mode==="duplicate"?[{parser_name:request.parser_name}]:[];
     return response({parsers:matching,total:matching.length});
   }
   if(url===path+"/dryrun"){
     assert.equal(options.method,"POST");
     previews++;
     const {parser_name,...remaining}=request;
     assert.deepEqual(JSON.parse(options.body),{...remaining,org_id:"org-a",mode:"modular"});
     if(mode==="validation-denied")return response({},403);
     return response({results:[{step_type:"parsing",status:mode==="validation-failed"?"failed":"success",
       output:"private sample result"}]});
   }
   if(url===path+query){
     assert.equal(options.method,"POST");
     writes++;
     const body=JSON.parse(options.body);
     const {version,...selected}=body;
     assert.ok(Number.isFinite(Date.parse(version)));
     assert.deepEqual(selected,{org_id:"org-a",cust_id:"tenant-a",parser_name:request.parser_name,mode:"modular",
       type:"custom",status:"draft",config_json});
     if(mode==="write-denied")return response({},403);
     saved={...body,id:"saved-parser",status:mode==="mismatch"?"active":"draft"};
     return response({id:saved.id},201);
   }
   assert.equal(url,path+"/saved-parser"+query);
   if(options.method==="PUT"){
     writes++;
     const body=JSON.parse(options.body);
     assert.equal(body.status,mode.startsWith("activate")?"active":"inactive");
     assert.deepEqual(body.config_json,config_json);
     if(mode==="finalize-denied"||mode==="activate-denied")return response({},403);
     saved={...body,id:"saved-parser",status:mode==="finalize-mismatch"?"active":
       mode==="activate-mismatch"?"inactive":body.status};
     return response({id:saved.id});
   }
   detailReads++;
   return response(mode==="finalize-race"&&detailReads===2?{...saved,version:"changed"}:saved);
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).saveParserDraft,undefined);
   assert.throws(()=>operation("parser.modular.draft.create"));
   const proof=createReadProof(page,origin,{approvedParserDrafts:[approval]});
   const invoke=input=>bindNativeIdentity(proof,identity.name).saveParserDraftCandidate(input);
   for(const [scenario,status,checks,posts] of [["ok","OK",1,1],["duplicate","CONFLICT",0,0],["foreign","FORBIDDEN",0,0],
     ["validation-denied","FORBIDDEN",1,0],["validation-failed","VALIDATION_FAILED",1,0],
     ["write-denied","FORBIDDEN",1,1],["tenant-role","FORBIDDEN",0,0],["unapproved","FORBIDDEN",0,0],["mismatch","OUTCOME_UNKNOWN",1,1]]){
     mode=scenario;
     role=mode==="tenant-role"?"tenant":"root";
     previews=writes=0;
     const input=mode==="unapproved"?{...request,parser_name:"Other parser"}:request;
     assert.deepEqual(await invoke(input),status==="OK"?{status,data:{id:"saved-parser",cust_id:request.cust_id,
       parser_name:request.parser_name,status:"draft",sample_validation:"SUCCESS",deployment:"NOT_RUN"}}:{status},scenario);
     assert.deepEqual([previews,writes],[checks,posts],scenario);
   }
   mode="ok";
   previews=writes=0;
   assert.deepEqual(await invoke({...request,raw_log:"x".repeat(65537)}),{status:"INVALID_INPUT"});
   assert.deepEqual(await invoke({...request,config_json:{steps:[...config_json.steps,
     {module_id:"ruby",step_type:"enrichment",enabled:true,parameters:{}}]}}),{status:"INVALID_INPUT"});
   assert.deepEqual([previews,writes],[0,0]);
   const finalize=input=>bindNativeIdentity(proof,identity.name).finalizeParserDraftCandidate(input);
   for(const [scenario,status,checks,posts] of [["finalize","OK",1,1],["finalize-race","CONFLICT",1,0],
     ["finalize-denied","FORBIDDEN",1,1],["finalize-mismatch","OUTCOME_UNKNOWN",1,1],
     ["already-active","CONFLICT",0,0],["validation-failed","VALIDATION_FAILED",1,0]]){
     mode=scenario;
     previews=writes=detailReads=0;
     saved={id:"saved-parser",org_id:"org-a",cust_id:"tenant-a",type:"custom",mode:"modular",
       status:mode==="already-active"?"active":"draft",parser_name:request.parser_name,config_json,version:"fixture"};
     assert.deepEqual(await finalize({...request,id:saved.id}),status==="OK"?
       {status,data:{id:"saved-parser",cust_id:"tenant-a",parser_name:request.parser_name,status:"inactive",
         sample_validation:"SUCCESS",deployment:"NOT_RUN"}}:{status},scenario);
     assert.deepEqual([previews,writes],[checks,posts],scenario);
   }
   assert.equal(proof.activateApprovedParser,undefined);
   const approvedProof=createReadProof(page,origin,{approvedParserDrafts:[approval],allowApprovedParserActivate:true});
   const activate=input=>bindNativeIdentity(approvedProof,identity.name).activateApprovedParserCandidate(input);
   for(const [scenario,status,posts] of [["activate","OK",1],["activate-denied","FORBIDDEN",1],
     ["activate-mismatch","OUTCOME_UNKNOWN",1],["draft","CONFLICT",0],["changed-config","FORBIDDEN",0],
     ["activate-unchanged","UNCHANGED",0]]){
     mode=scenario;
     previews=writes=detailReads=0;
     const {raw_log,config_json: approvedConfig,...target}=request;
     saved={id:"saved-parser",org_id:"org-a",cust_id:"tenant-a",type:"custom",mode:"modular",
       status:mode==="draft"?"draft":mode==="activate-unchanged"?"active":"inactive",
       parser_name:request.parser_name,config_json:mode==="changed-config"?{steps:[]}:approvedConfig,version:"fixture"};
     const input={...target,id:saved.id,expected:mode==="activate-unchanged"?"active":"inactive"};
     assert.deepEqual(await activate(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:"saved-parser",cust_id:request.cust_id,parser_name:request.parser_name,status:"active",
         propagation:"NOT_VERIFIED"}}:{status},scenario);
     assert.deepEqual([previews,writes],[0,posts],scenario);
   }
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("case comment creation verifies new native comment and case scope without returning comment content",async()=>{
 const origin="https://fixture.invalid",detail="/api/cases/case-1",target=detail+"/comments";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const row={_id:"case-1",cust_id:"tenant-a",org_id:"org-a"};
 const request={id:row._id,comment:"Investigation update\n- reviewed evidence ✓"};
 const item={_id:"comment-1",comment:request.comment,case_id:row._id,user:identity.user_id,private:"discard"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,writes,reads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:mode==="identity-swapped"&&writes?
     {...identity,user_id:"other"}:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(url===detail){
     assert.equal(options.method,"GET");
     if(mode==="missing")return response({},404);
     return response({data:["foreign",...(writes?["scope-changed"]:[])].includes(mode)?{...row,cust_id:"tenant-b"}:row});
   }
   assert.equal(url,target);
   if(options.method==="GET"){
     reads++;
     if(mode==="comments-hidden")return response({},403);
     if(mode==="preexisting")return response({data:[item]});
     if(!writes||mode==="missing-readback")return response({data:[]});
     if(mode==="wrong-author")return response({data:[{...item,user:"different"}]});
     if(mode==="wrong-content")return response({data:[{...item,comment:"different"}]});
     if(mode==="ambiguous")return response({data:[item,item]});
     return response({data:[item]});
   }
   assert.equal(options.method,"POST");
   assert.deepEqual(JSON.parse(options.body),{comment:request.comment});
   writes++;
   if(mode==="edit-denied")return response({},403);
   if(mode==="invalid-native")return response({},422);
   return response({data:item});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createCaseComment,undefined);
   assert.throws(()=>operation("case.comment.create"));
   for(const [scenario,status,count] of [["success","OK",1],["foreign","FORBIDDEN",0],["missing","NOT_OBSERVED",0],
     ["comments-hidden","FORBIDDEN",0],["edit-denied","FORBIDDEN",1],["invalid-native","INVALID_INPUT",1],
     ...["wrong-author","wrong-content","ambiguous","scope-changed","missing-readback","preexisting","identity-swapped"]
       .map(scenario=>[scenario,"OUTCOME_UNKNOWN",1])]){
     [mode,writes,reads]=[scenario,0,0];
     const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
     const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowCaseCommentCreate:true}),identity.name));
     assert.deepEqual(await proof.createCaseCommentCandidate(request),status==="OK"?
       {status,data:{id:row._id,comment_id:item._id}}:{status},scenario);
     assert.equal(writes,count,scenario);
     if(status==="OK")assert.equal(reads,2);
     await lifecycle.dispose();
     assert.deepEqual(await proof.createCaseCommentCandidate(request),{status:"AUTH_REQUIRED"});
   }
   [mode,writes,reads]=["success",0,0];
   const proof=bindNativeIdentity(createReadProof(page,origin,{allowCaseCommentCreate:true}),identity.name);
   for(const invalid of [{...request,user:"untrusted"},{...request,id:"other/comments"},{...request,comment:" \n\t"},{...request,comment:"bad\0text"}])
     assert.deepEqual(await proof.createCaseCommentCandidate(invalid),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("case creation checks exact scoped SER alert references and verifies saved links",async()=>{
 const origin="https://fixture.invalid",detail="/api/cases/case-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const alerts=[{_id:"alert-1",_index:"aella-ser-2026.12.01"},{_id:"alert-1",_index:"aella-ser-2026.12.02"},
   {_id:"alert-2",_index:"aella-ser-2026.12.02"}];
 const row={_id:"case-1",cust_id:identity.cust_id,org_id:identity.org_id};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,writes,lookups,reads;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:mode==="identity-swapped"&&writes?
     {...identity,user_id:"other"}:identity});
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(url==="/api/asset_events"){
     lookups++;
     assert.equal(options.method,"POST");
     const {query}=JSON.parse(options.body);
     assert.deepEqual(query._source,["tenantid"]);
     assert.equal(query.size,alerts.length);
     assert.deepEqual(query.query.constant_score.filter.bool,{
       must:[{term:{"tenantid.keyword":"tenant-a"}}],minimum_should_match:1,
       should:[{bool:{filter:[{term:{_index:alerts[0]._index}},{ids:{values:["alert-1"]}}]}},
               {bool:{filter:[{term:{_index:alerts[1]._index}},{ids:{values:["alert-1","alert-2"]}}]}}]});
     if(mode==="read-denied")return response({},403);
     const hits=alerts.map(ref=>({...ref,_source:{tenantid:mode==="foreign"?"tenant-b":"tenant-a"}}));
     if(mode==="missing")hits.pop();
     if(mode==="wrong-index")hits[0]._index="aella-ser-unrequested";
     return response({data:{timed_out:mode==="timeout",_shards:{failed:0},hits:{hits}}});
   }
   if(url==="/api/cases"){
     assert.equal(options.method,"POST");
     writes++;
     assert.deepEqual(JSON.parse(options.body),{cust_id:row.cust_id,alerts});
     if(mode==="edit-denied")return response({},403);
     if(mode==="invalid-native")return response({},422);
     return response({data:row});
   }
   assert.equal(options.method,"GET");
   reads++;
   if(url===detail)return response({data:mode==="scope-changed"?{...row,cust_id:"tenant-b"}:row});
   assert.equal(url,detail+"/alerts");
   return response({data:mode==="wrong-links"?[alerts[0],alerts[0],alerts[2]]:alerts.toReversed()});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).createCase,undefined);
   assert.throws(()=>operation("case.create"));
   for(const [scenario,status,count] of [["success","OK",1],["missing","NOT_OBSERVED",0],["wrong-index","NOT_OBSERVED",0],
     ["foreign","FORBIDDEN",0],["read-denied","FORBIDDEN",0],["timeout","UPSTREAM_ERROR",0],
     ["edit-denied","FORBIDDEN",1],["invalid-native","INVALID_INPUT",1],["wrong-links","OUTCOME_UNKNOWN",1],
     ["scope-changed","OUTCOME_UNKNOWN",1],["identity-swapped","OUTCOME_UNKNOWN",1]]){
     [mode,writes,lookups,reads]=[scenario,0,0,0];
     const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
     const proof=lifecycle.wrapProof(bindNativeIdentity(createReadProof(page,origin,{allowCaseCreate:true}),identity.name));
     const request={alerts};
     assert.deepEqual(await proof.createCaseCandidate(request),status==="OK"?
       {status,data:{id:row._id,alert_count:alerts.length}}:{status},scenario);
     assert.equal(lookups,1,scenario);
     assert.equal(writes,count,scenario);
     if(status==="OK")assert.equal(reads,2);
     await lifecycle.dispose();
     assert.deepEqual(await proof.createCaseCandidate(request),{status:"AUTH_REQUIRED"});
   }
   [mode,writes,lookups,reads]=["success",0,0,0];
   const proof=bindNativeIdentity(createReadProof(page,origin,{allowCaseCreate:true}),identity.name);
   for(const invalid of [{alerts:[],cust_id:"other"},{alerts:[]},{alerts:[alerts[0],alerts[0]]},
     {alerts:[{...alerts[0],_index:"aella-ser-*"}]},{alerts:[{...alerts[0],_id:"a/b"}]}])
     assert.deepEqual(await proof.createCaseCandidate(invalid),{status:"INVALID_INPUT"});
   assert.equal(lookups,0);
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("structured event counts use fixed tenant-scoped minute buckets and bounded readback",async()=>{
 const origin="https://fixture.invalid",path="/api/asset_events";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const minute=Math.floor(Date.now()/60000)*60000-600000;
 const parameters={start:minute+30,end:minute+180000,min_score:70};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,calls;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:mode!=="lost"||!calls});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,path);
   assert.equal(options.method,"POST");
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   assert.deepEqual(JSON.parse(options.body),{query:{size:0,timeout:"2s",track_total_hits:false,
     query:{constant_score:{filter:{bool:{must:[{range:{timestamp:{gte:parameters.start,lte:parameters.end}}},
       {range:{score:{gte:70}}},{term:{"tenantid.keyword":"tenant-a"}}]}}}},
     aggs:{events_by_minute:{date_histogram:{field:"timestamp",fixed_interval:"1m",min_doc_count:1}}}}});
   calls++;
   if(mode==="deny")return response({},403);
   const first={key:minute,doc_count:3,key_as_string:"not returned",private:"discard"};
   const second={key:minute+120000,doc_count:2};
   const buckets=new Map([
     ["empty",[]],["duplicate",[first,first]],["out-of-order",[second,first]],
     ["unaligned",[{...first,key:minute+1}]],["out-of-window",[{...first,key:minute-60000}]],
     ["unsafe-count",[{...first,doc_count:Number.MAX_SAFE_INTEGER+1}]]
   ]).get(mode)??[first,second];
   return response({data:{timed_out:mode==="timeout",_shards:{failed:mode==="shards"?1:0},
     aggregations:{events_by_minute:{buckets}}}});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("event.count_by_minute"));
   for(const [scenario,status] of [["success","OK"],["empty","OK"],["deny","FORBIDDEN"],["lost","AUTH_REQUIRED"],
     ...["duplicate","out-of-order","unaligned","out-of-window","unsafe-count","shards"].map(name=>[name,"UPSTREAM_ERROR"]),["timeout","DEADLINE_REACHED"]]){
     [mode,calls]=[scenario,0];
     const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
     const items=scenario==="empty"?[]:[{minute_start:minute,event_count:3},{minute_start:minute+120000,event_count:2}];
     assert.deepEqual(await proof.inspectInventoryCandidate("event.count_by_minute",parameters),status==="OK"?
       {status,data:{items,window_start:parameters.start,window_end:parameters.end,completeness:"unverified"}}:{status},scenario);
     assert.equal(calls,1);
   }
   [mode,calls]=["success",0];
   const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
   for(const invalid of [null,{...parameters,cust_id:"foreign"},{...parameters,query:{}},{...parameters,offset:0},
     {...parameters,min_score:"70"},{...parameters,start:parameters.end-3600001}])
     assert.deepEqual(await proof.inspectInventoryCandidate("event.count_by_minute",invalid),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("case comment edits require the native author and expected text before saving",async()=>{
 const origin="https://fixture.invalid",detail="/api/cases/case-1",comments=detail+"/comments";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const base={_id:"comment-1",case_id:"case-1",user:identity.user_id,comment:"Original"};
 const request={id:"case-1",comment_id:base._id,expected_comment:base.comment,comment:"Corrected"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,writes,stored;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.credentials,"same-origin");
   if(url===detail)return response({data:{_id:request.id,cust_id:mode==="case-moved"&&writes?"other":identity.cust_id}});
   if(url===comments){
     assert.equal(options.method,"GET");
     return response({data:mode==="missing"?[]:mode==="duplicate"?[stored,stored]:[stored]});
   }
   assert.equal(url,comments+"/"+base._id);
   assert.equal(options.method,"PUT");
   assert.equal(options.redirect,"error");
   assert.deepEqual(JSON.parse(options.body),{comment:request.comment});
   writes++;
   if(mode==="denied")return response({},403);
   if(mode==="conflict")return response({},409);
   if(mode!=="bad-readback")stored={...stored,comment:request.comment};
   return response({data:base._id});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateCaseComment,undefined);
   assert.throws(()=>operation("case.comment.update"));
   const proof=bindNativeIdentity(createReadProof(page,origin,{allowCaseCommentUpdate:true}),identity.name);
   for(const [scenario,status,count] of [["success","OK",1],["unchanged","UNCHANGED",0],["stale","CONFLICT",0],
     ["duplicate","CONFLICT",0],["missing","NOT_OBSERVED",0],["other-author","FORBIDDEN",0],["denied","FORBIDDEN",1],
     ["conflict","CONFLICT",1],["case-moved","OUTCOME_UNKNOWN",1],["bad-readback","OUTCOME_UNKNOWN",1]]){
     [mode,writes,stored]=[scenario,0,{...base}];
     if(mode==="other-author")stored.user="other-user";
     if(mode==="stale")stored.comment="Concurrent edit";
     const input=mode==="unchanged"?{...request,comment:base.comment}:request;
     assert.deepEqual(await proof.updateCaseCommentCandidate(input),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:request.id,comment_id:base._id}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   assert.deepEqual(await proof.updateCaseCommentCandidate({...request,comment_id:"another/../comment"}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("custom dashboard inventory returns tenant-owned references without native configuration or ACL fields",async()=>{
 const origin="https://fixture.invalid",path="/api/custom_objects/dashboard?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const dashboard={id:"dash-1",name:"Tenant dashboard",object_type:"dashboard",cust_id:"tenant-a",org_id:"org-a",
   data:{charts:["private-chart"]},acls:[{subject_id:"private-user"}]};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let scenario,calls;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:scenario!=="expired"||calls===0});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,path);
   assert.equal(options.method,"GET");
   assert.equal(options.credentials,"same-origin");
   calls++;
   if(scenario==="denied")return response({},403);
   const own={...dashboard};
   if(scenario==="foreign")own.cust_id="tenant-b";
   if(scenario==="foreign-org")own.org_id="org-b";
   if(scenario==="unexpected-type")own.object_type="chart";
   return response({data:scenario==="duplicate"?[own,own]:scenario==="empty"?[]:
     [own,{...dashboard,cust_id:"all-tenants",name:"Shared"}, {...dashboard,cust_id:"",name:"Legacy shared"}]});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("dashboard.custom.list"));
   for(const [mode,status] of [["success","OK"],["empty","OK"],["denied","FORBIDDEN"],["foreign","FORBIDDEN"],
     ["foreign-org","FORBIDDEN"],["duplicate","UPSTREAM_ERROR"],["unexpected-type","UPSTREAM_ERROR"],["expired","AUTH_REQUIRED"]]){
     [scenario,calls]=[mode,0];
     const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
     assert.deepEqual(await proof.inspectInventoryCandidate("dashboard.custom.list"),status==="OK"?
       {status,data:{items:mode==="empty"?[]:[{id:dashboard.id,name:dashboard.name}],completeness:"unverified"}}:{status},mode);
     assert.equal(calls,1);
   }
   calls=0;
   const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
   assert.deepEqual(await proof.inspectInventoryCandidate("dashboard.custom.list",{cust_id:"tenant-b"}),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("custom dashboard rename updates the saved title and preserves layout and ACLs",async()=>{
 const origin="https://fixture.invalid",target="/api/custom_objects/dashboard/dash-1?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const input={id:"dash-1",expected_name:"Before",name:" After "};
 const baseline={id:input.id,name:input.expected_name,object_type:"dashboard",cust_id:"tenant-a",org_id:"org-a",
   data:{id:input.id,title:input.expected_name,version:"v2",charts:[{id:"chart-1",density_layouts:{}}]},
   acls:[{subject_type:"user",subject_id:"u1"}],permissions:{update:true}};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let scenario,stored,writes;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:scenario!=="expired"||!writes});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,target);
   if(options.method==="GET")return response({data:stored});
   assert.equal(options.method,"PUT");
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   const payload=JSON.parse(options.body);
   assert.deepEqual(payload,{name:"After",data:{...baseline.data,title:"After"}});
   writes++;
   if(scenario==="denied")return response({},403);
   if(scenario==="native-stale")return response({},409);
   if(scenario==="native-invalid")return response({},422);
   stored={...stored,...payload};
   if(scenario==="lost-layout")stored.data.charts=[];
   if(scenario==="changed-acl")stored.acls=[];
   return response({});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).renameDashboard,undefined);
   assert.throws(()=>operation("dashboard.custom.rename"));
   for(const [mode,status,count] of [["success","OK",1],["unchanged","UNCHANGED",0],["title-mismatch","CONFLICT",0],
     ["stale","CONFLICT",0],["foreign-org","FORBIDDEN",0],["denied","FORBIDDEN",1],["native-stale","CONFLICT",1],
     ["native-invalid","INVALID_INPUT",1],["lost-layout","OUTCOME_UNKNOWN",1],["changed-acl","OUTCOME_UNKNOWN",1],
     ["expired","OUTCOME_UNKNOWN",1]]){
     [scenario,stored,writes]=[mode,structuredClone(baseline),0];
     if(mode==="title-mismatch")stored.data.title="Changed title";
     if(mode==="foreign-org")stored.org_id="org-b";
     if(mode==="stale")stored.name="Renamed already";
     const arg=mode==="unchanged"?{...input,name:input.expected_name}:input;
     const proof=bindNativeIdentity(createReadProof(page,origin,{allowDashboardRename:true}),identity.name);
     assert.deepEqual(await proof.renameDashboardCandidate(arg),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:input.id,name:arg.name.trim()}}:{status},mode);
     assert.equal(writes,count,mode);
   }
   writes=0;
   const proof=bindNativeIdentity(createReadProof(page,origin,{allowDashboardRename:true}),identity.name);
   assert.deepEqual(await proof.renameDashboardCandidate({...input,acls:[]}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("native watchlist inventory and detail project counts and enforce scope",async()=>{
 const origin="https://fixture.invalid",path="/api/lookups";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const watchlist={_id:"list-1",name:"Fixture IPs",type:"ip",cust_id:identity.cust_id,org_id:identity.org_id,
   values:["198.51.100.4","198.51.100.7"],in_use:{rule:["private"]}};
 const expected={id:watchlist._id,name:watchlist.name,type:"ip",value_count:2};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,calls;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:mode!=="expired"||!calls});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(options.method,"GET");
   assert.equal(options.credentials,"same-origin");
   const detail=url===path+"/list-1";
   if(!detail)assert.equal(url,path+"?cust_id=tenant-a");
   calls++;
   if(mode==="denied")return response({},403);
   if(mode==="missing")return response({},404);
   const row={...watchlist};
   if(mode==="foreign")row.cust_id="tenant-b";
   if(mode==="other-org")row.org_id="org-b";
   if(mode==="wrong-type")row.type="number";
   return response({data:detail?row:mode==="duplicate"?[row,row]:
     [row,{...watchlist,_id:"shared-list",cust_id:"all-tenants"}]});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.throws(()=>operation("watchlist.list"));
   assert.throws(()=>operation("watchlist.detail"));
   for(const [operation,params] of [["watchlist.list",null],["watchlist.detail",{id:"list-1"}]]){
     for(const [scenario,status] of [["success","OK"],["foreign","FORBIDDEN"],["other-org","FORBIDDEN"],
       ["denied","FORBIDDEN"],["wrong-type","UPSTREAM_ERROR"],["expired","AUTH_REQUIRED"],
       ...(params?[["missing","NOT_OBSERVED"]]:[["duplicate","UPSTREAM_ERROR"]])]){
       [mode,calls]=[scenario,0];
       const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
       assert.deepEqual(await proof.inspectInventoryCandidate(operation,params),status==="OK"?
         {status,data:params?expected:{items:[expected],completeness:"unverified"}}:{status},scenario);
       assert.equal(calls,1);
     }
   }
   calls=0;
   const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
   assert.deepEqual(await proof.inspectInventoryCandidate("watchlist.detail",{id:"../list-1"}),{status:"INVALID_INPUT"});
   assert.deepEqual(await proof.inspectInventoryCandidate("watchlist.list",{cust_id:"tenant-b"}),{status:"INVALID_INPUT"});
   assert.equal(calls,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("log filter rename preserves native rules and existing assignments",async()=>{
 const origin="https://fixture.invalid",target="/api/logfwd_filters/filter-1";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const baseline={_id:"filter-1",name:"Before",cust_id:identity.cust_id,org_id:identity.org_id,
   content:JSON.stringify({dev_type:"",rules:{srcport:{type:"number",op:"==",value:[5560]}}}),
   in_use:{connector:["fixture-b","fixture-a"]}};
 const input={id:baseline._id,expected_name:baseline.name,name:" After "};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,stored,writes;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,target);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET")return mode==="missing"?response({},404):response({data:stored});
   assert.equal(options.method,"PUT");
   writes++;
   assert.deepEqual(JSON.parse(options.body),{name:"After",cust_id:identity.cust_id,content:baseline.content});
   if(mode==="denied")return response({},403);
   if(mode==="native-invalid")return response({},422);
   stored={...stored,name:"After",in_use:{connector:["fixture-a","fixture-b"]}};
   if(mode==="changed-rules")stored.content="{}";
   if(mode==="changed-assignment")stored.in_use={};
   return response({data:stored});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).renameLogFilter,undefined);
   assert.throws(()=>operation("log_filter.rename"));
   const proof=bindNativeIdentity(createReadProof(page,origin,{allowLogFilterRename:true}),identity.name);
   for(const [scenario,status,count] of [["success","OK",1],["unchanged","UNCHANGED",0],["foreign","FORBIDDEN",0],
     ["stale","CONFLICT",0],["missing","NOT_OBSERVED",0],["denied","FORBIDDEN",1],["native-invalid","INVALID_INPUT",1],
     ["changed-rules","OUTCOME_UNKNOWN",1],["changed-assignment","OUTCOME_UNKNOWN",1]]){
     [mode,stored,writes]=[scenario,structuredClone(baseline),0];
     if(mode==="stale")stored.name="Modified";
     if(mode==="foreign")stored.cust_id="foreign";
     const arg=mode==="unchanged"?{...input,name:baseline.name}:input;
     assert.deepEqual(await proof.renameLogFilterCandidate(arg),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:input.id,name:arg.name.trim()}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   writes=0;
   assert.deepEqual(await proof.renameLogFilterCandidate({...input,content:"{}"}),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("traffic inventory uses native tenant filtering and projects application and group metadata",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",
   cust_id:"tenant-a",org_id:"org-a"};
 const row={_id:"app-1",app_id:20027,app_name:"Native app",proto:"http",in_use:["private-group"],
   cust_id:identity.cust_id,org_id:identity.org_id,pattern:"private-match"};
 const group={_id:"group-1",name:"Native group",apps:["20027","584"],system:false,
   cust_id:identity.cust_id,org_id:identity.org_id};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,calls,application,role=identity;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:mode==="expired"&&calls?{...role,user_id:"changed"}:role});
   assert.equal(url,(application?"/api/user_apps":"/api/traffic_filter_tags")+"?cust_id=tenant-a");
   assert.equal(options.method,"GET");
   assert.equal(options.credentials,"same-origin");
   calls++;
   if(mode==="denied")return response({},403);
   const item={...(application?row:group)};
   if(mode==="foreign")item.cust_id="tenant-b";
   if(mode==="other-org")item.org_id="org-b";
   if(mode==="bad-data")item.in_use=false;
   return response({data:mode==="duplicate"?[item,item]:
     [item,{...item,_id:"shared",cust_id:"all-tenants",...(application?{}:{system:true})}]});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   for(const op of ["traffic.application.list","traffic.group.list"]){
     assert.throws(()=>operation(op));
     application=op==="traffic.application.list";
     const expected=application?{id:"app-1",name:"Native app",cust_id:"tenant-a",app_id:20027,proto:"http",assigned:true}:
       {id:"group-1",name:"Native group",cust_id:"tenant-a",app_count:2,assigned:null};
     for(const [scenario,status] of [["success","OK"],["foreign","FORBIDDEN"],["other-org","FORBIDDEN"],
       ["denied","FORBIDDEN"],["bad-data","UPSTREAM_ERROR"],["expired","AUTH_REQUIRED"],["duplicate","UPSTREAM_ERROR"]]){
       [mode,calls]=[scenario,0];
       const proof=bindNativeIdentity(createReadProof(page,origin),identity.name);
       assert.deepEqual(await proof.inspectInventoryCandidate(op),status==="OK"?
         {status,data:{items:[expected],completeness:"unverified"}}:{status},scenario);
       assert.equal(calls,1);
     }
     [mode,calls]=["success",0];
     const proof=()=>bindNativeIdentity(createReadProof(page,origin),identity.name);
     assert.deepEqual(await proof().inspectInventoryCandidate(op,{cust_id:"tenant-b"}),{status:"FORBIDDEN"});
     assert.deepEqual(await proof().inspectInventoryCandidate(op,{cust_id:"all-tenants"}),{status:"INVALID_INPUT"});
     assert.equal(calls,0);
     role={...identity,user_role:"root",cust_id:null};
     assert.deepEqual(await proof().inspectInventoryCandidate(op,{cust_id:"tenant-a"}),
       {status:"OK",data:{items:[expected],completeness:"unverified"}});
     role=identity;
   }
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("custom traffic application update verifies native criteria without altering identity or usage",async()=>{
 const origin="https://fixture.invalid",target="/api/user_apps/app-1?cust_id=tenant-a";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const before={proto:"http",is_src:false,dst_ip:"any",dst_port:"any",src_ip:"any",
   attribute:"server",operate:"contains",pattern:"old.invalid"};
 const after={...before,pattern:"new.invalid"};
 const baseline={_id:"app-1",app_id:20027,app_name:"Native app",cust_id:"tenant-a",org_id:"org-a",in_use:[],...before};
 const input={id:"app-1",cust_id:"tenant-a",expected:before,criteria:after};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldLocation=globalThis.location,oldFetch=globalThis.fetch;
 let mode,stored,writes,desired=after;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   if(url==="/auth/build_hash")return response({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return response({data:mode==="expired"&&writes?
     {...identity,user_id:"changed"}:mode==="tenant"?{...identity,user_role:"tenant",cust_id:"tenant-a"}:identity});
   assert.equal(url,target);
   assert.equal(options.credentials,"same-origin");
   assert.equal(options.redirect,"error");
   if(options.method==="GET")return mode==="missing"?response({},404):response({data:stored});
   assert.equal(options.method,"PUT");
   const payload=JSON.parse(options.body);
   assert.deepEqual(payload,{cust_id:"tenant-a",...desired});
   writes++;
   if(mode==="native-deny")return response({},403);
   if(mode==="native-conflict")return response({},409);
   if(mode==="native-invalid")return response({},422);
   stored={...stored,...payload};
   if(mode==="renumbered")stored.app_id++;
   if(mode==="incorrect-saved")stored.pattern="bad.invalid";
   if(mode==="new-usage")stored.in_use=["group-1"];
   if(mode==="protocol-change"){
     delete stored.pattern;
     delete stored.attribute;
     delete stored.operate;
   }
   return response({data:stored});
 };
 try{
   const page={url:()=>origin,evaluate:evaluateFixture};
   assert.equal(createReadProof(page,origin).updateTrafficApplication,undefined);
   assert.throws(()=>operation("traffic.application.update"));
   const tcp={proto:"tcp",is_src:false,src_ip:"any",dst_ip:"192.0.2.1",dst_port:"443"};
   for(const [scenario,status,count] of [["success","OK",1],["protocol-change","OK",1],["unchanged","UNCHANGED",0],
     ["stale","CONFLICT",0],["foreign","FORBIDDEN",0],["tenant","FORBIDDEN",0],["assigned","FORBIDDEN",0],
     ["missing","NOT_OBSERVED",0],["native-deny","FORBIDDEN",1],["native-conflict","CONFLICT",1],["native-invalid","INVALID_INPUT",1],
     ["renumbered","OUTCOME_UNKNOWN",1],["incorrect-saved","OUTCOME_UNKNOWN",1],["new-usage","OUTCOME_UNKNOWN",1],
     ["expired","OUTCOME_UNKNOWN",1]]){
     [mode,stored,writes]=[scenario,structuredClone(baseline),0];
     if(mode==="stale")stored.pattern="different.invalid";
     if(mode==="foreign")stored.org_id="other";
     if(mode==="assigned")stored.in_use=["group-1"];
     desired=mode==="unchanged"?before:mode==="protocol-change"?tcp:after;
     const proof=bindNativeIdentity(createReadProof(page,origin,{allowTrafficApplicationUpdate:true}),identity.name);
     assert.deepEqual(await proof.updateTrafficApplicationCandidate({...input,criteria:desired}),["OK","UNCHANGED"].includes(status)?
       {status,data:{id:input.id,app_id:baseline.app_id,app_name:baseline.app_name,cust_id:input.cust_id,
         proto:desired.proto,assigned:false}}:{status},scenario);
     assert.equal(writes,count,scenario);
   }
   [mode,stored,writes]=["success",structuredClone(baseline),0];
   const proof=bindNativeIdentity(createReadProof(page,origin,{allowTrafficApplicationUpdate:true}),identity.name);
   for(const arg of [{...input,criteria:{...after,app_name:"injected"}},{...input,criteria:{...after,attribute:"invalid"}}])
     assert.deepEqual(await proof.updateTrafficApplicationCandidate(arg),{status:"INVALID_INPUT"});
   assert.equal(writes,0);
 }finally{
   globalThis.fetch=oldFetch;
   if(oldLocation===undefined)delete globalThis.location;
   else globalThis.location=oldLocation;
 }
});

test("C02 the DP status and identity probes tell a transient upstream failure from an explicit denial",async()=>{
 const origin="https://fixture.invalid";
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
 const base={origin,field:null,expected:null,denial:false,approvedBuilds};
 const statusArgs={...base,op:operation("auth.status")};
 const identityArgs={...base,op:operation("user.current"),field:"trusted_binding",expected:identity.name,binding:null};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let build,auth,user;
 globalThis.location={origin};
 const fetchFixture=async url=>{
   const answer=url==="/auth/build_hash"?build:url==="/auth/is_authenticated"?auth:user;
   if(answer instanceof Error)throw answer;
   return answer();
 };
 globalThis.fetch=fetchFixture;
 const reset=()=>{globalThis.fetch=fetchFixture;build=()=>response({data:"1d34e22e"});auth=()=>response({isAuthenticated:true});user=()=>response({data:identity});};
 const abort=Object.assign(new Error("This operation was aborted"),{name:"AbortError"});
 try{
  reset();
  assert.deepEqual(await browserRead(statusArgs),{authenticated:true});
  // Network failure, timeout, 502/503 on any of the three reads: retryable, never an authentication verdict.
  for(const [label,set] of [
    ["network error on build",()=>{build=new TypeError("Failed to fetch");}],
    ["timeout on authentication",()=>{auth=abort;}],
    ["503 on build",()=>{build=()=>response({},503);}],
    ["502 on authentication",()=>{auth=()=>response({},502);}],
  ]){
    reset();set();
    await assert.rejects(browserRead(statusArgs),/Native upstream unavailable/,label);
  }
  reset();user=()=>response({},503);
  await assert.rejects(browserRead(identityArgs),/Native upstream unavailable/,"503 on the identity read");
  reset();user=new TypeError("Failed to fetch");
  await assert.rejects(browserRead(identityArgs),/Native upstream unavailable/,"network error on the identity read");
  const interrupted=status=>new Response(new ReadableStream({
    start(controller){controller.error(status===401?abort:new TypeError("Connection reset"));}
  }),{status,headers:{"content-type":"application/json"}});
  reset();auth=()=>interrupted(200);
  await assert.rejects(browserRead(statusArgs),/Native upstream unavailable/);
  reset();auth=()=>interrupted(401);
  await assert.rejects(browserRead(statusArgs),/Invalid native auth state/);
  reset();auth=()=>new Response(Uint8Array.of(255),{headers:{"content-type":"application/json"}});
  await assert.rejects(browserRead(statusArgs),error=>error instanceof TypeError);
  reset();
  let invalidResponseSignal;
  globalThis.fetch=async(url,options)=>{
    if(url==="/auth/build_hash")return build();
    invalidResponseSignal=options.signal;
    return new Response(new ReadableStream(),{headers:{"content-type":"text/html"}});
  };
  await assert.rejects(browserRead(statusArgs),/Invalid response type/);
  assert.equal(invalidResponseSignal.aborted,true,"a rejected response must stop the unread body");
  // Browsers expose manual redirects as opaque redirect responses. Redirects to sign-in
  // must not be mistaken for the fetch rejection produced by redirect:"error".
  reset();
  globalThis.fetch=async(url,options)=>{
    if(url==="/auth/build_hash")return build();
    if(options.redirect==="error")throw new TypeError("Failed to fetch");
    return {type:"opaqueredirect",status:0,body:null};
  };
  await assert.rejects(browserRead(statusArgs),/Invalid native auth state/);
  // Explicit denials keep their existing terminal outcomes.
  for(const code of [401,403]){
    reset();auth=()=>response({},code);
    await assert.rejects(browserRead(statusArgs),/Invalid native auth state/,"authentication "+code);
  }
  reset();auth=()=>response({isAuthenticated:false});
  assert.deepEqual(await browserRead(statusArgs),{authenticated:false});
  reset();user=()=>response({},401);
  assert.deepEqual(await browserRead(identityArgs),{authenticated:true,current_user_read:false});
  reset();user=()=>response({data:{...identity,name:"someone else"}});
  assert.deepEqual(await browserRead(identityArgs),{authenticated:true,identity_match:false});
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private ATH inventory requires exact tenant and watcher organization scope",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,identity.cust_id])),strictAthInventory:true};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let changes={},calls=0;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return json({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return json({data:identity});
  calls++;assert.equal(options.method,"GET");
  const watcher=url.startsWith("/api/alert_watchers");
  const row={id:"item",name:"Fixture",cust_id:"tenant-a",org_id:"org-a",...(watcher?{active:false,tenants:["tenant-a"],tenant_grps:[]}:{type:"query"}),...changes};
  return json({data:url.endsWith("/item")?row:[row]});
 };
 try{
  for(const [op,path,watcher] of [["query.saved.list","/api/queries",false],["query.saved.detail","/api/queries",false],
   ["alert.watcher.list","/api/alert_watchers",true],["alert.watcher.detail","/api/alert_watchers",true]]){
   const request={...args,op:{id:op,path,method:"GET"},parameters:op.endsWith(".detail")?{id:"item"}:null};
   changes={};assert.equal((await browserRead(request)).status,"OK");
   for(const change of [{cust_id:"other"},{org_id:"other"},...(watcher?[{org_id:undefined},{tenants:["tenant-a","other"]},{tenant_grps:["other"]}]:[])]){
    changes=change;assert.deepEqual(await browserRead(request),{status:"FORBIDDEN"});
   }
  }
  changes={};identity.user_role="root";
  const before=calls;
  assert.deepEqual(await browserRead({...args,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,identity.cust_id])),
   op:{id:"alert.watcher.list",path:"/api/alert_watchers",method:"GET"}}),{status:"FORBIDDEN"});
  assert.equal(calls,before);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("strict SOC case inventory and detail refuse missing or foreign tenant scope before projection",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,strictSocInventory:true};
 const binding=()=>sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,identity.cust_id]));
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let mode="ok",calls=0;
 const row={_id:"case-1",name:"Fixture Case",status:"New",severity:"High",score:80,created_at:1000,size:1,cust_id:"tenant-a",org_id:"org-a"};
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  calls++;
  const value={...row};
  if(mode==="foreign")value.cust_id="tenant-b";
  if(mode==="missing")delete value.cust_id;
  if(mode==="org")value.org_id="org-b";
  if(url==="/api/cases?limit=50&include_details=false")return response({data:{cases:[value],total:1}});
  assert.equal(url,"/api/cases/case-1");return response({data:value});
 };
 try{
  const list=()=>browserRead({...args,binding:binding(),op:{id:"case.list",path:"/api/cases?limit=50&include_details=false",method:"GET"}});
  const detail=()=>browserRead({...args,binding:binding(),op:{id:"case.detail",path:"/api/cases",method:"GET"},parameters:{id:"case-1"}});
  assert.equal((await list()).status,"OK");assert.equal((await detail()).status,"OK");
  for(const m of ["foreign","missing","org"]){mode=m;assert.equal((await list()).status,"FORBIDDEN");assert.notEqual((await detail()).status,"OK");}
  identity.user_role="root";const before=calls;
  assert.equal((await list()).status,"FORBIDDEN");assert.equal((await detail()).status,"FORBIDDEN");assert.equal(calls,before);
  identity.user_role="tenant";identity.cust_id="all-tenants";
  assert.equal((await list()).status,"FORBIDDEN");assert.equal(calls,before);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("root selected query inventory classifies shared and selected rows, refuses drift and other scopes",async()=>{
 const origin="https://fixture.invalid",path="/api/queries",roster="/api/tenants?fields=cust_name,cust_id";
 const sha=v=>createHash("sha256").update(v).digest("hex");
 let identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"},mode="ok",calls=[],rosters=0;
 const args=(id)=>({origin,op:{id:"query.saved.list",path,method:"GET"},field:"trusted_binding",
  expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id??null,identity.cust_id??null])),
  strictAthInventory:true,parameters:{selected_tenant_id:id}});
 const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;globalThis.location={origin};
 globalThis.fetch=async(url,opts)=>{
  assert.equal(opts.method,"GET");calls.push(url);
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url===roster){
   rosters++;if(mode==="roster-denied")return reply({},403);
   return reply({data:(mode==="removed"&&rosters===2?["tenant-b"]:["tenant-a","tenant-b"]).map(id=>({cust_id:id,cust_name:id}))});
  }
  const id=new URL(url,origin).searchParams.get("cust_id");
  assert.equal(url,path+"?cust_id="+id);
  if(mode==="denied")return reply({},403);
  if(mode==="identity-drift")identity={...identity,org_id:"changed"};
  const own={id:"q1",name:"Own",type:"query",org_id:"org-a",cust_id:id};
  const shared={id:"q2",name:"Shared",type:"query",org_id:"org-a",cust_id:"all-tenants"};
  if(mode==="foreign")own.cust_id=id==="tenant-a"?"tenant-b":"tenant-a";
  if(mode==="wrong-org")shared.org_id="org-b";
  if(mode==="duplicate")shared.id=own.id;
  if(mode==="missing-org")delete shared.org_id;
  return reply({data:[own,shared]});
 };
 try{
  for(const id of ["tenant-a","tenant-b"]){
   calls=[];rosters=0;
   assert.deepEqual(await browserRead(args(id)),{status:"OK",data:{selected_tenant_id:id,
    items:[{id:"q1",name:"Own",scope:"selected"},{id:"q2",name:"Shared",scope:"shared"}],completeness:"unverified",execution_authority:"unverified"}});
   assert.deepEqual(calls.filter(x=>x.startsWith("/api/")),[roster,path+"?cust_id="+id,roster]);
  }
  for(const [m,status] of [["foreign","FORBIDDEN"],["wrong-org","FORBIDDEN"],["missing-org","FORBIDDEN"],["duplicate","UPSTREAM_ERROR"],["removed","NOT_OBSERVED"],["denied","FORBIDDEN"],["roster-denied","FORBIDDEN"]]){
   mode=m;rosters=0;assert.deepEqual(await browserRead(args("tenant-a")),{status});
  }
  mode="ok";calls=[];
  assert.deepEqual(await browserRead(args("missing")),{status:"NOT_OBSERVED"});
  assert.ok(!calls.some(x=>x.startsWith(path)));
  assert.deepEqual(await browserRead(args("all-tenants")),{status:"INVALID_INPUT"});
  assert.deepEqual(await browserRead({...args("tenant-a"),strictAthInventory:false}),{status:"INVALID_INPUT"});
  identity={...identity,user_role:"partner"};assert.deepEqual(await browserRead(args("tenant-a")),{status:"FORBIDDEN"});
  identity={...identity,user_role:"root"};mode="identity-drift";
  assert.deepEqual(await browserRead(args("tenant-a")),{status:"AUTH_REQUIRED"});
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("selected lab query preserves flat AND, multivalue and tenant detail ownership",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const tenant=aioRoster.data[4].cust_id,path="/api/queries",conditions={modifier:"and",conditions:[{caseSensitive:false,field:"event_type",op:"==",type:"string",value:["lab-a","lab-b"]}]};
 const query={id:"q1",name:"Lab",cust_id:tenant,type:"query",conditions,data:{description:"Lab only"},
  metadata:{data_source:["aella-ser-*"],lookups:[],query:"fixture DSL"}};
 let mode="ok",ownerReads=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.fetch=async(url,opts)=>{
   assert.equal(opts.method,"GET");
   if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
   if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
   if(url==="/auth/getcurrentuser")return reply({data:identity});
   if(url==="/api/tenants?fields=cust_name,cust_id")return reply(aioRoster);
   if(url==="/api/tenants/"+tenant){ownerReads++;return reply({data:{cust_id:tenant,org_id:mode==="foreign"||mode==="drift"&&ownerReads>1?"org-b":"org-a"}});}
   if(url===path+"?cust_id="+tenant)return reply({data:[query]});
   assert.equal(url,path+"/q1");return reply({data:mode==="unknown-data"?{...query,data:{description:"Lab only",other:true}}:query});
 };
 const run=()=>browserRead({origin,op:{id:"query.saved.detail",path,method:"GET"},field:"trusted_binding",expected:identity.name,
  denial:false,approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,null])),
  strictAthInventory:true,nativeDefinitionRead:true,parameters:{id:"q1",selected_tenant_id:tenant}});
 try{
  const good=await run();assert.equal(good.status,"OK",JSON.stringify(good));assert.deepEqual(good.data.conditions,conditions);
  assert.equal(good.data.execution_shape,"extended_definition");assert.equal(good.data.execution_authority,"unverified");
  mode="foreign";ownerReads=0;assert.equal((await run()).status,"FORBIDDEN");
  mode="drift";ownerReads=0;assert.equal((await run()).status,"FORBIDDEN");
  mode="unknown-data";ownerReads=0;assert.notEqual((await run()).status,"OK");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("root selected SOC list and event pages require exact organization ownership before and after read",async t=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const tenant="tenant-a";let mode="ok",owners=0,reads=0;
 const own={_id:"case-1",name:"Lab Case",cust_id:tenant,status:"New",severity:"Low",score:10,created_at:1000};
 let page={cases:[{...own,created_at:Date.now()-1000}],total:1},http=200,lastPath;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;globalThis.location={origin};
 globalThis.fetch=async(url,opts)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id")return reply({data:[{cust_id:"",cust_name:"root_tenant"},{cust_id:tenant,cust_name:"Lab"}]});
  if(url==="/api/tenants/"+tenant){
   owners++;assert.equal(opts.method,"GET");
   if(mode==="denied")return reply({},403);
   if(mode==="removed")return reply({},404);
   return reply({data:{cust_id:mode==="wrong-id"?"other":tenant,org_id:mode==="wrong-org"||mode==="late-org"&&owners>1?"org-b":"org-a"}});
  }
  reads++;
  if(url.startsWith("/api/cases?")){
   lastPath=url;
   assert.equal(opts.method,"GET");
   return reply({data:page},http);
  }
  assert.equal(url,"/api/asset_events");assert.equal(opts.method,"POST");
  assert.ok(JSON.parse(opts.body).query.query.constant_score.filter.bool.must.some(m=>m.term?.["tenantid.keyword"]===tenant));
  return reply({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{_id:"event-1",_index:"aella-ser-fixture",_source:{tenantid:tenant,timestamp:1000}}]}}});
 };
 const base={origin,field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify(["u1","fixture","root","org-a",null])),strictSocInventory:true};
 try{
  for(const req of [
   {op:{id:"case.list",path:"/api/cases?limit=50&include_details=false",method:"GET"},parameters:{selected_tenant_id:tenant}},
   {op:{id:"event.search",path:"/api/asset_events",method:"POST"},parameters:{selected_tenant_id:tenant,start:0,end:2000,offset:0,limit:5}}
  ]){
   for(const [m,status,expectedReads] of [["ok","OK",1],["wrong-org","FORBIDDEN",0],["wrong-id","UPSTREAM_ERROR",0],
    ["denied","FORBIDDEN",0],["removed","NOT_OBSERVED",0],["late-org","FORBIDDEN",1]]){
    mode=m;owners=reads=0;
    const result=await browserRead({...base,...req});
    assert.equal(result.status,status,JSON.stringify({m,result}));assert.equal(reads,expectedReads);
    if(m==="ok")assert.equal(owners,2);
   }
  }
  const path="/api/cases?limit=50&include_details=false";
  const list=(data,params={},status=200)=>{
   mode="ok";page=data;http=status;
   return browserRead({...base,op:{id:"case.list",path,method:"GET"},parameters:{selected_tenant_id:tenant,...params}});
  };
  const bounds={from_created_at:0,to_created_at:172800000};
  for(const times of [[172800001],[1000,2000]]){
   const cases=times.map((created_at,i)=>({...own,_id:"case-"+i,created_at}));
   assert.equal((await list({cases,total:cases.length},bounds)).status,"UPSTREAM_ERROR");
  }
  const expectedPath=(w,offset)=>path+"&cust_id=tenant-a&FROM~created_at="+w.from_created_at+
   "&TO~created_at="+w.to_created_at+"&skip="+offset+"&sort=created_at&order=desc";
  await t.test("only a confirmed zero is empty and the default window is explicit",async()=>{
   const start=Date.now(),result=await list({cases:[],total:0}),end=Date.now();
   const w=result.data.window;
   assert.ok(w.to_created_at>=start&&w.to_created_at<=end);
   assert.deepEqual(w,{from_created_at:w.to_created_at-86400000,to_created_at:w.to_created_at,defaulted:true});
   assert.equal(lastPath,expectedPath(w,0));
   assert.deepEqual(result,{status:"OK",data:{selected_tenant_id:tenant,items:[],observed_count:0,total:0,
    offset:0,has_more:false,window:w,coverage:"tenant_filtered_window",completeness:"unverified",pagination:"unstable_snapshot",snapshot:"non_atomic",execution_authority:"unverified"}});
  });
  await t.test("continuation pins the first window even five hours later",async t=>{
   const t0=1700000000000;
   let now=t0;
   t.mock.method(Date,"now",()=>now);
   const rows=Array.from({length:50},(_,i)=>({...own,_id:"id-"+i,created_at:t0-i}));
   const first=await list({cases:rows,total:51});
   const {window:w,next_offset:offset,has_more}=first.data;
   assert.deepEqual(w,{from_created_at:t0-86400000,to_created_at:t0,defaulted:true});
   assert.equal(has_more,true);
   assert.equal(offset,50);
   assert.equal(lastPath,expectedPath(w,0));
   now+=5*3600000;
   const {from_created_at,to_created_at}=w;
   const data={cases:[{...own,created_at:t0-50}],total:51};
   const last=await list(data,{from_created_at,to_created_at,offset});
   assert.equal(lastPath,expectedPath(w,offset));
   assert.deepEqual(last.data.window,{from_created_at,to_created_at,defaulted:false});
   assert.equal(last.data.offset,offset);
   const before=reads;
   for(const params of [{offset},{offset,from_created_at},{offset,to_created_at},{offset:1}])
    assert.deepEqual(await list(data,params),{status:"INVALID_INPUT"});
   assert.equal(reads,before);
  });
  await t.test("explicit historical window and skip page through older cases",async()=>{
   const rows=Array.from({length:50},(_,i)=>({...own,_id:"id-"+i,ticket_id:1000+i,created_at:2000-i}));
   const first=await list({cases:rows,total:51},bounds);
   assert.equal(lastPath,expectedPath(bounds,0));
   assert.deepEqual(first,{status:"OK",data:{selected_tenant_id:tenant,items:rows.map(({ticket_id,...row})=>({...row,case_number:ticket_id,organization_evidence:"not_returned"})),
    observed_count:50,total:51,offset:0,has_more:true,next_offset:50,window:{...bounds,defaulted:false},
    coverage:"tenant_filtered_window",completeness:"unverified",pagination:"unstable_snapshot",snapshot:"non_atomic",execution_authority:"unverified"}});
   const last=await list({cases:[own],total:51},{...bounds,offset:first.data.next_offset});
   assert.equal(lastPath,expectedPath(bounds,50));
   assert.deepEqual(last,{status:"OK",data:{selected_tenant_id:tenant,items:[{...own,case_number:null,organization_evidence:"not_returned"}],
    observed_count:1,total:51,offset:50,has_more:false,window:{...bounds,defaulted:false},
    coverage:"tenant_filtered_window",completeness:"unverified",pagination:"unstable_snapshot",snapshot:"non_atomic",execution_authority:"unverified"}});
  });
  await t.test("equal created_at across pages can hide an omission even with pinned bounds",async()=>{
   const reference=Array.from({length:52},(_,i)=>({...own,_id:"id-"+i,created_at:2000-(i>=48&&i<=50?48:i)}));
   function compare(pages){
    const seen=new Set(),duplicates=[];
    for(const {_id} of pages.flatMap(p=>p.items)){
     if(seen.has(_id))duplicates.push(_id);
     seen.add(_id);
    }
    return {duplicates,omissions:reference.map(r=>r._id).filter(id=>!seen.has(id))};
   }
   for(const unstable of [false,true]){
    const order=reference.slice();
    const read=params=>list({cases:order.slice(params.offset,params.offset+50),total:order.length},params);
    const first=(await read({...bounds,offset:0})).data;
    if(unstable)[order[49],order[50]]=[order[50],order[49]];
    const {from_created_at,to_created_at}=first.window;
    const last=(await read({from_created_at,to_created_at,offset:first.next_offset})).data;
    assert.equal(lastPath,expectedPath(bounds,50));
    assert.equal(last.has_more,false);
    assert.deepEqual(compare([first,last]),unstable?
     {duplicates:["id-49"],omissions:["id-50"]}:{duplicates:[],omissions:[]});
    for(const page of [first,last]){
     assert.equal(page.completeness,"unverified");
     assert.equal(page.pagination,"unstable_snapshot");
     assert.equal(page.snapshot,"non_atomic");
    }
   }
  });
  await t.test("duplicate or unusable Case IDs reject the whole page without rows",async()=>{
   const {_id,...missing}=own;
   for(const row of [missing,{...own,name:"Different name"},...[""," ",null,42,"a/b"].map(_id=>({...own,_id}))])
    assert.deepEqual(await list({cases:[own,row],total:2},bounds),{status:"UPSTREAM_ERROR"});
  });
  await t.test("root-only, foreign and mixed pages reject the entire response",async()=>{
   const root={...own,cust_id:"",_id:"root-id",name:"Root Case",tenant_name:"Root Tenant"};
   const other={...own,cust_id:"tenant-b",_id:"other-id",name:"Other Case"};
   for(const cases of [[root],[other],[own,other],[root,own,other]]){
    const result=await list({cases,total:cases.length},bounds);
    assert.deepEqual(result,{status:"UPSTREAM_ERROR",reason:"tenant_mismatch"});
    assert.doesNotMatch(JSON.stringify(result),/root-id|Root Case|Root Tenant|tenant-b|other-id|Other Case|case-1|Lab Case/);
   }
  });
  await t.test("invalid rows, totals, pages and HTTP status cannot become empty success",async()=>{
   for(const row of [null,1,[],{...own,name:""},{...own,status:"unknown"},
     ...[undefined,null,1," ","a".repeat(129),"a/b","a\u0000b"].map(cust_id=>({...own,cust_id}))])
    assert.equal((await list({cases:[row],total:1})).status,"UPSTREAM_ERROR");
   for(const total of [undefined,-1,1.5,"1",0,Number.MAX_SAFE_INTEGER+1])
    assert.deepEqual(await list({cases:[own],total}),{status:"UPSTREAM_ERROR"});
   for(const data of [{cases:{},total:0},{cases:[],total:1},{cases:[own,own],total:2},
    {cases:Array.from({length:51},(_,i)=>({...own,_id:"id-"+i})),total:51}])
    assert.deepEqual(await list(data),{status:"UPSTREAM_ERROR"});
   assert.deepEqual(await list({cases:[own],total:50},{...bounds,offset:50}),{status:"UPSTREAM_ERROR"});
   assert.deepEqual(await list({cases:[],total:50},{...bounds,offset:50}),{status:"UPSTREAM_ERROR"});
   assert.deepEqual(await list({cases:[{...own,org_id:"org-b"}],total:1}),{status:"FORBIDDEN"});
   for(const [code,status] of [[401,"AUTH_REQUIRED"],[403,"FORBIDDEN"],[404,"UPSTREAM_ERROR"],[422,"UPSTREAM_ERROR"],[500,"UPSTREAM_ERROR"]])
    assert.deepEqual(await list({cases:[],total:0},{},code),{status});
  });
  await t.test("invalid parameters fail before dispatch",async()=>{
   const before=reads;
   for(const params of [{from_created_at:0},{to_created_at:1},{...bounds,from_created_at:-1},
    {...bounds,from_created_at:0.1},{...bounds,to_created_at:"123"},{from_created_at:2,to_created_at:1},
    {...bounds,to_created_at:31*86400000+1},{from_created_at:Date.now(),to_created_at:Date.now()+120000},
    {offset:-1},{offset:100001},{offset:0.5},{offset:null},{offset:"0"},{skip:1}])
    assert.deepEqual(await list({},params),{status:"INVALID_INPUT"});
   assert.equal(reads,before);
  });
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("selected case alert inventory verifies every retained SER and stable case relationships",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 let tenant="tenant-a",mode="normal",relations=0,details=0,lookups=0,mutations=0,owners=0;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;globalThis.location={origin};
 const composite=i=>"12345678-1234-4123-8123-123456789abc"+String(1797468000000+i)+"-"+btoa("aella-ser-fixture");
 const refs=()=>Array.from({length:mode==="cap"?21:mode==="empty"?0:2},(_,i)=>({_id:mode.startsWith("composite")?composite(i):"alert-"+String(i).padStart(2,"0"),_index:mode==="composite-mismatch"?"aella-ser-other":"aella-ser-fixture"})).reverse();
 globalThis.fetch=async(url,opts)=>{
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id")return response({data:["tenant-a","tenant-b"].map(cust_id=>({cust_id,cust_name:cust_id}))});
  if(url==="/api/tenants/"+tenant){
   owners++;assert.equal(opts.method,"GET");
   return response({data:{cust_id:tenant,org_id:mode==="owner-foreign"||mode==="owner-drift"&&owners>1?"org-b":"org-a"}});
  }
  if(url==="/api/cases/case-1"){
   details++;assert.equal(opts.method,"GET");
   return response({data:{_id:"case-1",cust_id:tenant,org_id:"org-a",status:mode==="case-drift"&&details===2?"Resolved":"New",
     severity:"High",size:mode==="short"?3:refs().length}});
  }
  if(url==="/api/cases/case-1/alerts"){
   relations++;assert.equal(opts.method,"GET");
   if(mode==="denied")return response({},403);
   const rows=refs();
   if(mode==="duplicate")rows[1]=rows[0];
   if(mode==="foreign")rows[0].tenantid="other";
   if(mode==="bad-index")rows[0]._index="other";
   if(mode==="relation-drift"&&relations===2)rows[0]._id="new-id";
   return response({data:rows});
  }
  if(url==="/api/asset_events"){
   lookups++;assert.equal(opts.method,"POST");
   const query=JSON.parse(opts.body).query;
   const must=query.query.constant_score.filter.bool.must;
   assert.deepEqual(must[0],{term:{"tenantid.keyword":tenant}});
   assert.deepEqual(must[1],{term:{_index:"aella-ser-fixture"}});
   const id=must[2].ids.values[0];
   if(mode==="missing")return response({data:{timed_out:false,_shards:{failed:0},hits:{hits:[]}}});
   return response({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{_id:id,_index:"aella-ser-fixture",
      _source:{tenantid:mode==="foreign-hit"?"other":tenant,timestamp:1000,score:80}}]}}});
  }
  mutations++;assert.fail("unexpected request "+url);
 };
 const run=async(m,overrides={})=>{mode=m;relations=details=lookups=owners=0;
  return browserRead({origin,op:{id:"case.detail",path:"/api/cases",method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,
    approvedBuilds,binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,null])),
    strictSocInventory:true,parameters:{selected_tenant_id:tenant,id:"case-1",include_alerts:true,...overrides}});
 };
 try{
  for(const selected of ["tenant-a","tenant-b"]){
   tenant=selected;const good=await run("normal");assert.equal(good.status,"OK",JSON.stringify(good));
   assert.deepEqual(good.data.associated_alerts.map(r=>r.id),["alert-00","alert-01"]);
   assert.ok(good.data.associated_alerts.every(r=>r.tenantid===tenant));
   assert.equal(good.data.association_coverage,"count_matched");assert.equal(good.data.completeness,"unverified");
   assert.deepEqual([details,relations,lookups,owners],[2,2,2,2]);
  }
  assert.deepEqual(await run("owner-foreign"),{status:"FORBIDDEN"});assert.equal(lookups,0);
  assert.deepEqual(await run("owner-drift"),{status:"FORBIDDEN"});assert.equal(lookups,2);
  const compositePage=await run("composite");assert.equal(compositePage.status,"OK",JSON.stringify(compositePage));
  assert.deepEqual(compositePage.data.associated_alerts.map(r=>r.id),[composite(0),composite(1)]);
  assert.equal(compositePage.data.association_coverage,"count_matched");
  // An Alert whose ID speaks of another index is told, and not asked for.
  const mismatch=await run("composite-mismatch");assert.equal(mismatch.status,"OK",JSON.stringify(mismatch));assert.equal(lookups,0);
  assert.deepEqual(mismatch.data.associated_alerts,[]);assert.equal(mismatch.data.association_coverage,"partial");
  assert.deepEqual(mismatch.data.unread_alerts.map(r=>r.reason),["place_in_an_unknown_form","place_in_an_unknown_form"]);
  const partial=await run("cap");assert.equal(partial.status,"OK",JSON.stringify(partial));
  assert.equal(partial.data.associated_alerts.length,20);assert.equal(partial.data.observed_association_count,21);
  assert.equal(partial.data.association_coverage,"partial");assert.equal(lookups,20);
  assert.equal(partial.data.next_offset,20);
  const sourceArgs={offset:0,expected_revision:partial.data.relation_revision,include_source:true};
  const full=await run("cap",sourceArgs);
  assert.equal(full.status,"OK",JSON.stringify(full));assert.equal(full.data.associated_alerts.length,4);
  assert.equal(full.data.next_offset,4);assert.equal(lookups,4);
  assert.ok(full.data.associated_alerts.every(r=>r.source_fidelity==="native_json"&&r.source.tenantid===tenant));
  const nextSource=await run("cap",{...sourceArgs,offset:4});
  assert.equal(nextSource.status,"OK");assert.equal(nextSource.data.associated_alerts[0].id,"alert-04");
  assert.equal((await run("cap",{...sourceArgs,expected_revision:"f".repeat(64)})).status,"REVISION_CHANGED");
  assert.equal(lookups,0);
  assert.equal((await run("cap",{include_source:true})).status,"INVALID_INPUT");
  const last=await run("cap",{offset:20,expected_revision:partial.data.relation_revision});
  assert.equal(last.status,"OK",JSON.stringify(last));assert.equal(last.data.offset,20);
  assert.deepEqual(last.data.associated_alerts.map(r=>r.id),["alert-20"]);assert.equal(last.data.next_offset,null);
  assert.equal(lookups,1);
  assert.deepEqual(await run("cap",{offset:20,expected_revision:"f".repeat(64)}),{status:"REVISION_CHANGED"});
  assert.equal(lookups,0);
  assert.deepEqual(await run("cap",{offset:20}),{status:"INVALID_INPUT"});
  const short=await run("short");assert.equal(short.data.association_coverage,"partial");
  const empty=await run("empty");assert.equal(empty.data.association_coverage,"count_matched");assert.equal(lookups,0);
  for(const [m,status] of [["duplicate","UPSTREAM_ERROR"],["foreign","FORBIDDEN"],["foreign-hit","FORBIDDEN"],
    ["bad-index","UPSTREAM_ERROR"],["missing","NOT_OBSERVED"],["denied","FORBIDDEN"],
    ["relation-drift","REVISION_CHANGED"],["case-drift","REVISION_CHANGED"]]){
   assert.deepEqual(await run(m),{status},m);
  }
  assert.deepEqual(await run("normal",{include_alerts:false}),{status:"INVALID_INPUT"});
  assert.deepEqual(await run("normal",{selected_tenant_id:"all-tenants"}),{status:"INVALID_INPUT"});
  assert.equal(mutations,0);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});


for(const role of ["tenant","root"])test("private SOC comment plan validates scope, existing comments and drift without a POST ("+role+")",async()=>{
 const origin="https://fixture.invalid",detail="/api/cases/case-1",target=detail+"/comments";
 const identity={name:"fixture",user_id:"fixture-id",user_role:role,...(role==="tenant"?{cust_id:"tenant-a"}:{}),org_id:"org-a"};
 const row={_id:"case-1",cust_id:"tenant-a",org_id:"org-a",status:"New",severity:"Low",size:1};
 const digest=createHash("sha256").update("1d34e22e").digest("hex");
 const pin=createHash("sha256").update(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,identity.cust_id??null])).digest("hex");
 const artifact="a".repeat(64),comment="DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: "+artifact+"\nSummary";
 const refs=[{id:"alert-a",index:"aella-ser-fixture"}];
 const relation=(org)=>createHash("sha256").update(JSON.stringify([pin,digest,"tenant-a","case-1",org,"New","Low",1,refs])).digest("hex");
 const request={origin,op:{id:"case.comment.create",path:"/api/cases",method:"POST"},field:"trusted_binding",
  expected:"fixture",denial:false,approvedBuilds,binding:pin,parameters:{id:"case-1",comment},
  nativeCaseCommentPlan:{tenant_id:"tenant-a",analysis_sha256:artifact,relation_revision:relation("org-a")}};
 const savedLocation=globalThis.location,savedFetch=globalThis.fetch;
 let mode,caseReads,commentReads,rosterReads=0,ownerReads=0,relationReads=0,writes=0,created=null;
 const item={_id:"existing",case_id:"case-1",user:"other-user",comment:"Analyst note"};
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(options.method!=="GET"){
    writes++;assert.equal(mode,"effect");assert.equal(url,target);assert.equal(options.method,"POST");
    assert.deepEqual(JSON.parse(options.body),{comment});
    created={_id:"assigned-comment",case_id:"case-1",user:identity.user_id,comment};
    return response({data:created},201);
  }
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id"){
   assert.equal(role,"root");rosterReads++;
   return response({data:mode==="roster-missing"||mode==="roster-drift"&&rosterReads>1?[]:[{cust_id:"tenant-a",cust_name:"Lab A"},{cust_id:"tenant-b",cust_name:"Lab B"}]});
  }
  if(url==="/api/tenants/tenant-a"){
   assert.equal(role,"root");ownerReads++;
   if(mode==="owner-denied")return response({},403);
   if(mode==="owner-missing")return response({data:{cust_id:"tenant-a"}});
   if(mode==="owner-id")return response({data:{cust_id:"tenant-b",org_id:"org-a"}});
   return response({data:{cust_id:"tenant-a",org_id:mode==="owner-foreign"||mode==="owner-drift"&&ownerReads>1?"org-b":"org-a"}});
  }
  if(url===detail){caseReads++;return response({data:mode==="foreign"?{...row,cust_id:"tenant-b"}:
    mode==="foreign-org"?{...row,org_id:"org-b"}:(mode==="no-org"||mode.startsWith("owner-")||role==="root"&&["effect","effect-relation-late","analyst-changed","wrong-author","roster-drift","roster-missing","reconcile-relation-drift","reconcile-relation-late","twice","missing"].includes(mode))?{_id:row._id,cust_id:row.cust_id,status:row.status,severity:row.severity,size:row.size}:
    mode==="case-drift"&&caseReads>1?{...row,status:"Resolved"}:row});}
  if(url===detail+"/alerts"){
   relationReads++;
   return response({data:[{_id:["relation-changed","reconcile-relation-drift"].includes(mode)||["relation-late","effect-relation-late","reconcile-relation-late"].includes(mode)&&relationReads>1?"alert-b":"alert-a",_index:"aella-ser-fixture"}]});
  }
  assert.equal(url,target);commentReads++;
  if(mode==="hidden")return response({},403);
  if(mode==="duplicate")return response({data:[{...item,comment}]});
  if(mode==="malformed")return response({data:[item,item]});
  return response({data:[mode==="comment-drift"&&commentReads>1||mode==="analyst-changed"?{...item,comment:"changed"}:item,...(created&&mode!=="missing"?[mode==="wrong-author"?{...created,user:"other-user"}:created,...(mode==="twice"?[{...created,_id:"second-comment"}]:[])]:[])]});
 };
 try{
  for(const [scenario,status] of [["ok","NATIVE_PLAN"],["foreign","FORBIDDEN"],["hidden","FORBIDDEN"],
    ["duplicate","CONFLICT"],["malformed","UPSTREAM_ERROR"],["case-drift","REVISION_CHANGED"],["comment-drift","REVISION_CHANGED"],
    ["foreign-org","FORBIDDEN"],["relation-changed","REVISION_CHANGED"],["relation-late","REVISION_CHANGED"],["no-org",role==="root"?"NATIVE_PLAN":"FORBIDDEN"],...(role==="root"?[
    ["roster-missing","NOT_OBSERVED"],["roster-drift","NOT_OBSERVED"],["owner-denied","FORBIDDEN"],["owner-missing","FORBIDDEN"],
    ["owner-id","UPSTREAM_ERROR"],["owner-foreign","FORBIDDEN"],["owner-drift","FORBIDDEN"]]:[])]){
    [mode,caseReads,commentReads,rosterReads,ownerReads,relationReads]=[scenario,0,0,0,0,0];
    const missing=mode==="no-org"||mode.startsWith("owner-")||(role==="root"&&mode.startsWith("roster-"));
    const result=await browserRead({...request,nativeCaseCommentPlan:{...request.nativeCaseCommentPlan,relation_revision:relation(missing?null:"org-a")}});

    assert.equal(result.status,status,scenario);
    if(status==="NATIVE_PLAN"){assert.deepEqual(result.data.body,{comment});assert.equal(result.data.tenant_id,"tenant-a");
      assert.match(result.data.case_revision,/^[a-f0-9]{64}$/);assert.match(result.data.comments_revision,/^[a-f0-9]{64}$/);
      assert.equal(Object.hasOwn(result.data,"comments"),false);}
  }
  mode="ok";
  for(const bad of [{...request,nativeEffect:"fake"},{...request,nativeCaseCommentPlan:{...request.nativeCaseCommentPlan,tenant_id:"tenant-b"}},
   {...request,parameters:{id:"case-1",comment:"wrong receipt"}}]){
   assert.notEqual((await browserRead(bad)).status,"NATIVE_PLAN");
  }
  assert.equal(writes,0);
  const explicit=await browserRead(request);
  if(role==="root"){mode="no-org";ownerReads=0;}
  const scoped={...request,nativeCaseCommentPlan:{...request.nativeCaseCommentPlan,relation_revision:relation(role==="root"?null:"org-a")}};
  const baseline=await browserRead(scoped);
  if(role==="root")assert.notEqual(baseline.data.case_revision,explicit.data.case_revision);
  const {case_revision,comments_revision,build_revision,organization_id}=baseline.data;
  const scope={...scoped.nativeCaseCommentPlan,case_revision,comments_revision,build_revision,organization_id};
  const effect={...request,nativeEffect:"fixture-permit",nativeCaseCommentPlan:{...scope,mode:"effect"}};
  if(role==="root"){
   mode="owner-drift";ownerReads=0;
   assert.equal((await browserRead(effect)).status,"FORBIDDEN");assert.equal(writes,0);
   mode="roster-drift";rosterReads=0;
   assert.equal((await browserRead(effect)).status,"NOT_OBSERVED");assert.equal(writes,0);
  }
  mode="effect-relation-late";caseReads=commentReads=rosterReads=ownerReads=relationReads=0;
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,0);
  mode="effect";caseReads=commentReads=rosterReads=ownerReads=relationReads=0;
  assert.deepEqual(await browserRead(effect),{status:"NATIVE_CREATION_RECEIPT",data:{id:"assigned-comment"}});
  assert.equal(writes,1);
  assert.deepEqual(await browserRead(effect),{status:"CONFLICT"});assert.equal(writes,1);
  const reconcile={...request,nativeCaseCommentPlan:{...scope,mode:"reconcile",assigned_id:"assigned-comment"}};
  const witness=await browserRead(reconcile);
  const sent={id:"case-1",assigned_id:"assigned-comment",tenant_id:"tenant-a",organization_id:"org-a",analysis_sha256:artifact,other_comments_unchanged:true};
  assert.deepEqual(witness,{status:"OK",data:sent});
  // A different session could have submitted the same comment after the lost reply.
  const located={...reconcile,nativeCaseCommentPlan:{...reconcile.nativeCaseCommentPlan,assigned_id:null}};
  assert.deepEqual(await browserRead(located),{status:"NOT_OBSERVED"});
  // A later build of the product does not make it unconfirmable.
  assert.equal((await browserRead({...reconcile,nativeCaseCommentPlan:{...reconcile.nativeCaseCommentPlan,build_revision:"e".repeat(64)}})).status,"OK");
  // What others did to the Case since is no doubt about the comment. No Alert is read again for it.
  for(const scenario of ["reconcile-relation-drift","reconcile-relation-late"]){
    mode=scenario;relationReads=0;
    assert.deepEqual(await browserRead(reconcile),{status:"OK",data:sent},scenario);
    assert.equal(relationReads,0);
    assert.equal(writes,1,"reconcile must not dispatch another write");
  }
  mode="analyst-changed";
  assert.deepEqual(await browserRead(reconcile),{status:"OK",data:{...sent,other_comments_unchanged:false}});
  // Another ID, another text, another author, none at all, or two of them: never a confirmation.
  mode="effect";
  assert.equal((await browserRead({...reconcile,nativeCaseCommentPlan:{...reconcile.nativeCaseCommentPlan,assigned_id:"other-comment"}})).status,"CONFLICT");
  mode="twice";assert.equal((await browserRead(located)).status,"CONFLICT");
  mode="missing";assert.equal((await browserRead(located)).status,"NOT_OBSERVED");
  assert.equal((await browserRead({...located,nativeCaseCommentPlan:{...located.nativeCaseCommentPlan,assigned_id:undefined}})).status,"INVALID_INPUT");
  mode="wrong-author";assert.notEqual((await browserRead(located)).status,"OK");
  mode="wrong-author";assert.notEqual((await browserRead(reconcile)).status,"OK");
  if(role==="root"){
   mode="roster-missing";assert.equal((await browserRead(reconcile)).status,"NOT_OBSERVED");
   const legacy={...request,nativeCaseCommentPlan:null};
   assert.equal((await browserRead(legacy)).status,"FORBIDDEN");
  }
  assert.equal(writes,1);
 }finally{
  globalThis.fetch=savedFetch;
  if(savedLocation===undefined)delete globalThis.location;else globalThis.location=savedLocation;
 }
});


test("private SOC asset context binds the actual signed-in tenant and exposes only verified tags",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const digest=createHash("sha256").update("1d34e22e").digest("hex");
 const pin=createHash("sha256").update(JSON.stringify([identity.user_id,identity.name,identity.user_role,identity.org_id,identity.cust_id])).digest("hex");
 const savedLocation=globalThis.location,savedFetch=globalThis.fetch;
 let mode="ok",reads=0;
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  assert.equal(url,"/api/assets/asset-1");reads++;
  return response({data:{id:"asset-1",tenantid:mode==="foreign"?"tenant-b":"tenant-a",org_id:"org-a",
    tag:mode==="oversize"?Array.from({length:101},(_,i)=>String(i)):["server"],unrelated:"not returned"}});
 };
 const run=(tenant="tenant-a")=>browserRead({origin,op:{id:"asset.tags.read",path:"/api/assets",method:"GET"},
   field:"trusted_binding",expected:"fixture",denial:false,approvedBuilds,binding:pin,strictSocInventory:true,
   parameters:{id:"asset-1",selected_tenant_id:tenant}});
 try{
  assert.deepEqual(await run(),{status:"OK",data:{id:"asset-1",tags:["server"],selected_tenant_id:"tenant-a",
    tenantid:"tenant-a",execution_authority:"unverified",completeness:"unverified"}});
  const before=reads;assert.equal((await run("tenant-b")).status,"FORBIDDEN");assert.equal(reads,before);
  mode="foreign";assert.equal((await run()).status,"FORBIDDEN");
  mode="oversize";assert.equal((await run()).status,"UPSTREAM_ERROR");
 }finally{globalThis.fetch=savedFetch;if(savedLocation===undefined)delete globalThis.location;else globalThis.location=savedLocation;}
});

test("private root SOC asset context reuses exact tenant ownership and never authorizes mutation",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex"),tenant="tenant-a",asset="asset-1";
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;globalThis.location={origin};
 let mode="ok",owners=0,reads=0;
 globalThis.fetch=async(url,opts)=>{
  assert.equal(opts.method,"GET");
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id")return reply({data:mode==="missing"?[]:[{cust_id:tenant,cust_name:"Lab"}]});
  if(url==="/api/tenants/"+tenant){
   owners++;if(mode==="denied")return reply({},403);
   return reply({data:{cust_id:tenant,org_id:mode==="foreign-owner"||mode==="owner-drift"&&owners>1?"org-b":"org-a"}});
  }
  assert.equal(url,"/api/assets/"+asset);reads++;
  return reply({data:{id:mode==="wrong-id"?"other":asset,tenantid:mode==="foreign-asset"?"tenant-b":tenant,
    org_id:mode==="foreign-asset-org"?"org-b":"org-a",tag:["server"],other:"not projected"}});
 };
 const base={origin,field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify(["fixture-id","fixture","root","org-a",null])),strictSocInventory:true};
 const run=()=>browserRead({...base,op:{id:"asset.tags.read",path:"/api/assets",method:"GET"},parameters:{id:asset,selected_tenant_id:tenant}});
 try{
  for(const [m,status,count] of [["ok","OK",1],["missing","NOT_OBSERVED",0],["denied","FORBIDDEN",0],
   ["foreign-owner","FORBIDDEN",0],["owner-drift","FORBIDDEN",1],["wrong-id","UPSTREAM_ERROR",1],
   ["foreign-asset","FORBIDDEN",1],["foreign-asset-org","FORBIDDEN",1]]){
   mode=m;owners=reads=0;const r=await run();assert.equal(r.status,status,JSON.stringify({m,r}));assert.equal(reads,count);
   if(m==="ok"){assert.equal(owners,2);assert.deepEqual(r.data,{id:asset,tags:["server"],selected_tenant_id:tenant,tenantid:tenant,
    execution_authority:"unverified",completeness:"unverified"});}
  }
  mode="ok";reads=0;
  const legacy=await browserRead({...base,op:{id:"asset.tags.read",path:"/api/assets",method:"GET"},parameters:{id:asset}});
  assert.equal(legacy.status,"FORBIDDEN");assert.equal(reads,0);
  const invalid=await browserRead({...base,op:{id:"asset.tags.update",path:"/api/assets",method:"PUT"},
   parameters:{id:asset,expected:["server"],tags:["changed"],selected_tenant_id:tenant}});
  assert.notEqual(invalid.status,"OK");assert.equal(reads,0);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private ATH activation changes only pinned actionless active state and reconciles",async()=>{
 const origin="https://fixture.invalid",path="/api/alert_watchers";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
 const revision=v=>sha(JSON.stringify(canonical(v)));
 const scheduled="{{ctx.trigger.scheduled_time}}",name="Lab definition",interval="8m";
 const conf={input:{search:{indices:["aella-ser-*"],reference:"q1",aggs:{},
  time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
  trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},
  actions:{},metadata:{name,query_id:"q1",interval:{type:"m",value:8},actions:{}}};
 const query={id:"q1",type:"query",cust_id:"tenant-a",org_id:"org-a"};
 let saved={id:"ath-1",name,conf:JSON.stringify(conf),cust_id:"tenant-a",org_id:"org-a",
  tenants:["tenant-a"],tenant_grps:[],per_tenant:false,active:false},writes=0;
 const priorFetch=globalThis.fetch,priorLocation=globalThis.location;
 const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/queries/q1")return reply({data:query});
  assert.equal(url,path+"/ath-1");
  if(options.method==="GET")return reply({data:saved});
  assert.equal(options.method,"PUT");
  const body=JSON.parse(options.body);
  assert.deepEqual(JSON.parse(body.conf),conf);
  assert.equal(body.cust_id,"tenant-a");
  writes++;saved={...saved,...body};return reply({});
 };
 const request=(expected_active,desired_active)=>({origin,op:{id:"ath.definition.schedule",path,method:"PUT"},
   field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,
   binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"])),nativeAthEdit:true,
   parameters:{id:"ath-1",name,query_id:"q1",interval_minutes:8,minimum_hits:2,expected_minutes:8,
    expected_definition:{name,minimum_hits:2,revision:revision(saved),query_id:"q1",
      activation:{expected_active,desired_active,query_revision:revision(query)}}}});
 try{
  for(const desired of [true,false]){
   const args=request(!desired,desired);
   const planned=await browserRead({...args,nativePlan:true});
   assert.equal(planned.status,"NATIVE_PLAN",JSON.stringify(planned));
   assert.equal(planned.data.body.active,desired);
   const bad=structuredClone(args);bad.parameters.minimum_hits=3;
   assert.equal((await browserRead({...bad,nativePlan:true})).status,"INVALID_INPUT");
   const prior=structuredClone(saved);saved.custom_sec_events=[{id:"unqualified"}];
   assert.notEqual((await browserRead({...args,nativePlan:true})).status,"NATIVE_PLAN");
   saved=prior;
   const outcome=await browserRead({...args,nativeEffect:"fixture-permit",nativeAthQueryRevision:revision(query)});
   assert.equal(outcome.status,"OK",JSON.stringify(outcome));assert.equal(saved.active,desired);
   const recovered=await browserRead({...args,nativeAthReconcile:true,nativeAthQueryRevision:revision(query)});
   assert.equal(recovered.status,"OK",JSON.stringify(recovered));assert.equal(recovered.data.active,desired);
  }
  assert.equal(writes,2);
 }finally{globalThis.fetch=priorFetch;if(priorLocation===undefined)delete globalThis.location;else globalThis.location=priorLocation;}
});

test("private watchlist plans preserve values and scope across rename add remove and readback",async()=>{
 const origin="https://fixture.invalid",path="/api/lookups",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"watchlist.rename",path,method:"PUT"},field:"trusted_binding",expected:identity.name,denial:false,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let saved={_id:"w1",name:"Lab watchlist",type:"string",values:["one","two"],cust_id:"tenant-a",org_id:"org-a"},writes=0;
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  assert.equal(url,path+"/w1");
  if(options.method==="GET")return response({data:saved});
  assert.equal(options.method,"PUT");writes++;
  const body=JSON.parse(options.body);assert.equal(body.cust_id,"tenant-a");assert.equal(body.type,"string");
  saved={...saved,...body};return response({});
 };
 const inspect=()=>browserRead({...args,parameters:{id:"w1"},nativeWatchlistPlan:{mode:"inspect"}});
 try{
  for(const change of [{kind:"rename",name:"Renamed watchlist"},{kind:"add",values:["two","three"]},{kind:"remove",values:["one"]}]){
   const snapshot=await inspect();assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
   assert.equal(Object.hasOwn(snapshot.data,"values"),false);
   const parameters={id:"w1",expected_name:snapshot.data.name,type:snapshot.data.type,definition_revision:snapshot.data.definition_revision,change};
   const plan=await browserRead({...args,parameters,nativeWatchlistPlan:{mode:"plan"}});
   assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
   const {desired_revision,build_revision,tenant_id,organization_id}=plan.data;
   const previous=structuredClone(saved);saved.values=[...saved.values,"drift"];
   const n=writes;
   const effect={...args,parameters,nativeEffect:"fixture-permit",nativeWatchlistPlan:{mode:"effect",desired_revision,build_revision,tenant_id,organization_id}};
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n);
   saved=previous;assert.equal((await browserRead(effect)).status,"OK");
   assert.equal((await inspect()).data.definition_revision,desired_revision);
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n+1);
  }
  assert.equal(writes,3);assert.deepEqual(saved.values,["two","three"]);assert.equal(saved.name,"Renamed watchlist");
  saved.org_id="foreign";assert.equal((await inspect()).status,"FORBIDDEN");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private sensor assignment pins destination and recovers saved assignment without replay",async()=>{
 const origin="https://fixture.invalid",path="/api/devices/_assign_policy_to_engine";
 const identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const expected={profile_id:"old",policy_group:"group-old"},assignment={profile_id:"new",policy_group:"group-new"};
 const parameters={id:"sensor-1",expected,assignment};
 const args={origin,op:{id:"sensor.profile.assign",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
   approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"])),parameters};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 let saved=expected,writes=0,lost=true;
 let profile={id:"new",cust_id:"tenant-a",org_id:"org-a",dev_conf:"fixture"};
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return json({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return json({data:identity});
  if(url==="/api/devices/sensor-1")return json({data:{engid:"sensor-1",hostname:"fixture-sensor",cust_id:"tenant-a",org_id:"org-a",
   sifter_policy_id:saved.profile_id,sifter_policy:saved.policy_group}});
  if(url==="/api/sifter_policies/new?cust_id=tenant-a")return json({data:profile});
  assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
  assert.deepEqual(JSON.parse(options.body),{policy_grp:"group-new",entities:[{engid:"sensor-1",name:"fixture-sensor",data:{
    cust_id:"tenant-a",sifter_policy_id:"new",sifter_policy:"group-new"}}]});
  saved=assignment;if(lost)throw Error("lost response after commit");return json({});
 };
 try{
  const plan=await browserRead({...args,nativeSensorAssignment:{mode:"plan"}});
  assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));assert.equal(writes,0);
  const {body,...scope}=plan.data;
  const effect={...args,nativeEffect:"fixture-permit",nativeSensorAssignment:{mode:"effect",...scope}};
  const recovery={...args,nativeSensorAssignment:{mode:"reconcile",...scope}};
  const prior=structuredClone(profile);
  profile={...profile,dev_conf:"changed"};
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,0);
  profile=prior;assert.equal((await browserRead(recovery)).status,"NOT_OBSERVED");
  assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
  const result=await browserRead(recovery);
  assert.equal(result.status,"OK",JSON.stringify(result));assert.equal(result.data.profile_id,"new");
  assert.equal(result.data.propagation,"NOT_VERIFIED");assert.equal(writes,1);
  lost=false;assert.equal((await browserRead(effect)).status,"CONFLICT");assert.equal(writes,1);
  profile={...profile,org_id:"other"};assert.equal((await browserRead(recovery)).status,"UPSTREAM_ERROR");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private log source routing changes preserve ingestion settings and normalize duplicate addresses",async()=>{
 const origin="https://fixture.invalid",path="/api/logfwd_ingestion_ports",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"log_source.parser.update",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let saved={_id:"log-1",cust_id:"tenant-a",org_id:"org-a",addresses:["192.0.2.1","2001:db8::1"],ingestion_port:514,tls:false,udp:true,parser_port:5523,parser_port_name:"AIX"},writes=0;
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return response({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return response({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return response({data:identity});
  if(url===path+"?cust_id=tenant-a")return response({data:[saved]});
  assert.equal(url,path);assert.equal(options.method,"PUT");writes++;
  const body=JSON.parse(options.body);assert.equal(body.length,1);
  assert.equal(body[0].ingestion_port,514);assert.equal(body[0].tls,false);assert.equal(body[0].udp,true);
  assert.equal(body[0].cust_id,"tenant-a");assert.equal(body[0]._id,"log-1");assert.equal(Object.hasOwn(body[0],"org_id"),false);
  saved={...saved,...body[0]};throw Error("lost response");
 };
 const inspect=()=>browserRead({...args,parameters:{id:"log-1"},nativeLogSourcePlan:{mode:"inspect"}});
 try{
  for(const change of [{kind:"parser",parser_port:5568,parser_port_name:"Versa"},{kind:"add_addresses",addresses:["2001:0db8:0:0:0:0:0:1","192.0.2.2"]}]){
   const snapshot=await inspect();assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
   assert.equal(Object.hasOwn(snapshot.data,"addresses"),false);
   const parameters={id:"log-1",definition_revision:snapshot.data.definition_revision,change};
   const plan=await browserRead({...args,parameters,nativeLogSourcePlan:{mode:"plan"}});
   assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
   const {desired_revision,build_revision,tenant_id,organization_id}=plan.data;
   const previous=structuredClone(saved);saved.addresses=[...saved.addresses,"192.0.2.3"];
   const n=writes;
   const effect={...args,parameters,nativeEffect:"fixture-permit",nativeLogSourcePlan:{mode:"effect",desired_revision,build_revision,tenant_id,organization_id}};
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n);
   saved=previous;assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
   const after=await inspect();assert.equal(after.data.definition_revision,desired_revision);
   assert.equal(after.data.propagation,"NOT_VERIFIED");
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n+1);
  }
  assert.equal(writes,2);assert.deepEqual(saved.addresses,["192.0.2.1","2001:db8::1","192.0.2.2"]);assert.equal(saved.parser_port,5568);
  saved.org_id="foreign";assert.equal((await inspect()).status,"FORBIDDEN");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private sensor profile configuration pins all six setting families and preserves other fields",async()=>{
 const origin="https://fixture.invalid",path="/api/sifter_policies",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,
   binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"]))};
 const initial={enabled_modules:{module_list:["network traffic","log forwarder","sandbox"]},
   ipport_groups:{HOME_NET:"any",EXTERNAL_NET:"any"},sensor:{log_forwarder:{worker_num:2,batch_size:100,filter_list:[],unrelated:42}},
   pre_dpi:{traffic_filtering_enabled:0,traffic_filtering_select:"accept",traffic_filtering_expression:[]},
   dpi:{classify_enabled:1,metadata_enabled:1},other:{preserve:true}};
 let saved={id:"profile-1",cust_id:"tenant-a",org_id:"org-a",name:"Lab",type:"modular_sensor",receiver_ids:["r1"],dev_conf:JSON.stringify(initial)},writes=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url===path+"/profile-1?cust_id=tenant-a")return reply({data:saved});
  if(url==="/api/logfwd_filters?cust_id=tenant-a")return reply({data:[{_id:"filter-1",cust_id:"tenant-a",org_id:"org-a"}]});
  assert.equal(url,path+"/profile-1");assert.equal(options.method,"PUT");
  const body=JSON.parse(options.body);assert.equal(body.cust_id,"tenant-a");assert.equal(body.name,"Lab");
  assert.deepEqual(body.receiver_ids,["r1"]);assert.deepEqual(JSON.parse(body.dev_conf).other,{preserve:true});
  writes++;saved={...saved,...body};throw Error("lost response");
 };
 const inspect=()=>browserRead({...args,op:{id:"sensor.ids.networks.read",path,method:"GET"},parameters:{id:"profile-1"},nativeSensorConfig:{mode:"inspect"}});
 const any={mode:"any",cidrs:[]};
 const privateNet={mode:"private",cidrs:[]};
 const cases=[
 ["sensor.ids.networks.update",{expected:{home:any,external:any},networks:{home:privateNet,external:any}}],
 ["sensor.profile.buffering.update",{expected:{log_forwarder:{enabled:false,size_mb:null}},sizes:{log_forwarder:2048}}],
 ["sensor.profile.log_forwarder.update",{expected:{enabled:true,worker_count:2,batch_size:100},settings:{enabled:true,worker_count:4,batch_size:100}}],
 ["sensor.profile.traffic_filter.update",{expected:{enabled:false,action:"accept",expressions:[]},settings:{enabled:true,action:"accept",expressions:["tcp port 443"]}}],
 ["sensor.profile.network_tuning.update",{expected:{packet_deduplication:{enabled:false,window_ms:null}},settings:{packet_deduplication:{enabled:true,window_ms:10}}}],
 ["sensor.profile.log_filters.update",{expected:[],filter_ids:["filter-1"]}]
 ];
 try{
  for(const [id,delta] of cases){
   const snapshot=await inspect();assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
   assert.equal(Object.hasOwn(snapshot.data,"dev_conf"),false);
   const call={...args,op:{id,path,method:"PUT"},parameters:{id:"profile-1",...delta}};
   const plan=await browserRead({...call,nativeSensorConfig:{mode:"plan"}});
   assert.equal(plan.status,"NATIVE_PLAN",id+JSON.stringify(plan));
   assert.equal(plan.data.definition_revision,snapshot.data.definition_revision);
   const {body,before,...scope}=plan.data;
   const previous=structuredClone(saved);
   saved.dev_conf=JSON.stringify({...JSON.parse(saved.dev_conf),unrelated_drift:1});
   const n=writes;
   const effect={...call,nativeEffect:"fixture-permit",nativeSensorConfig:{mode:"effect",...scope}};
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n);
   saved=previous;assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
   const after=await inspect();assert.equal(after.data.definition_revision,scope.desired_revision);
   assert.equal(after.data.propagation,"NOT_VERIFIED");assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n+1);
  }
  assert.equal(writes,6);
  const final=JSON.parse(saved.dev_conf);
  assert.equal(final.sensor.log_forwarder.worker_num,4);
  assert.deepEqual(final.sensor.log_forwarder.filter_list,["filter-1"]);
  assert.equal(final.sensor.log_forwarder.unrelated,42);
  assert.equal(final.dedupe.timewindow,10);
  saved.dev_conf=JSON.stringify({...final,tenable:{is_linking_key_configured:true}});
  assert.equal((await inspect()).status,"NOT_OBSERVED");
  saved.org_id="foreign";assert.equal((await inspect()).status,"FORBIDDEN");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private connector configuration pins interval and filter changes with read-only recovery",async()=>{
 const origin="https://fixture.invalid",path="/api/connectors",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,
   binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"]))};
 const schema={common_fields:[{field_name:"interval",type:"number",backend_validator:"positive_integer"},
   {field_name:"ad_domain",type:"text"},{field_name:"use_ssl",type:"boolean",dependency:"advanced_setting"},{field_name:"password",type:"password"}]};
 let saved={_id:"c1",name:"Lab AD",category:"idp",type:"ad",cust_id:"tenant-a",org_id:"org-a",active:true,run_on:"sensor-1",
   is_collect:true,is_respond:false,modified_at:3,conf:JSON.stringify({interval:"5",ad_domain:"example.invalid",use_ssl:true}),filter_list:[{id:"f1"}]},writes=0;
 const list=path+"?"+new URLSearchParams({name:saved.name,category:saved.category,cust_id:saved.cust_id});
 const priorFetch=globalThis.fetch,priorLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url===path+"/c1")return reply({data:saved});
  if(url===list)return reply({data:[saved]});
  if(url===path+"/configurations")return reply({data:{idp:{ad:schema}}});
  if(url==="/api/logfwd_filters?cust_id=tenant-a")return reply({data:["f1","f2"].map(_id=>({_id,cust_id:"tenant-a",org_id:"org-a",content:'{"dev_type":""}'}))});
  assert.equal(url,path);assert.equal(options.method,"PUT");
  const b=JSON.parse(options.body);assert.equal(b.name,"Lab AD");assert.equal(b.run_on,"sensor-1");assert.equal(JSON.parse(b.conf).use_ssl,true);
  assert.equal(b.is_collect,true);assert.equal(b.is_respond,false);
  writes++;saved={...saved,conf:b.conf,filter_list:b.filter_list.map(id=>({id}))};throw Error("lost response");
 };
 const inspect=()=>browserRead({...args,op:{id:"connector.ad.interval.update",path,method:"PUT"},parameters:{id:"c1"},nativeConnectorConfig:{mode:"inspect"}});
 try{
  for(const [id,delta] of [["connector.ad.interval.update",{expected_minutes:5,interval_minutes:15}],["connector.filters.update",{expected:["f1"],filter_ids:["f1","f2"]}]]){
   const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));assert.equal(Object.hasOwn(prior.data,"conf"),false);
   const call={...args,op:{id,path,method:"PUT"},parameters:{id:"c1",...delta}};
   const plan=await browserRead({...call,nativeConnectorConfig:{mode:"plan"}});
   assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));assert.equal(plan.data.definition_revision,prior.data.definition_revision);
   const {body,before,active,...scope}=plan.data;
   const previous=structuredClone(saved);saved.conf=JSON.stringify({...JSON.parse(saved.conf),ad_domain:"drift.invalid"});
   const n=writes;const effect={...call,nativeEffect:"fixture-permit",nativeConnectorConfig:{mode:"effect",...scope}};
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n);
   saved=previous;assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
   assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
   assert.notEqual((await browserRead(effect)).status,"OK");assert.equal(writes,n+1);
  }
  assert.equal(writes,2);assert.equal(JSON.parse(saved.conf).interval,15);assert.deepEqual(saved.filter_list,[{id:"f1"},{id:"f2"}]);
  saved.conf=JSON.stringify({...JSON.parse(saved.conf),password:"fixture-only"});
  assert.equal((await inspect()).status,"FORBIDDEN");assert.equal(writes,2);
 }finally{globalThis.fetch=priorFetch;if(priorLocation===undefined)delete globalThis.location;else globalThis.location=priorLocation;}
});

test("private receiver configuration requires explicit root tenant and pins direct JSON receiver state",async()=>{
 const origin="https://fixture.invalid",path="/api/receivers",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"receiver.endpoint.update",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null]))};
 const old={host:"old.example.invalid",port:8088,transport:"http"},endpoint={host:"new.example.invalid",port:8889,transport:"https"};
 const parameters={id:"r1",selected_tenant_id:"tenant-a",expected:old,endpoint};
 let saved={id:"r1",name:"Lab",cust_id:"tenant-a",org_id:"org-a",type:"json",dr_name:"",ip:old.host,port:old.port,
  receiver_conf:JSON.stringify({transport:"http",retained_option:"preserve"})},writes=0;
 const prev={fetch:globalThis.fetch,location:globalThis.location,document:globalThis.document};
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.document={querySelector:()=>({getAttribute:()=>"false"})};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/data_refinery")return reply({data:[]});
  assert.equal(url,path+"/r1");
  if(options.method==="GET")return reply({data:saved});
  assert.equal(options.method,"PUT");const b=JSON.parse(options.body);
  assert.deepEqual(b,{cust_id:"tenant-a",type:"json",dr_name:"",ip:endpoint.host,port:endpoint.port,
    receiver_conf:JSON.stringify({transport:"https",retained_option:"preserve"})});
  writes++;saved={...saved,...b};throw Error("lost response");
 };
 const inspect=(tenant="tenant-a")=>browserRead({...args,parameters:{id:"r1",selected_tenant_id:tenant},nativeReceiverConfig:{mode:"inspect"}});
 try{
  const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));
  assert.equal((await inspect("other")).status,"FORBIDDEN");
  const call={...args,parameters};
  const plan=await browserRead({...call,nativeReceiverConfig:{mode:"plan"}});
  assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
  assert.equal(plan.data.definition_revision,prior.data.definition_revision);
  const {body,before,...scope}=plan.data;
  const previous=structuredClone(saved);saved.receiver_conf=JSON.stringify({transport:"http",retained_option:"drift"});
  const effect={...call,nativeEffect:"fixture-permit",nativeReceiverConfig:{mode:"effect",...scope}};
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,0);
  saved=previous;assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
  assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,1);
  saved.dr_name="managed";assert.equal((await inspect()).status,"NOT_OBSERVED");
 }finally{for(const [key,value] of Object.entries(prev)){if(value===undefined)delete globalThis[key];else globalThis[key]=value;}}
});

test("private managed receiver pins analyzer association and rejects destination address drift",async()=>{
 const origin="https://fixture.invalid",path="/api/receivers",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"receiver.endpoint.update",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null]))};
 const expected={data_analyzer:"DA A",analyzer_address:"192.0.2.1",transport:"http"};
 const endpoint={data_analyzer:"DA B",analyzer_address:"192.0.2.2",transport:"https"};
 let saved={id:"r1",name:"Lab",cust_id:"tenant-a",org_id:"org-a",type:"json",dr_name:"DA A",ip:"192.0.2.1",receiver_conf:JSON.stringify({transport:"http",retained_option:1})};
 let analyzers=[{dr_name:"DA A",ip_address:"192.0.2.1",org_id:"org-a"},{dr_name:"DA B",ip_address:"192.0.2.2",org_id:"org-a"}],writes=0;
 const prev={fetch:globalThis.fetch,location:globalThis.location,document:globalThis.document};
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.document={querySelector:()=>({getAttribute:()=>"false"})};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/data_refinery")return reply({data:analyzers});
  assert.equal(url,path+"/r1");
  if(options.method==="GET")return reply({data:saved});
  const b=JSON.parse(options.body);
  assert.deepEqual(b,{cust_id:"tenant-a",type:"json",dr_name:"DA B",receiver_conf:JSON.stringify({transport:"https",retained_option:1})});
  writes++;saved={...saved,...b,ip:"192.0.2.2"};throw Error("lost response");
 };
 const inspect=()=>browserRead({...args,parameters:{id:"r1",selected_tenant_id:"tenant-a"},nativeReceiverConfig:{mode:"inspect"}});
 try{
  const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));
  const call={...args,parameters:{id:"r1",selected_tenant_id:"tenant-a",expected,endpoint}};
  const plan=await browserRead({...call,nativeReceiverConfig:{mode:"plan"}});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
  assert.equal(plan.data.definition_revision,prior.data.definition_revision);
  const {body,before,...scope}=plan.data;
  const effect={...call,nativeEffect:"fixture-permit",nativeReceiverConfig:{mode:"effect",...scope}};
  analyzers[1].ip_address="192.0.2.3";
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,0);
  analyzers[1].ip_address="192.0.2.2";
  assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
  assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,1);
  analyzers.push({...analyzers[1]});assert.equal((await inspect()).status,"NOT_OBSERVED");
 }finally{for(const [key,value] of Object.entries(prev)){if(value===undefined)delete globalThis[key];else globalThis[key]=value;}}
});

test("private forwarding profile refuses absent or changed trusted receiver and reconciles exact stored settings",async()=>{
 const origin="https://fixture.invalid",path="/api/sifter_policies",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,
   binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"]))};
 const approval={id:"packet-1",ip:"192.0.2.10",port:4789,engine_id:"sensor-1",vxlan1_id:7};
 const original={enabled_modules:{module_list:["network traffic"]},vxlan:{vxlan_enabled:0,other:7},nic:{max_rx_pktlen:2048,max_tx_pktlen:512}};
 let saved={id:"p1",cust_id:"tenant-a",org_id:"org-a",name:"Lab",type:"modular_sensor",receiver_ids:[approval.id],dev_conf:JSON.stringify(original)},writes=0;
 let receiver={...approval,cust_id:"tenant-a",org_id:"org-a",type:"packet",receiver_conf:JSON.stringify({transport:"vxlan",engine_id:"sensor-1",vxlan1_id:7})};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/receivers/packet-1")return reply({data:receiver});
  if(url===path+"/p1?cust_id=tenant-a")return reply({data:saved});
  assert.equal(url,path+"/p1");assert.equal(options.method,"PUT");
  const body=JSON.parse(options.body);assert.deepEqual(body.receiver_ids,[approval.id]);
  assert.deepEqual(JSON.parse(body.dev_conf),{...original,vxlan:{vxlan_enabled:1,other:7},nic:{max_rx_pktlen:4096,max_tx_pktlen:1024}});
  writes++;saved={...saved,...body};throw Error("lost acknowledgement");
 };
 const inspect=()=>browserRead({...args,op:{id:"sensor.ids.networks.read",path,method:"GET"},parameters:{id:"p1"},nativeSensorConfig:{mode:"inspect"}});
 const call={...args,op:{id:"sensor.profile.forwarding.update",path,method:"PUT"},parameters:{id:"p1",
  expected:{enabled:false,ingress_bytes:2048,egress_bytes:512},settings:{enabled:true,ingress_bytes:4096,egress_bytes:1024}}};
 try{
  assert.equal((await browserRead({...call,nativeSensorConfig:{mode:"plan"}})).status,"FORBIDDEN");
  const plan=await browserRead({...call,nativeSensorConfig:{mode:"plan"},packetReceivers:[approval]});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
  const {body,before,...scope}=plan.data;
  const effect={...call,nativeEffect:"fixture-permit",nativeSensorConfig:{mode:"effect",...scope},packetReceivers:[approval]};
  receiver={...receiver,ip:"192.0.2.11"};assert.equal((await browserRead(effect)).status,"FORBIDDEN");assert.equal(writes,0);
  receiver={...receiver,ip:approval.ip};assert.equal((await browserRead({...effect,packetReceivers:[]})).status,"FORBIDDEN");assert.equal(writes,0);
  assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");assert.equal(writes,1);
  assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,1);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private detection profile configuration preserves assigned tenants and exact preference delta",async()=>{
 const origin="https://fixture.invalid",path="/api/dms/profile_settings",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null]))};
 const initial={suppression_timeout:12,new_detection_preference:{ml:"on","3rd party":"on",rule:{tier1:"on",tier2:"on",experimental:"silent"}}};
 let saved={_id:"p1",name:"Lab profile",org_id:"org-a",tenants:["tenant-b","tenant-a"],settings:structuredClone(initial)},writes=0;
 const previous={fetch:globalThis.fetch,location:globalThis.location};
 const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/dms/profile")return reply({data:[saved]});
  assert.equal(url,path);assert.equal(options.method,"PUT");
  const body=JSON.parse(options.body);assert.equal(body._id,"p1");assert.equal(body.profile_id,"p1");
  assert.equal(body.settings.suppression_timeout,12);
  writes++;saved={...saved,name:body.name,settings:body.settings};throw Error("lost acknowledgement");
 };
 const inspect=()=>browserRead({...args,op:{id:"detection.profile.rename",path,method:"PUT"},parameters:{id:"p1"},nativeDetectionConfig:{mode:"inspect"}});
 const rename={...args,op:{id:"detection.profile.rename",path,method:"PUT"},parameters:{id:"p1",expected:"Lab profile",name:"New profile"}};
 const preference={...args,op:{id:"detection.preference.update",path,method:"PUT"},parameters:{id:"p1",preference:"experimental",expected:"silent",mode:"off"}};
 try{
  assert.equal((await browserRead({...preference,nativeDetectionConfig:{mode:"plan"}})).status,"FORBIDDEN");
  for(const call of [rename,preference]){
   if(call===preference)saved.tenants=[];
   const before=await inspect();assert.equal(before.status,"OK",JSON.stringify(before));
   const plan=await browserRead({...call,nativeDetectionConfig:{mode:"plan"}});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
   assert.equal(plan.data.definition_revision,before.data.definition_revision);
   const {body,before:old,...scope}=plan.data;
   const effect={...call,nativeEffect:"fixture-permit",nativeDetectionConfig:{mode:"effect",...scope}};
   const n=writes;saved.settings.suppression_timeout=13;
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n);
   saved.settings.suppression_timeout=12;
   assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
   assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n+1);
   if(call===rename)assert.deepEqual(saved.tenants,["tenant-b","tenant-a"]);
  }
  assert.equal(saved.name,"New profile");assert.equal(saved.settings.new_detection_preference.rule.experimental,"off");
 }finally{for(const [key,value] of Object.entries(previous)){if(value===undefined)delete globalThis[key];else globalThis[key]=value;}}
});

test("private DMS assignment binds complete organization roster and recovers without duplicate mutation",async()=>{
 const origin="https://fixture.invalid",path="/api/dms/profile",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"detection.profile.assign_tenants",path,method:"PUT"},field:"trusted_binding",expected:identity.name,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null]))};
 const profiles=["default","destination","another"].map(_id=>({_id,org_id:"org-a",name:_id,settings:{suppression_timeout:12}}));
 let roster=[{tenant_id:"a",profile_id:"default",org_id:"org-a"},{tenant_id:"b",profile_id:"another",org_id:"org-a"},
  {tenant_id:"c",profile_id:"another",org_id:"org-a"}],writes=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/dms/tenants")return reply({data:{tenants:roster}});
  assert.equal(url,path);
  if(options.method==="GET")return reply({data:profiles});
  assert.equal(options.method,"PUT");assert.deepEqual(JSON.parse(options.body),{profile_id:"destination",tenants:["a","b"]});
  writes++;roster=roster.map(r=>["a","b"].includes(r.tenant_id)?{...r,profile_id:"destination"}:r);throw Error("lost response");
 };
 const inspect=()=>browserRead({...args,parameters:{profile_id:"destination"},nativeDetectionConfig:{mode:"inspect"}});
 const call={...args,parameters:{profile_id:"destination",tenants:[{tenant_id:"a",expected_profile_id:"default"},{tenant_id:"b",expected_profile_id:"another"}]}};
 try{
  const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));
  const plan=await browserRead({...call,nativeDetectionConfig:{mode:"plan"}});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
  const {body,before,...scope}=plan.data;assert.equal(scope.definition_revision,prior.data.definition_revision);
  const effect={...call,nativeEffect:"fixture-permit",nativeDetectionConfig:{mode:"effect",...scope}};
  roster[2].profile_id="default";assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,0);
  roster[2].profile_id="another";assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");
  assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
  assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,1);
  assert.equal(roster[2].profile_id,"another");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private enrichment list updates preserve existing entries and reconcile reordered readback",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 const variants=[
  {id:"private-ip-ranges",op:"enrichment.private_ip.add",path:"/api/enrich/private_ip_ranges",field:"cidr",before:["10.0.0.0/8","192.168.0.0/16"],add:["10.0.0.0/8","172.16.0.0/12"],drift:"198.51.100.0/24"},
  {id:"dns-tracking",op:"enrichment.dns_tracking.add",path:"/api/enrich/dns_tracking",field:"domains",before:["a.example","b.example"],add:["a.example","c.example"],drift:"d.example"}
 ];
 try{
  for(const v of variants){
   let saved=[...v.before],writes=0,org="org-a";
   globalThis.fetch=async(url,options)=>{
    if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
    if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
    if(url==="/auth/getcurrentuser")return reply({data:identity});
    if(url===v.path+"?cust_id=tenant-a")return reply({data:[{cust_id:"tenant-a",org_id:org,[v.field]:saved}]});
    assert.equal(url,v.path);assert.equal(options.method,"PUT");
    const merged=[...new Set([...v.before,...v.add])];
    assert.deepEqual(JSON.parse(options.body),{upsert:[{cust_id:"tenant-a",[v.field]:merged}]});
    writes++;saved=merged.reverse();throw Error("lost response");
   };
   const call={...args,op:{id:v.op,path:v.path,method:"PUT"},parameters:{[v.field]:v.add}};
   const inspect=()=>browserRead({...call,parameters:{id:v.id},nativeEnrichmentConfig:{mode:"inspect"}});
   const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));assert.equal(Object.hasOwn(prior.data,"values"),false);
   const plan=await browserRead({...call,nativeEnrichmentConfig:{mode:"plan"}});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
   const {body,before,...scope}=plan.data;assert.equal(scope.definition_revision,prior.data.definition_revision);
   const effect={...call,nativeEffect:"fixture-permit",nativeEnrichmentConfig:{mode:"effect",...scope}};
   saved.push(v.drift);assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,0);
   saved=[...v.before];assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");assert.equal(writes,1);
   assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,1);
   org="other";assert.notEqual((await inspect()).status,"OK");
  }
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private detection creation uses organization scope and server assigned receipt",async()=>{
 const origin="https://fixture.invalid",path="/api/dms/profile",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"detection.profile.create",path,method:"POST"},field:"trusted_binding",expected:identity.name,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null])),parameters:{name:"Lab profile"}};
 let rows=[{_id:"default",name:"Default Profile",org_id:"org-a",tenants:[]}],writes=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  assert.equal(url,path);
  if(options.method==="GET")return reply({data:rows});
  assert.equal(options.method,"POST");assert.deepEqual(JSON.parse(options.body),{name:"Lab profile"});
  writes++;rows.push({_id:"created",name:"Lab profile",org_id:"org-a",tenants:[]});return reply({data:{_id:"created"}},201);
 };
 try{
  const plan=await browserRead({...args,nativeDetectionCreate:{mode:"plan"}});
  assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));assert.equal(Object.hasOwn(plan.data,"tenant_id"),false);
  const {body,...scope}=plan.data;
  const effect={...args,nativeEffect:"fixture-permit",nativeDetectionCreate:{mode:"effect",...scope}};
  const receipt=await browserRead(effect);assert.deepEqual(receipt,{status:"NATIVE_CREATION_RECEIPT",data:{id:"created"}});
  const reconcile=id=>browserRead({...args,nativeDetectionCreate:{mode:"reconcile",...scope,assigned_id:id}});
  assert.equal((await reconcile("wrong")).status,"NOT_OBSERVED");
  assert.deepEqual(await reconcile("created"),{status:"OK",data:{id:"created",...scope}});
  assert.equal((await browserRead(effect)).status,"CONFLICT");assert.equal(writes,1);
  rows[1].tenants=["tenant-a"];assert.equal((await reconcile("created")).status,"NOT_OBSERVED");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private Custom Geo creation and update pin exact scoped IP record",async()=>{
 const origin="https://fixture.invalid",path="/api/enrich/custom_geo",identity={name:"fixture",user_id:"u1",user_role:"tenant",cust_id:"tenant-a",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","tenant","org-a","tenant-a"])),countryCodes:{"South Korea":"KR"}};
 let records=[],writes=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url===path+"?cust_id=tenant-a")return reply({data:records});
  assert.equal(url,path);assert.equal(options.method,"PUT");
  const body=JSON.parse(options.body);assert.equal(body.upsert.length,1);
  const row=body.upsert[0];assert.equal(row.cust_id,"tenant-a");assert.equal(row.countryCode,"KR");
  records=[{...row,_id:"geo-1",org_id:"org-a"}];writes++;throw Error("lost response");
 };
 const ip="192.0.2.1";
 const inspect=()=>browserRead({...args,op:{id:"enrichment.custom_geo.create",path,method:"PUT"},parameters:{ip},nativeEnrichmentConfig:{mode:"inspect"}});
 const calls=[
  {...args,op:{id:"enrichment.custom_geo.create",path,method:"PUT"},parameters:{ip,latitude:37.5,longitude:127,countryName:"South Korea",city:"Seoul"}},
  {...args,op:{id:"enrichment.custom_geo.coordinates.update",path,method:"PUT"},parameters:{ip,latitude:37.6,longitude:127.1,expected_latitude:37.5,expected_longitude:127,labels:{city:"New city"},expected_labels:{city:"Seoul"}}}
 ];
 try{
  for(const call of calls){
   const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));
   const plan=await browserRead({...call,nativeEnrichmentConfig:{mode:"plan"}});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
   const {body,before,...scope}=plan.data;assert.equal(scope.definition_revision,prior.data.definition_revision);
   const effect={...call,nativeEffect:"fixture-permit",nativeEnrichmentConfig:{mode:"effect",...scope}};
   const n=writes;const prev=structuredClone(records);
   if(records.length)records[0].region="drift";else records=[{...body.upsert[0],org_id:"org-a"}];
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n);
   records=prev;assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");assert.equal(writes,n+1);
   assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,n+1);
  }
  assert.equal(records[0].city,"New city");assert.equal(records[0].countryCode,"KR");assert.equal(records[0].latitude,"37.6");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("private Traffic application and group edits bind exact unassigned tenant objects",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,field:"trusted_binding",expected:identity.name,approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 const criteria={proto:"http",is_src:false,src_ip:"any",dst_ip:"any",dst_port:"any",attribute:"server",operate:"contains",pattern:"old.invalid"};
 const variants=[
  {kind:"application",op:"traffic.application.update",path:"/api/user_apps",row:{_id:"x1",app_id:20027,app_name:"Lab app",...criteria},delta:{expected:criteria,criteria:{...criteria,pattern:"new.invalid"}}},
  {kind:"group",op:"traffic.group.update",path:"/api/traffic_filter_tags",row:{_id:"x1",name:"Lab group",apps:["2","1"],system:false},delta:{expected:{name:"Lab group",apps:["1","2"]},name:"New group",apps:["3","1"]}}
 ];
 try{
  for(const v of variants){
   let saved={...v.row,cust_id:"tenant-a",org_id:"org-a",in_use:[]},writes=0;
   globalThis.fetch=async(url,options)=>{
    if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
    if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
    if(url==="/auth/getcurrentuser")return reply({data:identity});
    if(url==="/api/app_list?cust_id=tenant-a")return reply({data:{"1":"One","2":"Two","3":"Three"}});
    assert.equal(url,v.path+"/x1?cust_id=tenant-a");
    if(options.method==="GET")return reply({data:saved});
    assert.equal(options.method,"PUT");const body=JSON.parse(options.body);
    assert.deepEqual(body,v.kind==="group"?{cust_id:"tenant-a",name:v.delta.name,apps:v.delta.apps}:{cust_id:"tenant-a",...v.delta.criteria});
    writes++;saved={...saved,...body};throw Error("lost acknowledgement");
   };
   const call={...args,op:{id:v.op,path:v.path,method:"PUT"},parameters:{id:"x1",cust_id:"tenant-a",...v.delta}};
   const inspect=()=>browserRead({...call,parameters:{id:"x1",cust_id:"tenant-a"},nativeTrafficConfig:{mode:"inspect"}});
   const prior=await inspect();assert.equal(prior.status,"OK",JSON.stringify(prior));
   const plan=await browserRead({...call,nativeTrafficConfig:{mode:"plan"}});assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
   const {body,before,...scope}=plan.data;assert.equal(scope.definition_revision,prior.data.definition_revision);
   const effect={...call,nativeEffect:"fixture-permit",nativeTrafficConfig:{mode:"effect",...scope}};
   saved.in_use=["assigned"];assert.equal((await browserRead(effect)).status,"FORBIDDEN");assert.equal(writes,0);
   saved.in_use=[];assert.equal((await browserRead(effect)).status,"OUTCOME_UNKNOWN");assert.equal(writes,1);
   assert.equal((await inspect()).data.definition_revision,scope.desired_revision);
   assert.equal((await browserRead(effect)).status,"REVISION_CHANGED");assert.equal(writes,1);
  }
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("selected actionful ATH exposes bounded structure without treating it as an executable definition",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const id="aaaaaaaaaaaaaaaaaaaaaaaa",logical="Shared Playbook";
 const conf={trigger:{schedule:{interval:"5m"}},condition:{always:{}},
  actions:{a:{email:{body:"not returned"},condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},transform:{script:{source:"not returned"}}}},
  metadata:{conditions:JSON.stringify({default:{fixture:true}}),aggs:"[]"}};
 let row={_id:id,id:logical,name:logical,cust_id:"all-tenants",default:true,active:false,tenants:["all-tenants"],
  tenant_grps:[],per_tenant:false,query_ids:["q1"],conf:JSON.stringify(conf)},detailReads=0,drift=false,large=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id")return reply({data:[{cust_id:"tenant-a",cust_name:"Test A"}]});
  if(url==="/api/alert_watchers")return reply({data:[row,...(large?[{_id:"bbbbbbbbbbbbbbbbbbbbbbbb",id:"unrelated",cust_id:"other",conf:"x".repeat(large)}]:[])]});
  assert.equal(url,"/api/alert_watchers/"+encodeURIComponent(logical));detailReads++;
  return reply({data:drift&&detailReads===2?{...row,active:true}:row});
 };
 const run=()=>browserRead({origin,op:{id:"alert.watcher.detail",path:"/api/alert_watchers",method:"GET"},
  field:"trusted_binding",expected:identity.name,denial:false,approvedBuilds,
  binding:sha(JSON.stringify(["u1","fixture","root","org-a",null])),strictAthInventory:true,nativeDefinitionRead:true,
  parameters:{id,selected_tenant_id:"tenant-a"}});
 try{
  const result=await run();assert.equal(result.status,"OK",JSON.stringify(result));
  assert.equal(result.data.definition.definition_kind,"unrecognized");
  assert.equal(result.data.execution_authority,"unverified");
  assert.deepEqual(result.data.definition.configuration_evidence,{layout:"action_local_conditions",default_definition:true,
   interval_minutes:5,calculation_count:0,condition_count:1,action_count:1,email_action_count:1,action_condition_count:1,total_hits_gte:[2],semantics:"unverified"});
  assert.equal(JSON.stringify(result).includes("not returned"),false);
  large=380000;const larger=await run();assert.deepEqual(larger,result);
  // The definitions of the other tenants do not decide whether this one can be read, up to what a page may hold.
  large=3000000;assert.deepEqual(await run(),result);
  large=16777216;assert.deepEqual(await run(),{status:"LIMIT_EXCEEDED"});
  large=0;row.conf=JSON.stringify({actions:{a:{webhook:{secret:"not returned"}},b:{universal_webhook:{body:"not returned"}}}});
  const webhooks=await run();assert.equal(webhooks.status,"OK");
  assert.deepEqual(webhooks.data.definition.configuration_evidence,{layout:"shared_webhook_actions",action_count:2,webhook_action_count:1,universal_webhook_action_count:1,semantics:"unverified"});
  assert.equal(JSON.stringify(webhooks).includes("not returned"),false);
  assert.equal(webhooks.data.execution_authority,"unverified");
  row.conf=JSON.stringify(conf);
  detailReads=0;drift=true;assert.equal((await run()).status,"REVISION_CHANGED");
  drift=false;detailReads=0;row.conf=JSON.stringify({...conf,metadata:{conditions:"invalid",aggs:"[]"}});
  const unknown=await run();assert.equal(unknown.status,"OK");assert.equal(unknown.data.definition.configuration_evidence,undefined);
  const event={name:"custom_fixture",event_combine:false,event_fidelity:1,event_severity:1,event_source:"playbook"};
  const deduplication={deduplicate:true,default_config:true,time_window:"5m",add_to_incident:false,whitelist_fields:[]};
  const action={condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},event,deduplication,transform:{script:{source:"not returned"}}};
  const custom={trigger:{schedule:{interval:"60m"},timezone:"Asia/Seoul"},condition:{always:{}},
   input:{search:{reference:"q1",indices:["aella-ser-*"],aggs:{},time_range:{range:{write_time:{gte:"{{ctx.trigger.scheduled_time}}||-60m",lte:"{{ctx.trigger.scheduled_time}}"}}}}},
   actions:{a:action},metadata:{query_id:"q1",interval:{type:"m",value:60},actions:{a:"LabHits"},additionalExtractedFields:{},firewall:"[]",slack:"[]",
    conditions:JSON.stringify({c:{name:"LabHits",type:"compare_value",condition_value_path:"hits.total.value",input_comparator:"gte",input_value_type:"number",input_value:2}}),aggs:"[]"}};
  row={...row,cust_id:"tenant-a",org_id:"org-a",tenants:["tenant-a"],recipients:[],custom_sec_events:["custom_fixture"],conf:JSON.stringify(custom)};
  delete row.default;
  const saved=await run();assert.equal(saved.status,"OK",JSON.stringify(saved));
  assert.equal(saved.data.definition.definition_kind,"unrecognized");assert.equal(saved.data.execution_authority,"unverified");
  assert.deepEqual(saved.data.definition.configuration_evidence,{layout:"custom_alert_action_local",default_definition:"not_returned",
   interval_minutes:60,calculation_count:0,condition_count:1,action_count:1,email_action_count:0,action_condition_count:1,total_hits_gte:[2],semantics:"unverified",
   custom_alert:{event_name:"custom_fixture",event_source:"playbook",event_combine:false,event_fidelity:1,event_severity:1,
    deduplicate:true,default_config:true,time_window:"5m",add_to_incident:false,whitelist_field_count:0,condition_name:"LabHits",timezone:"Asia/Seoul"}});
  assert.equal(JSON.stringify(saved).includes("not returned"),false);
  const typed=structuredClone(custom);
  typed.input.search.indices=["aella-adr-*","aella-ser-*"];
  typed.metadata.conditions=typed.metadata.conditions.replace('"number"','"long"');
  row.conf=JSON.stringify(typed);
  assert.deepEqual((await run()).data.definition.configuration_evidence,saved.data.definition.configuration_evidence);
  for(const bad of [{...custom,metadata:{...custom.metadata,actions:{a:"foreign"}}},
    {...custom,actions:{a:{...action,event:{...event,name:"custom_other"}}}},
    {...custom,actions:{a:{...action,deduplication:{...deduplication,whitelist_fields:["unknown"]}}}},
    {...custom,actions:{a:{...action,condition:{compare:{"ctx.payload.hits.total.value":{gte:3}}}}}}]){
   row.conf=JSON.stringify(bad);
   const result=await run();assert.equal(result.status,"OK");assert.equal(result.data.definition.configuration_evidence,undefined);
  }
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("selected lifecycle compares embedded saved-query condition trees without granting execution",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const id="aaaaaaaaaaaaaaaaaaaaaaaa",logical="Shared Playbook",qid="q1";
 const tree={modifier:"or",conditions:[{modifier:"and",conditions:[{field:"event_name",type:"string",op:"==",value:["fixture"],caseSensitive:false}]}]};
 const conf={input:{search:{reference:qid,query_builder:{conditions:tree}}},condition:{always:{}},actions:{},metadata:{}};
 const row={_id:id,id:logical,name:logical,cust_id:"all-tenants",default:true,active:false,tenants:["all-tenants"],tenant_grps:[],per_tenant:false,query_ids:[qid],conf:JSON.stringify(conf)};
 let query={id:qid,name:"Shared Query",cust_id:"all-tenants",org_id:"org-a",type:"query",conditions:structuredClone(tree)},reads=0,drift=false,initializedOnly=false,outcomeMode="",longHistory=false,foreignRun=false;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id")return reply({data:[{cust_id:"tenant-a",cust_name:"Test A"}]});
  if(url==="/api/alert_watchers")return reply({data:[row]});
  if(url==="/api/alert_watchers/"+encodeURIComponent(logical))return reply({data:row});
  if(url==="/api/queries?cust_id=tenant-a")return reply({data:[query]});
  if(url==="/api/watch_status?cust_id=tenant-a"){
   const h={track_rule_id:logical,track_rule_name:logical,cust_id:"all-tenants",org_id:"org-a",last_init:{successful:true}};
   if(outcomeMode)h.last_manual={track_rule_id:logical,track_rule_name:logical,org_id:"org-a",run_type:"manual",run_id:"fixture-run",config_hash:"opaque",start_ts:1000,end_ts:2237,
     metrics:{hits:outcomeMode==="positive_counters"?2:0,emitted_events:["contradiction","positive_counters"].includes(outcomeMode)?1:0,duration_ms:1237},
     stages:{schedule:{summary:{status:"success"}},check:{summary:{status:"success"}},input:{summary:{status:"success"}},condition:{summary:{status:"skipped"}},
       ...(outcomeMode==="positive_counters"?{}:{post:{overall_state:"skipped",skip_reason:"no_hits",execution_summary:{completion_status:"completed"}}})}};
   if(longHistory){
    delete h.org_id;
    h.history=Array.from({length:1200},(_,i)=>({track_rule_id:logical,track_rule_name:logical,...(foreignRun&&i===1199?{org_id:"org-b"}:{}),run_type:"scheduled",
     run_id:"run-"+i,config_hash:"opaque",start_ts:i+1,end_ts:i+1,stages:{check:{summary:{status:"success"}}}}));
   }
   // Every ATH of the tenant has a row of its own.
   return reply({data:{run_history:[...(initializedOnly||outcomeMode||longHistory?[h]:[]),...Array.from({length:longHistory?1100:0},(_,i)=>({track_rule_id:"other-"+i}))]}});
  }
  assert.equal(url,"/api/queries/"+qid);reads++;
  if(drift&&reads===2){const changed=structuredClone(query);changed.conditions.conditions[0].conditions[0].caseSensitive=true;return reply({data:changed});}
  return reply({data:query});
 };
 const run=()=>browserRead({origin,op:{id:"alert.watcher.detail",path:"/api/alert_watchers",method:"GET"},field:"trusted_binding",expected:identity.name,
  denial:false,approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null])),
  strictAthInventory:true,nativeDefinitionRead:true,parameters:{id,selected_tenant_id:"tenant-a",desired_active:true}});
 try{
  const good=await run();assert.equal(good.status,"OK",JSON.stringify(good));
  const e=good.data.queries[0].embedded_conditions;assert.equal(e.comparison,"exact_match");assert.equal(e.embedded_sha256,e.saved_sha256);
  assert.equal(good.data.wire_contract,"unverified");
  initializedOnly=true;
  const init=await run();assert.equal(init.status,"OK");assert.deepEqual(init.data.history.runs,[]);
  assert.equal(init.data.history.completeness,"unverified");initializedOnly=false;
  outcomeMode="no_hits";const observed=await run();assert.equal(observed.status,"OK");
  assert.deepEqual(observed.data.history.runs[0].outcome_evidence,{hits:0,emitted_events:0,duration_ms:1237,terminal_skip:"no_hits"});
  assert.equal(observed.data.history.attribution,"unverified");
  outcomeMode="contradiction";
  // One run in a form nobody reviewed is counted and not told. The rest of the ATH is.
  const odd=await run();assert.equal(odd.status,"OK",JSON.stringify(odd));
  assert.deepEqual(odd.data.history,{state:"observed",scope:"shared",runs:[],omitted:{older:0,unrecognized:1},attribution:"unverified",completeness:"unverified"});
  outcomeMode="";longHistory=true;
  // An ATH with a long life: the latest runs, and how many there were before them. An organization the product leaves out
  // refuses nothing, another one does.
  const long=await run();assert.equal(long.status,"OK",JSON.stringify(long));
  assert.equal(long.data.history.runs.length,32);
  assert.deepEqual(long.data.history.omitted,{older:1168,unrecognized:0});
  assert.equal(Math.min(...long.data.history.runs.map(run=>run.start_ts)),1169);
  foreignRun=true;assert.equal((await run()).status,"FORBIDDEN");foreignRun=longHistory=false;
  outcomeMode="positive_counters";const counters=await run();assert.equal(counters.status,"OK");
  assert.deepEqual(counters.data.history.runs[0].outcome_evidence,{hits:2,emitted_events:1,duration_ms:1237});
  assert.equal(counters.data.history.attribution,"unverified");outcomeMode="";
  query.conditions.conditions[0].conditions[0].caseSensitive=true;
  const different=await run();assert.equal(different.status,"OK");assert.equal(different.data.queries[0].embedded_conditions.comparison,"different");
  assert.notEqual(different.data.queries[0].embedded_conditions.embedded_sha256,different.data.queries[0].embedded_conditions.saved_sha256);
  query.conditions=structuredClone(tree);reads=0;drift=true;assert.equal((await run()).status,"REVISION_CHANGED");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("the definitions of the whole organization are asked for once per look, and not once per ATH",async t=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"},previous=globalThis.location;
 globalThis.location={origin};t.after(()=>{globalThis.location=previous;});
 const rows=Array.from({length:12},(_,i)=>({_id:String(i).padStart(24,"a"),id:"ATH "+i,name:"ATH "+i,cust_id:"tenant-a",org_id:"org-a",active:false,
  tenants:["tenant-a"],tenant_grps:[],per_tenant:false})),asked=[];
 t.mock.method(globalThis,"fetch",async url=>{
  asked.push(url);
  return Response.json(url==="/auth/build_hash"?{data:"1d34e22e"}:url==="/auth/is_authenticated"?{isAuthenticated:true}:url==="/auth/getcurrentuser"?{data:identity}:
   url.startsWith("/api/tenants")?{data:[{cust_id:"tenant-a",cust_name:"Lab"}]}:url==="/api/alert_watchers"?{data:rows}:
   {data:rows.find(row=>url==="/api/alert_watchers/"+encodeURIComponent(row.id))});
 });
 const callWindow={answers:new Map(),round:0},count=path=>asked.filter(url=>url===path).length;
 const look=()=>Promise.all(rows.map(row=>browserRead({origin,op:{id:"alert.watcher.detail",path:"/api/alert_watchers",method:"GET"},field:"trusted_binding",
  expected:identity.name,denial:false,approvedBuilds,binding:createHash("sha256").update(JSON.stringify(["u1","fixture","root","org-a",null])).digest("hex"),
  strictAthInventory:true,parameters:{id:row._id,selected_tenant_id:"tenant-a"},callWindow})));
 for(const answer of await look())assert.equal(answer.status,"OK",JSON.stringify(answer));
 assert.equal(count("/api/alert_watchers"),1);
 // The second look is a new one.
 callWindow.round++;
 for(const answer of await look())assert.equal(answer.status,"OK",JSON.stringify(answer));
 assert.equal(count("/api/alert_watchers"),2);
 for(const path of ["/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser","/api/tenants?fields=cust_name,cust_id"])assert.equal(count(path),1,path);
 assert.equal(asked.filter(url=>url.startsWith("/api/alert_watchers/")).length,24);
});

test("selected alert source reads exact tenant document and preserves nested native JSON",async()=>{
 const origin="https://fixture.invalid",identity={name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex"),reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json"}});
 const source={tenantid:"tenant-a",timestamp:1000,score:80,event_type:"fixture",nested:{items:[{label:"example",count:2}]}};
 let row=structuredClone(source),mode="normal",requests=0,include=true,owners=0;
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  if(url==="/auth/build_hash")return reply({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return reply({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return reply({data:identity});
  if(url==="/api/tenants?fields=cust_name,cust_id")return reply({data:[...Array.from({length:300},(_,i)=>({cust_id:"t"+i,cust_name:"T"+i})),{cust_id:"tenant-a",cust_name:"Lab"}]});
  if(url==="/api/tenants/tenant-a"){
   owners++;assert.equal(options.method,"GET");
   if(mode==="owner-denied")return reply({},403);
   return reply({data:{cust_id:"tenant-a",...(mode==="owner-missing"?{}:{org_id:mode==="owner-foreign"||mode==="owner-drift"&&owners>1?"org-b":"org-a"})}});
  }
  assert.equal(url,"/api/asset_events");assert.equal(options.method,"POST");requests++;
  const q=JSON.parse(options.body).query;
  assert.deepEqual(q._source,include?true:["tenantid","timestamp","score","severity","event_score","fidelity","event_status","event_name","xdr_event.display_name","verdict","srcport","dstport","srcip","srcip_host","dstip","dstip_host","hostip","hostip_host"]);
  assert.deepEqual(q.query.constant_score.filter.bool.must,[{term:{"tenantid.keyword":"tenant-a"}},{term:{_index:"aella-ser-fixture"}},{ids:{values:["a"]}}]);
  if(mode==="denied")return reply({},403);
  return reply({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{_id:"a",_index:"aella-ser-fixture",_source:row}]}}});
 };
 const run=(flag=true)=>browserRead({origin,op:{id:"alert.detail",path:"/api/asset_events",method:"POST"},field:"trusted_binding",expected:identity.name,
  approvedBuilds,binding:sha(JSON.stringify(["u1","fixture","root","org-a",null])),strictSocInventory:true,
  parameters:{id:"a",index:"aella-ser-fixture",selected_tenant_id:"tenant-a",...(flag?{include_source:true}:{})}});
 try{
  const good=await run();assert.equal(good.status,"OK",JSON.stringify(good));assert.deepEqual(good.data.source,source);assert.equal(good.data.source_fidelity,"native_json");
  row={...source,tenantid:"other"};assert.equal((await run()).status,"FORBIDDEN");
  row={...source,large:"x".repeat(131072)};assert.equal((await run()).status,"LIMIT_EXCEEDED");
  row=source;mode="denied";assert.equal((await run()).status,"FORBIDDEN");
  mode="normal";include=false;const minimal=await run(false);assert.equal(minimal.status,"OK");assert.equal(Object.hasOwn(minimal.data,"source"),false);
  assert.deepEqual(minimal.data.facts,{score:80});
  // UAT 2026-12-31: the screen shows 54 where the raw detection has 60. Both are told, each under its own name.
  row={...source,score:60,event_score:54,fidelity:70,event_status:"New",event_name:"scan",xdr_event:{display_name:"Port Scan"},verdict:"\u0000",
   srcip:"192.0.2.1",srcip_host:"lab-host",srcport:51000,dstip:["192.0.2.9"],dstport:443,hostip:"x".repeat(257)};
  const told=await run(false);assert.equal(told.status,"OK",JSON.stringify(told));
  assert.deepEqual(told.data.facts,{name:"Port Scan",event_name:"scan",status:"New",event_score:54,score:60,fidelity:70,source:{ip:"192.0.2.1",host:"lab-host",port:51000}});
  assert.equal(told.data.score,60);
  row=source;requests--;
  assert.equal(requests,5);
  for(const m of ["owner-denied","owner-missing","owner-foreign"]){
   mode=m;owners=0;assert.equal((await run(false)).status,"FORBIDDEN");assert.equal(requests,5);
  }
  mode="owner-drift";owners=0;assert.equal((await run(false)).status,"FORBIDDEN");assert.equal(requests,6);
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("every request of the page function goes through the one gate that asks for the mark of a change",()=>{
 const source=String(evaluateRead);
 // One name, bound to the gate, and nothing beside it that sends.
 const gate=source.slice(source.indexOf("const fetch="),source.indexOf("const known=callWindow"));
 assert.equal(source.match(/const fetch=/gu).length,1);
 assert.equal(source.match(/globalThis\.fetch\(/gu).length,gate.match(/globalThis\.fetch\(/gu).length);
 assert.doesNotMatch(source,/window\.fetch|self\.fetch|XMLHttpRequest|sendBeacon|WebSocket|EventSource|\.submit\(/u);
 assert.ok(gate.indexOf("Native write unavailable")<gate.indexOf("globalThis.fetch("));
 // Without its mark a change is refused in every branch, because no branch says that it may do without.
 assert.equal(source.match(/unmarkedWrites/gu).length,2);
});

test("catalog rejects a mismatched build before any identity request",async t=>{
 const origin="https://fixture.invalid",previous=globalThis.location,paths=[];
 globalThis.location={origin};
 t.after(()=>{globalThis.location=previous;});
 t.mock.method(globalThis,"fetch",async path=>{
  paths.push(path);
  return Response.json({data:"synthetic-unsupported"});
 });
 await assert.rejects(browserRead({origin,op:operation("user.current"),field:"trusted_binding",expected:"fixture",
  denial:false,approvedBuilds}),{message:"Unsupported product build"});
 assert.deepEqual(paths,["/auth/build_hash"]);
});

test("APAC checks every captured AIO operation before authentication",async t=>{
 const origin="https://poc-apac.stellarcyber.cloud",previous=globalThis.location;
 globalThis.location={origin};
 t.after(()=>{globalThis.location=previous;});
 const paths=[];
 t.mock.method(globalThis,"fetch",async path=>{
  paths.push(path);
  return Response.json(path==="/auth/build_hash"?{data:"72c8920"}:{isAuthenticated:false});
 });
 for(const [key,input] of buildVectors){
  paths.length=0;
  const denied=input.op.method!=="GET"||input.op.id==="connector.ad.test"||
    Object.hasOwn(input.parameters??{},"desired_active");
  const result=evaluateRead({...input,origin,approvedBuilds});
  if(denied)await assert.rejects(result,{message:"OPERATION_UNAVAILABLE_ON_BUILD"},key);
  else await result;
  assert.deepEqual(paths,denied?["/auth/build_hash"]:["/auth/build_hash","/auth/is_authenticated"],key);
 }
});
