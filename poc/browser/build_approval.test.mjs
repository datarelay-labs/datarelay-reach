import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import * as catalog from "./read_catalog.mjs";

const apac="https://poc-apac.stellarcyber.cloud",aio="https://aio.isoc.ooo";
const sha=value=>createHash("sha256").update(value).digest("hex");
const unsupported={message:"Unsupported product build"};
test("closed build policy gates the serialized dispatcher before authentication",async t=>{
 const previous=globalThis.location,paths=[];
 t.after(()=>{globalThis.location=previous;});
 let data;
 t.mock.method(globalThis,"fetch",async path=>{
  paths.push(path);
  return Response.json(path==="/auth/build_hash"?{data}:{isAuthenticated:false});
 });
 const run=(value,origin=apac,extra={})=>{
  data=value;paths.length=0;globalThis.location={origin};
  return catalog.browserRead({origin,op:catalog.operation("auth.status"),
   approvedBuilds:catalog.approvedBuilds,...extra});
 };
 const deny=async(...args)=>{
  await assert.rejects(run(...args),unsupported);
  assert.deepEqual(paths,["/auth/build_hash"]);
 };
 for(const [value,origin] of [["1d34e22e",aio],["1d34e22e",apac],["72c8920",apac]]){
  await run(value,origin);
  assert.deepEqual(paths,["/auth/build_hash","/auth/is_authenticated"]);
 }
 for(const [id,path,parameters] of [
  ["system.info","/api/system_info",null],
  ["system.version","/api/software/version",null],
  ["tenant.list","/api/tenants?fields=cust_name,cust_id",null],
  ["alert.watcher.list","/api/alert_watchers",null],
  ["alert.watcher.detail","/api/alert_watchers",{id:"w"}],
  ["case.list","/api/cases?limit=50&include_details=false",null],
  ["case.detail","/api/cases",{id:"c"}]
 ]){
  const result=await run("72c8920",apac,{op:{id,path,method:"GET"},parameters,
   field:"trusted_binding",expected:"fixture",binding:"a".repeat(64)});
  assert.deepEqual(result,{status:"AUTH_REQUIRED"});
  assert.deepEqual(paths,["/auth/build_hash","/auth/is_authenticated"]);
 }
 await run("72c8920",apac,{op:{id:"candidate.user.preferences",path:"/api/user-settings",method:"GET"}});
 assert.deepEqual(paths,["/auth/build_hash","/auth/is_authenticated"]);
 for(const target of [apac+"/",apac+":443"]){
  const page={url:()=>apac+"/home",evaluate:(fn,args)=>fn(args)};
  await assert.rejects(catalog.createReadProof(page,target).status(),unsupported);
 }
 await deny("72c8920",apac,{op:{id:"connector.ad.test",path:"/api/connectors/connection_test",method:"GET"},parameters:{id:"c"}});
 await deny("72c8920",apac,{op:{id:"alert.watcher.detail",path:"/api/alert_watchers",method:"GET"},
  parameters:{id:"a".repeat(24),selected_tenant_id:"t",desired_active:true},nativeDefinitionRead:true,strictAthInventory:true});
 for(const origin of [aio,apac+".evil.test",apac+"/",apac+":443",apac+":8443",apac.replace("https","http")])
  await deny("72c8920",origin);
 for(const value of ["fa8f5a4","72c8921","72C8920","72c8920 "," 72c8920","72c8920x",sha("72c8920").toUpperCase()])
  await deny(value);
 await deny("unknown",apac,{buildDigest:sha("unknown"),approvedBuilds:[{build_sha256:sha("unknown"),effects:"all",origins:[]}]});
 const create={op:{id:"query.saved.create",path:"/api/queries",method:"POST"},
  parameters:{name:"Fixture query",event_type:"fixture_event"}};
 await deny("72c8920",apac,{...create,nativePlan:true,nativeCreationInspection:true});
 await deny("72c8920",apac,{...create,nativeEffect:"marker"});
 await deny("72c8920",apac,{op:{id:"case.comment.create",path:"/api/cases",method:"POST"},
  parameters:{id:"case1",comment:"test"},nativeCaseCommentPlan:{
   tenant_id:"tenant-a",analysis_sha256:"a".repeat(64),relation_revision:"b".repeat(64)}});
 for(const [id,path,method,parameters] of [
  ["system.dhcp_lease_period.update","/api/system-config/dhcp_lease_period","PUT",{expected:73,value:74}],
  ["case.comment.create","/api/cases","POST",{id:"case1",comment:"test"}],
  ["alert.detail","/api/asset_events","POST",{id:"x",index:"aella-ser-fixture"}]
 ])await deny("72c8920",apac,{op:{id,path,method},parameters});
});
test("build entries and nested scopes are immutable",()=>{
 const list=catalog.approvedBuilds;
 assert.equal(list.length,2);
 for(const item of [list,...list,...list.map(x=>x.origins),list[1].effects])assert.ok(Object.isFrozen(item));
 assert.equal(list[1].build_sha256,sha("72c8920"));
 assert.deepEqual(list[1].origins,[apac]);
 assert.deepEqual(list[1].effects,["read"]);
});

test("APAC selected case inventory refuses nested SER POST and keeps the next GET usable",async t=>{
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const previous=globalThis.location,requests=[];
 globalThis.location={origin:apac};
 t.after(()=>{globalThis.location=previous;});
 let size=1,phase="VERIFYING";
 const tenant="tenant-a",id="case-1",parameters={selected_tenant_id:tenant,id};
 t.mock.method(globalThis,"fetch",async(path,{method})=>{
  requests.push([method,path]);
  const bodies={
   "/auth/build_hash":{data:"72c8920"},
   "/auth/is_authenticated":{isAuthenticated:true},
   "/auth/getcurrentuser":{data:{name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"}},
   "/api/tenants?fields=cust_name,cust_id":{data:[{cust_id:tenant,cust_name:"Lab"}]},
   "/api/tenants/tenant-a":{data:{cust_id:tenant,org_id:"org-a"}},
   "/api/cases/case-1":{data:{_id:id,cust_id:tenant,org_id:"org-a",status:"New",severity:"Low",size}},
   "/api/cases/case-1/alerts":{data:size?[{_id:"a",_index:"aella-ser-fixture"}]:[]}
  };
  assert.ok(Object.hasOwn(bodies,path));
  return Response.json(bodies[path]);
 });
 const page={url:()=>apac,evaluate:(fn,input)=>fn(structuredClone(input))};
 const carrier=createRegisteredNativeReads({origin:apac,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 const run=()=>carrier.execute(page,{operation:"internal.soc.selected_case_inventory",parameters});
 assert.deepEqual(await run(),{status:"UNSUPPORTED_BUILD"});
 assert.ok(requests.some(([,path])=>path==="/api/cases/case-1/alerts"));
 size=0;
 assert.equal((await run()).status,"OK");
 assert.ok(requests.every(([method])=>method==="GET"));
});
