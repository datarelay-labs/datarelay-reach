import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import * as catalog from "./read_catalog.mjs";

const apac="https://poc-apac.stellarcyber.cloud",aio="https://aio.isoc.ooo";
const sha=value=>createHash("sha256").update(value).digest("hex");
const unavailable={message:"OPERATION_UNAVAILABLE_ON_BUILD"};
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
  await assert.rejects(run(...args),args[0]==="72c8920"&&args[1]===apac?unavailable:unsupported);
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
 // The page function is handed its approvals by the trusted process. An entry for another address holds nothing here.
 await deny("unknown",apac,{approvedBuilds:[{build_sha256:sha("unknown"),effects:"all",origins:[aio]}]});
 await deny("unknown",apac,{approvedBuilds:{length:1}});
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
 assert.deepEqual(await run(),{status:"OPERATION_UNAVAILABLE_ON_BUILD"});
 assert.ok(requests.some(([,path])=>path==="/api/cases/case-1/alerts"));
 size=0;
 assert.equal((await run()).status,"OK");
 assert.ok(requests.every(([method])=>method==="GET"));
});

test("APAC scoped GET binds case membership and verified original records and refuses POST",async t=>{
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const previous=globalThis.location,posts=[];
 globalThis.location={origin:apac};
 t.after(()=>{globalThis.location=previous;});
 const tenant="tenant-a",id="a".repeat(24),index="aella-ser-2026.12.22-tenant-a",alert={id:"a",index};
 let phase="VERIFYING",build="72c8920",mutate=null,wireBody;
 const refused={};
 const record="/api/getRecord/"+index+"/a",orig_index="aella-syslog-2026.12.22-tenant-a",orig_id="raw_1=";
 const raw="/api/getRecord/"+orig_index+"/"+orig_id,gets=[];
 const bodies={
  [record]:{data:{_id:"a",_index:"backing",found:true,_source:{tenantid:tenant,timestamp:1000,orig_index,orig_id}}},
  [raw]:{data:{_id:orig_id,_index:"backing",found:true,_source:{tenantid:tenant,stellar_index_id:orig_index,private:"raw-body"}}},
  "/auth/is_authenticated":{isAuthenticated:true},
  "/auth/getcurrentuser":{data:{name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"}},
  "/api/tenants?fields=cust_name,cust_id":{data:[{cust_id:tenant,cust_name:"Lab"}]},
  "/api/tenants/tenant-a":{data:{cust_id:tenant,org_id:"org-a"}},
  ["/api/cases/"+id]:{data:{_id:id,cust_id:tenant,org_id:"org-a",status:"New",severity:"Low",size:1}},
  ["/api/cases/"+id+"/alerts"]:{data:[{_id:"a",_index:index}]}
 };
 t.mock.method(globalThis,"fetch",async(path,options)=>{
  if(options.method!=="GET"){
   wireBody=options.body;
   posts.push([options.method,path,JSON.parse(options.body)]);
   return Response.json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[
    {_id:"a",_index:index,_source:{tenantid:tenant,timestamp:1000}}
   ]}}});
  }
  if(path==="/auth/build_hash")return Response.json({data:build});
  gets.push(path);
  assert.ok(Object.hasOwn(bodies,path),path);
  if(refused[path])return Response.json({error:{type:"security_exception"}},{status:refused[path]});
  return Response.json(bodies[path]);
 });
 // Inject faults immediately before the serialized evaluator's final fetch guard.
 const page={url:()=>apac,evaluate:(fn,input)=>{
  if(!mutate||fn!==catalog.browserRead)return fn(structuredClone(input));
  const code=fn.toString().replace("if(restrictedBuild&&options.method",
   "if(ref){[url,options]=mutate(url,options);} if(restrictedBuild&&options.method");
  return Function("mutate","return ("+code+")")(mutate)(structuredClone(input));
 }};
 const carrier=createRegisteredNativeReads({origin:apac,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 const run=(scoped_alert_read="soc.alert.detail",operation="internal.soc.selected_alert",p=alert)=>
  carrier.execute(page,{operation,scoped_alert_read,parameters:{selected_tenant_id:tenant,...p}});
 const policy=catalog.approvedBuilds[1].scoped_alert_get;
 assert.ok(Object.isFrozen(policy)&&Object.isFrozen(policy.operations));
 for(const args of [[],["soc.alert.detail",undefined,{...alert,include_source:true}],
  ["soc.case.inventory","internal.soc.selected_case_inventory",{id}],
  ["soc.case.evidence","internal.soc.selected_case_inventory",{id}]]){
  const result=await run(...args);
  assert.equal(result.status,"OK",JSON.stringify(result));
  assert.deepEqual(posts,[]);
  // An Alert that is asked for with its source comes with the event it was made from.
  assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),args[2]?.include_source?[record,raw]:[record]);
  assert.deepEqual(result.data.original_event,args[2]?.include_source?{state:"read",index:orig_index,id:orig_id,record_family:"syslog",tenantid:tenant,
   source:bodies[raw].data._source}:undefined);
  gets.length=0;
  if(args[0]==="soc.case.evidence"){
   const source=await run(args[0],"internal.soc.selected_case_alerts",
    {id,include_source:true,offset:0,expected_revision:result.data.relation_revision});
   assert.equal(source.status,"OK",JSON.stringify(source));
   assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),[record,raw]);
   assert.deepEqual(source.data.associated_alerts[0].original_record,{orig_index,orig_id,tenantid:tenant,found:true});
   assert.deepEqual(source.data.associated_alerts[0].original_event,{state:"read",index:orig_index,id:orig_id,record_family:"syslog",tenantid:tenant,
    source:bodies[raw].data._source});
   const evidence=()=>run(args[0],"internal.soc.selected_case_alerts",
     {id,include_source:true,offset:0,expected_revision:result.data.relation_revision});
   // An original the product no longer serves leaves its Alert in the page, without a proof. The Alert itself is never optional.
   for(const status of [403,404]){
    refused[raw]=status;
    const gap=await evidence();
    assert.equal(gap.status,"OK",JSON.stringify(gap));
    assert.equal(gap.data.associated_alerts.length,1);
    assert.equal(gap.data.associated_alerts[0].source.orig_id,orig_id);
    assert.ok(!Object.hasOwn(gap.data.associated_alerts[0],"original_record"));
    delete refused[raw];refused[record]=status;
    const lost=await evidence();
    assert.deepEqual(lost,{status:status===403?"FORBIDDEN":"NOT_OBSERVED"});
    delete refused[record];
   }
   refused[raw]=500;
   assert.equal((await evidence()).status,"UPSTREAM_ERROR");
   delete refused[raw];
   for(const path of [record,raw]){
    for(const [obj,key,bad] of [[bodies[path].data,"found",undefined],[bodies[path].data,"found",false],
      [bodies[path].data,"_id","other"],[bodies[path].data._source,"tenantid","tenant-b"],
      [bodies[path].data._source,"tenantid",undefined]]){
     const old=obj[key];obj[key]=bad;
     const rejected=await evidence();
     assert.notEqual(rejected.status,"OK");assert.equal(rejected.data,undefined);
     obj[key]=old;
    }
   }
   // PoC APAC, salesdemo: a copied record of the tenant still calls its place by an old name. It is handed on where the product
   // says which index it read, and that name and that index are told. Nothing else about the record may be in doubt.
   const now=bodies[raw],behind="stellar-index-v1-syslog-58f769ef14574c80b6190ba9315327e9-6483248fc6c606c10cc6706f-2026.12.21-000157";
   const copied=former=>({data:{_id:orig_id,_index:behind,found:true,_source:{tenantid:tenant,stellar_index_id:former,private:"raw-body"}}});
   for(const former of ["aella-syslog-1604880116927-","aella-syslog-2022.07.06-","aella-syslog-2024.12.16-6f15da41ad7543448678a72d6a8a3e3b"])for(const from of [behind,orig_index]){
    bodies[raw]=copied(former);bodies[raw].data._index=from;gets.length=0;
    const answer=await evidence();
    assert.equal(answer.status,"OK",JSON.stringify(answer));
    assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),[record,raw],"only the place of this tenant is asked");
    assert.deepEqual(answer.data.associated_alerts[0].original_event,{state:"read",index:orig_index,id:orig_id,record_family:"syslog",
     tenantid:tenant,read_from:from,former_index:former,source:bodies[raw].data._source});
   }
   // A place that is not the one asked for, or cannot be told, keeps the record back.
   for(const from of [behind.replace("-syslog-","-adr-"),"aella-syslog-2026.12.22-tenant-b","aella-syslog-2026.12.21-tenant-a","aella-ser-2026.12.22-tenant-a",
     "stellar-index-v1-syslog-backing","stellar-index-v1-syslog-*",behind+"/x",behind+"\n","backing","",null,undefined,7]){
    bodies[raw]=copied("aella-syslog-1604880116927-");bodies[raw].data._index=from;
    const answer=await evidence(),row=answer.data?.associated_alerts[0];
    assert.equal(answer.status,"OK",JSON.stringify(answer));
    assert.deepEqual(row.original_event,{state:"not_read",index:orig_index,id:orig_id,reason:"the_product_answered_from_another_place"},String(from));
    assert.ok(!Object.hasOwn(row,"original_record"));
   }
   // Nor does the right name inside help a record that the product read somewhere else.
   for(const from of [behind.replace("-syslog-","-adr-"),"aella-syslog-2026.12.22-tenant-b"]){
    bodies[raw]=copied(orig_index);bodies[raw].data._index=from;
    assert.equal((await evidence()).data.associated_alerts[0].original_event.reason,"the_product_answered_from_another_place");
   }
   for(const former of [undefined,null,"",7,"a b","x".repeat(257)]){
    bodies[raw]=copied(former);
    assert.equal((await evidence()).data.associated_alerts[0].original_event.reason,"the_product_answered_in_another_form",String(former));
   }
   // An old name changes nothing for a record of another tenant or with another ID: it refuses the page as before.
   for(const change of [d=>{d._source.tenantid="tenant-b";},d=>{delete d._source.tenantid;},d=>{d._id="other";},d=>{d.found=false;}]){
    bodies[raw]=copied("aella-syslog-1604880116927-");change(bodies[raw].data);
    const answer=await evidence();
    assert.notEqual(answer.status,"OK");assert.equal(answer.data,undefined);
   }
   bodies[raw]=now;
   for(const bad of ["a/b","a?","a#","a%","..","a b","x".repeat(231)]){
    bodies[record].data._source.orig_id=bad;
    assert.notEqual((await evidence()).status,"OK");
   }
   bodies[record].data._source.orig_id=orig_id;
   for(const adr of ["aella-adr-2026.12.22-tenant-a","aella-maltrace-2026.12.22-tenant-a"]){
   const adrPath="/api/getRecord/"+adr+"/"+orig_id;
   bodies[adrPath]={data:{_id:orig_id,_index:"backing",found:true,_source:{tenantid:tenant,stellar_index_id:adr,private:"raw-body"}}};
   bodies[record].data._source.orig_index=adr;gets.length=0;
   const network=await evidence();
   assert.equal(network.status,"OK",JSON.stringify(network));
   assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),[record,adrPath]);
   assert.deepEqual(network.data.associated_alerts[0].original_record,{orig_index:adr,orig_id,tenantid:tenant,found:true});
   assert.deepEqual(network.data.associated_alerts[0].original_event,{state:"read",index:adr,id:orig_id,
    record_family:adr.includes("-adr-")?"traffic":"idps",tenantid:tenant,source:{tenantid:tenant,stellar_index_id:adr,private:"raw-body"}});
   for(const [obj,key,bad] of [[bodies[adrPath].data,"found",false],[bodies[adrPath].data,"_id","other"],
     [bodies[adrPath].data._source,"tenantid","tenant-b"]]){
    const old=obj[key];obj[key]=bad;
    assert.notEqual((await evidence()).status,"OK");
    obj[key]=old;
   }
   }
   for(const other of ["aella-ser-2026.12.22-tenant-a","aella-other-2026.12.22-tenant-a","stellar-index-v1-adr-backing-000949",null,undefined]){
    bodies[record].data._source.orig_index=other;gets.length=0;
    const unproven=await evidence();
    assert.equal(unproven.status,"OK",JSON.stringify(unproven));
    assert.ok(!Object.hasOwn(unproven.data.associated_alerts[0],"original_record"));
    assert.deepEqual(unproven.data.associated_alerts[0].original_event,other==null?{state:"not_read",reason:"alert_names_half_of_the_place"}:
     {state:"not_read",reason:"index_family_not_supported",index:other,id:orig_id});
    assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),[record]);
   }
   // A backing index of the product names no tenant. The record in it does, and only one of this tenant is handed on.
   const backing="stellar-index-v1-adr-org-a-6483248fc6c606c10cc6706f-2026.12.21-000979",place="/api/getRecord/"+backing+"/"+orig_id;
   const logical="aella-adr-2026.12.22-tenant-a",held={data:{_id:orig_id,_index:backing,found:true,_source:{tenantid:tenant,stellar_index_id:logical,dstport:3389}}};
   bodies[place]=held;bodies[record].data._source.orig_index=backing;gets.length=0;
   const backed=await evidence();
   assert.equal(backed.status,"OK",JSON.stringify(backed));
   assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),[record,place]);
   assert.deepEqual(backed.data.associated_alerts[0].original_event,{state:"read",index:backing,id:orig_id,record_family:"traffic",tenantid:tenant,source:held.data._source});
   const told=async()=>{const answer=await evidence();assert.equal(answer.status,"OK",JSON.stringify(answer));return answer.data.associated_alerts[0].original_event;};
   for(const [change,reason] of [[d=>{d._source.tenantid="tenant-b";},"record_belongs_to_another_tenant"],[d=>{delete d._source.tenantid;},"record_belongs_to_another_tenant"],
     [d=>{d._source.stellar_index_id="aella-adr-2026.12.22-tenant-b";},"the_product_answered_in_another_form"],[d=>{d._id="other";},"the_product_answered_in_another_form"],
     [d=>{d.found=false;},"the_product_no_longer_has_the_record"],[d=>{d._source.long="x".repeat(140000);},"larger_than_one_record_may_be"]]){
    const other=structuredClone(held);change(other.data);bodies[place]=other;
    const event=await told();
    assert.deepEqual(event,{state:"not_read",reason,index:backing,id:orig_id});
   }
   bodies[place]=held;
   for(const [code,reason] of [[403,"the_product_refused_the_record"],[404,"the_product_no_longer_has_the_record"]]){
    refused[place]=code;assert.deepEqual(await told(),{state:"not_read",reason,index:backing,id:orig_id});
   }
   delete refused[place];
   delete bodies[record].data._source.orig_index;delete bodies[record].data._source.orig_id;
   assert.deepEqual(await told(),{state:"not_read",reason:"alert_names_no_original"});
   bodies[record].data._source.correlation_info=[{index:logical,_id:"x"}];
   assert.deepEqual(await told(),{state:"not_read",reason:"alert_joins_several_events"});
   delete bodies[record].data._source.correlation_info;bodies[record].data._source.orig_id=orig_id;
   for(const bad of ["aella-adr-2026.12.22-tenant-b","aella-maltrace-2026.12.22-tenant-b","aella-syslog-2026.12.22-tenant-b","aella-adr-1619481633025-"]){
    bodies[record].data._source.orig_index=bad;gets.length=0;
    assert.notEqual((await evidence()).status,"OK");
    assert.deepEqual(gets.filter(p=>p.startsWith("/api/getRecord/")),[record]);
   }
   bodies[record].data._source.orig_index=orig_index;
   const detail="/api/cases/"+id,refs=bodies[detail+"/alerts"];
   bodies[detail].data.cust_id="tenant-b";
   assert.equal((await evidence()).status,"FORBIDDEN");
   bodies[detail].data.cust_id=tenant;
   gets.length=0;
   refs.data[0]._id="not-associated";
   assert.equal((await evidence()).status,"REVISION_CHANGED");
   assert.ok(!gets.includes(record));
   refs.data[0]._index=index+"-other";
   // An Alert whose place names something else is told and never asked for.
   const foreign=await run(args[0],args[1],{id});
   assert.deepEqual([foreign.data.verified_alert_count,foreign.data.pages[0].unread_alerts],
    [0,[{id:"not-associated",index:index+"-other",reason:"place_names_another_tenant"}]]);
   assert.ok(!gets.some(path=>path.startsWith("/api/getRecord/")));
   refs.data=[];bodies[detail].data.size=0;
   const empty=await run(args[0],args[1],{id});
   assert.equal(empty.data.verified_alert_count,0);
   assert.equal(empty.data.association_coverage,"count_matched");
  }
 }
 for(const bad of ["case-1","A".repeat(24),"a".repeat(23),"a".repeat(25)])
  assert.notEqual((await run("soc.case.inventory","internal.soc.selected_case_inventory",{id:bad})).status,"OK");
 for(const bad of [index+"-extra",index.replace("tenant-a","tenant-b"),index.replace(".12.",".1."),orig_index])
  assert.notEqual((await run(undefined,undefined,{...alert,index:bad})).status,"OK");
 build="1d34e22e";
 assert.equal((await carrier.execute(page,{operation:"internal.soc.selected_alert",
  parameters:{selected_tenant_id:tenant,...alert}})).status,"OK");
  assert.equal(posts.length,1);
  const [method,path,{query}]=posts.pop();
  assert.deepEqual([method,path],["POST","/api/asset_events"]);
  assert.deepEqual(query._source,["tenantid","timestamp","score","severity","event_score","fidelity","event_status","event_name","xdr_event.display_name","verdict","srcport","dstport","srcip","srcip_host","dstip","dstip_host","hostip","hostip_host"]);
  assert.deepEqual(query.query.constant_score.filter.bool.must,[
   {term:{"tenantid.keyword":tenant}},{term:{_index:index}},{ids:{values:["a"]}}]);
 assert.deepEqual(JSON.parse(wireBody),{query});
 build="72c8920";
 for(const op of ["soc.case.list","soc.case.comment.write","unknown","soc.case.inventory"])
  assert.equal((await run(op)).status,"INVALID_INPUT");
 build="72c8921";
 assert.equal((await run()).status,"UNSUPPORTED_BUILD");
 build="72c8920";
 const deny=async change=>{
  mutate=change;
  assert.equal((await run()).status,"OPERATION_UNAVAILABLE_ON_BUILD");
  assert.deepEqual(posts,[]);
 };
 for(const path of ["/api/asset_events/x","/api/asset_events?x=1","/api/cases","/api/Asset_events",
  "/api/other/../asset_events","/api/%61sset_events"])await deny((_,o)=>[path,o]);
 await deny((_,o)=>["/api/asset_events",{...o,method:"POST",body:wireBody}]);
 await deny((url,o)=>[url,{...o,headers:{"x-test":"x"}}]);
 for(const suffix of ["?x=1","#","/other","%2f"])await deny((url,o)=>[url+suffix,o]);
 for(const method of ["POST","PUT","DELETE","post"])await deny((url,o)=>[url,{...o,method}]);
 for(const change of [
  b=>b.extra=true,(_,q)=>q.size=2,(_,q)=>q.aggs={},(_,q)=>q.script="x",(_,q)=>q.from=0,
  (_,q)=>q.sort=[],(_,q)=>q.timeout="3s",(_,q)=>q.track_total_hits=true,(_,q)=>q._source=true,
  (_,q)=>q._source.push("other"),(_,q,b)=>b.should=[],(_,q,b)=>b.must_not=[],
  (_,q,b)=>b.must.push({}),(_,q,b)=>b.must[0].term["tenantid.keyword"]="foreign",
  (_,q,b)=>b.must[1].term._index="aella-ser-other",(_,q,b)=>b.must[2].ids.values.push("b")
 ])await deny((url,o)=>{
  const body=JSON.parse(wireBody);
  change(body,body.query,body.query.query.constant_score.filter.bool);
  return [url,{...o,body:JSON.stringify(body)}];
 });
});

const other="https://dp.example.com";
const added=(extra={})=>({build_sha256:"c".repeat(64),label:"DP 8.0",origins:[other],stage:"approved",allow:["alert.read","ath.create"],...extra});
test("a build is approved by data alone, for its own addresses and with nothing but the reviewed words",async()=>{
 const {buildApprovals,shippedBuilds}=await import("./build_policy.mjs");
 const [aioEntry,apacEntry,mine]=buildApprovals(shippedBuilds,[added()]);
 assert.equal(aioEntry.effects,"all");
 assert.deepEqual(apacEntry.scoped_object_change,["case.tags","alert.status","alert.tag"]);
 // The same words mean the same requests, whatever the build.
 assert.deepEqual(mine.scoped_alert_get,apacEntry.scoped_alert_get);
 assert.deepEqual(mine.scoped_ath_create,apacEntry.scoped_ath_create);
 assert.equal(mine.scoped_case_comment,undefined);
 assert.equal(mine.scoped_object_change,undefined);
 for(const value of [mine,mine.origins,mine.scoped_alert_get.paths,apacEntry.scoped_object_change])assert.ok(Object.isFrozen(value));
 for(const bad of [added({allow:["everything"]}),added({allow:["ath.delete"]}),added({allow:["alert.read","alert.read"]}),added({origins:[]}),
  added({origins:[other+"/"]}),added({origins:["http://dp.example.com"]}),added({origins:[other,other]}),added({build_sha256:"C".repeat(64)}),
  added({build_sha256:"c".repeat(63)}),added({label:" "}),added({stage:"trusted"}),added({scoped_alert_get:{paths:["/api/cases"]}}),
  added({stage:"candidate",allow:["ath.create"]}),added({stage:"candidate",allow:["query.preview"]}),
  added({tenants:{"query.preview":["t"]}}),added({allow:["query.preview"],tenants:{"query.preview":[]}}),added({allow:["query.preview"],tenants:{"query.preview":["a/b"]}}),
  added({allow:["query.preview"],tenants:{"query.preview":["t","t"]}}),added({tenants:{"ath.create":["t"]}}),added({tenants:[]}),null,[],"x"])
  assert.throws(()=>buildApprovals(shippedBuilds,[bad]),/Invalid product build approvals/u,JSON.stringify(bad));
 // What ships for PoC APAC counts and tells runs for one tenant alone. An entry that names none leaves the word to every tenant.
 assert.equal(apacEntry.scoped_query_preview.tenants.length,1);
 assert.deepEqual(apacEntry.scoped_ath_history.tenants,apacEntry.scoped_query_preview.tenants);
 assert.ok(Object.isFrozen(apacEntry.scoped_ath_history.tenants));
 assert.deepEqual([mine.scoped_query_preview,mine.scoped_ath_history],[undefined,undefined]);
 const [,,both]=buildApprovals(shippedBuilds,[added({allow:["query.preview","ath.history"],tenants:{"query.preview":["t"]}})]);
 assert.deepEqual([both.scoped_query_preview.tenants,both.scoped_ath_history.tenants],[["t"],null]);
 // One build has one entry at one address.
 assert.throws(()=>buildApprovals(shippedBuilds,[added(),added({label:"again"})]));
 // Re-review at one origin must shadow the global approval there.
 assert.deepEqual(buildApprovals(shippedBuilds,[added({build_sha256:sha("1d34e22e")})])[0].excluded,[other]);
 assert.equal(buildApprovals(shippedBuilds,[added(),added({origins:["https://dp2.example.com"]})]).length,4);
});
test("a deployment withdraws a build that shipped, at one address or as a whole",async()=>{
 const {buildApprovals,shippedBuilds}=await import("./build_policy.mjs");
 const gone=(name,origins)=>added({build_sha256:sha(name),origins,stage:"withdrawn",allow:[]});
 assert.deepEqual(buildApprovals(shippedBuilds,[gone("72c8920",[apac])]).map(entry=>entry.label),["AIO 1d34e22e"]);
 // Withdrawing one address leaves the shipped approval at other addresses.
 assert.deepEqual(buildApprovals(shippedBuilds,[gone("1d34e22e",[aio])])[0].excluded,[aio]);
 assert.equal(buildApprovals(shippedBuilds,[gone("72c8920",[aio])]).length,2);
 const [left]=buildApprovals({version:1,builds:[]},[added({origins:[other,aio]}),added({origins:[aio],stage:"withdrawn",allow:[]})]);
 assert.deepEqual(left.origins,[other]);
});
test("an added build reads like the reviewed one, a candidate never writes, and neither holds elsewhere",async t=>{
 const {buildApprovals,shippedBuilds}=await import("./build_policy.mjs");
 const previous=globalThis.location,paths=[];
 t.after(()=>{globalThis.location=previous;});
 t.mock.method(globalThis,"fetch",async path=>{
  paths.push(path);
  return Response.json(path==="/auth/build_hash"?{data:"8.0.0"}:{isAuthenticated:false});
 });
 const run=(entry,origin,extra={})=>{
  paths.length=0;globalThis.location={origin};
  return catalog.browserRead({origin,op:{id:"case.list",path:"/api/cases?limit=50&include_details=false",method:"GET"},
   field:"trusted_binding",expected:"fixture",binding:"a".repeat(64),parameters:null,
   approvedBuilds:buildApprovals(shippedBuilds,entry?[entry]:[]),...extra});
 };
 const mine=extra=>added({build_sha256:sha("8.0.0"),...extra});
 const create={op:{id:"query.saved.create",path:"/api/queries",method:"POST"},parameters:{name:"Fixture query",event_type:"fixture_event"},nativeEffect:"marker"};
 await assert.rejects(run(null,other),unsupported);
 for(const stage of [{},{stage:"candidate",allow:["alert.read"]}]){
  assert.deepEqual(await run(mine(stage),other),{status:"AUTH_REQUIRED"});
  await assert.rejects(run(mine(stage),aio),unsupported);
  await assert.rejects(run(mine(stage),other,create),unavailable);
 }
});
test("the operator is told which build a site runs when it is not approved or only a candidate",async t=>{
 const {readBuildDigest}=await import("./registered_native_reads.mjs");
 let reply={data:"8.0.0"};
 t.mock.method(globalThis,"fetch",async()=>Response.json(reply));
 assert.equal(await readBuildDigest(),sha("8.0.0"));
 for(reply of [{},{data:""},{data:7},{data:"x".repeat(4097)}])assert.equal(await readBuildDigest(),null);
});

test("scoped Alert provenance cannot override origin or effect restrictions",async t=>{
 const previous=globalThis.location;
 t.after(()=>{globalThis.location=previous;});
 const paths=[];
 t.mock.method(globalThis,"fetch",async path=>{
  paths.push(path);
  return Response.json({data:"72c8920"});
 });
 for(const extra of [{origin:aio},{origin:apac+".invalid"},{nativePlan:true},{nativeEffect:"fixture"},
  {requiresAllEffects:true},{scopedAlertRead:"soc.case.list"},{scopedAlertRead:"unknown"}]){
  const origin=extra.origin??apac;
  globalThis.location={origin};
  paths.length=0;
  await assert.rejects(catalog.browserRead({origin,approvedBuilds:catalog.approvedBuilds,
   op:{id:"alert.detail",method:"POST",path:"/api/asset_events"},field:"trusted_binding",
   expected:"fixture",binding:"a".repeat(64),strictSocInventory:true,scopedAlertRead:"soc.alert.detail",
   parameters:{selected_tenant_id:"tenant-a",id:"a",index:"aella-ser-fixture"},...extra}),origin===apac?unavailable:unsupported);
  assert.deepEqual(paths,["/auth/build_hash"]);
 }
});

test("mixed chart proof distinguishes approved read-only builds before authentication",async t=>{
 const {browserChart}=await import("./native_chart_proof.mjs");
 const previous=globalThis.location,paths=[];
 t.after(()=>{globalThis.location=previous;});
 t.mock.method(globalThis,"fetch",async path=>{
  paths.push(path);
  return Response.json({data:"72c8920"});
 });
 for(const origin of [apac,aio]){
  globalThis.location={origin};
  paths.length=0;
  await assert.rejects(browserChart({origin,approvedBuilds:catalog.approvedBuilds,
   role:"admin",action:"discover",custId:"fixture"}),origin===apac?unavailable:unsupported);
  assert.deepEqual(paths,["/auth/build_hash"]);
 }
});

test("an unreadable build reply is not reported as a build verdict",async t=>{
 const previous=globalThis.location;
 globalThis.location={origin:apac};
 t.after(()=>{globalThis.location=previous;});
 let response;
 const paths=[];
 t.mock.method(globalThis,"fetch",async path=>{paths.push(path);return response();});
 const run=()=>catalog.browserRead({origin:apac,op:catalog.operation("auth.status"),
  approvedBuilds:catalog.approvedBuilds});
 // An expired sign-in or an unusable reply must stay distinct from both verdicts.
 for(const reply of [()=>new Response(null,{status:401}),()=>new Response(null,{status:403}),
  ()=>Response.json({data:null}),()=>Response.json({data:""}),()=>Response.json({data:"x".repeat(4097)})]){
  paths.length=0;
  response=reply;
  await assert.rejects(run(),{message:"Build unavailable"});
  assert.deepEqual(paths,["/auth/build_hash"]);
 }
});

async function apacCarrier(t,{reads=[]}={}){
 const {apacReply}=await import("../reach-core/crates/reach-core/tests/support/apac_dp.mjs");
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const previous=globalThis.location;
 globalThis.location={origin:apac};
 t.after(()=>{globalThis.location=previous;});
 let phase="VERIFYING";
 const json=(data,status=200)=>Response.json(data,{status});
 t.mock.method(globalThis,"fetch",async(path,{method})=>{
  assert.equal(method,"GET");
  if(path==="/auth/build_hash")return json({data:"72c8920"});
  if(path==="/auth/is_authenticated")return json({isAuthenticated:true});
  if(path==="/auth/getcurrentuser")return json({data:{name:"fixture",user_id:"u1",user_role:"root",org_id:"org-fixture"}});
  if(path.startsWith("/api/getRecord/"))reads.push(path);
  return apacReply(method,path,json);
 });
 const page={url:()=>apac,evaluate:(fn,input)=>fn(structuredClone(input))};
 const carrier=createRegisteredNativeReads({origin:apac,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 return (operation,scoped_alert_read,parameters)=>carrier.execute(page,{operation,scoped_alert_read,parameters});
}

// PoC APAC, 2027-01-02, salesdemo: the product gave all Alerts of Case #985 and every one of them, and the answer was UPSTREAM_ERROR.
test("the Alerts of a Case are read where the product says they are, and the record itself has to name the tenant",async t=>{
 const reads=[],run=await apacCarrier(t,{reads}),tenant="tenant-a";
 const inventory=key=>run("internal.soc.selected_case_inventory","soc.case.inventory",{id:key.repeat(24),selected_tenant_id:tenant});
 const whole=await inventory("4");
 assert.equal(whole.status,"OK",JSON.stringify(whole));
 assert.equal(whole.data.verified_alert_count,3);
 assert.equal(whole.data.association_coverage,"count_matched");
 assert.ok(!Object.hasOwn(whole.data,"unread_alert_count"));
 const [row]=whole.data.pages[0].associated_alerts;
 assert.equal(row.tenantid,tenant);
 assert.equal(row.facts.event_score,100);
 assert.equal(reads.length,3);
 // That place opens the Alert itself too, with the event it came from.
 const one=await run("internal.soc.selected_alert","soc.alert.detail",{id:row.id,index:row.index,selected_tenant_id:tenant,include_source:true});
 assert.equal(one.status,"OK",JSON.stringify(one));
 // The event it came from is a copy that calls its place by an old name: read, with that name beside it.
 assert.equal(one.data.original_event.state,"read",JSON.stringify(one.data.original_event));
 assert.equal(one.data.original_event.former_index,"aella-syslog-1604880116927-");
 const evidence=await run("internal.soc.selected_case_alerts","soc.case.evidence",{id:"4".repeat(24),selected_tenant_id:tenant,include_source:true,
  offset:0,expected_revision:whole.data.relation_revision});
 assert.equal(evidence.status,"OK",JSON.stringify(evidence));
 assert.equal(evidence.data.associated_alerts.length,3);
 assert.ok(evidence.data.associated_alerts.every(a=>a.source.tenantid===tenant&&a.original_record?.found===true&&
  a.original_event.state==="read"&&a.original_event.former_index==="aella-syslog-1604880116927-"&&a.original_event.read_from.startsWith("stellar-index-v1-syslog-")));
 // A record of another tenant, or one that lies elsewhere than was asked, is no Alert of this Case.
 assert.deepEqual(await inventory("6"),{status:"FORBIDDEN"});
 assert.deepEqual(await inventory("7"),{status:"UPSTREAM_ERROR"});
 assert.deepEqual(await run("internal.soc.selected_alert","soc.alert.detail",{id:"foreign-record",index:row.index,selected_tenant_id:tenant}),{status:"FORBIDDEN"});
});

test("an Alert of a Case that cannot be read is told with its reason, and the others are given",async t=>{
 const reads=[],run=await apacCarrier(t,{reads});
 const parameters={id:"5".repeat(24),selected_tenant_id:"tenant-a"};
 const told=await run("internal.soc.selected_case_inventory","soc.case.inventory",parameters);
 assert.equal(told.status,"OK",JSON.stringify(told));
 const {data}=told,[page]=data.pages;
 assert.deepEqual([data.reported_alert_count,data.observed_association_count,data.verified_alert_count,data.unread_alert_count,data.association_coverage],[4,4,1,3,"partial"]);
 assert.deepEqual(page.associated_alerts.map(({id})=>id),["a-read"]);
 const {backingSer}=await import("../reach-core/crates/reach-core/tests/support/apac_dp.mjs");
 assert.deepEqual(page.unread_alerts,[
  {id:"e-old",index:"aella-ser-1604016141258-",reason:"place_in_an_unknown_form"},
  {id:"d-old",index:"aella-ser-2024.09.16-59125044",reason:"place_names_another_tenant"},
  {id:"b-gone",index:backingSer,reason:"the_product_no_longer_has_the_record"}]);
 assert.ok(reads.every(path=>path.includes(backingSer)),"a place that names something else is not asked for");
 // Evidence is whole or none: what cannot be read is never counted as evidence.
 assert.deepEqual(await run("internal.soc.selected_case_alerts","soc.case.evidence",{...parameters,include_source:true,
  offset:0,expected_revision:data.relation_revision}),{status:"FORBIDDEN"});
 // What the product refuses while it is asked ends the call, as it did.
 assert.deepEqual(await run("internal.soc.selected_case_inventory","soc.case.inventory",{...parameters,id:"8".repeat(24)}),{status:"FORBIDDEN"});
});

test("APAC synthetic two-tenant inventory validates the whole list and 20+1 continuation",async t=>{
 const {apacReply}=await import("../reach-core/crates/reach-core/tests/support/apac_dp.mjs");
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const previous=globalThis.location;
 globalThis.location={origin:apac};
 t.after(()=>{globalThis.location=previous;});
 let phase="VERIFYING",build="72c8920",rosterReads=0,drift=null,recordReads=0;
 const json=(data,status=200)=>Response.json(data,{status});
 assert.equal(apacReply("POST","/api/asset_events",json).status,404);
 assert.deepEqual(await apacReply("GET","/api/cases/"+"c".repeat(24)+"/evidence",json).json(),{data:[]});
 t.mock.method(globalThis,"fetch",async(path,{method})=>{
  assert.equal(method,"GET");
  if(path==="/auth/build_hash")return json({data:build});
  if(path==="/auth/is_authenticated")return json({isAuthenticated:true});
  if(path==="/auth/getcurrentuser")return json({data:{name:"fixture",user_id:"u1",user_role:"root",org_id:"org-fixture"}});
  if(path.startsWith("/api/getRecord/")){
   recordReads++;
   if(drift==="build")build="72c8921";
  }
  if(path.startsWith("/api/tenants?")&&++rosterReads>1&&drift==="roster")return json({data:[]});
  return apacReply(method,path,json);
 });
 const page={url:()=>apac,evaluate:(fn,input)=>fn(structuredClone(input))};
 const carrier=createRegisteredNativeReads({origin:apac,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 const inventory=(key,selected_tenant_id="tenant-a")=>carrier.execute(page,{
  operation:"internal.soc.selected_case_inventory",scoped_alert_read:"soc.case.inventory",
  parameters:{id:key.repeat(24),selected_tenant_id}});
 const result=await inventory("d");
 assert.equal(result.status,"OK",JSON.stringify(result));
 const [first,last]=result.data.pages;
 assert.deepEqual([first.offset,first.associated_alerts.length,first.next_offset,last.offset,last.associated_alerts.length,last.next_offset],[0,20,20,20,1,null]);
 assert.equal(first.association_coverage,"partial");
 assert.match(first.relation_revision,/^[a-f0-9]{64}$/);
 assert.equal(first.relation_revision,last.relation_revision);
 assert.equal(recordReads,21);
 assert.equal((await inventory("c")).data.verified_alert_count,0);
 assert.equal((await inventory("b","tenant-b")).status,"OK");
 for(const key of ["b","e","f","1","3"]){
  recordReads=0;
  const rejected=await inventory(key);
  assert.notEqual(rejected.status,"OK",key);
  assert.equal(rejected.data,undefined);
  assert.equal(recordReads,["b","3"].includes(key)?0:2);
 }
 recordReads=0;
 const named=await inventory("2");
 assert.deepEqual([named.data.verified_alert_count,named.data.unread_alert_count,named.data.association_coverage],[1,1,"partial"]);
 assert.equal(named.data.pages[0].unread_alerts[0].reason,"place_names_another_tenant");
 assert.equal(recordReads,1,"the place that names another tenant is not asked for");
 for(drift of ["roster","build"]){
  rosterReads=0;
  assert.notEqual((await inventory("a")).status,"OK");
 }
});
