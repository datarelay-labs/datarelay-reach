import {validCasePage,validCasePageInput} from "../native-api/soc_reads.mjs";
import {aioRoster} from "./tenant_roster.fixture.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {errorContract} from "../mcp/error_contract.mjs";
import {createRegisteredNativeReads,readBuildDigest} from "./registered_native_reads.mjs";
const origin="https://fixture.invalid",pin="a".repeat(64);
function fixture(){
 let phase="VERIFYING",epoch=1,location=origin,identity=pin,reads=0,proofs=0;
 const page={url:()=>location},other={url:()=>origin};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>epoch,isPage:p=>p===page||p===other,
  makeProof:()=>({identityBinding:async(expected,prior)=>{
   proofs++;assert.equal(expected,"fixture");
   return {authenticated:true,current_user_read:true,identity_match:prior===null||prior===identity,...(prior===null?{binding:identity}:{})};
  }}),
  bindIdentity:(raw,account)=>({verify:()=>raw.identityBinding(account,null)}),
  makeDispatcher:bound=>async()=>{
   reads++;const result=await bound.verify();
   return {status:result.identity_match?"OK":"AUTH_REQUIRED"};
  }});
 return {carrier,page,other,ai:()=>phase="AI",human:()=>phase="HUMAN",next:()=>epoch++,foreign:()=>location="https://other.invalid",
  changed:()=>identity="b".repeat(64),reads:()=>reads,proofs:()=>proofs};
}
const input={operation:"ath.query.preview",parameters:{id:"w",start:1,end:2}};
test("only the exact hand-back page and epoch may use the read carrier",async()=>{
 const f=fixture();
 assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 assert.equal(await f.carrier.attach(f.page),true);
 f.ai();
 assert.equal((await f.carrier.execute(f.other,input)).status,"AUTH_REQUIRED");
 assert.equal((await f.carrier.execute(f.page,input)).status,"OK");
 f.next();
 assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 assert.equal(f.reads(),1);
});
test("unknown or write operations cannot reach the read dispatcher",async()=>{
 const f=fixture();assert.equal(await f.carrier.attach(f.page),true);f.ai();
 for(const operation of ["ath.definition.create","ath.run.manual","__proto__","system.version"])
  assert.equal((await f.carrier.execute(f.page,{...input,operation})).status,"UNVERIFIED_OPERATION");
 assert.equal((await f.carrier.execute(f.page,{...input,account:"other"})).status,"INVALID_INPUT");
 assert.equal(f.reads(),0);
});
test("human control, changed native identity and foreign origin refuse reads",async()=>{
 const f=fixture();assert.equal(await f.carrier.attach(f.page),true);f.ai();
 f.changed();assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 f.human();assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 f.ai();f.foreign();assert.equal((await f.carrier.execute(f.page,input)).status,"AUTH_REQUIRED");
 assert.equal(f.reads(),1);
});

test("registered browser passes its own query compiler to the public dispatcher",async()=>{
 const page={url:()=>origin};let phase="VERIFYING";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>({status:"OK",data:{id:args.id,window_start:args.start,
   window_end:args.end,reported_total:0,match_observed:false,completeness:"unverified",minimum_hits:2,threshold_met:false}})}),
 });
 assert.equal(await carrier.attach(page),true);phase="AI";
 assert.equal((await carrier.execute(page,input)).status,"OK");
});

test("SOC investigation binds exact reference and returns only observed non-atomic context",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok",calls=[],caseReads=0;
 const ref={id:"alert-1",index:"aella-ser-fixture"},window={start:1000,end:2000};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:(_page,_origin,opts)=>{
   assert.equal(opts.strictSocInventory,true);
   return {identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})};
  },
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   calls.push(op);
   if(op==="case.list")return {status:"OK",data:{items:[{_id:"case-1",name:"Fixture",status:"New",severity:"High",score:80,created_at:1000}],reported_total:200,completeness:"unverified"}};
   if(op==="case.detail"){
    assert.deepEqual(args,{id:"case-1",alert:ref});caseReads++;
    return {status:"OK",data:{id:"case-1",cust_id:"tenant-a",status:mode==="drift"&&caseReads===2?"Resolved":"New",severity:"High",alert_count:1,related_alert:ref}};
   }
   if(op==="alert.detail")return {status:"OK",data:{...ref,timestamp:1500,score:85}};
   if(op==="event.search"){
    if(mode==="forbidden")return {status:"FORBIDDEN"};
    if(mode==="expired"){phase="HUMAN";return {status:"OK",data:{}};}
    const row={timestamp:1600,score:80,alert:ref};
    return {status:"OK",data:{items:mode==="duplicate"?[row,row]:[row],window_start:1000,window_end:2000,offset:0,limit:5,pagination:"unstable_snapshot",completeness:"unverified"}};
   }
   if(op==="event.count_by_minute")return {status:"OK",data:{items:[{minute_start:0,event_count:2}],window_start:1000,window_end:2000,completeness:"unverified"}};
   throw Error("unreviewed");
  }})
 });
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=(op,p)=>carrier.execute(page,{operation:op,parameters:p});
 const list=await run("case.list",{});
 assert.equal(list.status,"OK");assert.equal(list.data.observed_count,1);assert.equal(list.data.reported_total,undefined);
 const p={case_id:"case-1",alert:ref,...window,limit:5,min_score:70};
 const before=calls.length;
 for(const invalid of [{...p,tenant:"foreign"},{...p,alert:{...ref,index:"aella-ser-*"}},{...p,end:3602000},{...p,limit:51}]){
   assert.equal((await run("internal.soc.investigation",invalid)).status,"INVALID_INPUT");
 }
 assert.equal(calls.length,before);
 const result=await run("internal.soc.investigation",p);
 assert.equal(result.status,"OK");assert.equal(result.data.relationship,"observed");
 assert.equal(result.data.snapshot,"non_atomic");assert.equal(result.data.completeness,"unverified");
 assert.deepEqual(calls.slice(before),["case.detail","alert.detail","event.search","event.count_by_minute","case.detail","alert.detail"]);
 for(const [m,status] of [["duplicate","NOT_OBSERVED"],["forbidden","FORBIDDEN"],["drift","REVISION_CHANGED"],["expired","AUTH_REQUIRED"]]){
   mode=m;caseReads=0;assert.equal((await run("internal.soc.investigation",p)).status,status);
 }
});

test("ATH lifecycle checks exact state and revisions without attributing history",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok",reads=0,historyCalls=0;
 const rev="b".repeat(64),queryRev="c".repeat(64);
 const watcher={id:"w",name:"Fixture",active:false,query_id:"q",interval_minutes:5,minimum_hits:2,definition_revision:rev,definition_kind:"single_query_threshold_actionless"};
 const query={id:"q",name:"Fixture query",definition_revision:queryRev,semantics:"unverified",conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["dns"]}]}]}};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin}),
    inspectAthDefinition:async(op,_a,_p,args)=>{
      if(op==="ath.definition.read"){assert.equal(args.id,"w");reads++;return {status:"OK",data:{...watcher,...(mode==="drift"&&reads===2?{active:true}: {})}};}
      assert.equal(args.id,"q");return {status:"OK",data:query};
    }}),
  bindIdentity:()=>({status:async()=>({authenticated:true}),inspectInventoryCandidate:async(op,args)=>{
    assert.equal(op,"ath.run.history");historyCalls++;
    if(mode==="denied")return {status:"FORBIDDEN"};
    if(mode==="no_manual"&&args.kind==="manual")return {status:"NOT_OBSERVED"};
    return {status:"OK",data:{id:"w",kind:args.kind,start_ts:100,end_ts:200,stages:{input:"success",action:"skipped"}}};
  }})
 });
 assert.equal(await carrier.attach(page),true);phase="AI";
 const params={id:"w",definition_revision:rev,query_revision:queryRev,expected_active:false};
 const run=p=>carrier.execute(page,{operation:"internal.ath.lifecycle",parameters:p});
 assert.equal((await run({...params,expected_active:true})).status,"REVISION_CHANGED");
 assert.equal(historyCalls,0);
 assert.equal((await run({...params,query_revision:"d".repeat(64)})).status,"REVISION_CHANGED");
 assert.equal(historyCalls,0);
 const result=await run(params);
 assert.equal(result.status,"OK");assert.equal(result.data.manual.run.kind,"manual");assert.equal(result.data.scheduled.run.kind,"scheduled");assert.equal(result.data.attribution,"unverified");
 mode="no_manual";const missing=await run(params);
 assert.deepEqual(missing.data.manual,{state:"not_observed"});assert.equal(missing.data.scheduled.state,"observed");
 mode="drift";reads=0;assert.equal((await run(params)).status,"REVISION_CHANGED");
 mode="denied";assert.deepEqual(await run(params),{status:"FORBIDDEN"});
});

test("SOC collection uses bounded native pages and refuses invalid later evidence",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal",calls=[];
 const row=(id,t=1800)=>({timestamp:t,score:80,alert:{id,index:"aella-ser-fixture"}});
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   calls.push([op,args]);
   if(op==="event.count_by_minute")return mode==="timeline_denied"?{status:"FORBIDDEN"}:{status:"OK",data:{items:[{minute_start:0,event_count:1000}],window_start:1000,window_end:2000,completeness:"unverified"}};
   assert.equal(op,"event.search");
   assert.equal(args.limit,50);
   if(args.offset&&mode==="denied")return {status:"FORBIDDEN"};
   if(args.offset&&mode==="bad")return {status:"OK",data:{items:[]}};
   if(args.offset&&mode==="lost"){phase="HUMAN";return {status:"OK",data:{}};}
   const items=mode==="full"||args.offset===0?Array.from({length:50},(_,i)=>row("e"+(args.offset+i))):
    [row("e49"),{timestamp:1700,score:80}];
   if(args.offset&&mode==="conflict")items[0].score=90;
   return {status:"OK",data:{items,window_start:1000,window_end:2000,offset:args.offset,limit:args.limit,pagination:"unstable_snapshot",completeness:"unverified"}};
  }})
 });
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=(p={start:1000,end:2000,min_score:70})=>carrier.execute(page,{operation:"internal.soc.event_collection",parameters:p});
 assert.equal((await run({start:1000,end:2000,tenant:"other"})).status,"INVALID_INPUT");assert.equal(calls.length,0);
 const normal=await run();
 assert.equal(normal.status,"OK");assert.equal(normal.data.collected,51);assert.equal(normal.data.duplicates,1);
 assert.equal(normal.data.unkeyed,1);assert.equal(normal.data.pages,2);assert.equal(normal.data.coverage,"unverified");
 assert.equal(normal.data.timeline.items[0].event_count,1000);
 assert.deepEqual(calls.map(([op,args])=>[op,args.offset]),[["event.search",0],["event.search",50],["event.count_by_minute",undefined]]);
 calls=[];mode="full";const full=await run();
 assert.equal(full.status,"OK");assert.equal(full.data.collected,500);assert.equal(full.data.pages,10);
 assert.equal(full.data.reason,"page_limit");assert.equal(full.data.coverage,"partial");assert.equal(calls.length,11);
 for(const [m,status] of [["denied","FORBIDDEN"],["bad","UPSTREAM_ERROR"],["conflict","REVISION_CHANGED"],["timeline_denied","FORBIDDEN"],["lost","AUTH_REQUIRED"]]){
   mode=m;assert.deepEqual(await run(),{status});
 }
});

test("SOC report partitions exact minute-aligned windows and recomputes bounded observed statistics",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal",calls=[];
 const H=3600000,minute=60000,base={start:0,end_exclusive:H+minute,min_score:70};
 const row=(id,t,type)=>({timestamp:t,score:80,alert:{id,index:"aella-ser-fixture"},...(type===undefined?{}:{event_type:type})});
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
   calls.push([op,a]);
   if(a.start===H&&mode==="denied")return {status:"FORBIDDEN"};
   if(op==="event.count_by_minute")return {status:"OK",data:{items:[{minute_start:a.start,event_count:Number.MAX_SAFE_INTEGER}],window_start:a.start,window_end:a.end,completeness:"unverified"}};
   assert.equal(op,"event.search");assert.equal(a.min_score,70);
   let items=[];
   if(mode==="full")items=Array.from({length:50},(_,i)=>row("e-"+a.start+"-"+(a.offset+i),a.end,"dns"));
   else if(a.start===0)items=[row("shared",a.end,"dns"),...Array.from({length:11},(_,i)=>row("e-"+i,a.start,"type-"+String(i).padStart(2,"0")))];
   else items=[row(mode==="duplicate"?"shared":"next",a.start,"dns"),{timestamp:a.start,score:75}];
   return {status:"OK",data:{items,window_start:a.start,window_end:a.end,offset:a.offset,limit:a.limit,pagination:"unstable_snapshot",completeness:"unverified"}};
  }})
 });
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=p=>carrier.execute(page,{operation:"internal.soc.event_report",parameters:p??base});
 for(const invalid of [{...base,start:1},{...base,end_exclusive:H*4+minute},{...base,end_exclusive:0},{...base,tenant:"foreign"}])
   assert.equal((await run(invalid)).status,"INVALID_INPUT");
 assert.equal(calls.length,0);
 const result=await run();
 assert.equal(result.status,"OK");assert.equal(result.data.coverage,"unverified");
 assert.deepEqual(result.data.windows.map(w=>[w.window_start,w.window_end]),[[0,H-1],[H,H+minute-1]]);
 assert.deepEqual(calls.map(([op,a])=>[op,a.start,a.end]),[["event.search",0,H-1],["event.count_by_minute",0,H-1],["event.search",H,H+minute-1],["event.count_by_minute",H,H+minute-1]]);
 const s=result.data.summary;
 assert.equal(s.rows_retained,14);assert.equal(s.rows_received,14);assert.equal(s.unkeyed,1);assert.equal(s.untyped,1);assert.equal(s.scored,14);
 assert.equal(s.event_types.length,10);assert.deepEqual(s.event_types[0],{event_type:"dns",count:2});assert.equal(s.other_typed,2);
 assert.equal(s.observed_histogram_sum,"18014398509481982");
 mode="full";calls=[];const full=await run({...base,end_exclusive:4*H});
 assert.equal(full.status,"OK");assert.equal(full.data.summary.rows_retained,2000);assert.equal(full.data.summary.pages,40);
 assert.equal(full.data.summary.limited_windows,4);assert.equal(full.data.coverage,"partial");assert.equal(calls.length,44);
 mode="duplicate";assert.deepEqual(await run(),{status:"REVISION_CHANGED"});
 mode="denied";assert.deepEqual(await run(),{status:"FORBIDDEN"});
});

test("private selected query inventory pins per-call tenant and rejects substituted evidence",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok",calls=[];
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   assert.equal(op,"query.saved.list");calls.push(args.selected_tenant_id);
   return {status:"OK",data:{selected_tenant_id:mode==="foreign"?"other":args.selected_tenant_id,
    items:[{id:"q",name:"Shared",scope:"shared"}],completeness:"unverified",execution_authority:mode==="grant"?"granted":"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=id=>carrier.execute(page,{operation:"internal.query.selected_inventory",parameters:{selected_tenant_id:id}});
 assert.equal((await run("tenant-a")).status,"OK");assert.equal((await run("tenant-b")).status,"OK");
 assert.equal((await run("all-tenants")).status,"INVALID_INPUT");assert.deepEqual(calls,["tenant-a","tenant-b"]);
 mode="foreign";assert.equal((await run("tenant-a")).status,"NOT_OBSERVED");
 mode="grant";assert.equal((await run("tenant-a")).status,"UPSTREAM_ERROR");
});

test("selected case evidence rejects substituted tenant and completeness claims",async()=>{
 let calls=0;
 const page={url:()=>origin};let phase="VERIFYING",mode="ok";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   calls++;
   assert.equal(op,"case.list");
   const tenant=args.selected_tenant_id;
   return {status:"OK",data:{selected_tenant_id:tenant,items:[{_id:"case",...(mode==="unnumbered"?{}:{case_number:mode==="numberless"?null:1095}),name:"Case",status:"New",severity:"Low",
    score:10,created_at:1000,cust_id:mode==="foreign"?"other":tenant,organization_evidence:"not_returned"}],
    observed_count:1,total:2,offset:1,has_more:false,window:{from_created_at:0,to_created_at:2000,defaulted:false},
    coverage:"tenant_filtered_window",completeness:mode==="complete"?"complete":"unverified",pagination:"unstable_snapshot",snapshot:"non_atomic",execution_authority:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 for(const bounds of [{},{from_created_at:0},{to_created_at:2000}]){
  const parameters={selected_tenant_id:"tenant-a",offset:1,...bounds};
  assert.equal(validCasePageInput(parameters),false);
  assert.equal((await carrier.execute(page,{operation:"internal.soc.selected_cases",parameters})).status,"INVALID_INPUT");
 }
 assert.equal(calls,0);
 const data={items:[{created_at:0}],offset:0,total:1,has_more:false,coverage:"tenant_filtered_window",
  completeness:"unverified",pagination:"unstable_snapshot",snapshot:"non_atomic",window:{from_created_at:0,to_created_at:86400000,defaulted:true}};
 assert.equal(validCasePage({offset:0},data),true);
 for(const [times,ok] of [[[86400000,86400000,0],true],[[0,1],false],[[-1],false],[[86400001],false]]){
  assert.equal(validCasePage({offset:0},{...data,total:times.length,items:times.map(created_at=>({created_at}))}),ok);
 }
 assert.equal(validCasePage({offset:1},{...data,offset:1,total:2}),false);
 const run=(extra={})=>carrier.execute(page,{operation:"internal.soc.selected_cases",parameters:{selected_tenant_id:"tenant-a",
  from_created_at:0,to_created_at:2000,offset:1,...extra}});
 assert.equal((await run()).status,"OK");
 for(const params of [{offset:100001},{from_created_at:2001},{to_created_at:31*86400000+1}])
  assert.equal((await run(params)).status,"INVALID_INPUT");
 // The number the product shows for a Case is part of the row. A Case without one says so.
 assert.equal((await run()).data.items[0].case_number,1095);
 mode="numberless";assert.equal((await run()).data.items[0].case_number,null);
 mode="unnumbered";assert.equal((await run()).status,"UPSTREAM_ERROR");
 mode="foreign";assert.deepEqual(await run(),{status:"UPSTREAM_ERROR"});
 mode="complete";assert.equal((await run()).status,"UPSTREAM_ERROR");
});

test("selected watcher inventory separates storage handle and logical name without granting execution",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok",calls=[];
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   calls.push(op);
   return {status:"OK",data:{selected_tenant_id:args.selected_tenant_id,items:[{id:"aaaaaaaaaaaaaaaaaaaaaaaa",
    logical_id:mode==="unsafe"?"../outside":"Shared ATH definition",name:"Shared ATH",active:false,scope:"shared",
    organization_evidence:"not_returned"}],coverage:"explicit_assignment_projection",completeness:"unverified",
    execution_authority:mode==="grant"?"granted":"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=(op,parameters)=>carrier.execute(page,{operation:op,parameters});
 const p={selected_tenant_id:"tenant-a"};
 assert.equal((await run("internal.ath.selected_inventory",p)).status,"OK");
 assert.equal((await run("internal.ath.selected_detail",{...p,id:"aaaaaaaaaaaaaaaaaaaaaaaa"})).status,"OK");
 assert.equal((await run("internal.ath.selected_detail",{...p,id:"Shared ATH definition"})).status,"INVALID_INPUT");
 assert.deepEqual(calls,["alert.watcher.list","alert.watcher.detail"]);
 mode="unsafe";assert.equal((await run("internal.ath.selected_inventory",p)).status,"UPSTREAM_ERROR");
 mode="grant";assert.equal((await run("internal.ath.selected_inventory",p)).status,"UPSTREAM_ERROR");
});

test("selected event and alert readers reject substituted row scope and invented authority",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok",calls=[];
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   calls.push(op);
   const tenant=args.selected_tenant_id,rowTenant=mode==="foreign"?"other":tenant,authority=mode==="grant"?"granted":"unverified";
   if(op==="alert.detail")return {status:"OK",data:{id:args.id,index:args.index,timestamp:1500,tenantid:rowTenant,
    selected_tenant_id:tenant,execution_authority:authority}};
   assert.equal(op,"event.search");
   return {status:"OK",data:{items:[{timestamp:1500,tenantid:rowTenant,score:80}],window_start:args.start,window_end:args.end,
    offset:args.offset,limit:args.limit,pagination:"unstable_snapshot",completeness:"unverified",selected_tenant_id:tenant,execution_authority:authority}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const events=()=>carrier.execute(page,{operation:"internal.soc.selected_events",parameters:{selected_tenant_id:"tenant-a",start:1000,end:2000,limit:5,offset:0,min_score:70}});
 const alert=()=>carrier.execute(page,{operation:"internal.soc.selected_alert",parameters:{selected_tenant_id:"tenant-a",id:"event-1",index:"aella-ser-fixture"}});
 assert.equal((await events()).status,"OK");assert.equal((await alert()).status,"OK");
 mode="foreign";assert.equal((await events()).status,"NOT_OBSERVED");assert.equal((await alert()).status,"NOT_OBSERVED");
 mode="grant";assert.equal((await events()).status,"UPSTREAM_ERROR");assert.equal((await alert()).status,"UPSTREAM_ERROR");
 assert.deepEqual(calls,["event.search","alert.detail","event.search","alert.detail","event.search","alert.detail"]);
});

test("selected report derives minute counts from retained scoped rows and refuses late page failure",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok";const calls=[];
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
   assert.equal(op,"event.search");calls.push([a.selected_tenant_id,a.start,a.offset]);
   if(mode==="foreign"&&a.offset===50)return {status:"FORBIDDEN"};
   const row=i=>({timestamp:a.start+1000,tenantid:a.selected_tenant_id,alert:{id:"e"+a.start+"-"+i,index:"aella-ser-fixture"},event_type:"sample",score:80});
   return {status:"OK",data:{items:a.offset===0?Array.from({length:50},(_,i)=>row(i)):[row(49),row(50)],
     selected_tenant_id:a.selected_tenant_id,execution_authority:"unverified",window_start:a.start,window_end:a.end,
     offset:a.offset,limit:a.limit,pagination:"unstable_snapshot",completeness:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=()=>carrier.execute(page,{operation:"internal.soc.selected_report",parameters:{selected_tenant_id:"tenant-a",start:0,end_exclusive:7200000,min_score:70}});
 const r=await run();assert.equal(r.status,"OK",JSON.stringify(r));
 assert.equal(r.data.timeline_basis,"retained_rows");assert.equal(r.data.summary.rows_retained,102);
 assert.equal(r.data.summary.duplicates,2);assert.equal(r.data.summary.observed_histogram_sum,"102");
 assert.deepEqual(calls,[["tenant-a",0,0],["tenant-a",0,50],["tenant-a",3600000,0],["tenant-a",3600000,50]]);
 mode="foreign";assert.deepEqual(await run(),{status:"FORBIDDEN"});
});

test("selected report splits a saturated five-minute window without widening scope or double counting",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal";const calls=[];
 const start=0,end=300000,mid=150000,tenant="tenant-a";
 const row=(i,timestamp)=>({timestamp,tenantid:tenant,alert:{id:"split-"+i,index:"aella-ser-fixture"},event_type:"sample",score:80});
 const ordinary=[...Array.from({length:400},(_,i)=>row(i,200000)),...Array.from({length:308},(_,i)=>row(400+i,100000))];
 const dense=Array.from({length:708},(_,i)=>row(i,200000));
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
   assert.equal(op,"event.search");assert.equal(a.selected_tenant_id,tenant);
   assert.ok(a.start>=start&&a.end<end&&a.offset+a.limit<=500);
   calls.push([a.start,a.end,a.offset]);
   const child=a.start!==start||a.end!==end-1;
   if(mode==="denied"&&child&&a.start===mid)return {status:"FORBIDDEN"};
   let items=(mode==="dense"?dense:ordinary).filter(r=>r.timestamp>=a.start&&r.timestamp<=a.end).slice(a.offset,a.offset+a.limit);
   if(mode==="changed"&&child)items=items.map(r=>r.alert.id==="split-0"?{...r,score:81}:r);
   if(mode==="missing"&&child)items=items.filter(r=>r.alert.id!=="split-0");
   return {status:"OK",data:{items,selected_tenant_id:tenant,execution_authority:"unverified",
     window_start:a.start,window_end:a.end,offset:a.offset,limit:a.limit,pagination:"unstable_snapshot",completeness:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=()=>carrier.execute(page,{operation:"internal.soc.selected_report",parameters:{selected_tenant_id:tenant,start,end_exclusive:end}});
 const r=await run();assert.equal(r.status,"OK",JSON.stringify(r));
 assert.equal(r.data.summary.rows_retained,708);assert.equal(r.data.summary.rows_received,708);
 assert.equal(r.data.summary.observed_histogram_sum,"708");assert.equal(r.data.summary.duplicates,0);
 assert.equal(r.data.coverage,"unverified");assert.equal(r.data.completeness,"unverified");
 assert.deepEqual(r.data.windows.map(w=>[w.window_start,w.window_end,w.collected]),[[0,149999,308],[150000,299999,400]]);
 assert.equal(calls.length,26);assert.equal(r.data.summary.pages,16);
 for(const [m,status] of [["changed","REVISION_CHANGED"],["missing","REVISION_CHANGED"],["denied","FORBIDDEN"]]){
  mode=m;calls.length=0;assert.deepEqual(await run(),{status},m);
 }
 mode="dense";calls.length=0;
 const limited=await run();assert.equal(limited.status,"OK");assert.equal(limited.data.coverage,"partial");
 assert.equal(limited.data.summary.rows_retained,500);assert.equal(limited.data.windows.length,4);
 assert.equal(limited.data.summary.limited_windows,1);assert.ok(calls.length<=70);
});

test("selected lifecycle reports revision-pinned change without granting execution",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok",calls=[];
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin}),
   inspectAthDefinition:async(op,account,binding,a)=>{
    calls.push(op);
    assert.equal(account,"fixture");assert.equal(binding,pin);
    return {status:"OK",data:{selected_tenant_id:a.selected_tenant_id,definition:{
     id:a.id,logical_id:"Shared ATH definition",name:"Shared ATH",active:false,scope:"shared",organization_evidence:"not_returned",
     definition_revision:pin,query_ids:["q-shared"],...(mode.startsWith("webhook")?{definition_kind:"unrecognized",configuration_evidence:{layout:"shared_webhook_actions",action_count:1,webhook_action_count:mode==="webhook-bad"?2:1,universal_webhook_action_count:0,semantics:"unverified"}}:{definition_kind:"single_query_threshold_actionless",interval_minutes:5,minimum_hits:2})},
     queries:[{id:mode==="foreign"?"q-other":"q-shared",name:"Shared",scope:"shared",definition_revision:pin,state:"observed"}],
     history:{state:"observed",scope:mode==="history-scope"?"selected":"shared",runs:[{kind:"scheduled",run_id_sha256:pin,
       config_token_sha256:pin,start_ts:1,end_ts:2,scope_evidence:"history_row_only",stages:{check:"failure"},
       outcome_evidence:{hits:0,emitted_events:mode==="contradictory-outcome"?1:0,duration_ms:1,terminal_skip:"check_failed"}}],
       attribution:mode==="history-grant"?"verified":"unverified",completeness:"unverified"},
     desired_active:a.desired_active,change_required:mode==="wrong-change"?false:a.desired_active,wire_contract:mode==="grant"?"qualified":"unverified",
     execution_authority:"unverified",snapshot:"non_atomic",completeness:"unverified"}};
   }}),
  bindIdentity:()=>({status:async()=>({authenticated:true})})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=(overrides={})=>carrier.execute(page,{operation:"internal.ath.selected_lifecycle",parameters:{
   selected_tenant_id:"tenant-a",id:"aaaaaaaaaaaaaaaaaaaaaaaa",desired_active:true,expected_revision:pin,...overrides}});
 const r=await run();assert.equal(r.status,"OK",JSON.stringify(r));assert.equal(r.data.change_required,true);
 assert.equal((await run({desired_active:false})).data.change_required,false);
 assert.equal((await run({selected_tenant_id:"all-tenants"})).status,"INVALID_INPUT");
 assert.equal((await run({id:"Shared ATH definition"})).status,"INVALID_INPUT");
 assert.equal(calls.length,2);
 mode="webhook-good";assert.equal((await run()).status,"OK");
 for(const m of ["foreign","wrong-change","grant","history-scope","history-grant","contradictory-outcome","webhook-bad"]){mode=m;assert.notEqual((await run()).status,"OK");}
});

test("selected investigation binds the relation, retained rows and before/after scope",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal",calls=[],caseReads=0,alertReads=0;
 const tenant="tenant-a",ref={id:"alert-1",index:"aella-ser-fixture"};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
   calls.push(op);assert.equal(a.selected_tenant_id,tenant);
   const scope={selected_tenant_id:tenant,execution_authority:"unverified"};
   if(op==="case.detail"){
     caseReads++;assert.deepEqual(a.alert,ref);
     return {status:"OK",data:{...scope,id:a.id,cust_id:tenant,status:mode==="case-drift"&&caseReads>1?"In Progress":"New",
       severity:"Low",alert_count:1,organization_evidence:"not_returned",
       related_alert:mode==="wrong-relation"?{...ref,id:"wrong"}:ref}};
   }
   if(op==="alert.detail"){
     alertReads++;const score=mode==="alert-drift"&&alertReads>1?81:80;
     const source={timestamp:1500,tenantid:mode==="source-foreign"?"tenant-b":tenant,score,
       event_name:mode==="source-drift"&&alertReads>1?"changed":"fixture"};
     return {status:"OK",data:{...scope,...ref,timestamp:1500,tenantid:tenant,score,
       ...((a.include_source===true&&mode!=="source-missing")||mode==="source-unsolicited"?{source,source_fidelity:"native_json"}:{})}};
   }
   assert.equal(op,"event.search");
   if(mode==="late-denial"&&a.offset>0)return {status:"FORBIDDEN"};
   const items=a.offset?[]:Array.from({length:50},(_,i)=>({timestamp:1500,tenantid:mode==="foreign"?"tenant-b":tenant,score:80,
      alert:{id:"event-"+i,index:ref.index}}));
   return {status:"OK",data:{...scope,items,window_start:a.start,window_end:a.end,offset:a.offset,limit:a.limit,
      pagination:"unstable_snapshot",completeness:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=async(m,override={})=>{mode=m;calls=[];caseReads=0;alertReads=0;return carrier.execute(page,{
   operation:"internal.soc.selected_investigation",parameters:{selected_tenant_id:tenant,case_id:"case-1",
     alert:ref,start:1000,end:2000,min_score:70,...override}});};
 const good=await run("normal");
 assert.equal(good.status,"OK");assert.equal(good.data.collection.collected,50);
 assert.deepEqual(good.data.collection.timeline.items,[{minute_start:0,event_count:50}]);
 assert.deepEqual(calls,["case.detail","alert.detail","event.search","event.search","case.detail","alert.detail"]);
 const source=await run("normal",{include_source:true});
 assert.equal(source.status,"OK");assert.equal(source.data.alert.source.event_name,"fixture");
 assert.equal(source.data.alert.source_fidelity,"native_json");
 for(const [m,status] of [["source-missing","NOT_OBSERVED"],["source-foreign","NOT_OBSERVED"],["source-drift","REVISION_CHANGED"]]){
   assert.deepEqual(await run(m,{include_source:true}),{status},m);
 }
 assert.deepEqual(await run("source-unsolicited"),{status:"NOT_OBSERVED"});
 assert.deepEqual(await run("normal",{include_source:false}),{status:"INVALID_INPUT"});
 for(const [m,status] of [["wrong-relation","NOT_OBSERVED"],["foreign","UPSTREAM_ERROR"],
     ["late-denial","FORBIDDEN"],["case-drift","REVISION_CHANGED"],["alert-drift","REVISION_CHANGED"]]){
   assert.deepEqual(await run(m),{status},m);
 }
 assert.deepEqual(await run("normal",{selected_tenant_id:"all-tenants"}),{status:"INVALID_INPUT"});
 assert.equal(calls.length,0);
});

test("selected query review retains full condition evidence and classifies declared references without executing",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal",queryReads=0,inventoryReads=0,watcherReads=0;
 const tenant="tenant-a",id="q-shared",wid="a".repeat(24);
 const row={id:wid,logical_id:"Shared ATH",name:"Shared ATH",scope:"shared",active:false,organization_evidence:"not_returned"};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin}),
    inspectAthDefinition:async(op,account,binding,a)=>{
     assert.equal(a.selected_tenant_id,tenant);assert.equal(account,"fixture");assert.equal(binding,pin);
     if(op==="internal.query.selected_definition"){
       queryReads++;
       return {status:"OK",data:{selected_tenant_id:tenant,id,name:"Shared query",scope:"shared",execution_shape:"extended_definition",
         conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[{field:"event_name",type:"string",op:"==",
           value:["fixture"],caseSensitive:mode==="condition-drift"&&queryReads>1?true:false}]}]},
         definition_revision:pin,build_revision:pin,semantics:"unverified",execution_authority:"unverified"}};
     }
     assert.equal(op,"internal.ath.selected_references");assert.equal(a.id,wid);watcherReads++;
     if(mode==="denied")return {status:"FORBIDDEN"};
     if(mode==="unresolved")return {status:"NOT_OBSERVED"};
     return {status:"OK",data:{selected_tenant_id:tenant,definition:{...row,definition_revision:pin,
       definition_kind:"unrecognized",query_ids:[mode==="reference-drift"&&watcherReads>1?"other":id]},
       snapshot:"non_atomic",completeness:"unverified",execution_authority:"unverified"}};
    },
    inspectPinnedPreview:async()=>assert.fail("must not execute Root preview")}),
  bindIdentity:()=>({status:async()=>({authenticated:true}),inspectInventoryCandidate:async(op,a)=>{
    assert.equal(op,"alert.watcher.list");assert.equal(a.selected_tenant_id,tenant);inventoryReads++;
    return {status:"OK",data:{selected_tenant_id:tenant,items:mode==="inventory-drift"&&inventoryReads>1?[]:[row],
      coverage:"explicit_assignment_projection",completeness:"unverified",execution_authority:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=async(m,overrides={})=>{mode=m;queryReads=0;inventoryReads=0;watcherReads=0;
   return carrier.execute(page,{operation:"internal.query.selected_review",parameters:{selected_tenant_id:tenant,id,...overrides}});};
 const good=await run("normal");assert.equal(good.status,"OK",JSON.stringify(good));
 assert.equal(good.data.query.conditions.conditions[0].conditions[0].caseSensitive,false);
 assert.equal(good.data.references.length,1);assert.equal(good.data.references[0].id,wid);
 assert.deepEqual(good.data.preview,{state:"not_executed",reason:"shared_definition"});
 assert.deepEqual([queryReads,inventoryReads,watcherReads],[2,2,2]);
 const unresolved=await run("unresolved");assert.equal(unresolved.status,"OK");
 assert.deepEqual(unresolved.data.unresolved,[{...row,reason:"not_observed"}]);
 for(const m of ["condition-drift","reference-drift","inventory-drift"])assert.deepEqual(await run(m),{status:"REVISION_CHANGED"},m);
 assert.deepEqual(await run("denied"),{status:"FORBIDDEN"});
 assert.deepEqual(await run("normal",{selected_tenant_id:"all-tenants"}),{status:"INVALID_INPUT"});
 assert.deepEqual([queryReads,inventoryReads,watcherReads],[0,0,0]);
});

test("selected case alert inventory uses the private descriptor and exact bound projection",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal",calls=0;
 const tenant="tenant-a",alert={id:"alert-1",index:"aella-ser-fixture",timestamp:1000,tenantid:tenant,selected_tenant_id:tenant,execution_authority:"unverified"};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
   calls++;assert.equal(op,"case.detail");assert.deepEqual(a,{selected_tenant_id:tenant,id:"case-1",include_alerts:true});
   if(mode==="drift")return {status:"REVISION_CHANGED"};
   return {status:"OK",data:{id:"case-1",cust_id:tenant,status:"New",severity:"High",alert_count:1,
     selected_tenant_id:tenant,organization_evidence:"matched",execution_authority:"unverified",
     associated_alerts:[{...alert,tenantid:mode==="foreign"?"other":tenant}],observed_association_count:1,
     association_coverage:mode==="coverage"?"partial":"count_matched",offset:0,relation_revision:pin,next_offset:null,snapshot:"non_atomic",completeness:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=()=>carrier.execute(page,{operation:"internal.soc.selected_case_alerts",parameters:{selected_tenant_id:tenant,id:"case-1"}});
 const good=await run();assert.equal(good.status,"OK",JSON.stringify(good));assert.deepEqual(good.data.associated_alerts,[alert]);
 for(const m of ["foreign","coverage"]){mode=m;assert.notEqual((await run()).status,"OK");}
 mode="drift";assert.deepEqual(await run(),{status:"REVISION_CHANGED"});
 assert.equal(calls,4);
});
test("case inventory composes pinned pages and refuses cross-page gaps, drift and duplicates",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="normal",calls=[];
 const tenant="tenant-a",caseId="case-1",input={selected_tenant_id:tenant,id:caseId};
 const row=n=>({id:"alert-"+String(n).padStart(3,"0"),index:"aella-ser-fixture",timestamp:1000,tenantid:tenant,selected_tenant_id:tenant,execution_authority:"unverified"});
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
    assert.equal(op,"case.detail");assert.equal(a.include_alerts,true);assert.equal(a.selected_tenant_id,tenant);assert.equal(a.id,caseId);
    const offset=a.offset??0;calls.push(offset);
    if(offset)assert.equal(a.expected_revision,pin);
    if(offset&&mode==="denied")return {status:"FORBIDDEN"};
    const observed=mode==="empty"?0:21,reported=mode==="partial"?22:observed;
    const rows=Array.from({length:Math.min(20,observed-offset)},(_,i)=>row(offset+i));
    if(offset&&mode==="duplicate")rows[0]=row(19);
    return {status:"OK",data:{...input,cust_id:tenant,status:offset&&mode==="case-drift"?"Resolved":"New",severity:"High",
      alert_count:reported,organization_evidence:"matched",execution_authority:"unverified",
      associated_alerts:rows,observed_association_count:observed,association_coverage:rows.length===reported?"count_matched":"partial",
      offset,relation_revision:offset&&mode==="revision-drift"?"f".repeat(64):pin,
      next_offset:offset+rows.length<observed?offset+rows.length:null,snapshot:"non_atomic",completeness:"unverified"}};
   }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=async(m)=>{mode=m;calls=[];return carrier.execute(page,{operation:"internal.soc.selected_case_inventory",parameters:input});};
 const good=await run("normal");assert.equal(good.status,"OK",JSON.stringify(good));
 assert.deepEqual(calls,[0,20]);assert.equal(good.data.verified_alert_count,21);
 assert.equal(good.data.association_coverage,"count_matched");assert.equal(good.data.completeness,"unverified");
 assert.equal(good.data.pages.length,2);
 const partial=await run("partial");assert.equal(partial.status,"OK",JSON.stringify(partial));
 assert.equal(partial.data.association_coverage,"partial");assert.equal(partial.data.reported_alert_count,22);
 assert.equal(partial.data.verified_alert_count,21);
 const empty=await run("empty");assert.equal(empty.status,"OK");assert.equal(empty.data.verified_alert_count,0);
 for(const m of ["duplicate","case-drift","revision-drift"]){const r=await run(m);assert.notEqual(r.status,"OK",m);assert.equal(r.data,undefined);}
 assert.deepEqual(await run("denied"),{status:"FORBIDDEN"});
 assert.deepEqual(await carrier.execute(page,{operation:"internal.soc.selected_case_inventory",parameters:{...input,selected_tenant_id:"all-tenants"}}),{status:"INVALID_INPUT"});
});


test("a deployed worker runs what the tools lead to and nothing that is put off",async()=>{
 const page={url:()=>origin,evaluate:async()=>assert.fail("reached the page")};
 let phase="VERIFYING";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,dormant:false,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({status:async()=>({authenticated:true}),inspectInventoryCandidate:async()=>assert.fail("read")})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 for(const operation of ["internal.config.traffic.plan","internal.config.sensor_assignment.plan","internal.config.receiver.inspect","internal.config.watchlist.plan",
  "internal.query.create.plan","internal.query.rename.plan","internal.ath.schedule.plan","internal.ath.manual.plan","internal.query.selected_review","nothing"])
  assert.deepEqual(await carrier.execute(page,{operation,parameters:{}}),{status:"UNVERIFIED_OPERATION"},operation);
 for(const operation of ["ath.definition.schedule","ath.run.manual","query.saved.rename","query.saved.create","detection.profile.create","traffic.group.update"])
  assert.deepEqual(await carrier.executeEffect(page,{operation,parameters:{},plan:{}}),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"INVALID_INPUT"}},operation);
});

test("SOC comment plan binds inventory and rejects an unbound effect",async t=>{
 // Every plan here is made long after the inventory before it, so each reads one of its own.
 let hour=0;
 t.mock.timers.enable({apis:["Date"],now:1_800_000_000_000});
 const tenant="tenant-a",id="case-1",artifact="b".repeat(64);
 const comment="DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: "+artifact+"\nSummary";
 const p={id,comment,selected_tenant_id:tenant,relation_revision:pin,analysis_sha256:artifact,inventory_sha256:"c".repeat(64)};
 let phase="VERIFYING",mode="ok",reads=0,plans=0,drifted=false;
 const page={url:()=>origin,evaluate:async(fn,args)=>{
   if(fn===readBuildDigest)return pin; // Which build it is, for the Core.
   if(mode==="restricted")throw Error("page.evaluate: Error: OPERATION_UNAVAILABLE_ON_BUILD\n    at browserRead");
   plans++;assert.equal(args.op.id,"case.comment.create");
   // As the page itself answers for a relation that is not the Case's own.
   if(args.nativeCaseCommentPlan.relation_revision!==pin)return {status:"REVISION_CHANGED"};
   if(mode==="drift")drifted=true; // The Case changes while its plan is being made.
   assert.deepEqual(args.nativeCaseCommentPlan,{tenant_id:tenant,analysis_sha256:artifact,relation_revision:pin});
   assert.deepEqual(args.parameters,{id,comment});assert.equal(args.nativeEffect,undefined);
   return {status:"NATIVE_PLAN",data:{body:{comment},case_revision:pin,comments_revision:pin,
     tenant_id:mode==="foreign"?"tenant-b":tenant,organization_id:"org-a",build_revision:pin}};
 }};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:x=>x===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({status:async()=>({authenticated:true}),inspectInventoryCandidate:async(op,args)=>{
   reads++;assert.equal(op,"case.detail");assert.equal(args.include_alerts,true);
   const alert={id:"alert-1",index:"aella-ser-fixture",timestamp:drifted?1001:1000,tenantid:tenant,selected_tenant_id:tenant,execution_authority:"unverified"};
   return {status:"OK",data:{id,cust_id:tenant,status:"New",severity:"High",alert_count:1,selected_tenant_id:tenant,
     organization_evidence:"matched",execution_authority:"unverified",associated_alerts:[alert],observed_association_count:1,
     association_coverage:"count_matched",offset:0,relation_revision:pin,next_offset:null,snapshot:"non_atomic",completeness:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const inventory=await carrier.execute(page,{operation:"internal.soc.selected_case_inventory",parameters:{id,selected_tenant_id:tenant}});
 assert.equal(inventory.status,"OK");
 const sorted=v=>Array.isArray(v)?v.map(sorted):v&&typeof v==="object"?
   Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted(v[k])])):v;
 p.inventory_sha256=createHash("sha256").update(JSON.stringify(sorted(inventory))).digest("hex");
 reads=0;
 const run=(parameters=p)=>{
  t.mock.timers.setTime(1_800_000_000_000+3_600_000*++hour);
  return carrier.execute(page,{operation:"internal.soc.case_comment.plan",parameters});
 };
 const good=await run();assert.equal(good.status,"NATIVE_PLAN",JSON.stringify(good));
 assert.equal(good.data.analysis_sha256,artifact);assert.equal(good.data.identity_binding,pin);
 assert.equal(good.data.inventory_sha256,p.inventory_sha256);assert.equal(reads,1);assert.equal(plans,1);
 assert.equal((await carrier.executeEffect(page,{operation:"case.comment.create",parameters:p,plan:{...good.data,comments_revision:"f".repeat(64)}})).data.evaluator_status,"CONFLICT");
 assert.equal((await carrier.execute(page,{operation:"case.comment.create",parameters:p})).status,"UNVERIFIED_OPERATION");
 mode="restricted";
 page.route=async()=>{};page.unroute=async()=>{};
 const effect={operation:"case.comment.create",parameters:p,plan:good.data};
 assert.deepEqual(await carrier.executeEffect(page,effect),{status:"OPERATION_UNAVAILABLE_ON_BUILD"});
 assert.deepEqual(await carrier.executeEffect(page,effect),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"CONFLICT"}},"proof that nothing was sent");
 assert.deepEqual(await run(),{status:"OPERATION_UNAVAILABLE_ON_BUILD"});
 for(const [m,status] of [["drift","REVISION_CHANGED"],["foreign","UPSTREAM_ERROR"]]){
   mode=m;reads=0;assert.equal((await run()).status,status,m);
   drifted=false;
 }
 mode="ok";assert.equal((await run()).status,"NATIVE_PLAN");
 assert.equal((await run({...p,relation_revision:"d".repeat(64)})).status,"REVISION_CHANGED");
 assert.equal((await run({...p,inventory_sha256:"d".repeat(64)})).status,"REVISION_CHANGED");
 assert.equal((await run({...p,analysis_sha256:"d".repeat(64)})).status,"INVALID_INPUT");
 phase="HUMAN";assert.equal((await run()).status,"AUTH_REQUIRED");
});

test("selected alert source admission requires exact optional scope and fidelity",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,args)=>{
   assert.equal(op,"alert.detail");
   const data={id:args.id,index:args.index,timestamp:1500,tenantid:args.selected_tenant_id,selected_tenant_id:args.selected_tenant_id,execution_authority:"unverified"};
   if(args.include_source||mode==="unexpected"){
    data.source={tenantid:mode==="foreign"?"other":args.selected_tenant_id,timestamp:1500,nested:{x:[1,2]}};
    data.source_fidelity="native_json";
   }
   if(mode==="missing")delete data.source;
   return {status:"OK",data};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=(full=true,id="a",index="aella-ser-fixture")=>carrier.execute(page,{operation:"internal.soc.selected_alert",parameters:{selected_tenant_id:"tenant-a",id,index,...(full?{include_source:true}:{})}});
 assert.equal((await run()).status,"OK");
 const composite="12345678-1234-4123-8123-123456789abc1797468000000-"+btoa("aella-ser-fixture");
 assert.equal((await run(true,composite)).status,"OK");
 assert.equal((await run(true,composite,"aella-ser-other")).status,"INVALID_INPUT");
 assert.equal((await run(true,"a=b")).status,"INVALID_INPUT");
 mode="foreign";assert.equal((await run()).status,"NOT_OBSERVED");
 mode="missing";assert.equal((await run()).status,"NOT_OBSERVED");
 mode="unexpected";assert.equal((await run(false)).status,"NOT_OBSERVED");
});

test("case source page requires pinned relationship and exact nested source per alert",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",mode="ok";
 const tenant="tenant-a",id="case-1";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectInventoryCandidate:async(op,a)=>{
   assert.equal(op,"case.detail");assert.equal(a.include_source,true);assert.equal(a.expected_revision,pin);
   const rows=Array.from({length:mode==="extra"?5:4},(_,i)=>({id:"a"+i,index:"aella-ser-fixture",timestamp:1000,
    tenantid:tenant,selected_tenant_id:tenant,execution_authority:"unverified",source_fidelity:"native_json",
    source:{tenantid:mode==="foreign"?"other":tenant,timestamp:1000,event_type:"fixture"}}));
   return {status:"OK",data:{id,cust_id:tenant,status:"New",severity:"High",alert_count:6,
    selected_tenant_id:tenant,organization_evidence:"matched",execution_authority:"unverified",associated_alerts:rows,
    observed_association_count:6,association_coverage:"partial",offset:0,relation_revision:pin,next_offset:rows.length,
    snapshot:"non_atomic",completeness:"unverified"}};
  }})});
 assert.equal(await carrier.attach(page),true);phase="AI";
 const run=(a={})=>carrier.execute(page,{operation:"internal.soc.selected_case_alerts",parameters:{selected_tenant_id:tenant,id,include_source:true,offset:0,expected_revision:pin,...a}});
 assert.equal((await run()).status,"OK");
 mode="foreign";assert.notEqual((await run()).status,"OK");
 mode="extra";assert.notEqual((await run()).status,"OK");
 assert.equal((await run({expected_revision:"invalid"})).status,"INVALID_INPUT");
});

test("private work tenant proof uses explicit roster only and rejects invalid selectors",async()=>{
 const page={url:()=>origin};let phase="VERIFYING",calls=[];
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page,
  makeProof:()=>({identityBinding:async()=>({authenticated:true,current_user_read:true,identity_match:true,binding:pin})}),
  bindIdentity:()=>({inspectTenantCandidate:async(p)=>{calls.push(p);return {status:"OK",data:{selected_tenant_id:p.selected_tenant_id,role:"root",source:"native_roster",authorization:"unverified"}}}})
 });
 const run=parameters=>carrier.execute(page,{operation:"internal.work.tenant.verify",parameters});
 assert.equal(await carrier.attach(page),true);phase="AI";
 for(const parameters of [{},...["","all","root_tenant"].map(selected_tenant_id=>({selected_tenant_id})),{selected_tenant_id:"root"},{selected_tenant_id:"all-tenants"},{selected_tenant_id:"tenant-a",extra:true}])
   assert.equal((await run(parameters)).status,"INVALID_INPUT");
 assert.equal(calls.length,0);
 assert.deepEqual((await run({selected_tenant_id:"tenant-a"})).data,{selected_tenant_id:"tenant-a",role:"root",source:"native_roster",authorization:"unverified"});
 phase="HUMAN";assert.equal((await run({selected_tenant_id:"tenant-a"})).status,"AUTH_REQUIRED");
 assert.equal(calls.length,1);
});

for(const [label,origin,build] of [["AIO","https://aio.isoc.ooo","1d34e22e"],
 ["APAC","https://poc-apac.stellarcyber.cloud","72c8920"]])
test(label+" work.tenant.verify reads the bound native roster",async()=>{
 let phase="VERIFYING";
 const page={url:()=>origin,evaluate:(fn,args)=>fn(args)};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return Response.json({data:build});
  if(url==="/auth/is_authenticated")return Response.json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return Response.json({data:{name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"}});
  assert.equal(url,"/api/tenants?fields=cust_name,cust_id");
  return Response.json(aioRoster);
 };
 try{
  assert.equal(await carrier.attach(page),true);
  phase="AI";
  const run=selected_tenant_id=>carrier.execute(page,{operation:"internal.work.tenant.verify",parameters:{selected_tenant_id}});
  const selected_tenant_id=aioRoster.data[4].cust_id;
  assert.deepEqual(await run(selected_tenant_id),{status:"OK",data:{selected_tenant_id,role:"root",source:"native_roster",authorization:"unverified"}});
  assert.equal((await run("missing")).status,"NOT_OBSERVED");
  const admission=await carrier.execute(page,{operation:"internal.soc.admission.verify",parameters:{selected_tenant_id}});
  // PoC APAC admits an analysis since it admits the Case comment that carries one.
  assert.equal(admission.status,"OK");
  assert.equal((await run(selected_tenant_id)).status,"OK");
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});

test("unsupported build stays local to a live hand-back and never discloses proof data",async t=>{
 const build="synthetic-unsupported",digest=createHash("sha256").update(build).digest("hex");
 const previous=globalThis.location;
 globalThis.location={origin};
 t.after(()=>{globalThis.location=previous;});
 t.mock.method(globalThis,"fetch",async path=>Response.json({
  "/auth/build_hash":{data:supported?"1d34e22e":build,private:"upstream-marker"},
  "/auth/is_authenticated":{isAuthenticated:true},
  "/auth/getcurrentuser":{data:{name:"fixture",user_id:"fixture-id",user_role:"root"}}
 }[path]));
 let phase="VERIFYING",epoch=1,supported=false;
 const page={url:()=>origin,evaluate:(fn,args)=>fn(args)};
 const site=()=>createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>epoch,
  isPage:p=>p===page,makeDispatcher:()=>async()=>({status:"OK"})});
 const first=site(),second=site(),run=()=>first.execute(page,input);
 async function reject(){
  phase="VERIFYING";supported=false;
  assert.equal(await first.attach(page),false);phase="AI";
  const result=await run();
  assert.deepEqual(result,{status:"UNSUPPORTED_BUILD"});
  const response={...result,error:errorContract(result.status)};
  assert.deepEqual(response.error,{class:"unsupported_build",retry:"never",next:"This build is not supported by the Native API."});
  for(const value of [build,digest,"upstream-marker","site_login","AUTH_REQUIRED","sign-in"])assert.ok(!JSON.stringify(response).includes(value));
 }
 await reject();
 assert.deepEqual(await second.execute(page,input),{status:"AUTH_REQUIRED"});
 phase="HUMAN";assert.deepEqual(await run(),{status:"AUTH_REQUIRED"});
 phase="VERIFYING";supported=true;
 assert.equal(await first.attach(page),true);phase="AI";
 assert.deepEqual(await run(),{status:"OK"});
 await reject();first.clear();assert.deepEqual(await run(),{status:"AUTH_REQUIRED"});
 await reject();epoch++;assert.deepEqual(await run(),{status:"AUTH_REQUIRED"});
});

test("other evaluator failures cannot impersonate the build rejection or retain it",async()=>{
 let phase="VERIFYING",message="Unsupported product build";
 const page={url:()=>origin,evaluate:async()=>{throw Error(message);}};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 for(const [text,status] of [["Unsupported product build","UNSUPPORTED_BUILD"],["Build unavailable","AUTH_REQUIRED"],
  ["page.evaluate: Error: OPERATION_UNAVAILABLE_ON_BUILD","OPERATION_UNAVAILABLE_ON_BUILD"],
  ["upstream: OPERATION_UNAVAILABLE_ON_BUILD","AUTH_REQUIRED"],
  ["upstream: Unsupported product build","AUTH_REQUIRED"],["Unsupported product build (other)","AUTH_REQUIRED"]]){
  phase="VERIFYING";message=text;
  assert.equal(await carrier.attach(page),false);phase="AI";
  assert.deepEqual(await carrier.execute(page,input),{status});
 }
});
