import test from "node:test";
import assert from "node:assert/strict";
import Ajv from "ajv";
import {nativeOperationRegistry as registry,createPublicNativeDispatcher} from "./public_native_operations.mjs";
import {compileNativeContracts,createNativeReadExecutor} from "../native-api/read_executor.mjs";
import {queryReadHandlers} from "../native-api/query_reads.mjs";
import {createQueryReadEngine,createAthReadEngine} from "./native_read_engine.mjs";

const id="ath.query.preview",args={id:"ath-1",start:1000,end:2000};
const response=()=>({status:"OK",data:{id:"ath-1",window_start:1000,window_end:2000,reported_total:4,match_observed:true,
 completeness:"unverified",minimum_hits:3,threshold_met:true}});

test("all 66 frozen operation contracts and five helpers compile without schema coercion",()=>{
 const ajv=new Ajv({strictSchema:true,strictTypes:false,strictRequired:false,allowUnionTypes:true,ownProperties:true});
 const c=compileNativeContracts(registry,schema=>ajv.compile(schema));
 assert.equal(registry.operations.length,66);assert.equal(registry.helpers.length,5);
 for(const op of registry.operations)assert.equal(typeof c.operation(op.operation.operation_id,c.revision).output,"function");
 for(const helper of registry.helpers)assert.equal(typeof c.helper(helper.name,c.revision),"function");
 assert.equal(c.operation(id,"stale"),undefined);
 assert.throws(()=>createNativeReadExecutor({registry,contracts:c,handlers:{"ath.definition.create":queryReadHandlers[id]},dispatch:()=>{},isKnownFailure:()=>false}),/Unverified read handler/);
});
test("ATH and saved-query reads preserve contract, explicit identity and incomplete coverage",async()=>{
 const e=createQueryReadEngine(async(op,input)=>{
  assert.ok(Object.isFrozen(input));assert.equal(input.id,args.id);
  const r=response();
  if(op==="query.saved.test"){delete r.data.minimum_hits;delete r.data.threshold_met;}
  return r;
 });
 for(const op of [id,"query.saved.test"]){
  const r=await e.execute(op,args,e.revision);
  assert.equal(r.status,"OK");assert.equal(r.data.completeness,"unverified");assert.ok(Object.isFrozen(r.data));
 }
 const zero=createQueryReadEngine(async()=>({status:"OK",data:{...response().data,reported_total:0,match_observed:false,threshold_met:false}}));
 assert.equal((await zero.execute(id,args,zero.revision)).status,"OK");
});
test("invalid inputs and unverified or stale operations never reach transport",async()=>{
 let calls=0;const e=createQueryReadEngine(async()=>{calls++;return response();});
 const bad=[null,[],{}, {...args,id:"../x"}, {...args,id:""}, {...args,id:2}, {...args,start:"1000"}, {...args,start:-1},
  {...args,start:2000}, {...args,end:999}, {...args,end:Infinity}, {...args,end:2**53}, {...args,start:1.5},
  {...args,unused:true}, {...args,tenant:"other"}, {...args,extra:undefined},Object.create(args),{...args,[Symbol("x")]:1}];
 for(const input of bad)assert.deepEqual(await e.execute(id,input,e.revision),{status:"INVALID_INPUT"});
 assert.equal((await e.execute(id,args,"stale")).status,"REVISION_CHANGED");
 for(const op of ["ath.run.manual","ath.definition.create","system.version","__proto__"])assert.equal((await e.execute(op,args,e.revision)).status,"UNVERIFIED_OPERATION");
 assert.equal(calls,0);
});
test("schema-valid wrong entity/window/threshold never returns successful data",async()=>{
 const mismatches=[{id:"another"},{window_start:999},{window_end:2001},{reported_total:0},{match_observed:false},{threshold_met:false},
  {minimum_hits:5},{reported_total:2**53},{minimum_hits:2**53}];
 for(const change of mismatches){
  const e=createQueryReadEngine(async()=>({status:"OK",data:{...response().data,...change}}));
  assert.deepEqual(await e.execute(id,args,e.revision),{status:"NOT_OBSERVED"});
 }
 const malformed=[null,{}, {status:"OK"},{status:"OK",data:{...response().data,completeness:"complete"}},
  {status:"OK",data:{...response().data,reported_total:"4"}},{status:"OK",data:{...response().data,secret:"x"}}];
 for(const result of malformed){
  const e=createQueryReadEngine(async()=>result);
  assert.deepEqual(await e.execute(id,args,e.revision),{status:"UPSTREAM_ERROR"});
 }
});
test("authorization, upstream failures and caller mutation are fail closed without retry",async()=>{
 for(const status of ["AUTH_REQUIRED","FORBIDDEN","NOT_OBSERVED","UPSTREAM_TIMEOUT","TENANT_UNCONFIRMED","ROLE_MISMATCH","EFFECT_BLOCKED","READ_DENIED_OR_UNAVAILABLE","SESSION_REQUIRED"]){
  let calls=0;const e=createQueryReadEngine(async()=>{calls++;return {status,data:{untrusted:"discard"}};});
  assert.deepEqual(await e.execute(id,args,e.revision),{status});assert.equal(calls,1);
 }
 const e=createQueryReadEngine(async(_id,input)=>{await Promise.resolve();assert.equal(input.id,"ath-1");return response();});
 const mutable={...args};const pending=e.execute(id,mutable,e.revision);mutable.id="changed";
 assert.equal((await pending).status,"OK");
 const fail=createQueryReadEngine(async()=>{throw Error("upstream data");});
 assert.deepEqual(await fail.execute(id,args,fail.revision),{status:"UPSTREAM_ERROR"});
});

test("public native dispatcher uses the same verified read path; no extra calls or writes",async()=>{
 const calls=[];
 const dispatch=createPublicNativeDispatcher({inspectInventoryCandidate:async(op,input)=>{
  calls.push([op,input]);
  const r=response();
  if(op==="query.saved.test"){delete r.data.minimum_hits;delete r.data.threshold_met;}
  return r;
 }});
 const invalid=[{...args,extra:true},{...args,end:args.start+3600001},{...args,start:Date.now()+1000,end:Date.now()+2000},{...args,id:"../wrong"}];
 for(const input of invalid)assert.deepEqual(await dispatch(id,input),{status:"INVALID_INPUT"});
 assert.equal(calls.length,0);
 assert.equal((await dispatch(id,args)).status,"OK");
 assert.equal((await dispatch("query.saved.test",args)).status,"OK");
 assert.deepEqual(calls.map(([op])=>op),[id,"query.saved.test"]);
 const denied=createPublicNativeDispatcher({inspectInventoryCandidate:async()=>({authenticated:false})});
 assert.deepEqual(await denied(id,args),{status:"AUTH_REQUIRED"});
 const wrong=createPublicNativeDispatcher({inspectInventoryCandidate:async()=>({status:"OK",data:{...response().data,id:"another"}})});
 assert.deepEqual(await wrong(id,args),{status:"NOT_OBSERVED"});
});

test("private ATH lifecycle reads use immutable schemas and never promote candidates or writes",async()=>{
 const calls=[];
 const data={id:"ath-1",kind:"manual",start_ts:1000,end_ts:2000,stages:{input:"success",action:"skipped"}};
 const engine=createAthReadEngine(async(op,args)=>{calls.push([op,args]);return {status:"OK",data};});
 assert.equal((await engine.execute("ath.run.history",{id:"ath-1",kind:"manual"},engine.revision)).status,"OK");
 for(const input of [{id:"../bad",kind:"manual"},{id:"ath-1",kind:"all"},{id:"ath-1",kind:"manual",tenant:"other"}])
  assert.equal((await engine.execute("ath.run.history",input,engine.revision)).status,"INVALID_INPUT");
 assert.equal((await engine.execute("ath.run.history",{id:"ath-1",kind:"manual"},"stale")).status,"REVISION_CHANGED");
 assert.equal((await engine.execute("ath.run.manual",{id:"ath-1"},engine.revision)).status,"UNVERIFIED_OPERATION");
 assert.equal(calls.length,1);
 assert.equal(registry.operation("ath.run.history",registry.revision),undefined);
 assert.equal(registry.operations.length,66);
 for(const [change,status] of [[{id:"other"},"NOT_OBSERVED"],[{kind:"scheduled"},"NOT_OBSERVED"],
  [{end_ts:999},"NOT_OBSERVED"],[{stages:{}},"UPSTREAM_ERROR"],[{stages:{action:"unknown"}},"UPSTREAM_ERROR"],
  [{stages:{action:"success",secret:"discard"}},"UPSTREAM_ERROR"],[{extra:"discard"},"UPSTREAM_ERROR"]]){
  const e=createAthReadEngine(async()=>({status:"OK",data:{...data,...change}}));
  assert.equal((await e.execute("ath.run.history",{id:"ath-1",kind:"manual"},e.revision)).status,status);
 }
 const rows=[{id:"ath-1",name:"Ath",active:false}];
 const list=createAthReadEngine(async(op,args)=>{
  assert.equal(op,"alert.watcher.list");assert.equal(args,null);
  return {status:"OK",data:{items:rows,completeness:"unverified"}};
 });
 assert.equal((await list.execute("alert.watcher.list",{},list.revision)).status,"OK");
 rows.push({...rows[0]});
 assert.equal((await list.execute("alert.watcher.list",{},list.revision)).status,"NOT_OBSERVED");
 const denied=createAthReadEngine(async()=>({status:"FORBIDDEN",data:{secret:"discard"}}));
 assert.deepEqual(await denied.execute("query.saved.list",{},denied.revision),{status:"FORBIDDEN"});
});

test("private definition read validates all conditions and never upgrades observed semantics",async()=>{
 const id="query-1",revision="a".repeat(64);
 const leaf={field:"event_type",type:"string",op:"==",value:["dns"]};
 const data={id,name:"Fixture",conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[leaf]}]},
   definition_revision:revision,semantics:"unverified"};
 const make=d=>createAthReadEngine(async()=>({status:"OK",data:d}));
 const valid=make(data);
 assert.deepEqual(await valid.execute("query.saved.definition",{id},valid.revision),{status:"OK",data});
 for(const bad of [{...data,semantics:"verified"},{...data,definition_revision:"stale"},{...data,conditions:{...data.conditions,conditions:[
  {modifier:"and",conditions:[{...leaf,unknown:true}]}]}},{...data,conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[]}]}},
  {...data,conditions:{modifier:"or",conditions:Array.from({length:2},()=>({modifier:"and",conditions:Array.from({length:513},()=>leaf)}))}}]){
  const e=make(bad);
  assert.notEqual((await e.execute("query.saved.definition",{id},e.revision)).status,"OK");
 }
 assert.equal(registry.operation("query.saved.definition",registry.revision),undefined);
 assert.equal(registry.operation("ath.definition.read",registry.revision),undefined);
});
