import {test} from "node:test";
import assert from "node:assert/strict";
import {exerciseSyntheticRename} from "./reversible_fixture.mjs";
function fixture(mode="normal"){
 const target={fixture:true,id:"fixture-chart",cust_id:"fixture-A",name:"MCP-Test-Chart"};
 const original={id:target.id,cust_id:target.cust_id,name:target.name,object_type:"chart",data:{config:{title:"Original"}},acls:[],modified_at:0};
 let state=structuredClone(original), writes=0;
 const read=async()=>({status:200,data:structuredClone(state)});
 const admin={read,rename:async name=>{
   writes++;
   state={...state,name,modified_at:writes};
   if(mode==="collateral"&&writes===1)state.data={unexpected:true};
   if(mode==="lost-response"&&writes===1)throw Error("fixture lost response");
   return {status:200};
 }};
 const reader={read,status:async()=>({authenticated:!["reader-expired","reader-expired-403"].includes(mode)}),rename:async name=>{
   if(mode==="reader-allowed"){state={...state,name};return {status:200};}
   return {status:mode==="reader-expired"?401:403};
 }};
 return {target,admin,reader,nextName:"MCP-Test-Renamed",state:()=>state,writes:()=>writes,original};
}
test("admin change/readback, reader 403 unchanged, and exact restoration",async()=>{
 const f=fixture();
 assert.deepEqual(await exerciseSyntheticRename(f),{baseline:"PASS",admin_change:"PASS",reader_denial:"PASS",unchanged_after_denial:"PASS",restore:"PASS",unexpected_change:false});
 assert.equal(f.state().name,f.original.name);assert.deepEqual(f.state().data,f.original.data);assert.equal(f.writes(),2);
});
test("unexpected collateral change is not overwritten",async()=>{
 const f=fixture("collateral"),r=await exerciseSyntheticRename(f);
 assert.equal(r.admin_change,"FAIL");assert.equal(r.restore,"CONFLICT");assert.equal(r.unexpected_change,true);assert.equal(f.writes(),1);
});
test("lost mutation response is reconciled before bounded restore",async()=>{
 const f=fixture("lost-response"),r=await exerciseSyntheticRename(f);
 assert.equal(r.error,"OUTCOME_UNKNOWN");assert.equal(r.restore,"PASS");assert.equal(f.writes(),2);
});
test("401 is not native privilege denial",async()=>{
 const f=fixture("reader-expired"),r=await exerciseSyntheticRename(f);
 assert.equal(r.reader_denial,"AUTH_REQUIRED");assert.equal(r.restore,"PASS");
});
test("403 with expired session cannot prove role denial",async()=>{
 const f=fixture("reader-expired-403"),r=await exerciseSyntheticRename(f);
 assert.equal(r.reader_denial,"AUTH_REQUIRED");assert.equal(r.restore,"PASS");
});
test("unexpected reader acceptance cannot pass",async()=>{
 const f=fixture("reader-allowed"),r=await exerciseSyntheticRename(f);
 assert.equal(r.reader_denial,"FAIL");assert.equal(r.unchanged_after_denial,"FAIL");assert.equal(r.restore,"ALREADY_ORIGINAL");
});
test("unapproved fixture target rejected before any access",async()=>{
 const f=fixture();f.target.fixture=false;
 await assert.rejects(exerciseSyntheticRename(f),/Designated synthetic/);assert.equal(f.writes(),0);
});
