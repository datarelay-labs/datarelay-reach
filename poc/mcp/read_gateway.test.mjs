import {test} from "node:test";
import assert from "node:assert/strict";
import {createReadGateway} from "./read_gateway.mjs";
const readArgs={operation_id:"user.current",parameters:{}};
function fixture(){
 let active=true,reads=0,statuses=0;
 const proof={status:async()=>{statuses++;return {authenticated:active,private:"fixture-secret"};},
  compareVisibleIdentifier:async()=>{reads++;return {authenticated:active,current_user_read:active,secret:"fixture-secret"};}};
 return {proof,setActive:v=>active=v,reads:()=>reads,statuses:()=>statuses};
}
test("discovery only contains verified PoC read candidates and never calls adapter",async()=>{
 const f=fixture(),g=createReadGateway(f.proof);
 const found=await g.invoke("search_operations");
 assert.deepEqual(found.operations.map(x=>x.operation_id),["auth.status","user.current"]);
 assert.equal((await g.invoke("describe_operation",{operation_id:"user.current"})).operation.verification,"poc-only");
 assert.equal((await g.invoke("describe_operation",{operation_id:"candidate.user.preferences"})).status,"UNVERIFIED_OPERATION");
 assert.equal(f.statuses(),0);
});
test("strict input, bounded output and independent binding",async()=>{
 const f=fixture(),other=fixture(),g=createReadGateway(f.proof),h=createReadGateway(other.proof);
 other.setActive(false);
 assert.equal((await g.invoke("execute_operation",{...readArgs,parameters:{url:"fixture"}})).status,"INVALID_INPUT");
 assert.equal((await g.invoke("execute_operation",{operation_id:"chart.update",parameters:{}})).status,"UNVERIFIED_OPERATION");
 assert.equal(f.statuses(),0);
 assert.deepEqual(await g.invoke("execute_operation",readArgs),{status:"OK",current_user_read:true});
 assert.equal((await h.invoke("execute_operation",readArgs)).status,"AUTH_REQUIRED");
 assert.equal(f.reads(),1);assert.equal(other.reads(),0);
 assert.ok(!JSON.stringify(g.audit()).includes("fixture-secret"));
});
test("observed expired session cannot resume without a new trusted binding",async()=>{
 const f=fixture(),g=createReadGateway(f.proof);
 assert.equal((await g.invoke("auth_status")).authenticated,true);
 f.setActive(false);
 assert.equal((await g.invoke("execute_operation",readArgs)).status,"AUTH_REQUIRED");
 assert.equal(g.state(),"EXPIRED");
 f.setActive(true);
 assert.equal((await g.invoke("execute_operation",readArgs)).status,"AUTH_REQUIRED");
 assert.equal(f.reads(),0);
 const fresh=createReadGateway(f.proof);
 assert.equal((await fresh.invoke("execute_operation",readArgs)).status,"OK");
});
test("concurrent request bounded and close discards in-flight result",async()=>{
 let release;
 const g=createReadGateway({status:async()=>({authenticated:true}),compareVisibleIdentifier:()=>new Promise(r=>{release=r;})});
 const pending=g.invoke("execute_operation",readArgs);
 await Promise.resolve();await Promise.resolve();
 assert.equal((await g.invoke("execute_operation",readArgs)).status,"LIMIT_EXCEEDED");
 g.close();release({authenticated:true,current_user_read:true});
 assert.deepEqual(await pending,{status:"AUTH_REQUIRED"});
 assert.equal((await g.invoke("auth_status")).status,"AUTH_REQUIRED");
 assert.equal(g.state(),"CLOSED");
});
test("adapter exceptions and unrecognized response are sanitized",async()=>{
 const g=createReadGateway({status:async()=>{throw Error("fixture-secret");},compareVisibleIdentifier:async()=>null});
 assert.deepEqual(await g.invoke("auth_status"),{status:"UPSTREAM_ERROR"});
 for(let i=0;i<70;i++)await g.invoke("unknown",{operation_id:"fixture-secret"});
 assert.equal(g.audit().length,64);
 assert.ok(!JSON.stringify(g.audit()).includes("fixture-secret"));
});

test("hung native status reaches deadline and late completion cannot trigger a read",async()=>{
 let release,reads=0;
 const g=createReadGateway({status:()=>new Promise(r=>{release=r;}),
   compareVisibleIdentifier:async()=>{reads++;return {authenticated:true,current_user_read:true};}},{timeoutMs:15});
 const r=await g.invoke("execute_operation",readArgs);
 assert.deepEqual(r,{status:"UPSTREAM_TIMEOUT"});
 assert.equal(g.state(),"CLOSED");
 release({authenticated:true});await new Promise(r=>setImmediate(r));
 assert.equal(reads,0);
 assert.equal((await g.invoke("execute_operation",readArgs)).status,"AUTH_REQUIRED");
 const audit=g.audit();
 assert.equal(audit[0].status,"UPSTREAM_TIMEOUT");
 assert.ok(Number.isFinite(Date.parse(audit[0].timestamp)));
 assert.ok(audit[0].elapsed_ms>=0);
});
