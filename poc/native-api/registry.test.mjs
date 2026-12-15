import test from "node:test";
import assert from "node:assert/strict";
import {createNativeRegistry} from "./registry.mjs";
const op=()=>({operation:{operation_id:"system.version",summary:"Version",area:"system",effect:"read",risk_class:"ordinary_read",native_auth_required:true},parameters:{type:"object",properties:{}},result_schema:{type:"object"}});
const helper=()=>({operation:"inspect_object",name:"native_inspect_object",description:"Inspect",inputSchema:{type:"object",properties:{id:{type:"string"}}}});
test("snapshot is immutable, preserves public JSON order and is revision-pinned",()=>{
 const input=op(),h=helper(),reg=createNativeRegistry([input],[h]);
 assert.equal(JSON.stringify(reg.operations),JSON.stringify([input]));
 assert.equal(JSON.stringify(reg.helpers),JSON.stringify([h]));
 input.operation.summary="changed";h.inputSchema.properties.id.type="number";
 assert.equal(reg.operation("system.version",reg.revision).operation.summary,"Version");
 assert.equal(reg.helper("native_inspect_object",reg.revision).inputSchema.properties.id.type,"string");
 assert.throws(()=>{reg.operations[0].parameters.properties.x=true;},TypeError);
 assert.throws(()=>{reg.helpers[0].inputSchema.properties.id.type="number";},TypeError);
 assert.equal(reg.operation("system.version","wrong"),undefined);
 assert.equal(reg.operation("system.version"),undefined);
 assert.equal(reg.operation("candidate.unknown",reg.revision),undefined);
 assert.equal(reg.helper("native_unknown",reg.revision),undefined);
});
test("revision is deterministic, sensitive to semantics and collection order",()=>{
 const a=op(),h=helper(),r=createNativeRegistry([a],[h]);
 assert.equal(createNativeRegistry([Object.fromEntries(Object.entries(a).reverse())],[h]).revision,r.revision);
 a.operation.summary="new";assert.notEqual(createNativeRegistry([a],[h]).revision,r.revision);
 const b=op();b.operation.operation_id="system.health";
 assert.notEqual(createNativeRegistry([a,b],[h]).revision,createNativeRegistry([b,a],[h]).revision);
 h.inputSchema.properties.id.type="number";assert.notEqual(createNativeRegistry([op()],[h]).revision,r.revision);
});
test("reject duplicate, invalid or unbound descriptors; no implicit promotion",()=>{
 assert.throws(()=>createNativeRegistry([op(),op()],[helper()]));
 assert.throws(()=>createNativeRegistry([op()],[helper(),helper()]));
 for(const mutate of [x=>x.operation.native_auth_required=false,x=>x.operation.effect="write",x=>x.operation.operation_id="/arbitrary",x=>x.parameters=null,x=>x.result_schema={bad:undefined},x=>x.parameters={bad:Infinity}]){
  const x=op();mutate(x);assert.throws(()=>createNativeRegistry([x],[helper()]));
 }
 const h=helper();h.name="arbitrary";assert.throws(()=>createNativeRegistry([op()],[h]));
});
