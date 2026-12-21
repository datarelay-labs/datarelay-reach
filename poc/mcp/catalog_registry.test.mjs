import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {validateCatalog,executableIds} from "./catalog_registry.mjs";
import {createReadGateway} from "./read_gateway.mjs";
const load=()=>[JSON.parse(readFileSync(new URL("../browser/operation_catalog.json",import.meta.url))),
 JSON.parse(readFileSync(new URL("./discovered_catalog.json",import.meta.url)))];
test("discovered business operations never become executable or visible to MCP",async()=>{
 const [r,d]=load();
 assert.deepEqual(executableIds,["auth.status","user.current"]);
 assert.equal(d.entries.length,12);
 const gateway=createReadGateway({status:async()=>{throw Error("must not call");},compareVisibleIdentifier:async()=>{throw Error("must not call");}});
 const visible=(await gateway.invoke("search_operations")).operations;
 assert.deepEqual(visible.map(x=>x.operation_id),executableIds);
 for(const e of d.entries){
   assert.equal((await gateway.invoke("execute_operation",{operation_id:e.id,parameters:{}})).status,"UNVERIFIED_OPERATION");
   assert.equal((await gateway.invoke("describe_operation",{operation_id:e.id})).status,"UNVERIFIED_OPERATION");
 }
 assert.equal(validateCatalog(r,d).length,2);
});
test("catalog tampering cannot promote a discovered route or change verified path/build",()=>{
 for(const mutate of [
  (r,d)=>{d.entries[0].verification="verified";},
  (r,d)=>{d.entries[0].id="auth.status";},
  (r,d)=>{d.entries[0].route="/../other";},
  (r,d)=>{d.entries[0].route="https://fixture.invalid/path";},
  (r,d)=>{d.entries[0].route=d.entries[1].route;},
  (r,d)=>{r.operations[0].path="/system_info";},
  (r,d)=>{r.operations.push({...r.operations[0],id:"system.info"});},
  r=>{r.approved_builds.push({...r.approved_builds[0]});},
  r=>{r.approved_builds[1].effects="all";},
  r=>{r.approved_builds[1].origins.push("https://aio.isoc.ooo");},
  r=>{r.approved_builds[1].build_sha256=r.approved_builds[1].build_sha256.toUpperCase();},
  r=>{r.approved_builds[1].build_sha256+=" ";},
  (r,d)=>{d.build_sha256="a".repeat(64);},
  (r,d)=>{d.entries=d.entries.filter(e=>e.area!=="ids");}
 ]){
  const [r,d]=load();mutate(r,d);
  assert.throws(()=>validateCatalog(r,d));
 }
});

test("bounded catalog search and describe expose only supported version, risk and result schema",async()=>{
 const g=createReadGateway({status:async()=>{throw Error("no upstream");},compareVisibleIdentifier:async()=>{throw Error("no upstream");}});
 const p=await g.invoke("search_operations",{query:"native",area:"authentication",page:1,page_size:1});
 assert.equal(p.status,"OK");assert.equal(p.operations.length,1);assert.deepEqual(p.pagination,{page:1,page_size:1,total:2,has_more:true});
 assert.equal(p.operations[0].risk_class,"ordinary_read");
 const p2=await g.invoke("search_operations",{query:"native",page:2,page_size:1});
 assert.equal(p2.operations.length,1);assert.notEqual(p2.operations[0].operation_id,p.operations[0].operation_id);assert.equal(p2.pagination.has_more,false);
 assert.equal((await g.invoke("search_operations",{query:"IDS",area:"ids"})).operations.length,0);
 const d=await g.invoke("describe_operation",{operation_id:"user.current"});
 assert.equal(d.result_schema.properties.current_user_read.const,true);
 assert.equal(d.operation.product_version,"7.0.0");assert.equal(d.operation.verification,"poc-only");
 assert.equal(Object.hasOwn(d.operation,"path"),false);
 for(const args of [{query:"x".repeat(129)},{query:null},{page:0},{page_size:51},{page:1.5},{area:"unverified"},{include_unverified:true},{url:"https://fixture.invalid"}])
   assert.equal((await g.invoke("search_operations",args)).status,"INVALID_INPUT");
});
