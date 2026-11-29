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
  (r,d)=>{d.build_sha256="a".repeat(64);},
  (r,d)=>{d.entries=d.entries.filter(e=>e.area!=="ids");}
 ]){
  const [r,d]=load();mutate(r,d);
  assert.throws(()=>validateCatalog(r,d));
 }
});
