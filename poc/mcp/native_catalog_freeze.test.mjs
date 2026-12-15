// O-14 WB-C01: the Native API catalog is frozen independently of every Browser profile.
import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {publicNativeOperations,nativeOperationRegistry,createPublicNativeDispatcher} from "./public_native_operations.mjs";
import {nativeHelperTools} from "./native_helper_tools.mjs";
import "../native-api/registry.test.mjs";

import {BASELINE_SHA256} from "./contract/native_catalog_baseline.mjs";

test("the Native API catalog keeps its 66 operation contracts byte for byte", () => {
  const ids=publicNativeOperations.map(entry=>entry.operation.operation_id);
  assert.equal(ids.length,66);
  assert.equal(new Set(ids).size,66);
  assert.equal(publicNativeOperations.filter(entry=>entry.operation.effect==="read").length,23);
  assert.equal(publicNativeOperations.filter(entry=>entry.operation.effect==="write").length,43);
  assert.equal(createHash("sha256").update(JSON.stringify(publicNativeOperations)).digest("hex"),BASELINE_SHA256);
});

test("one pinned registry retains every existing operation and all five helpers", async()=>{
 const r=nativeOperationRegistry;
 assert.match(r.revision,/^[a-f0-9]{64}$/u);
 assert.equal(r.operations,publicNativeOperations);
 assert.equal(r.helpers.length,5);
 assert.deepEqual(r.helpers,nativeHelperTools);
 for(const entry of publicNativeOperations){
  assert.equal(r.operation(entry.operation.operation_id,r.revision),entry);
  assert.equal(r.operation(entry.operation.operation_id,"stale"),undefined);
 }
 for(const tool of r.helpers)assert.equal(r.helper(tool.name,r.revision),tool);
 const dispatcher=createPublicNativeDispatcher(new Proxy({},{get(){throw Error("unknown operation must not reach proof");}}));
 assert.deepEqual(await dispatcher("candidate.unknown",{}),{status:"UNVERIFIED_OPERATION"});
});
