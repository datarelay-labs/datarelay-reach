// O-14 WB-C01: the Native API catalog is frozen independently of every Browser profile.
import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {publicNativeOperations} from "./public_native_operations.mjs";

import {BASELINE_SHA256} from "./contract/native_catalog_baseline.mjs";

test("the Native API catalog keeps its 66 operation contracts byte for byte", () => {
  const ids=publicNativeOperations.map(entry=>entry.operation.operation_id);
  assert.equal(ids.length,66);
  assert.equal(new Set(ids).size,66);
  assert.equal(publicNativeOperations.filter(entry=>entry.operation.effect==="read").length,23);
  assert.equal(publicNativeOperations.filter(entry=>entry.operation.effect==="write").length,43);
  assert.equal(createHash("sha256").update(JSON.stringify(publicNativeOperations)).digest("hex"),BASELINE_SHA256);
});
