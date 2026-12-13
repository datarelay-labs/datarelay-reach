import test from "node:test";
import assert from "node:assert/strict";
import {isDeepStrictEqual} from "node:util";
import {readFile} from "node:fs/promises";
import {BASELINE_SHA256} from "./contract/native_catalog_baseline.mjs";
import {buildSnapshot, snapshotPath} from "./contract/snapshot.mjs";

const expected = JSON.parse(await readFile(snapshotPath, "utf8"));
const actual = await buildSnapshot();

test("tools/list freezes schemas, annotations and descriptions across serving profiles", () => {
  const added = Object.keys(actual.tools).filter(name => !Object.hasOwn(expected.tools, name));
  const removed = Object.keys(expected.tools).filter(name => !Object.hasOwn(actual.tools, name));
  const changed = Object.keys(actual.tools).filter(name => Object.hasOwn(expected.tools, name) &&
    !isDeepStrictEqual(actual.tools[name], expected.tools[name]));
  assert.ok(!(added.length || removed.length || changed.length),
    "Tool contract drift\nAdded: " + added.join(", ") + "\nRemoved: " + removed.join(", ") +
    "\nChanged: " + changed.join(", ") +
    "\nA change must be additive or come with a differential test and an owner-visible decision.");
});

test("the status vocabulary, error contract and persisted state formats are frozen", () => {
  assert.deepEqual(actual.status, expected.status);
  assert.deepEqual(actual.state_files, expected.state_files);
});

test("the snapshot shares the existing 66-operation Native freeze baseline", () => {
  assert.equal(actual.native_catalog_sha256, BASELINE_SHA256);
  assert.equal(expected.native_catalog_sha256, BASELINE_SHA256);
});
