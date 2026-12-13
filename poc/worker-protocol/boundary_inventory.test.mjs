import assert from "node:assert/strict";
import test from "node:test";
import {checkInventory, loadInventory} from "./boundary_inventory.mjs";

test("C51 every browser binding input and returned member has exactly one inventory row", () => {
  assert.deepEqual(checkInventory(loadInventory()), []);
});

test("C51 new inputs and direct and conditional returned members require rows", () => {
  const sources = loadInventory();
  sources.allocator = sources.allocator
    .replace("openBrowserBinding({", "openBrowserBinding({added = () => ({a: [1, 2]}), ")
    .replace("{...binding,reauthenticate}", "{...binding,reauthenticate, addedWrapper}");
  sources.session = sources.session
    .replace("{listPages,recoverablePages}", "{listPages,recoverablePages, addedConditional}")
    .replace(",dispose,", ",dispose, addedDirect,");
  assert.deepEqual(checkInventory(sources), [
    "Missing input: added",
    "Missing return: addedConditional",
    "Missing return: addedDirect",
    "Missing return: addedWrapper",
  ]);
});

test("C51 removed or duplicate rows fail the inventory check", () => {
  const sources = loadInventory();
  const row = sources.document.match(/^\| input \| `origin` \|.*$/mu)[0];
  sources.document = sources.document.replace(row, row.replace("`origin`", "`obsolete`"))
    + "\n" + sources.document.match(/^\| return \| `surface` \|.*$/mu)[0];
  assert.deepEqual(checkInventory(sources), [
    "Missing input: origin",
    "Stale input: obsolete",
    "Duplicate return: surface",
  ]);
});
