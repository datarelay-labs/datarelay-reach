import test from "node:test";
import assert from "node:assert/strict";
import {relateAddresses, sameAddress} from "./address_relation.mjs";

const site = "https://app.example";

test("an address relates to the asked one as same, extended, child, rewritten or other", () => {
  for (const [landed, target, expected] of [
    ["/cases?b=2&a=1", "/cases?a=1&b=2", "same"],
    ["/cases?a=1&view=all", "/cases?a=1", "extended"],
    ["/cases#top", "/cases", "extended"],
    ["/cases?q=1", "/cases?a=1", "rewritten"],
    // A menu entry whose page opens on its default child route is the destination, not a wrong one.
    ["/threat-hunting/interflow-search", "/threat-hunting", "child"],
    ["/threat-hunting/interflow-search", "/threat-hunting/", "child"],
    ["/threat-hunting/interflow-search?tab=1", "/threat-hunting?tab=1", "child"],
    // But not a sibling that merely starts with the same letters, a changed parameter, or the site's root.
    ["/threat-hunting-old", "/threat-hunting", "other"],
    ["/threat-hunting/x?tab=2", "/threat-hunting?tab=1", "other"],
    ["/login", "/", "other"],
    ["/anything", "/cases", "other"],
  ]) {
    assert.equal(relateAddresses(site + landed, site + target), expected, landed + " vs " + target);
  }
  assert.equal(relateAddresses("https://other.example/cases", site + "/cases"), "other");
  assert.equal(relateAddresses("not a url", site + "/cases"), "other");
  assert.equal(sameAddress(site + "/a?x=1&y=2", site + "/a?y=2&x=1"), true);
});

test("repeated values retain both order and multiplicity",()=>{
 const asked=site+"/?a=1&a=1&a=2";
 for(const query of ["a=1&a=2","a=1&a=2&a=1"]){
  assert.equal(sameAddress(site+"/?"+query,asked),false);
  assert.equal(relateAddresses(site+"/?"+query,asked),"rewritten");
 }
 assert.equal(relateAddresses(asked+"&b=2",asked),"extended");
});
