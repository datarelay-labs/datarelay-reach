import test from "node:test";
import assert from "node:assert/strict";
import {createTabActionGate,TAB_READS} from "./tab_action_gate.mjs";
const gate=()=>createTabActionGate();
const later=()=>{let done;const wait=new Promise(r=>{done=r;});return {wait,done};};
const A={},B={};

test("a read in another tab neither waits for nor blocks an action", async()=>{
  const g=gate(),hold=later();
  const action=g.wrap(A,"act_ref",async()=>{await hold.wait;return {status:"OK"};})();
  const read=await g.wrap(B,"observe",async()=>({status:"OK"}))();
  assert.equal(read.status,"OK");
  hold.done();assert.equal((await action).status,"OK");
});

test("an action is not refused while another tab is only being read", async()=>{
  const g=gate(),hold=later();
  const read=g.wrap(B,"capture",async()=>{await hold.wait;return {status:"OK"};})();
  const action=await g.wrap(A,"act_ref",async()=>({status:"OK"}))();
  assert.equal(action.status,"OK");
  hold.done();await read;
});

test("overlapping actions in different tabs are still refused", async()=>{
  const g=gate(),hold=later();
  const first=g.wrap(A,"act_ref",async()=>{await hold.wait;return {status:"OK"};})();
  const second=await g.wrap(B,"navigate",async()=>({status:"OK"}))();
  assert.equal(second.status,"BROWSER_BUSY");
  assert.match(second.data.hint,/reobserve/);
  hold.done();await first;
  assert.equal((await g.wrap(B,"navigate",async()=>({status:"OK"}))()).status,"OK");
});

test("two actions in the same tab are left to the page guard", async()=>{
  const g=gate(),hold=later();
  const first=g.wrap(A,"act_ref",async()=>{await hold.wait;return {status:"OK"};})();
  const second=await g.wrap(A,"act_point",async()=>({status:"OK"}))();
  assert.equal(second.status,"OK");
  hold.done();await first;
});

test("the gate releases after a throw and every read name is covered", async()=>{
  const g=gate();
  await assert.rejects(g.wrap(A,"act_ref",async()=>{throw new Error("x");})());
  assert.equal((await g.wrap(B,"act_ref",async()=>({status:"OK"}))()).status,"OK");
  for(const name of ["observe","snapshot","capture","preview","inspect_ref","scroll","ready"])assert.ok(TAB_READS.includes(name));
});

test("a call in flight, read or action, keeps the sign-in hand-back waiting", async()=>{
  const g=gate(),hold=later();
  assert.equal(g.active(),false);
  const read=g.wrap(A,"observe",async()=>{await hold.wait;return {status:"OK"};})();
  assert.equal(g.active(),true);
  hold.done();await read;
  assert.equal(g.active(),false);
});

test("registered Native operations share one exclusive gate with all Browser calls",async()=>{
  const g=gate(),hold=later();
  const read=g.wrap(A,"observe",async()=>{await hold.wait;return {status:"OK"};})();
  let entered=0;
  const native=()=>g.exclusive(async()=>{entered++;return {status:"OK"};});
  assert.equal((await native()).status,"BROWSER_BUSY");
  assert.equal(entered,0);
  hold.done();await read;
  const block=later();
  const effect=g.exclusive(async()=>{entered++;await block.wait;return {status:"OK"};});
  assert.equal(g.active(),true);
  for(const page of [A,B]){
    for(const op of ["observe","act_ref"]){
      assert.equal((await g.wrap(page,op,async()=>{throw Error("overlap");})()).status,"BROWSER_BUSY");
    }
  }
  assert.equal((await native()).status,"BROWSER_BUSY");
  block.done();assert.equal((await effect).status,"OK");
  assert.equal(entered,1);
  await assert.rejects(g.exclusive(async()=>{throw Error("fixture");}));
  assert.equal(g.active(),false);
  assert.equal((await native()).status,"OK");
});
