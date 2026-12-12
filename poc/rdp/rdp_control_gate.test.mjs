import assert from "node:assert/strict";
import test from "node:test";
import {createControlGate} from "./rdp_control_gate.mjs";

const size = {width: 640, height: 480};
const pointer = (x, y) => ({type: "input_pointer", action: "move", x, y});
const result = (code, reason) => ({
  type: "input_result", code, ...(reason ? {reason} : {})
});
const rejected = reason => ({ok: false, code: "REJECTED", reason});
const admit = (gate, actor = "ai", epoch = 0, message = pointer(0, 0)) =>
  gate.admit({actor, epoch, message});

function readyGate(options) {
  const gate = createControlGate(options);
  gate.markReady(size);
  return gate;
}

test("AI starts as owner and admission waits for the first frame", () => {
  const gate = createControlGate();
  assert.deepEqual(gate.snapshot(), {
    owner: "ai", epoch: 0, ready: false, closed: false, width: 0, height: 0, pending: 0
  });
  gate.setSize(size);
  assert.deepEqual(admit(gate, "human", 9, {}), rejected("NOT_READY"));
  assert.deepEqual(admit(gate), rejected("NOT_READY"));
  gate.markReady(size);
  assert.deepEqual(admit(gate), {ok: true, id: 1, epoch: 0});
  assert.deepEqual(gate.snapshot(), {
    owner: "ai", epoch: 0, ready: true, closed: false, ...size, pending: 1
  });
});

test("takeover and hand-back reject other actors and stale epochs", () => {
  const gate = readyGate();
  assert.deepEqual(gate.returnControl(), []);
  assert.equal(gate.snapshot().epoch, 0);
  assert.deepEqual(gate.requestHuman(), []);
  assert.equal(gate.snapshot().owner, "human");
  assert.deepEqual(admit(gate, "ai", 0), rejected("NOT_CONTROLLER"));
  assert.deepEqual(admit(gate, "ai", 1), rejected("NOT_CONTROLLER"));
  assert.deepEqual(admit(gate, "human", 0), rejected("NOT_CONTROLLER"));
  assert.deepEqual(admit(gate, "human", 1), {ok: true, id: 1, epoch: 1});
  assert.deepEqual(gate.requestHuman(), []);
  assert.equal(gate.snapshot().epoch, 1);
  assert.equal(gate.snapshot().pending, 1);

  assert.deepEqual(gate.returnControl(), [{id: 1, code: "UNKNOWN"}]);
  assert.equal(gate.snapshot().owner, "ai");
  assert.deepEqual(admit(gate, "human", 2), rejected("NOT_CONTROLLER"));
  assert.deepEqual(admit(gate, "ai", 0), rejected("NOT_CONTROLLER"));
  assert.deepEqual(admit(gate, "ai", 2), {ok: true, id: 2, epoch: 2});
});

test("transfer settles all pending IDs as UNKNOWN and late worker results lose", () => {
  const gate = readyGate();
  const first = admit(gate).id;
  const second = admit(gate).id;
  assert.deepEqual(gate.requestHuman(), [
    {id: first, code: "UNKNOWN"}, {id: second, code: "UNKNOWN"}
  ]);
  const human = admit(gate, "human", 1).id;
  assert.deepEqual(gate.settle(first, result("DELIVERED")), {settled: false});
  assert.deepEqual(gate.settle(second, result("REJECTED", "NOT_READY")), {settled: false});
  assert.equal(gate.snapshot().pending, 1);
  assert.deepEqual(gate.returnControl(), [{id: human, code: "UNKNOWN"}]);
  assert.deepEqual(gate.settle(human, result("DELIVERED")), {settled: false});
  assert.equal(gate.snapshot().pending, 0);
});

test("pointer coordinates use exclusive bounds and resize updates them", () => {
  const gate = readyGate();
  assert.equal(admit(gate, "ai", 0, pointer(639, 479)).ok, true);
  assert.deepEqual(admit(gate, "ai", 0, pointer(640, 479)), rejected("OUT_OF_BOUNDS"));
  assert.deepEqual(admit(gate, "ai", 0, pointer(639, 480)), rejected("OUT_OF_BOUNDS"));
  gate.setSize({width: 800, height: 600});
  assert.equal(admit(gate, "ai", 0, pointer(799, 599)).ok, true);
  assert.deepEqual(admit(gate, "ai", 0, pointer(800, 599)), rejected("OUT_OF_BOUNDS"));
  gate.setSize(size);
  assert.deepEqual(admit(gate, "ai", 0, pointer(799, 599)), rejected("OUT_OF_BOUNDS"));
});

test("capacity rejects with NOT_READY after the other admission checks", () => {
  const gate = readyGate({maxPending: 1});
  const {id} = admit(gate);
  assert.deepEqual(admit(gate, "human", 0, {}), rejected("NOT_CONTROLLER"));
  assert.deepEqual(admit(gate, "ai", 0, {type: "status"}), rejected("UNSUPPORTED"));
  assert.deepEqual(admit(gate, "ai", 0, pointer(640, 0)), rejected("OUT_OF_BOUNDS"));
  assert.deepEqual(admit(gate), rejected("NOT_READY"));
  assert.deepEqual(gate.settle(id, result("DELIVERED")), {id, code: "DELIVERED"});
  assert.deepEqual(gate.settle(id, result("UNKNOWN")), {settled: false});
  assert.deepEqual(gate.settle(100, result("DELIVERED")), {settled: false});
  assert.deepEqual(admit(gate), {ok: true, id: id + 1, epoch: 0});
});

test("protocol validation rejects malformed inputs and BAD_ACTOR takes precedence", () => {
  const gate = readyGate();
  assert.deepEqual(admit(gate, "ai", 0, {type: "resize", ...size}), rejected("UNSUPPORTED"));
  assert.deepEqual(admit(gate, "ai", 0, {type: "input_text", text: ""}), rejected("UNSUPPORTED"));
  assert.deepEqual(admit(gate, "ai", 0, pointer(-1, 0)), rejected("UNSUPPORTED"));
  assert.throws(() => admit(createControlGate(), "viewer"), {code: "BAD_ACTOR", message: "BAD_ACTOR"});
});

test("settle validates worker outcomes before releasing a pending slot", () => {
  const gate = readyGate();
  const {id} = admit(gate);
  assert.throws(() => gate.settle(id, result("FAILED")), {code: "BAD_CONTROL"});
  assert.throws(() => gate.settle(id, result("REJECTED", "FAILED")), {code: "BAD_CONTROL"});
  assert.equal(gate.snapshot().pending, 1);
  assert.deepEqual(gate.settle(id, result("REJECTED", "UNSUPPORTED")), {
    id, code: "REJECTED", reason: "UNSUPPORTED"
  });
  const next = admit(gate).id;
  assert.deepEqual(gate.settle(next, result("UNKNOWN")), {id: next, code: "UNKNOWN"});
});

test("closure drains pending input and cannot reopen the gate", () => {
  const gate = readyGate();
  const {id} = admit(gate);
  assert.deepEqual(gate.close(), [{id, code: "UNKNOWN"}]);
  assert.deepEqual(gate.close(), []);
  assert.deepEqual(gate.requestHuman(), []);
  gate.markReady({width: 800, height: 600});
  gate.setSize({width: 800, height: 600});
  assert.deepEqual(admit(gate), rejected("NOT_READY"));
  assert.deepEqual(gate.settle(id, result("DELIVERED")), {settled: false});
  assert.deepEqual(gate.snapshot(), {
    owner: "ai", epoch: 0, ready: false, closed: true, ...size, pending: 0
  });
});

test("snapshot omits admitted text and keys", () => {
  const gate = readyGate();
  const text = "비밀";
  const key = "KeyQ";
  assert.equal(admit(gate, "ai", 0, {type: "input_text", text}).ok, true);
  assert.equal(admit(gate, "ai", 0, {type: "input_key", action: "press", key, modifiers: []}).ok, true);
  const snapshot = gate.snapshot();
  assert.equal(snapshot.pending, 2);
  const json = JSON.stringify(snapshot);
  assert.equal(json.includes(text), false);
  assert.equal(json.includes(key), false);
});
