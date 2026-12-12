import assert from "node:assert/strict";
import test from "node:test";
import {createControlGate} from "./rdp_control_gate.mjs";
import {createRdpSession} from "./rdp_session.mjs";
import {validateRdpTarget} from "./rdp_target.mjs";

const text = {type: "input_text", text: "SECRET-MARKER"};
const key = {type: "input_key", action: "press", key: "KeyQ", modifiers: []};
const rejected = reason => ({ok: false, code: "REJECTED", reason});

function fixture({gate, send, ready = true} = {}) {
  const sent = [];
  const session = createRdpSession({gate, channel: {send: send ?? (message => sent.push(message))}});
  const frame = (width, height) => session.onWorkerMessage({type: "frame", width, height});
  // The worker wire carries no input ID: results arrive in send order.
  const result = (code = "DELIVERED", reason) => session.onWorkerMessage({
    type: "input_result", code, ...(reason === undefined ? {} : {reason})
  });
  const submit = (message = text, actor = "ai", epoch = 0) => session.submit({actor, epoch, message});
  if (ready) frame(100, 100);
  return {session, sent, frame, result, submit};
}

test("waits for the first frame and sends admitted input exactly as the wire codec defines it", async () => {
  const {sent, frame, result, submit, session} = fixture({ready: false});
  assert.deepEqual(await submit(), rejected("NOT_READY"));
  assert.deepEqual(sent, []);
  frame(100, 100);
  const completion = submit();
  assert.deepEqual(sent, [text]);
  result();
  assert.deepEqual(await completion, {id: 1, code: "DELIVERED"});
  assert.deepEqual(session.snapshot(), {
    owner: "ai", epoch: 0, ready: true, closed: false, width: 100, height: 100,
    pending: 0, closedReason: null, submitted: 1, settled: 1
  });
});

test("results settle inputs in send order", async () => {
  const {session, result, submit} = fixture();
  const first = submit();
  const second = submit(key);
  result("DELIVERED");
  result("REJECTED", "UNSUPPORTED");
  assert.deepEqual(await first, {id: 1, code: "DELIVERED"});
  assert.deepEqual(await second, {id: 2, code: "REJECTED", reason: "UNSUPPORTED"});
  assert.equal(session.snapshot().settled, 2);
});

test("a result with nothing in flight or a malformed result closes the session", async () => {
  const stray = fixture();
  stray.result();
  assert.equal(stray.session.snapshot().closedReason, "BAD_RESULT");
  assert.deepEqual(await stray.submit(), rejected("NOT_READY"));

  const malformed = fixture();
  const pending = malformed.submit();
  assert.doesNotThrow(() => malformed.result("REJECTED", text.text));
  assert.deepEqual(await pending, {id: 1, code: "UNKNOWN", reason: "BAD_RESULT"});
  assert.equal(malformed.session.snapshot().closedReason, "BAD_RESULT");
});

test("a late result for an input settled UNKNOWN is consumed and never reaches a newer input", async () => {
  const {session, sent, result, submit} = fixture();
  const ai = submit();
  session.requestHuman();
  assert.deepEqual(await ai, {id: 1, code: "UNKNOWN"});
  assert.deepEqual(await submit(text, "ai", 1), rejected("NOT_CONTROLLER"));
  assert.deepEqual(await submit(key, "human", 0), rejected("NOT_CONTROLLER"));
  const human = submit(key, "human", 1);
  assert.deepEqual(sent, [text, key]);
  result("DELIVERED"); // late result of the AI input
  assert.equal(session.snapshot().pending, 1);
  result("DELIVERED");
  assert.deepEqual(await human, {id: 2, code: "DELIVERED"});
  assert.equal(session.snapshot().settled, 2);
});

test("both ownership transitions settle pending input and reject stale epochs", async () => {
  const {session, result, submit} = fixture();
  assert.deepEqual(session.requestHuman(), []);
  const human = submit(key, "human", 1);
  assert.deepEqual(session.requestHuman(), []);
  assert.equal(session.snapshot().pending, 1);
  session.returnControl();
  assert.deepEqual(await human, {id: 1, code: "UNKNOWN"});
  assert.deepEqual(await submit(key, "human", 1), rejected("NOT_CONTROLLER"));
  assert.deepEqual(await submit(text, "ai", 1), rejected("NOT_CONTROLLER"));
  result("DELIVERED"); // late result consumed
  assert.equal(session.snapshot().closedReason, null);
  const next = submit(text, "ai", 2);
  result("DELIVERED");
  assert.deepEqual(await next, {id: 2, code: "DELIVERED"});
});

test("send failure releases only its own slot, is not in flight and suppresses the channel error", async () => {
  const sent = [];
  const {session, result, submit} = fixture({
    gate: createControlGate({maxPending: 2}),
    send(message) {
      if (message.type === "input_text") throw new Error(message.text);
      sent.push(message);
    }
  });
  const first = submit(key);
  assert.deepEqual(await submit(), {id: 2, code: "SEND_FAILED", delivered: false});
  assert.equal(session.snapshot().pending, 1);
  const third = submit(key);
  assert.equal(sent.length, 2);
  result("DELIVERED");
  result("DELIVERED");
  assert.deepEqual(await first, {id: 1, code: "DELIVERED"});
  assert.deepEqual(await third, {id: 3, code: "DELIVERED"});
  assert.equal(session.snapshot().settled, 3);
  assert.equal(session.snapshot().closedReason, null);
});

test("accepts a synchronous result from the injected channel", async () => {
  const session = createRdpSession({
    channel: {
      send() {
        session.onWorkerMessage({type: "input_result", code: "DELIVERED"});
      }
    }
  });
  session.onWorkerMessage({type: "frame", width: 100, height: 100});
  assert.deepEqual(await session.submit({actor: "ai", epoch: 0, message: key}),
    {id: 1, code: "DELIVERED"});
});

test("worker closure settles pending inputs, preserves the first reason and cannot reopen", async () => {
  const {session, frame, result, submit} = fixture();
  const first = submit();
  const second = submit(key);
  session.onWorkerClosed("WORKER_EXITED");
  session.onWorkerClosed("STOPPED");
  frame(200, 200);
  result();
  assert.deepEqual(await first, {id: 1, code: "UNKNOWN", reason: "WORKER_EXITED"});
  assert.deepEqual(await second, {id: 2, code: "UNKNOWN", reason: "WORKER_EXITED"});
  assert.deepEqual(await submit(), rejected("NOT_READY"));
  assert.equal(session.snapshot().closedReason, "WORKER_EXITED");
  assert.equal(session.snapshot().pending, 0);
});

test("frame resizing updates pointer bounds and invalid sizes close the session", async () => {
  const {session, frame, result, submit} = fixture();
  const pointer = {type: "input_pointer", action: "move", x: 100, y: 99};
  assert.deepEqual(await submit(pointer), rejected("OUT_OF_BOUNDS"));
  frame(101, 100);
  const accepted = submit(pointer);
  result();
  assert.deepEqual(await accepted, {id: 1, code: "DELIVERED"});
  frame(101, 99);
  assert.deepEqual(await submit(pointer), rejected("OUT_OF_BOUNDS"));
  const pending = submit();
  frame(0, 99);
  assert.deepEqual(await pending, {id: 2, code: "UNKNOWN", reason: "BAD_FRAME"});
  assert.equal(session.snapshot().closedReason, "BAD_FRAME");
  assert.deepEqual(await submit(), rejected("NOT_READY"));

  for (const [width, height] of [[1.5, 99], [100, -1], [100, NaN], [undefined, 99]]) {
    const unready = fixture({ready: false});
    unready.frame(width, height);
    assert.equal(unready.session.snapshot().closedReason, "BAD_FRAME");
  }
});

test("snapshots and errors omit input text, key values and unknown close reasons", async () => {
  const {session, submit} = fixture();
  const first = submit();
  const second = submit(key);
  const clean = value => assert.doesNotMatch(JSON.stringify(value), /SECRET-MARKER|KeyQ|"text"|"key"/);
  clean(session.snapshot());
  await assert.rejects(submit(text, text.text), error => {
    assert.equal(error.message, "BAD_ACTOR");
    clean(error.message);
    return true;
  });
  clean(await submit({...text, ignored: text.text}));
  session.onWorkerClosed(text.text);
  assert.equal(session.snapshot().closedReason, "OTHER");
  assert.deepEqual(await first, {id: 1, code: "UNKNOWN", reason: "OTHER"});
  clean(await second);
  clean(session.snapshot());
});

const certificateSha256 = "a1".repeat(32);
const targetRecord = {alias: "Desk", host: "desk.example", certificateSha256};
const policy = {allowHosts: ["desk.example"], allowCidrs: ["192.0.2.0/24"]};

test("resolves the validated name once at connection time and dials the first checked address", async () => {
  const {session} = fixture({ready: false, send(message) {
    assert.deepEqual(message, {type: "connect", host: "192.0.2.10", port: 3389, certificateSha256});
    session.onWorkerMessage({type: "status", state: "auth_required"});
  }});
  const {target} = await validateRdpTarget(targetRecord, {policy, resolve: () => ["192.0.2.9"]});
  let calls = 0;
  const connection = session.connect(target, {policy, resolve(host) {
    assert.equal(host, "desk.example");
    calls++;
    return ["192.0.2.10", "192.0.2.11"];
  }});
  assert.equal(await session.connect(target, {policy}), "CONNECT_FAILED");
  assert.equal(await connection, "AUTH_REQUIRED");
  assert.equal(calls, 1);
  assert.equal(session.snapshot().connectionState, "AUTH_REQUIRED");
  assert.doesNotMatch(JSON.stringify(session.snapshot()), /desk\.example|192\.0\.2|a1a1/);
  assert.equal(session.snapshot().ready, false);
});

test("denies changed DNS answers even when an allowed address appears first", async () => {
  const {target} = await validateRdpTarget(targetRecord, {policy, resolve: () => ["192.0.2.9"]});
  const {session, sent} = fixture({ready: false});
  assert.equal(await session.connect(target, {policy, resolve: () => ["192.0.2.9", "::ffff:127.0.0.1"]}),
    "ADDRESS_NOT_ALLOWED");
  assert.deepEqual(sent, []);
  assert.equal(session.snapshot().connectionState, "ADDRESS_NOT_ALLOWED");
});

test("projects only fixed worker failure codes during pre-authentication", async () => {
  for (const code of ["ADDRESS_REQUIRED", "CONNECT_FAILED", "CONNECT_TIMEOUT",
    "PROTOCOL_REJECTED", "CERTIFICATE_MISMATCH"]) {
    const {session} = fixture({ready: false, send() {
      session.onWorkerMessage({type: "error", code});
      session.onWorkerMessage({type: "status", state: "auth_required"});
    }});
    assert.equal(await session.connect(targetRecord, {policy, resolve: () => ["192.0.2.9"]}), code);
    assert.equal(session.snapshot().connectionState, code);
  }
});

test("connection-time literals skip DNS and closure during DNS prevents a late worker send", async () => {
  const {session, sent} = fixture({ready: false});
  const literal = {...targetRecord, host: "192.0.2.9", port: 3390};
  const connection = session.connect(literal, {policy, resolve: assert.fail});
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(sent, [{type: "connect", host: literal.host, port: literal.port, certificateSha256}]);
  session.onWorkerClosed("WORKER_EXITED");
  assert.equal(await connection, "CONNECT_FAILED");

  const closing = fixture({ready: false});
  let respond;
  const pending = closing.session.connect(targetRecord, {policy, resolve: () => new Promise(resolve => { respond = resolve; })});
  closing.session.onWorkerClosed("STOPPED");
  assert.equal(await pending, "CONNECT_FAILED");
  respond(["192.0.2.9"]);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(closing.sent, []);
});

const authRequired = {type: "status", state: "auth_required"};

for (const {name, actions, expected, events} of [
  {name: "session close while connecting", actions: ["close"], expected: "CONNECT_FAILED", events: ["connect_aborted"]},
  {name: "worker close while connecting", actions: ["exit"], expected: "CONNECT_FAILED", events: ["connect_aborted"]},
  {name: "close then result in the same turn", actions: ["close", "auth"], expected: "CONNECT_FAILED", events: ["connect_aborted"]},
  {name: "result then close in the same turn", actions: ["auth", "close"], expected: "AUTH_REQUIRED", events: []},
  {name: "success followed by a conflicting failure", actions: ["auth", "failure", "close"], expected: "AUTH_REQUIRED", events: []},
  {name: "failure followed by a conflicting success", actions: ["failure", "auth", "close"], expected: "CONNECT_TIMEOUT", events: []},
  {name: "worker close after authentication is required", actions: ["auth", "turn", "exit"], expected: "AUTH_REQUIRED", events: []}
]) {
  test(name, {timeout: 1000}, async () => {
    const seen = [];
    let sent;
    const connecting = new Promise(resolve => { sent = resolve; });
    const session = createRdpSession({channel: {send: sent}, onEvent: event => seen.push(event)});
    const connection = session.connect({...targetRecord, port: 44123}, {policy, resolve: () => ["192.0.2.9"]});
    await connecting;
    assert.equal(session.snapshot().connectionState, "CONNECTING");
    for (const action of actions) {
      if (action === "close") session.close();
      else if (action === "exit") session.onWorkerClosed("WORKER_EXITED");
      else if (action === "auth") session.onWorkerMessage(authRequired);
      else if (action === "failure") session.onWorkerMessage({type: "error", code: "CONNECT_TIMEOUT"});
      else await connection;
    }
    assert.equal(await connection, expected);
    assert.equal(session.snapshot().connectionState, expected);
    assert.equal(session.snapshot().closed, true);
    assert.equal(session.snapshot().pending, 0);
    assert.deepEqual(seen, [
      {type: "connect_started"},
      ...events.map(type => ({type})),
      {type: "connect_settled", code: expected}
    ]);
    assert.doesNotMatch(JSON.stringify(seen), /desk\.example|192\.0\.2\.9|44123|a1a1|Desk/);
  });
}

for (const message of [
  {type: "status", state: "SECRET-MARKER"},
  {type: "error", code: "SECRET-MARKER"}
]) {
  test(`invalid worker ${message.type} fails closed with fixed words`, {timeout: 1000}, async t => {
    const logs = ["log", "info", "warn", "error", "debug"].map(method =>
      t.mock.method(console, method, () => {}));
    const seen = [];
    const session = createRdpSession({
      channel: {send() {
        session.onWorkerMessage(message);
        session.onWorkerMessage(authRequired);
      }},
      onEvent: event => seen.push(event)
    });
    assert.equal(await session.connect(targetRecord, {policy, resolve: () => ["192.0.2.9"]}), "BAD_FRAME");
    assert.equal(session.snapshot().closedReason, "BAD_FRAME");
    assert.deepEqual(seen, [{type: "connect_started"}, {type: "connect_settled", code: "BAD_FRAME"}]);
    assert.doesNotMatch(JSON.stringify(session.snapshot()), /SECRET-MARKER/);
    assert.deepEqual(logs.map(log => log.mock.callCount()), [0, 0, 0, 0, 0]);
  });
}
