import test from "node:test";
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdtemp, readdir, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {createRdpWorkerSupervisor} from "./rdp_worker_supervisor.mjs";
import {openRdpSession} from "./rdp_session_link.mjs";
import {validateRdpTarget} from "./rdp_target.mjs";

const fixture = fileURLToPath(new URL("./fake_worker.mjs", import.meta.url));
const buildSha256 = "a".repeat(64);
const text = value => ({type: "input_text", text: value});
const idle = {setTimeout: () => Symbol(), clearTimeout() {}};

async function setup(t, mode = "echo", options = {}) {
  const directory = await mkdtemp(join(tmpdir(), "nr2l-"));
  const supervisor = createRdpWorkerSupervisor({
    directory, executable: process.execPath, buildSha256, timers: idle, hashFile: async () => buildSha256, killMs: 50,
    spawnChild: (executable, args, config) => spawn(executable, [fixture, mode, ...args], config),
    ...options
  });
  t.after(async () => {
    await supervisor.shutdown();
    await rm(directory, {recursive: true, force: true});
  });
  return supervisor;
}

function frames() {
  const received = [];
  let wake;
  return {
    received,
    onFrame(frame) {
      received.push(frame);
      wake?.();
    },
    async next(count) {
      while (received.length < count) await new Promise(resolve => { wake = resolve; });
    }
  };
}

test("the first worker frame opens the session and inputs settle in order against the real supervisor socket", async t => {
  const supervisor = await setup(t);
  const seen = frames();
  const {session, handle} = await openRdpSession({supervisor, member: "m", target: "t", onFrame: seen.onFrame});
  handle.send({type: "capture", format: "png"});
  await seen.next(1);
  assert.equal(seen.received[0].width, 4);
  assert.equal(seen.received[0].spool.mediaType, "image/png");
  assert.equal(Object.hasOwn(seen.received[0], "pixels"), false);
  assert.equal(session.snapshot().ready, true);

  const first = session.submit({actor: "ai", epoch: 0, message: text("one")});
  const second = session.submit({actor: "ai", epoch: 0, message: text("FAIL")});
  assert.deepEqual(await first, {id: 1, code: "DELIVERED"});
  assert.deepEqual(await second, {id: 2, code: "UNKNOWN"});
  assert.deepEqual(await session.submit({actor: "ai", epoch: 0, message: {type: "input_pointer", action: "move", x: 4, y: 1}}),
    {ok: false, code: "REJECTED", reason: "OUT_OF_BOUNDS"});
});

test("control moves to the human, a late AI result is consumed, and the human's input settles on its own result", async t => {
  const supervisor = await setup(t);
  const seen = frames();
  const {session, handle} = await openRdpSession({supervisor, member: "m", target: "t", onFrame: seen.onFrame});
  handle.send({type: "capture", format: "png"});
  await seen.next(1);
  const ai = session.submit({actor: "ai", epoch: 0, message: text("FAIL")});
  session.requestHuman();
  assert.deepEqual(await ai, {id: 1, code: "UNKNOWN"});
  const human = session.submit({actor: "human", epoch: 1, message: text("hello")});
  assert.deepEqual(await human, {id: 2, code: "DELIVERED"});
  assert.equal(session.snapshot().closedReason, null);
  assert.equal(typeof handle.closed.then, "function");
});

test("stopping the worker closes the session with the supervisor's reason and refuses later input", async t => {
  const supervisor = await setup(t);
  const seen = frames();
  const {session, handle} = await openRdpSession({supervisor, member: "m", target: "t", onFrame: seen.onFrame});
  handle.send({type: "capture", format: "png"});
  await seen.next(1);
  await supervisor.stop("m", "t");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(session.snapshot().closedReason, "STOPPED");
  assert.deepEqual(await session.submit({actor: "ai", epoch: 0, message: text("x")}),
    {ok: false, code: "REJECTED", reason: "NOT_READY"});
});

test("worker input, frames, control, capacity and closure stay within the member and target", async t => {
  const logs = ["log", "info", "warn", "error", "debug"].map(method =>
    t.mock.method(console, method, () => {}));
  const supervisor = await setup(t, "echo", {capacity: 3, memberCapacity: 2});
  const first = {member: "member-alpha-private", target: "desk-shared-private"};
  const second = {member: "member-beta-private", target: first.target};
  const third = {...first, target: "desk-alpha-private"};
  const endpoints = await Promise.all([first, second, third].map(async identity => {
    const seen = frames();
    const opened = await openRdpSession({supervisor, ...identity, onFrame: seen.onFrame});
    opened.handle.send({type: "capture", format: "png"});
    await seen.next(1);
    return {...opened, seen};
  }));
  const [a, b, other] = endpoints;
  assert.equal(new Set(endpoints.map(({handle}) => handle)).size, 3);
  const paths = endpoints.map(({handle}) => handle.socketPath);
  assert.equal(new Set(paths.map(dirname)).size, 3);
  for (const path of paths) {
    for (const marker of [first.member, second.member, first.target, third.target]) {
      assert.equal(path.includes(marker), false);
    }
  }

  a.session.requestHuman();
  assert.deepEqual(await a.session.submit({actor: "ai", epoch: 0, message: text("stale input")}),
    {ok: false, code: "REJECTED", reason: "NOT_CONTROLLER"});
  assert.throws(() => a.handle.subscribe(b.seen.onFrame),
    {message: "BAD_SUBSCRIBER", code: "BAD_SUBSCRIBER"});
  assert.throws(() => a.handle.send({...text("misrouted input"), ...second, host: "192.0.2.19"}),
    {message: "BAD_CONTROL", code: "BAD_CONTROL"});

  // Only A requests a second frame. B's own input must still settle on its worker.
  const inputA = a.session.submit({actor: "human", epoch: 1, message: text("FAIL")});
  const inputB = b.session.submit({actor: "ai", epoch: 0, message: text("deliver")});
  a.handle.send({type: "capture", format: "png"});
  await a.seen.next(2);
  assert.deepEqual(await inputA, {id: 1, code: "UNKNOWN"});
  assert.deepEqual(await inputB, {id: 1, code: "DELIVERED"});
  assert.deepEqual(endpoints.map(({seen}) => seen.received.length), [2, 1, 1]);
  assert.equal(other.session.snapshot().closedReason, null);

  await assert.rejects(supervisor.start(first.member, "over-capacity-private"),
    {message: "CAPACITY", code: "CAPACITY"});
  await supervisor.stop(first.member, first.target);
  assert.equal(await a.handle.closed, "STOPPED");
  assert.equal(a.session.snapshot().closedReason, "STOPPED");
  assert.throws(() => a.handle.send(text(second.member)), {message: "WORKER_CLOSED", code: "WORKER_CLOSED"});
  await assert.rejects(supervisor.start(second.member, ""), {message: "BAD_IDENTITY", code: "BAD_IDENTITY"});
  for (const {session} of [b, other]) {
    assert.equal(session.snapshot().closedReason, null);
    assert.equal((await session.submit({actor: "ai", epoch: 0, message: text("still open")})).code, "DELIVERED");
  }
  assert.deepEqual(logs.map(log => log.mock.callCount()), [0, 0, 0, 0, 0]);
});

test("capture replies before subscription wait in the backlog in request order", async t => {
  const supervisor = await setup(t);
  const handle = await supervisor.start("m", "t");
  handle.send({type: "capture", format: "png"});
  handle.send({type: "capture", format: "png"});
  await new Promise(resolve => setTimeout(resolve, 100));
  const received = [];
  handle.subscribe(frame => received.push(frame));
  assert.deepEqual(received.map(({kind, value}) => [kind, value.spool.id]), [
    ["control", "0000000000000001"], ["control", "0000000000000002"]
  ]);
});

test("a worker that talks without end before anyone subscribes is closed", async t => {
  const supervisor = await setup(t, "flood");
  const handle = await supervisor.start("m", "t");
  assert.equal(await handle.closed, "BAD_FRAME");
});

test("the handle refuses a second subscriber, an invalid message and a send after close", async t => {
  const supervisor = await setup(t);
  const handle = await supervisor.start("m", "t");
  handle.subscribe(() => {});
  assert.throws(() => handle.subscribe(() => {}), {code: "BAD_SUBSCRIBER"});
  assert.throws(() => handle.send({type: "input_text", text: ""}), {code: "BAD_CONTROL"});
  assert.throws(() => handle.send({type: "input_text", text: "ok", extra: 1}), {code: "BAD_CONTROL"});
  await supervisor.stop("m", "t");
  assert.throws(() => handle.send(text("late")), {code: "WORKER_CLOSED"});
});

for (const code of ["auth_required", "ADDRESS_REQUIRED", "CONNECT_FAILED", "CONNECT_TIMEOUT",
  "PROTOCOL_REJECTED", "CERTIFICATE_MISMATCH"]) {
  test(`pre-authentication worker reply ${code} reaches the session over the supervisor socket`, {timeout: 5000}, async t => {
    const supervisor = await setup(t, `connect:${code}`);
    const policy = {allowHosts: null, allowCidrs: ["192.0.2.0/24"]};
    const resolve = () => ["192.0.2.9"];
    const {target: validatedTarget} = await validateRdpTarget({
      alias: "Desk", host: "desk.example", certificateSha256: "b".repeat(64)
    }, {resolve, policy});
    const {session, connection} = await openRdpSession({
      supervisor, member: "m", target: "t", validatedTarget, resolve, policy
    });
    const expected = code === "auth_required" ? "AUTH_REQUIRED" : code;
    assert.equal(await connection, expected);
    assert.equal(session.snapshot().connectionState, expected);
    assert.equal(session.snapshot().ready, false);
  });
}

for (const [mode, expected, reason, close] of [
  ["hold", "CONNECT_FAILED", "STOPPED", "before"],
  ["exit", "CONNECT_FAILED", "WORKER_EXITED"],
  ["exit-nonzero", "CONNECT_FAILED", "WORKER_EXITED"],
  ["auth-exit", "AUTH_REQUIRED", "WORKER_EXITED"],
  ["auth-duplicate", "AUTH_REQUIRED", "STOPPED", "after"],
  ["CONNECT_TIMEOUT", "CONNECT_TIMEOUT", "STOPPED"],
  ["bad-status", "BAD_FRAME", "BAD_FRAME"],
  ["bad-error", "BAD_FRAME", "BAD_FRAME"]
]) {
  test(`pre-authentication ${mode} cleans up the supervised worker`, {timeout: 5000}, async t => {
    const activeTimers = new Set();
    const timers = {
      setTimeout() {
        const id = Symbol();
        activeTimers.add(id);
        return id;
      },
      clearTimeout(id) { activeTimers.delete(id); }
    };
    let child;
    const supervisor = await setup(t, `connect:${mode}`, {
      capacity: 1, timers,
      spawnChild(executable, args, config) {
        child = spawn(executable, [fixture, `connect:${mode}`, ...args], config);
        return child;
      }
    });
    const policy = {allowHosts: null, allowCidrs: ["192.0.2.0/24"]};
    const validatedTarget = {
      alias: "Desk", host: "192.0.2.9", port: 44123, certificateSha256: "b".repeat(64)
    };
    const events = [];
    const logs = ["log", "info", "warn", "error", "debug"].map(method =>
      t.mock.method(console, method, () => {}));
    const {session, handle, connection} = await openRdpSession({
      supervisor, member: "member-private", target: "desk-private", validatedTarget, policy,
      onEvent: event => events.push(event)
    });
    if (close === "before") {
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(session.snapshot().connectionState, "CONNECTING");
      await session.close();
    }
    assert.equal(await connection, expected);
    if (close === "after") await session.close();
    assert.equal(await handle.closed, reason);
    assert.equal(session.snapshot().connectionState, expected);
    assert.equal(session.snapshot().closedReason, reason);
    assert.equal(activeTimers.size, 0);
    assert.equal(child.listenerCount("error"), 0);
    if (mode === "exit" || mode === "exit-nonzero") assert.equal(child.exitCode, mode === "exit" ? 0 : 7);
    assert.deepEqual(await readdir(dirname(dirname(handle.socketPath))), []);
    assert.equal(events.filter(event => event.type === "connect_settled").length, 1);
    assert.doesNotMatch(JSON.stringify([events, session.snapshot()]),
      /PRIVATE-WIRE-MARKER|member-private|desk-private|192\.0\.2\.9|44123|bbbb/);
    assert.deepEqual(logs.map(log => log.mock.callCount()), [0, 0, 0, 0, 0]);
    const replacement = await supervisor.start("member-private", "desk-private");
    assert.notEqual(replacement, handle);
    await session.close();
    assert.equal(replacement.touch(), true);
  });
}

test("worker retirement cancels resolution before asynchronous cleanup finishes", {timeout: 1000}, async () => {
  let retire;
  let cleaned;
  let resolverSignal;
  let releaseResolver;
  const closing = new Promise(resolve => { retire = resolve; });
  const closed = new Promise(resolve => { cleaned = resolve; });
  const handle = {closing, closed, subscribe() {}, send: assert.fail, close: () => closed};
  const {session, connection} = await openRdpSession({
    supervisor: {start: async () => handle},
    member: "member-private", target: "desk-private",
    validatedTarget: {alias: "Desk", host: "desk.example", certificateSha256: "b".repeat(64)},
    policy: {allowHosts: null, allowCidrs: ["192.0.2.0/24"]},
    resolve(_host, options) {
      resolverSignal = options.signal;
      return new Promise(resolve => {
        releaseResolver = resolve;
        resolverSignal.addEventListener("abort", () => resolve(["192.0.2.9"]), {once: true});
      });
    }
  });
  try {
    assert.equal(session.snapshot().connectionState, "RESOLVING");
    retire("WORKER_EXITED");
    await Promise.resolve();
    assert.equal(resolverSignal.aborted, true);
    assert.equal(await connection, "CONNECT_FAILED");
    assert.equal(session.snapshot().closedReason, "WORKER_EXITED");
  } finally {
    releaseResolver(["192.0.2.9"]);
    cleaned("WORKER_EXITED");
  }
});
