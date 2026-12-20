import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {EventEmitter, once} from "node:events";
import {chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile, truncate} from "node:fs/promises";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";
import {duplexPair} from "node:stream";
import {test} from "node:test";
import {Kind, FrameDecoder, encodeFrame} from "../worker-protocol/codec.mjs";
import {serveFakeWorker} from "./fake_worker.mjs";
import {withVerifiedFrame} from "./rdp_frame_spool.mjs";
import {openRdpSession} from "./rdp_session_link.mjs";
import {createRdpWorkerSupervisor, rdpWorkerBudget} from "./rdp_worker_supervisor.mjs";
import {validateControl} from "./rdp_worker_protocol.mjs";

const build = "a".repeat(64);

async function setup(t, mode, directory = undefined) {
  directory ??= await mkdtemp(join(tmpdir(), "rdp-v1-"));
  const listeners = new Map();
  let fixture, spawnedBudget, currentChild;
  const supervisor = createRdpWorkerSupervisor({
    directory, executable: process.execPath, buildSha256: build, hashFile: async () => build, killMs: 100,
    createWorkerServer(listener) {
      const server = new EventEmitter();
      server.listen = (path, ready) => {
        server.path = path;
        listeners.set(path, listener);
        void writeFile(path, "").then(() => {
          server.listening = true;
          ready();
        }, error => server.emit("error", error));
      };
      server.close = done => {
        listeners.delete(server.path);
        void rm(server.path).then(() => done(), done);
      };
      return server;
    },
    spawnChild(_executable, [path], {budget}) {
      spawnedBudget = budget;
      const child = new EventEmitter();
      const [core, worker] = duplexPair();
      fixture = worker;
      currentChild = child;
      let exitCode = 0, exitSignal;
      child.crash = () => { exitCode = 7; worker.destroy(); };
      child.kill = signal => { exitSignal = signal; worker.destroy(); };
      worker.once("close", () => child.emit("close", exitSignal ? null : exitCode, exitSignal));
      serveFakeWorker(worker, mode, path);
      queueMicrotask(() => listeners.get(path)(core));
      return child;
    }
  });
  t.after(async () => {
    await supervisor.shutdown();
    await rm(directory, {recursive: true, force: true});
  });
  return {supervisor, peer: () => fixture, child: () => currentChild, budget: () => spawnedBudget};
}

test("capture and spool APIs deliver only metadata through the supervisor and session", {timeout: 2000}, async t => {
  const {supervisor} = await setup(t, "echo");
  const arrived = new EventEmitter();
  const {handle, session} = await openRdpSession({supervisor, member: "m", target: "t",
    onFrame: frame => arrived.emit("frame", frame)});
  const delivery = once(arrived, "frame");
  handle.send({type: "capture", format: "png", revision: 1});
  const [frame] = await delivery;
  assert.deepEqual(Object.keys(frame).sort(),
    ["bytes", "capturedAt", "damage", "format", "height", "revision", "sha256", "spool", "type", "width"]);
  assert.deepEqual(Object.keys(frame.spool).sort(), ["byteLength", "id", "mediaType", "ownerGeneration", "sha256"]);
  assert.deepEqual(frame.damage, {x: 0, y: 0, width: 4, height: 2});
  assert.equal(session.snapshot().ready, true);
  const directory = join(dirname(handle.socketPath), "frames");
  const path = join(directory, frame.spool.id);
  assert.equal((await stat(directory)).mode & 0o777, 0o700);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  const saved = await withVerifiedFrame(frame, png => png);
  assert.equal(saved.length, frame.bytes);
  assert.equal(createHash("sha256").update(saved).digest("hex"), frame.sha256);
  assert.deepEqual(saved.subarray(0, 8), Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  await assert.rejects(readFile(path), {code: "ENOENT"});
  await assert.rejects(withVerifiedFrame(frame, assert.fail), {code: "BAD_CONTROL"});
});

for (const corrupt of ["truncated", "oversized", "wrong-digest", "wrong-mode", "stale-generation"]) {
  test(`spool verification refuses ${corrupt} before delivery`, {timeout: 2000}, async t => {
    const {supervisor, peer} = await setup(t, "echo");
    const handle = await supervisor.start("m", "t");
    const arrived = new EventEmitter();
    handle.subscribe(({value}) => arrived.emit("frame", value));
    const delivery = once(arrived, "frame");
    handle.send({type: "capture", format: "png"});
    const [frame] = await delivery;
    const path = join(dirname(handle.socketPath), "frames", frame.spool.id);
    if (corrupt === "stale-generation") {
      const stale = encodeFrame({version: 1, kind: Kind.EVENT, flags: 0, id: 0n, generation: 0n, deadline: 0n},
        Buffer.from('{"event":"error","data":{"code":"BAD_FRAME"}}'));
      peer().write(stale);
      const next = once(arrived, "frame");
      handle.send({type: "capture", format: "png"});
      const [current] = await next;
      assert.equal(current.type, "frame");
      assert.notEqual(current.spool.id, frame.spool.id);
      assert.equal(current.spool.ownerGeneration, frame.spool.ownerGeneration);
      await handle.close();
      await assert.rejects(readFile(path), {code: "ENOENT"});
      const replacement = await supervisor.start("m", "t");
      assert.notEqual(replacement.socketPath, handle.socketPath);
      replacement.subscribe(({value}) => arrived.emit("frame", value));
      const fresh = once(arrived, "frame");
      replacement.send({type: "capture", format: "png"});
      const [newFrame] = await fresh;
      assert.equal(newFrame.spool.id, frame.spool.id);
      assert.ok(BigInt(newFrame.spool.ownerGeneration) > BigInt(frame.spool.ownerGeneration));
      await assert.rejects(withVerifiedFrame(frame, assert.fail), {code: "BAD_CONTROL"});
      return;
    }
    if (corrupt === "truncated") await truncate(path, frame.bytes - 1);
    if (corrupt === "oversized") await truncate(path, frame.bytes + 1);
    if (corrupt === "wrong-digest") await writeFile(path, Buffer.alloc(frame.bytes));
    if (corrupt === "wrong-mode") await chmod(path, 0o644);
    await assert.rejects(withVerifiedFrame(frame, assert.fail), {code: "BAD_CONTROL"});
    await assert.rejects(readFile(path), {code: "ENOENT"});
  });
}

test("a duplicate terminal frame retires the stream without a second capture event", {timeout: 2000}, async t => {
  const {supervisor, peer} = await setup(t, "echo");
  const handle = await supervisor.start("m", "t");
  const observed = new EventEmitter();
  const received = [];
  handle.subscribe(({value}) => { received.push(value); observed.emit("frame", value); });
  const capture = once(observed, "frame");
  handle.send({type: "capture", format: "png"});
  const [frame] = await capture;
  peer().write(encodeFrame({version: 1, kind: Kind.RESPONSE, flags: 0, id: 1n,
    generation: BigInt(frame.spool.ownerGeneration), deadline: 0n}, Buffer.from('{"status":"BAD_FRAME"}')));
  assert.equal(await handle.closed, "BAD_FRAME");
  assert.deepEqual(received, [frame]);
});

test("inline frame bytes fail the v1 capture schema before reaching a subscriber", {timeout: 2000}, async t => {
  const {supervisor} = await setup(t, "bad-capture");
  const handle = await supervisor.start("m", "t");
  const received = [];
  handle.subscribe(frame => received.push(frame));
  handle.send({type: "capture", format: "png"});
  assert.equal(await handle.closed, "BAD_FRAME");
  assert.deepEqual(received, []);
});

test("closed control vocabulary rejects credential and unknown fields, including inline capture pixels", () => {
  for (const message of [{type: "capture", format: "png", pixels: "inline"},
    {type: "connect", host: "192.0.2.1", port: 3389, certificateSha256: build, password: "test"},
    {type: "capture", format: "png", revision: 0}, {type: "secret"}]) {
    assert.throws(() => validateControl(message), {message: "BAD_CONTROL", code: "BAD_CONTROL"});
  }
  const bytes = encodeFrame({version: 1, kind: Kind.REQUEST, flags: 0, id: 1n, generation: 1n, deadline: 1n},
    Buffer.from('{"operation":"capture","args":{"format":"png"}}'));
  for (let split = 0; split <= bytes.length; split++) {
    const seen = [];
    const decoder = new FrameDecoder();
    decoder.feed(bytes.subarray(0, split), frame => seen.push(frame));
    decoder.feed(bytes.subarray(split), frame => seen.push(frame));
    decoder.finish();
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0].payload, {operation: "capture", args: {format: "png"}});
  }
});


test("revision polling returns no handle and a damage capture contains only the cropped PNG", async t => {
  const {supervisor} = await setup(t, "echo");
  const handle = await supervisor.start("m", "t");
  const arrivals = new EventEmitter();
  handle.subscribe(({value}) => arrivals.emit("message", value));
  const unchanged = once(arrivals, "message");
  handle.send({type: "capture", format: "png", since_revision: 1});
  assert.deepEqual((await unchanged)[0], {type: "capture_result", code: "NOT_MODIFIED"});
  assert.deepEqual(await readdir(join(dirname(handle.socketPath), "frames")), []);
  const changed = once(arrivals, "message");
  handle.send({type: "capture", format: "png", since_revision: 0, damage_only: true});
  const [frame] = await changed;
  assert.deepEqual([frame.width, frame.height], [4, 2]);
  assert.deepEqual(frame.region, {x: 1, y: 0, width: 2, height: 1});
  await withVerifiedFrame(frame, png => assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [2, 1]));
});

test("input epochs cross the Node link and worker replies stay in submission order", async t => {
  const {supervisor} = await setup(t, "echo");
  const arrivals = new EventEmitter();
  const {session, handle} = await openRdpSession({supervisor, member: "m", target: "t",
    onFrame: frame => arrivals.emit("frame", frame)});
  const first = once(arrivals, "frame");
  handle.send({type: "capture", format: "png"});
  await first;
  const message = {type: "input_text", text: "test"};
  const ai = session.submit({actor: "ai", epoch: 0, message});
  session.requestHuman();
  assert.equal((await ai).code, "UNKNOWN");
  assert.equal((await session.submit({actor: "ai", epoch: 0, message})).reason, "NOT_CONTROLLER");
  assert.equal((await session.submit({actor: "human", epoch: 1, message})).code, "DELIVERED");
  session.returnControl();
  assert.equal((await session.submit({actor: "ai", epoch: 2, message})).code, "DELIVERED");
  await session.close();
  assert.equal(session.snapshot().owner, null);
});

test("a takeover discards a credit-queued old-owner input before sending the barrier", async t => {
  const {supervisor, peer} = await setup(t, "echo-one-credit");
  const events = new EventEmitter();
  const {session, handle} = await openRdpSession({supervisor, member: "m", target: "t",
    onFrame: frame => events.emit("capture", frame)});
  const captured = once(events, "capture");
  handle.send({type: "capture", format: "png"});
  const [frame] = await captured;
  const old = session.submit({actor: "ai", epoch: 0, message: {type: "input_text", text: "dropped"}});
  session.requestHuman();
  const fresh = session.submit({actor: "human", epoch: 1, message: {type: "input_text", text: "allowed"}});
  peer().write(encodeFrame({version: 1, kind: Kind.CREDIT, flags: 0, id: 0n,
    generation: BigInt(frame.spool.ownerGeneration), deadline: 0n}, Buffer.from('{"frames":"2","bytes":"8192"}')));
  assert.equal((await old).code, "UNKNOWN");
  assert.equal((await fresh).code, "DELIVERED");
});

for (const termination of ["normal", "crash", "SIGKILL"]) {
  test(`supervisor reaps the worker and its unconsumed spool after ${termination}`, async t => {
    const {supervisor, child, budget} = await setup(t, "echo");
    const handle = await supervisor.start("m", "t");
    assert.deepEqual(budget(), rdpWorkerBudget());
    const arrivals = new EventEmitter();
    handle.subscribe(({value}) => arrivals.emit("frame", value));
    const captured = once(arrivals, "frame");
    handle.send({type: "capture", format: "png"});
    const [frame] = await captured;
    const directory = dirname(handle.socketPath);
    const spool = join(directory, "frames", frame.spool.id);
    assert.ok((await stat(spool)).isFile());
    const exited = once(child(), "close");
    if (termination === "normal") await handle.close();
    else if (termination === "SIGKILL") child().kill("SIGKILL");
    else child().crash();
    assert.deepEqual(await exited, termination === "SIGKILL" ? [null, "SIGKILL"] :
      [termination === "normal" ? 0 : 7, undefined]);
    assert.equal(await handle.closed, termination === "normal" ? "STOPPED" : "WORKER_EXITED");
    for (const path of [spool, handle.socketPath, directory]) await assert.rejects(stat(path), {code: "ENOENT"});
  });
}

test("Core startup reaps an abandoned fake-worker spool and preserves live Core directories", async t => {
  const directory = await mkdtemp(join(tmpdir(), "rdp-v1-restart-"));
  const first = await setup(t, "echo", directory);
  const handle = await first.supervisor.start("m", "target");
  const live = dirname(handle.socketPath);
  const boot = (await readFile("/proc/sys/kernel/random/boot_id", "utf8")).slice(0, 8);
  const orphan = join(directory, `r-${process.pid}-0-${boot}-Aa1234`);
  await mkdir(orphan, {mode: 0o700});
  await mkdir(join(orphan, "frames"), {mode: 0o700});
  const arrived = new EventEmitter();
  handle.subscribe(({value}) => arrived.emit("frame", value));
  const captured = once(arrived, "frame");
  handle.send({type: "capture", format: "png"});
  const [frame] = await captured;
  const png = await readFile(join(live, "frames", frame.spool.id));
  await writeFile(join(orphan, "frames", frame.spool.id), png, {mode: 0o600});
  await writeFile(join(orphan, "w.sock"), "");
  const replacement = await setup(t, "echo", directory);
  await replacement.supervisor.initialize();
  await assert.rejects(stat(orphan), {code: "ENOENT"});
  assert.ok((await stat(live)).isDirectory());
  await first.supervisor.shutdown();
  assert.deepEqual(await readdir(directory), []);
});


test("ten workers reserve separate budgets and the eleventh cannot evict one", async t => {
  const {supervisor} = await setup(t, "echo");
  const workers = await Promise.all(Array.from({length: 10}, (_, index) => supervisor.start(`member-${index}`, "t")));
  assert.equal(new Set(workers.map(handle => handle.socketPath)).size, 10);
  await assert.rejects(supervisor.start("overflow", "t"), {code: "CAPACITY"});
  await Promise.all(workers.map(async handle => {
    const event = new EventEmitter();
    handle.subscribe(({value}) => event.emit("frame", value));
    const received = once(event, "frame");
    handle.send({type: "capture", format: "png"});
    const [frame] = await received;
    assert.equal(frame.type, "frame");
    await withVerifiedFrame(frame, png => assert.equal(png.length, frame.bytes));
  }));
  await supervisor.shutdown();
  assert.deepEqual(await Promise.all(workers.map(handle => handle.closed)), Array(10).fill("SHUTDOWN"));
});
