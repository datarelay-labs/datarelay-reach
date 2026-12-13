import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {EventEmitter, once} from "node:events";
import {chmod, mkdtemp, readFile, rm, stat, writeFile, truncate} from "node:fs/promises";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";
import {duplexPair} from "node:stream";
import {test} from "node:test";
import {Kind, FrameDecoder, encodeFrame} from "../worker-protocol/codec.mjs";
import {serveFakeWorker} from "./fake_worker.mjs";
import {withVerifiedFrame} from "./rdp_frame_spool.mjs";
import {openRdpSession} from "./rdp_session_link.mjs";
import {createRdpWorkerSupervisor} from "./rdp_worker_supervisor.mjs";
import {validateControl} from "./rdp_worker_protocol.mjs";

const build = "a".repeat(64);

async function setup(t, mode) {
  const directory = await mkdtemp(join(tmpdir(), "rdp-v1-"));
  let accept, fixture;
  const supervisor = createRdpWorkerSupervisor({
    directory, executable: process.execPath, buildSha256: build, hashFile: async () => build, killMs: 100,
    createWorkerServer(listener) {
      accept = listener;
      const server = new EventEmitter();
      server.listen = (path, ready) => {
        server.path = path;
        void writeFile(path, "").then(() => {
          server.listening = true;
          ready();
        }, error => server.emit("error", error));
      };
      server.close = done => { void rm(server.path).then(() => done(), done); };
      return server;
    },
    spawnChild(_executable, [path]) {
      const child = new EventEmitter();
      const [core, worker] = duplexPair();
      fixture = worker;
      child.kill = () => { worker.destroy(); };
      worker.once("close", () => child.emit("close"));
      serveFakeWorker(worker, mode, path);
      queueMicrotask(() => accept(core));
      return child;
    }
  });
  t.after(async () => {
    await supervisor.shutdown();
    await rm(directory, {recursive: true, force: true});
  });
  return {supervisor, peer: () => fixture};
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
