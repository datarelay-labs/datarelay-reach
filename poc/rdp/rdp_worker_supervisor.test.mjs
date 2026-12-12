import test from "node:test";
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdtemp, readdir, rm, stat} from "node:fs/promises";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
import {writeFile} from "node:fs/promises";
import {createRdpWorkerSupervisor, sha256File} from "./rdp_worker_supervisor.mjs";

const fixture = fileURLToPath(new URL("./fake_worker.mjs", import.meta.url));
const buildSha256 = "a".repeat(64);
const member = "member-one";
const target = "registered-target";

function clock() {
  let time = 0;
  const pending = new Map();
  return {
    setTimeout(fn, delay) {
      const id = Symbol();
      pending.set(id, {fn, at: time + delay});
      return id;
    },
    clearTimeout: id => pending.delete(id),
    advance(ms) {
      const end = time + ms;
      for (;;) {
        const next = [...pending].sort(([, a], [, b]) => a.at - b.at)[0];
        if (!next || next[1].at > end) break;
        const [id, {fn, at}] = next;
        time = at;
        pending.delete(id);
        fn();
      }
      time = end;
    }
  };
}

async function setup(t, mode = "ready", options = {}) {
  const directory = await mkdtemp(join(tmpdir(), "nr1a-"));
  const timers = clock();
  const launched = [];
  let resolveSpawn;
  const spawned = new Promise(resolve => { resolveSpawn = resolve; });
  const supervisor = createRdpWorkerSupervisor({
    directory, executable: process.execPath, buildSha256, timers, hashFile: async () => buildSha256,
    helloMs: 20, idleMs: 40, lifetimeMs: 100, killMs: 5,
    spawnChild(executable, args, config) {
      const child = spawn(executable, [fixture, mode, ...args], config);
      launched.push({child, args, config});
      resolveSpawn(child);
      return child;
    },
    ...options
  });
  t.after(async () => {
    const shutdown = supervisor.shutdown();
    timers.advance(5);
    await shutdown;
    await rm(directory, {recursive: true, force: true});
  });
  return {supervisor, directory, timers, launched, spawned};
}

test("start coalesces racing calls and spawns with only socket argv and an empty environment", async t => {
  const {supervisor, directory, launched} = await setup(t);
  const first = supervisor.start(member, target);
  assert.equal(supervisor.start(member, target), first);
  const worker = await first;
  assert.equal(launched.length, 1);
  assert.deepEqual(launched[0].args, [worker.socketPath]);
  assert.deepEqual(launched[0].config.env, {});
  assert.equal(worker.socketPath.includes(member), false);
  assert.equal((await stat(dirname(worker.socketPath))).mode & 0o777, 0o700);
  assert.equal((await stat(worker.socketPath)).mode & 0o777, 0o600);
  await supervisor.shutdown();
  assert.deepEqual(await readdir(directory), []);
  await assert.rejects(supervisor.start(member, target), {code: "SUPERVISOR_CLOSED"});
});

test("missing hello times out and releases the slot", async t => {
  const {supervisor, directory, timers, spawned} = await setup(t, "silent");
  const start = supervisor.start(member, target);
  const failure = assert.rejects(start, {code: "HELLO_TIMEOUT"});
  await spawned;
  timers.advance(20);
  await failure;
  assert.deepEqual(await readdir(directory), []);
});

test("a mismatched build digest fails the handshake", async t => {
  const {supervisor, directory} = await setup(t, "wrong-build");
  await assert.rejects(supervisor.start(member, target), {code: "BAD_HELLO"});
  assert.deepEqual(await readdir(directory), []);
});

test("idle expiry and absolute expiry close workers despite activity", async t => {
  const {supervisor, directory, timers} = await setup(t);
  const idle = await supervisor.start(member, target);
  timers.advance(39);
  idle.touch();
  timers.advance(39);
  idle.touch();
  timers.advance(22);
  await idle.closed;
  assert.equal(await idle.closed, "LIFETIME_EXPIRED");
  const second = await supervisor.start(member, target);
  timers.advance(40);
  assert.equal(await second.closed, "IDLE_EXPIRED");
  assert.deepEqual(await readdir(directory), []);
});

test("stop escalates to SIGKILL for the spawned child", async t => {
  const {supervisor, timers, launched} = await setup(t, "ignore-term");
  await supervisor.start(member, target);
  const child = launched[0].child;
  const stopping = supervisor.stop(member, target);
  timers.advance(5);
  await stopping;
  assert.equal(child.signalCode, "SIGKILL");
});

test("a crashed child is reclaimed before a new start", async t => {
  const {supervisor, directory, launched} = await setup(t, "crash");
  const first = await supervisor.start(member, target);
  launched[0].child.kill("SIGKILL");
  assert.equal(await first.closed, "WORKER_EXITED");
  assert.deepEqual(await readdir(directory), []);
  const second = await supervisor.start(member, target);
  assert.notEqual(second.socketPath, first.socketPath);
});

test("member socket directories are isolated and starting workers count toward both caps", async t => {
  const {supervisor} = await setup(t, "ready", {capacity: 2, memberCapacity: 1});
  const first = supervisor.start(member, target);
  await assert.rejects(supervisor.start(member, "other"), {code: "MEMBER_CAPACITY"});
  const second = supervisor.start("member-two", target);
  await assert.rejects(supervisor.start("member-three", target), {code: "CAPACITY"});
  assert.notEqual(dirname((await first).socketPath), dirname((await second).socketPath));
});

test("sha256File digests a file by streaming it", async t => {
  const directory = await mkdtemp(join(tmpdir(), "nr1a-"));
  t.after(() => rm(directory, {recursive: true, force: true}));
  const path = join(directory, "binary");
  await writeFile(path, "pinned worker bytes");
  assert.equal(await sha256File(path), createHash("sha256").update("pinned worker bytes").digest("hex"));
});

test("an executable whose bytes differ from the pinned build digest is never spawned", async t => {
  const {supervisor, launched} = await setup(t, "ready", {hashFile: async () => "c".repeat(64)});
  await assert.rejects(supervisor.start(member, target), {code: "BAD_BINARY"});
  assert.equal(launched.length, 0);
});

test("the pinned digest is checked against the real executable file by default", async t => {
  const {supervisor, launched} = await setup(t, "ready", {hashFile: undefined});
  await assert.rejects(supervisor.start(member, target), {code: "BAD_BINARY"});
  assert.equal(launched.length, 0);
});
