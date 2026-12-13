import test from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {mkdtemp, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {serveSecretFixture} from "./fake_worker.mjs";
import {FrameDecoder} from "../worker-protocol/codec.mjs";
import * as protocol from "./rdp_worker_protocol.mjs";
import {createRdpWorkerSupervisor} from "./rdp_worker_supervisor.mjs";
import {openRdpSession} from "./rdp_session_link.mjs";

const credentials = {username: "User-3mpYn7", password: "Pass-Kp5vX8", domain: "Domain-Qw7k2J"};
const fixed = code => ({message: code, code});
const zeroed = buffer => buffer.every(byte => byte === 0);

test("SECRET round trips UTF-8 and JSON escapes at the field boundaries", () => {
  const value = {username: "é".repeat(128), password: "\\\"".repeat(256), domain: "x".repeat(255)};
  const frame = protocol.encodeSecret(value);
  assert.equal(frame.readUInt32BE(), frame.length - 4);
  assert.equal(frame[4], 3);
  assert.deepEqual(JSON.parse(frame.subarray(5)), value);
  assert.deepEqual(JSON.parse(protocol.encodeSecret({...value, domain: ""}).subarray(5)),
    {...value, domain: ""});
  const decoder = new FrameDecoder();
  assert.throws(() => decoder.feed(frame, assert.fail), fixed("BAD_MAGIC"));
  assert.throws(() => protocol.validateControl({type: "secret", ...value}), fixed("BAD_CONTROL"));
  protocol.wipe(frame);
  assert.ok(zeroed(frame));
});

test("SECRET rejects invalid shape, lengths, frame size and control characters with a fixed error", () => {
  const invalid = [
    null, {...credentials, extra: true}, {username: "x", password: "y"},
    {...credentials, username: ""}, {...credentials, password: ""},
    {...credentials, username: "é".repeat(129)}, {...credentials, password: "é".repeat(257)},
    {...credentials, domain: "é".repeat(128)}, {...credentials, domain: 1},
    {username: '"'.repeat(256), password: '"'.repeat(512), domain: '"'.repeat(255)},
    {...credentials, username: "\ud800"},
    ...Array.from({length: 65}, (_, i) => ({
      ...credentials, password: String.fromCodePoint(i < 32 ? i : 127 + i - 32)
    }))
  ];
  for (const value of invalid) assert.throws(() => protocol.encodeSecret(value), fixed("BAD_SECRET"));
  const almost = {username: '"'.repeat(256), password: '"'.repeat(512), domain: '"'.repeat(255)};
  const excess = 2 * 1023 + 5 + Buffer.byteLength(JSON.stringify({username: "", password: "", domain: ""})) - 2048;
  almost.domain = "x".repeat(excess) + '"'.repeat(255 - excess);
  assert.equal(protocol.encodeSecret(almost).length, 2048);
});

const digest = "a".repeat(64);
async function setup(t, mode, observe = false) {
  const directory = await mkdtemp(join(tmpdir(), "rdp-secret-"));
  let accept;
  const output = [];
  const supervisor = createRdpWorkerSupervisor({
    directory, executable: process.execPath, buildSha256: digest, hashFile: async () => digest,
    createWorkerServer(listener) {
      accept = listener;
      const server = new EventEmitter();
      server.listen = (path, ready) => {
        void writeFile(path, "").then(() => {
          server.listening = true;
          ready();
        }, error => server.emit("error", error));
        server.path = path;
      };
      server.close = done => { void rm(server.path).then(() => done(), done); };
      return server;
    },
    spawnChild() {
      const child = new EventEmitter();
      const node = new EventEmitter();
      const worker = new EventEmitter();
      node.destroy = () => {
        node.destroyed = true;
        worker.emit("close");
      };
      node.write = (bytes, done) => setImmediate(() => {
        try {
          if (node.destroyed) {
            done?.(new Error("CLOSED"));
            return;
          }
          worker.emit("data", Buffer.from(bytes));
          done?.();
        } catch (error) {
          output.push(String(error));
          done?.(error);
          node.emit("error", error);
        }
      });
      node.end = () => queueMicrotask(() => { node.emit("end"); child.emit("close"); });
      worker.end = () => {};
      worker.write = bytes => {
        output.push(bytes.toString("utf8"));
        setImmediate(() => {
          if (!node.destroyed) node.emit("data", bytes);
        });
      };
      child.kill = () => queueMicrotask(() => child.emit("close"));
      queueMicrotask(() => {
        accept(node);
        serveSecretFixture(worker, mode);

      });
      return child;
    }
  });
  t.after(async () => {
    await supervisor.shutdown();
    await rm(directory, {recursive: true, force: true});
  });
  const handle = await supervisor.start("member", "desk");
  const buffers = [];
  const wire = [];
  const events = [];
  const wrapped = {
    ...handle,
    sendSecret(buffer) {
      buffers.push(buffer);
      return handle.sendSecret(buffer);
    },
    subscribe(listener) {
      handle.subscribe(frame => {
        if (observe) wire.push(frame);
        listener(frame);
      });
    }
  };
  return {handle, buffers, wire, output, events, open: () => openRdpSession({
    supervisor: {start: async () => wrapped}, member: "member", target: "desk",
    validatedTarget: {alias: "Desk", host: "192.0.2.9", port: 3389, certificateSha256: digest},
    policy: {allowHosts: null, allowCidrs: ["192.0.2.0/24"]}, onEvent: event => events.push(event)
  })};
}

for (const [mode, result] of [
  ["ok", "ACTIVE"], ["auth-failed", "AUTH_FAILED"], ["restricted", "ACCOUNT_RESTRICTED"],
  ["limit", "SESSION_LIMIT"], ["server-disconnect", "DISCONNECTED_BY_SERVER"],
  ["cancelled", "CANCELLED"], ["timeout", "CONNECT_TIMEOUT"], ["failed", "CONNECT_FAILED"],
  ["pin", "CERTIFICATE_MISMATCH"], ["protocol", "PROTOCOL_REJECTED"],
  ["unimplemented", "NOT_IMPLEMENTED"]
]) {
  test(`session settles credentials with ${result} and never resends`, {timeout: 5000}, async t => {
    const {open, buffers} = await setup(t, mode);
    const {session, connection} = await open();
    assert.equal(await session.submitCredentials(credentials), "NOT_AUTHENTICATING");
    assert.equal(await connection, "AUTH_REQUIRED");
    const first = session.submitCredentials(credentials);
    assert.equal(session.snapshot().connectionState, "AUTHENTICATING");
    assert.equal(await session.submitCredentials(credentials), "AUTH_REQUIRED");
    assert.equal(await first, result);
    assert.equal(session.snapshot().connectionState, result);
    assert.equal(await session.submitCredentials(credentials), "AUTH_REQUIRED");
    assert.equal(buffers.length, 1);
    assert.ok(zeroed(buffers[0]));
  });
}

test("the supervisor refuses and wipes premature and second secrets", {timeout: 5000}, async t => {
  const {handle, open} = await setup(t, "second-secret");
  const early = protocol.encodeSecret(credentials);
  assert.throws(() => handle.sendSecret(early), fixed("NOT_AUTHENTICATING"));
  assert.ok(zeroed(early));
  const {session, connection} = await open();
  assert.equal(await connection, "AUTH_REQUIRED");
  const result = session.submitCredentials(credentials);
  const late = protocol.encodeSecret(credentials);
  assert.throws(() => handle.sendSecret(late), fixed("NOT_AUTHENTICATING"));
  assert.ok(zeroed(late));
  assert.equal(await result, "ACTIVE");
});

test("closing during authentication cancels the pending result", {timeout: 5000}, async t => {
  const {open, buffers} = await setup(t, "hold");
  const {session, connection} = await open();
  assert.equal(await connection, "AUTH_REQUIRED");
  const result = session.submitCredentials(credentials);
  assert.equal(session.snapshot().connectionState, "AUTHENTICATING");
  await session.close();
  assert.equal(await result, "CANCELLED");
  assert.ok(zeroed(buffers[0]));
});

test("a capture refusal leaves authentication in flight", async t => {
  const {open} = await setup(t, "hold");
  const {session, connection} = await open();
  assert.equal(await connection, "AUTH_REQUIRED");
  const result = session.submitCredentials(credentials);
  session.onWorkerMessage({type: "error", code: "NOT_READY"});
  assert.equal(session.snapshot().connectionState, "AUTHENTICATING");
  await session.close();
  assert.equal(await result, "CANCELLED");
});

test("credential markers stay out of exceptions, snapshots, events and observable worker output", {timeout: 5000}, async t => {
  const {open, handle, wire, events, output, buffers} = await setup(t, "echo-marker", true);
  const {session, connection} = await open();
  assert.equal(await connection, "AUTH_REQUIRED");
  let error;
  try {
    protocol.encodeSecret({...credentials, extra: credentials.password});
  } catch (caught) {
    error = caught;
  }
  assert.equal(error?.code, "BAD_SECRET");
  assert.equal(await session.submitCredentials(credentials), "AUTH_FAILED");
  await handle.close();
  const observable = JSON.stringify([
    session.snapshot(), events, wire, output, String(error),
    Object.getOwnPropertyNames(error).map(name => error[name])
  ]);
  for (const marker of Object.values(credentials)) assert.equal(observable.includes(marker), false);
  assert.deepEqual(events.filter(event => event.type === "credentials_submitted"), [{type: "credentials_submitted"}]);
  assert.equal(buffers.length, 1);
  assert.ok(zeroed(buffers[0]));
});
