import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {EventEmitter} from "node:events";
import {writeFileSync, renameSync} from "node:fs";
import {createConnection} from "node:net";
import {dirname, join} from "node:path";
import {pathToFileURL} from "node:url";
import {Kind, MAX_PAYLOAD} from "../worker-protocol/codec.mjs";
import {channel, clock, credit} from "../worker-host/channel.mjs";
import {encodeFramePng} from "./fixtures/frame_png.mjs";
import {encodeSecret, SECRET, wipe} from "./rdp_worker_protocol.mjs";

const errors = {
  "auth-failed": "AUTH_FAILED", restricted: "ACCOUNT_RESTRICTED", limit: "SESSION_LIMIT",
  "server-disconnect": "DISCONNECTED_BY_SERVER", cancelled: "CANCELLED", timeout: "CONNECT_TIMEOUT",
  failed: "CONNECT_FAILED", pin: "CERTIFICATE_MISMATCH", protocol: "PROTOCOL_REJECTED",
  unimplemented: "NOT_IMPLEMENTED", "echo-marker": "AUTH_FAILED"
};

export function serveSecretFixture(socket, mode) {
  return serveFakeWorker(socket, `secret:${mode}`);
}

export function serveFakeWorker(socket, mode, path) {
  let requested = false;
  let received = false;
  let generation;
  let held;
  let controller = {owner: "ai", epoch: 0};
  let pending = Buffer.alloc(0);
  const input = new EventEmitter();
  const status = state => wire.send(Kind.EVENT, {event: "status", data: {state}});
  const error = code => wire.send(Kind.EVENT, {event: "error", data: {code}});
  const wire = channel(input, socket, {loss() {}, receive(frame, release) {
    const {kind, payload, id} = frame;
    if (kind === Kind.HELLO) {
      assert.equal(payload.workerKind, "rdp");
      assert.deepEqual(payload.versions, [1]);
      generation = frame.generation;
      wire.establish(payload);
      wire.send(Kind.HELLO_ACK, {
        accepted: true, version: 1, workerKind: "rdp", capabilities: ["rdp-control"],
        credit: mode === "echo-one-credit" ? {frames: "1", bytes: String(MAX_PAYLOAD + 36)} : credit,
        maxPayload: MAX_PAYLOAD, clock,
        buildSha256: (mode === "wrong-build" ? "b" : "a").repeat(64)
      });
      if (mode === "flood") for (let count = 0; count < 10; count++) status("idle");
      return;
    }
    if (kind === Kind.GOODBYE) {
      if (mode === "ignore-term") return;
      wire.send(Kind.GOODBYE);
      wire.end();
      return;
    }
    if (kind === Kind.CANCEL) {
      if (id === held) {
        held = undefined;
        wire.send(Kind.RESPONSE, {status: "CANCELLED"}, id);
      }
      return;
    }
    assert.equal(kind, Kind.REQUEST);
    const {operation, args} = payload;
    const reply = payload => wire.send(Kind.RESPONSE, payload, id);
    if (operation === "connect") {
      assert.equal(requested, false, "unexpected control");
      requested = true;
      const code = mode.split(":")[1];
      if (mode.startsWith("secret:") || code === "auth_required") reply({status: "OK", result: {state: "auth_required"}});
      else if (code === "exit" || code === "exit-nonzero") process.exit(code === "exit" ? 0 : 7);
      else if (code === "bad-status") reply({status: "OK", result: {state: "PRIVATE-WIRE-MARKER"}});
      else if (code === "bad-error") reply({status: "PRIVATE-WIRE-MARKER"});
      else if (code === "auth-exit" || code === "auth-duplicate") {
        reply({status: "OK", result: {state: "auth_required"}});
        if (code === "auth-exit") wire.end();
        else error("CONNECT_TIMEOUT");
      } else if (code === "hold") held = id;
      else reply({status: code});
    } else if (operation === "set_controller") {
      if (args.owner === controller.owner) assert.equal(args.owner, "human");
      assert.equal(args.epoch, controller.epoch + 1);
      controller = args;
      reply({status: "OK"});
    } else if (operation === "capture" && args.since_revision === 1) {
      reply({status: "NOT_MODIFIED"});
    } else if (operation === "capture" && args.revision !== undefined && args.revision !== 1) {
      reply({status: "NOT_READY"});
    } else if (operation === "capture" && ["echo", "bad-capture", "echo-one-credit"].includes(mode)) {
      const width = 4, height = 2;
      const damage = args.damage_only ? {x: 1, y: 0, width: 2, height: 1} : {x: 0, y: 0, width, height};
      const png = encodeFramePng({width: damage.width, height: damage.height, format: "rgba",
        pixels: Buffer.alloc(damage.width * damage.height * 4, 7)});
      const name = id.toString(16).padStart(16, "0");
      const file = join(dirname(path), "frames", name);
      writeFileSync(file + ".partial", png, {flag: "wx", mode: 0o600});
      renameSync(file + ".partial", file);
      const result = {width, height, format: "png", capturedAt: "2026-12-12T00:00:00.000Z",
        revision: 1, damage, ...(args.damage_only && {region: damage})};
      if (mode === "bad-capture") result.pixels = "invalid";
      reply({status: "OK", result, spool: {id: name, mediaType: "image/png",
        ownerGeneration: String(generation), byteLength: String(png.length),
        sha256: createHash("sha256").update(png).digest("hex")}});
    } else if (operation.startsWith("input_") && ["echo", "echo-one-credit"].includes(mode)) {
      if (mode === "echo-one-credit") assert.notEqual(args.text, "dropped");
      const owner = args.controller;
      if (owner?.owner !== controller.owner || owner.epoch !== controller.epoch) {
        reply({status: "REJECTED", result: {reason: "NOT_CONTROLLER"}});
      } else reply({status: args.text === "FAIL" ? "UNKNOWN" : "DELIVERED"});
    } else {
      reply({status: "NOT_READY"});
    }
    if (mode !== "echo-one-credit") release();
  }});
  socket.on("data", chunk => {
    const joined = Buffer.concat([pending, chunk]);
    wipe(pending);
    wipe(chunk);
    let offset = 0;
    try {
      while (joined.length - offset >= 5) {
        const head = joined.subarray(offset);
        const control = head.subarray(0, 4).equals(Buffer.from("WIPC"));
        if (control && head.length < 36) break;
        const length = control ? head.readUInt32BE(32) + 36 : head.readUInt32BE() + 4;
        assert.ok(control ? length <= 4132 : length >= 6 && length <= 2048, "invalid fixture frame size");
        if (head.length < length) break;
        const frame = head.subarray(0, length);
        offset += length;
        if (control) {
          input.emit("data", frame);
          continue;
        }
        assert.ok(frame[4] === SECRET && requested && !received, "unexpected secret");
        received = true;
        let canonical;
        try {
          canonical = encodeSecret(JSON.parse(frame.subarray(5).toString("utf8")));
          assert.ok(frame.equals(canonical), "invalid secret");
        } catch {
          throw new Error("BAD_SECRET");
        } finally {
          if (canonical) wipe(canonical);
        }
        const outcome = mode.slice("secret:".length);
        if (outcome === "hold") continue;
        status("authenticating");
        if (outcome === "ok" || outcome === "second-secret") status("active");
        else error(errors[outcome]);
      }
      pending = Buffer.from(joined.subarray(offset));
    } finally {
      wipe(joined);
    }
  });
  socket.once("close", () => wipe(pending));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [, , mode, path, ...rest] = process.argv;
  assert.deepEqual(rest, []);
  assert.deepEqual(Object.keys(process.env), []);
  if (mode === "ignore-term") process.on("SIGTERM", () => {});
  const socket = createConnection(path);
  if (mode !== "silent") serveFakeWorker(socket, mode, path);
  if (mode === "ignore-term") setInterval(() => {}, 60_000);
}
