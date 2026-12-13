import assert from "node:assert/strict";
import {createConnection} from "node:net";
import {pathToFileURL} from "node:url";
import {createDecoder, encodeControl, encodeFrame, encodeSecret, SECRET, VERSION, wipe} from "./rdp_worker_protocol.mjs";

export function serveSecretFixture(socket, mode) {
  const errors = {
    "auth-failed": "AUTH_FAILED", restricted: "ACCOUNT_RESTRICTED", limit: "SESSION_LIMIT",
    "server-disconnect": "DISCONNECTED_BY_SERVER", cancelled: "CANCELLED", timeout: "CONNECT_TIMEOUT",
    failed: "CONNECT_FAILED", pin: "CERTIFICATE_MISMATCH", protocol: "PROTOCOL_REJECTED", unimplemented: "NOT_IMPLEMENTED", "echo-marker": "AUTH_FAILED"
  };
  const reply = value => socket.write(encodeControl(value));
  let requested = false;
  let received = false;
  let pending = Buffer.alloc(0);
  const control = createDecoder(({kind, value}) => {
    assert.ok(kind === "control" && value.type === "connect" && !requested, "unexpected control");
    requested = true;
    reply({type: "status", state: "auth_required"});
  });
  socket.on("data", chunk => {
    const joined = Buffer.concat([pending, chunk]);
    wipe(pending);
    wipe(chunk);
    let offset = 0;
    try {
      while (joined.length - offset >= 5) {
        const length = joined.readUInt32BE(offset) + 4;
        assert.ok(length >= 6 && length <= 4101, "invalid fixture frame size");
        if (joined.length - offset < length) break;
        const frame = joined.subarray(offset, offset + length);
        offset += length;
        if (frame[4] !== SECRET) {
          control.push(frame);
          continue;
        }
        assert.ok(requested && !received, "unexpected secret");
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
        if (mode === "hold") continue;
        reply({type: "status", state: "authenticating"});
        if (mode === "ok" || mode === "second-secret") reply({type: "status", state: "active"});
        else reply({type: "error", code: errors[mode]});
      }
      pending = Buffer.from(joined.subarray(offset));
    } finally {
      wipe(joined);
    }
  });
  socket.once("close", () => wipe(pending));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run();
}

function run() {
  const [, , mode, path, ...rest] = process.argv;
  assert.deepEqual(rest, []);
  assert.deepEqual(Object.keys(process.env), []);
  if (mode === "ignore-term") process.on("SIGTERM", () => {});
  const socket = createConnection(path, () => {
    if (mode === "silent") return;
    const buildSha256 = (mode === "wrong-build" ? "b" : "a").repeat(64);
    socket.write(encodeControl({type: "hello", version: VERSION, buildSha256}));
    if (mode.startsWith("secret:")) serveSecretFixture(socket, mode.slice("secret:".length));
    if (mode === "flood") {
      for (let count = 0; count < 10; count++) {
        socket.write(encodeControl({type: "status", state: "idle"}));
      }
    }
    if (mode.startsWith("connect:")) {
      const code = mode.slice("connect:".length);
      const decoder = createDecoder(({kind, value}) => {
        if (kind === "control" && value.type === "connect") {
          if (code === "hold") return;
          if (code === "exit" || code === "exit-nonzero") {
            process.exit(code === "exit" ? 0 : 7);
          } else if (code === "bad-status" || code === "bad-error") {
            const invalid = code === "bad-status"
              ? {type: "status", state: "PRIVATE-WIRE-MARKER"}
              : {type: "error", code: "PRIVATE-WIRE-MARKER"};
            const payload = Buffer.from(JSON.stringify(invalid));
            const header = Buffer.alloc(5);
            header.writeUInt32BE(payload.length + 1);
            header[4] = 1;
            socket.write(Buffer.concat([header, payload]));
          } else {
            const reply = encodeControl({type: "status", state: "auth_required"});
            if (code === "auth-exit") socket.end(reply);
            else if (code === "auth-duplicate") {
              socket.write(Buffer.concat([reply, encodeControl({type: "error", code: "CONNECT_TIMEOUT"})]));
            } else socket.write(code === "auth_required" ? reply : encodeControl({type: "error", code}));
          }
        }
      });
      socket.on("data", chunk => decoder.push(chunk));
    }
    if (mode === "echo") {
      // A connected worker: announce a 4x2 framebuffer, then answer inputs in order. Text "FAIL" is answered UNKNOWN.
      const capturedAt = "2026-12-12T00:00:00.000Z";
      const frame = () => encodeFrame({type: "frame", width: 4, height: 2, format: "rgba", capturedAt, bytes: 32, revision: 1}, Buffer.alloc(32, 7));
      socket.write(frame());
      const decoder = createDecoder(({kind, value}) => {
        if (kind !== "control") return;
        if (value.type === "capture") socket.write(frame());
        else if (value.type === "input_text" && value.text === "FAIL") socket.write(encodeControl({type: "input_result", code: "UNKNOWN"}));
        else if (value.type.startsWith("input_")) socket.write(encodeControl({type: "input_result", code: "DELIVERED"}));
        else if (value.type === "shutdown") socket.end();
      });
      socket.on("data", chunk => decoder.push(chunk));
    }
  });
  if (mode === "ignore-term") setInterval(() => {}, 60_000);
}
