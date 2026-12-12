import assert from "node:assert/strict";
import {createConnection} from "node:net";
import {createDecoder, encodeControl, encodeFrame, VERSION} from "./rdp_worker_protocol.mjs";

const [, , mode, path, ...rest] = process.argv;
assert.deepEqual(rest, []);
assert.deepEqual(Object.keys(process.env), []);
if (mode === "ignore-term") process.on("SIGTERM", () => {});
const socket = createConnection(path, () => {
  if (mode === "silent") return;
  const buildSha256 = (mode === "wrong-build" ? "b" : "a").repeat(64);
  socket.write(encodeControl({type: "hello", version: VERSION, buildSha256}));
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
    const frame = () => encodeFrame({type: "frame", width: 4, height: 2, format: "rgba", capturedAt, bytes: 32}, Buffer.alloc(32, 7));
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
