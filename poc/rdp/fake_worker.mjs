import assert from "node:assert/strict";
import {createConnection} from "node:net";
import {encodeControl, VERSION} from "./rdp_worker_protocol.mjs";

const [, , mode, path, ...rest] = process.argv;
assert.deepEqual(rest, []);
assert.deepEqual(Object.keys(process.env), []);
if (mode === "ignore-term") process.on("SIGTERM", () => {});
const socket = createConnection(path, () => {
  if (mode === "silent") return;
  const buildSha256 = (mode === "wrong-build" ? "b" : "a").repeat(64);
  socket.write(encodeControl({type: "hello", version: VERSION, buildSha256}));
});
if (mode === "ignore-term") setInterval(() => {}, 60_000);
