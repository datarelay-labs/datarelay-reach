import test from "node:test";
import assert from "node:assert/strict";
import {createDecoder, encodeBinary, encodeControl, MAX_CONTROL_BYTES, MAX_FRAME_BYTES} from "./rdp_worker_protocol.mjs";

const connect = {type: "connect", host: "rdp.example.test", port: 3389, certificateSha256: "a".repeat(64)};
function frame(kind, payload) {
  const header = Buffer.alloc(5);
  header.writeUInt32BE(payload.length + 1);
  header[4] = kind;
  return Buffer.concat([header, Buffer.from(payload)]);
}
function decode(...chunks) {
  const frames = [];
  const decoder = createDecoder(value => frames.push(value));
  for (const chunk of chunks) decoder.push(chunk);
  decoder.end();
  return frames;
}
const fails = code => ({message: code, code});

test("all controls and binary round trip with fragmented and coalesced input", () => {
  const controls = [
    {type: "hello", version: 1, buildSha256: "b".repeat(64)}, connect,
    {...connect, host: "2001:db8::1", port: 65535}, {...connect, port: 1},
    {type: "status"}, {type: "status", state: "idle"}, {type: "disconnect"},
    {type: "shutdown"}, {type: "error", code: "NOT_IMPLEMENTED"}
  ];
  const bytes = Buffer.from([0, 255, 0]);
  const stream = Buffer.concat([...controls.map(encodeControl), encodeBinary(bytes)]);
  assert.deepEqual(decode(...Array.from(stream.subarray(0, 50), b => Buffer.from([b])), stream.subarray(50)), [
    ...controls.map(value => ({kind: "control", value})), {kind: "binary", value: bytes}
  ]);
});

test("frame length limits are enforced before receiving the payload", () => {
  const max = Buffer.alloc(MAX_FRAME_BYTES - 1);
  assert.equal(decode(encodeBinary(max))[0].value.length, max.length);
  assert.throws(() => encodeBinary(Buffer.alloc(MAX_FRAME_BYTES)), fails("FRAME_SIZE"));
  const header = Buffer.alloc(4);
  header.writeUInt32BE(MAX_FRAME_BYTES + 1);
  assert.throws(() => decode(header), fails("FRAME_SIZE"));
  assert.throws(() => decode(Buffer.alloc(4)), fails("FRAME_SIZE"));
  header.writeUInt32BE(MAX_CONTROL_BYTES + 2);
  assert.throws(() => decode(header, Buffer.from([1])), fails("FRAME_SIZE"));
});

test("partial header, kind or body fails at EOF", () => {
  const valid = encodeControl({type: "shutdown"});
  for (const cut of [1, 4, 5, valid.length - 1]) {
    assert.throws(() => decode(valid.subarray(0, cut)), fails("TRUNCATED_FRAME"));
  }
});

test("unknown kind, non-JSON and invalid UTF-8 are rejected", () => {
  assert.throws(() => decode(frame(3, "x")), fails("BAD_KIND"));
  for (const payload of ["{", Buffer.from([0xff])]) {
    assert.throws(() => decode(frame(1, payload)), fails("BAD_JSON"));
  }
});

test("unknown fields including credential keys are rejected without echo", () => {
  for (const key of ["extra", "password", "username", "otp", "credentials", "__proto__"]) {
    const message = {...connect, [key]: null};
    assert.throws(() => encodeControl(message), fails("BAD_CONTROL"));
    assert.throws(() => decode(frame(1, JSON.stringify(message))), fails("BAD_CONTROL"));
  }
});

test("unknown controls, invalid ranges and noncanonical fields are rejected", () => {
  for (const message of [
    null, [], {type: "future"}, {type: "error", code: "ARBITRARY"},
    {type: "hello", version: 2, buildSha256: "b".repeat(64)},
    {...connect, port: 0}, {...connect, port: 65536}, {...connect, port: "3389"},
    {...connect, host: "https://rdp.example.test"}, {...connect, certificateSha256: "A".repeat(64)}
  ]) assert.throws(() => decode(frame(1, JSON.stringify(message))), fails("BAD_CONTROL"));
});
