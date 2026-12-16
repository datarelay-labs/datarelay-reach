import {readFileSync} from "node:fs";
import {validateControl as moduleValidate} from "./rdp_worker_protocol.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {createDecoder, encodeBinary, encodeControl, encodeFrame, MAX_CONTROL_BYTES, MAX_FRAME_BYTES} from "./fixtures/legacy_protocol.mjs";

const connect = {type: "connect", host: "rdp.example.test", port: 3389, certificateSha256: "a".repeat(64)};
function frame(kind, payload) {
  const bytes = Buffer.from(payload);
  const header = Buffer.alloc(5);
  header.writeUInt32BE(bytes.length + 1);
  header[4] = kind;
  return Buffer.concat([header, bytes]);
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

const pointer = {type: "input_pointer", action: "click", x: 0, y: 8191, button: "left"};
const key = {type: "input_key", action: "press", key: "KeyA", modifiers: ["Control", "Shift"]};
const typed = {type: "input_text", text: "한글 English 가 😀"};
const resize = {type: "resize", width: 640, height: 481};
const capture = {type: "capture", format: "png"};
const metadata = {type: "frame", width: 2, height: 3, format: "bgra",
  capturedAt: "2026-12-12T00:00:00.000Z", bytes: 24, revision: 1};
const rejected = {type: "input_result", code: "REJECTED", reason: "OUT_OF_BOUNDS"};
const delivered = {type: "input_result", code: "DELIVERED"};
const unknown = {type: "input_result", code: "UNKNOWN"};

function rejectsControl(message) {
  assert.throws(() => encodeControl(message), fails("BAD_CONTROL"));
  assert.throws(() => decode(frame(1, JSON.stringify(message))), fails("BAD_CONTROL"));
}

test("input, resize, capture and input results round trip across split and joined frames", () => {
  const controls = [
    pointer, {...pointer, action: "down", button: "right"}, {...pointer, action: "up", button: "middle"},
    {...pointer, action: "double_click"}, {type: "input_pointer", action: "move", x: 8191, y: 0},
    ...[-256, 255].map(delta => ({type: "input_pointer", action: "wheel", x: 0, y: 0, delta})),
    key, {...key, action: "down", key: "ControlLeft", modifiers: []},
    {...key, action: "up", key: "MetaRight", modifiers: []},
    ...["KeyZ", "Digit0", "Digit9", "Enter", "Tab", "Escape", "Backspace", "Delete",
      "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "F1", "F12",
      "Space", "Home", "End", "PageUp", "PageDown", "Insert"].map(code => ({...key, key: code})),
    ...["한글", "English", typed.text, "😀".repeat(512)].map(text => ({...typed, text})),
    resize, {...resize, height: 480}, {...resize, width: 3840, height: 2160},
    capture, delivered, rejected, unknown
  ];
  const stream = Buffer.concat(controls.map(encodeControl));
  assert.deepEqual(decode(...Array.from(stream.subarray(0, 100), byte => Buffer.from([byte])),
    stream.subarray(100)), controls.map(value => ({kind: "control", value})));
});

test("all new controls reject unknown and credential fields, missing fields and invalid types", () => {
  for (const control of [pointer, key, typed, resize, capture, metadata, rejected, delivered, unknown]) {
    for (const name of ["extra", "password", "username", "otp", "credentials",
      "credential", "secret", "token", "__proto__"]) {
      rejectsControl({...control, [name]: "synthetic"});
    }
    for (const field of Object.keys(control)) {
      const missing = {...control};
      delete missing[field];
      rejectsControl(missing);
      rejectsControl({...control, [field]: null});
    }
  }
  rejectsControl({...key, modifiers: [{password: "synthetic"}]});
  assert.throws(() => encodeControl({...key, modifiers: Object.assign(["Alt"], {secret: "synthetic"})}),
    fails("BAD_CONTROL"));
  assert.throws(() => encodeControl({...key, modifiers: Array(1)}), fails("BAD_CONTROL"));
});

test("pointer actions enforce their field sets and integer bounds", () => {
  for (const field of ["x", "y"]) {
    for (const value of [-1, 8192, 0.5, "0"]) rejectsControl({...pointer, [field]: value});
  }
  const wheel = {type: "input_pointer", action: "wheel", x: 0, y: 0, delta: 1};
  for (const delta of [-257, 256, 0.5, "1", 0]) rejectsControl({...wheel, delta});
  const {delta, ...withoutDelta} = wheel;
  for (const invalid of [withoutDelta, {...wheel, button: "left"}, {...pointer, action: "move"},
    {...pointer, action: "drag"}, {...pointer, button: "back"}, {...pointer, delta: 1}]) rejectsControl(invalid);
});

test("keys, modifiers and Unicode text enforce their canonical wire forms", () => {
  for (const invalid of [
    {...key, action: "type"}, ...["A", "Keya", "Digit10", "F0", "F13", "Control", "KeyA\n"].map(
      code => ({...key, key: code})),
    ...["Alt", ["Shift", "Control"], ["Alt", "Alt"], ["AltGraph"]].map(
      modifiers => ({...key, modifiers})),
    ...["", "😀".repeat(513), "\u0000", "\n", "\u007f", "\u0085", "\ud800", "\udfff"].map(
      text => ({...typed, text}))
  ]) rejectsControl(invalid);
});

test("resize, capture metadata and input results reject invalid values", () => {
  for (const invalid of [
    ...[639, 641, 3842, 640.5, "640"].map(width => ({...resize, width})),
    ...[479, 2161, 480.5, "480"].map(height => ({...resize, height})),
    {...capture, format: "rgba"}, {...metadata, format: "png"}, {...metadata, bytes: 23},
    {...metadata, bytes: "24"}, {...metadata, width: 0, bytes: 0},
    {...metadata, width: 3841, bytes: 3841 * 3 * 4}, {...metadata, height: 2161, bytes: 2 * 2161 * 4},
    ...[undefined, 0, -1, 1.5, "1", 2 ** 53 + 2].map(revision => ({...metadata, revision})),
    {...metadata, height: 2.5, bytes: 20}, {...metadata, capturedAt: "2026-02-30T00:00:00.000Z"},
    {...metadata, capturedAt: "2026-12-12"}, {...rejected, reason: "other"},
    {...unknown, reason: "OUT_OF_BOUNDS"}, {...delivered, reason: "OUT_OF_BOUNDS"},
    {...unknown, code: "MAYBE"}
  ]) rejectsControl(invalid);
});

test("capture metadata and pixels round trip together, including 4K above the generic binary cap", () => {
  const pixels = Buffer.alloc(metadata.bytes, 42);
  const record = encodeFrame(metadata, pixels);
  assert.deepEqual(decode(encodeControl(capture), record.subarray(0, 3), record.subarray(3, -5),
    Buffer.concat([record.subarray(-5), encodeControl(unknown)])), [
    {kind: "control", value: capture}, {kind: "control", value: metadata},
    {kind: "binary", value: pixels}, {kind: "control", value: unknown}
  ]);
  for (const [width, height] of [[1, 1], [2560, 1440], [3840, 2160]]) {
    const info = {...metadata, width, height, revision: 2 ** 53, format: "rgba", bytes: width * height * 4};
    const pixels = Buffer.alloc(info.bytes, 0xa5);
    assert.deepEqual(decode(encodeFrame(info, pixels)), [
      {kind: "control", value: info}, {kind: "binary", value: pixels}
    ]);
  }
});

test("capture requires one matching binary frame before delivering any part of the response", () => {
  const control = encodeControl(metadata);
  const binary = encodeBinary(Buffer.alloc(metadata.bytes));
  for (const tail of [Buffer.alloc(0), binary.subarray(0, 4), binary.subarray(0, -1)]) {
    assert.throws(() => decode(control, tail), fails("TRUNCATED_FRAME"));
  }
  for (const tail of [frame(1, Buffer.alloc(metadata.bytes)).subarray(0, 5), encodeControl(delivered),
    encodeBinary(Buffer.alloc(23)).subarray(0, 5),
    encodeBinary(Buffer.alloc(25)).subarray(0, 5)]) {
    const frames = [];
    const decoder = createDecoder(value => frames.push(value));
    decoder.push(control);
    assert.throws(() => decoder.push(tail), fails("BAD_FRAME"));
    assert.deepEqual(frames, []);
    assert.throws(() => decoder.push(binary), fails("DECODER_CLOSED"));
  }
  assert.throws(() => encodeFrame(metadata, Buffer.alloc(23)), fails("BAD_FRAME"));
  assert.throws(() => encodeFrame(metadata, new Uint8Array(24)), fails("BAD_FRAME"));
  assert.throws(() => encodeFrame(capture, Buffer.alloc(24)), fails("BAD_CONTROL"));
});

test("pre-authentication results are fixed words that never echo the target", () => {
  for (const code of ["ADDRESS_REQUIRED", "CONNECT_FAILED", "CONNECT_TIMEOUT", "PROTOCOL_REJECTED", "CERTIFICATE_MISMATCH"]) {
    const value = {type: "error", code};
    assert.deepEqual(decode(encodeControl(value)), [{kind: "control", value}]);
  }
  const ready = {type: "status", state: "auth_required"};
  assert.deepEqual(decode(encodeControl(ready)), [{kind: "control", value: ready}]);
  for (const value of [{type: "status", state: "connected"}, {type: "error", code: "CERTIFICATE_MISMATCH:10.0.0.1"},
    {type: "error", code: "connect_failed"}]) {
    assert.throws(() => encodeControl(value), fails("BAD_CONTROL"));
    const decoder = createDecoder(assert.fail);
    const invalid = frame(1, Buffer.from(JSON.stringify(value)));
    assert.throws(() => decoder.push(Buffer.concat([invalid, encodeControl(ready)])), fails("BAD_CONTROL"));
    assert.throws(() => decoder.push(encodeControl(ready)), fails("DECODER_CLOSED"));
  }
});

test("the protocol module and its fixture take the key vocabulary of the contract file and nothing else", () => {
  const contract = JSON.parse(readFileSync(new URL("../reach-core/contract/desktop_keys.json", import.meta.url), "utf8"));
  assert.ok(contract.accepted.length > 60 && contract.refused.length > 0);
  const control = code => ({...key, key: code});
  for (const code of contract.accepted) {
    assert.doesNotThrow(() => encodeControl(control(code)), `fixture ${code}`);
    assert.doesNotThrow(() => moduleValidate(control(code)), `module ${code}`);
  }
  for (const code of contract.refused) {
    assert.throws(() => encodeControl(control(code)), `fixture ${JSON.stringify(code)}`);
    assert.throws(() => moduleValidate(control(code)), `module ${JSON.stringify(code)}`);
  }
});
