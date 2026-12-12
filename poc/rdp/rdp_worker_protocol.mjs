import {isIP} from "node:net";

export const VERSION = 1;
export const MAX_FRAME_BYTES = 16 * 1024 * 1024;
export const MAX_CONTROL_BYTES = 4096;
const CONTROL = 1;
const BINARY = 2;
const ERROR_CODES = new Set(["BAD_FRAME", "BAD_CONTROL", "NOT_IMPLEMENTED"]);
const utf8 = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true});

function fail(code) {
  throw Object.assign(new Error(code), {code});
}

export const isSha256 = value => typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
function isHost(value) {
  return typeof value === "string" && value.length <= 253 &&
    ((isIP(value) && !value.includes("%")) || value.split(".").every(
      label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu.test(label)));
}

function validate(value) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype) fail("BAD_CONTROL");
  const exact = (...fields) => {
    const keys = Reflect.ownKeys(value);
    return keys.length === fields.length + 1 && Object.hasOwn(value, "type") &&
      fields.every(key => Object.hasOwn(value, key));
  };
  let valid;
  switch (value.type) {
    case "hello":
      valid = exact("version", "buildSha256") && value.version === VERSION && isSha256(value.buildSha256);
      break;
    case "connect":
      valid = exact("host", "port", "certificateSha256") && isHost(value.host) &&
        Number.isInteger(value.port) && value.port >= 1 && value.port <= 65535 && isSha256(value.certificateSha256);
      break;
    case "status":
      valid = exact() || (exact("state") && value.state === "idle");
      break;
    case "disconnect":
    case "shutdown":
      valid = exact();
      break;
    case "error":
      valid = exact("code") && ERROR_CODES.has(value.code);
      break;
  }
  if (!valid) fail("BAD_CONTROL");
  return value;
}

function encode(kind, bytes) {
  const frame = Buffer.allocUnsafe(5 + bytes.length);
  frame.writeUInt32BE(1 + bytes.length);
  frame[4] = kind;
  bytes.copy(frame, 5);
  return frame;
}

export function encodeControl(value) {
  return encode(CONTROL, Buffer.from(JSON.stringify(validate(value))));
}

export function encodeBinary(value) {
  if (!Buffer.isBuffer(value) || !value.length || value.length >= MAX_FRAME_BYTES) fail("FRAME_SIZE");
  return encode(BINARY, value);
}

function decodeControl(bytes) {
  let value;
  try {
    value = JSON.parse(utf8.decode(bytes));
  } catch {
    fail("BAD_JSON");
  }
  return validate(value);
}

// Retain just one header and one payload, even if a chunk contains many frames.
export function createDecoder(onFrame) {
  const header = Buffer.alloc(5);
  let headerBytes = 0;
  let body;
  let bodyBytes = 0;
  let ended = false;
  return {
    push(chunk) {
      if (ended) fail("DECODER_CLOSED");
      try {
        let offset = 0;
        while (offset < chunk.length) {
          if (!body) {
            const count = Math.min(header.length - headerBytes, chunk.length - offset);
            chunk.copy(header, headerBytes, offset, offset + count);
            headerBytes += count;
            offset += count;
            if (headerBytes < 4) continue;
            const size = header.readUInt32BE();
            if (size < 2 || size > MAX_FRAME_BYTES) fail("FRAME_SIZE");
            if (headerBytes < header.length) continue;
            const kind = header[4];
            if (kind !== CONTROL && kind !== BINARY) fail("BAD_KIND");
            if (kind === CONTROL && size - 1 > MAX_CONTROL_BYTES) fail("FRAME_SIZE");
            body = Buffer.allocUnsafe(size - 1);
          }
          const count = Math.min(body.length - bodyBytes, chunk.length - offset);
          chunk.copy(body, bodyBytes, offset, offset + count);
          bodyBytes += count;
          offset += count;
          if (bodyBytes < body.length) continue;
          const frame = header[4] === CONTROL
            ? {kind: "control", value: decodeControl(body)}
            : {kind: "binary", value: body};
          body = undefined;
          bodyBytes = 0;
          headerBytes = 0;
          onFrame(frame);
        }
      } catch (error) {
        ended = true;
        body = undefined;
        throw error;
      }
    },
    end() {
      if (ended) fail("DECODER_CLOSED");
      ended = true;
      body = undefined;
      if (headerBytes) fail("TRUNCATED_FRAME");
    }
  };
}
