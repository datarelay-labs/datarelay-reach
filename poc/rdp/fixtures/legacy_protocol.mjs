import {isIP} from "node:net";
import replies from "../rdp_reply_vocabulary.json" with {type: "json"};

export const VERSION = 1;
export const MAX_FRAME_BYTES = 16 * 1024 * 1024;
export const MAX_CONTROL_BYTES = 4096;
const CONTROL = 1;
const BINARY = 2;
export const SECRET = 3;
export const MAX_SECRET_BYTES = 2048;
const SECRET_FIELDS = [["username", 1, 256], ["password", 1, 512], ["domain", 0, 255]];
const ERROR_CODES = new Set(replies.errorCodes);
const STATES = new Set(replies.states);
const BUTTON_ACTIONS = new Set(["down", "up", "click", "double_click"]);
const BUTTONS = new Set(["left", "right", "middle"]);
const KEY_ACTIONS = new Set(["press", "down", "up"]);
const MODIFIERS = new Set(["Alt", "Control", "Meta", "Shift"]);
const REJECTION_REASONS = new Set(["NOT_READY", "NOT_CONTROLLER", "OUT_OF_BOUNDS", "UNSUPPORTED"]);
const MAX_WIDTH = 3840;
const MAX_HEIGHT = 2160;
const MAX_TEXT_CODE_POINTS = 512;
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

const integerIn = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
export const isFrameRevision = value => integerIn(value, 1, 2 ** 53);

function isKey(value) {
  return typeof value === "string" &&
    /^(?:Key[A-Z]|Digit[0-9]|Enter|Tab|Escape|Backspace|Delete|Space|Home|End|PageUp|PageDown|Insert|Arrow(?:Up|Down|Left|Right)|F(?:[1-9]|1[0-2])|(?:Alt|Control|Meta|Shift)(?:Left|Right))$/u.test(value);
}

function areModifiers(value) {
  if (!Array.isArray(value) || value.length > MODIFIERS.size ||
      Reflect.ownKeys(value).length !== value.length + 1) return false;
  for (let index = 0; index < value.length; index++) {
    if (!Object.hasOwn(value, index) || !MODIFIERS.has(value[index]) ||
        (index > 0 && value[index - 1] >= value[index])) return false;
  }
  return true;
}

// Preserve the Unicode scalar sequence. Secret entry belongs to Owner-only Native Login.
function isInputText(value) {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_TEXT_CODE_POINTS * 2 &&
    !/[\p{Cc}\p{Cs}]/u.test(value) && [...value].length <= MAX_TEXT_CODE_POINTS;
}

function isCapturedAt(value) {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(value)) return false;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

export function validateControl(value) {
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
      valid = exact() || (exact("state") && STATES.has(value.state));
      break;
    case "disconnect":
    case "shutdown":
      valid = exact();
      break;
    case "error":
      valid = exact("code") && ERROR_CODES.has(value.code);
      break;
    case "input_pointer": {
      const {action, x, y, button, delta} = value;
      const fields = ["action", "x", "y"];
      valid = integerIn(x, 0, 8191) && integerIn(y, 0, 8191) && (
        (action === "move" && exact(...fields)) ||
        (action === "wheel" && exact(...fields, "delta") && integerIn(delta, -256, 255) && delta !== 0) ||
        (BUTTON_ACTIONS.has(action) && exact(...fields, "button") && BUTTONS.has(button)));
      break;
    }
    case "input_key":
      valid = exact("action", "key", "modifiers") && KEY_ACTIONS.has(value.action) &&
        isKey(value.key) && areModifiers(value.modifiers);
      break;
    case "input_text":
      valid = exact("text") && isInputText(value.text);
      break;
    case "resize":
      valid = exact("width", "height") && integerIn(value.width, 640, MAX_WIDTH) &&
        value.width % 2 === 0 && integerIn(value.height, 480, MAX_HEIGHT);
      break;
    case "capture":
      valid = exact("format") && value.format === "png";
      break;
    case "frame":
      valid = exact("width", "height", "format", "capturedAt", "bytes", "revision") && isFrameRevision(value.revision) &&
        integerIn(value.width, 1, MAX_WIDTH) && integerIn(value.height, 1, MAX_HEIGHT) &&
        (value.format === "rgba" || value.format === "bgra") && isCapturedAt(value.capturedAt) &&
        value.bytes === value.width * value.height * 4;
      break;
    case "input_result":
      valid = value.code === "REJECTED"
        ? exact("code", "reason") && REJECTION_REASONS.has(value.reason)
        : exact("code") && (value.code === "DELIVERED" || value.code === "UNKNOWN");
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
  return encode(CONTROL, Buffer.from(JSON.stringify(validateControl(value))));
}

export function wipe(buffer) {
  buffer.fill(0);
}

export function encodeSecret(value) {
  const fields = [];
  let frame;
  try {
    if (Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== SECRET_FIELDS.length) {
      fail("BAD_SECRET");
    }
    let size = 6; // length, kind and closing brace
    for (const [name, min, max] of SECRET_FIELDS) {
      const text = Object.getOwnPropertyDescriptor(value, name)?.value;
      if (typeof text !== "string" || text.length > max || /[\p{Cc}\p{Cs}]/u.test(text)) fail("BAD_SECRET");
      const bytes = Buffer.from(text, "utf8");
      fields.push(bytes);
      if (bytes.length < min || bytes.length > max) fail("BAD_SECRET");
      size += name.length + 6 + bytes.length; // opening brace/comma, quoted key and quoted value
      for (const byte of bytes) {
        if (byte === 34 || byte === 92) size++;
      }
    }
    if (size > MAX_SECRET_BYTES) fail("BAD_SECRET");
    frame = Buffer.alloc(size);
    frame.writeUInt32BE(size - 4);
    frame[4] = SECRET;
    let offset = 5;
    for (const [index, [name]] of SECRET_FIELDS.entries()) {
      offset += frame.write(`${index === 0 ? "{" : ","}"${name}":"`, offset, "ascii");
      for (const byte of fields[index]) {
        if (byte === 34 || byte === 92) frame[offset++] = 92;
        frame[offset++] = byte;
      }
      frame[offset++] = 34;
    }
    frame[offset] = 125;
    return frame;
  } catch {
    if (frame) wipe(frame);
    fail("BAD_SECRET");
  } finally {
    for (const bytes of fields) wipe(bytes);
  }
}

export function encodeBinary(value) {
  if (!Buffer.isBuffer(value) || !value.length || value.length >= MAX_FRAME_BYTES) fail("FRAME_SIZE");
  return encode(BINARY, value);
}

export function encodeFrame(metadata, pixels) {
  if (validateControl(metadata).type !== "frame") fail("BAD_CONTROL");
  if (!Buffer.isBuffer(pixels) || pixels.length !== metadata.bytes) fail("BAD_FRAME");
  return Buffer.concat([encodeControl(metadata), encode(BINARY, pixels)]);
}

function decodeControl(bytes) {
  let value;
  try {
    value = JSON.parse(utf8.decode(bytes));
  } catch {
    fail("BAD_JSON");
  }
  return validateControl(value);
}

// Retain just one header and one payload, even if a chunk contains many frames.
export function createDecoder(onFrame) {
  const header = Buffer.alloc(5);
  let headerBytes = 0;
  let body;
  let bodyBytes = 0;
  let pendingFrame;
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
            if (headerBytes === header.length && header[4] === SECRET) fail("BAD_KIND");
            if (size < 2) fail("FRAME_SIZE");
            if (pendingFrame) {
              if (size !== pendingFrame.bytes + 1) fail("BAD_FRAME");
            } else if (size > MAX_FRAME_BYTES) fail("FRAME_SIZE");
            if (headerBytes < header.length) continue;
            const kind = header[4];
            if (kind !== CONTROL && kind !== BINARY) fail("BAD_KIND");
            if (pendingFrame && kind !== BINARY) fail("BAD_FRAME");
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
          if (frame.kind === "control" && frame.value.type === "frame") {
            pendingFrame = frame.value;
            continue;
          }
          if (pendingFrame) {
            const metadata = pendingFrame;
            pendingFrame = undefined;
            onFrame({kind: "control", value: metadata});
          }
          onFrame(frame);
        }
      } catch (error) {
        ended = true;
        body = undefined;
        pendingFrame = undefined;
        throw error;
      }
    },
    end() {
      if (ended) fail("DECODER_CLOSED");
      ended = true;
      body = undefined;
      if (headerBytes || pendingFrame) {
        pendingFrame = undefined;
        fail("TRUNCATED_FRAME");
      }
    }
  };
}
