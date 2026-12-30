import {isIP} from "node:net";
import replies from "./rdp_reply_vocabulary.json" with {type: "json"};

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

function fail(code) {
  throw Object.assign(new Error(code), {code});
}

export const isSha256 = value => typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
function isHost(value) {
  return typeof value === "string" && value.length <= 253 &&
    ((isIP(value) && !value.includes("%")) || value.split(".").every(
      label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu.test(label)));
}

export const isController = value => value && Object.getPrototypeOf(value) === Object.prototype &&
  Reflect.ownKeys(value).length === 2 && Object.hasOwn(value, "owner") && Object.hasOwn(value, "epoch") &&
  ["ai", "human"].includes(value.owner) && Number.isSafeInteger(value.epoch) && value.epoch >= 0;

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

export function validateControl(value) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype) fail("BAD_CONTROL");
  const exact = (...fields) => {
    const keys = Reflect.ownKeys(value);
    return keys.length === fields.length + 1 && Object.hasOwn(value, "type") &&
      fields.every(key => Object.hasOwn(value, key));
  };
  const inputFields = (...fields) => Object.hasOwn(value, "controller")
    ? exact(...fields, "controller") && isController(value.controller)
    : exact(...fields);
  let valid;
  switch (value.type) {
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
        (action === "move" && inputFields(...fields)) ||
        (action === "wheel" && inputFields(...fields, "delta") && integerIn(delta, -256, 255) && delta !== 0) ||
        (BUTTON_ACTIONS.has(action) && inputFields(...fields, "button") && BUTTONS.has(button)));
      break;
    }
    case "input_key":
      valid = inputFields("action", "key", "modifiers") && KEY_ACTIONS.has(value.action) &&
        isKey(value.key) && areModifiers(value.modifiers);
      break;
    case "input_text":
      valid = inputFields("text") && isInputText(value.text);
      break;
    case "set_controller":
      valid = exact("owner", "epoch") && isController({owner: value.owner, epoch: value.epoch});
      break;
    case "resize":
      valid = exact("width", "height") && integerIn(value.width, 640, MAX_WIDTH) &&
        value.width % 2 === 0 && integerIn(value.height, 480, MAX_HEIGHT);
      break;
    case "capture": {
      const fields = ["format"];
      const revision = Object.hasOwn(value, "revision");
      const since = Object.hasOwn(value, "since_revision");
      const damage = Object.hasOwn(value, "damage_only");
      if (revision) fields.push("revision");
      if (since) fields.push("since_revision");
      if (damage) fields.push("damage_only");
      valid = exact(...fields) && value.format === "png" && !(revision && since) &&
        (!revision || isFrameRevision(value.revision)) &&
        (!since || integerIn(value.since_revision, 0, 2 ** 53)) &&
        (!damage || typeof value.damage_only === "boolean");
      break;
    }
    case "input_result":
      valid = value.code === "REJECTED"
        ? exact("code", "reason") && REJECTION_REASONS.has(value.reason)
        : exact("code") && (value.code === "DELIVERED" || value.code === "UNKNOWN");
      break;
  }
  if (!valid) fail("BAD_CONTROL");
  return value;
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
