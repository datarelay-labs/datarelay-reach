import {validateControl as validateWireControl} from "./rdp_worker_protocol.mjs";

const INPUT_TYPES = new Set(["input_pointer", "input_key", "input_text"]);
const reject = reason => ({ok: false, code: "REJECTED", reason});

function fail(code) {
  throw Object.assign(new Error(code), {code});
}

// Check the same application vocabulary as the wire adapter.
function validateControl(message, types) {
  try {
    if (!types.has(message?.type) || Object.hasOwn(message, "controller")) return false;
    validateWireControl(message);
    return true;
  } catch {
    return false;
  }
}

const RESULT_TYPES = new Set(["input_result"]);

// The clock option is reserved. Admission and settlement have no time-based rules.
export function createControlGate({maxPending = 8, clock = Date.now} = {}) {
  if (!Number.isSafeInteger(maxPending) || maxPending < 0) fail("BAD_MAX_PENDING");

  let owner = "ai";
  let epoch = 0;
  let ready = false;
  let closed = false;
  let width = 0;
  let height = 0;
  let nextId = 1;
  const pending = new Set();

  function setSize(size) {
    if (closed) return;
    const {width: nextWidth, height: nextHeight} = size;
    if (!Number.isSafeInteger(nextWidth) || nextWidth < 1 ||
        !Number.isSafeInteger(nextHeight) || nextHeight < 1) fail("BAD_SIZE");
    width = nextWidth;
    height = nextHeight;
  }

  function drainPending() {
    const results = Array.from(pending, id => ({id, code: "UNKNOWN"}));
    pending.clear();
    return results;
  }

  function transfer(nextOwner) {
    if (closed || owner === nextOwner) return [];
    owner = nextOwner;
    epoch++;
    return drainPending();
  }

  return {
    markReady(size) {
      if (closed) return;
      setSize(size);
      ready = true;
    },
    setSize,
    close() {
      closed = true;
      ready = false;
      owner = null;
      return drainPending();
    },
    requestHuman: () => transfer("human"),
    returnControl: () => transfer("ai"),
    admit({actor, epoch: inputEpoch, message}) {
      if (actor !== "ai" && actor !== "human") fail("BAD_ACTOR");
      if (closed || !ready) return reject("NOT_READY");
      if (actor !== owner || inputEpoch !== epoch) return reject("NOT_CONTROLLER");
      if (!validateControl(message, INPUT_TYPES)) return reject("UNSUPPORTED");
      if (message.type === "input_pointer" && (message.x >= width || message.y >= height)) {
        return reject("OUT_OF_BOUNDS");
      }
      if (pending.size >= maxPending) return reject("NOT_READY");

      const id = nextId++;
      pending.add(id);
      return {ok: true, id, epoch};
    },
    settle(id, result) {
      if (!pending.has(id)) return {settled: false};
      if (!validateControl(result, RESULT_TYPES)) fail("BAD_CONTROL");
      pending.delete(id);
      return result.code === "REJECTED" ? {id, code: result.code, reason: result.reason} : {id, code: result.code};
    },
    snapshot: () => ({owner, epoch, ready, closed, width, height, pending: pending.size})
  };
}
