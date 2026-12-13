import {Kind, MAX_PAYLOAD} from "../worker-protocol/codec.mjs";
import {channel, clock, credit, now, requireProtocol} from "../worker-host/channel.mjs";
import {validateControl} from "./rdp_worker_protocol.mjs";
import {validateSpool} from "./rdp_frame_spool.mjs";

const capability = "rdp-control";
const operations = new Set(["connect", "status", "disconnect", "input_pointer", "input_key", "input_text", "resize", "capture", "set_controller"]);
const exact = (value, ...keys) => value && Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));

export function rdpChannel(socket, {generation, buildSha256, ready, receive, loss, remoteDrain}) {
  const pending = new Map();
  const inputs = [];
  function inputResult(request, value) {
    request.value = value;
    while (inputs[0]?.value) receive(inputs.shift().value);
  }

  let id = 0n;
  let established = false;
  let draining = false;
  let repliedGoodbye = false;
  const wire = channel(socket, socket, {generation, loss, receive(frame, release) {
    const {kind, payload} = frame;
    if (!established) {
      requireProtocol(kind === Kind.HELLO_ACK && payload.accepted === true && payload.version === 1 &&
        payload.workerKind === "rdp" && payload.clock === clock &&
        exact(payload, "accepted", "version", "workerKind", "clock", "capabilities", "credit", "maxPayload", "buildSha256") &&
        payload.capabilities?.length === 1 && payload.capabilities[0] === capability &&
        payload.buildSha256 === buildSha256, "BAD_HANDSHAKE");
      wire.establish(payload);
      established = true;
      ready();
      return;
    }
    if (kind === Kind.GOODBYE) {
      close();
      wire.end();
      remoteDrain?.();
      return;
    }
    if (kind === Kind.ERROR) {
      wire.stop(Object.assign(Error("BAD_FRAME"), {code: "BAD_FRAME"}));
      return;
    }
    if (kind === Kind.EVENT) {
      requireProtocol(exact(payload, "event", "data"));
      requireProtocol(["status", "error"].includes(payload.event) && !Object.hasOwn(payload.data, "type"));
      receive(validateControl({...payload.data, type: payload.event}));
    } else {
      requireProtocol(kind === Kind.RESPONSE && pending.has(frame.id));
      const request = pending.get(frame.id);
      const {operation, revision, since, cropped} = request;
      pending.delete(frame.id);
      const {status, result, spool} = payload;
      if (operation === "capture" && status === "OK") {
        requireProtocol(exact(payload, "status", "result", "spool"));
        validateSpool(spool, generation);
        requireProtocol(spool.id === frame.id.toString(16).padStart(16, "0"));
        requireProtocol(exact(result, "width", "height", "format", "capturedAt", "revision", "damage", ...(cropped ? ["region"] : [])) &&
          result.format === "png" && Number.isInteger(result.width) && result.width >= 1 && result.width <= 3840 &&
          Number.isInteger(result.height) && result.height >= 1 && result.height <= 2160 &&
          Number.isInteger(result.revision) && result.revision >= 1 && result.revision <= 2 ** 53 &&
          (revision === undefined || revision === result.revision) &&
          (since === undefined || since < result.revision) &&
          typeof result.capturedAt === "string" && Number.isFinite(Date.parse(result.capturedAt)) &&
          new Date(result.capturedAt).toISOString() === result.capturedAt);
        const {damage} = result;
        requireProtocol(exact(damage, "x", "y", "width", "height") &&
          Object.values(damage).every(Number.isSafeInteger) && damage.x >= 0 && damage.y >= 0 &&
          damage.width > 0 && damage.height > 0 &&
          damage.x + damage.width <= result.width && damage.y + damage.height <= result.height);
        if (cropped) {
          requireProtocol(exact(result.region, "x", "y", "width", "height") &&
            Object.keys(damage).every(key => result.region[key] === damage[key]));
          Object.freeze(result.region);
        }
        receive(Object.freeze({...result, damage: Object.freeze(damage), type: "frame",
          spool: Object.freeze(spool), bytes: Number(spool.byteLength), sha256: spool.sha256}));
      } else if (operation.startsWith("input_") && ["DELIVERED", "UNKNOWN", "REJECTED"].includes(status)) {
        requireProtocol(status === "REJECTED" ? exact(payload, "status", "result") && exact(result, "reason") :
          exact(payload, "status"));
        inputResult(request, validateControl({type: "input_result", code: status, ...result}));
      } else if (operation === "set_controller") {
        requireProtocol(exact(payload, "status") && ["OK", "DISCONNECTED_BY_SERVER"].includes(status));
        if (status !== "OK") receive({type: "error", code: status});
      } else if (operation === "resize" && status === "OK") {
        requireProtocol(exact(payload, "status"));
        receive({type: "resize_result", code: "OK"});
      } else if (operation === "capture" && status === "NOT_MODIFIED") {
        requireProtocol(since !== undefined && exact(payload, "status"));
        receive({type: "capture_result", code: status});
      } else if (status === "OK") {
        requireProtocol(["connect", "status", "disconnect"].includes(operation) &&
          exact(payload, "status", "result") && exact(result, "state"));
        receive(validateControl({type: "status", state: result.state}));
      } else {
        requireProtocol(exact(payload, "status"));
        if (operation.startsWith("input_")) {
          requireProtocol(["BUSY", "DRAINING", "DEADLINE_EXCEEDED", "CANCELLED"].includes(status));
          // BUSY and DRAINING are pre-dispatch refusals. Cancellation and expiry
          // can follow effects, so the session consumes their existing UNKNOWN result.
          inputResult(request, ["BUSY", "DRAINING"].includes(status)
            ? {type: "input_result", code: "REJECTED", reason: "NOT_READY"}
            : {type: "input_result", code: "UNKNOWN"});
        } else {
          const mapped = {BUSY: "NOT_READY", DRAINING: "CANCELLED", DEADLINE_EXCEEDED: "CONNECT_TIMEOUT"};
          receive(validateControl({type: "error", code: Object.hasOwn(mapped, status) ? mapped[status] : status}));
        }
      }
    }
    release();
  }});

  function close(cancelPending = false) {
    draining = true;
    for (const [requestId, request] of [...pending].reverse()) {
      if (request.removeQueued?.()) pending.delete(requestId);
      else if (cancelPending && !repliedGoodbye) wire.send(Kind.CANCEL, {}, requestId);
    }
    if (!repliedGoodbye) {
      repliedGoodbye = true;
      wire.send(Kind.GOODBYE);
    }
  }

  wire.send(Kind.HELLO, {versions: [1], workerKind: "rdp", capabilities: [capability], credit, maxPayload: MAX_PAYLOAD, clock});
  return {close, send(message) {
    requireProtocol(established && !draining, "WORKER_CLOSED");
    validateControl(message);
    const {type: operation, ...args} = message;
    if (operation === "shutdown") return close();
    requireProtocol(operations.has(operation) && (operation !== "status" || exact(args)), "BAD_CONTROL");
    requireProtocol(pending.size < 256, "BAD_CONTROL");
    requireProtocol(id < (1n << 64n) - 1n, "WORKER_CLOSED");
    if (operation === "set_controller") {
      // Remove the newest queued input first so removing an entry cannot flush it.
      for (const [requestId, request] of [...pending].reverse()) {
        if (request.operation.startsWith("input_") && request.removeQueued?.()) {
          pending.delete(requestId);
          queueMicrotask(() => inputResult(request, {type: "input_result", code: "UNKNOWN"}));
        }
      }
    }
    requireProtocol(!operation.startsWith("input_") || inputs.length < 256);
    const requestId = ++id;
    const deadline = now() + 60_000n;
    const request = {operation, revision: args.revision, since: args.since_revision, cropped: args.damage_only === true};
    if (operation.startsWith("input_")) inputs.push(request);
    pending.set(requestId, request);
    try {
      request.removeQueued = wire.send(Kind.REQUEST, {operation, args}, requestId, deadline);
    } catch (error) {
      pending.delete(requestId);
      if (operation.startsWith("input_")) inputs.pop();
      throw error;
    }
  }};
}
