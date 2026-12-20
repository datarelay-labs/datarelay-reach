import {createControlGate} from "./rdp_control_gate.mjs";
import {encodeSecret, validateControl, wipe} from "./rdp_worker_protocol.mjs";
import {prepareRdpConnect} from "./rdp_target.mjs";

const AUTH_RESULTS = new Set([
  "AUTH_FAILED", "ACCOUNT_RESTRICTED", "SESSION_LIMIT", "DISCONNECTED_BY_SERVER",
  "CANCELLED", "CONNECT_TIMEOUT", "CONNECT_FAILED", "CERTIFICATE_MISMATCH", "PROTOCOL_REJECTED", "NOT_IMPLEMENTED"
]);

const WORKER_CLOSE_REASONS = new Set([
  "WORKER_EXITED", "LIFETIME_EXPIRED", "STOPPED", "SPAWN_FAILED", "HELLO_TIMEOUT", "SHUTDOWN", "BAD_FRAME"
]);

/**
 * One RDP session (member, target). The channel supplies input results in submission order, and the session
 * keeps a FIFO of its local input IDs. An input that was already settled as UNKNOWN (control
 * transfer) stays in the FIFO until its late result arrives, so that result is consumed and never mis-assigned.
 */
export function createRdpSession({channel, gate = createControlGate(), onEvent}) {
  const pending = new Map();
  const inflight = [];
  let closedReason = null;
  let submitted = 0;
  let settled = 0;
  let connectionState;
  let finishConnect;
  let resolution;
  let secretSent = false;

  function emit(event) {
    try {
      onEvent?.(event);
    } catch {
      // Diagnostics must not affect the session.
    }
  }

  function settleConnect(code, aborted = false) {
    if (!finishConnect) return;
    const finish = finishConnect;
    finishConnect = undefined;
    connectionState = code;
    const resolving = resolution;
    resolution = undefined;
    resolving?.abort();
    finish(code);
    if (aborted) emit({type: "connect_aborted"});
    emit({type: "connect_settled", code});
  }

  function finish(result) {
    const resolve = pending.get(result.id);
    if (!resolve) return;
    pending.delete(result.id);
    settled++;
    resolve(result);
  }

  function close(reason) {
    if (closedReason !== null) return;
    closedReason = reason;
    inflight.length = 0;
    for (const result of gate.close()) finish({...result, reason});
    const badFrame = reason === "BAD_FRAME";
    if (connectionState === "AUTHENTICATING") {
      settleConnect(reason === "STOPPED" ? "CANCELLED" : "CONNECT_FAILED");
    } else {
      settleConnect(badFrame ? "BAD_FRAME" : "CONNECT_FAILED", !badFrame);
    }
  }

  function transfer(owner) {
    const state = gate.snapshot();
    if (state.closed || state.owner === owner) return [];
    try {
      channel.setController?.({owner, epoch: state.epoch + 1});
    } catch {
      close("BAD_FRAME");
      void channel.close?.();
      return [];
    }
    const results = owner === "human" ? gate.requestHuman() : gate.returnControl();
    results.forEach(finish);
    return results;
  }

  return {
    connect(target, options) {
      if (closedReason !== null || connectionState !== undefined) return Promise.resolve("CONNECT_FAILED");
      connectionState = "RESOLVING";
      const result = new Promise(resolve => { finishConnect = resolve; });
      emit({type: "connect_started"});
      if (!finishConnect) return result;
      resolution = new AbortController();
      const {signal} = resolution;
      const resolve = host => options?.resolve(host, {signal});
      void prepareRdpConnect(target, {...options, resolve}).then(prepared => {
        if (!finishConnect) return;
        resolution = undefined;
        if (!prepared.ok) {
          settleConnect(prepared.code);
          return;
        }
        connectionState = "CONNECTING";
        channel.send(prepared.message);
      }).catch(() => settleConnect("CONNECT_FAILED"));
      return result;
    },

    submitCredentials(credentials) {
      if (secretSent) return Promise.resolve("AUTH_REQUIRED");
      if (closedReason !== null || connectionState !== "AUTH_REQUIRED") {
        return Promise.resolve("NOT_AUTHENTICATING");
      }
      let frame;
      try {
        frame = encodeSecret(credentials);
      } catch {
        return Promise.resolve("BAD_SECRET");
      }
      const result = new Promise(resolve => { finishConnect = resolve; });
      connectionState = "AUTHENTICATING";
      secretSent = true;
      let written;
      try {
        written = channel.sendSecret(frame);
      } catch (error) {
        wipe(frame);
        if (error?.code === "NOT_AUTHENTICATING") {
          secretSent = false;
          settleConnect("NOT_AUTHENTICATING");
        } else {
          settleConnect("CONNECT_FAILED");
        }
        return result;
      }
      emit({type: "credentials_submitted"});
      const flushed = Promise.resolve(written).then(code => {
        if (code === "CONNECT_FAILED" && connectionState === "AUTHENTICATING") settleConnect(code);
      }, () => {
        if (connectionState === "AUTHENTICATING") settleConnect("CONNECT_FAILED");
      }).finally(() => wipe(frame));
      return Promise.all([result, flushed]).then(([code]) => code);
    },

    async submit({actor, epoch, message}) {
      if (closedReason !== null) return {ok: false, code: "REJECTED", reason: "NOT_READY"};
      const admission = gate.admit({actor, epoch, message});
      if (!admission.ok) return admission;

      const {id} = admission;
      submitted++;
      const result = new Promise(resolve => pending.set(id, resolve));
      inflight.push(id);
      try {
        if (channel.sendInput) channel.sendInput(message, {owner: actor, epoch});
        else channel.send(message);
      } catch {
        // The input never reached the worker, so no result will come back for it.
        const index = inflight.lastIndexOf(id);
        if (index >= 0) inflight.splice(index, 1);
        if (pending.has(id)) {
          gate.settle(id, {type: "input_result", code: "REJECTED", reason: "NOT_READY"});
          finish({id, code: "SEND_FAILED", delivered: false});
        }
      }
      return result;
    },

    onWorkerMessage(message) {
      if (closedReason !== null) return;
      if (message?.type === "input_result") {
        if (inflight.length === 0) {
          close("BAD_RESULT");
          return;
        }
        const id = inflight.shift();
        let outcome;
        try {
          outcome = gate.settle(id, message);
        } catch {
          close("BAD_RESULT");
          return;
        }
        if (outcome.settled !== false) finish(outcome);
      } else if (connectionState === "AUTHENTICATING" && (message?.type === "status" || message?.type === "error")) {
        try {
          validateControl(message);
        } catch {
          close("BAD_FRAME");
          return;
        }
        if (message.type === "error") {
          // A capture can be refused while the credential attempt is still running.
          if (message.code !== "NOT_READY") settleConnect(AUTH_RESULTS.has(message.code) ? message.code : "CONNECT_FAILED");
        } else if (message.state === "active") settleConnect("ACTIVE");
        else if (message.state === "disconnected") settleConnect("DISCONNECTED_BY_SERVER");
        else if (message.state !== "authenticating") close("BAD_FRAME");
      } else if (connectionState === "CONNECTING" && (message?.type === "status" || message?.type === "error")) {
        try {
          validateControl(message);
          if (message.type === "status" && message.state === undefined) throw new Error("BAD_FRAME");
        } catch {
          close("BAD_FRAME");
          return;
        }
        if (message.type === "error") settleConnect(message.code);
        else if (message.state === "auth_required") settleConnect("AUTH_REQUIRED");
      } else if (connectionState === "ACTIVE" && message?.type === "error" &&
          message.code === "DISCONNECTED_BY_SERVER") {
        close(message.code);
        emit({type: "session_ended", code: message.code});
      } else if (message?.type === "frame") {
        const {width, height} = message;
        if (!Number.isSafeInteger(width) || width < 1 ||
            !Number.isSafeInteger(height) || height < 1) {
          close("BAD_FRAME");
          return;
        }
        const state = gate.snapshot();
        if (!state.ready) gate.markReady({width, height});
        else if (width !== state.width || height !== state.height) gate.setSize({width, height});
      }
    },

    close() {
      close("STOPPED");
      return channel.close?.();
    },

    onWorkerClosed(reason) {
      close(WORKER_CLOSE_REASONS.has(reason) ? reason : "OTHER");
    },

    requestHuman: () => transfer("human"),
    returnControl: () => transfer("ai"),

    snapshot() {
      return {...gate.snapshot(), closedReason, submitted, settled,
        ...(connectionState === undefined ? {} : {connectionState})};
    }
  };
}
