import {spawn} from "node:child_process";
import {createHash} from "node:crypto";
import {createReadStream} from "node:fs";
import {chmod, mkdtemp, rmdir} from "node:fs/promises";
import {createServer} from "node:net";
import {isAbsolute, join} from "node:path";
import {createDecoder, encodeControl, isSha256, MAX_FRAME_BYTES, MAX_SECRET_BYTES, SECRET, wipe} from "./rdp_worker_protocol.mjs";

const BACKLOG_FRAMES = 8;

const systemTimers = {setTimeout, clearTimeout};
/** Digest of a file's bytes, streamed so a large binary is never held in memory. */
export function sha256File(path) {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    createReadStream(path).once("error", reject).on("data", chunk => hash.update(chunk))
      .once("end", () => resolve(hash.digest("hex")));
  });
}

const fault = code => Object.assign(new Error(code), {code});

/** The caller owns authorization, the executable pin, and the trusted runtime directory. */
export function createRdpWorkerSupervisor({
  directory, executable, buildSha256, capacity = 10, memberCapacity = 2,
  helloMs = 5000, idleMs = 300_000, lifetimeMs = 3_600_000, killMs = 2000,
  timers = systemTimers, spawnChild = spawn, hashFile = sha256File, createWorkerServer = createServer
}) {
  if (!isAbsolute(directory ?? "") || !isAbsolute(executable ?? "") || !isSha256(buildSha256) ||
      ![capacity, memberCapacity, helloMs, idleMs, lifetimeMs, killMs].every(
        n => Number.isSafeInteger(n) && n > 0 && n <= 2_147_483_647)) {
    throw fault("BAD_CONFIG");
  }
  const workers = new Map();
  let shutdownPromise;

  function close(worker, reason) {
    if (worker.closing) return worker.closing;
    worker.reason = reason;
    worker.beginClose(reason);
    worker.listener = undefined;
    worker.backlog.length = 0;
    worker.backlogBytes = 0;
    for (const id of [worker.helloTimer, worker.idleTimer, worker.lifetimeTimer]) timers.clearTimeout(id);
    worker.socket?.destroy();
    const child = worker.child;
    let killTimer;
    if (child && !worker.exited) {
      child.kill("SIGTERM");
      killTimer = timers.setTimeout(() => {
        if (!worker.exited) child.kill("SIGKILL");
      }, killMs);
    }
    worker.closing = (async () => {
      try {
        await worker.launch;
        await worker.exit;
        if (worker.server?.listening) {
          await new Promise((resolve, reject) => {
            worker.server.close(error => error ? reject(error) : resolve());
          });
        }
        if (worker.path) await rmdir(worker.path);
        workers.delete(worker.key);
        worker.finish(reason);
      } catch {
        // An unconfirmed cleanup keeps its reservation.
        worker.finish("CLEANUP_FAILED");
        throw fault("CLEANUP_FAILED");
      } finally {
        timers.clearTimeout(killTimer);
      }
    })();
    if (!worker.ready) {
      worker.closing.then(() => worker.reject(fault(reason)), worker.reject);
    }
    return worker.closing;
  }

  function retire(worker, reason) {
    close(worker, reason).catch(() => {});
  }

  function touch(worker) {
    if (worker.reason || !worker.ready) return false;
    timers.clearTimeout(worker.idleTimer);
    worker.idleTimer = timers.setTimeout(() => retire(worker, "IDLE_EXPIRED"), idleMs);
    return true;
  }

  function accept(worker, socket) {
    if (!worker.child || worker.socket || worker.reason) {
      socket.destroy();
      return;
    }
    worker.socket = socket;
    const decoder = createDecoder(({kind, value}) => {
      if (worker.reason) return;
      if (worker.ready) {
        if (kind === "control" && (value.type === "status" || value.type === "error")) {
          worker.authRequired = value.type === "status" && value.state === "auth_required";
        }
        if (worker.listener) {
          try {
            worker.listener({kind, value});
          } catch {
            retire(worker, "LISTENER_ERROR");
          }
          return;
        }
        // The worker may speak right after hello, before the caller has subscribed: hold a small bounded backlog.
        worker.backlogBytes += kind === "binary" ? value.length : 0;
        if (worker.backlog.length >= BACKLOG_FRAMES || worker.backlogBytes > MAX_FRAME_BYTES) {
          retire(worker, "BAD_FRAME");
          return;
        }
        worker.backlog.push({kind, value});
        return;
      }
      if (worker.ready || kind !== "control" || value.type !== "hello" || value.buildSha256 !== buildSha256) {
        retire(worker, worker.ready ? "BAD_FRAME" : "BAD_HELLO");
        return;
      }
      timers.clearTimeout(worker.helloTimer);
      worker.ready = true;
      touch(worker);
      worker.resolve(Object.freeze({
        socketPath: worker.socketPath, touch: () => touch(worker),
        closing: worker.closingNotice, closed: worker.closed,
        // One subscriber receives every decoded frame after hello; without one, anything after hello is a protocol violation.
        subscribe(listener) {
          if (worker.reason) return;
          if (typeof listener !== "function" || worker.listener) throw fault("BAD_SUBSCRIBER");
          worker.listener = listener;
          for (const frame of worker.backlog.splice(0)) {
            if (worker.reason) break;
            listener(frame);
          }
          worker.backlogBytes = 0;
        },
        close: () => close(worker, "STOPPED"),
        // Throws if the worker is closing or the message is not in the closed control vocabulary.
        send(message) {
          if (worker.reason || !worker.socket || worker.socket.destroyed) throw fault("WORKER_CLOSED");
          const bytes = encodeControl(message);
          touch(worker);
          if (message.type === "connect" || message.type === "disconnect" || message.type === "shutdown") {
            worker.authRequired = false;
          }
          worker.socket.write(bytes);
        },
        sendSecret(buffer) {
          let writing = false;
          try {
            if (!worker.authRequired || worker.secretSent || worker.reason || socket.destroyed) {
              throw fault("NOT_AUTHENTICATING");
            }
            if (!Buffer.isBuffer(buffer) || buffer.length < 6 || buffer.length > MAX_SECRET_BYTES ||
                buffer[4] !== SECRET || buffer.readUInt32BE() !== buffer.length - 4) throw fault("BAD_SECRET");
            worker.secretSent = true;
            touch(worker);
            // A queued write still owns these bytes until its callback, including on socket destruction.
            const completion = new Promise(resolve => {
              try {
                socket.write(buffer, error => resolve(error ? "CONNECT_FAILED" : undefined));
              } catch {
                resolve("CONNECT_FAILED");
              }
            });
            writing = true;
            return completion.finally(() => wipe(buffer));
          } finally {
            if (!writing && Buffer.isBuffer(buffer)) wipe(buffer);
          }
        }
      }));
    });
    function onData(chunk) {
      try {
        decoder.push(chunk);
      } catch {
        retire(worker, worker.ready ? "BAD_FRAME" : "BAD_HELLO");
      }
    }
    function onEnd() {
      try {
        decoder.end();
        retire(worker, "WORKER_EXITED");
      } catch {
        retire(worker, worker.ready ? "BAD_FRAME" : "BAD_HELLO");
      }
    }
    const onError = () => retire(worker, "WORKER_EXITED");
    socket.on("data", onData);
    socket.once("end", onEnd);
    socket.on("error", onError);
    socket.once("close", () => {
      socket.off("data", onData).off("end", onEnd).off("error", onError);
      retire(worker, "WORKER_EXITED");
    });
  }

  async function launch(worker) {
    try {
      // The worker names its own build in hello, which proves nothing about the file that was started; the file on disk is hashed
      // before every spawn so a replaced or tampered binary is refused instead of trusted on its word.
      if (await hashFile(executable) !== buildSha256) throw fault("BAD_BINARY");
      if (worker.reason) return;
      const hash = createHash("sha256").update(worker.member).digest("hex").slice(0, 32);
      worker.path = await mkdtemp(join(directory, `m-${hash}-`));
      await chmod(worker.path, 0o700);
      if (worker.reason) return;
      worker.socketPath = join(worker.path, "w.sock");
      // Linux sun_path has 108 bytes including its terminator.
      if (Buffer.byteLength(worker.socketPath) > 107) throw fault("SOCKET_PATH");
      const server = createWorkerServer(socket => accept(worker, socket));
      worker.server = server;
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(worker.socketPath, resolve);
      });
      server.on("error", () => retire(worker, "SOCKET_ERROR"));
      await chmod(worker.socketPath, 0o600);
      if (worker.reason) return;
      const child = spawnChild(executable, [worker.socketPath], {env: {}, stdio: "ignore", shell: false});
      worker.child = child;
      const onError = () => retire(worker, "SPAWN_FAILED");
      worker.exit = new Promise(resolve => {
        child.once("close", () => {
          child.off("error", onError);
          worker.exited = true;
          resolve();
          retire(worker, "WORKER_EXITED");
        });
      });
      child.once("error", onError);
    } catch (error) {
      retire(worker, ["SOCKET_PATH", "BAD_BINARY"].includes(error.code) ? error.code : "START_FAILED");
    }
  }

  function start(member, target) {
    if (shutdownPromise) return Promise.reject(fault("SUPERVISOR_CLOSED"));
    if (![member, target].every(value => typeof value === "string" && value.length > 0 && value.length <= 512)) {
      return Promise.reject(fault("BAD_IDENTITY"));
    }
    const key = JSON.stringify([member, target]);
    const existing = workers.get(key);
    if (existing) return existing.reason ? Promise.reject(fault("WORKER_CLOSING")) : existing.started;
    if (workers.size >= capacity) return Promise.reject(fault("CAPACITY"));
    if ([...workers.values()].filter(worker => worker.member === member).length >= memberCapacity) {
      return Promise.reject(fault("MEMBER_CAPACITY"));
    }
    const worker = {key, member, backlog: [], backlogBytes: 0};
    worker.started = new Promise((resolve, reject) => Object.assign(worker, {resolve, reject}));
    worker.closingNotice = new Promise(resolve => { worker.beginClose = resolve; });
    worker.closed = new Promise(finish => { worker.finish = finish; });
    workers.set(key, worker);
    worker.helloTimer = timers.setTimeout(() => retire(worker, "HELLO_TIMEOUT"), helloMs);
    worker.lifetimeTimer = timers.setTimeout(() => retire(worker, "LIFETIME_EXPIRED"), lifetimeMs);
    worker.launch = launch(worker);
    return worker.started;
  }

  return {
    start,
    stop(member, target) {
      const worker = workers.get(JSON.stringify([member, target]));
      return worker ? close(worker, "STOPPED") : Promise.resolve();
    },
    shutdown() {
      shutdownPromise ??= Promise.allSettled([...workers.values()].map(worker => close(worker, "SHUTDOWN")))
        .then(results => {
          if (results.some(result => result.status === "rejected")) throw fault("CLEANUP_FAILED");
        });
      return shutdownPromise;
    }
  };
}
