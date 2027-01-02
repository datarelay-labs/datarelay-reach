import {spawn} from "node:child_process";
import {createHash} from "node:crypto";
import {createReadStream} from "node:fs";
import {chmod, lstat, mkdir, mkdtemp, readFile, readdir, rm} from "node:fs/promises";
import {createServer} from "node:net";
import {isAbsolute, join} from "node:path";
import {isSha256, MAX_SECRET_BYTES, SECRET, wipe} from "./rdp_worker_protocol.mjs";

import {MAX_U64} from "../worker-protocol/codec.mjs";
import {rdpChannel} from "./rdp_v1.mjs";
import {bindFrameSpool} from "./rdp_frame_spool.mjs";

const BACKLOG_FRAMES = 8;
let lastGeneration = 0n;

const workerDirectory = /^r-([1-9][0-9]{0,9})-([0-9]{1,20})-([0-9a-f]{8})-[A-Za-z0-9]{6}$/u;
export function rdpWorkerBudget() {
  return {memory_bytes: 512 * 1024 * 1024, fds: 64, spool_bytes: 80 * 1024 * 1024};
}

async function processStart(pid) {
  try {
    const stat = await readFile(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\s+/u);
    if (["Z", "X"].includes(fields[0])) return null;
    if (!/^[0-9]+$/u.test(fields[19] ?? "")) throw fault("START_FAILED");
    return fields[19];
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "ESRCH") return null;
    throw error;
  }
}

async function recoverWorkerDirectories(directory) {
  const boot = (await readFile("/proc/sys/kernel/random/boot_id", "utf8")).slice(0, 8);
  const start = await processStart(process.pid);
  if (!start) throw fault("START_FAILED");
  for (const entry of await readdir(directory, {withFileTypes: true})) {
    const identity = workerDirectory.exec(entry.name);
    if (!entry.isDirectory() || !identity) continue;
    const [, pid, previousStart, previousBoot] = identity;
    if (previousBoot === boot && await processStart(pid) === previousStart) continue;
    const path = join(directory, entry.name);
    const metadata = await lstat(path).catch(error => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (metadata?.isDirectory() && metadata.uid === process.getuid() && (metadata.mode & 0o777) === 0o700) {
      await rm(path, {recursive: true, force: true});
    }
  }
  return `r-${process.pid}-${start}-${boot}-`;
}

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
  let recovery;
  const initialize = () => recovery ??= recoverWorkerDirectories(directory);

  function close(worker, reason) {
    if (worker.closing) return worker.closing;
    worker.reason = reason;
    worker.beginClose(reason);
    worker.listener = undefined;
    worker.backlog.length = 0;
    for (const id of [worker.helloTimer, worker.idleTimer, worker.lifetimeTimer]) timers.clearTimeout(id);
    const graceful = worker.ready && (worker.draining ||
      ["STOPPED", "SHUTDOWN", "IDLE_EXPIRED", "LIFETIME_EXPIRED"].includes(reason));
    const child = worker.child;
    let killTimer;
    worker.closing = (async () => {
      try {
        await worker.launch;
        await worker.exit;
        if (worker.server?.listening) {
          await new Promise((resolve, reject) => {
            worker.server.close(error => error ? reject(error) : resolve());
          });
        }
        if (worker.path) await rm(worker.path, {recursive: true, force: true});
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
    if (graceful) {
      try { worker.wire.close(!worker.draining); } catch { worker.socket?.destroy(); }
    } else worker.socket?.destroy();
    if (child && !worker.exited) {
      if (!graceful) child.kill("SIGTERM");
      killTimer = timers.setTimeout(() => {
        worker.socket?.destroy();
        if (!worker.exited) child.kill("SIGKILL");
      }, killMs);
    }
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
    worker.wire = rdpChannel(socket, {
      generation: worker.generation, buildSha256,
      loss: error => retire(worker, worker.ready ? (error ? "BAD_FRAME" : "WORKER_EXITED") : "BAD_HELLO"),
      remoteDrain() {
        worker.draining = true;
        retire(worker, "WORKER_EXITED");
      },
      receive(value) {
        if (worker.reason) return;
        if (value.type === "status" || value.type === "error") {
          worker.authRequired = value.type === "status" && value.state === "auth_required";
        }
        if (value.type === "frame") bindFrameSpool(value, worker.spool, worker.generation, () => !worker.reason);
        const frame = {kind: "control", value};
        if (worker.listener) {
          try { worker.listener(frame); } catch { retire(worker, "LISTENER_ERROR"); }
        } else if (worker.backlog.length >= BACKLOG_FRAMES) retire(worker, "BAD_FRAME");
        else worker.backlog.push(frame);
      },
      ready() {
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
          },
          close: () => close(worker, "STOPPED"),
          // Throws if the worker is closing or the message is not in the closed control vocabulary.
          send(message) {
            if (worker.reason || !worker.socket || worker.socket.destroyed) throw fault("WORKER_CLOSED");
            worker.wire.send(message);
            touch(worker);
            if (message.type === "connect" || message.type === "disconnect" || message.type === "shutdown") {
              worker.authRequired = false;
            }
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
      }
    });
    socket.once("close", () => retire(worker, "WORKER_EXITED"));
  }

  async function launch(worker) {
    try {
      // The worker names its own build in hello, which proves nothing about the file that was started; the file on disk is hashed
      // before every spawn so a replaced or tampered binary is refused instead of trusted on its word.
      if (await hashFile(executable) !== buildSha256) throw fault("BAD_BINARY");
      if (worker.reason) return;
      const prefix = await initialize();
      if (worker.reason) return;
      worker.path = await mkdtemp(join(directory, prefix));
      await chmod(worker.path, 0o700);
      if (worker.reason) return;
      worker.spool = join(worker.path, "frames");
      await mkdir(worker.spool, {mode: 0o700});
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
      const child = spawnChild(executable, [worker.socketPath], {env: {}, stdio: "ignore", shell: false, budget: rdpWorkerBudget()});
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
    if (lastGeneration === MAX_U64) return Promise.reject(fault("START_FAILED"));
    const worker = {key, member, backlog: [], generation: ++lastGeneration};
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
    initialize,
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
