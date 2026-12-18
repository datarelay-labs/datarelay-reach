// Operator-only Windows qualification harness. Only the existing Native Login page accepts credentials.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {createHash} from "node:crypto";
import {EventEmitter, once} from "node:events";
import {readFile, readdir} from "node:fs/promises";
import {createServer} from "node:https";
import {createInterface} from "node:readline/promises";
import express from "express";
import {readDeploymentConfig} from "../cert-verify/deployment_config.mjs";
import {readRoster} from "../cert-verify/launcher.mjs";
import {withVerifiedFrame} from "../rdp/rdp_frame_spool.mjs";
import {createRdpWorkerSupervisor, rdpWorkerBudget} from "../rdp/rdp_worker_supervisor.mjs";
import {createDesktopLogin, desktopLoginPath} from "./desktop_login.mjs";
import {createDesktopManager} from "./desktop_manager.mjs";
import {createDesktopTargets} from "./desktop_targets.mjs";
import {createMemberChannel} from "./member_channel.mjs";

async function main([configPath, membersPath, keyPath, certPath, portText, ...extra]) {
  const port = Number(portText);
  assert.ok(certPath && !extra.length && Number.isInteger(port) && port >= 1024 && port <= 65535, "ARGUMENTS");
  const [config, roster, key, cert] = await Promise.all([
    readDeploymentConfig(configPath), readRoster(membersPath), readFile(keyPath), readFile(certPath)
  ]);
  assert.ok(config.rdp && roster.rdp, "RDP_CONFIG");
  const origin = `https://localhost:${port}`;
  const children = new Map(), endpoints = new Map();
  const {worker: executable, workerSha256: buildSha256, ...settings} = config.rdp;
  const base = createRdpWorkerSupervisor({executable, buildSha256, ...settings,
    spawnChild(file, args, options) {
      const child = spawn(file, args, options);
      children.set(args[0], child);
      child.once("close", () => children.delete(args[0]));
      return child;
    }});
  await base.initialize();

  const supervisor = {...base, async start(member, target) {
    const handle = await base.start(member, target);
    const events = new EventEmitter();
    return {...handle, events, subscribe(listener) {
      handle.subscribe(packet => {
        listener(packet);
        events.emit(`reply:${packet.value.type}`, packet.value);
      });
    }};
  }};
  const targets = await createDesktopTargets(roster.rdp, roster.members.map(member => member.id));
  const manager = createDesktopManager({supervisor, targets: {...targets, async open(...args) {
    const endpoint = await targets.open(...args);
    endpoints.set(args[1], endpoint);
    void endpoint.handle.closed.then(() => {
      if (endpoints.get(args[1]) === endpoint) endpoints.delete(args[1]);
    });
    return endpoint;
  }}});
  const login = createDesktopLogin({origin, targets, manager});
  const members = createMemberChannel({origin, members: roster.members, maxSessions: 10,
    loginTtlMs: 600_000, dpPolicy: {validate: async () => null}, desktopLogin: login});
  const app = express();
  app.use(desktopLoginPath, members.desktopLoginRouter);
  app.use("/native-login", members.router);
  app.use((_error, _req, res, _next) => res.sendStatus(500));
  const server = createServer({key, cert}, app);
  server.listen(port, "127.0.0.1");
  await once(server, "listening");

  const shell = createInterface({input: process.stdin, terminal: false});
  const print = value => process.stdout.write(JSON.stringify(value) + "\n");
  const stop = () => shell.close();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  async function request(endpoint, type, success, args) {
    const {handle} = endpoint;
    const abort = new AbortController();
    const result = new Promise((resolve, reject) => {
      for (const type of [...success, "error"]) {
        const event = `reply:${type}`;
        endpoint.handle.events.once(event, resolve);
        abort.signal.addEventListener("abort", () => endpoint.handle.events.off(event, resolve), {once: true});
      }
      abort.signal.addEventListener("abort", () => reject(Error("TIMEOUT")), {once: true});
    });
    const timer = setTimeout(() => abort.abort(), 65_000);
    try {
      handle.send({type, ...args});
      return await result;
    } finally {
      clearTimeout(timer);
      abort.abort();
      await result.catch(() => {});
    }
  }

  async function capture(endpoint, args) {
    const since_revision = args[0] === undefined ? undefined : Number(args[0]);
    const start = performance.now();
    const frame = await request(endpoint, "capture", ["frame", "capture_result"],
      {format: "png", ...(since_revision === undefined ? {} : {since_revision}),
        ...(args[1] === "damage" ? {damage_only: true} : {})});
    if (frame.type !== "frame") return {code: frame.code};
    return withVerifiedFrame(frame, png => {
      const hash = createHash("sha256");
      for (let offset = 0; offset < png.length; offset += 512 * 1024) {
        hash.update(png.subarray(offset, offset + 512 * 1024));
      }
      const sha256 = hash.digest("hex");
      assert.equal(sha256, frame.sha256);
      assert.equal(png.readUInt32BE(16), frame.region?.width ?? frame.width);
      assert.equal(png.readUInt32BE(20), frame.region?.height ?? frame.height);
      return {ms: Math.round(performance.now() - start), width: frame.width, height: frame.height,
        revision: frame.revision, region: frame.region, bytes: png.length, sha256};
    });
  }

  print({origin, pid: process.pid, budget: rdpWorkerBudget()});
  try {
    for await (const line of shell) {
      const [operation, member, ...args] = line.trim().split(/\s+/u);
      const endpoint = endpoints.get(member);
      try {
        if (operation === "quit") break;
        if (operation === "login") {
          const target = targets.resolve(member, args.join(" "));
          assert.ok(target);
          print(await login.issue(member, target));
        } else if (operation === "capture-all") {
          assert.equal(endpoints.size, 10);
          assert.equal(children.size, 10);
          assert.ok([...endpoints.values()].every(({session}) => session.snapshot().connectionState === "ACTIVE"));
          const captures = await Promise.all([...endpoints].map(async ([id, candidate]) =>
            ({member: id, ...(await capture(candidate, []))})));
          assert.ok(captures.every(result => result.sha256));
          const latency = captures.map(({ms}) => ms).sort((a, b) => a - b);
          print({captures, p50_ms: latency[4], p95_ms: latency[9]});
        } else if (operation === "resources") {
          print({workers: await Promise.all([...children.values()].map(async ({pid}) => ({
            pid, fds: (await readdir(`/proc/${pid}/fd`)).length,
            pss_kib: Number((await readFile(`/proc/${pid}/smaps_rollup`, "utf8")).match(/^Pss:\s+(\d+)/mu)?.[1]),
            cpu_ticks: (await readFile(`/proc/${pid}/stat`, "utf8")).split(") ").at(-1).split(" ").slice(11, 13).map(Number)
          }))), directories: (await readdir(settings.directory)).length});
        } else if (operation === "capture") {
          print(await capture(endpoint, args));
        } else if (operation === "resize") {
          print(await request(endpoint, "resize", ["resize_result"], {width: Number(args[0]), height: Number(args[1])}));
        } else if (operation === "human" || operation === "ai") {
          const {session} = endpoint;
          if (operation === "human") session.requestHuman();
          else session.returnControl();
          print(session.snapshot());
        } else if (operation === "pointer") {
          const [actor, action, x, y, extra] = args;
          const message = {type: "input_pointer", action, x: Number(x), y: Number(y)};
          if (action === "wheel") message.delta = Number(extra);
          else if (action !== "move") message.button = extra;
          print(await endpoint.session.submit({actor, epoch: endpoint.session.snapshot().epoch, message}));
        } else if (operation === "input") {
          const {session} = endpoint;
          const {epoch} = session.snapshot();
          for (const message of [
            {type: "input_pointer", action: "move", x: 20, y: 20},
            {type: "input_key", action: "press", key: "ArrowRight", modifiers: []},
            {type: "input_text", text: "MS5 Windows 한글 🙂"}
          ]) {
            print(await session.submit({actor: args[0], epoch, message}));
          }
        } else if (operation === "close") {
          await endpoint.session.close();
          print({code: await endpoint.handle.closed});
        } else print({code: "BAD_COMMAND"});
      } catch {
        print({code: "CHECK_FAILED"});
      }
    }
  } finally {
    shell.close();
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    login.close();
    await members.close();
    await manager.closeAll();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    print({workers: children.size, directories: (await readdir(settings.directory)).length});
  }
}

main(process.argv.slice(2)).catch(() => {
  process.stderr.write("MS5_LIVE_CHECK_FAILED\n");
  process.exitCode = 1;
});
