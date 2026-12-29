import {execFile} from "node:child_process";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {mkdir, readFile, readdir, writeFile} from "node:fs/promises";
import {createServer} from "node:http";
import {createRequire} from "node:module";
import {cpus, hostname} from "node:os";
import {join, resolve} from "node:path";
import {monitorEventLoopDelay} from "node:perf_hooks";
import {Worker} from "node:worker_threads";
import {setTimeout as delay} from "node:timers/promises";
import {promisify} from "node:util";
import {fileURLToPath, pathToFileURL} from "node:url";
import {browserProcessTable, workerProfileName} from "../../browser/browser_runtime_cleanup.mjs";
import {processSample} from "../../browser/bench/equivalent_proc.mjs";
import {accountWindow} from "../../browser/bench/equivalent_window.mjs";
import {denseObservationHtml} from "../../browser/observe_fixture_page.mjs";
import {createDpTargetPolicy} from "../../mcp/dp_target.mjs";
import {openWorkerBinding} from "../binding_proxy.mjs";
import {BrowserWorkerSupervisor} from "../supervisor.mjs";
import {assembleRun, compareRuns, parseOptions} from "./worker_bench_report.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const execute = promisify(execFile);
const git = async (...args) => (await execute("git", args, {cwd:root, maxBuffer:8 * 1024 * 1024})).stdout;
const reportName = "worker-bench.json";
const fixtureHost = "public-worker-bench.test";
const samplingIntervalMs = 250;

async function sourceDigest() {
  const scopes = ["poc/browser", "poc/mcp", "poc/worker-host", "poc/worker-protocol"];
  const files = (await git("ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", ...scopes))
    .split("\0").filter(file => /\.(?:mjs|js|json)$/u.test(file) && !file.endsWith("/" + reportName));
  const digest = createHash("sha256");
  for (const file of [...new Set(files)].sort()) {
    let bytes;
    try { bytes = readFileSync(join(root, file)); }
    catch (error) { if (error.code === "ENOENT") continue; throw error; }
    digest.update(file + "\0" + createHash("sha256").update(bytes).digest("hex") + "\0");
  }
  return digest.digest("hex");
}

async function startFixture() {
  const dense = denseObservationHtml();
  const server = createServer((request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    if (request.url === "/dense") return response.end(dense);
    if (request.url === "/small") return response.end("<!doctype html><title>Small</title><h1>Small fixture</h1>");
    response.writeHead(404).end();
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  const {resolveDestination} = createDpTargetPolicy({
    allowCidrs:["127.0.0.1/32"], resolve:async host => host === fixtureHost ? ["127.0.0.1"] : []
  });
  return {origin:"http://" + fixtureHost + ":" + port,
    policy:{resolveDestination:(host, options) => host === fixtureHost ? resolveDestination(host, options) : null,
      registeredOrigin:() => null},
    close:async () => {
      server.closeAllConnections();
      await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }};
}

/**
 * The profile directories a process of the benchmark's own tree works in: the name shows in its command line
 * (`--user-data-dir`) or in its environment (the worker's `TMPDIR`). Only these directories, and only the processes the
 * benchmark's own tree held, are the benchmark's: a browser that the Core serves a member with, or another run's, is not
 * a leak of this run even when it appears while this run is going.
 */
export function profileNamesOf(pid) {
  const names = new Set();
  for (const file of ["cmdline", "environ"]) {
    let text;
    try { text = readFileSync("/proc/" + pid + "/" + file, "utf8"); }
    catch (error) {
      if (!["ENOENT", "ESRCH", "EACCES", "EPERM"].includes(error.code)) throw error;
      continue;
    }
    for (const part of text.split("\0")) for (const piece of part.split(/[=/]/u)) if (workerProfileName.test(piece)) names.add(piece);
  }
  return names;
}

function isChromium(pid) {
  try {
    // Linux comm is limited to 15 bytes, including for the headless shell.
    const name = readFileSync("/proc/" + pid + "/comm", "utf8").trim();
    return /^(?:chrome|chromium|headless_shell|chrome-headless|chrome_crashpad)$/u.test(name);
  } catch (error) {
    if (error.code !== "ENOENT" && error.code !== "ESRCH") throw error;
    return false;
  }
}

async function profileDirectories() {
  const entries = await readdir("/dev/shm", {withFileTypes:true});
  return entries.filter(entry => entry.isDirectory() && workerProfileName.test(entry.name)).map(entry => entry.name).sort();
}

async function openBinding(backend, member, policy, worker) {
  const settings = {headless:true, locale:"en-US", timezoneId:"UTC", loginTtlMs:30000, sessionTtlMs:null};
  if (backend === "worker") {
    return openWorkerBinding({...settings, member}, new BrowserWorkerSupervisor({...policy, worker}));
  }
  const {openPlaywrightBinding} = await import("../../browser/playwright_binding.mjs");
  return openPlaywrightBinding({...settings, ...policy, publicContext:true, generic:true, idleTtlMs:600000, onClosed() {}});
}

async function allFinished(tasks) {
  const results = await Promise.allSettled(tasks);
  const failed = results.find(result => result.status === "rejected");
  if (failed) throw failed.reason;
}

// The worker script and fixture are injectable for the socket-free C52 smoke test.
export async function runBenchmark(config, {environment, fixture, worker} = {}) {
  const ticksPerSecond = Number((await execute("getconf", ["CLK_TCK"])).stdout.trim());
  if (!Number.isSafeInteger(ticksPerSecond) || ticksPerSecond <= 0) throw Error("Invalid CLK_TCK");
  const baselineProfiles = new Set(await profileDirectories());
  const baselineProcesses = new Set((await browserProcessTable()).map(({pid, start}) => pid + ":" + start));
  fixture ??= await startFixture();
  const members = Array.from({length:config.members}, (_, index) => ({member:"bench-" + (index + 1)}));
  const processSamples = [], samples = [], seen = new Set(), ownProfiles = new Set();
  const histogram = monitorEventLoopDelay({resolution:10});
  let peakChromium = 0, peakRss = null;
  const sampleThread = new Worker(new URL("./sample_thread.mjs", import.meta.url), {workerData:{ticksPerSecond}});
  let sampleId = 0;
  const waiting = new Map();
  sampleThread.on("message", ({id, row, error}) => {
    const entry = waiting.get(id);
    waiting.delete(id);
    if (entry) error ? entry.reject(Error(error)) : entry.resolve(row);
  });
  const requestSample = () => new Promise((resolve, reject) => {
    const id = ++sampleId;
    waiting.set(id, {resolve, reject});
    sampleThread.postMessage({id});
  });
  async function sample() {
    const row = await requestSample();
    const identities = [...row.processes.keys()].filter(id => !baselineProcesses.has(id));
    for (const id of identities) {
      if (!seen.has(id)) for (const name of profileNamesOf(id.split(":")[0])) ownProfiles.add(name);
      seen.add(id);
    }
    peakChromium = Math.max(peakChromium, identities.filter(id => isChromium(id.split(":")[0])).length);
    if (!row.values.truncated && Number.isFinite(row.values.tree_rss_bytes))
      peakRss = Math.max(peakRss ?? 0, row.values.tree_rss_bytes);
    return row;
  }

  let runError, closeError, scanError, window, coreCpu;
  const wallStart = performance.now();
  try {
    await allFinished(members.map(async item => {
      const start = performance.now();
      item.binding = await openBinding(config.backend, item.member, fixture.policy, worker);
      item.open_ms = performance.now() - start;
    }));
    const beforeCpu = process.cpuUsage();
    processSamples.push(await sample());
    let sampling = false;
    const sampler = setInterval(() => {
      if (sampling) return;
      sampling = true;
      sample().then(row => { processSamples.push(row); }, error => { scanError ??= error; }).finally(() => { sampling = false; });
    }, samplingIntervalMs);
    histogram.enable();
    try {
      await allFinished(members.map(async ({binding}) => {
        const calls = [
          ["navigate", () => binding.ui.navigate({surface:"page", url:fixture.origin + "/dense"})],
          ["observe_compact", () => binding.ui.observe({view:"compact"})],
          ["observe_interactive", () => binding.ui.observe({view:"interactive"})],
          ["navigate", () => binding.ui.navigate({surface:"page", url:fixture.origin + "/small"})]
        ];
        for (let round = 0; round < config.rounds; round++) {
          for (const [index, [operation, perform]] of calls.entries()) {
            if ((round || index) && config.think_ms) await delay(config.think_ms);
            const start = performance.now();
            let status;
            try { status = (await perform())?.status; }
            catch { status = "HARNESS_ERROR"; }
            samples.push({operation, status:typeof status === "string" ? status : "HARNESS_ERROR",
              ms:performance.now() - start});
          }
        }
      }));
    } finally {
      histogram.disable();
      clearInterval(sampler);
    }
    processSamples.push(await sample());
    coreCpu = process.cpuUsage(beforeCpu);
    if (scanError) throw scanError;
    window = accountWindow(processSamples, ticksPerSecond);
  } catch (error) {
    runError = error;
  } finally {
    try {
      await allFinished(members.filter(item => item.binding).map(async item => {
        const start = performance.now();
        await item.binding.dispose();
        item.close_ms = performance.now() - start;
      }));
    } catch (error) {
      closeError = error;
    }
  }
  const wall_ms = performance.now() - wallStart;
  await sampleThread.terminate();
  await fixture.close();
  // What this run left: the profile directories and processes of its own tree that are still there. What is new on the host
  // and was never in the tree (a member's browser the Core serves, another run) is told on stderr and does not fail the run.
  const newProfiles = (await profileDirectories()).filter(name => !baselineProfiles.has(name));
  const newProcesses = (await browserProcessTable()).filter(({pid, start}) => !baselineProcesses.has(pid + ":" + start));
  const leftovers = {
    profile_directories:newProfiles.filter(name => ownProfiles.has(name)),
    orphan_processes:newProcesses.filter(({pid, start}) => seen.has(pid + ":" + start)).map(({pid, start}) => ({pid, start}))
  };
  const foreign = {
    profile_directories:newProfiles.filter(name => !ownProfiles.has(name)),
    processes:newProcesses.filter(({pid, start}) => !seen.has(pid + ":" + start) && isChromium(pid)).length
  };
  console.error("worker-bench: own profile directories seen " + ownProfiles.size + ", left " + leftovers.profile_directories.length + "; own processes left " + leftovers.orphan_processes.length);
  if (foreign.profile_directories.length || foreign.processes)
    console.error("worker-bench: not this run's own (not counted): " + JSON.stringify(foreign));
  if (runError) throw runError;
  const event_loop_delay_ms = {
    p50:histogram.count ? histogram.percentile(50) / 1e6 : null,
    p99:histogram.count ? histogram.percentile(99) / 1e6 : null,
    max:histogram.count ? histogram.max / 1e6 : null
  };
  return assembleRun(config, environment, samples, {
    wall_ms, event_loop_delay_ms,
    window:{...window, sampling_interval_ms:samplingIntervalMs, core_cpu_seconds:(coreCpu.user + coreCpu.system) / 1e6,
      peak_rss_bytes:peakRss, peak_chromium_processes:peakChromium},
    members:members.map(({member, open_ms, close_ms}) => ({member, open_ms, close_ms:close_ms ?? null})),
    close_error:closeError?.message ?? null, leftovers
  });
}

async function realEnvironment() {
  const require = createRequire(new URL("../../browser/package.json", import.meta.url));
  const {chromium} = require("playwright");
  const cpu = cpus();
  return {commit_sha:(await git("rev-parse", "HEAD")).trim(), source_sha256:await sourceDigest(),
    node:process.version,
    chromium:(await execute(chromium.executablePath(), ["--version"], {timeout:10000})).stdout.trim(),
    hostname:hostname(), cpu_model:cpu[0]?.model, logical_cores:cpu.length};
}

export async function main(args, output = console) {
  const options = parseOptions(args);
  if (options.help) {
    output.log("Usage: worker_bench.mjs --backend inproc|worker --members N --rounds R --think-ms T --out DIR [--json]");
    output.log("       worker_bench.mjs --compare A_DIR B_DIR [--json]");
    return 0;
  }
  if (options.compare) {
    const runs = await Promise.all(options.compare.map(async dir => JSON.parse(await readFile(join(dir, reportName), "utf8"))));
    const result = compareRuns(...runs);
    if (options.json) output.log(JSON.stringify(result, null, 2));
    else {
      output.log(result.members + " members · worker / inproc");
      output.table(result.ratios);
      if (!Object.values(result.tree_cpu_complete).every(Boolean)) output.log("Tree CPU includes incomplete sampling");
      for (const gate of result.gates) output.log(gate.status, gate.name, JSON.stringify(gate.measured));
    }
    return result.pass ? 0 : 1;
  }
  const report = await runBenchmark(options.config, {environment:await realEnvironment()});
  await mkdir(options.out, {recursive:true});
  const path = resolve(options.out, reportName);
  await writeFile(path, JSON.stringify(report, null, 2) + "\n");
  if (options.json) output.log(JSON.stringify(report, null, 2));
  else output.log(path, "\n", report.errors.count + "/" + report.errors.attempts + " calls returned errors",
    JSON.stringify({close_error:report.close_error, leftovers:report.leftovers}));
  return benchmarkExitCode(report);
}

export function benchmarkExitCode(report) {
  return report.errors.count || report.close_error || Object.values(report.leftovers).some(items => items.length) ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; }).catch(error => { console.error(error.message); process.exitCode = 1; });
}
