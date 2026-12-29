import assert from "node:assert/strict";
import {mkdir, mkdtemp, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {spawn} from "node:child_process";
import {join} from "node:path";
import test from "node:test";
import {fileURLToPath} from "node:url";
import {benchmarkExitCode, main, profileNamesOf, runBenchmark} from "./worker_bench.mjs";
import {assembleRun, compareRuns, parseOptions} from "./worker_bench_report.mjs";

const environment = {commit_sha:"head", source_sha256:"source", node:"v24", chromium:"Chrome 155",
  hostname:"host", cpu_model:"model", logical_cores:8};
const options = ["--backend", "worker", "--members", "2", "--rounds", "2", "--think-ms", "0", "--out", "out"];

test("validates benchmark and comparison options", () => {
  assert.deepEqual(parseOptions([...options, "--json"]), {config:{backend:"worker", members:2, rounds:2,
    think_ms:0}, out:"out", json:true});
  assert.deepEqual(parseOptions(["--compare", "A", "B"]), {compare:["A", "B"], json:false});
  assert.deepEqual(parseOptions(["--help"]), {help:true});
  for (const [index, value] of [[1,"raw"], [3,"0"], [3,"1.5"], [3,"9007199254740992"], [5,"0"],
    [7,"-1"], [7,"60001"], [7,"0x10"], [9," "]]) {
    const args = [...options];
    args[index] = value;
    assert.throws(() => parseOptions(args));
  }
  for (const args of [options.slice(0, -2), [...options, "--unknown"], [...options, "--backend", "inproc"],
    ["--compare", "A"], ["--compare", "A", "B", "--members", "2"], ["--compare", "A", "B", "C"]])
    assert.throws(() => parseOptions(args));
});

test("assembles nearest-rank latency, counts and status errors", () => {
  const config = parseOptions(options).config;
  const samples = Array.from({length:100}, (_, index) => ({
    operation:"navigate", ms:100 - index, status:index === 0 ? "FORBIDDEN" : "OK"
  }));
  samples.push({operation:"observe_compact", ms:5, status:"HARNESS_ERROR"});
  const report = assembleRun(config, environment, samples, {wall_ms:150});
  assert.equal(report.schema_version, 1);
  assert.deepEqual(report.config, config);
  assert.deepEqual(report.environment, environment);
  assert.match(report.operation_scope, /navigate and observe only/u);
  assert.equal(report.wall_ms, 150);
  assert.deepEqual(report.operations.navigate, {count:100, min:1, p50:50, p95:95, p99:99, max:100,
    errors:{attempts:100, count:1, rate:0.01, by_status:{FORBIDDEN:1}}});
  assert.deepEqual(report.operations.observe_interactive, {count:0, min:null, p50:null, p95:null, p99:null, max:null,
    errors:{attempts:0, count:0, rate:null, by_status:{}}});
  assert.deepEqual(report.errors, {attempts:101, count:2, rate:2/101, by_status:{FORBIDDEN:1, HARNESS_ERROR:1}});
});

function pair(members = 5) {
  const samples = ["navigate", "observe_compact", "observe_interactive"].map(operation =>
    ({operation, ms:10, status:"OK"}));
  const make = (backend, p99, cpu, speed) => assembleRun({backend, members, rounds:5, think_ms:1500},
    {...environment}, samples.map(sample => ({...sample, ms:sample.ms * speed})), {
      wall_ms:100, event_loop_delay_ms:{p99}, window:{cpu_seconds:cpu, cpu_complete:true},
      leftovers:{profile_directories:[], orphan_processes:[]}
    });
  return [make("inproc", 25, 2, 1), make("worker", 50, 1, 2)];
}

test("reports worker-over-inproc ratios and inclusive gate boundaries", () => {
  const [inproc, worker] = pair();
  const result = compareRuns(worker, inproc);
  assert.deepEqual(result, compareRuns(inproc, worker));
  assert.deepEqual(result.ratios.map(row => row.worker_over_inproc), [2, 2, 2, 1, 2, 0.5]);
  assert.deepEqual(result.gates.map(gate => gate.status), ["PASS", "PASS", "PASS", "PASS"]);
  assert.equal(result.pass, true);
  for (const [index, mutate] of [
    [0, run => { run.event_loop_delay_ms.p99 = 50.001; }],
    [0, run => { run.event_loop_delay_ms.p99 = null; }],
    [1, run => { run.errors.rate = 0.001; }],
    [2, run => { run.leftovers.profile_directories.push("isoc-playwright-abcdef"); }],
    [2, run => { run.leftovers.orphan_processes.push({pid:123, start:"456"}); }],
    [3, run => { run.wall_ms = 100.001; }]
  ]) {
    const failed = structuredClone(worker);
    mutate(failed);
    const comparison = compareRuns(inproc, failed);
    assert.equal(comparison.pass, false);
    assert.deepEqual(comparison.gates.flatMap((gate, i) => gate.status === "FAIL" ? [i] : []), [index]);
  }
  const [smallInproc, smallWorker] = pair(1);
  smallWorker.wall_ms = 200;
  assert.equal(compareRuns(smallInproc, smallWorker).pass, true);
  inproc.leftovers.orphan_processes.push({pid:123, start:"456"});
  assert.equal(compareRuns(inproc, worker).pass, false);
  const [largeInproc, largeWorker] = pair(10);
  largeWorker.wall_ms = 100.001;
  assert.equal(compareRuns(largeInproc, largeWorker).pass, false);
});

test("refuses mismatched identities, workload and backends", () => {
  const [inproc, worker] = pair();
  for (const key of Object.keys(environment)) {
    const mismatch = structuredClone(worker);
    mismatch.environment[key] = key === "logical_cores" ? 16 : "different";
    assert.throws(() => compareRuns(inproc, mismatch), new RegExp(key));
  }
  for (const key of ["members", "rounds", "think_ms"]) {
    const mismatch = structuredClone(worker);
    mismatch.config[key]++;
    assert.throws(() => compareRuns(inproc, mismatch), new RegExp(key));
  }
  assert.throws(() => compareRuns(worker, worker), /one inproc and one worker/u);
  assert.throws(() => compareRuns({}, worker), /Invalid worker benchmark report/u);
});

test("compare CLI prints failures and returns exit code 1", async t => {
  const root = await mkdtemp(join(tmpdir(), "worker-bench-test-"));
  t.after(() => rm(root, {recursive:true, force:true}));
  const [inproc, worker] = pair();
  worker.event_loop_delay_ms.p99 = 51;
  for (const run of [inproc, worker]) {
    const directory = join(root, run.config.backend);
    await mkdir(directory);
    await writeFile(join(directory, "worker-bench.json"), JSON.stringify(run));
  }
  const lines = [], tables = [];
  const code = await main(["--compare", join(root, "inproc"), join(root, "worker")],
    {log:(...args) => lines.push(args.join(" ")), table:rows => tables.push(rows)});
  assert.equal(code, 1);
  assert.match(lines.join("\n"), /FAIL Worker Core event-loop p99 <= 50 ms.*51/u);
  assert.equal(tables[0][0].worker_over_inproc, 2);
});

test("runs two members and two rounds through the C52 fake worker", {timeout:20000}, async () => {
  let closed = false;
  const fixture = {origin:"http://fixture.test", policy:{}, close:async () => { closed = true; }};
  const worker = fileURLToPath(new URL("../fake_worker.mjs", import.meta.url));
  const config = {...parseOptions(options).config, think_ms:15};
  const report = await runBenchmark(config, {environment, fixture, worker});
  assert.equal(closed, true);
  assert.equal(report.members.length, 2);
  for (const item of report.members) {
    assert.ok(Number.isFinite(item.open_ms));
    assert.ok(Number.isFinite(item.close_ms));
  }
  assert.equal(report.close_error, null);
  assert.deepEqual(report.leftovers, {profile_directories:[], orphan_processes:[]});
  assert.equal(report.operations.navigate.count, 8);
  assert.equal(report.operations.navigate.errors.count, 0);
  assert.equal(report.operations.observe_compact.count, 4);
  assert.equal(report.operations.observe_interactive.count, 4);
  // The C52 fake implements navigation only. Its observation replies have no body.
  assert.deepEqual(report.errors, {attempts:16, count:8, rate:0.5, by_status:{HARNESS_ERROR:8}});
  assert.equal(benchmarkExitCode(report), 1);
  assert.ok(report.wall_ms >= report.window.wall_ms);
  assert.ok(Number.isFinite(report.event_loop_delay_ms.p99));
  assert.ok(Number.isFinite(report.window.core_cpu_seconds));
  assert.ok(Number.isFinite(report.window.cpu_seconds));
  assert.ok(report.window.peak_rss_bytes > 0);
  assert.equal(report.window.peak_chromium_processes, 0);
});

test("a profile directory is the run's own only if a process of its tree works in it", async t => {
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 5000)", "--", "--user-data-dir=/dev/shm/isoc-playwright-AbC123/profile"],
    {env:{...process.env, TMPDIR:"/dev/shm/isoc-playwright-ZyX987"}, stdio:"ignore"});
  t.after(() => child.kill());
  await new Promise(resolve => setTimeout(resolve, 200));
  // The command line names one and the environment another; a name that is no profile name is not one.
  assert.deepEqual([...profileNamesOf(child.pid)].sort(), ["isoc-playwright-AbC123", "isoc-playwright-ZyX987"]);
  assert.deepEqual([...profileNamesOf(2 ** 22 + 12345)], []);
});

test("a profile directory that appears on the host without a process of the run's tree is not the run's leftover", {timeout:20000}, async t => {
  const foreign = "/dev/shm/isoc-playwright-Fo" + String(process.pid % 10000).padStart(4, "0").slice(0, 4);
  t.after(() => rm(foreign, {recursive:true, force:true}));
  // Another service (a Core serving a member) makes it while the run is going.
  const fixture = {origin:"http://fixture.test", policy:{}, close:async () => { await mkdir(foreign); }};
  const worker = fileURLToPath(new URL("../fake_worker.mjs", import.meta.url));
  const config = {...parseOptions(options).config, think_ms:0};
  const report = await runBenchmark(config, {environment, fixture, worker});
  assert.deepEqual(report.leftovers, {profile_directories:[], orphan_processes:[]});
});
