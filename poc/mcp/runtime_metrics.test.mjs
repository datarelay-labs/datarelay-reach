import test from "node:test";
import assert from "node:assert/strict";
import {performance, PerformanceObserver} from "node:perf_hooks";
import {setTimeout as delay} from "node:timers/promises";
import {validateDeploymentConfig} from "../cert-verify/deployment_config.mjs";
import {createRuntimeMetrics, sampleProcessTree} from "./runtime_metrics.mjs";

function stat(parent, user, system, threads, start = 1) {
  const fields = Array(50).fill(0);
  Object.entries({0: "S", 1: parent, 11: user, 12: system, 17: threads, 19: start})
    .forEach(([index, value]) => { fields[index] = value; });
  return "123 (name with ) parentheses) " + fields.join(" ") + "\n";
}

function fakeProc() {
  const files = new Map([
    ["/proc", ["self", "10", "11", "12", "20", "30"]],
    ["/proc/self/fd", ["0", "4"]],
    ["/proc/10/stat", stat(1, 10, 2, 4)],
    ["/proc/11/stat", stat(10, 20, 3, 2)],
    ["/proc/12/stat", stat(11, 30, 4, 1)],
    ["/proc/30/stat", stat(1, 500, 4, 6)]
  ]);
  for (const pid of [10, 11, 12]) {
    files.set("/proc/" + pid + "/status", "VmRSS:\t" + pid + " kB\n");
    files.set("/proc/" + pid + "/smaps_rollup", "Pss: " + pid + " kB\n");
    files.set("/proc/" + pid + "/fd", ["3", "5", "9"]);
  }
  const calls = [];
  return {files, calls, readProc(path) {
    calls.push(path);
    if (!files.has(path)) throw Error("unreadable");
    return files.get(path);
  }};
}

test("process tree totals include nested children and tolerate a disappearing PID", () => {
  const {readProc, calls} = fakeProc();
  assert.deepEqual(sampleProcessTree(readProc, 10), {
    node_open_fds: 2, tree_process_count: 3, tree_thread_count: 7,
    tree_rss_bytes: 33 * 1024, tree_pss_bytes: 33 * 1024, tree_cpu_ticks: 69,
    tree_descendant_open_fds: 6
  });
  assert.equal(calls.filter(path => path === "/proc").length, 1);
  assert.ok(calls.includes("/proc/20/stat"));
  assert.ok(!calls.includes("/proc/30/status"));
});

test("the scan bound is 40 ms by default and a benchmark harness can pass a longer one", () => {
  // A reader that spends 50 ms on the directory listing: the service's bound truncates the scan, a longer one completes it.
  const {files} = fakeProc();
  const slowRead = path => {
    if (path === "/proc") for (const end = performance.now() + 50; performance.now() < end;);
    if (!files.has(path)) throw Error("unreadable");
    return files.get(path);
  };
  const bounded = sampleProcessTree(slowRead, 10);
  assert.equal(bounded.truncated, true);
  assert.equal(bounded.tree_process_count, 0, "a truncated scan reached none of the tree");
  const longer = sampleProcessTree(slowRead, 10, {maxScanMs: 5000});
  assert.equal(longer.truncated, undefined);
  assert.equal(longer.tree_cpu_ticks, 69);
});

test("unreadable proc files omit unavailable metrics", () => {
  const {readProc, files} = fakeProc();
  for (const path of ["/proc/self/fd", "/proc/10/smaps_rollup", "/proc/11/fd", "/proc/12/status"])
    files.delete(path);
  assert.deepEqual(sampleProcessTree(readProc, 10), {
    tree_process_count: 3, tree_thread_count: 7, tree_cpu_ticks: 69
  });
  files.clear();
  assert.deepEqual(sampleProcessTree(readProc, 10), {});
});

test("proc scan stops at the process cap and closes the directory iterator", () => {
  let read = 0, closed = false;
  function readProc(path) {
    if (path === "/proc/self/fd") return [];
    if (path !== "/proc") { read++; return ""; }
    return (function* () {
      try {
        for (let pid = 1; pid <= 3000; pid++) yield String(pid);
      } finally {
        closed = true;
      }
    })();
  }
  const metrics = createRuntimeMetrics({readProc, rootPid: 1, now: () => 0});
  assert.equal(metrics.sampleNow().truncated, true);
  assert.equal(read, 2000);
  assert.equal(closed, true);
});

test("proc scan stops at its elapsed time budget", () => {
  let clock = 0;
  const {readProc, calls} = fakeProc();
  const metrics = createRuntimeMetrics({rootPid: 10, now: () => clock, readProc: path => {
    clock += 15;
    return readProc(path);
  }});
  const sample = metrics.sampleNow();
  assert.equal(sample.truncated, true);
  assert.equal(sample.scan_ms, 45);
  assert.deepEqual(calls, ["/proc/self/fd", "/proc", "/proc/10/stat"]);
});

test("runtime samples use wall time and per-process CPU deltas across exit and PID reuse", t => {
  let cpu = {user: 100, system: 50};
  t.mock.method(process, "cpuUsage", () => cpu);
  let clock = 100;
  const {readProc, files, calls} = fakeProc();
  const metrics = createRuntimeMetrics({readProc, rootPid: 10, now: () => clock});
  assert.equal(metrics.sampleNow().tree_cpu_ticks, 0);
  files.set("/proc/10/stat", stat(1, 14, 4, 4));
  files.set("/proc/11/stat", stat(10, 1, 1, 2, 2));
  files.delete("/proc/12/stat");
  clock += 1500;
  cpu = {user: 175, system: 70};
  const sample = metrics.sampleNow();
  assert.equal(sample.kind, "runtime_metrics");
  assert.equal(sample.wall_ms, 1500);
  assert.equal(sample.node_cpu_user_us, 75);
  assert.equal(sample.node_cpu_system_us, 20);
  assert.equal(sample.tree_cpu_ticks, 6);
  assert.equal(sample.tree_process_count, 2);
  assert.equal(sample.scan_ms, 0);
  for (const [field, value] of Object.entries(sample))
    if (field !== "kind") assert.ok(Number.isFinite(value) && value >= 0, field);
  assert.equal(calls.filter(path => path === "/proc").length, 2);
});

test("runtime interval defaults to one minute and accepts zero or whole milliseconds from one second", () => {
  const base = {version: 1, mode: "central", resource: "https://service.invalid/mcp", redirects: [],
    port: 18000, maxSessions: 1};
  assert.equal(validateDeploymentConfig(base).runtime_metrics_interval_ms, 60000);
  for (const ms of [0, 1000, 1234])
    assert.equal(validateDeploymentConfig({...base, runtime_metrics_interval_ms: ms}).runtime_metrics_interval_ms, ms);
  for (const ms of [-1, 1, 999, 1000.1, "1000", null, undefined, Infinity, Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => validateDeploymentConfig({...base, runtime_metrics_interval_ms: ms}),
      {code: "INVALID_DEPLOYMENT_CONFIG", configKey: "runtime_metrics_interval_ms"});
});

test("runtime sampling waits for the interval, unrefs the timer and disconnects the GC observer on stop", async t => {
  const observed = t.mock.method(PerformanceObserver.prototype, "observe");
  const disconnected = t.mock.method(PerformanceObserver.prototype, "disconnect");
  const timeouts = t.mock.method(globalThis, "setTimeout");
  const samples = [];
  let next;
  const first = new Promise(resolve => { next = resolve; });
  const metrics = createRuntimeMetrics({intervalMs: 35, onSample(sample) { samples.push(sample); next(); },
    readProc: () => []});
  t.after(() => metrics.stop());
  const off = createRuntimeMetrics({intervalMs: 0, onSample: () => assert.fail("disabled sample")});
  off.start();
  assert.equal(timeouts.mock.callCount(), 0);
  metrics.start();
  metrics.start();
  assert.equal(observed.mock.callCount(), 1);
  assert.equal(timeouts.mock.callCount(), 1);
  assert.equal(timeouts.mock.calls[0].result.hasRef(), false);
  assert.deepEqual(samples, []);
  await Promise.race([first, delay(300).then(() => assert.ok(samples.length, "first interval did not arrive"))]);
  assert.ok(samples[0].wall_ms >= 35);
  metrics.stop();
  assert.equal(disconnected.mock.callCount(), 1);
  await delay(75);
  assert.equal(samples.length, 1);
});

test("runtime sample observes event-loop blocking and resets the delay histogram", async t => {
  const metrics = createRuntimeMetrics({readProc: () => []});
  t.after(() => metrics.stop());
  metrics.start();
  await delay(20);
  const until = performance.now() + 45;
  while (performance.now() < until) { /* synthetic event-loop blockage */ }
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.ok(metrics.sampleNow().event_loop_max_ms >= 40);
  assert.equal(metrics.sampleNow().event_loop_max_ms, 0);
});

test("runtime samples aggregate pending GC pauses and reset the GC interval", t => {
  const pauses = [{duration: 1.25}, {duration: 2.5}];
  t.mock.method(PerformanceObserver.prototype, "takeRecords", () => pauses.splice(0));
  const metrics = createRuntimeMetrics({readProc: () => []});
  t.after(() => metrics.stop());
  metrics.start();
  const sample = metrics.sampleNow();
  assert.equal(sample.gc_count, 2);
  assert.equal(sample.gc_total_ms, 3.75);
  assert.equal(sample.gc_max_ms, 2.5);
  const next = metrics.sampleNow();
  assert.equal(next.gc_count, 0);
  assert.equal(next.gc_total_ms, 0);
  assert.equal(next.gc_max_ms, 0);
});
