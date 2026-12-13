import {opendirSync, readFileSync} from "node:fs";
import {monitorEventLoopDelay, performance, PerformanceObserver} from "node:perf_hooks";

const MAX_PROCESSES = 2000;
const MAX_SCAN_MS = 40;

// The reader takes an absolute /proc path and a directory flag. Directory reads
// are lazy so the scan can close the handle as soon as its budget is exhausted.
function readProcFile(path, directory) {
  if (!directory) return readFileSync(path, "utf8");
  return (function* () {
    const handle = opendirSync(path);
    try {
      for (let entry; (entry = handle.readSync()) !== null;) yield entry.name;
    } finally {
      handle.closeSync();
    }
  })();
}

function procStat(raw) {
  if (typeof raw !== "string" || !raw.includes(") ")) return null;
  // comm can contain spaces and parentheses. Field 3 starts after the last ')'.
  const fields = raw.slice(raw.lastIndexOf(")") + 2).trim().split(/\s+/u);
  const [parent, user, system, threads, start] = [1, 11, 12, 17, 19].map(index => Number(fields[index]));
  if (![parent, user, system, threads, start].every(n => Number.isSafeInteger(n) && n >= 0)) return null;
  return {parent, ticks: user + system, threads, start};
}

function scanProcessTree(readProc, rootPid, now, started, maxScanMs = MAX_SCAN_MS) {
  const stats = new Map(), children = new Map(), cpuByProcess = new Map();
  let truncated = false;
  const inBudget = () => {
    if (now() - started < maxScanMs) return true;
    truncated = true;
    return false;
  };
  const read = path => {
    if (!inBudget()) return undefined;
    try { return readProc(path, false); } catch { return undefined; }
  };
  const countFds = path => {
    if (!inBudget()) return undefined;
    let count = 0;
    try {
      for (const entry of readProc(path, true)) {
        if (!inBudget()) return undefined;
        if (/^\d+$/u.test(entry)) count++;
      }
      return count;
    } catch { return undefined; }
  };
  const selfFds = countFds("/proc/self/fd");
  try {
    if (inBudget()) for (const entry of readProc("/proc", true)) {
      if (!inBudget()) break;
      if (!/^[1-9]\d*$/u.test(entry)) continue;
      if (stats.size === MAX_PROCESSES) {
        truncated = true;
        break;
      }
      const pid = Number(entry);
      const stat = procStat(read("/proc/" + pid + "/stat"));
      stats.set(pid, stat);
      if (!stat) continue;
      if (!children.has(stat.parent)) children.set(stat.parent, []);
      children.get(stat.parent).push(pid);
    }
  } catch {
    return {values: {...(selfFds === undefined ? {} : {node_open_fds: selfFds}),
      ...(truncated ? {truncated: true} : {})}, cpuByProcess};
  }
  let count = 0, threads = 0, rss = 0, pss = 0, fds = 0, cpu = 0;
  let pssAvailable = true, rssAvailable = true, fdsAvailable = true;
  const pending = [rootPid], seen = new Set();
  const bytes = (raw, pattern) => {
    const match = pattern.exec(typeof raw === "string" ? raw : "");
    return match ? Number(match[1]) * 1024 : undefined;
  };
  for (const pid of pending) {
    if (seen.has(pid)) continue;
    seen.add(pid);
    pending.push(...(children.get(pid) ?? []));
    const stat = stats.get(pid);
    if (!stat) continue;
    count++;
    threads += stat.threads;
    cpu += stat.ticks;
    cpuByProcess.set(pid + ":" + stat.start, stat.ticks);
    if (!inBudget()) {
      rssAvailable = pssAvailable = fdsAvailable = false;
      continue;
    }
    const path = "/proc/" + pid;
    const processRss = bytes(read(path + "/status"), /^VmRSS:\s+(\d+)\s+kB$/mu);
    const processPss = bytes(read(path + "/smaps_rollup"), /^Pss:\s+(\d+)\s+kB$/mu);
    rssAvailable &&= processRss !== undefined;
    pssAvailable &&= processPss !== undefined;
    rss += processRss ?? 0;
    pss += processPss ?? 0;
    if (pid !== rootPid) {
      const processFds = countFds(path + "/fd");
      fdsAvailable &&= processFds !== undefined;
      fds += processFds ?? 0;
    }
  }
  inBudget();
  return {values: {
    ...(selfFds === undefined ? {} : {node_open_fds: selfFds}),
    tree_process_count: count, tree_thread_count: threads, tree_cpu_ticks: cpu,
    ...(count && rssAvailable ? {tree_rss_bytes: rss} : {}),
    ...(count && pssAvailable ? {tree_pss_bytes: pss} : {}),
    ...(count && fdsAvailable ? {tree_descendant_open_fds: fds} : {}),
    ...(truncated ? {truncated: true} : {})
  }, cpuByProcess};
}

// Absolute CPU ticks for a point-in-time benchmark sample. Pair with a monotonic
// wall clock. The journal uses per-process intervals to avoid subtracting exited PIDs.
// The service's own journal sampler keeps the 40 ms bound so that it never takes time from requests. A benchmark harness
// samples from its own process, outside any request, and passes a longer bound so that a busy host does not truncate it.
export function sampleProcessTree(readProc = readProcFile, rootPid = process.pid, {maxScanMs = MAX_SCAN_MS} = {}) {
  const now = () => performance.now();
  return scanProcessTree(readProc, rootPid, now, now(), maxScanMs).values;
}

export function createRuntimeMetrics({intervalMs = 60000, onSample = () => {},
  readProc = readProcFile, now = () => performance.now(), rootPid = process.pid} = {}) {
  let timer, histogram, observer, previousTime, previousCpu, previousTree;
  let gcCount = 0, gcTotal = 0, gcMax = 0;
  function recordGc(entries) {
    for (const {duration} of entries) {
      gcCount++;
      gcTotal += duration;
      gcMax = Math.max(gcMax, duration);
    }
  }
  function baseline() {
    previousTime = now();
    previousCpu = process.cpuUsage();
    previousTree = undefined;
  }
  function sampleNow() {
    if (previousTime === undefined) baseline();
    const started = now();
    const {rss, heapUsed, external, arrayBuffers} = process.memoryUsage();
    const cpu = process.cpuUsage();
    recordGc(observer?.takeRecords() ?? []);
    const hasDelay = histogram?.count > 0;
    const sample = {
      kind: "runtime_metrics",
      wall_ms: started - previousTime,
      event_loop_p50_ms: hasDelay ? histogram.percentile(50) / 1e6 : 0,
      event_loop_p99_ms: hasDelay ? histogram.percentile(99) / 1e6 : 0,
      event_loop_max_ms: hasDelay ? histogram.max / 1e6 : 0,
      gc_count: gcCount, gc_total_ms: gcTotal, gc_max_ms: gcMax,
      node_rss_bytes: rss, node_heap_used_bytes: heapUsed, node_external_bytes: external,
      node_array_buffers_bytes: arrayBuffers,
      node_cpu_user_us: cpu.user - previousCpu.user,
      node_cpu_system_us: cpu.system - previousCpu.system
    };
    histogram?.reset();
    gcCount = gcTotal = gcMax = 0;
    const {values, cpuByProcess} = scanProcessTree(readProc, rootPid, now, started);
    if (Object.hasOwn(values, "tree_cpu_ticks")) {
      let delta = 0;
      for (const [identity, ticks] of cpuByProcess) {
        const prior = previousTree?.get(identity);
        if (prior !== undefined) delta += Math.max(0, ticks - prior);
      }
      values.tree_cpu_ticks = delta;
    }
    previousTime = started;
    previousCpu = cpu;
    previousTree = cpuByProcess;
    Object.assign(sample, values, {scan_ms: now() - started});
    return sample;
  }
  return {
    start() {
      if (timer || intervalMs === 0) return;
      baseline();
      previousTree = scanProcessTree(readProc, rootPid, now, previousTime).cpuByProcess;
      histogram = monitorEventLoopDelay({resolution: 10});
      histogram.enable();
      observer = new PerformanceObserver(list => recordGc(list.getEntries()));
      observer.observe({entryTypes: ["gc"]});
      // Schedule against a monotonic deadline so fractional clock readings
      // cannot produce a sample before the interval has elapsed.
      function schedule(delay) {
        const scheduled = setTimeout(() => {
          const remaining = intervalMs - (now() - previousTime);
          if (remaining > 0) return schedule(Math.ceil(remaining));
          try {
            onSample(sampleNow());
          } catch {
            // Diagnostics are best-effort.
          } finally {
            if (timer === scheduled) schedule(Math.max(0, Math.ceil(intervalMs - (now() - previousTime))));
          }
        }, Math.min(delay, 2147483647)).unref();
        timer = scheduled;
      }
      schedule(Math.max(0, Math.ceil(intervalMs - (now() - previousTime))));
    },
    stop() {
      clearTimeout(timer);
      timer = undefined;
      histogram?.disable();
      histogram = undefined;
      observer?.disconnect();
      observer = undefined;
      previousTime = previousCpu = previousTree = undefined;
      gcCount = gcTotal = gcMax = 0;
    },
    sampleNow
  };
}
