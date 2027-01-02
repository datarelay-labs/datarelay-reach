// A1-3: host usage snapshot for the capacity allocator.
// `tree_rss_bytes` is the service cgroup's memory.current (cgroup v2): one file read that covers the Core and every worker
// below it, and the figure the kernel's OOM killer acts on. A whole-/proc scan is not used here: on this host it costs
// 100-200 ms of synchronous work on the Core event loop, and the 40 ms-bounded scan returns an empty tree.
// `spool_bytes` is /dev/shm usage: worker profiles and result spools live there.
// A snapshot is all-or-nothing: one failed or empty source throws, and the allocator then refuses (usage_unavailable).
import {readFileSync, readdirSync, statfsSync} from "node:fs";

export function parseMemAvailableBytes(text) {
  const match = /^MemAvailable:\s+(\d+)\s+kB$/mu.exec(String(text));
  return match ? Number(match[1]) * 1024 : undefined;
}

export function cgroupMemoryCurrentPath(procSelfCgroup) {
  const lines = String(procSelfCgroup).split("\n").filter(Boolean);
  if (lines.length !== 1) return undefined;
  const match = /^0::(\/[A-Za-z0-9_.@:\\/-]*)$/u.exec(lines[0]);
  if (!match || match[1].split("/").includes("..")) return undefined;
  return "/sys/fs/cgroup" + (match[1] === "/" ? "" : match[1]) + "/memory.current";
}

export const realUsageSources = () => ({
  readMeminfo:() => readFileSync("/proc/meminfo", "utf8"),
  countOpenFds:() => readdirSync("/proc/self/fd").length,
  treeRssBytes:() => {
    const path = cgroupMemoryCurrentPath(readFileSync("/proc/self/cgroup", "utf8"));
    return path === undefined ? undefined : Number(readFileSync(path, "utf8").trim());
  },
  tmpfsUsedBytes:() => {
    const {blocks, bfree, bsize} = statfsSync("/dev/shm");
    return (blocks - bfree) * bsize;
  }
});

export function createUsageReader(sources = realUsageSources()) {
  const measure = (name, read, parse = value => value) => {
    let value;
    try { value = parse(read()); } catch { throw Error(`usage unavailable: ${name}`); }
    if (!Number.isFinite(value) || value < 0) throw Error(`usage unavailable: ${name}`);
    return value;
  };
  return () => ({
    mem_available_bytes:measure("mem_available_bytes", sources.readMeminfo, parseMemAvailableBytes),
    tree_rss_bytes:measure("tree_rss_bytes", sources.treeRssBytes),
    open_fds:measure("open_fds", sources.countOpenFds),
    spool_bytes:measure("spool_bytes", sources.tmpfsUsedBytes)
  });
}
