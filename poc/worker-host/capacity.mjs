// A1-3: one capacity allocator for per-member Browser Workers.
// Admission is synchronous (no await between the check and the claim), so parallel callers cannot exceed a bound.
// Usage is injected: this module never reads /proc and never starts a process. Anything unreadable refuses (fail closed).
const MAX_MEMBER_LENGTH = 128;
const WORKER_CEILING = 64;
const GIB = 1024 ** 3;
const MIB = 1024 ** 2;

const isCount = value => Number.isFinite(value) && value >= 0;

export function createCapacityAllocator({maxWorkers, minFreeMemoryBytes = 0, maxTreeRssBytes = Infinity, maxOpenFds = Infinity,
  maxSpoolBytes = Infinity, retryAfterSeconds = 5, readUsage} = {}) {
  if (!Number.isInteger(maxWorkers) || maxWorkers < 1) throw Error("capacity: maxWorkers must be a positive integer");
  if (typeof readUsage !== "function") throw Error("capacity: readUsage must be a function");
  const held = new Set();
  let refused = 0;
  const refuse = reason => {
    refused += 1;
    return Object.freeze({ok:false, reason, retry_after_seconds:retryAfterSeconds});
  };
  const admit = member => {
    if (typeof member !== "string" || member.length < 1 || member.length > MAX_MEMBER_LENGTH) return refuse("invalid_member");
    if (held.has(member)) return refuse("member_in_use");
    if (held.size >= maxWorkers) return refuse("worker_limit");
    let usage;
    try { usage = readUsage(); } catch { return refuse("usage_unavailable"); }
    if (!usage || !isCount(usage.mem_available_bytes) || !isCount(usage.tree_rss_bytes) || !isCount(usage.open_fds) || !isCount(usage.spool_bytes))
      return refuse("usage_unavailable");
    if (usage.mem_available_bytes < minFreeMemoryBytes || usage.tree_rss_bytes >= maxTreeRssBytes) return refuse("memory");
    if (usage.open_fds >= maxOpenFds) return refuse("fds");
    if (usage.spool_bytes >= maxSpoolBytes) return refuse("spool");
    held.add(member);
    let released = false;
    return Object.freeze({ok:true, release() {
      if (released) return;
      released = true;
      held.delete(member);
    }});
  };
  const status = () => ({workers:held.size, max_workers:maxWorkers, refused});
  return Object.freeze({admit, status});
}

const integerSetting = (env, name, fallback, min, max) => {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  if (!/^[0-9]+$/.test(String(raw))) throw Error(`capacity: ${name} must be an integer`);
  const value = Number(raw);
  if (value < min || value > max) throw Error(`capacity: ${name} must be between ${min} and ${max}`);
  return value;
};

export function capacityLimitsFromEnvironment(env, {cpus, totalMemoryBytes}) {
  const defaultWorkers = Math.min(WORKER_CEILING, Math.max(1, Math.floor(cpus) * 2));
  const minFreeMemoryBytes = Math.max(512 * MIB, Math.floor(totalMemoryBytes * 0.1));
  return Object.freeze({
    maxWorkers:integerSetting(env, "ISOC_BROWSER_WORKER_MAX", defaultWorkers, 1, WORKER_CEILING),
    retryAfterSeconds:integerSetting(env, "ISOC_BROWSER_WORKER_RETRY_AFTER_S", 5, 1, 300),
    minFreeMemoryBytes,
    maxTreeRssBytes:Math.max(minFreeMemoryBytes + GIB, Math.floor(totalMemoryBytes * 0.6)),
    maxOpenFds:integerSetting(env, "ISOC_BROWSER_WORKER_MAX_FDS", 4096, 64, 1048576),
    maxSpoolBytes:2 * GIB
  });
}
