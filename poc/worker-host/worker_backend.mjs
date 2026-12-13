// A1-3: the public Browser Worker backend, built from the server environment.
// Returns null when no member is configured (the default), so the in-process path is untouched and capacity
// settings are not even read. Invalid capacity settings throw here, at construction.
import {availableParallelism, totalmem} from "node:os";
import {createCapacityAllocator, capacityLimitsFromEnvironment} from "./capacity.mjs";
import {createWorkerAdmission} from "./worker_admission.mjs";
import {createUsageReader} from "./usage.mjs";

export function createWorkerBackend({env = process.env, host = {cpus:availableParallelism(), totalMemoryBytes:totalmem()},
  readUsage = createUsageReader(), openWorker} = {}) {
  const members = new Set((env.ISOC_BROWSER_WORKER_MEMBERS ?? "").split(",").map(id => id.trim()).filter(Boolean));
  if (!members.size) return null;
  const allocator = createCapacityAllocator({...capacityLimitsFromEnvironment(env, host), readUsage});
  return Object.freeze({
    select:member => members.has(member) ? "worker" : "inproc",
    open:createWorkerAdmission({allocator, openWorker}),
    status:allocator.status
  });
}
