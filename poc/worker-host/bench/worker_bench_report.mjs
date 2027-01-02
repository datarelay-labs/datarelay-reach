import {parseArgs} from "node:util";
import {latencyStats} from "../../browser/bench_stats.mjs";

export const operations = ["navigate", "observe_compact", "observe_interactive"];
const backends = ["inproc", "worker"];
const identity = ["commit_sha", "source_sha256", "node", "chromium", "hostname", "cpu_model", "logical_cores"];
const workload = ["members", "rounds", "think_ms"];

export function parseOptions(args) {
  const {values, positionals, tokens} = parseArgs({args, allowPositionals:true, tokens:true, options:{
    backend:{type:"string"}, members:{type:"string"}, rounds:{type:"string"},
    "think-ms":{type:"string"}, out:{type:"string"}, json:{type:"boolean"},
    compare:{type:"string"}, help:{type:"boolean"}
  }});
  const names = tokens.filter(token => token.kind === "option").map(token => token.name);
  if (new Set(names).size !== names.length) throw Error("Duplicate option");
  if (values.help && args.length === 1) return {help:true};
  if (values.compare !== undefined) {
    if (names.some(name => name !== "compare" && name !== "json") ||
        positionals.length !== 1 || !values.compare.trim() || !positionals[0].trim())
      throw Error("--compare requires two report directories and accepts only --json");
    return {compare:[values.compare, positionals[0]], json:values.json ?? false};
  }
  if (positionals.length || values.help) throw Error("Unexpected arguments");
  function integer(key, min, max) {
    const value = Number(values[key]);
    if (!/^\d+$/u.test(values[key] ?? "") || !Number.isSafeInteger(value) || value < min || value > max)
      throw Error("--" + key + " must be an integer from " + min + " to " + max);
    return value;
  }
  if (!backends.includes(values.backend)) throw Error("--backend must be inproc or worker");
  if (!values.out?.trim()) throw Error("--out is required");
  return {config:{backend:values.backend, members:integer("members", 1, 1000),
    rounds:integer("rounds", 1, 100), think_ms:integer("think-ms", 0, 60000)},
    out:values.out, json:values.json ?? false};
}

function summarizeErrors(samples) {
  const counts = new Map();
  for (const {status} of samples) {
    if (status !== "OK") counts.set(status, (counts.get(status) ?? 0) + 1);
  }
  const count = [...counts.values()].reduce((sum, value) => sum + value, 0);
  return {attempts:samples.length, count, rate:samples.length ? count / samples.length : null,
    by_status:Object.fromEntries(counts)};
}

export function assembleRun(config, environment, samples, metrics) {
  return {
    schema_version:1, config, environment,
    operation_scope:"Public generic navigate and observe only",
    operations:Object.fromEntries(operations.map(operation => {
      const entries = samples.filter(sample => sample.operation === operation);
      return [operation, {...latencyStats(entries.map(sample => sample.ms)), errors:summarizeErrors(entries)}];
    })),
    errors:summarizeErrors(samples),
    ...metrics
  };
}

function requireRun(run) {
  const finite = value => Number.isFinite(value) && value >= 0;
  if (run?.schema_version !== 1 || !backends.includes(run.config?.backend) ||
      !workload.every(key => Number.isSafeInteger(run.config[key])) ||
      !identity.every(key => key === "logical_cores" ?
        Number.isSafeInteger(run.environment?.[key]) && run.environment[key] > 0 :
        typeof run.environment?.[key] === "string" && run.environment[key].trim()) ||
      !finite(run.wall_ms) || !finite(run.errors?.rate) || run.errors.rate > 1 ||
      !(run.event_loop_delay_ms?.p99 === null || finite(run.event_loop_delay_ms?.p99)) ||
      !(run.window?.cpu_seconds === null || finite(run.window?.cpu_seconds)) ||
      !["profile_directories", "orphan_processes"].every(key => Array.isArray(run.leftovers?.[key])) ||
      !operations.every(op => finite(run.operations?.[op]?.p95)))
    throw Error("Invalid worker benchmark report");
}

export function compareRuns(first, second) {
  requireRun(first);
  requireRun(second);
  if (first.config.backend === second.config.backend) throw Error("Expected one inproc and one worker report");
  const [worker, inproc] = first.config.backend === "worker" ? [first, second] : [second, first];
  for (const key of workload)
    if (worker.config[key] !== inproc.config[key]) throw Error("Workload mismatch: " + key);
  for (const key of identity)
    if (worker.environment[key] !== inproc.environment[key]) throw Error("Environment mismatch: " + key);

  const metrics = [
    ...operations.map(op => [op + " p95 ms", worker.operations[op].p95, inproc.operations[op].p95]),
    ["Wall time ms", worker.wall_ms, inproc.wall_ms],
    ["Core event-loop p99 ms", worker.event_loop_delay_ms.p99, inproc.event_loop_delay_ms.p99],
    ["Tree CPU seconds (sampled)", worker.window.cpu_seconds, inproc.window.cpu_seconds]
  ];
  const ratios = metrics.map(([metric, worker, inproc]) => ({
    metric, worker, inproc, worker_over_inproc:worker !== null && inproc > 0 ? worker / inproc : null
  }));
  const gate = (name, pass, measured) => ({name, status:pass ? "PASS" : "FAIL", measured});
  const p99 = worker.event_loop_delay_ms.p99;
  const gates = [
    gate("Worker Core event-loop p99 <= 50 ms", p99 !== null && p99 <= 50, {worker_ms:p99}),
    gate("Worker error rate <= inproc error rate", worker.errors.rate <= inproc.errors.rate,
      {worker:worker.errors.rate, inproc:inproc.errors.rate}),
    gate("No leftover profiles or orphan processes in either run",
      [worker, inproc].every(run => Object.values(run.leftovers).every(items => items.length === 0)),
      {worker:worker.leftovers, inproc:inproc.leftovers})
  ];
  if (worker.config.members >= 5)
    gates.push(gate("Worker wall time <= inproc wall time", worker.wall_ms <= inproc.wall_ms,
      {worker_ms:worker.wall_ms, inproc_ms:inproc.wall_ms}));
  return {members:worker.config.members, ratios, gates, pass:gates.every(({status}) => status === "PASS"),
    tree_cpu_complete:{worker:worker.window.cpu_complete, inproc:inproc.window.cpu_complete}};
}
