// A1-3: one capacity allocator for per-member Browser Workers. Pure: usage is injected, nothing here starts a process.
import assert from "node:assert/strict";
import test from "node:test";
import {createCapacityAllocator, capacityLimitsFromEnvironment} from "./capacity.mjs";

const healthy = () => ({mem_available_bytes:8e9, tree_rss_bytes:1e9, open_fds:100, spool_bytes:0});
const make = (options = {}) => createCapacityAllocator({maxWorkers:2, minFreeMemoryBytes:1e9, maxTreeRssBytes:4e9, maxOpenFds:1000,
  maxSpoolBytes:1e9, retryAfterSeconds:7, readUsage:healthy, ...options});

test("A1-3 admits up to the worker bound, refuses the next with retry guidance, and a release frees the place", () => {
  const allocator = make();
  const a = allocator.admit("a"), b = allocator.admit("b");
  assert.equal(a.ok, true);
  assert.equal(b.ok, true);
  const refused = allocator.admit("c");
  assert.deepEqual({ok:refused.ok, reason:refused.reason, retry_after_seconds:refused.retry_after_seconds}, {ok:false, reason:"worker_limit", retry_after_seconds:7});
  a.release();
  a.release();
  assert.equal(allocator.admit("c").ok, true, "a place freed once, and releasing twice frees nothing more");
  assert.equal(allocator.admit("d").ok, false);
});

test("A1-3 one worker per member: a second allocation for a member that holds one is refused", () => {
  const allocator = make({maxWorkers:5});
  const first = allocator.admit("m");
  assert.equal(allocator.admit("m").reason, "member_in_use");
  first.release();
  assert.equal(allocator.admit("m").ok, true);
});

test("A1-3 each resource has its own bound and reason", () => {
  const cases = [
    ["memory", {mem_available_bytes:5e8}],
    ["memory", {tree_rss_bytes:4e9}],
    ["fds", {open_fds:1000}],
    ["spool", {spool_bytes:1e9}]
  ];
  for (const [reason, usage] of cases) {
    const allocator = make({readUsage:() => ({...healthy(), ...usage})});
    const outcome = allocator.admit("m");
    assert.equal(outcome.ok, false, JSON.stringify(usage));
    assert.equal(outcome.reason, reason, JSON.stringify(usage));
    assert.equal(outcome.retry_after_seconds, 7);
  }
  const below = make({readUsage:() => ({...healthy(), mem_available_bytes:1e9, tree_rss_bytes:4e9 - 1, open_fds:999, spool_bytes:1e9 - 1})});
  assert.equal(below.admit("m").ok, true, "exactly at the free-memory floor and one below every ceiling is admitted");
});

test("A1-3 an unreadable or malformed usage snapshot refuses instead of guessing", () => {
  for (const readUsage of [() => { throw Error("proc"); }, () => ({}), () => ({...healthy(), open_fds:-1}), () => ({...healthy(), tree_rss_bytes:Number.NaN})]) {
    const outcome = make({readUsage}).admit("m");
    assert.deepEqual({ok:outcome.ok, reason:outcome.reason}, {ok:false, reason:"usage_unavailable"});
  }
});

test("A1-3 parallel admissions cannot exceed the bound", () => {
  const allocator = make({maxWorkers:3});
  const outcomes = Array.from({length:10}, (_, index) => allocator.admit("m" + index));
  assert.equal(outcomes.filter(outcome => outcome.ok).length, 3);
  assert.equal(allocator.status().workers, 3);
});

test("A1-3 status reports counts only and invalid member names or limits are refused", () => {
  const allocator = make();
  allocator.admit("a");
  assert.deepEqual(allocator.status(), {workers:1, max_workers:2, refused:0});
  allocator.admit("a");
  allocator.admit("b");
  allocator.admit("c");
  assert.deepEqual(allocator.status(), {workers:2, max_workers:2, refused:2});
  for (const member of ["", null, 7, "x".repeat(300)]) assert.equal(allocator.admit(member).reason, "invalid_member");
  assert.throws(() => createCapacityAllocator({maxWorkers:0, readUsage:healthy}), /capacity/i);
  assert.throws(() => createCapacityAllocator({maxWorkers:2, readUsage:null}), /capacity/i);
});

test("A1-3 limits come from the server environment with safe defaults and reject nonsense", () => {
  const defaults = capacityLimitsFromEnvironment({}, {cpus:8, totalMemoryBytes:16e9});
  assert.ok(defaults.maxWorkers >= 1 && defaults.maxWorkers <= 64);
  assert.ok(defaults.minFreeMemoryBytes > 0 && defaults.maxTreeRssBytes > defaults.minFreeMemoryBytes);
  const set = capacityLimitsFromEnvironment({ISOC_BROWSER_WORKER_MAX:"3", ISOC_BROWSER_WORKER_RETRY_AFTER_S:"11"}, {cpus:8, totalMemoryBytes:16e9});
  assert.equal(set.maxWorkers, 3);
  assert.equal(set.retryAfterSeconds, 11);
  for (const bad of ["0", "-1", "2.5", "abc", "999999"]) assert.throws(() => capacityLimitsFromEnvironment({ISOC_BROWSER_WORKER_MAX:bad}, {cpus:8, totalMemoryBytes:16e9}), /capacity/i);
});
