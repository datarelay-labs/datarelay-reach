// A1-3: the public-worker open path goes through the capacity allocator and returns its place exactly once.
import assert from "node:assert/strict";
import test from "node:test";
import {createCapacityAllocator} from "./capacity.mjs";
import {createWorkerAdmission} from "./worker_admission.mjs";

const healthy = () => ({mem_available_bytes:8e9, tree_rss_bytes:1e9, open_fds:100, spool_bytes:0});
const allocatorOf = maxWorkers => createCapacityAllocator({maxWorkers, minFreeMemoryBytes:1e9, maxTreeRssBytes:4e9, maxOpenFds:1000,
  maxSpoolBytes:1e9, retryAfterSeconds:9, readUsage:healthy});
const fakeBinding = (extra = {}) => ({marker:"binding", disconnect:async () => true, dispose:async () => {}, ...extra});

test("A1-3 a refused admission opens no worker and tells the caller when to retry", async () => {
  const opened = [];
  const allocator = allocatorOf(1);
  const open = createWorkerAdmission({allocator, openWorker:async config => { opened.push(config.member); return fakeBinding(); }});
  await open({member:"a"});
  await assert.rejects(open({member:"b"}), error => {
    assert.equal(error.code, "WORKER_CAPACITY");
    assert.equal(error.reason, "worker_limit");
    assert.equal(error.retryAfterSeconds, 9);
    assert.match(error.message, /retry after 9 seconds/i);
    return true;
  });
  assert.deepEqual(opened, ["a"]);
});

test("A1-3 the same member cannot hold two workers", async () => {
  const open = createWorkerAdmission({allocator:allocatorOf(5), openWorker:async () => fakeBinding()});
  await open({member:"a"});
  await assert.rejects(open({member:"a"}), error => error.code === "WORKER_CAPACITY" && error.reason === "member_in_use");
});

test("A1-3 a failed open returns the place unless the cleanup is incomplete", async () => {
  let mode = "plain";
  const allocator = allocatorOf(1);
  const open = createWorkerAdmission({allocator, openWorker:async () => {
    throw Object.assign(Error("boom"), mode === "incomplete" ? {code:"NATIVE_CLEANUP_INCOMPLETE"} : {});
  }});
  await assert.rejects(open({member:"a"}), /boom/);
  assert.equal(allocator.status().workers, 0);
  mode = "incomplete";
  await assert.rejects(open({member:"a"}), /boom/);
  assert.equal(allocator.status().workers, 1, "a worker whose cleanup is unconfirmed keeps its place");
});

test("A1-3 dispose and a clean disconnect return the place once; an unclean disconnect keeps it", async () => {
  let clean = false;
  const allocator = allocatorOf(1);
  const open = createWorkerAdmission({allocator, openWorker:async () => fakeBinding({disconnect:async () => clean})});
  const first = await open({member:"a"});
  assert.equal(first.marker, "binding", "the binding's other members are preserved");
  assert.equal(await first.disconnect(), false);
  assert.equal(allocator.status().workers, 1);
  clean = true;
  assert.equal(await first.disconnect(), true);
  assert.equal(allocator.status().workers, 0);
  const second = await open({member:"a"});
  await second.dispose();
  await second.dispose();
  assert.equal(allocator.status().workers, 0);
  const third = await open({member:"a"});
  assert.equal(allocator.status().workers, 1);
  await third.dispose();
});
