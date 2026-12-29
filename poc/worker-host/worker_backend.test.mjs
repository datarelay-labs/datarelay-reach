// A1-3: building the public-worker backend from the server environment. Kept free of poc/mcp imports so it runs in any CI job.
import assert from "node:assert/strict";
import test from "node:test";
import {createWorkerBackend} from "./worker_backend.mjs";

const host = {cpus:8, totalMemoryBytes:16e9};
const healthy = () => ({mem_available_bytes:8e9, tree_rss_bytes:1e9, open_fds:100, spool_bytes:0});
const build = (env, extra = {}) => createWorkerBackend({env, host, readUsage:healthy, openWorker:async () => ({disconnect:async () => true, dispose:async () => {}}), ...extra});

test("A1-3 without worker members there is no worker backend and capacity settings are not read", () => {
  assert.equal(build({ISOC_BROWSER_WORKER_MEMBERS:"", ISOC_BROWSER_WORKER_MAX:"0"}), null);
  assert.equal(build({}), null);
});

test("A1-3 members are parsed from the list and selection is exact", () => {
  const backend = build({ISOC_BROWSER_WORKER_MEMBERS:" a , b,,"});
  assert.equal(backend.select("a"), "worker");
  assert.equal(backend.select("b"), "worker");
  assert.equal(backend.select("c"), "inproc");
  assert.equal(backend.select("a "), "inproc", "no fuzzy matching of member ids");
});

test("A1-3 an invalid capacity setting fails at construction, before any session is served", () => {
  for (const bad of ["0", "-1", "2.5", "x", "9999"]) {
    assert.throws(() => build({ISOC_BROWSER_WORKER_MEMBERS:"a", ISOC_BROWSER_WORKER_MAX:bad}), /capacity/i, bad);
  }
});

test("A1-3 the configured bound is enforced through the returned open function", async () => {
  const backend = build({ISOC_BROWSER_WORKER_MEMBERS:"a,b", ISOC_BROWSER_WORKER_MAX:"1", ISOC_BROWSER_WORKER_RETRY_AFTER_S:"4"});
  await backend.open({member:"a"});
  await assert.rejects(backend.open({member:"b"}), error => error.code === "WORKER_CAPACITY" && error.retryAfterSeconds === 4);
});
