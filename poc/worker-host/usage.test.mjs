// A1-3: the host usage snapshot the capacity allocator reads. Sources are injected; the real ones are /proc and statfs.
import assert from "node:assert/strict";
import test from "node:test";
import {createUsageReader, parseMemAvailableBytes, cgroupMemoryCurrentPath} from "./usage.mjs";

const sources = (overrides = {}) => ({
  readMeminfo:() => "MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\n",
  countOpenFds:() => 120,
  treeRssBytes:() => 3e9,
  tmpfsUsedBytes:() => 5e8,
  ...overrides
});

test("A1-3 usage reader returns the four measures the allocator needs", () => {
  assert.deepEqual(createUsageReader(sources())(), {mem_available_bytes:8000000 * 1024, tree_rss_bytes:3e9, open_fds:120, spool_bytes:5e8});
});

test("A1-3 MemAvailable parsing accepts only the exact kB line", () => {
  assert.equal(parseMemAvailableBytes("MemAvailable:    1024 kB\n"), 1024 * 1024);
  for (const text of ["", "MemFree: 5 kB\n", "MemAvailable: abc kB\n", "MemAvailable: 5 MB\n", "MemAvailable: -5 kB\n"]) {
    assert.equal(parseMemAvailableBytes(text), undefined, JSON.stringify(text));
  }
});

test("A1-3 a source that fails or reports nothing makes the whole snapshot unavailable instead of a partial guess", () => {
  for (const key of ["readMeminfo", "countOpenFds", "treeRssBytes", "tmpfsUsedBytes"]) {
    assert.throws(createUsageReader(sources({[key]:() => { throw Error("proc"); }})), /usage/i, key + " throws");
    assert.throws(createUsageReader(sources({[key]:() => undefined})), /usage/i, key + " undefined");
  }
});

test("A1-3 tree memory is the service cgroup's memory.current, resolved only from a plain cgroup v2 line", () => {
  assert.equal(cgroupMemoryCurrentPath("0::/system.slice/isoc-mcp-dev.service\n"), "/sys/fs/cgroup/system.slice/isoc-mcp-dev.service/memory.current");
  assert.equal(cgroupMemoryCurrentPath("0::/\n"), "/sys/fs/cgroup/memory.current");
  for (const text of ["", "1:name=systemd:/x\n", "0::/a/../../etc\n", "0::relative/path\n", "0::/a b\n", "0::/a\n0::/b\n"]) {
    assert.equal(cgroupMemoryCurrentPath(text), undefined, JSON.stringify(text));
  }
});

test("A1-3 a failing source is reported as an unavailable usage snapshot, not as its raw error", () => {
  assert.throws(createUsageReader(sources({countOpenFds:() => { throw Error("EMFILE secret-path"); }})), error => /usage unavailable: open_fds/.test(error.message) && !/secret-path/.test(error.message));
});
