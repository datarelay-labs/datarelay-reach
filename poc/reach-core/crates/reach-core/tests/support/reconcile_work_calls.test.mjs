import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("reconciliation requires actual, correctly stamped calls and matching binding modes", t => {
  const dir = mkdtempSync(join(tmpdir(), "work-calls-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const script = fileURLToPath(new URL("./reconcile_work_calls.mjs", import.meta.url));
  const call = { tool: "site_list", work: "12345678", stamp: "12345678", refused: false };
  const line = "work_call connection=abcdef01 work=12345678 tool=site_list how=named";
  function check(status, calls, journal, ...flags) {
    writeFileSync(join(dir, "client"), JSON.stringify(calls));
    writeFileSync(join(dir, "journal"), journal);
    const result = spawnSync(process.execPath, [script, "client", "journal", ...flags], { cwd: dir, encoding: "utf8" });
    assert.equal(result.status, status, result.stderr + result.stdout);
    assert.match(result.stdout, status ? /RECONCILE FAIL/u : /RECONCILE PASS/u);
  }
  check(0, [call], line);
  check(1, [], "");
  check(1, [call, call], line);
  check(1, [call], line.replace("how=named", ""));
  check(1, [{ ...call, stamp: null }], line);
  check(1, [{ ...call, stamp: "deadbeef" }], line);
  const fallback = line.replace("named", "default");
  check(1, [{ ...call, work: null }], fallback);
  check(0, [{ ...call, work: null }], fallback, "--allow-default");
  check(1, [call], fallback, "--allow-default");
  const denied = line.replace("12345678", "none").replace("named", "refused_work_session_forbidden");
  check(0, [{ ...call, stamp: null, refused: true }], denied);
  check(1, [call], denied);
});
