import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./reconcile_work_calls.mjs", import.meta.url));
function checker(t) {
  const dir = mkdtempSync(join(tmpdir(), "work-calls-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return (expected, calls, journal, ...flags) => {
    writeFileSync(join(dir, "client"), JSON.stringify(calls));
    writeFileSync(join(dir, "journal"), [journal].flat().join("\n"));
    const result = spawnSync(process.execPath, [script, "client", "journal", ...flags], { cwd: dir, encoding: "utf8" });
    if (expected === true) assert.match(result.stdout, /RECONCILE PASS/u, result.stdout + result.stderr);
    else assert.match(result.stdout, expected);
    assert.equal(result.status, expected === true ? 0 : 1, result.stdout + result.stderr);
  };
}
const A = "12345678", B = "9abcdef0";
const opened = [`work_opened connection=abcdef01 work=${A}`, `work_opened connection=abcdef01 work=${B}`];
const call = (request, over = {}) => ({ client: "one", request, tool: "site_list", work: A, stamp: A, refused: false, ...over });
const line = (request, over = {}) => {
  const { work = A, tool = "site_list", how = "named", connection = "abcdef01" } = over;
  return `work_call connection=${connection} work=${work} tool=${tool} how=${how} request=${request}`;
};

test("reconciliation requires actual, correctly stamped calls and matching binding modes", t => {
  const check = checker(t);
  check(true, [call("00000001")], [...opened, line("00000001")]);
  check(/no client calls/u, [], opened);
  check(/invalid journal call/u, [call("00000001")], [...opened, line("00000001").replace("how=named", "")]);
  check(/invalid journal call/u, [call("00000001")], [...opened, line("00000001").replace(/ request=.*/u, "")]);
  check(/invalid client call/u, [call("00000001", { stamp: null })], [...opened, line("00000001")]);
  check(/invalid client call/u, [call("00000001", { stamp: "deadbeef" })], [...opened, line("00000001")]);
  const fallback = [...opened, line("00000001", { how: "default" })];
  check(/default work session/u, [call("00000001", { work: null })], fallback);
  check(true, [call("00000001", { work: null })], fallback, "--allow-default");
  check(/the client had/u, [call("00000001")], fallback, "--allow-default");
  const denied = [...opened, line("00000001", { work: "none", how: "refused_work_session_forbidden" })];
  check(true, [call("00000001", { stamp: null, refused: true })], denied);
  check(/the client had/u, [call("00000001")], denied);
});

test("equal counts are not enough: exchanged, missing and doubled calls are found one by one", t => {
  const check = checker(t);
  const other = { work: B, stamp: B };
  const calls = [call("00000001"), call("00000002", other)];
  const right = [...opened, line("00000001"), line("00000002", { work: B })];
  check(true, calls, right);
  // Each went to the work session of the other; the counts are the same.
  check(/request 00000001: the client had/u, calls, [...opened, line("00000001", { work: B }), line("00000002")]);
  check(/request 00000002 .* is not in the journal/u, calls, right.slice(0, 3));
  check(/no client made this call/u, calls.slice(0, 1), right);
  check(/twice in the client's record/u, [calls[0], calls[0]], [...opened, line("00000001")]);
  check(/twice in the journal/u, calls.slice(0, 1), [...opened, line("00000001"), line("00000001")]);
});

test("a chat that is not shown the identifier is compared by order, and the result says so", t => {
  const check = checker(t);
  const calls = [call(null, { tool: "browser_navigate" }), call(null, { tool: "browser_observe" })];
  const lines = [line("00000001", { tool: "browser_navigate" }), line("00000002", { tool: "browser_observe" })];
  check(true, calls, [...opened, ...lines]);
  check(/call 1 of 12345678/u, calls, [...opened, ...lines.toReversed()]);
  check(/by order 2/u, calls, [...opened, ...lines, line("00000003")]);
  check(/no journal line is left/u, [...calls, call(null)], [...opened, ...lines]);
});

test("a work session belongs to one chat and to the connection that opened it", t => {
  const check = checker(t);
  const two = [call("00000001"), call("00000002", { client: "two" })];
  check(/was used by one and by two/u, two, [...opened, line("00000001"), line("00000002")]);
  check(/was opened over abcdef01 and used over 0badcafe/u, [call("00000001")], [...opened, line("00000001", { connection: "0badcafe" })]);
  check(/the journal does not show/u, [call("00000001")], [line("00000001")]);
  const apart = [call("00000001"), call("00000002", { work: B, stamp: B })];
  check(/came over two connections/u, apart, [opened[0], `work_opened connection=0badcafe work=${B}`, line("00000001"), line("00000002", { work: B, connection: "0badcafe" })]);
});

test("a read of what ended work sessions left belongs to none, and nothing else may be served so", t => {
  const check = checker(t);
  const read = (over = {}) => call("00000001", { tool: "artifact_list", work: null, stamp: null, ...over });
  const served = (over = {}) => line("00000001", { tool: "artifact_list", work: "none", how: "member", ...over });
  check(true, [read()], [...opened, served()]);
  check(true, [read({ tool: "artifact_fetch", work: A })], [...opened, served({ tool: "artifact_fetch" })]);
  check(/invalid journal call/u, [read()], [...opened, served({ work: A })]);
  check(/invalid journal call/u, [read()], [...opened, served({ tool: "artifact_retain" })]);
  check(/invalid client call/u, [read({ tool: "artifact_retain" })], [...opened, served()]);
  // A read that an open work session served is no read of the member's.
  check(/the client had/u, [read()], [...opened, line("00000001", { tool: "artifact_list" })]);
  check(/the client had/u, [call("00000001", { tool: "artifact_list" })], [...opened, served()]);
});
