#!/usr/bin/env node
// Compares a client's own record of its work-scoped calls with the Core journal's `work_call` lines, call by call
// (docs/WORK_BINDING_ROLLOUT.md, section 2b). It is the request-level evidence for "every call was bound to the work
// session the client meant"; the once-per-connection `work_binding` lines are not.
//
//   node reconcile_work_calls.mjs <client.json> <journal.txt> [--allow-default]
//
// client.json is a JSON array with one entry per work-scoped tool call the client made:
//   { "tool": "browser_navigate", "work": "<first 8 characters after ws_>" | null, "refused": true | false }
// `work` is the work session the call named (null when it named none); `refused` is true where the reply was a work-session
// refusal (reason work_session_*), so that the server logged it with no work session. Exit 0 only where the multiset of
// (tool, work session) of the client equals that of the server's lines, and (unless --allow-default) no line says the call
// was served by a default work session.
import { readFileSync } from "node:fs";

const [clientFile, journalFile, ...flags] = process.argv.slice(2);
if (!clientFile || !journalFile) {
  console.error("usage: reconcile_work_calls.mjs <client.json> <journal.txt> [--allow-default]");
  process.exit(2);
}
const allowDefault = flags.includes("--allow-default");
const field = (line, name) => new RegExp(`(?:^|\\s)${name}=(\\S+)`, "u").exec(line)?.[1];
const server = readFileSync(journalFile, "utf8")
  .split("\n")
  .filter(line => /(?:^|\s)work_call(?:\s|$)/u.test(line))
  .map(line => ({ tool: field(line, "tool"), work: field(line, "work") ?? "none", how: field(line, "how") ?? "?", line }));
const client = JSON.parse(readFileSync(clientFile, "utf8")).map(entry => ({
  tool: entry.tool,
  work: entry.refused || !entry.work ? "none" : entry.work,
}));
const tally = items => {
  const counts = new Map();
  for (const item of items) counts.set(`${item.tool} ${item.work}`, (counts.get(`${item.tool} ${item.work}`) ?? 0) + 1);
  return counts;
};
const problems = [];
const mine = tally(client);
const theirs = tally(server);
for (const key of new Set([...mine.keys(), ...theirs.keys()])) {
  if ((mine.get(key) ?? 0) !== (theirs.get(key) ?? 0)) {
    problems.push(`${key}: the client made ${mine.get(key) ?? 0} and the journal has ${theirs.get(key) ?? 0}`);
  }
}
if (!allowDefault) {
  const defaults = server.filter(item => item.how === "default");
  if (defaults.length) problems.push(`${defaults.length} call(s) were served by a default work session (they named none)`);
}
if (server.some(item => item.line.includes("ws_"))) problems.push("a journal line names a whole work session");
console.log(`client calls ${client.length}, journal work_call lines ${server.length}`);
if (problems.length) {
  console.log(`RECONCILE FAIL\n${problems.join("\n")}`);
  process.exit(1);
}
console.log("RECONCILE PASS");
