#!/usr/bin/env node
// Compares a client's own record of its work-scoped calls with the Core journal's `work_call` lines, call by call
// (docs/WORK_BINDING_ROLLOUT.md, section 2b). It is the request-level evidence for "every call was bound to the work
// session the client meant"; the once-per-connection `work_binding` lines are not.
//
//   node reconcile_work_calls.mjs <client.json> <journal.txt> [--allow-default]
//
// client.json is a JSON array with one entry per work-scoped tool call the client made, in the order it made them:
//   { "client": "<which chat>", "request": "<first 8 characters of the answer's _meta.correlation_id>" | null,
//     "tool": "browser_navigate", "work": "<first 8 characters after ws_>" | null, "refused": true | false, "stamp": "<reply w8>" | null }
// `work` is the work session the call named (null when it named none); `refused` is true where the reply was a work-session
// refusal (reason work_session_*), so that the server logged it with no work session. What ended work sessions left is read for
// the member and by no work session (`how=member`): only the three reading artifact tools may be served so, without a stamp.
//
// A call whose answer the client could identify has to be the one line with that request. A chat that is not shown the
// identifier leaves it null: then the calls of each work session have to come in the same order, which says less, and the
// result says how many were matched that way. Exit 0 only where every call has its own line and every line its own call,
// each work session was used by one chat over the connection that opened it, and (unless --allow-default) no line says the
// call was served by a default work session.
import { readFileSync } from "node:fs";

const [clientFile, journalFile, ...flags] = process.argv.slice(2);
if (!clientFile || !journalFile) {
  console.error("usage: reconcile_work_calls.mjs <client.json> <journal.txt> [--allow-default]");
  process.exit(2);
}
const allowDefault = flags.includes("--allow-default");
const field = (line, name) => new RegExp(`(?:^|\\s)${name}=(\\S+)`, "u").exec(line)?.[1];
const problems = [];
const shortId = value => typeof value === "string" && /^[0-9a-f]{8}$/u.test(value);
const validTool = value => typeof value === "string" && /^[a-z][a-z0-9_]*$/u.test(value);
const lines = readFileSync(journalFile, "utf8").split("\n");
const reads = new Set(["artifact_list", "artifact_fetch", "artifact_view"]);
const kind = (line, name) => new RegExp(`(?:^|\\s)${name}(?:\\s|$)`, "u").test(line);

const openedBy = new Map();
for (const line of lines.filter(line => kind(line, "work_opened"))) openedBy.set(field(line, "work"), field(line, "connection"));

const server = [], client = [];
for (const [index, line] of lines.filter(line => kind(line, "work_call")).entries()) {
  const [tool, work, how, connection, request] = ["tool", "work", "how", "connection", "request"].map(name => field(line, name));
  const refused = /^refused(?:_work_session_(?:unknown|closed|forbidden|limit|malformed|label))?$/u.test(how);
  if (!validTool(tool) || connection?.length !== 8 || !shortId(request) || line.includes("ws_") ||
      !(refused ? work === "none" : how === "member" ? work === "none" && reads.has(tool) : shortId(work) && (how === "named" || how === "default"))) {
    problems.push(`invalid journal call ${index + 1}`);
  } else {
    server.push({ tool, work, connection, request, how: refused ? "refused" : how });
  }
}
for (const [index, entry] of JSON.parse(readFileSync(clientFile, "utf8")).entries()) {
  const { client: chat, request, tool, work, refused, stamp } = entry;
  const member = refused === false && stamp === null && reads.has(tool);
  if (!validTool(tool) || typeof refused !== "boolean" || !(work === null || shortId(work)) || typeof chat !== "string" || !chat ||
      !(request === null || shortId(request)) || !(refused || member ? stamp === null : shortId(stamp) && (work === null || work === stamp))) {
    problems.push(`invalid client call or reply stamp ${index + 1}`);
  } else {
    client.push({ chat, request, tool, work: refused || member ? "none" : stamp, how: refused ? "refused" : member ? "member" : work === null ? "default" : "named" });
  }
}
if (!client.length) problems.push("no client calls");

const said = call => `${call.tool} ${call.work} ${call.how}`;
const pairs = [], left = new Set(server);
const byRequest = new Map();
for (const line of server) {
  if (byRequest.has(line.request)) problems.push(`request ${line.request} is twice in the journal`);
  byRequest.set(line.request, line);
}
for (const call of client.filter(call => call.request)) {
  const line = byRequest.get(call.request);
  if (!line) problems.push(`request ${call.request} (${said(call)}) is not in the journal`);
  else if (!left.delete(line)) problems.push(`request ${call.request} is twice in the client's record`);
  else if (said(line) !== said(call)) problems.push(`request ${call.request}: the client had ${said(call)} and the journal has ${said(line)}`);
  else pairs.push([call, line]);
}
// By order, within each work session. What was refused has none, so it is one sequence of its own.
const inOrder = new Map();
for (const call of client.filter(call => !call.request)) inOrder.set(call.work, [...(inOrder.get(call.work) ?? []), call]);
let ordered = 0;
for (const [work, calls] of inOrder) {
  const rest = [...left].filter(line => line.work === work);
  for (const [index, call] of calls.entries()) {
    const line = rest[index];
    if (!line) { problems.push(`${said(call)}: no journal line is left for this call`); continue; }
    left.delete(line);
    if (said(line) !== said(call)) problems.push(`call ${index + 1} of ${work}: the client had ${said(call)} and the journal has ${said(line)}`);
    else { pairs.push([call, line]); ordered += 1; }
  }
}
for (const line of left) problems.push(`${said(line)} (request ${line.request}): no client made this call`);

const chatOf = new Map(), connectionOf = new Map();
for (const [call, line] of pairs) {
  if (connectionOf.has(call.chat) && connectionOf.get(call.chat) !== line.connection) problems.push(`chat ${call.chat} came over two connections: ${connectionOf.get(call.chat)} and ${line.connection}`);
  connectionOf.set(call.chat, line.connection);
  if (line.work === "none") continue;
  if (chatOf.has(line.work) && chatOf.get(line.work) !== call.chat) problems.push(`work session ${line.work} was used by ${chatOf.get(line.work)} and by ${call.chat}`);
  chatOf.set(line.work, call.chat);
  if (line.how === "named" && openedBy.get(line.work) !== line.connection) problems.push(`work session ${line.work} was opened over ${openedBy.get(line.work) ?? "a connection the journal does not show"} and used over ${line.connection}`);
}
if (!allowDefault) {
  const defaults = server.filter(item => item.how === "default");
  if (defaults.length) problems.push(`${defaults.length} call(s) were served by a default work session (they named none)`);
}
console.log(`client calls ${client.length}, journal work_call lines ${server.length}, matched by request ${pairs.length - ordered}, by order ${ordered}`);
if (problems.length) {
  console.log(`RECONCILE FAIL\n${[...new Set(problems)].join("\n")}`);
  process.exit(1);
}
console.log("RECONCILE PASS");
