import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";

const read = path => readFileSync(new URL(path, import.meta.url), "utf8");

// This small grammar covers the binding declarations and returned object literals.
// Ignore comments and quoted strings before interpreting delimiters.
const token = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|[A-Za-z_$][\w$]*|\.\.\.|[^\s]/gu;
const closing = new Map([["{", "}"], ["(", ")"], ["[", "]"]]);

function literalAfter(source, anchor) {
  const match = anchor.exec(source);
  if (!match) throw Error(`Inventory source anchor missing: ${anchor}`);
  const tokens = source.slice(match.index + match[0].length).match(token)
    .filter(value => !value.startsWith("//") && !value.startsWith("/*"));
  if (tokens[0] !== "{") throw Error(`Expected an object at ${anchor}`);
  return tokens;
}

function fields(tokens, start = 0) {
  const entries = [];
  const stack = ["}"];
  let first = start + 1;
  for (let i = first; i < tokens.length; i++) {
    const value = tokens[i];
    if (stack.length === 1 && (value === "," || value === "}")) {
      if (first < i) entries.push(tokens.slice(first, i));
      first = i + 1;
    }
    if (closing.has(value)) stack.push(closing.get(value));
    else if (value === stack.at(-1)) stack.pop();
    if (!stack.length) return entries;
  }
  throw Error("Unclosed inventory source object");
}

function names(entries) {
  return entries.flatMap(entry => {
    if (entry[0] === "...") {
      if (entry.join("") === "...binding") return [];
      // Conditional spreads in the session return use condition ? {members} : {}.
      const branch = entry.indexOf("?");
      if (entry[1] !== "(" || branch < 0 || entry[branch + 1] !== "{")
        throw Error(`Unsupported inventory spread: ${entry.join(" ")}`);
      const fallback = entry.lastIndexOf(":");
      if (entry.slice(fallback).join("") !== ":{})")
        throw Error(`Unsupported inventory spread fallback: ${entry.join(" ")}`);
      return names(fields(entry, branch + 1));
    }
    if (!/^[A-Za-z_$][\w$]*$/u.test(entry[0]))
      throw Error(`Unsupported inventory member: ${entry.join(" ")}`);
    return [entry[0]];
  });
}

export function checkInventory({allocator, session, document}) {
  const inputs = names(fields(literalAfter(allocator, /export async function openBrowserBinding\(/u)));
  const members = [
    ...names(fields(literalAfter(session, /return Object\.freeze\((?=\{surface:)/u))),
    ...names(fields(literalAfter(allocator, /\?Object\.freeze\((?=\{\.\.\.binding)/u))),
  ];
  const issues = [];
  for (const [kind, found] of [["input", inputs], ["return", members]]) {
    const rows = [...document.matchAll(/^\| (input|return) \| `([^\x60]+)` \|/gmu)]
      .filter(row => row[1] === kind).map(row => row[2]);
    for (const name of new Set(found))
      if (!rows.includes(name)) issues.push(`Missing ${kind}: ${name}`);
    for (const name of new Set(rows)) {
      if (!found.includes(name)) issues.push(`Stale ${kind}: ${name}`);
      if (rows.indexOf(name) !== rows.lastIndexOf(name)) issues.push(`Duplicate ${kind}: ${name}`);
    }
  }
  return issues;
}

export function loadInventory() {
  return {
    allocator: read("../browser/browser_binding.mjs"),
    session: read("../browser/playwright_session.mjs"),
    document: read("../../docs/BROWSER_WORKER_BOUNDARY.md"),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const issues = checkInventory(loadInventory());
  if (issues.length) {
    console.error(issues.join("\n"));
    process.exitCode = 1;
  }
}
