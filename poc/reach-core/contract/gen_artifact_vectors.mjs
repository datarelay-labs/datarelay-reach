// Read-only scenario generator for the Rust reach-artifact store.
// Each scenario is a script of operations run against the real Node store
// (browser/session_artifacts.mjs) with a fake clock, a fake timer queue and a
// real temporary spool directory. Identifiers are replaced by tokens in order
// of first appearance, so the Rust replay compares behaviour, not UUIDs.
import {createHash} from "node:crypto";
import {mkdtemp, mkdir, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {writeFile as save} from "node:fs/promises";

const MiB = 1024 * 1024;
const base = {file: 100, binding: 150, global: 300, items: 3, ttl: 1000, maxLifetime: 5000, relay: 1000, redelivery: 300};
const text = (s, n = 1) => ({s, n});
const expansions = new Map();
const expand = ({s, n}) => {
  const key = s + "\u0000" + n;
  if (!expansions.has(key)) expansions.set(key, s.repeat(n));
  return expansions.get(key);
};
const digests = new Map();
const uuid = n => "aaaaaaaa-0000-4000-8000-" + n.toString(16).padStart(12, "0");
const sha = value => {
  if (typeof value === "string" && value.length > 4096) {
    if (!digests.has(value)) digests.set(value, createHash("sha256").update(value).digest("hex"));
    return digests.get(value);
  }
  return createHash("sha256").update(value).digest("hex");
};

function png(width, height, size = 33) {
  const out = Buffer.alloc(Math.max(size, 33));
  Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]).copy(out);
  out.writeUInt32BE(13, 8);
  out.write("IHDR", 12, "ascii");
  out.writeUInt32BE(width, 16);
  out.writeUInt32BE(height, 20);
  return out;
}

const put = (u, name, content, offset, len, extra = {}) => ({op: "put", u, name, mime: "application/octet-stream", content, offset, len, ...extra});
const file = (u, name, content, extra) => put(u, name, content, 0, expand(content).length, extra);
const shot = (w, h, extra = {}) => ({w, h, ...extra});

export const scenarios = [
  {name: "upload lifecycle", config: {limits: base}, ops: [
    put(1, "a.txt", text("0123456789"), 0, 6),
    {op: "list"},
    put(1, "a.txt", text("0123456789"), 6, 4),
    {op: "list"},
    {op: "read", ref: 1},
    {op: "advance", ms: 100},
    {op: "read", ref: 1},
    {op: "advance", ms: 500},
    {op: "list"},
    {op: "read", ref: 1},
    {op: "usage"}
  ]},
  {name: "upload refusals", config: {limits: base}, ops: [
    put(2, "b.txt", text("abcdef"), 0, 3, {sha: "bad"}),
    put(2, "b.txt", text("abcdef"), 0, 3),
    put(2, "other.txt", text("abcdef"), 3, 3),
    put(3, "b.txt", text("abcdef"), 0, 3, {sha: "bad"}),
    put(3, "b.txt", text("abcdef"), 3, 3, {sha: "bad"}),
    put(4, "c.txt", text("x", 101), 0, 10),
    put(5, "c.txt", text("x", 10), 0, 10, {total: 5}),
    put(6, "", text("x", 10), 0, 10),
    put(7, "c\u0001.txt", text("x", 10), 0, 10),
    put(8, "c.txt", text("x", 10), 0, 10, {mime: "not a mime"}),
    {op: "put_raw", input: {upload_id: uuid(9)}},
    {op: "put_raw", input: {upload_id: "nope", name: "a", mime_type: "text/plain", total_bytes: 1, sha256: sha("x"), offset: 0, data_base64: "eA=="}},
    {op: "put_raw", input: null},
    put(10, "z.txt", text("", 1), 0, 0, {total: 0}),
    put(11, "../../etc/pass:wd.txt", text("pw"), 0, 2),
    {op: "list"}
  ]},
  {name: "quota and reclaim", config: {limits: base}, ops: [
    file(1, "one.bin", text("a", 100)),
    file(2, "two.bin", text("b", 100)),
    {op: "usage"},
    {op: "read", ref: 1, offset: 0, limit: 100},
    file(2, "two.bin", text("b", 100)),
    {op: "usage"},
    {op: "list"},
    {op: "read", ref: 1},
    file(3, "three.bin", text("c", 10)),
    file(4, "four.bin", text("d", 10)),
    file(5, "five.bin", text("e", 10)),
    file(6, "six.bin", text("f", 10)),
    {op: "read", ref: 3},
    file(6, "six.bin", text("f", 10)),
    {op: "list"},
    {op: "usage"}
  ]},
  {name: "reclaim order", config: {limits: base}, ops: [
    file(1, "a.bin", text("a", 60)),
    file(2, "b.bin", text("b", 60)),
    {op: "read", ref: 1},
    {op: "advance", ms: 10},
    {op: "read", ref: 2},
    {op: "advance", ms: 10},
    file(3, "c.bin", text("c", 60)),
    {op: "read", ref: 1},
    {op: "read", ref: 2},
    {op: "read", ref: 3},
    {op: "usage"},
    {op: "list"}
  ]},
  {name: "reclaim for items", config: {limits: {...base, binding: 1000, global: 1000}}, ops: [
    file(1, "a.bin", text("a", 10)),
    file(2, "b.bin", text("b", 10)),
    file(3, "c.bin", text("c", 10)),
    {op: "read", ref: 1},
    {op: "advance", ms: 10},
    {op: "read", ref: 2},
    {op: "advance", ms: 10},
    file(4, "d.bin", text("d", 10)),
    {op: "read", ref: 1},
    {op: "read", ref: 2},
    {op: "read", ref: 3},
    {op: "list"},
    {op: "usage"}
  ]},
  {name: "ranged delivery", config: {limits: base}, ops: [
    file(1, "r.bin", text("0123456789", 4)),
    {op: "read", ref: 1, limit: 16},
    {op: "read", ref: 1, offset: 16, limit: 16, defer: true},
    {op: "ack", start: 16, length: 16},
    {op: "read", ref: 1, offset: 40, limit: 16},
    {op: "read", ref: 1, offset: -1, limit: 16},
    {op: "read", ref: 1, offset: 32, limit: 16},
    {op: "list"},
    {op: "advance", ms: 400},
    {op: "read", ref: 1, offset: 0, limit: 16, defer: true},
    {op: "ack", start: 0, length: 8},
    {op: "ack", start: 8, length: 8},
    {op: "read", ref: 1, offset: 0, limit: 16},
    {op: "advance", ms: 301},
    {op: "read", ref: 1, offset: 0, limit: 16},
    {op: "list"}
  ]},
  {name: "lifetime", config: {limits: base}, ops: [
    file(1, "t.bin", text("t", 10)),
    {op: "advance", ms: 900},
    {op: "read", ref: 1, offset: 0, limit: 4},
    {op: "advance", ms: 900},
    {op: "list"},
    {op: "read", ref: 1, offset: 0, limit: 4},
    {op: "advance", ms: 2000},
    {op: "read", ref: 1, offset: 0, limit: 4},
    {op: "advance", ms: 1500},
    {op: "read", ref: 1, offset: 0, limit: 4},
    {op: "read", ref: "missing"},
    {op: "list"}
  ]},
  {name: "session and authentication", config: {limits: base}, ops: [
    file(1, "s.bin", text("s", 10)),
    {op: "verify", value: false},
    {op: "list"},
    file(2, "s2.bin", text("s", 10)),
    {op: "read", ref: 1},
    {op: "capture", surface: "dash", items: [shot(10, 10)]},
    {op: "verify", value: true},
    {op: "read", ref: 1},
    {op: "clear"},
    {op: "read", ref: 1},
    {op: "list"},
    file(3, "s3.bin", text("s", 10)),
    {op: "usage"},
    {op: "close"},
    {op: "list"},
    {op: "read", ref: 3},
    file(4, "s4.bin", text("s", 10)),
    {op: "capture", surface: "dash", items: [shot(10, 10)]},
    {op: "usage"}
  ]},
  {name: "captures", config: {limits: base}, ops: [
    {op: "capture", surface: "dash", items: [shot(100, 50)]},
    {op: "capture", surface: "dash", items: [shot(3841, 10)]},
    {op: "capture", surface: "dash", items: [shot(3840, 2161)]},
    {op: "capture", surface: "dash", items: [shot(0, 10)]},
    {op: "capture", surface: "dash", items: [shot(10, 10, {expected: {width: 11, height: 10}})]},
    {op: "capture", surface: "", items: [shot(10, 10)]},
    {op: "capture", surface: "dash", items: []},
    {op: "capture", surface: "dash", items: [shot(10, 10), shot(20, 20)], render: {css_viewport: {width: 10, height: 20}, dpr: 1, scale: 1, method: "native", upscaled: false, layout_changed: false}},
    {op: "capture", surface: "dash", items: [shot(10, 10)], render: {css_viewport: {width: 0, height: 20}, dpr: 1, scale: 1, method: "native", upscaled: false, layout_changed: false}},
    {op: "capture", surface: "dash", items: [shot(10, 10)], source: {url: "https://example.invalid/p", title: "T"}},
    {op: "capture", surface: "dash", items: [shot(10, 10)], source: {url: "javascript:alert(1)", title: "T"}},
    {op: "capture", surface: "dash", items: [shot(10, 10)], source: {url: "https://example.invalid/\u0007", title: "T"}},
    {op: "capture", surface: "dash", items: [shot(10, 10)], source: {url: null, title: null, url_redacted: true}},
    {op: "capture", surface: "dash", items: [{w: 10, h: 10, tile: {index: 0, x: 0, y: 0, width: 10, height: 10, overlap_x: 0, overlap_y: 0}}]},
    {op: "capture", surface: "dash", items: [{w: 10, h: 10, tile: {index: 600, x: 0, y: 0, width: 10, height: 10, overlap_x: 0, overlap_y: 0}}]},
    {op: "capture", surface: "dash", items: [{w: 10, h: 10, tile: {index: 1, x: 0, y: 0, width: 10, height: 10, overlap_x: 10, overlap_y: 0}}]},
    {op: "list"}
  ]},
  {name: "capture memory limits", config: {limits: base, evictDelivered: false}, ops: [
    ...Array.from({length: 8}, (_, i) => ({op: "capture", surface: "s" + i, items: [shot(10 + i, 10)]})),
    {op: "capture", surface: "overflow", items: [shot(30, 30)]},
    {op: "read", ref: 1},
    {op: "capture", surface: "overflow", items: [shot(30, 30)]},
    {op: "list"}
  ]},
  {name: "capture eviction of delivered", config: {limits: base, evictDelivered: true}, ops: [
    {op: "capture", surface: "a", items: [shot(10, 10, {pad: 8 * MiB})]},
    {op: "capture", surface: "b", items: [shot(10, 11, {pad: 8 * MiB})]},
    {op: "capture", surface: "c", items: [shot(10, 12, {pad: 8 * MiB})]},
    {op: "capture", surface: "d", items: [shot(10, 13, {pad: 8 * MiB})]},
    {op: "read", ref: 1},
    {op: "read", ref: 2, offset: 0},
    {op: "capture", surface: "d", items: [shot(10, 13, {pad: 8 * MiB})]},
    {op: "list"},
    {op: "capture", surface: "e", items: [shot(10, 14, {pad: 8 * MiB + 1})]},
    {op: "advance", ms: 1001},
    {op: "list"},
    {op: "read", ref: 3}
  ]},
  {name: "original downloads", config: {limits: base}, ops: [
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/files/report%20one.csv", mime: "text/csv", chunks: [text("ab", 5), text("cd", 5)]},
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/files/bad.csv", mime: "text/csv", chunks: [text("ab", 5)], sha: "bad"},
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/files/short.csv", mime: "text/csv", chunks: [text("ab", 5)], bytes: 11},
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/files/long.csv", mime: "text/csv", chunks: [text("ab", 5), text("cd", 5)], bytes: 15},
    {op: "download", surface: "dash", kind: "other", url: "https://example.invalid/x", mime: "text/csv", chunks: [text("ab", 5)]},
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/x", mime: "bad mime", chunks: [text("ab", 5)]},
    {op: "download", surface: "dash", kind: "image", url: "https://example.invalid/%E0%A4%A.png", mime: "image/png", chunks: [text("ab", 5)]},
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/", mime: "text/plain", chunks: []},
    {op: "download", surface: "dash", kind: "link", url: "https://example.invalid/big", mime: "text/plain", chunks: [text("x", 101)]},
    {op: "read", ref: 1},
    {op: "list"},
    {op: "usage"}
  ]},
  {name: "browser downloads", config: {limits: {...base, items: 8, binding: 300, global: 400}}, ops: [
    {op: "ingest", file: "d1", content: text("pdfdata", 4), name: "Report.PDF", mime: "application/pdf"},
    {op: "ingest", file: "d2", content: text("zz", 3), name: "weird.xyz", mime: null},
    {op: "ingest", file: "d3", content: text("q", 3), name: "blob.csv", mime: "bad mime"},
    {op: "ingest", file: "d4", content: text("x", 101), name: "huge.bin", mime: null},
    {op: "ingest", file: "d5", content: text("y", 90), name: "ninety.bin", mime: "application/octet-stream"},
    {op: "ingest", file: "d6", content: text("y", 90), name: "ninety2.bin", mime: "application/octet-stream", temporary: [["d7", 100]]},
    {op: "list"},
    {op: "usage"}
  ]},
  {name: "attachments", config: {limits: base}, ops: [
    file(1, "up1.bin", text("m", 20)),
    {op: "capture", surface: "dash", items: [shot(10, 10)]},
    {op: "attach", refs: [1, 2]},
    {op: "attach", refs: [1, "missing"]},
    {op: "release"},
    {op: "usage"},
    {op: "advance", ms: 1001},
    {op: "attach", refs: [1]},
    {op: "attach", refs: [2]}
  ]},
  {name: "relay quota", config: {limits: {...base, relay: 40}}, ops: [
    file(1, "up1.bin", text("m", 20)),
    {op: "capture", surface: "dash", items: [shot(10, 10)]},
    {op: "attach", refs: [1]},
    {op: "attach", refs: [2]},
    {op: "release"},
    {op: "attach", refs: [2]},
    {op: "release"},
    {op: "attach", refs: [1, 2]}
  ]},
  {name: "attachments by path", config: {limits: {...base, file: 64 * MiB, binding: 128 * MiB, global: 1024 * MiB, items: 8, relay: 100 * MiB}}, ops: [
    ...Array.from({length: 92}, (_, i) => put(1, "big.bin", text("x", 46 * MiB), i * 512 * 1024, Math.min(512 * 1024, 46 * MiB - i * 512 * 1024))),
    {op: "capture", surface: "a", items: [shot(10, 10, {pad: 8 * MiB})]},
    {op: "attach", refs: [1, 2]},
    {op: "usage"},
    {op: "clear"},
    {op: "usage"},
    {op: "release"},
    {op: "usage"}
  ]}
];

const tokenizer = () => {
  const ids = [];
  const pattern = /[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}/gu;
  // Client-chosen upload ids are already deterministic and stay literal.
  const fixed = id => id.startsWith("aaaaaaaa-0000-4000-8000-");
  return {
    ids,
    normalize(value, directory) {
      return JSON.parse(JSON.stringify(canon(value, directory)).replace(pattern, id => {
        if (fixed(id)) return id;
        let index = ids.indexOf(id);
        if (index < 0) index = ids.push(id) - 1;
        return "<id:" + (index + 1) + ">";
      }));
    }
  };
};

function canon(value, directory) {
  if (Buffer.isBuffer(value)) {
    return value.length <= 64 ? {$bytes: value.toString("latin1")} : {$len: value.length, $sha256: sha(value)};
  }
  if (typeof value === "string") return directory && value.startsWith(directory) ? "$SPOOL" + value.slice(directory.length) : value;
  if (Array.isArray(value)) return value.map(item => canon(item, directory));
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (typeof value[key] === "function" || value[key] === undefined) continue;
      out[key] = canon(value[key], directory);
    }
    return out;
  }
  return value;
}

async function run(scenario) {
  const {createSessionArtifacts} = await import("../../browser/session_artifacts.mjs");
  const realNow = Date.now, realSet = globalThis.setTimeout, realClear = globalThis.clearTimeout;
  let now = 1700000000000, authenticated = true, timers = [], serial = 0;
  Date.now = () => now;
  globalThis.setTimeout = (fn, delay) => {
    const timer = {fn, due: now + delay, serial: serial++, unref() { return this; }};
    timers.push(timer);
    return timer;
  };
  globalThis.clearTimeout = timer => { timers = timers.filter(candidate => candidate !== timer); };
  const root = await mkdtemp(join(tmpdir(), "reach-artifact-vectors-"));
  const temporary = new Map();
  await mkdir(join(root, "spool"));
  const downloads = join(root, "spool", "browser");
  await mkdir(downloads);
  const spool = {
    directory: join(root, "spool"),
    usage(except) {
      let bytes = 0;
      for (const [path, size] of temporary) if (path !== except) bytes += size;
      return {binding: bytes, global: bytes};
    },
    reserveTemporary(path) { temporary.delete(path); return () => {}; }
  };
  const store = createSessionArtifacts({
    origin: "https://fixture.invalid", verify: async () => ({authenticated}),
    evictDelivered: scenario.config.evictDelivered ?? false, spool, limits: scenario.config.limits
  });
  const names = tokenizer();
  const results = [];
  let lastRead;
  const attached = [];
  const resolve = ref => ref === "missing" ? "ffffffff-ffff-4fff-8fff-ffffffffffff" : names.ids[ref - 1];
  const settle = async () => {
    for (;;) {
      const due = timers.filter(timer => timer.due <= now).sort((a, b) => a.due - b.due || a.serial - b.serial)[0];
      if (!due) return;
      timers = timers.filter(timer => timer !== due);
      due.fn();
    }
  };
  try {
    for (const step of scenario.ops) {
      let result;
      switch (step.op) {
        case "advance": now += step.ms; await settle(); result = {now}; break;
        case "verify": authenticated = step.value; result = {authenticated}; break;
        case "put": {
          const content = expand(step.content);
          const total = step.total ?? content.length;
          result = await store.put({upload_id: uuid(step.u), name: step.name, mime_type: step.mime, total_bytes: total,
            sha256: step.sha === "bad" ? sha("bad") : sha(content), offset: step.offset,
            data_base64: Buffer.from(content.slice(step.offset, step.offset + step.len)).toString("base64")});
          break;
        }
        case "put_raw": result = await store.put(step.input); break;
        case "read": {
          const options = {};
          for (const key of ["offset", "limit"]) if (step[key] !== undefined) options[key] = step[key];
          if (step.defer) options.deferDelivery = true;
          result = await store.read(resolve(step.ref), options);
          lastRead = result;
          break;
        }
        case "ack": lastRead.acknowledge(step.start, step.length); result = {acknowledged: [step.start, step.length]}; break;
        case "list": result = await store.list(); break;
        case "usage": result = store.fileUsage(); break;
        case "clear": store.clear(); result = {cleared: true}; break;
        case "close": store.close(); result = {closed: true}; break;
        case "capture": {
          const captures = step.items.map(item => ({bytes: png(item.w, item.h, item.pad), expected: item.expected, tile: item.tile}));
          result = store.storeCaptures(captures, step.surface, step.render, step.source, undefined);
          break;
        }
        case "download": {
          const chunks = step.chunks.map(chunk => Buffer.from(expand(chunk)));
          const all = Buffer.concat(chunks);
          // The worker receives an original as it comes. Its digest is counted here, so a file that is said to have another one is
          // for whoever was told so to refuse: the store of the Core does.
          const received = store.receiveOriginal({url: step.url, kind: step.kind, mime_type: step.mime}, step.surface, step.bytes ?? all.length);
          result = received;
          if (received.status !== "OK") break;
          for (const chunk of chunks) if (result.status === "OK") result = received.append(chunk);
          if (step.sha === "bad") {received.abort(); result = {status: "FILE_HASH_MISMATCH"};}
          if (result.status === "OK") result = received.finish();
          break;
        }
        case "ingest": {
          const path = join(downloads, step.file);
          await writeFile(path, expand(step.content));
          for (const [name, size] of step.temporary ?? []) temporary.set(join(downloads, name), size);
          temporary.set(path, expand(step.content).length);
          result = await store.ingest(path, step.name, step.mime ?? undefined);
          break;
        }
        case "attach": {
          result = await store.attachments(step.refs.map(resolve));
          if (result.release) attached.push(result);
          break;
        }
        case "release": {
          const held = attached.pop();
          held?.release();
          result = {released: Boolean(held)};
          break;
        }
        default: throw Error("unknown op " + step.op);
      }
      results.push(names.normalize(result, spool.directory));
    }
  } finally {
    for (const held of attached) held.release();
    store.close();
    Date.now = realNow;
    globalThis.setTimeout = realSet;
    globalThis.clearTimeout = realClear;
    await rm(root, {recursive: true, force: true});
  }
  return results;
}

export async function artifactVectors() {
  const out = [];
  for (const scenario of scenarios) out.push({...scenario, results: await run(scenario)});
  return {scenarios: out};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await save(new URL("./artifact.vectors.json", import.meta.url), JSON.stringify(await artifactVectors(), null, 2) + "\n");
}
