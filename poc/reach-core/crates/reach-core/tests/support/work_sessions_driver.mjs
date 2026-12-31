// What a client does against the Core, for the work session tests: approve OAuth connections, speak MCP over HTTP, sign in
// once as the person (the viewer's hand-back) and drive several work sessions on one site. The Rust test boots the world.
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";

const env = process.env;
const ADDR = env.REACH_ADDR, ORIGIN = env.REACH_ORIGIN, COOKIE = env.REACH_COOKIE, SITE = env.REACH_SITE_ID;
const LOOPBACK = "http://127.0.0.1/callback";
const DEBUG = Boolean(env.REACH_DEBUG);
const results = [];

const pause = ms => new Promise(done => setTimeout(done, ms));
const log = (...parts) => console.log(...parts);
const dump = (label, value) => { if (DEBUG) log("  [debug]", label, JSON.stringify(value).slice(0, 700)); };

function check(name, ok, detail = "") {
  results.push({ name, ok });
  log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : ` -- ${String(detail).slice(0, 600)}`}`);
  return ok;
}

function request(method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const [host, port] = ADDR.split(":");
    const req = http.request({ host, port: Number(port), method, path, headers: { Origin: ORIGIN, ...headers } }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.setTimeout(150000, () => req.destroy(new Error(`timeout ${method} ${path}`)));
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const form = fields => new URLSearchParams(fields).toString();
const formHeaders = extra => ({ "content-type": "application/x-www-form-urlencoded", ...extra });

/** One MCP connection: its own OAuth client and grant, so its own connection for the Core. */
async function connect(label, member = {}) {
  const CALLBACK = member.callback ?? LOOPBACK;
  const registered = await request("POST", "/register", {
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [CALLBACK], client_name: label, token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], scope: "mcp:tools" }),
  });
  if (registered.status !== 201 && registered.status !== 200) throw new Error(`register ${registered.status} ${registered.text}`);
  const clientId = JSON.parse(registered.text).client_id;
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const query = form({ response_type: "code", client_id: clientId, redirect_uri: CALLBACK, code_challenge: challenge,
    code_challenge_method: "S256", resource: `${ORIGIN}/mcp`, scope: "mcp:tools", state: label });
  // The consent steps carry a cookie of their own besides the member's; what a response sets is sent on.
  const jar = new Map();
  const cookies = () => [member.cookie ?? COOKIE, ...[...jar].map(([name, value]) => `${name}=${value}`)].join("; ");
  const keep = response => { for (const line of response.headers["set-cookie"] ?? []) { const [pair] = line.split(";"); const at = pair.indexOf("="); jar.set(pair.slice(0, at), pair.slice(at + 1)); } return response; };
  const consent = keep(await request("GET", `/authorize?${query}`, { headers: { cookie: cookies() } }));
  const token = /name="request" value="([^"]+)"/u.exec(consent.text)?.[1];
  if (!token) throw Object.assign(new Error(`no consent form: ${consent.status} ${consent.text.slice(0, 300)}`), { consent });
  const approved = keep(await request("POST", "/authorize", { headers: formHeaders({ cookie: cookies() }), body: form({ request: token, decision: "approve" }) }));
  // The approval may continue through more steps of the Core's own (each a redirect) before it reaches the client's callback.
  let step = approved;
  let at = "/authorize";
  // A page that says it continues by itself ("Preparing your sign-in", a meta refresh) is waited on as a browser would.
  for (let hops = 0; hops < 40 && (step.headers.location ? !step.headers.location.startsWith(CALLBACK) : /http-equiv="refresh"/.test(step.text)); hops++) {
    dump("approval step", { status: step.status, location: step.headers.location, text: step.text.slice(0, 300) });
    if (step.headers.location) at = step.headers.location; else await pause(1000);
    step = keep(await request("GET", at, { headers: { cookie: cookies() } }));
  }
  const location = step.headers.location;
  if (!location?.startsWith(CALLBACK)) throw new Error(`approval did not reach the callback: ${step.status} ${location} ${step.text.slice(0, 300)}`);
  const code = new URL(location).searchParams.get("code");
  if (!code) throw new Error(`no code: ${location}`);
  const granted = await request("POST", "/token", { headers: formHeaders(), body: form({ grant_type: "authorization_code",
    client_id: clientId, code, code_verifier: verifier, redirect_uri: CALLBACK, resource: `${ORIGIN}/mcp` }) });
  if (granted.status !== 200) throw new Error(`token ${granted.status} ${granted.text}`);
  const issued = JSON.parse(granted.text);
  const connection = { label, cookie: member.cookie, site: member.site, clientId, refresh: issued.refresh_token, bearer: issued.access_token, session: null, id: 0 };
  const init = await rpc(connection, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: `driver-${label}`, version: "1" } });
  connection.session = init.headers["mcp-session-id"] ?? null;
  await rpc(connection, "notifications/initialized", undefined, true);
  return connection;
}

async function rpc(connection, method, params, notification = false) {
  const message = { jsonrpc: "2.0", method, ...(params === undefined ? {} : { params }), ...(notification ? {} : { id: ++connection.id }) };
  const headers = { authorization: `Bearer ${connection.bearer}`, accept: "application/json, text/event-stream",
    "content-type": "application/json", "mcp-protocol-version": "2025-06-18" };
  if (connection.session) headers["mcp-session-id"] = connection.session;
  const response = await request("POST", "/mcp", { headers, body: JSON.stringify(message) });
  let payload = null;
  if (response.text.trim()) {
    const text = (response.headers["content-type"] ?? "").includes("text/event-stream")
      ? response.text.split("\n").filter(line => line.startsWith("data:")).map(line => line.slice(5).trim()).pop() ?? "null"
      : response.text;
    try { payload = JSON.parse(text); } catch { payload = { raw: text }; }
  }
  return { status: response.status, headers: response.headers, payload };
}

/** A tool call: the answer's JSON (from its text or its structured content) and whether it was an error. */
const WORK_SCOPED = new Set(["file_put", "authenticate", "auth_status", "site_list", "site_login", "site_close", "site_request_control"]);
const workScoped = name => name.startsWith("browser_") || name.startsWith("artifact_") || WORK_SCOPED.has(name);
/** The client's own record of its work-scoped calls: what it sent, and what the answer says (REACH_CALL_RECORD). */
const calls = [];

async function tool(connection, name, args = {}) {
  const started = Date.now();
  // A connection that does one job passes that job's work session on every call.
  if (connection.work && args.work_session === undefined && !name.startsWith("work_")) args = { ...args, work_session: connection.work };
  const answer = await rpc(connection, "tools/call", { name, arguments: args });
  const result = answer.payload?.result;
  let data = result?.structuredContent ?? null;
  if (!data && Array.isArray(result?.content)) {
    const text = result.content.find(part => part.type === "text")?.text;
    try { data = JSON.parse(text); } catch { data = { text }; }
  }
  if (!data && answer.payload?.error) data = { rpc_error: answer.payload.error };
  dump(`${name} ${JSON.stringify(args).slice(0, 120)}`, data);
  if (workScoped(name)) {
    const short = id => (typeof id === "string" && /^ws_[0-9a-f]{32}$/u.test(id) ? id.slice(3, 11) : null);
    const reason = data?.data?.reason ?? data?.reason ?? "";
    // A reply that is bound to a work session carries that work session's identifier; where it does, it is the one sent.
    const stamp = short(data?.data?.work_session ?? data?.work_session);
    calls.push({ client: connection.label ?? "chat", request: result?._meta?.correlation_id?.slice(0, 8) ?? null, tool: name, work: short(args.work_session), refused: /^work_session_/u.test(reason), stamp });
  }
  const images = (result?.content ?? []).filter(part => part.type === "image").reduce((sum, part) => sum + part.data.length * 3 / 4, 0);
  return { data: data ?? {}, error: Boolean(result?.isError || answer.payload?.error), ms: Date.now() - started, http: answer.status,
    bytes: Buffer.byteLength(JSON.stringify(answer.payload ?? "")), images };
}

const words = value => JSON.stringify(value ?? "");
const refusal = answer => words(answer.data);

async function openWork(connection, label) {
  const opened = await tool(connection, "work_open", { label });
  const id = opened.data.work_session ?? opened.data.id ?? /ws_[0-9a-f]{32}/u.exec(words(opened.data))?.[0];
  return { id, answer: opened };
}

/** The person signs in once: the sign-in link the opening gives leads to the browser's viewer, and the person's hand-back goes there. */
async function signInAsThePerson(connection, work) {
  const opening = await tool(connection, "site_login", { site_id: connection.site ?? SITE, ...(work ? { work_session: work } : {}) });
  let path = opening.data.login_url ? new URL(opening.data.login_url).pathname + new URL(opening.data.login_url).search : null;
  let viewer = null;
  for (let hops = 0; path && hops < 4; hops++) {
    viewer = /^\/native-login\/([0-9a-f-]{36})\//u.exec(path)?.[1];
    if (viewer) break;
    const step = await request("GET", path, { headers: { cookie: connection.cookie ?? COOKIE } });
    dump("sign-in link", { path, status: step.status, location: step.headers.location });
    path = step.headers.location ? (step.headers.location.startsWith("http") ? new URL(step.headers.location).pathname : step.headers.location) : null;
  }
  if (!viewer) return { ok: false, opening, path };
  const returned = await request("POST", `/native-login/${viewer}/return`, { headers: { cookie: connection.cookie ?? COOKIE, "content-type": "application/json" }, body: "{}" });
  dump("hand-back", { status: returned.status, text: returned.text.slice(0, 200) });
  return { ok: returned.status === 204 || returned.status === 200, status: returned.status, opening };
}

/** Opens the site for a work session until it is ready (a saved sign-in is restored), a refusal comes, or the limit passes. */
async function readySite(connection, work, seconds = 90) {
  const end = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < end) {
    last = await tool(connection, "site_login", { site_id: connection.site ?? SITE, ...(work ? { work_session: work } : {}) });
    const data = last.data;
    if (data.state === "ready" || data.auth_state === "ready") return { ok: true, last };
    // A sign-in to wait for, or a refusal, is an answer: it is not asked again.
    if (data.state === "login_required" || last.error || (data.status && data.status !== "OK")) return { ok: false, last, login: data.state === "login_required" };
    await pause(500);
  }
  return { ok: false, last };
}

const textOf = answer => words(answer.data);
const navigate = (connection, work, path) => tool(connection, "browser_navigate", { site_id: connection.site ?? SITE, surface: "page", path, ...(work ? { work_session: work } : {}) });
const observe = (connection, work, page, view = "text") => tool(connection, "browser_observe", { site_id: connection.site ?? SITE, page_id: page, view, ...(work ? { work_session: work } : {}) });

/** What a client does when its access token is no longer good: it refreshes, under the same grant. */
async function refreshed(connection) {
  const answer = await request("POST", "/token", { headers: formHeaders(), body: form({ grant_type: "refresh_token", client_id: connection.clientId, refresh_token: connection.refresh, resource: `${ORIGIN}/mcp` }) });
  if (answer.status !== 200) return { ok: false, answer };
  const issued = JSON.parse(answer.text);
  return { ok: true, connection: { ...connection, bearer: issued.access_token, refresh: issued.refresh_token ?? connection.refresh, session: null, id: 0 } };
}

/** The same connection with a fresh access token, in place. */
async function renew(chat, name) {
  const renewed = await refreshed(chat);
  if (!renewed.ok) return false;
  Object.assign(chat, renewed.connection);
  const init = await rpc(chat, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name, version: "1" } });
  chat.session = init.headers["mcp-session-id"] ?? null;
  await rpc(chat, "notifications/initialized", undefined, true);
  return true;
}

// ---- what the host says about the Core's browsers -------------------------------------------------------------------------

const CORE = Number(env.REACH_CORE_PID || 0);

function processTable() {
  const table = new Map();
  for (const entry of fs.readdirSync("/proc")) {
    if (!/^\d+$/u.test(entry)) continue;
    try {
      const stat = fs.readFileSync(`/proc/${entry}/stat`, "utf8");
      const after = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      const command = fs.readFileSync(`/proc/${entry}/cmdline`, "utf8").split("\0").join(" ");
      table.set(Number(entry), { ppid: Number(after[1]), ticks: Number(after[11]) + Number(after[12]), command });
    } catch { /* the process ended */ }
  }
  return table;
}

function listeningPorts(pid) {
  const held = new Set();
  for (const entry of fs.readdirSync(`/proc/${pid}/fd`)) {
    try { const target = fs.readlinkSync(`/proc/${pid}/fd/${entry}`); const inode = /^socket:\[(\d+)\]$/u.exec(target)?.[1]; if (inode) held.add(inode); } catch { /* closed */ }
  }
  const ports = new Set();
  for (const file of ["/proc/net/tcp", "/proc/net/tcp6"]) {
    for (const row of fs.readFileSync(file, "utf8").split("\n").slice(1)) {
      const fields = row.trim().split(/\s+/u);
      if (fields[3] === "0A" && held.has(fields[9])) ports.add(parseInt(fields[1].split(":").pop(), 16));
    }
  }
  return ports;
}

/** The browsers this Core started: each one was given the Core's own proxy, and only that proxy. */
function browsers() {
  if (!CORE) return [];
  const own = Number(ADDR.split(":")[1]);
  const proxies = new Set([...listeningPorts(CORE)].filter(port => port !== own));
  const table = processTable();
  const mains = [];
  for (const [pid, info] of table) {
    const match = /--proxy-server=http:\/\/127\.0\.0\.1:(\d+)/u.exec(info.command);
    if (match && proxies.has(Number(match[1])) && !/--type=/u.test(info.command)) mains.push(pid);
  }
  const treeOf = root => { const found = [root]; for (let i = 0; i < found.length; i++) for (const [pid, info] of table) if (info.ppid === found[i] && !found.includes(pid)) found.push(pid); return found; };
  return mains.map(pid => ({ pid, tree: treeOf(pid), ticks: treeOf(pid).reduce((sum, member) => sum + (table.get(member)?.ticks ?? 0), 0) }));
}

// RSS counts shared pages once per process. Keep PSS separate for capacity comparisons.
function reportWorking(live, count) {
  reportCore(`working_${count}`);
  let rss = 0;
  let fds = 0;
  for (const pid of live.flatMap(entry => entry.tree)) {
    try {
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      rss += Number(/^VmRSS:\s+(\d+) kB/mu.exec(status)?.[1] ?? 0);
      fds += fs.readdirSync(`/proc/${pid}/fd`).length;
    } catch {
      log("Browser process disappeared or was unreadable during sampling, omitting RSS and FD totals");
      return;
    }
  }
  metric(`browser_rss_mb_${count}`, rss / 1024);
  metric(`browser_fds_${count}`, fds);
}

function pssKb(pids) {
  let total = 0;
  for (const pid of pids) {
    try { total += Number(/Pss:\s+(\d+) kB/u.exec(fs.readFileSync(`/proc/${pid}/smaps_rollup`, "utf8"))?.[1] ?? 0); } catch { /* ended */ }
  }
  return total;
}

/** What the Core process holds, by kind (smaps_rollup, status, fd): the part of its memory that is the binary's pages, the
 *  part that is heap and stacks, its threads and descriptors. */
function coreFacts() {
  const out = {};
  try {
    const rollup = fs.readFileSync(`/proc/${CORE}/smaps_rollup`, "utf8");
    for (const [key, name] of [["Rss", "rss"], ["Pss", "pss"], ["Pss_Anon", "anon"], ["Pss_File", "file"], ["Pss_Shmem", "shmem"]]) {
      out[name] = Number(new RegExp(`^${key}:\\s+(\\d+) kB`, "mu").exec(rollup)?.[1] ?? 0) / 1024;
    }
    out.threads = Number(/Threads:\s+(\d+)/u.exec(fs.readFileSync(`/proc/${CORE}/status`, "utf8"))?.[1] ?? 0);
    out.fds = fs.readdirSync(`/proc/${CORE}/fd`).length;
  } catch { /* ended */ }
  return out;
}
const reportCore = label => { for (const [name, value] of Object.entries(coreFacts())) metric(`core_${name}_${label}`, value); };

const percentile = (values, share) => { const sorted = [...values].sort((x, y) => x - y); return sorted.length ? sorted[Math.min(sorted.length - 1, Math.ceil(share * sorted.length) - 1)] : 0; };
const metric = (name, value) => log(`METRIC ${name} ${typeof value === "number" ? Math.round(value * 10) / 10 : value}`);
const eventually = async (condition, seconds = 20) => { const end = Date.now() + seconds * 1000; while (Date.now() < end) { if (await condition()) return true; await pause(250); } return false; };

// ---- helpers over the answers ----------------------------------------------------------------------------------------

const status = answer => answer.data?.status ?? (answer.data?.rpc_error ? "RPC_ERROR" : "");
const succeeded = answer => !answer.error && status(answer) === "OK";
const reasonOf = answer => answer.data?.data?.reason ?? answer.data?.reason ?? answer.data?.error?.reason ?? answer.data?.error?.class ?? status(answer);
const pageOf = answer => answer.data?.page_id;

async function twoJobs(chat) {
  const a = await openWork(chat, "job-a");
  const b = await openWork(chat, "job-b");
  check("two work sessions are opened on one connection", /^ws_[0-9a-f]{32}$/u.test(a.id ?? "") && /^ws_[0-9a-f]{32}$/u.test(b.id ?? "") && a.id !== b.id, words(a.answer.data));
  if (!a.id || !b.id) return null;
  const signed = await signInAsThePerson(chat, a.id);
  check("the person signs in to the site once (work A)", signed.ok, words(signed));
  const readyA = await readySite(chat, a.id, 60);
  check("work A has the site ready", readyA.ok, textOf(readyA.last ?? { data: {} }));
  const readyB = await readySite(chat, b.id, 90);
  check("work B has the site ready from the saved sign-in, with no second sign-in", readyB.ok, textOf(readyB.last ?? { data: {} }));
  if (!readyA.ok || !readyB.ok) return null;
  return { a: a.id, b: b.id };
}

/** Picks a tenant in a work session's browser and returns the page it is on. */
async function pickTenant(chat, work, name) {
  await navigate(chat, work, `/tenant/${name}`);
  return pageOf(await navigate(chat, work, "/who"));
}

const sees = async (chat, work, page) => textOf(await observe(chat, work, page, "compact"));
const holds = (text, name) => new RegExp(`Cookie tenant ${name}\\b`, "u").test(text) && new RegExp(`Storage tenant ${name}\\b`, "u").test(text);

// ---- scenarios -------------------------------------------------------------------------------------------------------

async function isolation() {
  const chat = await connect("chat");
  const listed = await rpc(chat, "tools/list", {});
  const names = (listed.payload?.result?.tools ?? []).map(entry => entry.name);
  check("work_open, work_close and work_list are offered", ["work_open", "work_close", "work_list"].every(name => names.includes(name)), names.join(" "));
  const observeSchema = (listed.payload?.result?.tools ?? []).find(entry => entry.name === "browser_observe")?.inputSchema;
  check("a browser tool takes an optional work_session", Boolean(observeSchema?.properties?.work_session) && !(observeSchema.required ?? []).includes("work_session"), words(observeSchema).slice(0, 200));
  const jobs = await twoJobs(chat);
  if (!jobs) return;
  const { a, b } = jobs;
  const pageA = await pickTenant(chat, a, "alpha");
  const pageB = await pickTenant(chat, b, "beta");
  const seenA = await sees(chat, a, pageA);
  const seenB = await sees(chat, b, pageB);
  check("work A holds tenant alpha in its cookie and its storage, and nothing of beta", holds(seenA, "alpha") && !/tenant beta/u.test(seenA), seenA.slice(0, 300));
  check("work B holds tenant beta in its cookie and its storage, and nothing of alpha", holds(seenB, "beta") && !/tenant alpha/u.test(seenB), seenB.slice(0, 300));
  check("the two works' pages are different pages", pageA && pageB && pageA !== pageB, `${pageA} ${pageB}`);
  // One work navigating away or switching tenant does not move the other.
  await pickTenant(chat, a, "gamma");
  check("work B is unmoved when work A switches tenant", holds(await sees(chat, b, pageB), "beta"), "");
  check("work A shows the tenant it switched to", holds(await sees(chat, a, pageA), "gamma"), "");
}

async function boundaries() {
  const chat = await connect("chat");
  const other = await connect("other-chat");
  const jobs = await twoJobs(chat);
  if (!jobs) return;
  const { a, b } = jobs;
  const pageA = await pickTenant(chat, a, "alpha");
  const pageB = await pickTenant(chat, b, "beta");

  // A page of one work session is not a page of another.
  const crossPage = await observe(chat, b, pageA, "compact");
  check("work B cannot observe work A's page", !succeeded(crossPage) && !/tenant alpha/u.test(textOf(crossPage)), textOf(crossPage));
  const crossNavigate = await tool(chat, "browser_navigate", { site_id: SITE, page_id: pageA, surface: "page", path: "/tenant/intruder", work_session: b });
  check("work B cannot navigate work A's page", !succeeded(crossNavigate), textOf(crossNavigate));

  // A reference of one work session does nothing in another, even with that work session's own page and revision.
  const forA = await observe(chat, a, pageA, "interactive");
  const forB = await observe(chat, b, pageB, "interactive");
  const refA = forA.data?.data?.items?.find(item => item.role === "link")?.ref ?? /"ref":"([0-9a-f-]{36})"/u.exec(textOf(forA))?.[1];
  const revisionA = forA.data?.data?.revision, revisionB = forB.data?.data?.revision;
  check("both works observed their own interactive elements", Boolean(refA && revisionA && revisionB), `${textOf(forA).slice(0, 200)} ${textOf(forB).slice(0, 200)}`);
  const crossRef = await tool(chat, "browser_act_ref", { site_id: SITE, page_id: pageB, revision: revisionB, ref: refA, kind: "click", work_session: b });
  check("a reference of work A is refused in work B (with B's own page and revision)", !succeeded(crossRef), textOf(crossRef));
  const crossRefA = await tool(chat, "browser_act_ref", { site_id: SITE, page_id: pageA, revision: revisionA, ref: refA, kind: "click", work_session: b });
  check("a reference of work A is refused in work B (with A's page and revision)", !succeeded(crossRefA), textOf(crossRefA));
  check("work B is still on tenant beta after those attempts", holds(await sees(chat, b, pageB), "beta"), "");

  // An artifact of one work session is not served to another.
  const captured = await tool(chat, "browser_capture", { site_id: SITE, page_id: pageA, kind: "viewport", work_session: a });
  dump("capture", captured.data);
  const artifactId = /"(?:artifact_id|id)":"([0-9a-f-]{36})"/u.exec(textOf(captured))?.[1];
  const artifactUri = /isoc-artifact:\/\/[^"\\ ]+/u.exec(textOf(captured))?.[0];
  check("work A captured an artifact", succeeded(captured) && Boolean(artifactId || artifactUri), textOf(captured).slice(0, 400));
  if (artifactId) {
    const listedA = await tool(chat, "artifact_list", { site_id: SITE, work_session: a });
    const listedB = await tool(chat, "artifact_list", { site_id: SITE, work_session: b });
    check("work A lists its artifact and work B does not", textOf(listedA).includes(artifactId) && !textOf(listedB).includes(artifactId), `${textOf(listedA).slice(0, 200)} | ${textOf(listedB).slice(0, 200)}`);
    const fetchedB = await tool(chat, "artifact_fetch", { id: artifactId, site_id: SITE, work_session: b });
    check("work B cannot fetch work A's artifact", !succeeded(fetchedB), textOf(fetchedB).slice(0, 300));
  }
  if (artifactUri) {
    check("the artifact's address names its work session", artifactUri.includes(a), artifactUri);
    const read = await rpc(other, "resources/read", { uri: artifactUri });
    check("another connection cannot read it by its address", Boolean(read.payload?.error) || !read.payload?.result?.contents?.length, words(read.payload).slice(0, 300));
  }

  // Another connection of the same member is another principal.
  const foreign = await tool(other, "browser_observe", { site_id: SITE, page_id: pageA, view: "compact", work_session: a });
  check("another connection cannot use work A's id", !succeeded(foreign) && /work_session_forbidden|forbidden/iu.test(textOf(foreign)), textOf(foreign).slice(0, 300));
  check("and the refusal says nothing was done", /"effect":"none"/u.test(textOf(foreign)), textOf(foreign).slice(0, 300));
  const foreignClose = await tool(other, "work_close", { work_session: a });
  check("another connection cannot close work A", !succeeded(foreignClose), textOf(foreignClose).slice(0, 300));
  const listing = await tool(other, "work_list", {});
  check("another connection does not see work A or B in its list", !textOf(listing).includes(a) && !textOf(listing).includes(b), textOf(listing).slice(0, 300));
  const unknown = await tool(chat, "browser_observe", { site_id: SITE, page_id: pageA, view: "compact", work_session: `ws_${"0".repeat(32)}` });
  check("an id that was never issued is refused as unknown", !succeeded(unknown) && /unknown/iu.test(textOf(unknown)), textOf(unknown).slice(0, 300));
  const malformed = await tool(chat, "browser_observe", { site_id: SITE, page_id: pageA, view: "compact", work_session: "not-a-work-session" });
  check("an id of no valid shape is refused as malformed", !succeeded(malformed) && /malformed/iu.test(textOf(malformed)), textOf(malformed).slice(0, 300));

  // A call that names no work session is the connection's default work, which is none of the explicit ones.
  const asDefault = await readySite(chat, undefined, 90);
  check("the default work opens its own browser from the saved sign-in", asDefault.ok, textOf(asDefault.last ?? { data: {} }));
  const pageD = await pickTenant(chat, undefined, "delta");
  check("the default work has its own tenant", holds(await sees(chat, undefined, pageD), "delta"), "");
  check("works A and B are unmoved by the default work", holds(await sees(chat, a, pageA), "alpha") && holds(await sees(chat, b, pageB), "beta"), "");
  const said = textOf(asDefault.last ?? { data: {} });
  check("the default work's answer names neither explicit work session", !said.includes(a) && !said.includes(b), said.slice(0, 300));

  // Closing one work session leaves the others, and gives its browser back.
  const before = browsers().length;
  const closed = await tool(chat, "work_close", { work_session: a });
  check("work A is closed", succeeded(closed), textOf(closed));
  check("work B is open and unmoved after A closed", holds(await sees(chat, b, pageB), "beta"), "");
  const afterClose = await tool(chat, "browser_observe", { site_id: SITE, page_id: pageA, view: "compact", work_session: a });
  check("work A answers as closed", !succeeded(afterClose) && /closed/iu.test(textOf(afterClose)), textOf(afterClose).slice(0, 300));
  const gone = await eventually(() => browsers().length < before, 30);
  check("work A's browser is given back", gone, `${before} -> ${browsers().length}`);
}

async function limits() {
  // The Rust test starts this Core with member_contexts 3 and work_sessions 4.
  const chat = await connect("chat");
  const works = [];
  for (let i = 0; i < 4; i++) works.push((await openWork(chat, `job-${i}`)).id);
  const fifth = await tool(chat, "work_open", { label: "one-too-many" });
  check("a fifth work session is refused by name", !succeeded(fifth) && /work_session_limit/u.test(textOf(fifth)), textOf(fifth).slice(0, 300));
  check("and the refusal says nothing was done", /"effect":"none"/u.test(textOf(fifth)), textOf(fifth).slice(0, 300));
  const signed = await signInAsThePerson(chat, works[0]);
  check("the person signs in once", signed.ok, words(signed));
  const pages = [];
  for (let i = 0; i < 3; i++) {
    const ready = await readySite(chat, works[i], 90);
    check(`work ${i} has the site ready`, ready.ok, textOf(ready.last ?? { data: {} }));
    pages.push(await pickTenant(chat, works[i], `t${i}`));
  }
  // The member holds as many browsers as it may. A fourth work session asking for one takes nothing from the others.
  const refused = await tool(chat, "site_login", { site_id: SITE, work_session: works[3] });
  check("a fourth work session is refused a browser, by limit", !succeeded(refused) || /limit/iu.test(textOf(refused)), textOf(refused).slice(0, 400));
  check("the refusal says which limit it was", /LIMIT|limit/u.test(textOf(refused)), textOf(refused).slice(0, 400));
  let kept = 0;
  for (let i = 0; i < 3; i++) if (holds(await sees(chat, works[i], pages[i]), `t${i}`)) kept++;
  check("the three browsers that were open are still open, each on its own tenant", kept === 3, `${kept}`);
  check("no browser was closed for the fourth", browsers().length === 3, `${browsers().length}`);
}

async function concurrency() {
  const count = Number(env.REACH_WORKS || 5);
  const chat = await connect("chat");
  const works = [];
  for (let i = 0; i < count; i++) works.push((await openWork(chat, `job-${i}`)).id);
  check(`${count} work sessions are opened`, works.every(Boolean) && new Set(works).size === count, works.join(" "));
  // The person signs in once, in a work session of their own that then ends; its sign-in is what every work session below
  // restores. All of them then start a browser at once, so the cost is N browsers coming up together, as for N members.
  const seed = await openWork(chat, "sign-in");
  const signed = await signInAsThePerson(chat, seed.id);
  check("the person signs in once", signed.ok, words(signed));
  const seeded = await readySite(chat, seed.id, 60);
  check("the sign-in work has the site ready", seeded.ok, textOf(seeded.last ?? { data: {} }));
  await tool(chat, "work_close", { work_session: seed.id });
  check("its browser is given back and the sign-in stays", await eventually(() => browsers().length === 0, 40), `${browsers().length}`);
  const started = Date.now();
  const opened = await Promise.all(works.map(async work => { const begun = Date.now(); const ready = await readySite(chat, work, 180); return { ok: ready.ok, ms: Date.now() - begun, last: ready.last }; }));
  const wall = Date.now() - started;
  const sum = opened.reduce((total, entry) => total + entry.ms, 0);
  check(`all ${count} work sessions open their own browsers at once`, opened.every(entry => entry.ok), opened.filter(entry => !entry.ok).map(entry => textOf(entry.last ?? { data: {} })).join(" | ").slice(0, 400));
  metric(`open_wall_ms_${count}`, wall);
  metric(`open_p50_ms_${count}`, percentile(opened.map(entry => entry.ms), 0.5));
  metric(`open_p95_ms_${count}`, percentile(opened.map(entry => entry.ms), 0.95));
  metric(`open_p99_ms_${count}`, percentile(opened.map(entry => entry.ms), 0.99));
  metric(`open_overlap_${count}`, sum / wall);
  check(`${count} browsers are open`, browsers().length === count, `${browsers().length}`);
  // Each picks its own tenant at once, and every one finds its own.
  const timings = [];
  const pages = await Promise.all(works.map(async (work, index) => { const begun = Date.now(); const page = await pickTenant(chat, work, `t${index}`); timings.push(Date.now() - begun); return page; }));
  const seen = await Promise.all(works.map(async (work, index) => { const begun = Date.now(); const text = await sees(chat, work, pages[index]); timings.push(Date.now() - begun); return text; }));
  const clean = seen.filter((text, index) => holds(text, `t${index}`) && !works.some((_, other) => other !== index && new RegExp(`tenant t${other}\\b`, "u").test(text))).length;
  check(`each of the ${count} works holds its own tenant and no other`, clean === count, `${clean}/${count}`);
  metric(`op_p50_ms_${count}`, percentile(timings, 0.5));
  metric(`op_p95_ms_${count}`, percentile(timings, 0.95));
  metric(`op_p99_ms_${count}`, percentile(timings, 0.99));
  const live = browsers();
  metric(`browsers_${count}`, live.length);
  metric(`pss_mb_${count}`, pssKb(live.flatMap(entry => entry.tree)) / 1024);
  metric(`core_pss_mb_${count}`, pssKb([CORE]) / 1024);
  reportWorking(live, count);
  metric(`cpu_seconds_${count}`, live.reduce((sum, entry) => sum + entry.ticks, 0) / 100);
  const closing = Date.now();
  // Closing every one gives every browser back.
  for (const work of works) await tool(chat, "work_close", { work_session: work });
  const reclaimed = await eventually(() => browsers().length === 0, 40);
  check(`closing all ${count} gives every browser back`, reclaimed, `${browsers().length} left`);
  metric(`close_wall_ms_${count}`, Date.now() - closing);
  reportCore(`closed_${count}`);
  metric(`pss_mb_after_close_${count}`, pssKb(browsers().flatMap(entry => entry.tree)) / 1024);
}

async function snapshot_race() {
  // Two work sessions end together, each with its own tenant selected: the sign-in kept for the next one is one of
  // them whole, never a cookie of one and a storage of the other.
  const chat = await connect("chat");
  const jobs = await twoJobs(chat);
  if (!jobs) return;
  await pickTenant(chat, jobs.a, "alpha");
  await pickTenant(chat, jobs.b, "beta");
  const closed = await Promise.all([tool(chat, "work_close", { work_session: jobs.a }), tool(chat, "work_close", { work_session: jobs.b })]);
  check("both close at once", closed.every(succeeded), closed.map(textOf).join(" | ").slice(0, 300));
  let consistent = 0, ready = 0;
  for (let round = 0; round < 3; round++) {
    const next = await openWork(chat, `next-${round}`);
    const up = await readySite(chat, next.id, 90);
    if (up.ok) ready++;
    const page = await navigate(chat, next.id, "/who");
    const text = await sees(chat, next.id, pageOf(page));
    const cookie = /Cookie tenant (\w+)/u.exec(text)?.[1], storage = /Storage tenant (\w+)/u.exec(text)?.[1];
    log(`round ${round}: cookie=${cookie} storage=${storage}`);
    // A cookie and a storage of one tenant that was really picked: that both are missing is no saved pair.
    if (["alpha", "beta"].includes(cookie) && cookie === storage) consistent++;
    await tool(chat, "work_close", { work_session: next.id });
  }
  check("the saved sign-in restores a site for the next work every time", ready === 3, `${ready}/3`);
  check("and what it restores is one tenant whole", consistent === 3, `${consistent}/3`);
}

async function required() {
  // The Core of this scenario requires every browser, page, artifact and site call to name its work session.
  const chat = await connect("chat");
  for (const [name, args] of [["site_list", {}], ["browser_navigate", { site_id: SITE, surface: "page", path: "/who" }], ["artifact_retain", { id: "00000000-0000-4000-8000-000000000000" }], ["site_login", { site_id: SITE }]]) {
    const bare = await tool(chat, name, args);
    check(`${name} without a work session is refused by name`, !succeeded(bare) && reasonOf(bare) === "work_session_required", textOf(bare).slice(0, 300));
    check(`${name}'s refusal says nothing was done and what to do`, /"effect":"none"/u.test(textOf(bare)) && /work_open/u.test(textOf(bare)), textOf(bare).slice(0, 300));
  }
  // What was kept from Works that ended belongs to no open one: it is read without a Work, and asking for it opens none.
  const kept = await tool(chat, "artifact_list", {});
  check("artifact_list without a work session lists what ended Works left", succeeded(kept) && words(kept.data).includes('"artifacts":[]'), textOf(kept).slice(0, 300));
  const listing = await tool(chat, "work_list", {});
  check("a refused call opened no default work session", !/"default":true/u.test(textOf(listing)), textOf(listing).slice(0, 300));
  const job = await openWork(chat, "job");
  check("work_open is served as usual", /^ws_[0-9a-f]{32}$/u.test(job.id ?? ""), words(job.answer.data));
  if (!job.id) return;
  const signed = await signInAsThePerson(chat, job.id);
  check("a job that names its work session signs in and opens its site", signed.ok && (await readySite(chat, job.id, 60)).ok, words(signed));
  const page = await pickTenant(chat, job.id, "alpha");
  check("and works on it", holds(await sees(chat, job.id, page), "alpha"), "");
  // Another connection (another chat's grant) is refused this job's work session by name, and the journal records it.
  const other = await connect("other-chat");
  const foreign = await tool(other, "browser_navigate", { site_id: SITE, surface: "page", path: "/who", work_session: job.id });
  check("a work session of another connection is refused by name", !succeeded(foreign) && reasonOf(foreign) === "work_session_forbidden", textOf(foreign).slice(0, 300));
  const closed = await tool(chat, "work_close", { work_session: job.id });
  check("work_close ends the job", succeeded(closed), textOf(closed).slice(0, 300));
}

/** What members cost who leave a page open that never stands still, and what their calls take when they come one after the
 *  other over a while, as from people and models that read in between. */
/** Where the processors' time goes: the ticks of the Core, its browser workers and the browsers, by kind of process. */
function costs() {
  const table = processTable(), out = { core: table.get(CORE)?.ticks ?? 0, worker: 0 };
  const seen = new Set([CORE]);
  for (const root of [CORE]) for (const [pid, info] of table) if (info.ppid === root) seen.add(pid);
  for (let grown = true; grown;) { grown = false; for (const [pid, info] of table) if (!seen.has(pid) && seen.has(info.ppid)) { seen.add(pid); grown = true; } }
  for (const pid of seen) {
    if (pid === CORE) continue;
    const { command, ticks } = table.get(pid);
    const kind = /--type=([a-z-]+)/u.exec(command)?.[1] ?? (/--proxy-server=/u.test(command) ? "browser" : "worker");
    const name = kind === "utility" ? /--utility-sub-type=([a-z_.A-Z]+)/u.exec(command)?.[1]?.split(".")[0] ?? kind : kind;
    out[name] = (out[name] ?? 0) + ticks;
  }
  return out;
}
const spent = (before, after, ms) => Object.fromEntries(Object.entries(after).map(([name, ticks]) => [name, Math.round((ticks - (before[name] ?? 0)) / (ms / 1000))]).filter(([, share]) => share > 0));
const health = async () => JSON.parse((await request("GET", "/health")).text);
/** Which frame processes are paused, looked at every 100 ms: how long each was awake, and in how many stretches. */
function watchRest() {
  const pids = browsers().flatMap(entry => entry.tree).filter(pid => { try { return /--type=gpu-process/u.test(fs.readFileSync(`/proc/${pid}/cmdline`, "utf8")); } catch { return false; } });
  const awake = new Map(pids.map(pid => [pid, []])), begun = Date.now();
  const timer = setInterval(() => { for (const pid of pids) { let state = "?"; try { state = /\) (.)/u.exec(fs.readFileSync(`/proc/${pid}/stat`, "utf8"))?.[1]; } catch { /* ended */ } if (state !== "T") awake.get(pid).push(Date.now() - begun); } }, 100);
  return () => { clearInterval(timer); return [...awake.values()].map(times => ({ ms: times.length * 100, stretches: times.filter((at, index) => index === 0 || at - times[index - 1] > 350).length, first: times[0] ?? null })).filter(entry => entry.ms > 0); };
}

async function movingPages(chats, count) {
  const cores = async (ms, work = () => new Promise(resolve => setTimeout(resolve, ms))) => {
    const before = browsers().reduce((sum, entry) => sum + entry.ticks, 0), begun = Date.now();
    await work();
    return (browsers().reduce((sum, entry) => sum + entry.ticks, 0) - before) / 100 / ((Date.now() - begun) / 1000);
  };
  const opened = await Promise.all(chats.map(chat => navigate(chat, undefined, "/moving")));
  check(`all ${count} members open a page that moves`, opened.every(succeeded), textOf(opened.find(answer => !succeeded(answer)) ?? {}).slice(0, 300));
  const pages = opened.map(pageOf);
  await new Promise(resolve => setTimeout(resolve, 20000));
  const idleMs = Number(env.REACH_IDLE_MS ?? 15000);
  let before = costs();
  const stopWatch = watchRest();
  const idle = await cores(idleMs);
  log(`COSTS idle_${count} ${JSON.stringify(spent(before, costs(), idleMs))}`);
  log(`AWAKE idle_${count} ${JSON.stringify(stopWatch())}`);
  metric(`moving_idle_cpu_percent_${count}`, idle * 100);
  // Without the rest of an unused browser one such page takes more than half a core for as long as it is open.
  check(`${count} open pages that move and nobody uses cost next to nothing`, idle < 0.1 * count + 0.1, `${idle.toFixed(2)} cores`);
  const reads = [], clicks = [], wrong = [];
  const every = 15000;
  before = costs();
  const lockBefore = (await health()).state_lock, begunAt = Date.now();
  const working = await cores(0, async () => {
    for (let round = 0; round < 3; round += 1) {
      const next = Date.now() + every;
      await Promise.all(chats.map(async (chat, index) => {
        await new Promise(resolve => setTimeout(resolve, index * every / count));
        let begun = Date.now();
        const seen = await observe(chat, undefined, pages[index], "interactive");
        reads.push(Date.now() - begun);
        if (!textOf(seen).includes(`Open ${round}`)) wrong.push(textOf(seen).slice(0, 200));
        begun = Date.now();
        const pressed = await tool(chat, "browser_batch", { site_id: chat.site ?? SITE, page_id: pages[index], steps: [{ op: "act_target", args: { target: { role: "button", name: `Open ${round}` }, kind: "click" } }] });
        clicks.push(Date.now() - begun);
        if (!succeeded(pressed)) wrong.push(textOf(pressed).slice(0, 200));
      }));
      await new Promise(resolve => setTimeout(resolve, Math.max(0, next - Date.now())));
    }
  });
  log(`COSTS working_${count} ${JSON.stringify(spent(before, costs(), Date.now() - begunAt))}`);
  const lock = (await health()).state_lock;
  if (lock && lockBefore) log(`STATE_LOCK working_${count} ${JSON.stringify({ calls: reads.length + clicks.length, ...Object.fromEntries(["exclusive", "shared", "wait_us", "hold_us"].map(name => [name, lock[name] - lockBefore[name]])), wait_max_us: lock.wait_max_us, hold_max_us: lock.hold_max_us })}`);
  check(`${count} members work on pages that had come to rest`, wrong.length === 0, wrong.slice(0, 2).join(" | "));
  metric(`moving_working_cpu_percent_${count}`, working * 100);
  metric(`moving_read_p50_ms_${count}`, percentile(reads, 0.5));
  metric(`moving_read_p95_ms_${count}`, percentile(reads, 0.95));
  metric(`moving_click_p50_ms_${count}`, percentile(clicks, 0.5));
  metric(`moving_click_p95_ms_${count}`, percentile(clicks, 0.95));
  metric(`moving_pss_mb_${count}`, pssKb(browsers().flatMap(entry => entry.tree)) / 1024);
  if (env.REACH_LONG_MINUTES) await longDay(chats, pages, count, Number(env.REACH_LONG_MINUTES));
}

/** Everybody goes on working at a person's pace for `minutes`, on the pages that are open (`REACH_LONG_MINUTES`; nothing runs this
 *  by itself). Nobody signs in again, no answer is lost, and neither the times nor what the Core holds go up from window to window. */
async function longDay(chats, pages, count, minutes) {
  const every = 60_000, windowMs = 10 * 60_000, begun = Date.now(), end = begun + minutes * 60_000;
  const windows = [], wrong = [];
  let window, renewals = 0, asked = 0, calls = 0;
  const work = async (chat, index) => {
    await new Promise(resolve => setTimeout(resolve, index * every / count));
    for (let turn = 0; Date.now() < end; turn += 1) {
      const next = Date.now() + every, name = `Open ${turn % 40}`;
      const use = async (kind, call, right) => {
        let from = Date.now(), answer = await call();
        if (answer.http === 401) {
          // The access token ended: the client refreshes, as clients do, and goes on under the same grant.
          if (!await renew(chat, "driver-long")) { wrong.push(`${kind}: refresh refused`); return; }
          renewals += 1; from = Date.now(); answer = await call();
        }
        calls += 1;
        window[kind].push(Date.now() - from);
        if (/login_url|AUTH_REQUIRED/u.test(textOf(answer))) asked += 1;
        if (!right(answer)) wrong.push(`${Math.round((Date.now() - begun) / 60000)} min ${kind}: ${textOf(answer).slice(0, 160)}`);
      };
      await use("read", () => observe(chat, undefined, pages[index], "interactive"), answer => textOf(answer).includes(name));
      await use("click", () => tool(chat, "browser_batch", { site_id: chat.site ?? SITE, page_id: pages[index], steps: [{ op: "act_target", args: { target: { role: "button", name }, kind: "click" } }] }), succeeded);
      await new Promise(resolve => setTimeout(resolve, Math.max(0, next - Date.now())));
    }
  };
  const turnWindow = () => {
    if (window) {
      const core = coreFacts(), live = browsers();
      Object.assign(window, { core_pss: Math.round(core.pss), core_anon: Math.round(core.anon), threads: core.threads, fds: core.fds, browsers: live.length, browsers_pss: Math.round(pssKb(live.flatMap(entry => entry.tree)) / 1024) });
      windows.push(window);
      log(`WINDOW ${windows.length} ${JSON.stringify({ ...window, read: [window.read.length, percentile(window.read, 0.5), percentile(window.read, 0.95)], click: [window.click.length, percentile(window.click, 0.5), percentile(window.click, 0.95)] })}`);
    }
    window = { read: [], click: [] };
  };
  turnWindow();
  const clock = setInterval(turnWindow, windowMs);
  await Promise.all(chats.map(work));
  clearInterval(clock);
  if (window.read.length) turnWindow();
  metric(`long_minutes_${count}`, (Date.now() - begun) / 60000);
  metric(`long_calls_${count}`, calls);
  metric(`long_token_refreshes_${count}`, renewals);
  check(`${count} members worked for ${minutes} minutes and every answer was right`, wrong.length === 0, `${wrong.length} of ${calls}: ${wrong.slice(0, 3).join(" | ")}`);
  check("nobody was asked to sign in again", asked === 0, `${asked}`);
  check("every browser that was opened is still the one in use", browsers().length === count, `${browsers().length}`);
  const first = windows[0], last = windows.at(-1);
  check("the Core holds no more at the end than at the start", last.core_anon <= first.core_anon * 1.25 + 8 && last.fds <= first.fds + 2 * count && last.threads <= first.threads + 8, words([first, last].map(({ core_anon, fds, threads }) => ({ core_anon, fds, threads }))));
  check("the browsers hold no more at the end than at the start", last.browsers_pss <= first.browsers_pss * 1.3 + 50, `${first.browsers_pss} ${last.browsers_pss}`);
  check("the answers take no longer at the end than at the start", percentile(last.read, 0.5) <= percentile(first.read, 0.5) * 1.5 + 100 && percentile(last.click, 0.5) <= percentile(first.click, 0.5) * 1.5 + 200, "");
  const own = await Promise.all(chats.map(async chat => sees(chat, undefined, pageOf(await navigate(chat, undefined, "/who")))));
  check("and each member still holds their own tenant", own.every((text, index) => holds(text, `t${index}`)), own.find((text, index) => !holds(text, `t${index}`))?.slice(0, 200) ?? "");
}

/** The same load from N members, each with one work session and one browser on its own registration of the site, so that N browsers
 *  can be compared where they are N members and where they are N work sessions of one member. */
// Ten people work, an eleventh comes: the server serves ten browsers. Then an administrator disables one of the ten.
async function eleven() {
  const roster = JSON.parse(env.REACH_MEMBERS);
  const chats = await Promise.all(roster.map((member, index) => connect(`member-${index}`, member)));
  for (const chat of chats) chat.work = (await openWork(chat, "member")).id;
  const ten = chats.slice(0, 10), last = chats[10];
  const signed = await Promise.all(ten.map(async chat => (await signInAsThePerson(chat)).ok && (await readySite(chat, undefined, 180)).ok));
  check("ten people sign in at once and each has a browser", signed.every(Boolean) && browsers().length === 10, `${signed.filter(Boolean).length} signed in, ${browsers().length} browsers`);
  const pages = await Promise.all(ten.map((chat, index) => pickTenant(chat, undefined, `t${index}`)));
  const own = async skip => (await Promise.all(ten.map(async (chat, index) => skip.includes(index) || holds(await sees(chat, undefined, pages[index]), `t${index}`)))).every(Boolean);
  check("each sees their own tenant", await own([]));
  const refused = await tool(last, "site_login", { site_id: last.site });
  check("the eleventh is told that there is no room now", refused.data.status === "CAPACITY_WAIT", textOf(refused).slice(0, 400));
  check("nobody lost a browser for the eleventh", browsers().length === 10 && await own([]), `${browsers().length}`);
  await tool(ten[0], "site_close", { site_id: ten[0].site });
  check("one of the ten leaves", await eventually(() => browsers().length === 9), `${browsers().length}`);
  check("then the eleventh gets in", (await signInAsThePerson(last)).ok && (await readySite(last, undefined, 180)).ok && browsers().length === 10, `${browsers().length}`);
  check("and the nine others go on as before", await own([0]));

  const gone = ten[2];
  const stopped = await changeUser("m2", { teamRef: "red", status: "disabled" });
  check("an administrator disables one of them", stopped.json.applied === true && !stopped.json.warning, words(stopped.json));
  check("that person loses the browser at once", await eventually(() => browsers().length === 9), `${browsers().length}`);
  check("their AI connection is refused", (await rpc(gone, "tools/list", {})).status === 401);
  const refresh = await request("POST", "/token", { headers: formHeaders(), body: form({ grant_type: "refresh_token", client_id: gone.clientId, refresh_token: gone.refresh, resource: ORIGIN + "/mcp" }) });
  check("and cannot be renewed", refresh.status === 400 && JSON.parse(refresh.text).error === "invalid_grant", `${refresh.status}`);
  const home = await request("GET", "/native-login/member/", { headers: { cookie: gone.cookie } });
  check("their sign-in to Reach has ended", !home.text.includes("Signed in as"), `${home.status}`);
  check("everybody else goes on", await own([0, 2]) && (await readySite(last)).ok);
}

// Nobody calls for a while: the browser goes by itself, somebody who works keeps theirs, and the next call brings it back.
async function idle_end() {
  const roster = JSON.parse(env.REACH_MEMBERS);
  const [away, busy] = await Promise.all(roster.map((member, index) => connect(`member-${index}`, member)));
  for (const chat of [away, busy]) {
    chat.work = (await openWork(chat, "member")).id;
    check(`${chat.label} signs in`, (await signInAsThePerson(chat)).ok && (await readySite(chat)).ok);
  }
  const page = await pickTenant(busy, undefined, "busy");
  await pickTenant(away, undefined, "away");
  const began = Date.now(), limit = Number(env.REACH_IDLE_MS);
  let kept = true;
  while (browsers().length === 2 && Date.now() - began < limit * 6) {
    kept &&= holds(await sees(busy, undefined, page), "busy");
    await pause(1000);
  }
  const took = Date.now() - began;
  check("the browser nobody uses ends by itself, and not before its time", browsers().length === 1 && took >= limit - 1000, `${browsers().length} browsers after ${took} ms`);
  check("the one in use stays", kept && holds(await sees(busy, undefined, page), "busy"));
  const back = await readySite(away);
  check("the next call brings it back signed in", back.ok, textOf(back.last ?? { data: {} }).slice(0, 300));
  const text = await sees(away, undefined, pageOf(await navigate(away, undefined, "/who")));
  check("with the sign-in it had", holds(text, "away"), text.slice(0, 200));
}

async function members() {
  const roster = JSON.parse(env.REACH_MEMBERS);
  const count = roster.length;
  reportCore("idle");
  const chats = await Promise.all(roster.map((member, index) => connect(`member-${index}`, member)));
  for (const chat of chats) chat.work = (await openWork(chat, "member")).id;
  reportCore("connected");
  // Each member signs in once to their own site, at once: every browser is started cold by its member's sign-in, which is
  // the member's open (a member has no saved sign-in to restore from, so this is the cost of a browser coming up).
  const started = Date.now();
  const opened = await Promise.all(chats.map(async chat => { const begun = Date.now(); const signed = await signInAsThePerson(chat); const ready = signed.ok ? await readySite(chat, undefined, 180) : signed; return { ok: Boolean(signed.ok && ready.ok), ms: Date.now() - begun, last: ready.last ?? ready }; }));
  const wall = Date.now() - started;
  const sum = opened.reduce((total, entry) => total + entry.ms, 0);
  check(`all ${count} members sign in and have their own browsers`, opened.every(entry => entry.ok), opened.filter(entry => !entry.ok).map(entry => words(entry.last ?? "")).join(" | ").slice(0, 400));
  metric(`open_wall_ms_${count}`, wall);
  metric(`open_p50_ms_${count}`, percentile(opened.map(entry => entry.ms), 0.5));
  metric(`open_p95_ms_${count}`, percentile(opened.map(entry => entry.ms), 0.95));
  metric(`open_p99_ms_${count}`, percentile(opened.map(entry => entry.ms), 0.99));
  metric(`open_overlap_${count}`, sum / wall);
  check(`${count} browsers are open`, browsers().length === count, `${browsers().length}`);
  const timings = [];
  const pages = await Promise.all(chats.map(async (chat, index) => { const begun = Date.now(); await navigate(chat, undefined, `/tenant/t${index}`); const page = pageOf(await navigate(chat, undefined, "/who")); timings.push(Date.now() - begun); return page; }));
  const seen = await Promise.all(chats.map(async (chat, index) => { const begun = Date.now(); const text = await sees(chat, undefined, pages[index]); timings.push(Date.now() - begun); return text; }));
  const clean = seen.filter((text, index) => holds(text, `t${index}`)).length;
  check(`each of the ${count} members holds their own tenant`, clean === count, `${clean}/${count}`);
  metric(`op_p50_ms_${count}`, percentile(timings, 0.5));
  metric(`op_p95_ms_${count}`, percentile(timings, 0.95));
  metric(`op_p99_ms_${count}`, percentile(timings, 0.99));
  const live = browsers();
  metric(`browsers_${count}`, live.length);
  metric(`pss_mb_${count}`, pssKb(live.flatMap(entry => entry.tree)) / 1024);
  metric(`core_pss_mb_${count}`, pssKb([CORE]) / 1024);
  reportWorking(live, count);
  metric(`cpu_seconds_${count}`, live.reduce((sum, entry) => sum + entry.ticks, 0) / 100);
  await movingPages(chats, count);
  const closing = Date.now();
  const closeAll = async () => { for (const [index, chat] of chats.entries()) await tool(chat, "site_close", { site_id: roster[index].site }); return eventually(() => browsers().length === 0, 40); };
  check(`closing all ${count} gives every browser back`, await closeAll(), `${browsers().length} left`);
  metric(`close_wall_ms_${count}`, Date.now() - closing);
  reportCore(`closed_${count}`);
  // The same N browsers again, each now restored from its member's saved sign-in: the same condition as N work sessions
  // of one member opening from the one saved sign-in.
  const again = Date.now();
  const reopened = await Promise.all(chats.map(async chat => { const begun = Date.now(); const ready = await readySite(chat, undefined, 180); return { ok: ready.ok, ms: Date.now() - begun, last: ready.last }; }));
  const reopenWall = Date.now() - again;
  check(`all ${count} members reopen from their saved sign-in`, reopened.every(entry => entry.ok), reopened.filter(entry => !entry.ok).map(entry => words(entry.last ?? "")).join(" | ").slice(0, 400));
  metric(`reopen_wall_ms_${count}`, reopenWall);
  metric(`reopen_p50_ms_${count}`, percentile(reopened.map(entry => entry.ms), 0.5));
  metric(`reopen_p95_ms_${count}`, percentile(reopened.map(entry => entry.ms), 0.95));
  metric(`reopen_p99_ms_${count}`, percentile(reopened.map(entry => entry.ms), 0.99));
  check(`closing the ${count} reopened browsers gives every one back`, await closeAll(), `${browsers().length} left`);
}

const stateFile = env.REACH_STATE_FILE;

async function beforeRestart() {
  const chat = await connect("chat");
  const jobs = await twoJobs(chat);
  if (!jobs) return;
  const pageA = await pickTenant(chat, jobs.a, "alpha");
  const pageB = await pickTenant(chat, jobs.b, "beta");
  // The client's transport reconnects (a new MCP session over the same grant): its work sessions are still its own.
  const again = { ...chat, session: null, id: 0 };
  const init = await rpc(again, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "driver-reconnect", version: "1" } });
  again.session = init.headers["mcp-session-id"] ?? null;
  await rpc(again, "notifications/initialized", undefined, true);
  const listing = await tool(again, "work_list", {});
  check("after the transport reconnects, the same work sessions are listed", textOf(listing).includes(jobs.a) && textOf(listing).includes(jobs.b), textOf(listing).slice(0, 300));
  const seenA = await sees(again, jobs.a, pageA);
  check("and work A's page, found again, is still its own", holds(seenA, "alpha"), seenA.slice(0, 200));
  // A refreshed access token (a new token of the same grant) is the same connection.
  const renewed = await refreshed(chat);
  check("the client refreshes its access token under the same grant", renewed.ok, renewed.answer ? `${renewed.answer.status} ${renewed.answer.text}`.slice(0, 200) : "");
  if (!renewed.ok) return;
  const next = renewed.connection;
  const init2 = await rpc(next, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "driver-refreshed", version: "1" } });
  next.session = init2.headers["mcp-session-id"] ?? null;
  await rpc(next, "notifications/initialized", undefined, true);
  const afterRefresh = await tool(next, "work_list", {});
  check("after a refresh the same work sessions are listed", textOf(afterRefresh).includes(jobs.a) && textOf(afterRefresh).includes(jobs.b), textOf(afterRefresh).slice(0, 300));
  check("and work B's page is still its own", holds(await sees(next, jobs.b, pageB), "beta"), "");
  fs.writeFileSync(stateFile, JSON.stringify({ connection: { label: next.label, clientId: next.clientId, refresh: next.refresh, bearer: next.bearer }, a: jobs.a, b: jobs.b, pageA, pageB }));
  await makingRoom(next, jobs, [[jobs.a, pageA], [jobs.b, pageB]]);
}

/** A deploy asks the Core for room, takes it back once, and asks again: that is how it leaves the Core before the restart. */
async function makingRoom(chat, jobs, pages) {
  if ((await health()).draining === undefined) return log("NOT RUN: this Core is from before it could make room");
  const core = Number(process.env.REACH_CORE_PID), report = () => { try { return JSON.parse(fs.readFileSync(process.env.REACH_RESTART_REPORT, "utf8")); } catch { return {}; } };
  check("the operator's report is there before anything is asked", await eventually(() => report().pid === core && report().draining === false), JSON.stringify(report()));
  check("and lists nothing a restart would end: both sign-ins are saved", await eventually(() => report().losses?.length === 0 && report().saving === 0, 90), JSON.stringify(report()));
  const underWay = pages.map(([work, page]) => observe(chat, work, page, "compact"));
  await pause(40);
  process.kill(core, "SIGUSR1");
  check("the Core says that it makes room", await eventually(async () => (await health()).draining === true), "");
  const ended = (await Promise.all(underWay)).map(textOf);
  check("the calls under way end as usual, or were told to come back before they began", ended.every(text => holds(text, "alpha") || holds(text, "beta") || text.includes("service_restarting")), ended.map(text => text.slice(0, 120)).join(" | "));
  const refused = textOf(await tool(chat, "work_list", {}));
  check("a new call is told to come back, and that nothing was done", refused.includes("TRANSPORT_CLOSING") && refused.includes("retry_after_ms") && refused.includes('"effect":"none"'), refused.slice(0, 300));
  check("nothing is under way any more", await eventually(() => report().draining === true && report().calls === 0 && report().saving === 0), JSON.stringify(report()));
  process.kill(core, "SIGUSR2");
  check("when the deploy is called off, calls are served again", await eventually(async () => textOf(await tool(chat, "work_list", {})).includes(jobs.a)), "");
  process.kill(core, "SIGUSR1");
  check("and it can be asked again", await eventually(() => report().draining === true && report().calls === 0), JSON.stringify(report()));
}

async function afterRestart() {
  const saved = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  let chat = { ...saved.connection, session: null, id: 0 };
  // An access token is short and kept in memory: after a restart the old one is refused, and the client refreshes.
  const old = await rpc(chat, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "driver-stale", version: "1" } });
  check("the old access token is not honoured by the new Core", old.status === 401, `${old.status}`);
  const renewed = await refreshed(chat);
  check("the grant survives the restart: the client refreshes and is let in", renewed.ok, renewed.answer ? `${renewed.answer.status} ${renewed.answer.text}`.slice(0, 200) : "");
  if (!renewed.ok) return;
  chat = renewed.connection;
  const init = await rpc(chat, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "driver-after-restart", version: "1" } });
  check("the refreshed connection initializes", init.status === 200, `${init.status} ${words(init.payload).slice(0, 200)}`);
  if (init.status !== 200) return;
  chat.session = init.headers["mcp-session-id"] ?? null;
  await rpc(chat, "notifications/initialized", undefined, true);
  const listing = await tool(chat, "work_list", {});
  check("the work sessions are still listed after the restart", textOf(listing).includes(saved.a) && textOf(listing).includes(saved.b), textOf(listing).slice(0, 400));
  // A page of the old Core is not found, and never answers as another work's page.
  const stale = await observe(chat, saved.a, saved.pageA, "compact");
  check("a page of the old Core is not found in the new one", !succeeded(stale), textOf(stale).slice(0, 300));
  const wrong = await observe(chat, saved.b, saved.pageA, "compact");
  check("and work B asking for A's old page gets nothing of A", !succeeded(wrong) && !/tenant alpha/u.test(textOf(wrong)), textOf(wrong).slice(0, 300));
  const readyA = await readySite(chat, saved.a, 90);
  const readyB = await readySite(chat, saved.b, 90);
  check("both work sessions open their site again from the saved sign-in", readyA.ok && readyB.ok, `${textOf(readyA.last ?? { data: {} }).slice(0, 200)} | ${textOf(readyB.last ?? { data: {} }).slice(0, 200)}`);
  const pageA = await pickTenant(chat, saved.a, "alpha2");
  const pageB = await pickTenant(chat, saved.b, "beta2");
  check("the reopened works are independent", holds(await sees(chat, saved.a, pageA), "alpha2") && holds(await sees(chat, saved.b, pageB), "beta2"), "");
  fs.writeFileSync(stateFile, JSON.stringify({ ...saved, connection: { label: chat.label, clientId: chat.clientId, refresh: chat.refresh, bearer: chat.bearer }, pageA, pageB }));
}

/** The public Web context of two work sessions of one person: each has its own browser, pages and end. Needs a public network. */
async function publicWeb() {
  const chat = await connect("chat");
  const a = (await openWork(chat, "public-a")).id;
  const b = (await openWork(chat, "public-b")).id;
  check("two work sessions are opened", Boolean(a && b && a !== b), `${a} ${b}`);
  const goto = (work, url, page) => tool(chat, "browser_navigate", { url, ...(page ? { page_id: page } : {}), ...(work ? { work_session: work } : {}) });
  const [first, second] = await Promise.all([goto(a, "https://example.com/"), goto(b, "https://example.org/")]);
  dump("public navigate", [first.data, second.data]);
  check("both public navigations succeed", succeeded(first) && succeeded(second), `${textOf(first).slice(0, 200)} | ${textOf(second).slice(0, 200)}`);
  const pageA = pageOf(first), pageB = pageOf(second);
  check("each work session has a page of its own", Boolean(pageA && pageB && pageA !== pageB), `${pageA} ${pageB}`);
  check("each page is the address its work session asked for", /example\.com/u.test(textOf(first)) && /example\.org/u.test(textOf(second)) && !/example\.org/u.test(textOf(first)) && !/example\.com/u.test(textOf(second)), "");
  check("each work session has its own public browser and context", browsers().length === 2 && Boolean(first.data?.context_id) && first.data.context_id !== second.data?.context_id, `${browsers().length} ${first.data?.context_id} ${second.data?.context_id}`);
  const listedA = await tool(chat, "site_list", { work_session: a });
  const listedB = await tool(chat, "site_list", { work_session: b });
  check("a work session lists its own public page and not the other's", textOf(listedA).includes(pageA) && !textOf(listedA).includes(pageB) && textOf(listedB).includes(pageB) && !textOf(listedB).includes(pageA), `${textOf(listedA).slice(0, 200)} | ${textOf(listedB).slice(0, 200)}`);
  const cross = await tool(chat, "browser_observe", { page_id: pageA, view: "compact", work_session: b });
  check("work B cannot observe work A's public page", !succeeded(cross) && !/example\.com/iu.test(textOf(cross)), textOf(cross).slice(0, 200));
  const crossGo = await goto(b, "https://example.net/", pageA);
  check("work B cannot navigate work A's public page", !succeeded(crossGo), textOf(crossGo).slice(0, 200));
  const stillA = await tool(chat, "browser_observe", { page_id: pageA, view: "compact", work_session: a });
  check("work A's page is where it was after those attempts (its own context, observed again)", succeeded(stillA) && stillA.data?.context_id === first.data?.context_id, textOf(stillA).slice(0, 200));
  const closed = await tool(chat, "work_close", { work_session: a });
  check("closing work A answers success", succeeded(closed), textOf(closed).slice(0, 200));
  check("work A's public browser is given back and B's stays", await eventually(() => browsers().length === 1, 40), `${browsers().length}`);
  const keptB = await tool(chat, "browser_observe", { page_id: pageB, view: "compact", work_session: b });
  check("work B still sees its own page (its own context, observed again)", succeeded(keptB) && keptB.data?.context_id === second.data?.context_id, textOf(keptB).slice(0, 200));
  const afterClose = await tool(chat, "browser_observe", { page_id: pageA, view: "compact", work_session: a });
  check("a closed work session's page is refused", !succeeded(afterClose), textOf(afterClose).slice(0, 200));
  await tool(chat, "work_close", { work_session: b });
  check("every browser is given back", await eventually(() => browsers().length === 0, 40), `${browsers().length}`);
}

/** Two work sessions on one site: what one does (moves between pages, switches tenant, closes) never changes the page or the sign-in of
 *  the other. Every step is stamped with the time since the start for both sessions (TIMELINE lines), so a later report of "the other
 *  work became closed about two seconds after this one closed" can be set against what each session was doing. Not covered: switching
 *  between tabs of one browser (the fixture site opens none), and a real site's own session handling. */
async function sibling_interference() {
  const chat = await connect("chat");
  const jobs = await twoJobs(chat);
  if (!jobs) return;
  const { a, b } = jobs;
  const started = Date.now();
  const at = () => `+${String(Date.now() - started).padStart(6)}ms`;
  const note = (who, what, detail = "") => log(`TIMELINE ${at()} work ${who === a ? "A" : "B"} ${what}${detail ? ` ${detail}` : ""}`);
  const pageA = await pickTenant(chat, a, "alpha");
  const pageB = await pickTenant(chat, b, "beta");
  const standing = async (label) => {
    const text = await sees(chat, b, pageB);
    const auth = await tool(chat, "auth_status", { site_id: SITE, work_session: b });
    const listing = textOf(await tool(chat, "work_list", {}));
    const intact = holds(text, "beta") && (auth.data.auth_state === "ready" || auth.data.state === "ready") && listing.includes(b) && !/closed/iu.test(textOf(auth));
    note(b, `standing after ${label}`, intact ? "page beta, signed in, listed" : `CHANGED ${text.slice(0, 120)} | ${textOf(auth).slice(0, 160)}`);
    return intact;
  };
  check("work B stands before anything is done in work A", await standing("setup"), "");
  const moves = ["/tenant/gamma", "/who", "/tenant/delta", "/who", "/tenant/alpha", "/who"];
  let stood = true;
  for (const path of moves) {
    const moved = await navigate(chat, a, path);
    note(a, `navigated to ${path}`, `${succeeded(moved) ? "OK" : "REFUSED"} in ${moved.ms}ms`);
    stood = (await standing(`A at ${path}`)) && stood;
  }
  check("work B's page and sign-in are unchanged by every move of work A", stood, "");
  check("work A shows the tenant it ended on", holds(await sees(chat, a, pageA), "alpha"), "");
  const closing = Date.now();
  const closed = await tool(chat, "work_close", { work_session: a });
  note(a, "closed", `${succeeded(closed) ? "OK" : "REFUSED"} in ${closed.ms}ms`);
  check("work A is closed", succeeded(closed), textOf(closed));
  // The same observation of B right after the close and then for several seconds: a sibling that "became closed" would show here.
  let steady = true;
  for (const wait of [0, 500, 1000, 2000, 3000, 5000]) {
    const remaining = wait - (Date.now() - closing);
    if (remaining > 0) await pause(remaining);
    steady = (await standing(`A closed ${Date.now() - closing}ms ago`)) && steady;
  }
  check("work B is open, on its page and signed in for the seconds after work A closed", steady, "");
  const after = await navigate(chat, b, "/who");
  note(b, "navigated to /who after A closed", `${succeeded(after) ? "OK" : "REFUSED"} in ${after.ms}ms`);
  check("work B can still move after work A closed and keeps its tenant", succeeded(after) && holds(await sees(chat, b, pageOf(after) ?? pageB), "beta"), textOf(after));
  const readyAgain = await readySite(chat, b, 30);
  check("work B's site is still ready, with no new sign-in", readyAgain.ok, textOf(readyAgain.last ?? { data: {} }));
  const closedB = await tool(chat, "work_close", { work_session: b });
  note(b, "closed", `${succeeded(closedB) ? "OK" : "REFUSED"} in ${closedB.ms}ms`);
  check("every browser is given back", await eventually(() => browsers().length === 0, 40), `${browsers().length}`);
}

// Two independent clients for one synthetic member. Resolve the original URLs again
// after the sibling's requests, just as a person following an earlier chat would.
async function viewer_isolation() {
  const left = await connect("left"), right = await connect("right");
  const a = (await openWork(left, "a")).id, b = (await openWork(right, "b")).id;
  const call = (chat, name, extra = {}) => tool(chat, name, {
    site_id: SITE, work_session: chat === left ? a : b, ...extra,
  });
  const get = path => request("GET", path, { headers: { cookie: COOKIE } });
  const post = (path, body = {}) => request("POST", path, {
    headers: { cookie: COOKIE, "content-type": "application/json" }, body: JSON.stringify(body),
  });
  async function resolve(link) {
    if (!link) return null;
    const url = new URL(link);
    const response = await get(url.pathname + url.search);
    const path = new URL(response.headers.location ?? "/", ORIGIN).pathname;
    return /^\/native-login\/[0-9a-f-]{36}\/$/u.test(path) ? path : null;
  }
  const link = (await call(left, "site_login")).data.login_url;
  const first = await resolve(link);
  const live = first && (await get(first)).status === 200;
  const second = (await call(right, "site_login")).data.login_url;
  if (!check("B reuses the pending link, viewer and single browser", live && second === link &&
      await resolve(link) === first && await resolve(second) === first && browsers().length === 1)) return;
  check("the original viewer remains usable", (await get(first)).status === 200);
  check("A returns control", [200, 204].includes((await post(first + "return")).status));
  check("A is ready", (await readySite(left, a)).ok);
  check("B restores without another sign-in", (await readySite(right, b)).ok && browsers().length === 2);
  const page = await pickTenant(left, a, "alpha");
  const capture = await call(left, "browser_capture", { page_id: page, kind: "viewport" });
  const artifact = /"(?:artifact_id|id)":"([0-9a-f-]{36})"/u.exec(textOf(capture))?.[1];
  const observation = (await observe(left, a, page, "interactive")).data.data;
  const ref = observation?.items?.find(item => item.role === "button")?.ref;
  const other = await pickTenant(right, b, "beta");
  check("B navigates and observes its own page", page !== other && holds(await sees(right, b, other), "beta"));
  const action = (chat, id, data, target) => call(chat, "browser_act_ref", {
    page_id: id, revision: data.revision, ref: target, kind: "click",
  });
  const parent = pageOf(await navigate(right, b, "/tabs"));
  const links = (await observe(right, b, parent, "interactive")).data.data;
  check("B opens a child tab", succeeded(await action(right, parent, links, links.items.find(item => item.role === "link").ref)));
  check("A can use the original reference after B navigates, observes and opens a tab",
    Boolean(ref) && succeeded(await action(left, page, observation, ref)));
  const control = async chat => (await call(chat, "site_request_control")).data.control_url;
  const urlA = await control(left), viewerA = await resolve(urlA);
  const urlB = await control(right), viewerB = await resolve(urlB);
  if (!check("both Works have distinct viewers", viewerA && viewerB && viewerA !== viewerB)) return;
  check("B cannot redirect A's handoff link", await resolve(urlA) === viewerA);
  const scope = link => new URL(link).searchParams.get("workspace");
  check("distinct handoff UUIDs", [urlA, urlB].every(link => /^[a-f0-9-]{36}$/u.test(scope(link))) &&
    scope(urlA) !== scope(urlB));
  const unknown = new URL(urlA);
  unknown.searchParams.set("workspace", crypto.randomUUID());
  check("an unknown handoff never falls back to the active browser", !await resolve(unknown));
  check("A's status and page refusal both retain A's handoff",
    (await call(left, "auth_status")).data.login_url === urlA &&
    (await observe(left, a, page, "compact")).data.control_url === urlA);
  const tabs = await get(viewerB + "tabs");
  const choices = tabs.status === 200 ? JSON.parse(tabs.text) : {};
  check("B can select its second tab", choices.tabs?.length === 2 &&
    (await post(viewerB + "switch", { id: choices.tabs.find(tab => tab.id !== choices.selected).id })).status === 204,
    [tabs.status, choices.tabs?.length]);
  check("B returns its own browser", [200, 204].includes((await post(viewerB + "return")).status));
  const child = (await call(right, "auth_status")).data.page_ids?.find(id => id !== parent);
  if (check("B has a child page", Boolean(child))) {
    const buttons = (await observe(right, b, child, "interactive")).data.data;
    const close = buttons?.items?.find(item => item.role === "button");
    if (close) await action(right, child, buttons, close.ref);
    check("B closes its child tab", Boolean(close) && await eventually(async () => {
      const pages = (await call(right, "auth_status")).data.page_ids;
      return pages?.length === 1 && pages[0] === parent;
    }));
  }
  check("A stays under human control", (await call(left, "auth_status")).data.control === "human" &&
    (await get(viewerA)).status === 200);
  check("A's handoff link still opens A after B returns control", await resolve(urlA) === viewerA);
  check("B closes only its own site", succeeded(await call(right, "site_close")) && (await get(viewerA)).status === 200);
  check("A can still return control", [200, 204].includes((await post(viewerA + "return")).status));
  check("handback immediately invalidates both scopes", !await resolve(urlA) && !await resolve(urlB));
  check("A keeps its page and tenant", holds(await sees(left, a, page), "alpha"));
  check("A keeps its artifact", Boolean(artifact) && textOf(await call(left, "artifact_list")).includes(artifact));
  const nextA = await control(left), nextViewer = await resolve(nextA);
  check("a new takeover has a link of its own, and the earlier ones stay invalid", nextA !== urlA &&
    scope(nextA) !== scope(urlA) && !await resolve(urlA) && !await resolve(urlB));
  check("it opens the one viewer A's browser has for as long as it lives, and never B's", nextViewer === viewerA && nextViewer !== viewerB);
  if (nextViewer) check("A returns the new viewer", [200, 204].includes((await post(nextViewer + "return")).status));
  const survivor = browsers();
  check("A alone before B restores", survivor.length === 1);
  check("B can restore after site_close", (await readySite(right, b)).ok);
  const oldPids = browsers().map(browser => browser.pid);
  const before = (await call(left, "auth_status")).data;
  const retained = (await observe(left, a, page, "interactive")).data.data;
  const button = retained.items.find(item => item.role === "button").ref;
  const fresh = await call(right, "site_login", { force: true });
  const freshViewer = await resolve(fresh.data.login_url);
  check("forced sign-in starts a new viewer and leaves A's browser open", freshViewer &&
    browsers().length === 2);
  const newPids = browsers().map(browser => browser.pid);
  check("only the forcing browser process was replaced", oldPids.length === 2 &&
    oldPids.includes(survivor[0].pid) && newPids.includes(survivor[0].pid) &&
    newPids.filter(pid => !oldPids.includes(pid)).length === 1);
  const after = (await call(left, "auth_status")).data;
  check("force preserves sibling page ids, control and usable reference",
    before.page_ids.includes(page) && JSON.stringify(before.page_ids) === JSON.stringify(after.page_ids) &&
    before.control === after.control && succeeded(await action(left, page, retained, button)));
  check("sibling retains tenant content", holds(await sees(left, a, page), "alpha"));
  const third = await connect("third"), c = (await openWork(third, "c")).id;
  check("expired workspace URLs cannot select the forced viewer or open a browser for C",
    !await resolve(urlA) && !await resolve(urlB) && !await resolve(nextA) && browsers().length === 2);
  const idle = await tool(third, "auth_status", { site_id: SITE, work_session: c });
  check("C has no active viewer or saved sign-in", !idle.data.login_url &&
    idle.data.active === false && idle.data.restorable === false && idle.data.saved_sign_in === false);
  const guidance = await tool(third, "site_login", { site_id: SITE, work_session: c });
  check("C is busy without a login URL during forced reauthentication",
    guidance.data.status === "SITE_BUSY" && !guidance.data.login_url &&
    !textOf(guidance).includes(fresh.data.login_url) && browsers().length === 2 &&
    await resolve(fresh.data.login_url) === freshViewer,
    { shared: guidance.data.login_url === fresh.data.login_url, busy: textOf(guidance).includes("SITE_BUSY") });
  check("older sibling closes and attempts its final save", succeeded(await call(left, "site_close")));
  const closed = await tool(third, "auth_status", { site_id: SITE, work_session: c });
  check("older browser cannot restore reset sign-in on close", closed.data.restorable === false &&
    closed.data.saved_sign_in === false && !closed.data.login_url && await resolve(fresh.data.login_url) === freshViewer);
  if (freshViewer) check("the person completes B's fresh sign-in", [200, 204].includes((await post(freshViewer + "return")).status));
  check("sibling reopens from new sign-in", (await readySite(left, a)).ok && browsers().length === 2);
  const out = await call(right, "logout");
  check("a logout ends the browser of its own Work and leaves the other", succeeded(out) &&
    await eventually(() => browsers().length === 1) && (await call(left, "auth_status")).data.active === true, `${textOf(out).slice(0, 200)} ${browsers().length} ${textOf(await call(left, "auth_status")).slice(0, 300)}`);
  check("B comes back from the sign-in that is still kept", (await readySite(right, b)).ok && browsers().length === 2);
  const all = await call(right, "logout", { all_work_sessions: true });
  check("a logout from every Work ends both browsers", succeeded(all) &&
    await eventually(() => browsers().length === 0), `${textOf(all).slice(0, 200)} ${browsers().length}`);
  const pending = (await call(left, "site_login")).data.login_url;
  const original = await resolve(pending);
  check("logout removed saved sign-in", Boolean(original));
  const forced = await call(right, "site_login", { force: true });
  check("even force reuses another Work's pending sign-in", original && forced.data.login_url === pending &&
    await resolve(pending) === original && (await get(original)).status === 200);
}

async function administer(method, path, body) {
  const reply = await request(method, `/native-login/member/api/${path}`, {
    headers: { cookie: env.REACH_TEST_ADMIN, origin: ORIGIN, "content-type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  return { status: reply.status, json: JSON.parse(reply.text) };
}

/** What an administrator does to a user, looked at first and then done. */
async function changeUser(id, wanted) {
  const { json: seen } = await administer("GET", "users");
  const { featureRefs } = seen.accounts.find(account => account.id === id);
  const draft = { operation: "update", accountId: id, username: id, roleRef: "member", status: "active",
    expectedRevision: seen.revision, passwordChange: false, featureRefs, ...wanted };
  const looked = await administer("POST", "users/preview", { draft });
  return administer("POST", "users/apply", { draft, previewToken: looked.json.token });
}

async function team_stop() {
  const chat = await connect("red");
  const work = (await openWork(chat, "red")).id;
  const place = teamRef => changeUser("alice", { teamRef });
  check("a member of two teams becomes a plain member of the first", (await place("red")).json.applied === true);
  check("red sign-in", (await signInAsThePerson(chat, work)).ok && (await readySite(chat, work)).ok);
  const state = await tool(chat, "site_request_control", { site_id: SITE, work_session: work });
  const url = new URL(state.data.control_url);
  const get = path => request("GET", path, { headers: { cookie: COOKIE } });
  const viewer = (await get(url.pathname + url.search)).headers.location;
  check("live red handoff", viewer && (await get(new URL(viewer, ORIGIN).pathname)).status === 200 && browsers().length === 1);
  const stop = await place("blue");
  check("leaving the team completes", stop.json.applied === true && !stop.json.warning, words(stop.json));
  check("browser ends", await eventually(() => browsers().length === 0));
  check("old console cannot read team", (await get("/native-login/member/portal/team")).status !== 200);
  check("old viewer cannot reopen", (await get(new URL(viewer, ORIGIN).pathname)).status !== 200);
  check("old grant denied", (await rpc(chat, "tools/list", {})).status === 401);
  const refresh = await request("POST", "/token", { headers: formHeaders(), body: form({
    grant_type: "refresh_token", client_id: chat.clientId, refresh_token: chat.refresh, resource: ORIGIN + "/mcp",
  }) });
  check("old refresh denied", refresh.status === 400 && JSON.parse(refresh.text).error === "invalid_grant");
}

const HOME = "/native-login/member/", SIGN_INS = `${HOME}portal/sign-ins`;
const AGENTS = {
  desk: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0 Safari/537.36",
  phone: "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) Version/26.0 Safari/604.1",
  laptop: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15) Chrome/140.0.0.0 Safari/537.36",
};

/** A browser of the person: its cookie, and what the portal shows it. */
class Browser {
  constructor(agent, cookie = "") { this.agent = agent; this.cookie = cookie; }
  async send(method, path, fields) {
    const headers = { cookie: this.cookie, "user-agent": this.agent };
    const answer = await request(method, path, fields ? { headers: formHeaders(headers), body: form(fields) } : { headers });
    for (const line of answer.headers["set-cookie"] ?? []) if (line.startsWith("__Host-isoc_member=")) this.cookie = line.split(";")[0];
    return answer;
  }
  signIn(password = env.REACH_PASSWORD) { return this.send("POST", `${HOME}session`, { member: "alice", password }); }
  async model(path) {
    const answer = await this.send("GET", path);
    const text = /id="reach-model">([^<]*)</u.exec(answer.text)?.[1];
    return { status: answer.status, ...(text ? JSON.parse(text) : {}) };
  }
  /** The person's sign-ins as this browser sees them, without the cards about all of them. */
  async signIns() {
    const { cards = [] } = await this.model(SIGN_INS);
    return cards.filter(card => card.sections[0].title === "Sign-in" && card.sections[0].lines.length);
  }
  post(op, id = "") { return this.send("POST", `${HOME}portal`, { id, generation: 0, work: "", site: "", action: op, confirm: "yes" }); }
}
const fieldOf = (card, name) => card.sections[0].forms[0].fields.find(field => field.name === name)?.value;
const listed = async connection => textOf(await tool(connection, "work_list", {}));

async function identity() {
  const count = Number(env.REACH_WORKS || 1);
  const seat = Object.fromEntries(Object.entries(AGENTS).map(([name, agent]) => [name, new Browser(agent)]));
  for (const browser of Object.values(seat)) {
    check(`${browser.agent.slice(13, 30)} signs in`, (await browser.signIn()).status === 303);
    // The same person on the same browser, once more: the sign-in it has is kept.
    await browser.signIn();
  }
  const before = await seat.desk.signIns();
  // The three here and the one the test itself registered the site with.
  check("each browser has one sign-in", before.length === 4, words(before.map(card => card.title)));

  // Three AI clients, each approved on another browser with the sign-in that is there.
  const claude = await connect("claude", { cookie: seat.desk.cookie, callback: "https://claude.ai/api/mcp/auth_callback" });
  const chatgpt = await connect("chatgpt", { cookie: seat.phone.cookie, callback: "https://chatgpt.com/connector_platform_oauth_redirect" });
  const codex = await connect("codex", { cookie: seat.laptop.cookie });
  const clients = [claude, chatgpt, codex];
  check("the clients share no token", new Set(clients.flatMap(one => [one.bearer, one.refresh])).size === 6);
  const grants = (await seat.desk.model(`${HOME}portal/clients`)).cards;
  check("every connection is listed by itself", grants.length === 3 && ["Claude", "ChatGPT"].every(name => grants.some(card => card.title === name)), words(grants.map(card => card.title)));

  // The Works of several chats at once, spread over the clients.
  const works = await Promise.all(Array.from({ length: count }, async (_, index) => {
    const client = clients[index % clients.length];
    return { client, id: (await openWork(client, `chat-${index}`)).id };
  }));
  check(`${count} Works open at once`, works.every(work => work.id) && new Set(works.map(work => work.id)).size === count);
  const signed = await signInAsThePerson(works[0].client, works[0].id);
  check("the person signs in to the target once", signed.ok, words(signed));
  const ready = await Promise.all(works.map(work => readySite(work.client, work.id, 180)));
  check(`all ${count} Works have the target open from that one sign-in`, ready.every(entry => entry.ok), ready.filter(entry => !entry.ok).map(entry => textOf(entry.last ?? { data: {} })).join(" | "));
  const pages = await Promise.all(works.map((work, index) => pickTenant(work.client, work.id, `t${index}`)));
  const intact = async (some = works) => {
    const seen = await Promise.all(some.map(work => sees(work.client, work.id, pages[works.indexOf(work)])));
    return seen.every((text, index) => holds(text, `t${works.indexOf(some[index])}`));
  };
  check("each Work holds its own page", await intact());
  check("connecting and working added no sign-in", (await seat.desk.signIns()).length === 4);

  // A client sees and closes its own Works only.
  const others = works.filter(work => work.client !== claude);
  for (const work of others) check("no other client's Work is listed", !(await listed(claude)).includes(work.id));

  // Somebody guesses at the member's code.
  const stranger = new Browser("");
  for (let i = 0; i < 5; i++) await stranger.signIn("wrong-code");
  const locked = await stranger.signIn();
  check("after five wrong codes the name is paused, with how long", locked.status === 429 && Number(locked.headers["retry-after"]) > 0 && /Sign-in paused/u.test(locked.text), `${locked.status} ${locked.text.slice(0, 300)}`);
  check("who is signed in stays so", (await seat.phone.signIns()).length === 4);
  check("and connections and Works go on", await intact());

  // More connections than one member may have: told before anything is approved, and the way out is named.
  const extra = [await connect("spare-1", { cookie: seat.desk.cookie }), await connect("spare-2", { cookie: seat.desk.cookie })];
  const full = await connect("spare-3", { cookie: seat.desk.cookie }).then(() => null, error => error.consent);
  check("a full member is told what is full", full?.status === 409 && /as many AI connections as one member may have/u.test(full.text) && /portal\/clients/u.test(full.text), full?.text?.slice(0, 400));
  check("and is not sent to sign in", !/invitation|Sign in again/iu.test(full?.text ?? ""));

  // One browser is signed out from another one.
  const lost = (await seat.desk.signIns()).find(card => card.title === "Safari on iPhone");
  check("the phone is ended from the desk", (await seat.desk.post("signin_end", fieldOf(lost, "id"))).status === 303);
  const gone = await seat.phone.model(`${HOME}portal/overview`);
  check("the phone is told why", gone.status === 401 && /from another of your browsers/u.test(gone.notice?.text ?? ""), words(gone.notice));
  check("the others stay", (await seat.laptop.signIns()).length === 3);
  check("the connection approved on the phone and all Works go on", await intact() && (await rpc(chatgpt, "tools/list", {})).status === 200);

  // One connection is revoked.
  const grant = (await seat.desk.model(`${HOME}portal/clients`)).cards.find(card => card.title === "Claude");
  check("the Claude connection is revoked", (await seat.desk.post("revoke", fieldOf(grant, "id"))).status === 303);
  check("its token is refused at once", (await rpc(claude, "tools/list", {})).status === 401);
  check("and cannot be refreshed", !(await refreshed(claude)).ok);
  const rest = works.filter(work => work.client !== claude);
  const own = works.length - rest.length;
  check("only its own Works end", await eventually(() => browsers().length === works.length - own, 40) && await intact(rest), `${browsers().length}`);
  check("no sign-in ended with it", (await seat.desk.signIns()).length === 3);

  // One Work, then the target sign-in of one Work.
  if (rest.length > 1) {
    const [closed, ...left] = rest;
    await tool(closed.client, "work_close", { work_session: closed.id });
    check("closing one Work leaves the others", await eventually(() => browsers().length === left.length, 40) && await intact(left));
    const out = left.pop();
    await tool(out.client, "logout", { site_id: SITE, work_session: out.id });
    check("signing out of the target in one Work leaves the others", await intact(left));
    check("and the person signed in to Reach", (await seat.laptop.signIns()).length === 3);
  }

  // Every browser is signed out; what the clients do goes on.
  check("sign out everywhere", (await seat.desk.post("signin_end_all")).status === 303);
  check("no browser is signed in", (await seat.laptop.model(`${HOME}portal/overview`)).status === 401);
  check("the connections go on", (await rpc(codex, "tools/list", {})).status === 200 && (await rpc(chatgpt, "tools/list", {})).status === 200);
  const kept = await openWork(codex, "kept");
  check("and open Work without a new sign-in", Boolean(kept.id), words(kept.answer.data));

  await pause(Math.max(0, Number(locked.headers["retry-after"]) * 1000 - 0));
  check("after the pause the right code signs in", (await seat.desk.signIn()).status === 303);
  fs.writeFileSync(stateFile, JSON.stringify({ desk: seat.desk.cookie, laptop: seat.laptop.cookie, kept: kept.id, claude: { ...claude }, codex: { ...codex }, extra: extra.length }));
}

/** Several chats wait for one sign-in and ask again at the very moment the person hands it back. Nobody is asked to sign in a second time. */
async function handed_back() {
  const chat = await connect("chat");
  const works = await Promise.all(Array.from({ length: 6 }, async (_, index) => (await openWork(chat, `chat-${index}`)).id));
  const sibling = works.slice(1);
  let handed = false, over = false;
  const asked = [];
  // They ask without a pause from before the hand-back until each of them has the site.
  const asking = async work => {
    while (!over) {
      const after = handed;
      const answer = await tool(chat, "site_login", { site_id: SITE, work_session: work });
      if (after && answer.data.state === "login_required") asked.push(answer);
      if (answer.data.state === "ready") return true;
      await pause(2);
    }
    return false;
  };
  const opening = await tool(chat, "site_login", { site_id: SITE, work_session: works[0] });
  check("the first Work waits for the person", opening.data.state === "login_required", words(opening.data));
  const others = Promise.all(sibling.map(asking));
  const signed = await signInAsThePerson(chat, works[0]);
  handed = true;
  check("the person signs in once", signed.ok, words(signed));
  const limit = setTimeout(() => { over = true; }, 90_000);
  const ready = await others;
  clearTimeout(limit);
  check("nobody is asked to sign in after that", asked.length === 0, `${asked.length} times, first: ${asked.length ? textOf(asked[0]) : ""}`);
  check("every other Work has the site from that sign-in", ready.every(Boolean), words(ready));
}

async function identity_restarted() {
  const saved = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  const desk = new Browser(AGENTS.desk, saved.desk), laptop = new Browser(AGENTS.laptop, saved.laptop);
  check("the restart signs nobody out", (await desk.signIns()).length === 1);
  check("and brings no ended sign-in back", (await laptop.model(`${HOME}portal/overview`)).status === 401);
  check("a revoked connection stays revoked", !(await refreshed(saved.claude)).ok);
  const again = await refreshed(saved.codex);
  check("the others refresh as before", again.ok);
  const codex = { ...again.connection, session: null, id: 0 };
  const init = await rpc(codex, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "driver-restarted", version: "1" } });
  codex.session = init.headers["mcp-session-id"] ?? null;
  await rpc(codex, "notifications/initialized", undefined, true);
  check("and have their Work", (await listed(codex)).includes(saved.kept));
  const added = await connect("after", { cookie: desk.cookie });
  check("a client is connected with the sign-in from before", (await rpc(added, "tools/list", {})).status === 200);
  check("still one sign-in", (await desk.signIns()).length === 1);
}

/** A registered site that needs no sign-in: every Work of every client opens it at once, and the person comes in only when an account is needed. */
async function public_site() {
  const left = await connect("left"), right = await connect("right");
  const visit = async (chat, label) => { const work = (await openWork(chat, label)).id; return { work, answer: await navigate(chat, work, "/who") }; };
  for (const [index, chat] of [left, right, left, right].entries()) {
    const { work, answer } = await visit(chat, `public-${index}`);
    check(`Work ${index} opens the site without the person`, succeeded(answer) && !/login_url|control_url|AUTH_REQUIRED/u.test(textOf(answer)), textOf(answer));
    const listed = await tool(chat, "site_list", { work_session: work });
    const row = (listed.data.sites ?? []).find(site => site.site_id === SITE);
    check(`and Work ${index} is told that nothing is missing`, row?.auth_state === "not_signed_in" && row.reauth_required === false && !row.login_url, words(row));
    await tool(chat, "work_close", { work_session: work });
  }
  // The job turns out to need the person's account: the browser that is open is the one they get.
  const { work, answer } = await visit(left, "account");
  const page = pageOf(answer);
  const signed = await signInAsThePerson(left, work);
  check("the person is given the open browser and returns it", signed.ok, words(signed));
  const ready = await readySite(left, work);
  check("the same Work goes on, signed in", ready.ok, words(ready.last?.data));
  check("on the page it had", succeeded(await observe(left, work, page, "compact")), page);
  const after = (await openWork(right, "after")).id;
  const reused = await readySite(right, after);
  check("another client uses that sign-in and asks nobody", reused.ok && !reused.login, words(reused.last?.data));
}

/** One viewer for as long as the browser lives: the person watches, takes control in the middle of the AI's work, returns it and goes on watching. */
async function live_viewer() {
  const { personsWindows, said, until } = await import("./viewer_window.mjs");
  const roster = JSON.parse(env.REACH_MEMBERS);
  const [me, other] = roster;
  const windows = await personsWindows({ addr: ADDR, origin: ORIGIN });
  const shots = env.REACH_SHOTS;
  const shot = async (page, name) => { if (shots) await page.screenshot({ path: `${shots}/${name}.png` }); };
  const ai = await connect("live", me);
  ai.work = (await openWork(ai, "Watched")).id;
  const opening = await tool(ai, "site_login", { site_id: ai.site });
  const context = await windows.window(me.cookie);
  let page = await context.newPage();
  const faults = [];
  page.on("pageerror", error => faults.push(String(error)));
  page.on("console", message => { if (message.type() === "error" && !/status of (404|409|412|425)|ERR_INCOMPLETE_CHUNKED/u.test(message.text())) faults.push(message.text()); });
  await page.goto(opening.data.login_url);
  const offered = await until(page, view => view.state === "offered" && view.link === "live");
  check("the sign-in link opens the viewer with the AI paused", offered?.control === "AI is paused" && offered.buttons.includes("take") && offered.buttons.includes("close"), words(offered ?? await said(page)));
  await shot(page, "01-offered");
  const address = page.url();
  await page.click("#take");
  await page.waitForFunction(() => !document.getElementById("return").disabled, null, { timeout: 20000 });
  check("one click is control", (await said(page)).control === "Your control", words(await said(page)));
  await page.click("#return");
  const watching = await until(page, view => view.state === "watching" && view.link === "live");
  check("after the hand-back the same page goes on, watching", watching && !watching.over && page.url() === address && !watching.buttons.includes("return") && !watching.buttons.includes("more"), words(await said(page)));

  // ① The AI works and the picture follows it, for as long as is asked.
  const seconds = Number(env.REACH_WATCH_S ?? 20);
  const moving = pageOf(await navigate(ai, undefined, "/moving"));
  check("the AI goes on without a second sign-in", Boolean(moving), "no page");
  await until(page, view => view.link === "live");
  const began = Date.now(), seen = new Set(), lost = [];
  let worked = 0, refused = 0, fresh = Date.now();
  while (Date.now() - began < seconds * 1000) {
    // An access token is good for ten minutes, and a client renews it before that.
    if (Date.now() - fresh > 240_000) { check("the client renews its access token while it is watched", await renew(ai, "driver-watched")); fresh = Date.now(); }
    if (succeeded(await observe(ai, undefined, moving, "compact"))) worked += 1; else refused += 1;
    const view = await said(page);
    seen.add(view.picture);
    if (view.link !== "live" || view.over || view.state !== "watching") lost.push(view);
    await pause(500);
  }
  metric("watch_s", seconds); metric("watch_pictures", seen.size); metric("watch_ai_calls", worked);
  check("and every call of the AI is answered", refused === 0, `${refused} of ${worked + refused}`);
  check(`the picture stays alive for ${seconds} s while the AI works`, lost.length === 0 && seen.size > seconds / 2, words({ lost: lost.slice(0, 2), pictures: seen.size }));
  await shot(page, "02-watching");
  const named = () => page.locator("#whose").innerText();
  check("the viewer names the AI and its Work", /^\S.* \u00b7 Watched$/u.test(await named()), await named());

  // Whoever watches has nothing to act with, whatever is sent.
  const notes = pageOf(await navigate(ai, undefined, "/notes"));
  const size = async () => /Window \d+x\d+/u.exec(textOf(await observe(ai, undefined, notes, "compact")))?.[0];
  const before = await size();
  const sent = await page.evaluate(async () => Object.fromEntries(await Promise.all([["input", { kind: "text", text: "no" }], ["input", { kind: "click", x: 50, y: 50 }], ["viewport", { width: 1200, height: 700 }], ["return", {}], ["switch", { id: "00000000-0000-4000-8000-000000000000" }], ["cancel", {}]]
    .map(async ([path, body], index) => [`${index} ${path}`, (await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).status]))));
  check("input, size, tabs, hand-back and cancel of a watcher are refused", Object.values(sent).every(code => code === 409), words(sent));
  await page.setViewportSize({ width: 1100, height: 640 });
  await page.mouse.click(300, 300); await page.keyboard.type("no");
  await pause(700);
  check("a watcher's window changes nothing of the page", Boolean(before) && await size() === before && textOf(await observe(ai, undefined, notes, "compact")).includes("Holds nothing"), `${before} ${await size()}`);
  await page.setViewportSize({ width: 1366, height: 768 });
  const quiet = await page.evaluate(async () => { const answer = await fetch("state"); return answer.status; });
  const plain = await request("GET", new URL("state", address).pathname, { headers: { cookie: me.cookie } });
  check("looking on does not renew the person's session", quiet === 200 && !plain.headers["set-cookie"], words(plain.headers));

  const delayed = await page.evaluate(async () => {
    const headers = { "content-type": "application/json", "x-reach-page": page, "x-viewer-attempt": crypto.randomUUID() };
    const left = await fetch("leave", { method: "POST", headers: { ...headers, "x-viewer-withdraw": "1" }, body: "{}" });
    const take = await fetch("take", { method: "POST", headers, body: "{}" });
    return [left.status, take.status, (await (await fetch("state")).json()).control];
  });
  check("a withdrawal that arrives first prevents the delayed takeover", delayed[0] === 200 && delayed[1] === 409 && delayed[2] === "ai", words(delayed));

  // Leaving during a pending takeover withdraws it without interrupting the running request.
  const inFlight = navigate(ai, undefined, "/slow");
  await until(page, view => view.control === "AI working", 3000);
  await page.click("#take");
  check("a pending takeover can be withdrawn", await until(page, view => view.state === "taking", 2000));
  await page.click("#close");
  check("closing confirms the AI kept control", (await until(page, view => view.over))?.over === "Viewer closed");
  const ran = await inFlight, next = await observe(ai, undefined, undefined, "compact");
  check("withdrawal leaves both the running and next AI request intact", succeeded(ran) && succeeded(next), `${textOf(ran).slice(0, 300)} | ${textOf(next).slice(0, 300)}`);
  await page.goto(address);
  await until(page, view => view.state === "watching" && view.link === "live");

  // ② Control is taken while a request of the AI runs.
  const old = await observe(ai, undefined, notes, "semantic");
  const slow = navigate(ai, undefined, "/slow");
  await until(page, view => view.control === "AI working", 3000);
  await shot(page, "03-ai-working");
  await page.click("#take");
  const taking = await until(page, view => view.state === "taking", 2000);
  check("taking control is shown while the AI's request ends", taking?.control === "Taking control" && !taking.buttons.includes("return"), words(taking));
  await shot(page, "04-taking");
  const refusedWhile = await observe(ai, undefined, notes, "compact");
  const arrived = await slow;
  check("the AI's running request has its own answer", succeeded(arrived), textOf(arrived).slice(0, 300));
  check("and a new one is told that the person has control", /HUMAN_CONTROL/u.test(textOf(refusedWhile)), textOf(refusedWhile).slice(0, 300));
  const mine = await until(page, view => view.state === "held" && view.link === "live");
  check("then control is the person's", mine?.control === "Your control" && mine.buttons.includes("return") && !mine.buttons.includes("take"), words(mine ?? await said(page)));
  const paused = await observe(ai, undefined, undefined, "compact");
  check("the AI stays out until control is returned", /HUMAN_CONTROL/u.test(textOf(paused)), textOf(paused).slice(0, 300));
  check("on the page it had, not on the site's front page", (await said(page)).address === new URL(env.REACH_FIXTURE_ORIGIN).origin, words(await said(page)));
  await page.waitForFunction(() => !document.getElementById("return").disabled, null, { timeout: 20000 });
  await shot(page, "05-your-control");
  // ③ and it goes back, in the same page.
  await page.click("#return");
  check("returning control keeps the page watching", await until(page, view => view.state === "watching" && view.link === "live"), words(await said(page)));
  const kept = await observe(ai, undefined, undefined, "compact");
  check("the AI finds the page the person left", textOf(kept).includes("Arrived late"), textOf(kept).slice(0, 300));
  const ref = /"ref":"([^"]+)"/u.exec(words(old.data))?.[1];
  const stale = await tool(ai, "browser_act_ref", { site_id: ai.site, page_id: pageOf(old), revision: old.data.revision ?? old.data?.data?.revision, ref, kind: "click" });
  check("what it saw before control moved is no longer good", !succeeded(stale), textOf(stale).slice(0, 300));

  // The person writes, Korean too, and the AI reads it on the same page.
  const paper = pageOf(await navigate(ai, undefined, "/notes"));
  await page.click("#take");
  await until(page, view => view.state === "held" && view.link === "live");
  await page.waitForFunction(() => !document.getElementById("return").disabled, null, { timeout: 20000 });
  await pause(800);
  const box = await page.locator("#screen").boundingBox();
  await page.mouse.click(box.x + 120, box.y + 130);
  await page.keyboard.type("hello ");
  await page.keyboard.insertText("한글");
  await pause(500);
  await page.click("#return");
  await until(page, view => view.state === "watching" && view.link === "live");
  const read = textOf(await observe(ai, undefined, paper, "compact"));
  check("what the person wrote is on the page the AI goes on with", read.includes("Holds hello 한글"), read.slice(0, 400));
  check("and the page kept its size through all of it", await (async () => (/Window \d+x\d+/u.exec(read)?.[0]) === before)(), `${before} ${/Window \d+x\d+/u.exec(read)?.[0]}`);

  // ④ Closing while watching ends the viewer and nothing else; the Portal leads back to the very same session.
  await page.click("#close");
  const closed = await until(page, view => view.over);
  check("closing says so and leaves the session", closed?.over === "Viewer closed", words(closed));
  await shot(page, "06-closed");
  check("the AI works without a viewer", succeeded(await observe(ai, undefined, paper, "compact")));
  const portal = await context.newPage();
  await portal.goto(`${ORIGIN}/native-login/member/?app=${ai.site}`);
  await portal.waitForTimeout(1500);
  await shot(portal, "07-portal");
  check("the Portal offers to watch the AI in this Work", await portal.getByRole("button", { name: /Watch AI/u }).count() === 1, (await portal.evaluate(() => document.body.innerText)).slice(0, 500));
  const [again] = await Promise.all([context.waitForEvent("page"), portal.getByRole("button", { name: /Watch AI/u }).click({ timeout: 5000 })]);
  await page.close();
  page = again;
  const reopened = await until(page, view => view.state === "watching" && view.link === "live");
  check("Watch AI in the Portal opens the same live session", reopened && page.url() === address, `${page.url()} ${words(await said(page))}`);

  // Closing with control asks; the AI does not get it by the window being closed.
  await page.click("#take");
  await until(page, view => view.state === "held" && view.link === "live");
  await page.click("#close");
  check("closing with control asks what becomes of it", await page.locator("#leave").isVisible());
  await shot(page, "08-leave");
  await page.click("#leave-stay");
  check("and one may stay", !await page.locator("#leave").isVisible() && (await said(page)).state === "held");
  await page.click("#close");
  await page.click("#leave-pause");
  // A window that another page opened closes itself; any other says what became of it.
  for (let i = 0; i < 60 && !page.isClosed(); i++) await pause(50);
  check("closing closes the window the Portal opened", page.isClosed());
  await pause(3000);
  check("and gets no control by itself", /HUMAN_CONTROL/u.test(textOf(await observe(ai, undefined, undefined, "compact"))));
  page = await context.newPage();
  await portal.reload();
  check("the Portal says that the person has control", await portal.getByRole("button", { name: "Open trusted viewer" }).count() >= 1, (await portal.evaluate(() => document.body.innerText)).slice(0, 700));
  await page.goto(address);
  const back = await until(page, view => view.state === "offered" && view.link === "live");
  check("the person comes back to the control they kept", back, words(await said(page)));
  await page.waitForFunction(() => !document.getElementById("return").disabled, null, { timeout: 20000 });
  await page.click("#close");
  await page.click("#leave-return");
  const gone = await until(page, view => view.over);
  check("returning and closing is one step", /Control returned/u.test(gone?.over ?? ""), words(gone ?? await said(page)));
  check("and the AI goes on", succeeded(await observe(ai, undefined, undefined, "compact")));

  // Two Works of two AI clients on the same application, looked at at the same time: each has its own picture, and each leads to the other.
  const second = await connect("second", me);
  second.work = (await openWork(second, "Beside")).id;
  const entered = await readySite(second, second.work);
  check("another AI client has the site from the same sign-in", entered.ok, words(entered.last?.data));
  await navigate(second, second.work, "/notes");
  await Promise.all([page.waitForNavigation(), page.click("#again")]);
  await until(page, view => view.state === "watching" && view.link === "live");
  const views = await page.evaluate(async () => (await (await fetch("views")).json()).views);
  const beside = views.find(view => view.work === "Beside");
  check("the viewer knows both open sessions of the person", views.length === 2 && Boolean(beside) && new Set(views.map(view => view.client)).size === 2, words(views));
  const two = await context.newPage();
  await two.goto(new URL(beside.href, ORIGIN).href);
  await until(two, view => view.state === "watching" && view.link === "live");
  check("each viewer names its own Work", (await two.locator("#whose").getAttribute("title")).endsWith("Beside") && (await page.locator("#whose").getAttribute("title")).endsWith("Watched"));
  await two.locator("#views").waitFor({ timeout: 20000 });
  check("and offers the other one", (await two.locator("#views option").allTextContents()).length === 2);
  await shot(two, "10-two-works");
  // A page nobody types in draws nothing by itself: the caret of the field the person wrote in would.
  await navigate(ai, undefined, "/notes");
  await pause(2000);
  const seenBy = async window => (await said(window)).picture, [quietOne, movingOne] = [await seenBy(page), await seenBy(two)];
  await navigate(second, second.work, "/moving");
  check("what one AI does moves its own picture", await until(two, view => view.picture !== movingOne), words(await said(two)));
  check("and not the other's", await seenBy(page) === quietOne);
  await two.close();
  await tool(second, "work_close", { work_session: second.work });
  await page.close();
  page = await context.newPage();
  await page.goto(address);
  await until(page, view => view.state === "watching" && view.link === "live");

  // Two windows: the newer one has the picture, and the older says so instead of taking it back for ever.
  const phone = await windows.window(me.cookie, { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true });
  const small = await phone.newPage();
  await small.goto(address);
  check("a second window shows the session", await until(small, view => view.state === "watching" && view.link === "live"), words(await said(small)));
  await shot(small, "09-phone");
  check("and the first says where it went", (await until(page, view => view.over))?.over === "Open in another window", words(await said(page)));

  // Another person, and a link of nobody.
  const stranger = async path => (await request("GET", path, { headers: { cookie: other.cookie } })).status;
  const own = new URL(address).pathname;
  check("another person gets nothing of it", (await Promise.all(["", "state", "stream", "tabs", "ready"].map(part => stranger(own + part)))).every(code => code === 404));
  check("nor by asking for control", (await request("POST", `${own}take`, { headers: { cookie: other.cookie, "content-type": "application/json" }, body: "{}" })).status === 404);
  const seenByOther = await request("GET", "/native-login/member/portal", { headers: { cookie: other.cookie } });
  check("nor finds a way to it", !seenByOther.text.includes(own));

  // A line that is slow slows the pictures down, never the AI.
  const speed = async () => { const at = []; const target = pageOf(await navigate(ai, undefined, "/moving")); for (let i = 0; i < 12; i++) at.push((await observe(ai, undefined, target, "compact")).ms); return at.sort((a, b) => a - b)[6]; };
  const free = await speed();
  windows.slow(20_000);
  const held = await speed();
  metric("ai_call_ms_viewer", free); metric("ai_call_ms_slow_viewer", held);
  check("a slow viewer does not hold the AI up", held < free * 2 + 150, `${free} ${held}`);
  windows.slow();

  // ⑤ The Work ends: the page says so.
  await tool(ai, "work_close", { work_session: ai.work });
  const over = await until(small, view => view.over, 20000);
  check("a Work that ends is told as that", over?.over === "Work ended", words(over ?? await said(small)));
  await shot(small, "10-work-ended");
  check("the page made no mistake of its own", faults.length === 0, words(faults));
  await windows.close();
}

/** What a watcher costs the AI: the same calls with nobody looking and with a viewer open, in turns. */
async function live_viewer_cost() {
  const { personsWindows, until } = await import("./viewer_window.mjs");
  const [me] = JSON.parse(env.REACH_MEMBERS);
  const windows = await personsWindows({ addr: ADDR, origin: ORIGIN });
  const ai = await connect("cost", me);
  ai.work = (await openWork(ai, "Cost")).id;
  const signed = await signInAsThePerson(ai);
  check("signed in", signed.ok && (await readySite(ai)).ok, words(signed));
  const portal = await request("GET", "/native-login/member/", { headers: { cookie: me.cookie } });
  const url = /data-viewer="[^"]*:ws_[^"]*" href="([^"]+)"/u.exec(portal.text)?.[1];
  check("the Portal names the viewer", Boolean(url), "no link");
  const context = await windows.window(me.cookie);
  const rounds = { without: [], with: [] }, load = { without: [], with: [] };
  const seconds = Number(process.hrtime.bigint && 100);
  for (const mode of ["without", "with", "without", "with", "without", "with"]) {
    const page = mode === "with" ? await context.newPage() : null;
    if (page) { await page.goto(url); await until(page, view => view.link === "live"); }
    const [live] = browsers();
    const start = Date.now(), ticks = live?.ticks ?? 0, core = processTable().get(CORE)?.ticks ?? 0, down = windows.bytes.down;
    let done = 0;
    for (let i = 0; i < 12; i++) {
      for (const path of ["/moving", "/notes"]) {
        const went = await navigate(ai, undefined, path);
        const saw = await observe(ai, undefined, pageOf(went), "compact");
        rounds[mode].push(went.ms, saw.ms);
        done += Number(succeeded(went)) + Number(succeeded(saw));
      }
    }
    const took = Date.now() - start, [now] = browsers();
    load[mode].push({ took, done, cpu: ((now?.ticks ?? 0) - ticks) / seconds / (took / 1000), core: ((processTable().get(CORE)?.ticks ?? 0) - core) / seconds / (took / 1000), pss: pssKb(now?.tree ?? []) / 1024, kbps: (windows.bytes.down - down) / 1024 / (took / 1000) });
    await page?.close();
    await pause(500);
  }
  const at = (list, share) => [...list].sort((a, b) => a - b)[Math.min(list.length - 1, Math.floor(list.length * share))];
  const mean = (list, key) => list.reduce((sum, entry) => sum + entry[key], 0) / list.length;
  for (const mode of ["without", "with"]) {
    metric(`${mode}_p50_ms`, at(rounds[mode], 0.5)); metric(`${mode}_p95_ms`, at(rounds[mode], 0.95)); metric(`${mode}_calls`, rounds[mode].length);
    metric(`${mode}_total_ms`, mean(load[mode], "took")); metric(`${mode}_done`, load[mode].reduce((sum, entry) => sum + entry.done, 0));
    for (const key of ["cpu", "core", "pss", "kbps"]) metric(`${mode}_${key}`, mean(load[mode], key));
  }
  check("every call completes, watched or not", load.with.every(entry => entry.done === 48) && load.without.every(entry => entry.done === 48), words(load));
  await windows.close();
}

/**
 * What the same jobs cost an AI client: calls, time, bytes and load. The jobs and what has to be seen before each decision are fixed;
 * only how it is asked for differs. "steps" is one call for each thing, "batch" groups what an AI can decide at once and then
 * looks, "together" (where the server has it) gets the look with the action. No time of an AI is in it: each call saved saves a turn, too.
 */
async function task_cost() {
  const [me] = JSON.parse(env.REACH_MEMBERS);
  const ai = await connect("task", me);
  ai.work = (await openWork(ai, "Task")).id;
  const signed = await signInAsThePerson(ai);
  check("signed in", signed.ok && (await readySite(ai)).ok, words(signed));
  const styles = (env.REACH_STYLES ?? "steps,batch,together").split(","), rounds = Number(env.REACH_ROUNDS ?? 12), most = Number(env.REACH_BATCH ?? 4);
  const spent = Object.fromEntries(styles.map(style => [style, { calls: [], jobs: {}, done: 0, bytes: 0, images: 0, cpu: 0, core: 0, took: 0, pss: [] }]));
  const site = { site_id: ai.site ?? SITE };
  const run = async style => {
    const own = spent[style];
    let page, seen;
    const call = async (name, args) => {
      const once = () => tool(ai, name, { ...site, ...(page ? { page_id: page } : {}), ...args });
      let answer = await once();
      // On a slow machine the rounds outlast the access token: the client refreshes, as clients do. The refused call did nothing and is no part of the cost.
      if (answer.http === 401 && await renew(ai, "driver-task")) answer = await once();
      own.calls.push(answer.ms); own.bytes += answer.bytes; own.images += answer.images;
      if (!succeeded(answer)) throw new Error(`${name} ${textOf(answer).slice(0, 700)}`);
      return answer.data;
    };
    const view = "interactive";
    const look = async () => { seen = (await call("browser_observe", { view })).data; };
    // What the AI saw last: a control by its role and name.
    const at = (role, name) => {
      const found = seen.items?.find(item => item.role === role && item.name === name);
      if (!found) throw new Error(`nothing seen of ${role} ${name}: ${words(seen).slice(0, 500)}`);
      return found.ref;
    };
    const holds = text => { if (!words(seen).includes(text)) throw new Error(`does not show ${text}: ${words(seen).slice(0, 900)}`); };
    /** Does what can be decided from what was seen, then sees what came of it: `shows` has to be there. */
    const act = async (steps, shows) => {
      const args = steps.map(([kind, role, name, more]) => ({ kind, ref: at(role, name), ...more }));
      const revision = seen.revision;
      if (style === "steps") {
        for (const step of args) await call("browser_act_ref", { revision, ...step });
        await look();
      } else if (style === "batch") {
        for (let i = 0; i < args.length; i += most) {
          const part = args.slice(i, i + most).map(step => ({ op: "act_ref", args: { revision, ...step } }));
          if (part.length === 1) await call("browser_act_ref", part[0].args); else await call("browser_batch", { steps: part });
        }
        await look();
      } else {
        const then_observe = { view };
        const answer = args.length === 1 ? await call("browser_act_ref", { revision, ...args[0], then_observe })
          : await call("browser_batch", { steps: args.map(step => ({ op: "act_ref", args: { revision, ...step } })), then_observe });
        seen = (answer.data?.then ?? answer.then ?? answer.data?.observation ?? answer.observation)?.data ?? answer.data?.then_observe?.data ?? answer.then_observe?.data;
        if (!seen?.items) throw new Error(`no look in the answer: ${words(answer).slice(0, 1500)}`);
      }
      // Not there yet: the AI looks again, which counts.
      for (let again = 0; again < 5 && !words(seen).includes(shows); again++) { await pause(150); await look(); }
      holds(shows);
    };
    const job = async (name, work) => { const start = Date.now(), before = own.calls.length; await work(); (own.jobs[name] ??= []).push({ ms: Date.now() - start, calls: own.calls.length - before }); own.done++; };
    const went = await navigate(ai, undefined, "/tickets");
    page = pageOf(went);
    await until_ready(ai, page);
    const [live] = browsers(), begun = Date.now(), ticks = live?.ticks ?? 0, core = processTable().get(CORE)?.ticks ?? 0;
    await job("form", async () => {
      await look();
      await act([["fill", "textbox", "Title", { text: "Mail to the branch does not arrive" }], ["fill", "textbox", "Customer", { text: "Han River Trading" }],
        ["fill", "textbox", "Contact", { text: "김민수" }], ["choose", "combobox", "Priority", { text: "High" }],
        ["fill", "textbox", "Description", { text: "Since this morning.\nOnly the branch in Busan." }], ["click", "button", "Save ticket"]], "Saved ticket for Han River Trading 김민수 High");
    });
    await job("find and close", async () => {
      await act([["click", "button", "All tickets"]], "Open T-100");
      await act([["fill", "textbox", "Search", { text: "Sensor is offline" }], ["click", "button", "Find"]], "Open T-503");
      await act([["click", "button", "Open T-503"]], "Close ticket");
      await act([["click", "button", "Close ticket"]], "Yes, close it");
      await act([["click", "button", "Yes, close it"]], "Closed T-503");
    });
    await job("go through views", async () => {
      for (const [name, shows] of [["Report", "Team 11"], ["All tickets", "Open T-139"], ["New ticket", "Save ticket"], ["Report", "Team 11"]]) await act([["click", "button", name]], shows);
    });
    const [now] = browsers();
    own.took += Date.now() - begun; own.cpu += ((now?.ticks ?? 0) - ticks) / 100; own.core += ((processTable().get(CORE)?.ticks ?? 0) - core) / 100;
    own.pss.push(pssKb(now?.tree ?? []) / 1024);
  };
  const until_ready = (connection, page) => tool(connection, "browser_ready", { ...site, page_id: page });
  const failed = [];
  for (let round = 0; round < rounds + 1; round++) {
    for (const style of round % 2 ? [...styles].reverse() : styles) {
      try { await run(style); } catch (cause) { failed.push(`${style}: ${cause.message}`); log("FAILED", style, cause.message.slice(0, 1500)); if (failed.length > 3) break; }
    }
    // The first round warms the browser and the caches up.
    if (round === 0) for (const style of styles) Object.assign(spent[style], { calls: [], jobs: {}, done: 0, bytes: 0, images: 0, cpu: 0, core: 0, took: 0, pss: [] });
    if (failed.length > 3) break;
  }
  const share = (list, part) => [...list].sort((a, b) => a - b)[Math.min(list.length - 1, Math.floor(list.length * part))];
  for (const style of styles) {
    const own = spent[style], per = value => Math.round(value / rounds * 10) / 10;
    log(`TASKS ${style} ${JSON.stringify({ jobs_done: own.done, calls: per(own.calls.length), took_ms: per(own.took), call_p50: share(own.calls, 0.5), call_p95: share(own.calls, 0.95), call_p99: share(own.calls, 0.99),
      kb: per(own.bytes / 1024), image_kb: per(own.images / 1024), browser_cpu_s: Math.round(own.cpu / rounds * 100) / 100, core_cpu_s: Math.round(own.core / rounds * 100) / 100, pss_mb: Math.round(share(own.pss, 0.5)),
      jobs: Object.fromEntries(Object.entries(own.jobs).map(([name, list]) => [name, { calls: list.reduce((sum, one) => sum + one.calls, 0) / list.length, p50: share(list.map(one => one.ms), 0.5), p95: share(list.map(one => one.ms), 0.95), p99: share(list.map(one => one.ms), 0.99) }])) })}`);
  }
  check("every job is done in every style", failed.length === 0, failed.join(" | "));
}

const scenarios = { live_viewer, live_viewer_cost, task_cost, public_site, handed_back, identity, identity_restarted, team_stop, viewer_isolation, sibling_interference, eleven, idle_end, public_web: publicWeb, members, isolation, boundaries, limits, required, snapshot_race, concurrency, before_restart: beforeRestart, after_restart: afterRestart };
const scenario = scenarios[env.REACH_SCENARIO];
if (!scenario) { log(`unknown scenario ${env.REACH_SCENARIO}`); process.exit(2); }
try {
  await scenario();
} catch (error) {
  check(`scenario ${env.REACH_SCENARIO} ran to its end`, false, error?.stack ?? error);
}
if (env.REACH_CALL_RECORD) {
  const { writeFileSync } = await import("node:fs");
  writeFileSync(env.REACH_CALL_RECORD, JSON.stringify(calls));
  const crossed = calls.filter(call => !call.refused && call.work && call.stamp && call.stamp !== call.work);
  check("no reply is stamped with a work session other than the one the call named", crossed.length === 0, words(crossed.slice(0, 3)));
}
const failed = results.filter(entry => !entry.ok);
log(`${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
