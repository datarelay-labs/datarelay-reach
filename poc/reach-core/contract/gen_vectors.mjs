import assert from "node:assert/strict";
import http from "node:http";
import {Duplex} from "node:stream";
import {mkdtemp, readFile, readdir, rm, mkdir, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";
import {openBrowserHttp} from "../../mcp/browser_http.mjs";
import {createRequire} from "node:module";
import {createCapacityAllocator, capacityLimitsFromEnvironment} from "../../worker-host/capacity.mjs";
import {createUsageReader, cgroupMemoryCurrentPath} from "../../worker-host/usage.mjs";
import {createWorkerBackend} from "../../worker-host/worker_backend.mjs";
import {createGrantStore} from "../../mcp/oauth_grant_store.mjs";
import {createSiteRegistry} from "../../mcp/site_registry.mjs";
import {createSessionStateStore} from "../../browser/session_state.mjs";
import {addMember} from "../../cert-verify/members_cli.mjs";

const requireMcp = createRequire(new URL("../../mcp/package.json", import.meta.url));
const {McpServer} = await import(pathToFileURL(requireMcp.resolve("@modelcontextprotocol/sdk/server/mcp.js")));
const dir = fileURLToPath(new URL(".", import.meta.url));
const initialize = {jsonrpc:"2.0",id:1,method:"initialize",
  params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"parity",version:"1"}}};

export function socketPair() {
  const endpoint = () => Object.assign(new Duplex({
    read() {},
    write(bytes, encoding, done) { this.peer.push(Buffer.from(bytes)); done(); },
    final(done) { this.peer.push(null); done(); },
    destroy(error, done) { if (this.peer && !this.peer.destroyed) this.peer.destroy(); done(error); }
  }), {
    setTimeout() { return this; },
    setNoDelay() { return this; },
    setKeepAlive() { return this; }
  });
  const client = endpoint(), server = endpoint();
  client.peer = server;
  server.peer = client;
  return {client, server};
}

async function withAdmission(limit, run) {
  const actualCreate = http.createServer;
  let listener;
  // Replace only the socket boundary while the Node module creates its server.
  // Real HTTP parsing, SDK transport, and admission run on in-memory streams.
  http.createServer = (...args) => {
    listener = actualCreate(...args);
    listener.listen = (...args) => { queueMicrotask(args.at(-1)); return listener; };
    listener.address = () => ({port:1});
    listener.close = callback => { queueMicrotask(callback); return listener; };
    return listener;
  };
  let api, release, entered, resumePending, pendingEntered, authStep = 0;
  const gate = new Promise(resolve => { release = resolve; });
  const running = new Promise(resolve => { entered = resolve; });
  const pending = new Promise(resolve => { pendingEntered = resolve; });
  const pendingGate = new Promise(resolve => { resumePending = resolve; });
  const events = [];
  try {
    api = await openBrowserHttp({
      maxSessionsPerOwner:limit,
      authorize:async value => {
        if (value === "synthetic-pending" && ++authStep === 2) {
          pendingEntered();
          await pendingGate;
        }
        return "synthetic-member";
      },
      onReject:event => events.push(event),
      createBinding:async () => ({proof:{},dispose:async () => {}}),
      createProductMcpServer:async () => {
        const server = new McpServer({name:"parity",version:"1"});
        server.registerTool("slow", {description:"deferred fixture", inputSchema:{}},
          async () => { entered(); await gate; return {content:[{type:"text",text:"done"}]}; });
        return {server,gateway:{close(){}}};
      }
    });
  } finally {
    http.createServer = actualCreate;
  }
  const agent = new http.Agent();
  agent.createConnection = () => {
    const {client, server} = socketPair();
    listener.emit("connection", server);
    return client;
  };
  const post = (body, sid, kind = "request") => new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request(api.url, {method:"POST",agent,headers:{
      "content-type":"application/json","accept":"application/json, text/event-stream",
      "content-length":Buffer.byteLength(payload),authorization:"Bearer synthetic-" + kind,
      ...(sid ? {"mcp-session-id":sid} : {})
    }}, res => {
      res.resume();
      res.on("end", () => resolve({status:res.statusCode, headers:res.headers}));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end(payload);
  });
  try {
    return await run({events,post,running,release,pending,resumePending});
  } finally {
    release();
    resumePending();
    agent.destroy();
    await api.close();
  }
}

export async function admissionVectors() {
  const steps = [
    ["open","a"], ["open","b"], ["touch","a"], ["open","c"], ["probe","b"],
    ["begin","a","running"], ["begin","c","pending"], ["open","d"],
    ["finish","c","pending"], ["open","e"], ["probe","c"], ["finish","a","running"],
    ["probe","a"]
  ];
  const outcomes = await withAdmission(2, async h => {
    const sessions = new Map();
    const calls = new Map();
    const results = [];
    const ping = {jsonrpc:"2.0",id:3,method:"ping"};
    for (const [action, name, work] of steps) {
      const sid = sessions.get(name);
      if (action === "open") {
        const start = h.events.length;
        const result = await h.post(initialize);
        const diagnostics = h.events.slice(start);
        const added = result.headers["mcp-session-id"];
        if (added) {
          sessions.set(name, added);
          assert.equal((await h.post({jsonrpc:"2.0",method:"notifications/initialized"}, added)).status, 202);
        }
        const diagnostic = diagnostics.find(event => event.kind === "mcp_session" && event.reason === "evicted");
        const reason = diagnostics.find(event => event.status === result.status)?.reason;
        results.push({status:result.status, ...(diagnostic && {diagnostic:diagnostic.reason}),
          ...(reason && {reason}), ...(result.headers["retry-after"] && {retry:Number(result.headers["retry-after"])})});
      } else if (action === "begin") {
        const body = work === "running" ? {jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"slow",arguments:{}}} : ping;
        calls.set(name, h.post(body, sid, work));
        await (work === "running" ? h.running : h.pending);
        results.push(null);
      } else if (action === "finish") {
        (work === "running" ? h.release : h.resumePending)();
        assert.equal((await calls.get(name)).status, 200);
        results.push(null);
      } else {
        const {status} = await h.post(ping, sid);
        results.push({status});
      }
    }
    return results;
  });
  return {limit:2,steps,outcomes};
}

export async function capacityVectors() {
  const limits = {maxWorkers:2, minFreeMemoryBytes:131072, maxTreeRssBytes:256, maxOpenFds:4, maxSpoolBytes:512, retryAfterSeconds:7};
  const steps = [
    ["admit",""], ["admit","😀".repeat(65)], ["admit","a"], ["admit","a"], ["admit","b"], ["admit","c"],
    ["release",0], ["admit","a"], ["release",0], ["admit","a"], ["release",2], ["release",1],
    ["usage",null], ["admit","x"], ["usage",[130048,256,4,512]], ["admit","x"], ["usage",[131072,256,4,512]], ["admit","x"],
    ["usage",[131072,255,4,512]], ["admit","x"], ["usage",[131072,255,3,512]], ["admit","x"],
    ["usage",[131072,255,3,511]], ["admit","x"]
  ];
  let usage = [131072, 255, 3, 511];
  const reader = createUsageReader({
    readMeminfo:() => usage === null ? "" : "MemAvailable: " + usage[0] / 1024 + " kB",
    treeRssBytes:() => usage[1], countOpenFds:() => usage[2], tmpfsUsedBytes:() => usage[3]
  });
  const allocator = createCapacityAllocator({...limits,readUsage:reader});
  const grants = [];
  const outcomes = steps.map(([action, value]) => {
    if (action === "usage") { usage = value; return null; }
    if (action === "release") { grants[value].release(); return null; }
    const result = allocator.admit(value);
    if (!result.ok) return result;
    grants.push(result);
    return {ok:true};
  });
  const host = {cpus:9,totalMemoryBytes:16 * 1024 ** 3};
  const env = {ISOC_BROWSER_WORKER_MEMBERS:" a, , a, b ",ISOC_BROWSER_WORKER_MAX:"1",
    ISOC_BROWSER_WORKER_RETRY_AFTER_S:"9",ISOC_BROWSER_WORKER_MAX_FDS:"80"};
  let clean = false, failure = "NATIVE_CLEANUP_INCOMPLETE";
  const backendUsage = () => ({...reader(),mem_available_bytes:host.totalMemoryBytes});
  const backend = createWorkerBackend({env,host,readUsage:backendUsage,openWorker:async () => {
    if (failure) throw Object.assign(Error("fixture"), {code:failure});
    return {disconnect:async () => clean, dispose:async () => {}};
  }});
  const backendSteps = [["open","a"],["open","a"],["open","b"]];
  const backendOutcomes = [];
  for (const [, member] of backendSteps) {
    try { await backend.open({member}); }
    catch (error) { backendOutcomes.push(error.reason ?? error.code); }
  }
  failure = "CLEAN_START_FAILURE";
  const cleanupBackend = createWorkerBackend({env,host,readUsage:backendUsage,openWorker:async () => {
    if (failure) throw Object.assign(Error("fixture"),{code:failure});
    return {disconnect:async () => clean, dispose:async () => {}};
  }});
  try { await cleanupBackend.open({member:"a"}); } catch (error) { assert.equal(error.code, failure); }
  failure = null;
  const binding = await cleanupBackend.open({member:"a"});
  const cleanupWorkers = [cleanupBackend.status().workers];
  await binding.disconnect();
  cleanupWorkers.push(cleanupBackend.status().workers);
  clean = true;
  await binding.disconnect();
  cleanupWorkers.push(cleanupBackend.status().workers);
  const replacement = await cleanupBackend.open({member:"a"});
  await binding.dispose();
  cleanupWorkers.push(cleanupBackend.status().workers);
  await replacement.dispose();
  cleanupWorkers.push(cleanupBackend.status().workers);
  const paths = ["0::/","0::/service.scope\n","0::/../invalid","0::/okay\n1:cpu:/","0::/with space","0::/a\\b"];
  return {limits,steps,outcomes,status:allocator.status(),host,env,
    settings:capacityLimitsFromEnvironment(env,host), defaults:capacityLimitsFromEnvironment({},host),
    selected:["a","b","c"].map(member => backend.select(member)),backendSteps,backendOutcomes,cleanupWorkers,
    usagePaths:paths.map(path => [path,cgroupMemoryCurrentPath(path) ?? null])};
}

export const syntheticKey = () => Buffer.alloc(32, 42);
export const syntheticGrantState = {
  clients:[{metadata:{client_id:"synthetic-client",redirect_uris:["https://synthetic.invalid/callback"]},lastUsed:1700000000000}],
  grants:[{id:"synthetic-grant",client:"synthetic-client",expires:1700000000001,hard:1700000000002}],
  refresh:[{digest:"0".repeat(64),owner:"synthetic-grant",client:"synthetic-client",expires:1700000000001}],
  spent:[]
};
export async function stateFiles() {
  const root = await mkdtemp(join(tmpdir(),"reach-state-vectors-"));
  const member = "synthetic-member", siteId = "synthetic-site", origin = "https://synthetic.invalid";
  const clock = () => 1700000000000;
  try {
    const grants = await createGrantStore({directory:join(root,"oauth"), key:syntheticKey(), clock});
    await grants.save(syntheticGrantState);
    const signIn = await createSessionStateStore({directory:join(root,"session-state"),key:syntheticKey(),clock});
    await signIn.save({member,siteId,origin,state:{cookies:[],origins:[{origin,localStorage:[]}]}});
    const registry = createSiteRegistry({directory:join(root,"registered-sites"),dpPolicy:{validateSite:async origin => ({origin})},
      identity:id => id === member ? id : null,clock});
    assert.equal((await registry.add(member,[{origin,alias:"Synthetic site"}])).status,"OK");
    const roster = join(root,"members.json");
    await addMember(roster, member);
    const files = {};
    async function collect(relative) {
      for (const entry of await readdir(join(root,relative),{withFileTypes:true})) {
        const path = join(relative,entry.name);
        if (entry.isDirectory()) await collect(path);
        else files[path] = await readFile(join(root,path));
      }
    }
    await collect("");
    return files;
  } finally {
    await rm(root,{recursive:true,force:true});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const [name, generate] of [["admission",admissionVectors],["capacity",capacityVectors]]) {
    await writeFile(join(dir,name + ".vectors.json"),JSON.stringify(await generate(),null,2) + "\n");
  }
  if (process.argv.includes("--state")) {
    for (const [name, bytes] of Object.entries(await stateFiles())) {
      const target = join(dir,"state",name);
      await mkdir(join(target,".."),{recursive:true});
      await writeFile(target,bytes,{mode:0o600});
    }
  }
}
