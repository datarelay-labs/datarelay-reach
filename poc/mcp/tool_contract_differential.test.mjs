import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {mkdtemp, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {AjvJsonSchemaValidator} from "@modelcontextprotocol/sdk/validation/ajv";
import {createBrowserNavigation} from "../browser/playwright_navigation.mjs";
import {createEffectGate} from "../browser/effect_gate.mjs";
import {createSessionArtifacts} from "../browser/session_artifacts.mjs";
import {browserTools} from "./browser_tools.mjs";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";

const origin = "https://fixture.invalid";
const id = "00000000-0000-4000-8000-000000000001";
const hash = value => createHash("sha256").update(value).digest("hex");
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const sampleString = (schema, key) => ({
  id, revision: id, ref: id, since: id, cursor: id, row_cursor: id, target_ref: id,
  path: "/", url: origin + "/", index: "aella-ser-fixture", upload_id: id, mime_type: "text/plain",
  sha256: hash(""), data_base64: "", effect_id: "fixture"
})[key] ?? (schema.pattern ? "a" : "x");

function minimal(schema, key) {
  if ("const" in schema) return schema.const;
  if (schema.enum) return schema.enum[0];
  if (schema.anyOf || schema.oneOf && !schema.properties)
    return minimal((schema.anyOf ?? schema.oneOf)[0], key);
  switch (schema.type) {
    case "object":
      return Object.fromEntries((schema.required ?? []).map(name => [name, minimal(schema.properties[name], name)]));
    case "array":
      return Array.from({length: schema.minItems ?? 0}, () => minimal(schema.items, key));
    case "integer":
    case "number": return Math.max(schema.minimum ?? 0, Math.min(0, schema.maximum ?? 0));
    case "boolean": return true;
    default: return sampleString(schema, key);
  }
}

// Discriminators select which optional fields belong in the seed. The mutations
// below then probe those fields both in and out of their schema branches.
const branchFields = {
  observe: {region: ["ref", "revision"], content: ["revision"], target: ["target"]},
  act_ref: {fill: ["text"], type: ["text"], choose: ["text"], press: ["key"],
    check: ["checked"], drag: ["target_ref"], slide: ["value"], upload: ["file_ids"],
    request_effect: ["effect_id"], execute_effect: ["effect_id"]},
  act_target: {fill: ["text"], type: ["text"], choose: ["text"], press: ["key"], check: ["checked"]},
  act_point: {drag: ["to"]},
  navigate: {dashboard_detail: ["id", "view"], alert_detail: ["id", "index"], case_detail: ["id"]},
  capture: {viewport: ["resolution"], region: ["rect"], tile: ["rect"], element: ["revision", "ref"]}
};

function discriminatorFor(operation, schema) {
  if (operation === "navigate") return "surface";
  return ["kind", "view"].find(key => schema.properties[key]?.enum);
}

function seeds(operation, schema) {
  const base = minimal(schema);
  if (operation === "navigate" && schema.properties.url)
    return [{...base, path: "/"}, {...base, url: origin + "/"}];
  if (operation === "ready")
    return [base, {...base, wait_ms: 0}];
  const discriminator = discriminatorFor(operation, schema);
  if (!discriminator) return [base];
  return schema.properties[discriminator].enum.map(value => ({
    ...base, [discriminator]: value,
    ...Object.fromEntries((branchFields[operation]?.[value] ?? [])
      .filter(key => schema.properties[key]).map(key => [key, minimal(schema.properties[key], key)]))
  }));
}

function* mutations(schema, value, key, fields = null, discriminator = null) {
  if (schema.enum) yield* schema.enum;
  if (schema.const !== undefined) yield schema.const;
  for (const branch of schema.anyOf ?? []) {
    const seed = minimal(branch, key);
    yield seed;
    yield* mutations(branch, seed, key);
  }
  if (!schema.type) return;
  yield null;
  if (schema.type === "object") {
    yield {...value, extra: true};
    for (const [name, property] of Object.entries(schema.properties)) {
      if (fields && !fields.has(name)) continue;
      const {[name]: old, ...rest} = value;
      if (name in value) yield rest;
      if (name === discriminator) {
        if (value[name] === property.enum[0]) yield {...value, [name]: null};
        continue;
      }
      const seed = old ?? minimal(property, name);
      yield {...value, [name]: seed};
      for (const replacement of mutations(property, seed, name))
        yield {...value, [name]: replacement};
    }
  }
  if (schema.type === "array") {
    const item = value[0] ?? minimal(schema.items, key);
    const items = schema.items.enum ?? [item];
    for (const length of new Set([0, 1, schema.minItems, schema.minItems - 1, schema.maxItems, schema.maxItems + 1])) {
      if (Number.isInteger(length) && length >= 0)
        yield Array.from({length}, (_, index) => items[index % items.length]);
    }
    for (const replacement of mutations(schema.items, item, key)) yield [replacement, ...value.slice(1)];
  }
  if (schema.type === "string") {
    yield "";
    for (const length of [schema.minLength, schema.minLength - 1, schema.maxLength, schema.maxLength + 1]) {
      if (!Number.isInteger(length) || length < 0) continue;
      const prefix = key === "path" ? "/" : key === "url" ? origin + "/" : "";
      if (length >= prefix.length) yield prefix.padEnd(length, "a");
    }
    if (schema.pattern) yield "!";
  }
  if (["integer", "number"].includes(schema.type)) {
    if (schema.not?.const === 0) yield 1;
    yield 0;
    yield 0.5;
    for (const bound of [schema.minimum, schema.maximum]) {
      if (bound === undefined) continue;
      const outside = bound === schema.minimum ? bound - 1 : bound + 1;
      yield bound;
      if (Number.isFinite(outside) && outside !== bound) yield outside;
    }
  }
  if (schema.type === "boolean") yield false;
}

function targeted(operation, schema) {
  switch (operation) {
    case "navigate": return [{surface: "page", path: "/"}, {surface: "page", path: "/", url: origin + "/"},
      {surface: "page", url: "https://foreign.invalid/"}, {surface: "page", path: "/".padEnd(512, "a")}];
    case "observe": {
      const target = {role: "button", name: "Search"};
      return [{view: "interactive", since: id, cursor: id}, {view: "content", offset: 0},
        {view: "text", offset: 1}, {view: "text", offset: 1, revision: id, page_size: 16384},
        {view: "text", page_size: 16385}, {view: "content", page_size: 1},
        {view: "target", target},
        {view: "target", target: {...target, frame: []}},
        {view: "target", target: {...target, frame: [0, 1023]}},
        {view: "target", target: {...target, frame: [1024]}},
        {view: "target", target: {...target, within: {role: "dialog", name: "Search"}}},
        {view: "target", target: {...target, within: {role: "generic", name: "Search"}}},
        {view: "target", target: {...target, within: {role: "dialog", name: "  "}}},
        {view: "target", target: {...target, within: {role: "dialog"}}},
        {view: "target", target: {...target, within: {role: "dialog", name: "Search", frame: [0]}}},
        {view: "target", target: {...target, within: "dialog"}},
        {view: "target", target: {...target, name: "  "}},
        {view: "target", target: {...target, role: "generic"}},
        {view: "target", target: {...target, ref: id}},
        {view: "target", target, revision: id},
        {view: "target", target, since: id},
        {view: "target", target, cursor: id},
        {view: "target"},
        {view: "interactive", target},
        {view: "compact", target}];
    }
    case "act_target": {
      const target = {role: "button", name: "Save"};
      return [
        {target, kind: "click"},
        {target: {...target, frame: []}, kind: "click"},
        {target: {...target, frame: [0, 1023]}, kind: "click"},
        {target: {...target, frame: [1024]}, kind: "click"},
        {target: {...target, frame: [-1]}, kind: "click"},
        {target: {...target, frame: [0.5]}, kind: "click"},
        {target: {...target, frame: Array.from({length: 9}, () => 0)}, kind: "click"},
        {target: {...target, within: {role: "dialog", name: "Settings"}}, kind: "click"},
        {target: {...target, within: {role: "generic", name: "Settings"}}, kind: "click"},
        {target: {...target, within: {role: "dialog"}}, kind: "click"},
        {target: {...target, within: {role: "dialog", name: " "}}, kind: "click"},
        {target: {...target, within: {role: "dialog", name: "Settings", frame: []}}, kind: "click"},
        {target: {...target, name: "  "}, kind: "click"},
        {target: {...target, name: "\n"}, kind: "click"},
        {target: {...target, role: "generic"}, kind: "click"},
        {target, kind: "drag"},
        {target, kind: "slide", value: 0},
        {target, kind: "upload", file_ids: [id]},
        {target, kind: "click", revision: id},
        {target, kind: "click", ref: id},
        {target, kind: "press", key: "a", modifiers: ["Control"]},
        {target, kind: "press", key: "a"},
        {target, kind: "fill", text: "\n"},
        {target, kind: "type", text: ""}
      ];
    }
    case "act_ref": {
      const ref = {revision: id, ref: id};
      return [
        {...ref, kind: "press", key: "a", modifiers: ["Control"]},
        {...ref, kind: "press", key: "c", modifiers: ["Control"]},
        {...ref, kind: "press", key: "Enter", modifiers: ["Shift", "Shift"]},
        {...ref, kind: "upload", file_ids: [id], drop: true},
        {...ref, kind: "upload", file_ids: ["a".repeat(36)]},
        {...ref, kind: "fill", text: "\n"}
      ];
    }
    case "ready": return [{...minimal(schema), wait_ms: 0, quiet_ms: 0},
      {...minimal(schema), wait_ms: 0, witnesses: [{role: "tab", name: "Tab", selected: true}]}];
    case "capture": return [
      {kind: "element", control: "search"},
      {kind: "element", resolution: "fhd", revision: id, ref: id},
      {kind: "region", rect: {x: 2147483648, y: 0, width: 1, height: 1}}
    ];
    case "file_put": return [{...minimal(schema), mime_type: "invalid"},
      {...minimal(schema), name: "\n"}, {...minimal(schema), data_base64: "!"}];
    default: return [];
  }
}

function resultExpectationExamples(operation, schema) {
  if (!["navigate", "act_ref", "act_point", "act_target"].includes(operation)) return [];
  // In a batch a step may leave these out, so the shortest step has none. What is asked here is about a whole one.
  const named = ["revision", "ref"].filter(name => ["act_ref", "act_point"].includes(operation) && schema.properties[name]);
  const input = {...Object.fromEntries(named.map(name => [name, minimal(schema.properties[name], name)])), ...seeds(operation, schema)[0]};
  const heading = {role: "heading", name: "Result shown"};
  return [
    {witnesses: [heading]},
    {witnesses: [heading], path: "/result"},
    {witnesses: [{role: "tab", name: "Report", selected: true}], target: {surface: "page", url: origin + "/"}},
    {witnesses: Array(4).fill(heading)},
    {witnesses: Array(5).fill(heading)},
    ...[99, 100, 3000, 3001, 100.5, "100", null].map(wait_ms => ({witnesses: [heading], wait_ms})),
    {witnesses: [heading], wait_ms: 100, extra: true},
    {witnesses: [heading], extra: true},
    {witnesses: [heading], path: "/result", target: {surface: "page"}},
    {witnesses: [{...heading, selected: true}]}
  ].map(expect => ({...input, expect}));
}

test("C35 schema and runtime validate the optional result wait in direct calls and batch steps", async () => {
  const ui = createBrowserNavigation({url: () => origin + "/"}, origin,
    async () => ({authenticated: false}), {effectGate: createEffectGate()});
  const ajv = new AjvJsonSchemaValidator();
  const batch = browserTools.find(tool => tool.operation === "batch").inputSchema;
  const branches = batch.properties.steps.items.oneOf;
  const cases = browserTools.filter(tool => ["navigate", "act_ref", "act_point"].includes(tool.operation))
    .map(({operation, inputSchema}) => ({operation, inputSchema, args: inputSchema}));
  for (const {properties: {op, args}} of branches) {
    if (args.properties.expect) cases.push({operation: op.enum[0], inputSchema: batch, args});
  }
  for (const {operation, inputSchema, args} of cases) {
    const validate = ajv.getValidator(inputSchema);
    for (const input of resultExpectationExamples(operation, args)) {
      if (!Object.hasOwn(input.expect, "wait_ms")) continue;
      const {wait_ms} = input.expect;
      const valid = Number.isInteger(wait_ms) && wait_ms >= 100 && wait_ms <= 3000 && !Object.hasOwn(input.expect, "extra");
      const wrapped = inputSchema === batch ? {steps: [{op: operation, args: input}]} : input;
      const label = operation + " " + JSON.stringify(wrapped);
      assert.equal((await ui[inputSchema === batch ? "batch" : operation](wrapped)).status,
        valid ? "AUTH_REQUIRED" : "INVALID_INPUT", label);
      assert.equal(validate(wrapped).valid, valid, label);
    }
  }
});

function examples(operation, schema) {
  if (operation !== "batch") {
    return [
      ...seeds(operation, schema).flatMap((seed, index) => {
        const discriminator = discriminatorFor(operation, schema);
        const fields = discriminator && index > 0
          ? new Set([...Object.keys(seed), ...(operation === "observe" ? {
            interactive: ["since", "cursor"], content: ["offset", "links"], rows: ["table", "row_cursor", "limit", "links"],
            target: ["target"]
          }[seed.view] ?? [] : []), ...(["act_ref", "act_target"].includes(operation) && seed.kind === "press" ? ["modifiers"] : [])])
          : null;
        return [seed, ...mutations(schema, seed, undefined, fields, discriminator)];
      }),
      ...targeted(operation, schema),
      ...resultExpectationExamples(operation, schema)
    ];
  }
  const branches = schema.properties.steps.items.oneOf;
  const first = {op: "navigate", args: {surface: "page", path: "/"}};
  return [{steps: [first, {...first, args: {}}]}, {steps: [null]}, ...mutations(schema, {steps: [first]}),
    ...branches.flatMap(({properties: {op, args, expect}}) => {
      const wrap = step => ({steps: [{op: op.enum[0], ...step}]});
      const input = seeds(op.enum[0], args)[0];
      const target = minimal(expect);
      return [
        ...examples(op.enum[0], args).map(args => wrap({args})),
        wrap({args: input, expect: target}),
        ...Array.from(mutations(expect, target), expect => wrap({args: input, expect})),
        wrap({}), {steps: [{args: input}]}, wrap({args: input, extra: true})
      ];
    })
  ];
}

// Encode repeated characters losslessly to keep exact input witnesses readable.
function witness(input) {
  if (typeof input === "string" && input.length > 100) {
    const last = input.at(-1);
    let start = input.length - 1;
    while (start > 0 && input[start - 1] === last) start--;
    if (input.length - start >= 80)
      return {$prefix: input.slice(0, start), $repeat: last, $count: input.length - start};
  }
  if (Array.isArray(input)) return input.map(witness);
  if (object(input)) return Object.fromEntries(Object.keys(input).sort().map(key => [key, witness(input[key])]));
  return input;
}

// Each SHA-256 entry freezes one exact [Ajv verdict, UI status, input] tuple.
// D5_MEASUREMENT prints the input witnesses and verdicts for review.
// Each SHA-256 entry freezes one exact [Ajv verdict, UI status, input] tuple.
// D5_MEASUREMENT prints the input witnesses and verdicts for review.
const known = Object.freeze({});

// This destination depends on the fixture's approved origin. It remains subject to the
// runtime policy and is outside the schema corpus.
const navigationPolicyProbes = [
  {target: {surface: "page", url: "https://foreign.invalid/"}}
];
function isNavigationPolicyProbe(operation, input) {
  const addresses = (op, args) => op === "navigate" ? [args] : op === "ready" ? [args?.target] : [];
  const targets = operation === "batch" && Array.isArray(input?.steps)
    ? input.steps.flatMap(step => [...addresses(step?.op, step?.args), step?.expect])
    : addresses(operation, input);
  return targets.some(target => navigationPolicyProbes.some(probe =>
    JSON.stringify(witness(target)) === JSON.stringify(witness(probe.target))));
}

// A step of a batch may leave out the revision that a step before it named, and on a desktop the ref. A schema cannot say that somebody
// has to name it first: the validator does, and refuses the batch before it looks at the page.
function isNamedByNobody(operation, input) {
  if (operation !== "batch" || !Array.isArray(input?.steps)) return false;
  let named = false;
  return input.steps.some(({op, args}) => {
    if (!["act_ref", "act_point"].includes(op)) return false;
    named ||= Object.hasOwn(args, "revision");
    return !named || op === "act_ref" && !Object.hasOwn(args, "ref");
  });
}

// One tool serves pages and desktops, and its schema has the words of both. What only a desktop can be asked is valid by the schema,
// and a page refuses it: before it looks at the page, as every refused input here.
function isDesktopInput(operation, input) {
  return ["preview", "changes"].includes(input?.then_observe?.view) ||
    operation === "preview" && object(input) && ["rect", "since", "wait_ms", "quiet_ms"].some(name => Object.hasOwn(input, name));
}

test("browser input schema and navigation validator match the measured differential", async t => {
  const directory = await mkdtemp(join(tmpdir(), "isoc-contract-"));
  const artifacts = createSessionArtifacts({origin, verify: async () => ({authenticated: true}), spool: {directory}});
  t.after(async () => {
    artifacts.close();
    await rm(directory, {recursive: true, force: true});
  });
  const ajv = new AjvJsonSchemaValidator();
  const mismatches = {};
  const counts = {};
  // One Browser schema serves every site: the same tools and validators apply to any registered or public web service.
  const profile = "browser";
  {
    // Stop at the authorization boundary, after synchronous input checks and
    // before rendering, navigation, wait timers, or semantic reference lookup.
    let pageTouches = 0;
    const ui = createBrowserNavigation({url() { pageTouches++; return origin + "/"; }}, origin,
      async () => ({authenticated: false}), {effectGate: createEffectGate(), artifacts, transfer: {}});
    for (const {name, operation, inputSchema} of browserTools) {
      const key = profile + "/" + name;
      const validate = ajv.getValidator(inputSchema);
      const cases = [...new Map(examples(operation, inputSchema).map(input =>
        [JSON.stringify(witness(input)), input])).values()];
      counts[key] = {valid: 0, invalid: 0};
      for (const input of cases) {
        // MCP dispatch maps an empty argument object to snapshot(). Raw null
        // is a direct-UI default, so it is outside this wire-level corpus.
        if (operation === "snapshot" && input === null) continue;
        if (isNavigationPolicyProbe(operation, input)) continue;
        const schemaValid = validate(input).valid;
        counts[key][schemaValid ? "valid" : "invalid"]++;
        const result = operation === "snapshot" && object(input) && !Object.keys(input).length
          ? await ui.snapshot() : await ui[operation](input);
        const refused = result.status === "INVALID_INPUT" ||
          (!schemaValid && ["INVALID_OFFSET", "FILE_TOO_LARGE", "FILE_HASH_MISMATCH"].includes(result.status));
        if (!["file_put", "artifact_list", "artifact_retain"].includes(operation))
          assert.ok(["INVALID_INPUT", "AUTH_REQUIRED"].includes(result.status), key + ": " + result.status);
        if (schemaValid && (isDesktopInput(operation, input) || isNamedByNobody(operation, input))) {
          assert.equal(result.status, "INVALID_INPUT", key + ": " + JSON.stringify(input));
          continue;
        }
        if (schemaValid === refused)
          (mismatches[key] ??= []).push([schemaValid, result.status, witness(input)]);
        artifacts.clear();
      }
      assert.ok(counts[key].valid && counts[key].invalid, key);
      assert.equal(pageTouches, 0, key);
    }
  }
  if (process.env.D5_MEASUREMENT) t.diagnostic(JSON.stringify({counts, mismatches}));
  const measured = Object.fromEntries(Object.entries(mismatches).map(([key, cases]) =>
    [key, cases.map(row => hash(JSON.stringify(row))).sort()]));
  assert.deepEqual(measured, known, "Set D5_MEASUREMENT=1 to print changed witnesses");
});

const baseNames = [
  "auth_status", "authenticate", "browser_snapshot", "browser_observe", "browser_inspect_ref",
  "browser_act_ref", "browser_act_point", "browser_navigate", "browser_ready", "browser_dialog", "browser_preview",
  "browser_scroll", "browser_capture", "browser_batch", "artifact_list", "artifact_retain", "file_put"
];
const siteNames = ["site_list", "site_add", "site_update", "site_remove", "site_login", "site_close", "site_request_control"];
const artifactNames = ["logout", "artifact_fetch", "artifact_view"];
function stubBinding(tools) {
  return {
    browserControlAvailable: () => true,
    ui: Object.fromEntries(tools.map(({operation}) => [operation, () => ({status: "OK"})])),
    readArtifact: () => ({status: "ARTIFACT_UNAVAILABLE"}), dispose() {}
  };
}

async function connect(t, options, adapter) {
  const events = [];
  const {server} = createBrowserMcpServer(null, {...options, onToolsListed: event => events.push(event)}, adapter);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({name: "d5-measurement", version: "1"});
  const stop = async () => { await client.close(); await server.close(); };
  t.after(stop);
  await server.connect(st);
  await client.connect(ct);
  return {client, stop, events};
}

const callBody = async (client, name, args = {}) =>
  JSON.parse((await client.callTool({name, arguments: args})).content[0].text);

test("tools/list advertises the measured contracts across six workspace states", async t => {
  const generic = {site_id: id, alias: "generic", kind: "generic", origin};
  const dp = {site_id: "00000000-0000-4000-8000-000000000002", alias: "registered",
    kind: "dp", generic: false, origin: "https://registered.invalid"};
  const records = [];
  const workspace = createBrowserWorkspace({
    owner: "owner", member: "member", resource: "https://service.invalid/mcp",
    registry: {
      list: () => records,
      select: (_member, selector) => ({site: records.find(record => record.site_id === selector)}),
      changing: () => false,
      add: (_member, entries) => {
        assert.deepEqual(entries, [{kind: dp.kind, origin: dp.origin, alias: dp.alias}]);
        records.push(dp);
        return {status: "OK", sites: [dp]};
      }
    },
    preparePublic: async () => stubBinding(browserTools)
  });
  t.after(() => workspace.close());
  const states = {};
  async function measure(label, connection) {
    assert.deepEqual(connection.client.getServerCapabilities().tools, {});
    const {tools} = await connection.client.listTools();
    const event = connection.events.at(-1);
    assert.equal(event.digest, hash(JSON.stringify(tools)).slice(0, 16));
    assert.deepEqual(event.tools, tools.map(({name, description, inputSchema}) =>
      ({name, digest: hash(JSON.stringify([description, inputSchema])).slice(0, 10)})));
    states[label] = {tools, digest: event.digest, toolDigests: event.tools};
  }

  const options = {workspace, browserControlAvailable: () => false};
  const initial = await connect(t, options);
  assert.equal(workspace.publicContext.status().state, "idle");
  await measure("1. New connection", initial);
  assert.equal((await callBody(initial.client, "logout")).status, "AUTH_REQUIRED");
  for (const name of ["artifact_fetch", "artifact_view"])
    assert.equal((await callBody(initial.client, name, {id})).status, "ARTIFACT_UNAVAILABLE");
  assert.equal((await callBody(initial.client, "browser_navigate", {url: "https://public.invalid/"})).status, "OK");
  assert.equal(workspace.publicContext.status().state, "ready");
  await measure("2. Public navigate", initial);

  records.push(generic);
  assert.equal((await callBody(initial.client, "site_list")).sites.find(site => site.site_id === id).auth_state, "none");
  await measure("3. Generic signed out", initial);
  const pending = await workspace.registered.activate(id);
  const opening = workspace.beginSite({connection: "owner", member: "member", profile: generic,
    request: new URL(pending.login_url).searchParams.get("request"), prepare: () => stubBinding(browserTools)});
  assert.equal(await opening.verify(), true);
  assert.equal(workspace.registered.status(id).auth_state, "ready");
  await measure("4. Generic signed in", initial);

  const added = await callBody(initial.client, "site_add", {kind: dp.kind, origin: dp.origin, alias: dp.alias});
  assert.equal(added.status, "OK");
  assert.equal(added.site_id, dp.site_id);
  assert.equal(added.kind, "dp");
  // A single site_add prepares the sign-in, so the person only opens the returned link.
  assert.equal(added.auth_state, "login_required");
  assert.equal(new URL(added.login_url).pathname, "/native-login/site-add");
  const midSession = (await initial.client.listTools()).tools;
  assert.deepEqual(midSession, states["4. Generic signed in"].tools);

  const dpPending = await workspace.registered.activate(dp.site_id);
  const dpOpening = workspace.beginSite({connection: "owner", member: "member", profile: dp,
    request: new URL(dpPending.login_url).searchParams.get("request"), prepare: () => stubBinding(browserTools)});
  assert.equal(await dpOpening.verify(), true);
  assert.equal(workspace.registered.status(dp.site_id).auth_state, "ready");
  const afterDpSignIn = (await initial.client.listTools()).tools;
  assert.deepEqual(afterDpSignIn, midSession);
  assert.equal(await workspace.registered.close(dp.site_id), true);

  // A registered primary site is served by the same Browser schema as any other site.
  const primary = stubBinding(browserTools);
  const primarySite = workspace.addPrimary(dp, Promise.resolve(primary), null, "ai");
  const primaryOptions = {workspace, primarySite, browserControlAvailable: () => true, browserUi: primary.ui,
    readArtifact: primary.readArtifact, initiallyAuthenticated: true, logoutCurrent() {}};
  await initial.stop();
  const beforeReconnect = await connect(t, primaryOptions);
  assert.equal(workspace.registered.status(dp.site_id).auth_state, "ready");
  assert.equal(workspace.publicContext.status().state, "ready");
  await measure("5. Registered primary plus public", beforeReconnect);

  await beforeReconnect.stop();
  const replacement = await connect(t, primaryOptions);
  await measure("6. Same-owner in-memory reconnect", replacement);
  if (process.env.D5_MEASUREMENT) t.diagnostic(JSON.stringify({states,
    midSession: {afterSiteAdd: midSession.length, afterSignIn: afterDpSignIn.length}}));
  assert.deepEqual(Object.values(states).map((state, index) => index < 4 ? state.tools.map(tool => tool.name) : state.tools.map(tool => tool.name).sort()), [
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames]
  ].map((names, index) => index < 4 ? names : [...names].sort()).slice(0, 4).concat([[...baseNames, ...artifactNames, ...siteNames].sort(), [...baseNames, ...artifactNames, ...siteNames].sort()]));
  // Since 2026-12-29 `ready` may name a frame, an action may bring the look after it (`then_observe`), and a batch takes twelve steps.
  // Since 2026-12-30 a text of up to 10,000 characters is taken everywhere, and the batch names each step it takes.
  // Since 2026-12-31 the batch scrolls sideways, to an edge and inside a named part, and takes a long picture in several answers.
  const resultExpectationDigests = {
    browser_act_ref: "78e9a19003",
    browser_act_point: "90a23d369f",
    browser_navigate: "0c05803dbc",
    browser_batch: "e48c01d2fc"
  };
  for (const {toolDigests} of Object.values(states)) {
    assert.deepEqual(Object.fromEntries(toolDigests
      .filter(({name}) => Object.hasOwn(resultExpectationDigests, name))
      .map(({name, digest}) => [name, digest])), resultExpectationDigests);
  }
  const stable = Object.values(states);
  for (const state of stable.slice(1, 4)) assert.deepEqual(state, stable[0]);
  assert.deepEqual(stable[5], stable[4]);
});

test("artifact_fetch and browser_preview expose the measured response shapes", async t => {
  const pixels = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const screenshots = [];
  const page = {
    url: () => origin + "/",
    locator: () => ({count: async () => 0}),
    viewportSize: () => ({width: 320, height: 200}),
    screenshot: async options => {
      screenshots.push(Object.hasOwn(options, "mask"));
      return Buffer.from(pixels);
    }
  };
  const ui = createBrowserNavigation(page, origin, async () => ({authenticated: true}), {
    effectGate: createEffectGate(), captureAllowed: () => true, artifacts: {}
  });
  let size = 16;
  const {client} = await connect(t, {browserUi: ui, browserControlAvailable: () => true,
    readArtifact: async () => {
      const bytes = Buffer.alloc(size, 42);
      return {status: "OK", data: {bytes, metadata: {id, bytes: size, mime_type: "image/png", sha256: hash(bytes)}}};
    }
  });
  const fetch = arguments_ => client.callTool({name: "artifact_fetch", arguments: {id, ...arguments_}});
  const small = await fetch();
  assert.equal(small.isError, false);
  const explicit = await fetch({limit: 1024});
  size = 512 * 1024 + 1;
  const large = await fetch();
  for (const [result, complete, nextOffset] of [[small, true, null], [explicit, true, null], [large, false, 512 * 1024]]) {
    assert.equal(result.isError, false);
    assert.deepEqual(result.content.map(item => item.type), ["resource", "text"]);
    assert.deepEqual(result.structuredContent, JSON.parse(result.content[1].text));
    assert.equal(result.structuredContent.is_final_chunk, complete);
    assert.equal(result.structuredContent.next_offset, nextOffset);
    assert.equal(result.structuredContent.chunk_sha256, hash(Buffer.from(result.content[0].resource.blob, "base64")));
  }
  const preview = await client.callTool({name: "browser_preview", arguments: {}});
  assert.equal(preview.isError, false);
  assert.deepEqual(preview.content.map(item => item.type), ["image", "text"]);
  assert.deepEqual(screenshots, [false]);
  assert.deepEqual(Object.keys(JSON.parse(preview.content[1].text).data).sort(), ["height", "surface", "width"]);
});

test("a concurrent artifact_fetch that finds the store reading says it is busy, not that the artifact is unavailable", async t => {
  const pixels = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const page = {
    url: () => origin + "/", locator: () => ({count: async () => 0}), viewportSize: () => ({width: 320, height: 200}),
    screenshot: async () => Buffer.from(pixels)
  };
  const ui = createBrowserNavigation(page, origin, async () => ({authenticated: true}), {
    effectGate: createEffectGate(), captureAllowed: () => true, artifacts: {}
  });
  // The artifact store answers one read at a time per binding; a read that arrives meanwhile gets BROWSER_BUSY.
  let reading = false, release;
  const gate = new Promise(resolve => { release = resolve; });
  const {client} = await connect(t, {browserUi: ui, browserControlAvailable: () => true,
    readArtifact: async () => {
      if (reading) return {status: "BROWSER_BUSY"};
      reading = true;
      try {
        await gate;
        const bytes = Buffer.alloc(16, 42);
        return {status: "OK", data: {bytes, metadata: {id, bytes: 16, mime_type: "image/png", sha256: hash(bytes)}}};
      } finally { reading = false; }
    }
  });
  const first = client.callTool({name: "artifact_fetch", arguments: {id}});
  try {
    await new Promise(resolve => setTimeout(resolve, 30));
    const second = await callBody(client, "artifact_fetch", {id});
    // Busy is retryable and says so; unavailable would tell the caller the artifact is gone.
    assert.equal(second.status, "BROWSER_BUSY");
  } finally { release(); }
  assert.equal((await first).isError, false);
  const again = await client.callTool({name: "artifact_fetch", arguments: {id}});
  assert.equal(again.isError, false);
});

test("C33 fill accepts line feeds and tabs through both schema and runtime", async () => {
  const ui = createBrowserNavigation({url: () => origin}, origin,
    async () => ({authenticated: false}), {effectGate: createEffectGate()});
  const ajv = new AjvJsonSchemaValidator();
  const ref = {revision: id, ref: id};
  const target = {role: "textbox", name: "Message"};
  for (const {name, operation, inputSchema} of browserTools.filter(tool =>
    ["act_ref", "batch"].includes(tool.operation))) {
    const validate = ajv.getValidator(inputSchema);
    for (const [text, allowed] of [["first\nsecond\tend", true], ["\n", true],
      ["a".repeat(9998) + "\n\t", true], ["a".repeat(9999) + "\n\t", false],
      ["line\r\n", false], ["\u0000\n", false], ["\u0085", false]]) {
      const args = {kind: "fill", text};
      const cases = operation === "act_ref" ? [{...ref, ...args}] :
        ["act_ref", "act_target"].map(op => ({steps: [{op, args: op === "act_ref" ?
          {...ref, ...args} : {target, ...args}}]}));
      for (const input of cases) {
        assert.equal(validate(input).valid, allowed, JSON.stringify([name, input]));
        assert.equal((await ui[operation](input)).status, allowed ? "AUTH_REQUIRED" : "INVALID_INPUT");
      }
    }
  }
});
