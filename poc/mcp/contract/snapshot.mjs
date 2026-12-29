import {createHash} from "node:crypto";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {createBrowserMcpServer} from "../browser_mcp_server.mjs";
import {browserTools} from "../browser_tools.mjs";
import {createBrowserWorkspace} from "../browser_workspace.mjs";
import {createDesktopTools} from "../desktop_tools.mjs";
import {OK_LIKE, STATUS_CONTRACTS} from "../error_contract.mjs";
import {nativeHelperTools} from "../native_helper_tools.mjs";
import {createReadMcpServer} from "../native_read_batch.mjs";
import {oauthGrantStateFormat} from "../oauth_grant_store.mjs";
import {publicNativeOperations} from "../public_native_operations.mjs";
import {siteRegistryFileSuffix} from "../site_registry.mjs";
import {sessionStateFormat} from "../../browser/session_state.mjs";
import {ownerMarker} from "../../browser/browser_runtime_cleanup.mjs";

export const snapshotPath = new URL("tool_catalog.snapshot.json", import.meta.url);
const sha256 = input => createHash("sha256").update(input).digest("hex");
function canonicalJSON(value) {
  if (Array.isArray(value)) return "[" + value.map(canonicalJSON).join(",") + "]";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  return "{" + Object.keys(value).sort()
    .map(key => JSON.stringify(key) + ":" + canonicalJSON(value[key])).join(",") + "}";
}

async function listTools({server, gateway}) {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({name: "contract-snapshot", version: "1"});
  try {
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const tools = [];
    let cursor;
    do {
      const page = await client.listTools(cursor === undefined ? {} : {cursor});
      tools.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor !== undefined);
    return {tools, server: client.getServerVersion(), capabilities: client.getServerCapabilities(), instructions: client.getInstructions()};
  } finally {
    gateway.close();
    await Promise.all([client.close(), server.close()]);
  }
}

const origin = "https://service.invalid";
const site = {site_id: "00000000-0000-4000-8000-000000000001", alias: "fixture", kind: "generic", origin};
const proof = {status() {}, compareVisibleIdentifier() {}};
const browserUi = Object.fromEntries(browserTools.map(({operation}) => [operation, () => ({status: "OK"})]));
const generic = {browserUi, browserControlAvailable: () => true, readArtifact() {}, logoutBrowser() {}};
const executeNativeOperation = () => ({status: "OK"});
const helperUi = Object.fromEntries(nativeHelperTools.map(({operation}) => [operation, () => ({status: "OK"})]));

async function workspaceTools({registered = false, publicContext = false, primary = true, desktop = false, native = false} = {}) {
  const registry = registered ? {list: () => [site]} : null;
  const workspace = createBrowserWorkspace({owner: "owner", member: "member", resource: origin + "/mcp",
    registry, ...(publicContext ? {preparePublic: async () => ({ui: browserUi})} : {})});
  try {
    const primarySite = primary ? workspace.addPrimary(site, Promise.resolve({ui: browserUi}), null, "ai") : null;
    const options = {
      ...(native ? {logoutCurrent() {}, readArtifact() {}, executeNativeOperation, browserUi: helperUi}
        : primary ? generic : {browserControlAvailable: () => false}),
      workspace, primarySite,
      ...(desktop ? {desktop: createDesktopTools({})("member")} : {})
    };
    return await listTools(native ? await createReadMcpServer(proof, options) : createBrowserMcpServer(null, options));
  } finally {
    await workspace.close();
  }
}

export async function listToolProfiles() {
  return {
    generic: await listTools(createBrowserMcpServer(null, generic)),
    workspace: await workspaceTools(),
    registered_workspace: await workspaceTools({registered: true}),
    public_context: await workspaceTools({registered: true, publicContext: true, primary: false}),
    registered_workspace_with_public_context: await workspaceTools({registered: true, publicContext: true}),
    desktop: await workspaceTools({registered: true, publicContext: true, desktop: true}),
    native: await listTools(await createReadMcpServer(proof)),
    native_lifecycle: await listTools(await createReadMcpServer(proof, {logoutCurrent() {}})),
    native_promoted: await listTools(await createReadMcpServer(proof, {logoutCurrent() {}, executeNativeOperation,
      browserUi: helperUi})),
    registered_native_workspace: await workspaceTools({registered: true, native: true}),
    registered_native_workspace_with_public_context: await workspaceTools({registered: true, native: true, publicContext: true}),
    browser_native_helpers: await listTools(await createReadMcpServer(proof, {...generic, executeNativeOperation,
      browserUi: {...browserUi, ...helperUi}}))
  };
}

import {workOperation} from "../dp_mcp_tools.mjs";
export async function buildSnapshot() {
  const profiles = await listToolProfiles();
  const tools = new Map();
  for (const [profile, listed] of Object.entries(profiles)) {
    for (const {name, description, inputSchema, outputSchema, annotations} of listed.tools) {
      const schema = {name, inputSchema, ...(outputSchema === undefined ? {} : {outputSchema}),
        ...(annotations === undefined ? {} : {annotations})};
      if (!tools.has(name)) tools.set(name, {});
      const variants = tools.get(name);
      if (Object.hasOwn(variants, profile)) throw Error("Duplicate tool in profile: " + name);
      variants[profile] = {sha256: sha256(canonicalJSON(schema)),
        description_sha256: sha256(description ?? "")};
    }
  }
  return {
    tools: Object.fromEntries([...tools.keys()].sort().map(name => [name, tools.get(name)])),
    status: {contracts: Object.keys(STATUS_CONTRACTS).sort(), ok_like: [...OK_LIKE].sort(),
      contracts_sha256: sha256(canonicalJSON(STATUS_CONTRACTS))},
    state_files: {
      [oauthGrantStateFormat.dataFile]: {version: oauthGrantStateFormat.version},
      [oauthGrantStateFormat.keyFile]: {},
      [sessionStateFormat.keyFile]: {},
      ["<member-hash>/<site-id>" + sessionStateFormat.dataSuffix]: {version: sessionStateFormat.version},
      ["<member-hash>" + siteRegistryFileSuffix]: {},
      [ownerMarker]: {}
    },
    work_operation: workOperation,
    native_catalog_sha256: sha256(JSON.stringify(publicNativeOperations))
  };
}
