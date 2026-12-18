import {createRequire} from "node:module";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
import {writeFileSync} from "node:fs";
import http from "node:http";
import {createEnrollmentProvider} from "../../mcp/enrollment_provider.mjs";
import {createTokenRateGuard} from "../../mcp/token_rate_guard.mjs";
import {socketPair} from "./gen_vectors.mjs";

export async function oauthFlow() {
  const requireMcp = createRequire(new URL("../../mcp/package.json", import.meta.url));
  const express = requireMcp("express");
  const {mcpAuthRouter} = await import(pathToFileURL(requireMcp.resolve("@modelcontextprotocol/sdk/server/auth/router.js").replace("/dist/cjs/", "/dist/esm/")));
  const resource = "https://fixture.invalid/mcp";
  const issuer = new URL(resource).origin;
  const callback = "https://client.invalid/callback";
  const verifier = "k".repeat(43);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  let clock = 1700000000000;
  let approved = true;
  const provider = createEnrollmentProvider({resource, allowedRedirects:[callback], clientMetadata:false,
    clock:() => clock, approve: async () => approved, validateGrant: async () => true, maxGrants:4});
  const app = express();
  app.disable("x-powered-by");
  app.use("/authorize", (req, res, next) => {
    // Match the gateway's RFC 9207 wrapper on the pinned SDK redirects.
    const redirect = res.redirect.bind(res);
    res.redirect = (status, location) => {
      const target = new URL(location);
      target.searchParams.set("iss", issuer);
      redirect(status, target.href);
    };
    next();
  });
  app.use("/token", createTokenRateGuard({connectionOf:provider.connectionOfRefresh, clock:() => clock}));
  app.use(mcpAuthRouter({provider:provider.provider, issuerUrl:new URL(issuer + "/"),
    resourceServerUrl:new URL(resource), tokenOptions:{rateLimit:false}, scopesSupported:["mcp:tools"]}));
  const listener = http.createServer(app);
  const agent = new http.Agent();
  agent.createConnection = () => {
    const {client, server} = socketPair();
    server.remoteAddress = "127.0.0.1";
    listener.emit("connection", server);
    return client;
  };

  function exchange(method, path, fields, json = false) {
    const params = fields === null ? null : json ? JSON.stringify(fields) : new URLSearchParams(fields).toString();
    return new Promise((resolve, reject) => {
      const after = method === "GET" && params !== null ? "?" + params : "";
      const body = method === "GET" ? null : params;
      const req = http.request("http://127.0.0.1:1" + path + after, {method, agent, headers:{
        ...(body === null ? {} : {"content-type":json ? "application/json" : "application/x-www-form-urlencoded", "content-length":Buffer.byteLength(body)}),
      }}, res => {
        const chunks = [];
        res.on("data", chunk => chunks.push(chunk));
        res.on("end", () => {
          const bytes = Buffer.concat(chunks);
          const value = res.headers["content-type"]?.startsWith("application/json") ? JSON.parse(bytes) : null;
          resolve({status:res.statusCode, headers:res.headers, value});
        });
        res.on("error", reject);
      });
      req.on("error", reject);
      req.end(body);
    });
  }

  const variables = {callback, resource, verifier, challenge};
  const vectors = [];
  const resolveFields = fields => fields === null ? null : Object.fromEntries(Object.entries(fields).map(([key, value]) => [
    key, typeof value === "string" && value.startsWith("$") ? variables[value.slice(1)] : value,
  ]));
  async function step(method, path, fields, {save = {}, json = false, approval, advance} = {}) {
    if (approval !== undefined) approved = approval;
    if (advance !== undefined) clock += advance;
    const response = await exchange(method, path, resolveFields(fields), json);
    const location = response.headers.location ? new URL(response.headers.location) : null;
    for (const [key, label] of Object.entries(save)) {
      variables[label] = location ? location.searchParams.get(key) : response.value[key];
      if (!variables[label]) throw new Error(`No ${key} for step ${vectors.length}`);
    }
    const stable = {
      status: response.status, error: response.value?.error ?? location?.searchParams.get("error") ?? null,
      cacheControl: response.headers["cache-control"] ?? null,
      retryAfter: response.headers["retry-after"] ?? null,
      rateLimit: path === "/token" ? response.headers["ratelimit-limit"] ?? null : null,
      location: location && {
        origin: location.origin, path: location.pathname, iss: location.searchParams.get("iss"),
        state: location.searchParams.get("state"), code: location.searchParams.has("code"),
      },
      tokenScope: response.value?.scope ?? null,
      grantTypes: response.value?.grant_types ?? null,
    };
    vectors.push({method, path, fields, save, json, approval, advance, stable});
  }

  const auth = {client_id:"$client", redirect_uri:"$callback", response_type:"code",
    code_challenge:"$challenge", code_challenge_method:"S256", resource:"$resource", state:"fixture-state"};
  const authCode = {grant_type:"authorization_code",client_id:"$client",code:"$code",code_verifier:"$verifier",redirect_uri:"$callback",resource:"$resource"};
  const refresh = {grant_type:"refresh_token",client_id:"$client",refresh_token:"$refresh",resource:"$resource"};
  try {
    await step("POST", "/register", {redirect_uris:[callback],token_endpoint_auth_method:"none"}, {json:true,save:{client_id:"client"}});
    await step("POST", "/register", {redirect_uris:[callback],token_endpoint_auth_method:"none"}, {json:true,save:{client_id:"other"}});
    await step("POST", "/register", {redirect_uris:["https://foreign.invalid/"],token_endpoint_auth_method:"none"}, {json:true});
    await step("GET", "/authorize", {...auth,redirect_uri:"https://foreign.invalid/"});
    await step("GET", "/authorize", auth, {approval:false});
    await step("GET", "/authorize", auth, {approval:true,save:{code:"code"}});
    await step("POST", "/token", {...authCode,client_id:"$other"});
    await step("POST", "/token", {...authCode,code_verifier:"X".repeat(43)});
    await step("POST", "/token", {...authCode,resource:"https://foreign.invalid/mcp"});
    await step("POST", "/token", authCode, {save:{access_token:"access",refresh_token:"refresh"}});
    await step("POST", "/token", authCode);
    await step("POST", "/token", {...refresh,client_id:"$other"});
    await step("POST", "/token", refresh, {save:{refresh_token:"next"}});
    await step("POST", "/token", refresh, {save:{refresh_token:"retry"}});
    if (variables.next !== variables.retry) throw new Error("Retry changed the successor");
    await step("POST", "/revoke", {client_id:"$other",token:"$next"});
    await step("POST", "/token", {...refresh,refresh_token:"$next"}, {save:{refresh_token:"latest"}});
    await step("POST", "/token", refresh);
    await step("POST", "/token", {...refresh,refresh_token:"$latest"});
    await step("GET", "/authorize", auth, {save:{code:"code"}});
    await step("POST", "/token", authCode, {save:{refresh_token:"refresh"}});
    await step("POST", "/revoke", {client_id:"$client",token:"$refresh"});
    await step("POST", "/token", refresh);
    await step("GET", "/authorize", auth, {save:{code:"code"}});
    await step("POST", "/token", authCode, {advance:121000});
  } finally {
    agent.destroy();
    await provider.close();
  }
  const fixture = JSON.stringify({callback, resource, verifier, challenge, vectors}, null, 2) + "\n";
  return fixture;
}

if (import.meta.main) {
  const data = await oauthFlow();
  if (process.argv.includes("--write")) {
    writeFileSync(new URL("./oauth_flow.json", import.meta.url), data);
  } else {
    process.stdout.write(data);
  }
}
