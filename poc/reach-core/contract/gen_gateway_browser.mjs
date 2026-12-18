import {IncomingMessage, ServerResponse} from "node:http";
import {PassThrough} from "node:stream";
import {mkdtempSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createRequire} from "node:module";
import {pathToFileURL} from "node:url";
import {createMemberChannel, hashInvitation} from "../../mcp/member_channel.mjs";
import {createBrowserConsent} from "../../mcp/browser_consent.mjs";
import {createConfirmationStore} from "../../mcp/confirmation_store.mjs";
import {createClientMetadataResolver, parseClientMetadataId} from "../../mcp/client_metadata.mjs";

const require = createRequire(new URL("../../mcp/package.json", import.meta.url));
const express = require("express");
const origin = "https://gateway.example.test", prefix = "/native-login/member";
const resource = origin + "/mcp", callback = "https://client.example.test/callback";
const invitation = member => member.repeat(10);
const roster = ["alice", "bobby"].map(id => ({id, codeHash:hashInvitation(invitation(id))}));
const dp = {origin:"https://app.example.test", source:"ca", pin:"sha256//" + Buffer.alloc(32, 1).toString("base64"), connectAddress:"104.18.1.1"};
const security = ["cache-control", "referrer-policy", "x-content-type-options", "content-security-policy", "content-type", "location"];
const cookieOf = (reply, name) => [reply.headers["set-cookie"] ?? []].flat().find(row => row.startsWith(name + "="))?.split(";")[0];
const normalize = text => text.replace(/[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/gu, "<opaque>")
  .replace(/(name="site_id" value=")[0-9a-f-]{36}/gu, "$1<site>")
  .replace(/(id="site-)[0-9a-f-]{36}/gu, "$1<site>");

function exchange(app, path, {cookie, form, from = origin} = {}) {
  const req = new IncomingMessage(new PassThrough());
  req.method = form ? "POST" : "GET";
  req.url = path;
  req.headers = cookie ? {cookie} : {};
  if (form) {
    const bytes = Buffer.from(new URLSearchParams(form).toString());
    Object.assign(req.headers, {"content-type":"application/x-www-form-urlencoded", "content-length":bytes.length});
    if (from) req.headers.origin = from;
    req.push(bytes);
    req.push(null);
  }
  return new Promise(resolve => {
    const res = new ServerResponse(req);
    res.end = body => resolve({status:res.statusCode, headers:res.getHeaders(), body:body?.toString() ?? ""});
    app.handle(req, res);
  });
}

function recorder(app) {
  const rows = {};
  return {rows, async call(label, path, options) {
    const reply = await exchange(app, path, options);
    rows[label] = {
      status:reply.status,
      headers:Object.fromEntries(security.filter(key => reply.headers[key] !== undefined).map(key => [key, normalize(String(reply.headers[key]))])),
      cookies:[reply.headers["set-cookie"] ?? []].flat().map(normalize),
      body:normalize(reply.body),
    };
    return reply;
  }};
}

async function memberVectors(registryDirectory = null) {
  let now = 1000;
  const channel = createMemberChannel({origin, members:roster, genericEnabled:true, registryDirectory,
    dpPolicy:{validate:async () => dp, validateSite:async () => dp}, loginTtlMs:60_000,
    memberIdleTtlMs:30_000, maxFailures:2, lockoutMs:1000, maxSessions:2, clock:() => now});
  const app = express();
  app.use("/native-login", channel.router);
  const {rows, call} = recorder(app);
  const signIn = (name, member, code = invitation(member), from = origin) => call(name, prefix + "/session", {form:{member, code}, from});
  try {
    await call("anonymous", prefix + "/");
    await call("anonymous_pending", prefix + "/pending");
    await signIn("cross_origin", "alice", invitation("alice"), callback);
    await signIn("wrong_1", "alice", invitation("bobby"));
    await signIn("wrong_2", "alice", invitation("bobby"));
    await signIn("locked", "alice");
    const bob = cookieOf(await signIn("bobby_login", "bobby"), "__Host-isoc_member");
    now += 1001;
    const alice = cookieOf(await signIn("alice_login", "alice"), "__Host-isoc_member");
    await call("save", prefix + "/target", {cookie:alice, form:{genericOrigin:dp.origin}});
    await call("home", prefix + "/", {cookie:alice});
    if (registryDirectory) {
      const [{site_id}] = channel.registry.list("alice");
      await call("foreign_site", prefix + "/sites", {cookie:bob, form:{action:"remove", site_id}});
      await call("without_workspace", prefix + "/sites", {cookie:alice, form:{action:"login", site_id}});
      channel.attachWorkingSites({
        async activate(member) { return member === "alice"
          ? {status:"OK", login_url:origin + "/native-login/site-add?request=11111111-2222-3333-4444-555555555555"}
          : {status:"SITE_UNAVAILABLE"}; },
        async close(member) { return member === "alice"; }, async revokeMember() {},
        status() { return null; },
      });
      await call("site_login", prefix + "/sites", {cookie:alice, form:{action:"login", site_id}});
      await call("site_close", prefix + "/sites", {cookie:alice, form:{action:"close", site_id}});
      await call("rename", prefix + "/sites", {cookie:alice, form:{action:"update", site_id, alias:"<Private>", origin:dp.origin}});
      await call("sites", prefix + "/", {cookie:alice});
      await call("remove", prefix + "/sites", {cookie:alice, form:{action:"remove", site_id}});
      await call("empty_sites", prefix + "/", {cookie:alice});
      await call("batch", prefix + "/batch", {cookie:alice, form:{origins:dp.origin, dp:""}});
    }
    const controller = new AbortController();
    await channel.publishLogin({owner:"alice",url:origin + "/native-login/alice-request/",signal:controller.signal});
    await channel.publishLogin({owner:"bobby",url:origin + "/native-login/bobby-request/",signal:controller.signal});
    await call("alice_pending", prefix + "/pending", {cookie:alice});
    await call("bobby_pending", prefix + "/pending", {cookie:bob});
    await call("poll_script", prefix + "/pending.js");
    channel.reload([{id:"alice",codeHash:hashInvitation("rotated".repeat(8))}, roster[1]]);
    await call("rotated_pending", prefix + "/pending", {cookie:alice});
    await call("logout", prefix + "/logout", {cookie:bob, form:{}});
    await call("logged_out_pending", prefix + "/pending", {cookie:bob});
    return rows;
  } finally { await channel.close(); }
}

async function consentVectors() {
  let now = 1000;
  const channel = createMemberChannel({origin, members:roster, dpPolicy:{validate:async () => dp}, loginTtlMs:60_000,
    maxSessions:2, clock:() => now});
  const consent = createBrowserConsent({resource, lookupClient:id => id === "fixture" ? {redirect_uris:[callback]} : null,
    callbackAllowed:uri => uri === callback, clock:() => now, identify:channel.identify, signInPath:prefix + "/",
    loginLink:channel.loginLink, issuer:origin, startAuthorization:async () => {}});
  const app = express();
  app.use("/native-login", channel.router);
  app.use("/authorize", consent.router);
  const {rows, call} = recorder(app);
  try {
    const login = async member => cookieOf(await exchange(app, prefix + "/session", {form:{member, code:invitation(member)}}), "__Host-isoc_member");
    const alice = await login("alice"), bob = await login("bobby");
    const args = {client_id:"fixture", redirect_uri:callback, response_type:"code", code_challenge:"k".repeat(43), code_challenge_method:"S256", resource, state:"state-fixture"};
    const path = "/authorize?" + new URLSearchParams(args);
    const anonymous = await call("sign_in_required", path);
    const resume = anonymous.body.match(/resume=([A-Za-z0-9_-]{43})/u)[1];
    const resumeCookie = cookieOf(anonymous, "__Host-isoc_oauth_return");
    const returnPath = "/authorize?resume=" + resume;
    const pageToken = reply => reply.body.match(/name="request" value="([A-Za-z0-9_-]{43})"/u)[1];
    await call("wrong_browser", returnPath, {cookie:alice});
    const browserCookie = alice + "; " + resumeCookie;
    const nonce = pageToken(await call("resumed", returnPath, {cookie:browserCookie}));
    await call("resume_replay", returnPath, {cookie:browserCookie});
    const submit = (key, cookie, token, decision, from = origin) => call(key, "/authorize", {cookie, from, form:{request:token, decision}});
    await submit("cross_origin", alice, nonce, "approve", callback);
    await submit("wrong_member", bob, nonce, "approve");
    await submit("nonce_replay", alice, nonce, "approve");
    const next = pageToken(await call("page", path, {cookie:alice}));
    await submit("deny", alice, next, "deny");
    const expired = pageToken(await exchange(app, path, {cookie:alice}));
    now += 120_000;
    await submit("expired", alice, expired, "approve");
    const valid = pageToken(await exchange(app, path, {cookie:alice}));
    const started = await submit("approve", alice, valid, "approve");
    const flightCookie = cookieOf(started, "__Host-isoc_oauth_return");
    await call("foreign_flight", "/authorize?continue=1", {cookie:bob + "; " + flightCookie});
    await call("await_login", "/authorize?continue=1", {cookie:alice + "; " + flightCookie});
    return rows;
  } finally { consent.close(); await channel.close(); }
}

function confirmationVectors() {
  let now = 1000;
  const store = createConfirmationStore({clock:() => now, ttlMs:1000, capacity:1});
  const target = {connection_id:"alice",account_id:"account",dp_id:"dp",operation_id:"reset",build_sha256:"a".repeat(64),impact:"RESET",parameters:{b:2,a:1}};
  const {confirmation_id,...view} = store.request(target);
  const same = {...target,parameters:{a:1,b:2}};
  const foreign = {...target,connection_id:"bobby"};
  const outcomes = [
    store.consume(confirmation_id,target),
    store.decideFromTrustedUi(confirmation_id,foreign,"APPROVE"),
    store.decideFromTrustedUi(confirmation_id,same,"APPROVE"),
    store.consume(confirmation_id,foreign),
    store.consume(confirmation_id,same),
    store.consume(confirmation_id,same),
  ];
  const expired = store.request(target);
  now += 1000;
  outcomes.push(store.decideFromTrustedUi(expired.confirmation_id,target,"APPROVE"));
  const canceled = store.request(target);
  store.cancelConnection("alice");
  outcomes.push(store.consume(canceled.confirmation_id,target));
  return {target, view, outcomes};
}

async function metadataVectors() {
  const id = "https://client.example.test/oauth/client.json";
  const doc = {client_id:id, redirect_uris:[callback]};
  const ids = [id, id.toUpperCase(), "https://localhost/c.json", "https://127.0.0.1/c.json",
    "https://client.example.test:443/c.json", "https://client.example.test/", id + "?x=1",
    "https://client.example.test/a/../c.json", "https://client.example.test/%2e%2e/c.json"];
  const cases = [
    {name:"default"}, {name:"mixed_dns", answers:["104.18.1.1","127.0.0.1"]},
    {name:"mapped_loopback", answers:["::ffff:7f00:1"]}, {name:"ipv6", answers:["2606:4700::6810:84e5"]},
    {name:"redirect", status:302}, {name:"wrong_content_type", headers:{"content-type":"text/html"}},
    {name:"oversize", size:65_537}, {name:"wrong_client", document:{client_id:callback}},
    {name:"secret", document:{client_secret:"fixture"}}, {name:"foreign_callback", document:{redirect_uris:["https://foreign.example.test/callback"]}},
    {name:"bad_auth", document:{token_endpoint_auth_method:"private_key_jwt"}},
    {name:"pkjwt_with_public", document:{token_endpoint_auth_methods_supported:["none","private_key_jwt"]}},
    {name:"no_store", headers:{"cache-control":"no-store"}}, {name:"age", headers:{"cache-control":"max-age=100", age:"100"}},
    {name:"vary", headers:{vary:"*"}}, {name:"cache_cap", headers:{"cache-control":"max-age=3000"}, advance:301_000},
  ];
  for (const row of cases) {
    let now = 0;
    const dialed = [];
    const resolver = createClientMetadataResolver({callbackAllowed:uri => uri === callback, clock:() => now,
      lookup:async () => row.answers ?? ["104.18.1.1"], request:async ({address}) => {
        dialed.push(address);
        return {status:row.status ?? 200, headers:{"content-type":"application/json",...row.headers},
          body:row.size ? Buffer.alloc(row.size,32) : Buffer.from(JSON.stringify({...doc,...row.document}))};
      }});
    row.accepted = !!await resolver.resolve(id);
    now += row.advance ?? 10_000;
    await resolver.resolve(id);
    row.dialed = dialed;
  }
  return {id, doc, ids:ids.map(value => [value, !!parseClientMetadataId(value)]), cases};
}

export async function gatewayBrowserVectors() {
  const directory = mkdtempSync(join(tmpdir(), "reach-gateway-vectors-"));
  try {
    const result = {member:await memberVectors(), sites:await memberVectors(directory),
      consent:await consentVectors(), confirmation:confirmationVectors(), metadata:await metadataVectors()};
    return JSON.stringify(result,null,2) + "\n";
  } finally { rmSync(directory,{recursive:true,force:true}); }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const bytes = await gatewayBrowserVectors();
  if (process.argv.includes("--write")) writeFileSync(new URL("gateway_browser.vectors.json",import.meta.url),bytes);
  else process.stdout.write(bytes);
}
