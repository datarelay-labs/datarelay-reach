// The sign-in, the first password and the Administration pages against a stand-in for the server's API: what is shown to
// whom, what is sent, and what a refusal, a lost connection and a moved address look like.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import Ajv from "../../browser/node_modules/ajv/dist/ajv.js";
import { chromium } from "../../browser/node_modules/playwright/index.mjs";

const read = (file) => readFileSync(file, "utf8");
const json = (file) => JSON.parse(read(file));
const validate = new Ajv().compile(json("model.schema.json"));
const { nav, logout, principal } = json("fixtures/overview.json");
const PORTAL = "/native-login/member/portal/", API = "/native-login/member/api/";
const ALL = ["network", "retention", "backup", "health", "support", "alerts"];
const model = (task, admin = {}) => ({
  version: 1, page: "admin", title: "Administration", nav, logout, principal,
  admin: { task, authority: "server", role: "Platform Administrator", timezone: "Asia/Seoul", offers: ALL, ...admin },
});
const policy = { minimumLength: 10, maximumLength: 128 };
const directory = () => ({
  revision: "u1", currentUserId: "root", complete: true, canManageTeams: true, mfaManaged: false, passwordPolicy: policy,
  roles: [{ ref: "member", label: "Member", administrator: false }, { ref: "team_admin", label: "Team Administrator", administrator: false }, { ref: "server_admin", label: "Platform Administrator", administrator: true }],
  teams: [{ ref: "lab", label: "lab" }], features: [{ ref: "browser", label: "Browser", description: "Work in a browser" }, { ref: "rdp", label: "RDP" }, { ref: "api", label: "Native API" }],
  accounts: [{ id: "root", username: "root", roleRef: "server_admin", status: "active", mfaRequired: false, teamRef: null, featureRefs: ["browser"], credentialRevision: "password-1" }],
});
const certificate = (id, name) => ({ id, source: "self_signed", names: [name], issuer: "CN=Fixture", notBefore: "Dec 26 17:27:13 2026 GMT", notAfter: "Dec 26 17:27:13 2027 GMT", daysLeft: 364, expired: false, trusted: false, fingerprint: "AB:CD", renewable: false });
const settings = { host: "old.example", httpsPort: 443, httpPort: 80, http: "redirect", trustedProxies: [], publicPort: null, certificate: "c1" };
const edge = () => ({
  revision: "4", active: settings, activeRevision: "4", desired: settings, origin: "https://old.example", desiredOrigin: "https://old.example", pendingApply: false,
  trial: null, trialSeconds: 300, last: null, former: [], certificate: certificate("c1", "old.example"), certificates: [certificate("c1", "old.example"), certificate("c2", "new.example")],
  canIssue: false, job: null, working: true, listeners: { http: true, https: true }, open: { browsers: { signed_in: 2, with_person: 1 }, desktops: 0 },
});

test("sign-in and Administration", async (t) => {
  const csp = json("csp.json").portal;
  let page, going = "", answers, calls;
  const start = (m, given = {}) => { assert.ok(validate(m), JSON.stringify(validate.errors)); page = m; answers = given; calls = []; going = ""; };
  const server = createServer(async (req, res) => {
    const body = await new Promise((resolve) => { let text = ""; req.on("data", (c) => (text += c)); req.on("end", () => resolve(text)); });
    if (req.url.startsWith("/assets/")) {
      res.setHeader("content-type", req.url.endsWith("css") ? "text/css" : "text/javascript");
      return res.end(read("dist/" + req.url.split("/").pop()));
    }
    if (req.url.startsWith(API)) {
      const path = req.url.slice(API.length), value = body ? JSON.parse(body) : undefined;
      calls.push([req.method, path, value, req.headers["content-type"]]);
      const answer = answers[`${req.method} ${path.split("?")[0]}`];
      if (answer === "lost") return req.socket.destroy();
      const [code, reply] = answer ? answer(value, new URLSearchParams(path.split("?")[1])) : [404, { error: "NOT_OFFERED", message: "Not here." }];
      res.writeHead(code, { "content-type": "application/json" });
      return res.end(JSON.stringify(reply));
    }
    if (req.method === "POST") {
      calls.push(["FORM", req.url, Object.fromEntries(new URLSearchParams(body)), req.headers["content-type"]]);
      res.setHeader("content-type", "text/html");
      return res.end("<p id=sent>sent</p>");
    }
    if (req.url === "/favicon.ico") return res.writeHead(204).end();
    const open = page.page === "admin" ? csp.replace("connect-src 'none'", "connect-src 'self'") : csp;
    res.setHeader("content-security-policy", open);
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/assets/portal.css"><div id="reach-root"><p id="fallback">Fallback</p>${going}</div><script type="application/json" id="reach-model">${JSON.stringify(page).replaceAll("<", "\\u003c")}</script><script type="module" src="/assets/portal.js"></script>`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const base = "http://127.0.0.1:" + server.address().port;
  const browser = await chromium.launch({ chromiumSandbox: true });
  t.after(() => browser.close());
  async function open(path, { width = 1280, scheme = "dark" } = {}) {
    const p = await browser.newPage({ viewport: { width, height: 840 }, colorScheme: scheme });
    p.setDefaultTimeout(4000);
    p.errors = [];
    p.on("pageerror", (e) => p.errors.push(e.message));
    await p.addInitScript(() => { window.violations = []; document.addEventListener("securitypolicyviolation", (e) => window.violations.push(e.violatedDirective)); });
    await p.goto(base + path);
    await p.locator(".dr-theme").waitFor();
    return p;
  }
  async function close(p) {
    assert.deepEqual(p.errors, []);
    assert.deepEqual(await p.evaluate(() => window.violations), []);
    await p.close();
  }
  const fits = (p) => p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth);
  const sent = (path) => calls.filter(([method, url]) => method !== "GET" && url === path).map(([, , value]) => value);

  await t.test("the sign-in sends name, password and where the person was going, and nothing of it is in the model", async () => {
    for (const width of [360, 1280]) {
      start(json("fixtures/login.json"));
      going = `<form action="/native-login/member/session"><input type="hidden" name="next" value="/native-login/desktop/fixture"><input type="hidden" name="resume" value="fixture"></form>`;
      const p = await open("/", { width });
      assert.equal(await p.locator(".dr-login-canvas .dr-control-login").count(), 1);
      assert.ok(await fits(p));
      assert.doesNotMatch(await p.locator("body").innerText(), /invitation|enrollment/i);
      assert.doesNotMatch(await p.locator("#reach-model").textContent(), /desktop\/fixture/);
      await p.getByLabel("Username").fill("uat1");
      await p.getByLabel("Password", { exact: true }).fill("typed by a person");
      assert.deepEqual(await p.evaluate(() => window.violations), []);
      await p.getByRole("button", { name: "Sign In" }).click();
      await p.locator("#sent").waitFor();
      assert.deepEqual(calls, [["FORM", "/native-login/member/session", { next: "/native-login/desktop/fixture", resume: "fixture", member: "uat1", password: "typed by a person" }, "application/x-www-form-urlencoded"]]);
      await p.close();
    }
  });
  await t.test("the first password is replaced on a page of its own", async () => {
    start({ version: 1, page: "password", title: "Choose your password", nav: [], logout, principal: { displayName: "uat1" }, notice: { tone: "critical", title: "Nothing was changed", text: "This password is too common." } });
    const p = await open("/", { width: 390 });
    const shown = await p.locator("body").innerText();
    assert.match(shown, /You signed in as uat1[^]*Check the entered information[^]*This password is too common\./);
    // What is asked for stands above the fields, and a refused password is not told as a failed sign-in.
    assert.match(shown, /10 to 128 characters[^]*username[^]*Current password/);
    assert.doesNotMatch(shown, /Authentication failed/);
    await p.getByLabel("Current password").fill("given"); await p.getByLabel("New password", { exact: true }).fill("a new one of mine"); await p.getByLabel("Confirm new password").fill("a different one");
    await p.getByRole("button", { name: "Update password" }).click();
    assert.match(await p.locator("body").innerText(), /do not match/);
    assert.equal(calls.length, 0);
    await p.getByLabel("Confirm new password").fill("a new one of mine"); await p.getByRole("button", { name: "Update password" }).click();
    await p.locator("#sent").waitFor();
    assert.deepEqual(sent("/native-login/member/password"), [{ current: "given", new: "a new one of mine", again: "a new one of mine" }]);
    await p.close();
  });

  await t.test("the code after the password goes with its attempt, which is not in the model", async () => {
    for (const width of [360, 1280]) {
      start({ version: 1, page: "factor", title: "Enter your code", nav: [], principal: { displayName: "uat1" }, notice: { tone: "critical", title: "Not signed in", text: "This code is not right." } });
      going = `<form action="/native-login/member/session/code"><input type="hidden" name="attempt" value="fixture-attempt"><input type="hidden" name="member" value="uat1"><input type="hidden" name="resume" value="fixture"></form>`;
      const p = await open("/", { width });
      assert.ok(await fits(p));
      const shown = await p.locator("body").innerText();
      assert.match(shown, /password of uat1 is right[^]*This code is not right/);
      assert.doesNotMatch(await p.locator("#reach-model").textContent(), /fixture-attempt/);
      await p.getByLabel("Recovery code", { exact: true }).first().check();
      await p.getByRole("textbox").fill(" ABCD-EFGH-JKLM-NPQR ");
      await p.getByRole("button", { name: "Verify" }).click();
      await p.locator("#sent").waitFor();
      assert.deepEqual(sent("/native-login/member/session/code"), [{ attempt: "fixture-attempt", member: "uat1", resume: "fixture", method: "recovery_code", code: "ABCD-EFGH-JKLM-NPQR" }]);
      await p.close();
    }
  });

  await t.test("a person turns the authenticator app on, and sees key and recovery codes once", async () => {
    let on = false;
    const codes = Array.from({ length: 8 }, (_, i) => `AAAA-BBBB-CCCC-DDD${i + 2}`);
    start(model("mfa", { authority: "none", role: "Member", offers: [] }), {
      "GET mfa": () => [200, { on, since: on ? "2026-12-27T08:00:00Z" : null, recoveryLeft: on ? 8 : 0, account: "uat1" }],
      "POST mfa/start": (v) => v.password === "mine" ? [200, { account: "uat1", issuer: "DataRelay Reach", secret: "GEZDGNBVGY3TQOJQ", uri: "otpauth://totp/DataRelay%20Reach:uat1?secret=GEZDGNBVGY3TQOJQ&issuer=DataRelay%20Reach", until: "2026-12-27T08:05:00Z" }] : [403, { error: "WRONG_PASSWORD", message: "This is not your current password." }],
      "POST mfa/confirm": (v) => v.code === "123456" ? (on = true, [200, { codes, auditRef: "audit-1" }]) : [422, { error: "INVALID", message: "This code is not right." }],
    });
    const p = await open(PORTAL + "administration/mfa", { width: 390 });
    const text = () => p.locator("body").innerText();
    const field = p.locator("form input[type=password]:visible");
    await field.fill("wrong"); await p.getByRole("button", { name: "Set up an authenticator app" }).click();
    await p.getByText("This is not your current password.").waitFor();
    await field.fill("mine"); await p.getByRole("button", { name: "Set up an authenticator app" }).click();
    await p.getByAltText("QR code for the authenticator app").waitFor();
    assert.ok(await p.getByAltText("QR code for the authenticator app").evaluate((i) => i.naturalWidth >= 192));
    assert.match(await text(), /GEZDGNBVGY3TQOJQ/);
    assert.ok(await fits(p));
    await p.getByLabel("Confirm authentication code").fill("000000"); await p.getByRole("button", { name: "Confirm MFA" }).click();
    await p.getByText("This code is not right.").waitFor();
    await p.getByLabel("Confirm authentication code").fill("123456"); await p.getByRole("button", { name: "Confirm MFA" }).click();
    await p.getByText(codes[7]).waitFor();
    assert.doesNotMatch(await text(), /GEZDGNBVGY3TQOJQ/);
    await p.getByRole("button", { name: "I stored the codes" }).click();
    await p.getByText("Recovery codes left").waitFor();
    assert.doesNotMatch(await text(), /AAAA-BBBB/);
    await close(p);
  });

  await t.test("administrators see when accounts were used and reset a lost authenticator after asking", async () => {
    let lost = true;
    const people = () => { const d = directory(); d.accounts[0] = { ...d.accounts[0], createdAt: null, lastSignInAt: "2026-12-27T08:00:00Z" }; d.accounts.push({ id: "uat1", username: "uat1", roleRef: "member", status: "active", mfaRequired: lost, teamRef: "lab", featureRefs: [], credentialRevision: "password-1", createdAt: "2026-12-26T00:00:00Z", lastSignInAt: null }); return d; };
    start(model("users"), { "GET users": () => [200, people()], "GET network": () => [200, edge()], "POST mfa/reset": () => (lost = false, [200, { auditRef: "audit-2" }]) });
    const p = await open(PORTAL + "administration/users", { width: 390 });
    await p.getByText(/Created before there were accounts · Last sign-in 2026/).waitFor();
    await p.getByText(/Created 2026[^·]*· Last sign-in not recorded yet · Authenticator app on/).waitFor();
    assert.equal(await p.getByRole("button", { name: "Reset authenticator" }).count(), 1);
    await p.getByRole("button", { name: "Reset authenticator" }).click();
    assert.equal(sent(API + "mfa/reset").length, 0);
    await p.getByRole("button", { name: "Reset authenticator" }).click();
    await p.getByText("The authenticator app of uat1 was removed.").waitFor();
    assert.deepEqual(calls.filter(([m]) => m === "POST").map(([, path, value]) => [path, value]), [["mfa/reset", { username: "uat1" }]]);
    assert.ok(await fits(p));
    await close(p);
  });

  await t.test("a backup leaves as a sealed file and comes back in parts, and nothing is restored by that", async () => {
    const rows = [{ id: "b1", created: "2026-12-27T08:00:00Z", actor: "root", kind: "manual", bytes: 5, files: 1 }];
    const list = () => ({ backups: rows, limit: 50, waiting: false, directory: "/state/backups", lastRestore: null });
    let got = "";
    start(model("backup"), {
      "GET backup": () => [200, list()], "GET network": () => [200, edge()],
      "POST backup/export": () => [200, { name: "reach-backup-2026-12-27-b1.reachbackup", bytes: 5, data: btoa("bytes") }],
      "POST backup/upload": (v) => { if (v.at === 0) got = ""; assert.equal(v.at, got.length); got += atob(v.data); return [200, { upload: "u1", received: got.length }]; },
      "POST backup/import": (v) => v.passphrase === "the right passphrase" ? (rows.push({ ...rows[0], id: "b2", kind: "imported" }), [200, { ...list(), imported: { id: "b2", created: rows[0].created, fits: true } }]) : [409, { error: "REFUSED", message: "The file does not open." }],
    });
    const p = await open(PORTAL + "administration/backup", { width: 390 });
    await p.getByRole("button", { name: "Download", exact: true }).click();
    const fields = p.locator("form input[type=password]:visible");
    await fields.first().fill("the right passphrase"); await fields.last().fill("the wrong passphrase");
    await p.getByText("The two passphrases differ.").waitFor();
    assert.ok(await p.getByRole("button", { name: "Download file" }).isDisabled());
    await fields.last().fill("the right passphrase");
    const [file] = await Promise.all([p.waitForEvent("download"), p.getByRole("button", { name: "Download file" }).click()]);
    assert.equal(file.suggestedFilename(), "reach-backup-2026-12-27-b1.reachbackup");
    assert.equal(readFileSync(await file.path(), "utf8"), "bytes");
    const content = Buffer.alloc(260_000, "0123456789");
    await p.getByLabel("Backup file").setInputFiles({ name: "kept.reachbackup", mimeType: "application/octet-stream", buffer: content });
    await p.getByLabel("Passphrase of the file").fill("not the passphrase"); await p.getByRole("button", { name: "Check and add" }).click();
    await p.getByText("The file does not open.").waitFor();
    assert.equal(got, content.toString());
    await p.getByLabel("Passphrase of the file").fill("the right passphrase"); await p.getByRole("button", { name: "Check and add" }).click();
    await p.getByText(/is in the list now\. Nothing else was changed/).waitFor();
    await p.getByText(/brought in as a file/).waitFor();
    assert.ok(calls.every(([, path]) => path !== "backup/restore"));
    assert.ok(await fits(p));
    await close(p);
  });

  await t.test("alerts are set, tested and listed, the webhook is not shown again, and the support bundle is a file", async () => {
    let revision = 1, hook = false; const history = [];
    const alerts = () => ({ revision: `alerts-${revision}`, effective: { monitorEnabled: true, cooldownSeconds: 3600, history,
      rules: ["disk_low", "address_down", "certificate_expiring", "product_record_filling", "backup_overdue"].map((id) => ({ id, enabled: true, severity: "WARNING", lastTriggeredAt: null })),
      channels: [{ kind: "webhook", configured: hook, supported: true, revision: `webhook-${revision}`, label: hook ? "Webhook to hooks.example" : "Webhook" }] } });
    start(model("health"), {
      "GET alerts": () => [200, alerts()], "GET network": () => [200, edge()],
      "GET health": () => [200, { summary: { windowSeconds: 60, metrics: [{ id: "disk", label: "Free space", available: true, value: "9 GB", status: "good" }] }, info: { facts: [] } }],
      "POST alerts/save": () => (revision++, hook = true, [200, alerts()]),
      "POST alerts/test": (v) => { const r = { id: "t1", ruleId: v.ruleId, channel: "webhook", status: "delivered", timestamp: "2026-12-27T08:00:00Z", detail: "Test." }; history.unshift(r); return [200, r]; },
      "POST support/make": () => [200, { name: "reach-support-20261227T080000.zip", files: ["health.json"], bytes: 3, sha256: "0", data: btoa("zip") }],
    });
    const p = await open(PORTAL + "administration/health", { width: 390 });
    const text = () => p.locator("body").innerText();
    await p.getByText("There is no webhook yet, so nothing is sent.").waitFor();
    assert.doesNotMatch(await text(), /alerting is not connected/);
    assert.equal(await p.getByRole("button", { name: "Test disk low" }).count(), 0);
    await p.getByLabel("Webhook address").fill("https://hooks.example/s3cret");
    await p.getByRole("group", { name: "No backup for 30 days" }).getByLabel("Send a message").uncheck();
    await p.getByRole("button", { name: "Save alert settings" }).click();
    await p.getByText("Webhook to hooks.example. Its full address is not shown again.").waitFor();
    const [saved] = sent(API + "alerts/save").length ? sent(API + "alerts/save") : calls.filter(([, path]) => path === "alerts/save").map(([, , v]) => v);
    assert.equal(saved.webhook, "https://hooks.example/s3cret"); assert.equal(saved.expectedRevision, "alerts-1");
    assert.deepEqual(saved.rules.filter((r) => !r.enabled).map((r) => r.id), ["backup_overdue"]);
    assert.doesNotMatch(await p.content(), /s3cret/);
    await p.getByRole("button", { name: "Test disk low" }).click();
    await p.getByLabel("I confirm sending a test through configured channels").check();
    await p.getByRole("button", { name: "Send alert test" }).click();
    await p.getByText(/Test delivery recorded: delivered/).waitFor();
    const [file] = await Promise.all([p.waitForEvent("download"), p.getByRole("button", { name: "Make support bundle" }).click()]);
    assert.equal(file.suggestedFilename(), "reach-support-20261227T080000.zip");
    assert.ok(await fits(p));
    await close(p);
  });

  await t.test("the hub shows what a person can really use, in the four shared groups", async () => {
    const titles = ["Access & security", "Platform & network", "Lifecycle & recovery", "Operations & audit"];
    const cases = [
      [{}, ["HTTPS", "User Management", "Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Network", "Retention", "Backup & Restore", "Audit", "System Health", "Teams", "Workspace status"]],
      [{ offers: ["retention", "backup", "health"] }, ["User Management", "Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Retention", "Backup & Restore", "Audit", "System Health", "Teams", "Workspace status"]],
      [{ authority: "team", team: "lab", offers: [] }, ["User Management", "Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Audit", "Teams", "Workspace status"]],
      [{ authority: "none", offers: [] }, ["Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Workspace status"]],
    ];
    for (const [admin, tasks] of cases) for (const width of [360, 1280]) {
      start(model("hub", admin), { "GET network": () => [200, edge()] });
      const p = await open(PORTAL + "administration", { width });
      const groups = await p.locator("[data-group-id] h2").allTextContents();
      assert.deepEqual(groups.filter((g) => titles.includes(g)), titles);
      const buttons = await p.locator("[data-group-id] button").evaluateAll((all) => all.map((b) => b.getAttribute("aria-label") ?? b.textContent));
      assert.deepEqual(buttons.map((b) => b.replace(/^(Manage|View|Open) /, "")), tasks);
      assert.ok(await fits(p));
      await close(p);
    }
  });

  await t.test("a refusal is shown in the server's words, a lost answer as not known, and the password is asked once", async () => {
    let known = false, tries = 0;
    const now = directory();
    start(model("users"), {
      "GET users": () => [200, now],
      "POST users/preview": ({ draft }) => [200, { allowed: true, blockers: [], consequences: ["The person chooses an own password at the first sign-in."], expectedRevision: now.revision, draft, token: "t" + ++tries, expiresAt: Date.now() + 60000 }],
      "POST confirm": ({ password }) => (known = password === "right") ? [200, { confirmed: true }] : [403, { error: "WRONG_PASSWORD", message: "This is not your password." }],
      "POST users/apply": ({ draft }) => {
        if (!known) return [428, { error: "CONFIRM_PASSWORD", message: "Confirm with your password." }];
        if (draft.username === "taken") return [409, { error: "REFUSED", message: "This name was used before." }];
        now.accounts.push({ id: draft.username, username: draft.username, roleRef: draft.roleRef, status: "active", mfaRequired: false, teamRef: draft.teamRef, featureRefs: draft.featureRefs });
        now.revision = "u2";
        return [200, { applied: true, revision: "u2", auditRef: "audit-9", accountId: draft.username, credentialRevision: "password-1" }];
      },
    });
    const p = await open(PORTAL + "administration/users");
    await p.getByRole("button", { name: "Create user" }).click();
    const editor = p.getByRole("region", { name: "Account editor" });
    assert.doesNotMatch(await editor.innerText(), /MFA/);
    const apply = async () => {
      await editor.getByRole("button", { name: "Preview user change" }).click();
      await editor.getByRole("checkbox", { name: "I confirm this account change" }).check();
      await editor.getByRole("button", { name: "Apply user change" }).click();
    };
    await editor.getByLabel("Username").fill("taken");
    await editor.getByLabel("Team", { exact: true }).selectOption("lab");
    await editor.getByRole("checkbox", { name: /^Browser/ }).check();
    await editor.getByRole("button", { name: "Generate password" }).click();
    const made = await editor.getByLabel("Initial password").inputValue();
    await apply();
    const box = p.locator("dialog[open]");
    await box.getByLabel("Your password").fill("wrong"); await box.getByRole("button", { name: "Confirm" }).click();
    await box.getByText("This is not your password.").waitFor();
    await box.getByLabel("Your password").fill("right"); await box.getByRole("button", { name: "Confirm" }).click();
    await p.getByText("This name was used before.").waitFor();
    assert.equal(await box.count(), 0);
    await editor.getByLabel("Username").fill("uat1");
    await apply();
    await p.getByText("User change applied and verified.").waitFor();
    assert.match(await p.locator("body").innerText(), /uat1[^]*lab · Browser/);
    assert.equal(sent("confirm").length, 2);
    const last = sent("users/apply").at(-1);
    assert.equal(last.password, made);
    assert.equal(last.draft.teamRef, "lab"); assert.deepEqual(last.draft.featureRefs, ["browser"]);
    assert.ok(sent("users/preview").every((x) => !JSON.stringify(x).includes(made)));
    assert.ok(calls.filter(([m]) => m === "POST").every(([, , , type]) => type === "application/json"));
    // Not wanting to give the password changes nothing.
    known = false;
    answers["POST teams/create"] = () => known ? [200, {}] : [428, { error: "CONFIRM_PASSWORD", message: "" }];
    await p.getByLabel("Name of a new team").fill("ops"); await p.getByRole("button", { name: "Create team" }).click();
    await box.getByRole("button", { name: "Cancel" }).click();
    await p.getByText("Nothing was changed, because you did not confirm it with your password.").waitFor();
    assert.equal(sent("teams/create").length, 1);
    // No answer to an apply is not taken for a refusal.
    await p.getByRole("button", { name: "Edit uat1" }).click(); answers["POST users/apply"] = "lost";
    await editor.getByLabel("Account status").selectOption("disabled"); await apply();
    await p.getByText(/Account change status unknown/).waitFor();
    assert.ok(await p.getByRole("button", { name: "Create user" }).isDisabled());
    await close(p);
  });

  await t.test("somebody who is not signed in any more is led to the sign-in", async () => {
    start(model("sessions", { authority: "none", offers: [] }), { "GET sessions": () => [401, { error: "PASSWORD_NEEDED", message: "" }] });
    const p = await open(PORTAL + "administration/sessions");
    await p.waitForURL(base + PORTAL + "password");
    await p.close();
  });

  await t.test("an address is checked, saved apart from what is in use, applied on trial and taken back or kept", async () => {
    let state = edge();
    const answersOf = {
      "GET network": () => [200, state],
      "POST network/preview": ({ settings: s }) => [200, s.certificate === "c2"
        ? { allowed: true, blockers: [], warnings: ["AI clients keep the address they were given."], origin: "https://" + s.host, currentOrigin: "https://old.example", moves: true, trialSeconds: 300 }
        : { allowed: false, blockers: ["The chosen certificate is for old.example and not for new.example."], warnings: [], origin: "https://" + s.host, currentOrigin: "https://old.example", moves: true, trialSeconds: 300 }],
      "POST network/save": ({ settings: s }) => { state = { ...state, revision: "5", desired: s, desiredOrigin: "https://" + s.host, pendingApply: true }; return [200, state]; },
      "POST network/apply": () => { state = { ...state, revision: "6", pendingApply: false, trial: { phase: "waiting", origin: "https://new.example", previousOrigin: "https://old.example", secondsLeft: 200, actor: "root" } }; return [200, { applying: true, revision: "6", origin: "https://new.example", moves: true, trialSeconds: 300 }]; },
      "POST network/restore": () => { state = { ...edge(), revision: "7", last: { outcome: "restored", reason: "An administrator went back.", origin: "https://new.example", time: Date.UTC(2026, 11, 26, 3) } }; return [200, { restoring: true }]; },
    };
    start(model("network"), answersOf);
    const p = await open(PORTAL + "administration/network");
    const name = p.getByLabel("Service domain or IPv4 address"), check = p.getByRole("button", { name: "Check the change" });
    await p.getByLabel("HTTPS port", { exact: true }).fill("70000"); await check.click();
    await p.getByText("The HTTPS port is a number from 1 to 65535.").waitFor(); assert.equal(sent("network/preview").length, 0);
    await p.getByLabel("HTTPS port", { exact: true }).fill("443"); await name.fill("NEW.example"); await check.click();
    await p.getByText("The chosen certificate is for old.example and not for new.example.").waitFor();
    assert.equal(await p.getByRole("button", { name: "Save and apply" }).count(), 0);
    await p.getByLabel("Certificate").selectOption("c2");
    assert.equal(await p.getByRole("region", { name: "Review of the change" }).count(), 0, "a change makes the review void");
    await check.click(); await p.getByText("AI clients keep the address they were given.").waitFor();
    assert.match(await p.getByRole("region", { name: "Review of the change" }).innerText(), /old\.example\s*→\s*new\.example[^]*3 browsers and 0 desktops/);
    assert.ok(await p.getByRole("button", { name: "Save and apply" }).isDisabled());
    await p.getByRole("button", { name: "Save for later" }).click(); await p.getByText("Saved and not in use yet").waitFor();
    assert.match(await p.locator("body").innerText(), /Saved: https:\/\/new\.example\. In use: https:\/\/old\.example\./); assert.equal(sent("network/apply").length, 0);
    assert.deepEqual(sent("network/save"), [{ settings: { ...settings, host: "new.example", certificate: "c2" }, expectedRevision: "4" }]);
    await p.getByRole("button", { name: "Apply what is saved" }).click(); await p.getByRole("group", { name: "Apply what is saved" }).getByRole("button", { name: "Apply what is saved" }).click();
    await p.getByText("A new address is on trial", { exact: true }).waitFor();
    assert.deepEqual(sent("network/apply"), [{ expectedRevision: "5" }]);
    assert.equal(await p.getByRole("link", { name: "Open the new address" }).getAttribute("href"), "https://new.example" + PORTAL + "administration/network");
    assert.equal(await p.getByRole("button", { name: "Keep this address" }).count(), 0, "it is kept from the new address only");
    assert.ok(await check.isDisabled());
    await p.getByRole("button", { name: "Go back now" }).click();
    await p.getByText("The last change was taken back").waitFor(); assert.match(await p.locator("body").innerText(), /2026-12-26 12:00:00 GMT\+9/);
    await close(p);
    // Opened at the new address, every page of an administrator asks to keep it.
    state = { ...edge(), trial: { phase: "waiting", origin: base, previousOrigin: "https://old.example", secondsLeft: 100, actor: "root" } };
    start(model("retention"), { ...answersOf, "POST network/confirm": () => { state = edge(); return [200, state]; } });
    const q = await open(PORTAL + "administration/retention"); await q.getByRole("button", { name: "Keep this address" }).click(); await q.getByText("A new address is on trial", { exact: true }).waitFor({ state: "detached" });
    assert.equal(sent("network/confirm").length, 1); await close(q);
  });

  await t.test("a private key is sent once and not kept on the page", async () => {
    start(model("https"), { "GET network": () => [200, edge()], "POST network/import": () => [409, { error: "REFUSED", message: "The key does not belong to the certificate." }] });
    const p = await open(PORTAL + "administration/https");
    assert.match(await p.locator("body").innerText(), /until 2027-12-26|Valid until/);
    await p.getByText("Issue one with Let's Encrypt").click(); assert.match(await p.locator("body").innerText(), /This server has no certbot/);
    await p.getByText("Import one").click();
    await p.getByLabel("Certificate file").setInputFiles({ name: "a.pem", mimeType: "text/plain", buffer: Buffer.from("chain") }); await p.getByLabel("Private key file").setInputFiles({ name: "a.key", mimeType: "text/plain", buffer: Buffer.from("fixture key") });
    await p.getByRole("button", { name: "Import certificate" }).click(); await p.getByText("The key does not belong to the certificate.").waitFor();
    assert.deepEqual(sent("network/import"), [{ chain: "chain", key: "fixture key" }]); assert.ok(await p.getByRole("button", { name: "Import certificate" }).isDisabled());
    await close(p);
  });

  await t.test("a restore says what it does, waits for the server and comes back", async () => {
    let state = { backups: [{ id: "b1", created: "2026-12-26T00:00:00Z", actor: "root", kind: "manual", bytes: 1500, files: 3 }], limit: 50, waiting: false, directory: "/srv/backups", lastRestore: null }, down = 0;
    start(model("backup"), {
      "GET network": () => [200, edge()], "GET backup": () => (down-- > 0 ? [503, { error: "UNAVAILABLE", message: "" }] : [200, state]),
      "POST backup/restore": () => { down = 1; state = { ...state, lastRestore: { good: true, id: "b1", time: "2026-12-26T01:00:00Z", text: "Restored" } }; return [200, { restarting: true }]; },
    });
    const p = await open(PORTAL + "administration/backup");
    await p.getByText("2026-12-26 09:00:00 GMT+9").waitFor(); await p.getByRole("button", { name: "Restore" }).click();
    const box = p.getByRole("group", { name: "Restore" }); assert.match(await box.innerText(), /stay as they are now/); assert.equal(sent("backup/restore").length, 0);
    await box.getByRole("button", { name: "Restore" }).click(); await p.getByText("Reach restores the backup").waitFor(); await p.getByText("The last restore worked").waitFor({ timeout: 9000 });
    assert.deepEqual(sent("backup/restore"), [{ id: "b1" }]); await close(p);
  });

  await t.test("retention keeps to the least the server names", async () => {
    let kept = { audit: { enabled: false, days: 365 }, backups: { enabled: false, days: 90 } };
    start(model("retention"), { "GET network": () => [200, edge()], "GET retention": () => [200, { policy: kept, due: { audit: 0, backups: 0 }, held: { audit: 3, backups: 1 }, least: { audit: 30, backups: 7 }, last: null }], "POST retention/save": ({ policy: p }) => { kept = p; return [200, {}]; } });
    const p = await open(PORTAL + "administration/retention", { width: 360 });
    await p.getByLabel("Delete audit entries when they are old").check(); await p.getByLabel("Keep for days").first().fill("5"); await p.getByRole("button", { name: "Save" }).click();
    await p.getByText("Keep them for 30 to 3650 days.").waitFor(); assert.equal(sent("retention/save").length, 0);
    await p.getByLabel("Keep for days").first().fill("180"); await p.getByRole("button", { name: "Save" }).click(); await p.getByText(/^Saved\./).waitFor();
    assert.deepEqual(sent("retention/save"), [{ policy: { audit: { enabled: true, days: 180 }, backups: { enabled: false, days: 90 } }, expected: { audit: { enabled: false, days: 365 }, backups: { enabled: false, days: 90 } } }]);
    assert.ok(await p.getByRole("button", { name: "Delete what is due now" }).isDisabled()); assert.ok(await fits(p)); await close(p);
  });
});
