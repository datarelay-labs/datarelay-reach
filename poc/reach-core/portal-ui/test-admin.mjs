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
const ALL = ["capacity", "network", "retention", "backup", "health", "support", "alerts"];
const model = (task, admin = {}) => ({
  version: 1, page: "admin", title: "Administration", nav, logout, principal,
  admin: { task, authority: "server", role: "Platform Administrator", timezone: "Asia/Seoul", offers: ALL, ...admin },
});
const policy = { minimumLength: 10, maximumLength: 128 };
const DESKTOPS = Array.from({ length: 9 }, (_, i) => ({ ref: `desktop:d${i}`, label: `Desktop · jump-${i}`, description: "May sign in to this desktop." }));
const directory = () => ({
  revision: "u1", currentUserId: "root", complete: true, canManageTeams: true, mfaManaged: false, passwordPolicy: policy,
  roles: [{ ref: "member", label: "User", administrator: false }, { ref: "team_admin", label: "Group Administrator", administrator: false }, { ref: "server_admin", label: "Platform Administrator", administrator: true }],
  teams: [{ ref: "lab", label: "lab" }], features: [{ ref: "browser", label: "Browser", description: "Work in a browser" }, { ref: "rdp", label: "RDP", description: "Windows desktops" }, { ref: "api", label: "Native API", description: "Product API calls" }, ...DESKTOPS],
  accounts: [{ id: "root", username: "root", roleRef: "server_admin", status: "active", mfaRequired: false, teamRef: null, featureRefs: ["browser"], credentialRevision: "password-1", createdAt: null, lastSignInAt: "2026-12-27T08:00:00Z", note: "" }],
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
  let signIn = "first";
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
      const answer = answers[`${req.method} ${path.split("?")[0]}`] ?? (path === "outcome" ? () => [200, { state: "unknown" }] : undefined);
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
    const open = ["admin", "applications"].includes(page.page) ? csp.replace("connect-src 'none'", "connect-src 'self'") : csp;
    res.setHeader("content-security-policy", open);
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/assets/portal.css"><meta name="reach-drafts" content="${signIn}"><div id="reach-root"><p id="fallback">Fallback</p>${going}</div><script type="application/json" id="reach-model">${JSON.stringify(page).replaceAll("<", "\\u003c")}</script><script type="module" src="/assets/portal.js"></script>`);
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
  // A person looks at these; set REACH_SHOTS to a directory to get them.
  async function shot(p, name) {
    if (process.env.REACH_SHOTS) await p.screenshot({ path: `${process.env.REACH_SHOTS}/${name}-${p.viewportSize().width}.png`, fullPage: true });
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
    start(model("mfa", { authority: "none", role: "User", offers: [] }), {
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

  await t.test("a backup leaves as a sealed file and comes back in parts, and nothing is restored by that", async () => {
    const rows = [{ id: "b1", created: "2026-12-27T08:00:00Z", actor: "root", kind: "manual", bytes: 5, files: 1 }];
    const contents = [["accounts and teams", true], ["the private key of the web server", false]];
    const list = () => ({ contents, backups: rows, limit: 50, waiting: false, directory: "/state/backups", lastRestore: null });
    let got = "";
    start(model("backup"), {
      "GET backup": () => [200, list()], "GET network": () => [200, edge()],
      "POST backup/export": (v) => [200, v.download ? (assert.deepEqual(v, { download: "d1", at: 3 }), { download: "d1", at: 5, bytes: 5, data: btoa("es") }) : (assert.equal(v.passphrase, "the right passphrase"), { download: "d1", at: 3, bytes: 5, data: btoa("byt") })],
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
    assert.equal(file.suggestedFilename(), "reach-backup-b1.reachbackup");
    await p.getByText("accounts and teams").waitFor(); await p.getByText("the private key of the web server").waitFor();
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

  await t.test("Operation saves only the reviewed risks and keeps the draft after a stale generation", async () => {
    for (const [width,scheme] of [[390,"dark"],[1366,"light"]]) {
      const one = (key,label,unit,value,least,most,source="default") => ({key,label,unit,value,without:value,least,most,source});
      const desktop = [one("enabled","Remote Desktop","switch",true,0,1),one("idle_ms","A desktop ends when unused for","ms",300000,60000,86400000),
        one("lifetime_ms","A desktop ends at the latest after","ms",3600000,60000,86400000),one("max_submissions","Windows sign-ins of one person","count",12,1,200),
        one("member_window_s","Counted over","s",3600,60,86400),one("max_failures","Failed sign-ins of one Windows account","count",2,1,20),
        one("window_s","Failed sign-ins are counted over","s",1800,60,86400),one("locked_hold_s","Wait after Windows says that an account is locked","s",1800,60,86400)];
      const report = {generation:1,policy:{generation:1,desktop:{},work:{},files:{}},unreadable:false,available:true,open_desktops:1,desktop,
        targets:[{id:"d1",alias:"Jump",settings:desktop.slice(1).filter(({key})=>!key.startsWith("m")||key==="max_failures")}],
        holds:[{id:"h1",alias:"Jump",members:["kim"],why:"failures",until:Date.UTC(2027,0,1),pending:false}],
        work:[one("work_sessions","Open Works per person","count",12,1,64),one("work_idle_ms","A Work ends when unused for","ms",86400000,600000,2592000000)],
        files:[one("file_bytes","Largest file","bytes",320*2**20,16*2**20,2*2**30),one("kept_hours","Files are kept for","h",24,1,720)]};
      let stale=true;
      start(model("operating",{offers:["operating"]}), {
        "GET operating":()=>[200,report],
        "POST operating/preview":({hold})=>hold?[200,{changes:[],risks:[{id:"release/h1",text:"If the password is still wrong, Windows may lock the account.",scope:"Jump"}]}]:
          [200,{changes:[{place:"All desktops",name:"Remote Desktop",before:"on",after:"off",default:false},{place:"Files and backups",name:"Largest file",before:"320 MiB",after:"1 GiB",default:false}],
            risks:[{id:"ends/1",text:"1 open desktop ends now.",scope:"The people who work there"}]}],
        "POST operating/save":({policy})=>{
          if(stale){stale=false; report.generation=2; report.policy={...report.policy,generation:2,work:{work_sessions:5}}; report.work[0].value=5; return [409,{error:"STALE",message:"Somebody changed the settings meanwhile."}];}
          report.policy=policy; return [200,{}];
        },
        "POST operating/release":()=>{report.holds=[]; return [200,{}];},
      });
      const p=await open(PORTAL+"administration/operating",{width,scheme});
      const toggle=p.getByLabel("Remote Desktop",{exact:true}), size=p.getByLabel("Largest file (MiB)");
      await toggle.uncheck();
      assert.equal(await size.inputValue(),"320");
      await size.fill("1024");
      // What is put back to what it was is no decision, and does not stand against somebody else's.
      const works=p.getByLabel("Open Works per person",{exact:true});
      await works.fill("13"); await p.getByRole("button",{name:"Open Works per person: use 12 again"}).click();
      await p.getByText(/1 GiB, decided here/).waitFor();
      await p.getByText("Jump",{exact:true}).first().click();
      await p.getByLabel("A desktop ends when unused for (minutes)").nth(1).fill("30");
      for (const generation of [1,2]) {
        await p.getByRole("button",{name:"Show what changes"}).click();
        const save=p.getByRole("button",{name:"Save",exact:true});
        await save.waitFor();
        assert.ok(await save.isDisabled());
        await p.getByLabel(/1 open desktop ends now/).check();
        assert.ok(await fits(p));
        if (generation===1&&process.env.REACH_SHOTS) await p.screenshot({path:`${process.env.REACH_SHOTS}/operation-${width}.png`,fullPage:true});
        await save.click();
        await p.getByText(generation===1?"Somebody changed the settings meanwhile.":"Saved. It holds from now on.").waitFor();
        assert.equal(await toggle.isChecked(),false,"what was decided on the page stays there");
        assert.deepEqual(sent("operating/save").at(-1),{expected:generation,accepted:["ends/1"],
          policy:{generation,work:generation===1?{}:{work_sessions:5},files:{file_bytes:2**30},desktop:{enabled:false,targets:{d1:{idle_ms:1800000}}}}});
      }
      await p.getByRole("button",{name:"Let it try again…"}).click();
      await p.getByLabel(/If the password is still wrong/).check();
      await p.getByRole("button",{name:"Let it try again",exact:true}).click();
      await p.getByText("The account may try again.").waitFor();
      assert.deepEqual(sent("operating/release").at(-1),{expected:2,hold:"h1",accepted:["release/h1"]});
      await close(p);
    }
  });

  await t.test("capacity previews the generation and saves only the reviewed limits", async () => {
    const policy = {generation:1,total:10,browser_floor:1,desktop_floor:2,personal:4,personal_desktops:1,places:2};
    const line = {held:{alice:1},waiting:[{person:"bob",place:1,wait_ms:320,reason:"class_full"}]};
    const report = {policy,used:2,refused:1,last_reason:"class_full",browser:line,desktop:line,usage:null};
    start(model("capacity", {offers:["capacity"]}), {
      "GET capacity": () => [200,report],
      "POST capacity/preview": () => [200,report],
      "POST capacity/save": ({policy}) => { report.policy = {...policy,generation:2}; return [200,report]; },
    });
    const p = await open(PORTAL+"administration/capacity",{width:390});
    const save = p.getByRole("button",{name:"Save",exact:true});
    await p.getByLabel("Workers in total").fill("9");
    assert.ok(await save.isDisabled());
    await p.getByRole("button",{name:"Preview"}).click();
    await save.click();
    await p.getByText(/Generation 2/).waitFor();
    assert.deepEqual(sent("capacity/save"),[{expected:1,policy:{...policy,total:9}}]);
    assert.deepEqual(sent("capacity/preview"),sent("capacity/save"));
    assert.ok(await fits(p)); await close(p);
  });

  await t.test("the hub shows what a person can really use, in the four shared groups", async () => {
    const titles = ["Access & security", "Platform & network", "Lifecycle & recovery", "Operations & audit"];
    const cases = [
      [{}, ["HTTPS", "User Management", "Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Network", "Retention", "Backup & Restore", "Audit", "System Health", "Capacity", "Groups", "Application access", "Workspace status"]],
      [{ offers: ["retention", "backup", "health"] }, ["User Management", "Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Retention", "Backup & Restore", "Audit", "System Health", "Groups", "Application access", "Workspace status"]],
      [{ authority: "team", team: "lab", offers: [] }, ["User Management", "Password Management", "Multi-Factor Authentication", "Sessions", "Display timezone", "Audit", "Groups", "Workspace status"]],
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

  // A stand-in that decides like the server: a change needs the revision that is the current one, and what was previewed.
  function accounts() {
    const now = directory();
    let n = 1, tokens = 0;
    const bump = () => { now.revision = "u" + ++n; };
    const stale = [409, { error: "STALE", message: "Somebody changed the accounts meanwhile. Look at them again." }];
    const previews = new Map();
    const api = {
      "GET users": () => [200, structuredClone(now)], "GET network": () => [200, edge()],
      "POST users/preview": ({ draft }) => {
        if (draft.expectedRevision !== now.revision) return stale;
        const token = "t" + ++tokens;
        previews.set(token, JSON.stringify(draft));
        return [200, { allowed: true, blockers: [], consequences: ["The person signs in with this password and has to choose another one first."], expectedRevision: now.revision, draft, token, expiresAt: Date.now() + 60000 }];
      },
      "POST users/apply": ({ draft, previewToken }) => {
        if (draft.expectedRevision !== now.revision || previews.get(previewToken) !== JSON.stringify(draft)) return stale;
        if (draft.username === "taken") return [409, { error: "REFUSED", message: "This name was used before." }];
        const row = { id: draft.username, username: draft.username, roleRef: draft.roleRef, status: draft.status, mfaRequired: false, teamRef: draft.teamRef ?? null, featureRefs: draft.featureRefs, credentialRevision: "password-1", createdAt: "2026-12-28T03:38:00Z", lastSignInAt: null, note: "Has to change the initial password" };
        now.accounts = now.accounts.filter((a) => a.id !== draft.username);
        if (draft.operation !== "delete") now.accounts.push(row);
        bump();
        return [200, { applied: true, revision: now.revision, auditRef: "audit-9", accountId: draft.username, credentialRevision: "password-1" }];
      },
    };
    return { now, bump, api };
  }

  await t.test("users are added one after the other, whatever else was changed meanwhile, and nothing typed is lost", async () => {
    const { now, bump, api } = accounts();
    start(model("users"), api);
    const p = await open(PORTAL + "administration/users?new=lab");
    const form = () => p.getByRole("form", { name: "Add user" });
    const fill = async (name) => {
      await form().getByLabel("Username").fill(name);
      await form().getByLabel("First password").fill("given by an administrator");
      await form().getByLabel("Role").selectOption("team_admin");
      await form().getByLabel("Group", { exact: true }).selectOption("lab");
    };
    // Somebody made a group after this page was opened: the list is read again by itself, and the review comes at once.
    bump();
    await fill("test333");
    await form().getByRole("button", { name: "Review", exact: true }).click();
    await form().getByRole("heading", { name: "What happens" }).waitFor();
    assert.equal(sent("users/preview").length, 2);
    await shot(p, "users-review");
    // And again between the review and the last click: nothing is applied that was not looked at once more.
    bump();
    await form().getByRole("button", { name: "Create user" }).click();
    await p.getByText(/was changed just before\. Nothing of yours was saved yet/).waitFor();
    assert.ok(!now.accounts.some((a) => a.id === "test333"));
    assert.equal(await form().getByLabel("Username").inputValue(), "test333");
    await form().getByRole("button", { name: "Create user" }).click();
    await p.getByText(/test333 can sign in now/).waitFor();
    // The next one, in the same browser, right after one's own change.
    await p.getByRole("button", { name: "Add user" }).click();
    await fill("test334");
    await form().getByRole("button", { name: "Review", exact: true }).click();
    await form().getByRole("button", { name: "Create user" }).click();
    await p.getByText(/test334 can sign in now/).waitFor();
    assert.equal(sent("users/preview").at(-1).draft.expectedRevision, "u4");
    assert.ok(sent("users/preview").every((x) => !JSON.stringify(x).includes("given by")));
    // A name that is taken stays in the field, with the server's reason.
    await p.getByRole("button", { name: "Add user" }).click();
    await fill("taken");
    await form().getByRole("button", { name: "Review", exact: true }).click();
    await form().getByRole("button", { name: "Create user" }).click();
    await p.getByText("This name was used before.").waitFor();
    assert.equal(await form().getByLabel("Username").inputValue(), "taken");
    await close(p);
  });

  await t.test("a change somebody else made to the same user has to be looked at first, and nobody's change is lost", async () => {
    const { now, bump, api } = accounts();
    now.accounts.push({ id: "uat1", username: "uat1", roleRef: "member", status: "active", mfaRequired: true, teamRef: "lab", featureRefs: ["browser"], credentialRevision: "password-1", createdAt: "2026-12-26T00:00:00Z", lastSignInAt: null, note: "" });
    api["POST mfa/reset"] = () => { now.accounts.at(-1).mfaRequired = false; return [200, {}]; };
    start(model("users"), api);
    const p = await open(PORTAL + "administration/users?user=uat1", { width: 390 });
    const form = p.getByRole("form", { name: "Change uat1" });
    assert.match(await form.innerText(), /Created\s+2026-12-26 09:00:00 GMT\+9\s+Last sign-in\s+Not yet/);
    // The desktops are asked for with RDP only, and never as an endless list.
    assert.equal(await form.getByRole("group", { name: "Desktops for RDP" }).count(), 0);
    await form.getByRole("checkbox", { name: "RDP" }).check();
    const desktops = form.getByRole("group", { name: "Desktops for RDP" });
    await desktops.getByText("None chosen: RDP is on, and there is nothing it may open yet.").waitFor();
    await desktops.getByLabel("Find a desktop").fill("jump-7");
    assert.equal(await desktops.getByRole("checkbox").count(), 1);
    await desktops.getByRole("checkbox").check();
    await shot(p, "users-edit");
    now.accounts.at(-1).roleRef = "team_admin"; bump();
    await form.getByRole("button", { name: "Review changes" }).click();
    await p.getByText(/Somebody changed uat1 meanwhile: role\. Nothing of yours was saved/).waitFor();
    assert.equal(sent("users/preview").length, 1);
    assert.match(await form.innerText(), /Now\s+Group Administrator · lab · Active/);
    assert.ok(await form.getByRole("checkbox", { name: "RDP" }).isChecked());
    await form.getByLabel("Role").selectOption("team_admin");
    await form.getByRole("button", { name: "Review changes" }).click();
    await form.getByRole("button", { name: "Save changes" }).click();
    await p.getByText("The changes of uat1 are saved.").waitFor();
    assert.deepEqual(now.accounts.at(-1).featureRefs, ["browser", "rdp", "desktop:d7"]);
    // No answer to a change is not taken for a refusal, and not for a success.
    answers["POST users/apply"] = "lost";
    await form.getByLabel("Status").selectOption("disabled");
    await form.getByRole("button", { name: "Review changes" }).click();
    await form.getByRole("button", { name: "Save changes" }).click();
    await p.getByText(/it is not known whether this was done/).waitFor();
    assert.doesNotMatch(await p.locator("body").innerText(), /Not done/);
    assert.ok(await fits(p));
    await close(p);
  });

  await t.test("a change whose answer was cut off is asked about, and never sent a second time", async () => {
    const lines = (n) => Array.from({ length: n }, (_, i) => `https://a${i}.example`).join("\n");
    const start51 = async (given) => {
      start(json("fixtures/applications-empty.json"), given);
      const p = await open("/native-login/member/");
      await p.getByRole("button", { name: "Add application" }).first().click();
      await p.getByRole("button", { name: "Add several at once" }).click();
      return [p, p.getByRole("form", { name: "Add several applications" })];
    };
    // The answer comes broken, and then the server says that it is still busy, and then what became of it.
    let asked = 0;
    let [p, many] = await start51({
      "POST applications/add": ({ address }) => address === "https://a0.example" ? [502, "<html>bad gateway"] : [200, { id: "x", name: address.slice(8) }],
      "POST outcome": () => (asked++ ? [200, { state: "done", status: 200, answer: { id: "x", name: "a0.example" } }] : [200, { state: "running" }]),
    });
    await many.getByRole("textbox").fill(lines(51)); await many.getByRole("button", { name: "Add all" }).click();
    await p.getByText("All 51 were added.").waitFor({ timeout: 15_000 });
    assert.equal(sent("applications/add").length, 51, "each once, also the one without an answer");
    const [question] = sent("outcome"); assert.match(question.id, /^[0-9a-f-]{36}$/); assert.ok(Number.isInteger(question.age));
    await close(p);
    // One that never arrived is refused for certain; one nobody knows about stops the list, and the rest stays in the field.
    let known = true;
    [p, many] = await start51({
      "POST applications/add": ({ address }) => { known = address === "https://a0.example"; return known || address === "https://a2.example" ? [502, {}] : [200, { id: "x", name: address.slice(8) }]; },
      "POST outcome": () => [200, { state: known ? "never" : "unknown" }],
    });
    await many.getByRole("textbox").fill(lines(5)); await many.getByRole("button", { name: "Add all" }).click();
    await p.getByText("1 of 5 were added, and 2 were not tried.", { exact: false }).waitFor();
    assert.equal(await many.getByRole("textbox").inputValue(), [0, 2, 3, 4].map((i) => `https://a${i}.example`).join("\n"));
    assert.match(await many.innerText(), /a0\.example · This did not reach Reach\. Nothing was changed/);
    assert.match(await many.innerText(), /a2\.example · Reach did not answer, so it is not known/);
    assert.match(await many.innerText(), /a4\.example · Not tried/);
    await many.getByRole("textbox").fill(lines(201)); await many.getByRole("button", { name: "Add all" }).click();
    await p.getByText("These are 201 lines.", { exact: false }).waitFor(); assert.equal(sent("applications/add").length, 3);
    await close(p);
  });

  await t.test("a lost authenticator is taken away after asking, and the password is asked once for what weighs", async () => {
    let known = false;
    const { now, api } = accounts();
    now.accounts[0].mfaRequired = true;
    api["POST mfa/reset"] = () => known ? (now.accounts[0].mfaRequired = false, [200, {}]) : [428, { error: "CONFIRM_PASSWORD", message: "Confirm with your password." }];
    api["POST confirm"] = ({ password }) => (known = password === "right") ? [200, { confirmed: true }] : [403, { error: "WRONG_PASSWORD", message: "This is not your password." }];
    start(model("users"), api);
    const p = await open(PORTAL + "administration/users?user=root");
    const form = p.getByRole("form", { name: "Change root" });
    assert.match(await form.innerText(), /Created\s+Unknown/);
    assert.equal(await form.getByRole("button", { name: /^Delete/ }).count(), 0, "nobody deletes the account they are signed in with");
    const twice = async () => { await form.getByRole("button", { name: "Reset authenticator" }).click(); await form.getByRole("button", { name: "Reset authenticator" }).click(); };
    await twice();
    const box = p.locator("dialog[open]");
    await box.getByRole("button", { name: "Cancel" }).click();
    await p.getByText("Nothing was changed, because you did not confirm it with your password.").waitFor();
    await twice();
    await box.getByLabel("Your password").fill("wrong"); await box.getByRole("button", { name: "Confirm" }).click();
    await box.getByText("This is not your password.").waitFor();
    await box.getByLabel("Your password").fill("right"); await box.getByRole("button", { name: "Confirm" }).click();
    await p.getByText("The authenticator app of root was removed.").waitFor();
    assert.equal(sent("confirm").length, 2);
    assert.ok(calls.filter(([m]) => m === "POST").every(([, , , type]) => type === "application/json"));
    await p.getByText("What each role may do").click();
    assert.match(await p.locator("body").innerText(), /User[^]*Group Administrator[^]*Platform Administrator[^]*never gets? a user's sign-ins/i);
    assert.doesNotMatch(await p.locator(".reach-width").innerText(), /\bteam|\bmember\b/i);
    await shot(p, "users");
    await close(p);
  });

  const group = () => ({
    canManageGroups: true, name: "lab", created: "2026-12-26T00:00:00Z",
    capabilities: [{ ref: "browser", label: "Browser", description: "Web applications", on: true }, { ref: "rdp", label: "RDP", description: "Windows desktops", on: false }],
    people: [
      { id: "uat1", role: "User", status: "active", lastSignIn: "2026-12-28T03:00:00Z", desktops: ["at-secu-jumphost"],
        capabilities: [{ ref: "browser", label: "Browser", allowed: true, why: null }, { ref: "rdp", label: "RDP", allowed: false, why: "Off for the group" }],
        applications: [{ id: "s1", name: "example.com", address: "https://example.com", kind: "Web application", works: ["w1"] }],
        works: [{ id: "w1", label: "Research", generation: "18446744073709551615", client: "ChatGPT", started: "2026-12-28T03:38:00Z", lastUsed: "2026-12-28T03:40:00Z", browsers: [{ application: "example.com", control: "AI" }], desktops: [] }],
        clients: [{ id: "c1", label: "ChatGPT", host: "chatgpt.com", connected: "2026-12-28T03:30:00Z", lastUsed: null }] },
      { id: "uat2", role: "Group Administrator", status: "disabled", lastSignIn: null, desktops: [], capabilities: [], applications: [], works: [], clients: [] },
    ],
    history: [{ time: "2026-12-28T03:38:00Z", text: "uat1 was added", result: "Done" }],
  });

  await t.test("a group distinguishes an unreadable registry from an empty one and recovers", async () => {
    const now = group(), person = now.people[0], saved = person.applications;
    person.applications = null;
    start(model("groups"), { "GET groups": () => [200, now], "GET network": () => [200, edge()] });
    const p = await open(PORTAL + "administration/groups?group=lab");
    const row = p.locator('[data-person="uat1"]');
    await row.locator("summary").click();
    assert.match(await row.innerText(), /applications not known now[^]*They cannot be read just now/);
    person.applications = saved;
    await p.reload();
    await row.locator("summary").click();
    assert.match(await row.innerText(), /1 application[^]*https:\/\/example.com/);
    assert.doesNotMatch(await row.innerText(), /not known now/);
    await close(p);
  });

  await t.test("a group holds its users, and under each user what is theirs", async () => {
    for (const [width, scheme] of [[390, "light"], [1280, "dark"]]) {
      const now = group();
      start(model("groups"), {
        "GET groups": (_, query) => { assert.equal(query.get("group"), "lab"); return [200, now]; }, "GET network": () => [200, edge()],
        "POST groups/capability": (v) => { now.capabilities.find((c) => c.ref === v.capability).on = v.on; return [200, { changed: true }]; },
        "POST groups/end-work": () => { now.people[0].works = []; return [200, { changed: true }]; },
        "POST groups/disconnect": () => [409, { error: "REFUSED", message: "This is not there any more. The page shows how it is now." }],
      });
      const p = await open(PORTAL + "administration/groups?group=lab", { width, scheme });
      const person = p.locator('[data-person="uat1"]');
      await person.locator("summary").click();
      const text = await person.innerText();
      for (const part of [/RDP: no · Off for the group/, /example\.com · Web application · https:\/\/example\.com\s+Open in Research/, /ChatGPT · started 2026-12-28 12:38:00 GMT\+9/, /connected 2026-12-28 12:30:00 GMT\+9 · last used not yet/, /They are not users/]) assert.match(text, part);
      const all = await p.locator(".reach-width").innerText();
      assert.match(all, /History[^]*2026-12-28 12:38:00 GMT\+9/);
      assert.doesNotMatch(all, /1970|\bUTC\b|\bteam|\bmember\b/i);
      assert.ok(await fits(p));
      await shot(p, "group-" + scheme);
      await p.getByRole("button", { name: "Turn RDP on" }).click();
      await p.getByText("RDP is on for lab.").waitFor();
      await person.getByRole("button", { name: "Disconnect" }).click(); await person.getByRole("button", { name: "Disconnect" }).click();
      await p.getByText("This is not there any more. The page shows how it is now.").waitFor();
      await person.getByRole("button", { name: "End Work" }).click(); await person.getByRole("button", { name: "End Work" }).click();
      await p.getByText("The Work “Research” of uat1 has ended.").waitFor();
      assert.deepEqual(sent("groups/end-work"), [{ group: "lab", person: "uat1", work: "w1", generation: "18446744073709551615" }]);
      assert.ok(await fits(p));
      await close(p);
    }
  });

  await t.test("groups are made and, when nobody is in them, deleted with the list as it is now", async () => {
    const { now, bump, api } = accounts();
    const list = [{ name: "lab", people: 2 }];
    start(model("groups"), { ...api, "GET groups": () => [200, { canManageGroups: true, groups: list }],
      "POST groups/create": (v) => { if (v.expectedRevision !== now.revision) return [409, { error: "STALE", message: "" }]; list.push({ name: v.name, people: 0 }); bump(); return [200, {}]; },
      "POST groups/delete": (v) => { if (v.expectedRevision !== now.revision) return [409, { error: "STALE", message: "" }]; list.pop(); bump(); return [200, {}]; } });
    const p = await open(PORTAL + "administration/groups", { width: 390 });
    bump();
    await p.getByLabel("Name").fill("ops"); await p.getByRole("button", { name: "Create group" }).click();
    await p.getByText(/The group ops exists now/).waitFor();
    assert.equal(await p.getByRole("button", { name: "Delete group" }).count(), 1);
    await shot(p, "groups");
    await p.getByRole("button", { name: "Delete group" }).click(); await p.getByRole("button", { name: "Delete group" }).click();
    await p.getByText("The group ops was deleted.").waitFor();
    assert.ok(await fits(p));
    await close(p);
  });

  await t.test("a timezone is found by city, country and ID, and what is chosen is never taken for a result", async () => {
    const zones = { userTimezone: null, platformDefaultTimezone: "Asia/Seoul" };
    const state = () => [200, { revision: "z" + JSON.stringify(zones).length, value: { ...zones, resolvedTimezone: zones.userTimezone ?? zones.platformDefaultTimezone } }];
    start(model("timezone"), { "GET network": () => [200, edge()], "GET timezone": state, "POST timezone": (v) => { zones[v.scope === "personal" ? "userTimezone" : "platformDefaultTimezone"] = v.timezone; return state(); } });
    const p = await open(PORTAL + "administration/timezone", { width: 390, scheme: "light" });
    const results = p.getByRole("option");
    for (const label of ["Your timezone", "System timezone"]) {
      const field = p.getByRole("combobox", { name: label });
      const chosen = p.locator(".reach-zone").filter({ has: field }).getByTestId("chosen-zone");
      for (const [typed, first] of [["japan", "Asia/Tokyo"], ["JAPAN", "Asia/Tokyo"], ["tokyo", "Asia/Tokyo"], ["일본", "Asia/Tokyo"], ["도쿄", "Asia/Tokyo"], ["Osaka", "Asia/Tokyo"], ["asia/tokyo", "Asia/Tokyo"], ["한국", "Asia/Seoul"], ["서울", "Asia/Seoul"], ["new york", "America/New_York"], ["뉴욕", "America/New_York"], ["san francisco", "America/Los_Angeles"], ["utc", "UTC"]]) {
        await field.fill(typed);
        assert.match(await results.first().innerText(), new RegExp("^" + first), typed);
        assert.match(await chosen.innerText(), /Asia\/Seoul/, "searching changes no choice");
        if (first === "Asia/Tokyo") assert.equal(await results.filter({ hasText: "Asia/Seoul" }).count(), 0, "the kept choice is not a result");
      }
      await field.fill("nowhere at all");
      await p.getByText(/No timezone matches “nowhere at all”/).waitFor();
      assert.equal(await results.count(), 0);
      await field.fill("");
      assert.ok(await results.count() > 30);
      await field.press("Escape");
      assert.equal(await results.count(), 0);
    }
    const save = (label) => p.locator("section").filter({ has: p.getByRole("combobox", { name: label }) }).last().getByRole("button", { name: "Save", exact: true });
    assert.ok(await save("Your timezone").isDisabled(), "nothing is chosen yet");
    const mine = p.getByRole("combobox", { name: "Your timezone" });
    await mine.fill("japan");
    await shot(p, "timezone-search");
    await mine.press("Enter");
    assert.match(await p.getByTestId("chosen-zone").first().innerText(), /Asia\/Tokyo\s+Japan · GMT\+09:00/);
    await save("Your timezone").click();
    await p.getByText(/Your times are shown in Asia\/Tokyo now/).waitFor();
    assert.match(await p.getByTestId("chosen-zone").last().innerText(), /Asia\/Seoul/);
    await mine.click();
    assert.match(await results.first().innerText(), /System default \(Asia\/Seoul\)/);
    await results.first().click();
    await save("Your timezone").click();
    await p.getByText(/Your times are shown in Asia\/Seoul now/).waitFor();
    // The one for everybody works the same way: choose, then save. A choice alone changes nothing.
    assert.ok(await save("System timezone").isDisabled());
    const all = p.getByRole("combobox", { name: "System timezone" });
    await all.fill("new york");
    await all.press("Enter");
    assert.equal(sent("timezone").length, 2);
    await save("System timezone").click();
    await p.getByText(/America\/New_York is what everybody sees/).waitFor();
    assert.ok(await save("System timezone").isDisabled());
    assert.deepEqual(sent("timezone").map(({ scope, timezone }) => [scope, timezone]), [["personal", "Asia/Tokyo"], ["personal", null], ["platform", "America/New_York"]]);
    assert.ok(await fits(p));
    await close(p);
  });

  await t.test("an application is added in one place, by its type, and an address that is not accepted says why", async () => {
    const page = json("fixtures/applications-empty.json");
    const taken = "https://a.example is registered already as “a.example”.";
    start(page, {
      "POST applications/add": (v) => v.address.includes("a.example") ? [409, { error: "REFUSED", message: taken }] : v.kind === "dp" && !v.account ? [400, { error: "INVALID", message: "Enter the name of your account on the DP, without spaces." }] : [200, { id: "site-new", name: v.address.replace("https://", "") }],
    });
    for (const [width, scheme] of [[390, "light"], [1280, "dark"]]) {
      calls = [];
      const p = await open("/native-login/member/", { width, scheme });
      await shot(p, "applications-empty-" + scheme);
      assert.equal(await p.getByRole("button", { name: "Add application" }).count(), 1);
      assert.equal(await p.locator("textarea").count(), 0);
      await p.getByRole("button", { name: "Add application" }).click();
      const form = p.getByRole("form", { name: "Add application" });
      assert.equal(await form.getByLabel("Your account on the DP").count(), 0);
      await form.getByRole("textbox", { name: "Address" }).fill("https://a.example/");
      await form.getByRole("button", { name: "Add application" }).click();
      await p.getByText(taken).waitFor();
      assert.equal(await form.getByRole("textbox", { name: "Address" }).inputValue(), "https://a.example/");
      await p.getByRole("radio", { name: /Stellar Cyber DP/ }).check();
      const heights = await form.locator("input.dr-input").evaluateAll((all) => all.map((x) => [x.tagName, x.offsetHeight, x.offsetWidth]));
      assert.equal(new Set(heights.map(String)).size, 1, "every field has one height and one width");
      await shot(p, "applications-add-" + scheme);
      await form.getByRole("button", { name: "Add several at once" }).click();
      const many = p.getByRole("form", { name: "Add several applications" });
      await many.getByRole("textbox").fill("https://b.example\nhttps://a.example\nhttps://dp.example ann\nhttps://c.example one two");
      await many.getByRole("button", { name: "Add all" }).click();
      await p.getByText("2 of 4 were added.", { exact: false }).waitFor();
      assert.equal(await many.getByRole("textbox").inputValue(), "https://a.example\nhttps://c.example one two");
      assert.match(await many.innerText(), /https:\/\/dp\.example ann · Added as dp\.example/);
      assert.ok(await fits(p));
      await shot(p, "applications-several-" + scheme);
      await many.getByRole("button", { name: "Show my applications" }).click();
      await p.getByRole("button", { name: "Add application" }).click();
      await p.getByRole("radio", { name: /Stellar Cyber DP/ }).check();
      await form.getByRole("textbox", { name: "DP address" }).fill("https://dp.example"); await form.getByLabel("Your account on the DP").fill("ann");
      await form.getByRole("button", { name: "Add application" }).click();
      await p.waitForURL(/\/native-login\/member\/\?app=site-new$/);
      assert.deepEqual(sent("applications/add").at(-1), { kind: "dp", address: "https://dp.example", account: "ann", name: "" });
      await close(p);
    }
  });

  const PIN = "ab12".repeat(16), OTHER = "cd34".repeat(16);
  const desk = { id: "d1", name: "Lab desk", host: "10.0.0.5", port: 3389, certificate: PIN, managed: true, outside: false };
  const desktops = (more = {}) => ({ offered: true, allowed: true, mine: [], mayRegister: false, ...more });
  const administrator = { mayRegister: true, registered: [desk, { ...desk, id: "d2", name: "File desk", managed: false }], networks: ["10.0.0.0/8"] };

  await t.test("another sign-in in this tab cannot inherit a desktop draft even with the same display name", async () => {
    start(json("fixtures/applications-empty.json"), {
      "GET desktops": () => [200, desktops(administrator)],
      "POST desktops/check": () => [409, { error: "OUTSIDE", message: "Outside.", hint: "192.0.2.7" }],
      "GET desktop-networks": () => [200, { networks: [], outside: [] }],
      "GET network": () => [200, edge()],
    });
    const p = await open("/native-login/member/?add=desktop");
    const form = p.getByRole("form", { name: "Register a desktop" });
    await form.getByLabel("Name", { exact: true }).fill("Private desk");
    await form.getByLabel("Host name or IP address").fill("192.0.2.7");
    await form.getByRole("button", { name: "Check the desktop" }).click();
    page = model("desktop-networks", { offers: ["network", "desktops"] });
    await form.getByRole("button", { name: "Allow this network" }).click();
    await p.waitForURL(/administration\/desktop-networks$/);
    assert.equal(await p.getByLabel("Address or network").inputValue(), "192.0.2.7");
    signIn = "second";
    page = json("fixtures/applications-empty.json");
    await p.goto(base + "/native-login/member/?add=desktop");
    assert.equal(await form.getByLabel("Name", { exact: true }).inputValue(), "");
    assert.equal(await form.getByLabel("Host name or IP address").inputValue(), "");
    await close(p);
  });

  await t.test("a Platform Administrator registers a desktop by looking at it first, on a phone and on a desktop", async () => {
    const outside = "192.0.2.1 is outside the networks this Reach may open desktops in.";
    for (const [width, scheme] of [[390, "light"], [390, "dark"], [1280, "light"], [1280, "dark"]]) {
      let answers = 0;
      start(json("fixtures/applications-empty.json"), {
        "GET desktops": () => [200, desktops(administrator)],
        "POST desktops/check": ({ host }) => host === "192.0.2.1" ? [409, { error: "REFUSED", message: outside }] : [200, { certificate: ++answers > 1 ? OTHER : PIN, subject: "CN=desk", notAfter: "2027-06-01T00:00:00Z" }],
        "POST desktops/add": () => [200, { id: "d9", name: "Desk" }],
      });
      const p = await open("/native-login/member/", { width, scheme });
      await p.getByRole("button", { name: "Add application" }).click();
      const types = p.getByRole("group", { name: "Type" });
      assert.deepEqual(await types.locator("strong").allInnerTexts(), ["Web application", "Stellar Cyber DP", "Remote Desktop (RDP)"]);
      await types.getByRole("radio", { name: /Remote Desktop/ }).check();
      const form = p.getByRole("form", { name: "Register a desktop" });
      assert.equal(await form.getByLabel("Port").inputValue(), "3389");
      await form.getByLabel("Name", { exact: true }).fill("Desk");
      const host = form.getByLabel("Host name or IP address");
      await host.fill("192.0.2.1");
      await form.getByRole("button", { name: "Check the desktop" }).click();
      await p.getByText(outside).waitFor();
      assert.equal(await host.inputValue(), "192.0.2.1", "nothing typed is lost");
      await host.fill("desk.lab");
      await form.getByRole("button", { name: "Check the desktop" }).click();
      await form.getByText("The desktop answers", { exact: true }).waitFor();
      assert.match(await form.innerText(), /ab12ab12 ab12ab12/);
      assert.equal(sent("desktops/add").length, 0, "looking registers nothing");
      assert.ok(await fits(p));
      await shot(p, "desktop-register-" + scheme);
      // What was accepted belongs to the address it was read from.
      await form.getByLabel("Port").fill("3390");
      assert.equal(await form.getByRole("button", { name: "Accept and register" }).count(), 0);
      await form.getByRole("button", { name: "Check the desktop" }).click();
      await form.getByRole("button", { name: "Accept and register" }).click();
      await p.waitForURL(/\/native-login\/member\/\?app=desktop-d9$/);
      assert.deepEqual(sent("desktops/check").at(-1), { host: "desk.lab", port: 3390 });
      assert.deepEqual(sent("desktops/add"), [{ name: "Desk", host: "desk.lab", port: 3390, certificate: OTHER }]);
      await close(p);
    }
  });

  await t.test("a network that is not allowed is allowed on the way, and the desktop goes on with what was entered", async () => {
    const outside = "192.0.2.7 is outside the networks Remote Desktop is allowed in.";
    for (const [width, scheme] of [[390, "light"], [390, "dark"], [1280, "light"], [1280, "dark"]]) {
      let allowed = false;
      const applications = json("fixtures/applications-empty.json"), networks = model("desktop-networks", { offers: ["network", "desktops"] });
      const rows = () => [{ network: "10.0.0.0/8", desktops: ["File desk"] }, ...(allowed ? [{ network: "192.0.2.7/32", desktops: [] }] : [])];
      start(applications, {
        "GET network": () => [200, edge()],
        "GET desktops": () => [200, desktops(administrator)],
        "GET desktop-networks": () => [200, { networks: rows(), outside: [] }],
        "POST desktops/check": () => allowed ? [200, { certificate: PIN, subject: "CN=desk", notAfter: null }] : [409, { error: "OUTSIDE", message: outside, hint: "192.0.2.7" }],
        "POST desktop-networks/add": ({ network }) => { if (network === "192.0.2.7/33") return [400, { error: "INVALID", message: "This is neither an IP address nor a network." }]; allowed = true; return [200, { network: "192.0.2.7/32", desktops: [], sessions: 0, warning: null }]; },
      });
      const p = await open("/native-login/member/", { width, scheme });
      await p.getByRole("button", { name: "Add application" }).click();
      await p.getByRole("radio", { name: /Remote Desktop/ }).check();
      const form = p.getByRole("form", { name: "Register a desktop" });
      await form.getByLabel("Name", { exact: true }).fill("Desk");
      await form.getByLabel("Host name or IP address").fill("192.0.2.7");
      await form.getByLabel("Port").fill("3390");
      await form.getByRole("button", { name: "Check the desktop" }).click();
      await form.getByText(outside).waitFor();
      await shot(p, "desktop-outside-" + scheme);
      assert.ok(await fits(p));
      page = networks;
      await form.getByRole("button", { name: "Allow this network" }).click();
      await p.waitForURL(/administration\/desktop-networks$/);
      const allow = p.getByRole("form", { name: "Allow a network" }), field = allow.getByLabel("Address or network");
      assert.equal(await field.inputValue(), "192.0.2.7", "the address is there already");
      await p.getByText("File desk").waitFor();
      await field.fill("192.0.2.7/33");
      await allow.getByRole("button", { name: "Allow" }).click();
      await p.getByText(/neither an IP address/).waitFor();
      assert.equal(await field.inputValue(), "192.0.2.7/33", "nothing typed is lost");
      await field.fill("192.0.2.7");
      await allow.getByRole("button", { name: "Allow" }).click();
      await p.getByText("192.0.2.7/32 is allowed. It holds now; nothing was restarted.").waitFor();
      assert.ok(await fits(p));
      await shot(p, "desktop-networks-added-" + scheme);
      page = applications;
      await p.getByRole("button", { name: "Go on with the desktop" }).click();
      await form.waitFor();
      assert.deepEqual([await form.getByLabel("Name", { exact: true }).inputValue(), await form.getByLabel("Host name or IP address").inputValue(), await form.getByLabel("Port").inputValue()], ["Desk", "192.0.2.7", "3390"]);
      await form.getByRole("button", { name: "Check the desktop" }).click();
      await form.getByRole("button", { name: "Accept and register" }).waitFor();
      // It is taken up once. A page that is opened later begins empty.
      await p.goto(base + "/native-login/member/?add=desktop");
      await form.waitFor();
      assert.equal(await form.getByLabel("Name", { exact: true }).inputValue(), "");
      await close(p);
    }
  });

  await t.test("an application that is not allowed yet is allowed on the way, by network, name and certificate", async () => {
    const seen = { address: "dp.lab:443", reached: "192.0.2.9", subject: "CN=dp.lab", issuer: "CN=dp.lab", names: ["dp.lab"], notBefore: "2026-01-01T00:00:00.000Z", notAfter: "2027-01-01T00:00:00.000Z", certificate: PIN, trusted: false, namesIt: true, approved: null };
    const none = { applications: [], people: 0, browsers: 0, review: "seen" };
    for (const [width, scheme] of [[390, "light"], [390, "dark"], [1280, "light"], [1280, "dark"]]) {
      const steps = [
        { error: "NAME_OUTSIDE", message: "dp.lab is not among the names applications may have.", hint: "dp.lab" },
        { error: "NETWORK_OUTSIDE", message: "https://dp.lab leads to 192.0.2.9, which is outside the networks applications may lie in.", hint: "192.0.2.9" },
        { error: "CERTIFICATE_OUTSIDE", message: "No authority this server trusts vouches for the certificate of https://dp.lab.", hint: "https://dp.lab" },
      ];
      const state = { readable: true, networks: [{ value: "10.0.0.0/8", applications: ["files.lab"] }], names: [{ value: "*.example", applications: [] }], certificates: [], outside: [] };
      const applications = json("fixtures/applications-empty.json"), access = model("application-access", { offers: ["network"] });
      start(applications, {
        "GET network": () => [200, edge()],
        "GET application-access": () => [200, structuredClone(state)],
        "POST applications/add": () => steps.length ? [409, steps[0]] : [200, { id: "a1", name: "Lab DP" }],
        "POST application-access/preview-add-name": () => [200, none],
        "POST application-access/add-name": ({ value }) => { steps.shift(); state.names.push({ value, applications: [] }); return [200, { ...none, value, warning: null }]; },
        "POST application-access/add-network": ({ value }) => { if (value === "10.0.0.1/8") return [400, { error: "INVALID", message: "10.0.0.1/8 is an address inside the network 10.0.0.0/8." }]; steps.shift(); state.networks.push({ value: value + "/32", applications: [] }); return [200, { ...none, value: value + "/32", warning: null }]; },
        "POST application-access/look": () => [200, seen],
        "POST application-access/preview-approve": () => [200, none],
        "POST application-access/approve": ({ certificate }) => { assert.equal(certificate, PIN); steps.shift(); state.certificates.push({ address: seen.address, key: "sha256//key", applications: [] }); return [200, { ...none, value: seen.address, warning: null }]; },
      });
      const p = await open("/native-login/member/", { width, scheme });
      await p.getByRole("button", { name: "Add application" }).click();
      const form = p.getByRole("form", { name: "Add application" });
      await p.getByRole("radio", { name: /Stellar Cyber DP/ }).check();
      await form.getByLabel("DP address").fill("https://dp.lab");
      await form.getByLabel("Your account on the DP").fill("jane");
      await form.getByLabel("Name (optional)").fill("Lab DP");
      const goes = async (button) => {
        page = access;
        await form.getByRole("button", { name: button }).click();
        await p.waitForURL(/administration\/application-access$/);
        await p.getByText("files.lab").waitFor();
        assert.ok(await fits(p));
      };
      const back = async () => {
        page = applications;
        await p.getByRole("button", { name: "Go on with the application" }).click();
        await form.waitFor();
        assert.deepEqual([await form.getByLabel("DP address").inputValue(), await form.getByLabel("Your account on the DP").inputValue(), await form.getByLabel("Name (optional)").inputValue()], ["https://dp.lab", "jane", "Lab DP"]);
        await form.getByRole("button", { name: "Add application" }).click();
      };
      await form.getByRole("button", { name: "Add application" }).click();
      await form.getByText("not among the names").waitFor();
      assert.ok(await fits(p));
      await goes("Allow this name");
      const name = p.getByRole("form", { name: "Allow a name" });
      assert.equal(await name.getByLabel("Host name").inputValue(), "dp.lab");
      await name.getByRole("button", { name: "Allow name" }).click();
      await p.getByText("No registered application is affected.").waitFor();
      assert.equal(sent("application-access/add-name").length, 0, "looking changes nothing");
      await p.locator('form[aria-label="Allow name"]').getByRole("button", { name: "Allow name" }).click();
      await p.getByText("dp.lab is allowed. It holds now; nothing was restarted.").waitFor();
      await back();
      await form.getByText("which is outside the networks").waitFor();
      await shot(p, "application-outside-" + scheme);
      await goes("Allow this network");
      const network = p.getByRole("form", { name: "Allow a network" }), field = network.getByLabel("Address or network");
      assert.equal(await field.inputValue(), "192.0.2.9");
      await field.fill("10.0.0.1/8"); await network.getByRole("button", { name: "Allow network" }).click();
      await p.getByText("inside the network 10.0.0.0/8").waitFor();
      assert.equal(await field.inputValue(), "10.0.0.1/8", "nothing typed is lost");
      await field.fill("192.0.2.9"); await network.getByRole("button", { name: "Allow network" }).click();
      await p.getByText("192.0.2.9/32 is allowed. It holds now; nothing was restarted.").waitFor();
      await back();
      await form.getByText("vouches for the certificate").waitFor();
      await goes("Look at the certificate");
      await p.getByRole("form", { name: "Look at a certificate" }).getByRole("button", { name: "Look at the certificate" }).click();
      const certificate = p.getByRole("region", { name: "Certificate of dp.lab:443" });
      await certificate.getByText("The server itself").waitFor();
      assert.ok(await fits(p));
      await shot(p, "application-certificate-" + scheme);
      await certificate.getByRole("button", { name: "Approve this certificate" }).click();
      await certificate.getByText("No registered application is affected.").waitFor();
      assert.equal(sent("application-access/approve").length, 0);
      await certificate.getByRole("button", { name: "Approve this certificate" }).click();
      await p.getByText("The certificate of dp.lab:443 is approved. It holds now; nothing was restarted.").waitFor();
      assert.deepEqual(sent("application-access/approve"), [{ address: "https://dp.lab:443", certificate: PIN, review: "seen" }]);
      await back();
      await p.waitForURL(/\?app=a1$/);
      await close(p);
    }
  });

  await t.test("what applications are allowed is taken away only as it was shown", async () => {
    for (const [width, scheme] of [[390, "dark"], [1280, "light"]]) {
      let looks = 0;
      const state = { readable: true, networks: [{ value: "10.0.0.0/8", applications: ["dp.lab", "files.lab"] }], names: null, certificates: [{ address: "dp.lab:443", key: "sha256//key", applications: ["dp.lab"] }], outside: [] };
      const takes = { applications: ["dp.lab", "files.lab"], people: 2, browsers: 1 };
      start(model("application-access", { offers: ["network"] }), {
        "GET network": () => [200, edge()],
        "GET application-access": () => [200, structuredClone(state)],
        "POST application-access/preview-remove-network": () => [200, { ...takes, review: "seen-" + looks++ }],
        "POST application-access/remove-network": ({ review }) => { if (review !== "seen-1") return [409, { error: "STALE", message: "What this takes away is different now. Nothing was changed. Look at it again." }]; state.networks = []; state.outside = takes.applications; return [200, { ...takes, value: "10.0.0.0/8", warning: null }]; },
        "POST application-access/preview-withdraw": () => [200, { applications: ["dp.lab"], people: 1, browsers: 0, review: "seen" }],
        "POST application-access/withdraw": () => { state.certificates = []; return [200, { applications: ["dp.lab"], people: 1, browsers: 0, value: "dp.lab:443", warning: "A browser that was open could not be closed yet." }]; },
      });
      const p = await open("/native-login/member/portal/administration/application-access", { width, scheme });
      await p.getByRole("button", { name: "Remove 10.0.0.0/8" }).click();
      const remove = p.getByRole("form", { name: "Remove 10.0.0.0/8" });
      await remove.getByText(/dp\.lab, files\.lab cannot be opened any more, by the 2 people who registered them\. They stay registered, and saved sign-ins are kept\. 1 open browser ends\./).waitFor();
      assert.ok(await fits(p));
      await shot(p, "application-access-remove-" + scheme);
      await remove.getByRole("button", { name: "Remove 10.0.0.0/8" }).click();
      await p.getByText("What this takes away is different now.", { exact: false }).waitFor();
      await remove.getByRole("button", { name: "See what changes" }).click();
      await remove.getByRole("button", { name: "Remove 10.0.0.0/8" }).click();
      await p.getByText(/10\.0\.0\.0\/8 is not allowed any more, and 1 open browser ended/).waitFor();
      await p.getByText(/Registered, but not allowed/).waitFor();
      await p.getByRole("button", { name: "Withdraw dp.lab:443" }).click();
      await p.getByRole("form", { name: "Withdraw the approval of dp.lab:443" }).getByRole("button", { name: /^Withdraw/ }).click();
      await p.getByText("A browser that was open could not be closed yet.").waitFor();
      state.readable = false;
      await p.reload();
      await p.getByText("cannot be read", { exact: false }).waitFor();
      assert.ok(await p.getByRole("button", { name: "Allow network" }).isDisabled());
      await close(p);
    }
    // Who does not administer the server has no such task.
    start(model("hub", { authority: "team", team: "lab", offers: [] }), { "GET network": () => [200, edge()] });
    const p = await open("/native-login/member/portal/administration");
    await p.getByText("Workspace status").first().waitFor();
    assert.equal(await p.getByText("Application access").count(), 0);
    await close(p);
  });

  await t.test("somebody who changed the group adds the applications of before again, and only the ones they want", async () => {
    const row = (kind, name, account = "") => ({ kind, address: `https://${name}.example`, account, name, group: "Lab" });
    for (const [width, scheme] of [[390, "light"], [1280, "dark"]]) {
      let rows = [row("web", "crm"), row("dp", "dp", "ann"), row("web", "old")];
      start(json("fixtures/applications-empty.json"), {
        "GET former-applications": () => [200, { applications: rows }],
        "POST applications/add": ({ name }) => { if (name === "dp" && rows.length === 3) { rows = rows.filter((r) => r.name !== "crm"); return [409, { error: "REFUSED", message: "https://dp.example does not answer over HTTPS." }]; } return [200, { id: "a1", name }]; },
      });
      const p = await open("/native-login/member/", { width, scheme });
      await p.getByRole("button", { name: "Add application" }).click();
      const before = p.getByRole("region", { name: "From your former group" });
      await before.getByRole("checkbox", { name: /old/ }).uncheck();
      assert.ok(await fits(p));
      await shot(p, "applications-former-" + scheme);
      await before.getByRole("button", { name: "Add 2 here" }).click();
      await before.getByText("Not added: dp: https://dp.example does not answer over HTTPS.").waitFor();
      assert.deepEqual(sent("applications/add"), [{ kind: "web", address: "https://crm.example", account: "", name: "crm" }, { kind: "dp", address: "https://dp.example", account: "ann", name: "dp" }]);
      assert.equal(await before.getByRole("checkbox", { name: /crm/ }).count(), 0, "what was added is not offered again");
      // The address is the one it was: only the page that opens again says that it went there.
      await Promise.all([p.waitForEvent("load"), before.getByRole("button", { name: "Add 1 here" }).click()]);
      assert.equal(p.url(), base + "/native-login/member/");
      await close(p);
    }
  });

  await t.test("a backup is tried out, and after a recovery everybody waits to be let in", async () => {
    const review = [{ id: "ann", disabled: false, administrator: false, engines_off: [], mfa: true }, { id: "left", disabled: true, administrator: true, engines_off: [], mfa: false }];
    for (const [width, scheme] of [[390, "light"], [1280, "dark"]]) {
      const backup = { id: "b1", created: "2026-12-29T01:00:00.000Z", actor: "root", kind: "manual", bytes: 5, files: 3, exported: null, trial_restored: null };
      const state = { contents: [], backups: [backup], limit: 50, waiting: false, directory: "/srv/backups", lastRestore: null, restore: null, recovery_review: [...review] };
      let sound = false;
      start(model("backup"), {
        "GET network": () => [200, edge()],
        "GET backup": () => [200, structuredClone(state)],
        "POST backup/trial": () => { if (!sound) return [409, { error: "REFUSED", message: "Trial restore failed." }]; backup.trial_restored = Date.parse("2026-12-29T02:00:00Z"); return [200, state]; },
        "POST backup/review": ({ id }) => { state.recovery_review = state.recovery_review.filter((a) => a.id !== id); return [200, state]; },
      });
      const p = await open(PORTAL + "administration/backup", { width, scheme });
      await p.getByText("Not tried out, never downloaded").waitFor();
      await p.getByRole("button", { name: "Try out" }).click();
      await p.getByText("Trial restore failed.").waitFor();
      sound = true;
      await p.getByRole("button", { name: "Try out" }).click();
      await p.getByText("The backup can be restored.", { exact: false }).waitFor();
      await p.getByText(/^Tried out .*never downloaded$/).waitFor();
      assert.ok(await fits(p));
      await shot(p, "backup-review-" + scheme);
      await p.getByRole("button", { name: "Let left in" }).click();
      await p.getByText("left stays disabled until you enable the account under Users.").waitFor();
      assert.equal(sent("backup/review").length, 0);
      await p.getByRole("group", { name: "Let left in" }).getByRole("button", { name: "Let left in" }).click();
      await p.getByText("left was let in.").waitFor();
      assert.deepEqual(sent("backup/review"), [{ id: "left" }]);
      assert.equal(await p.getByRole("button", { name: "Let ann in" }).count(), 1);
      await close(p);
    }
  });

  await t.test("sealed records of changes are deleted by age, and never those without an outcome", async () => {
    const rule = { enabled: false, days: 365 };
    const changes = { active: 3, uncertain: 1, archived_segments: 2, archived_bytes: 4096 };
    start(model("retention"), {
      "GET network": () => [200, edge()],
      "GET retention": () => [200, { policy: { audit: rule, backups: rule }, due: { audit: 0, backups: 0 }, held: { audit: 1, backups: 1 }, least: { audit: 30, backups: 7 }, last: null, changes }],
      "POST retention/archive": () => [200, { deleted: 1 }],
    });
    const p = await open(PORTAL + "administration/retention", { width: 390 });
    await p.getByText("3 records, 1 without a known outcome").waitFor();
    const field = p.getByLabel("Delete sealed parts older than days"), ask = p.getByRole("button", { name: "Delete old sealed parts" });
    await field.fill("29"); assert.ok(await ask.isDisabled());
    await field.fill("90"); await ask.click();
    await p.getByRole("group", { name: "Delete old sealed parts" }).getByRole("button", { name: "Delete old sealed parts" }).click();
    await p.getByText("1 sealed part was deleted.").waitFor();
    const [{ before_seconds }] = sent("retention/archive");
    assert.ok(Math.abs(Date.now() / 1000 - 90 * 86400 - before_seconds) < 60);
    assert.ok(await fits(p));
    await shot(p, "retention-changes");
    await close(p);
  });

  await t.test("a network is changed and removed after what goes with it was shown", async () => {
    const wide = { network: "10.0.0.0/8", desktops: ["Lab desk", "File desk"] }, one = { network: "192.0.2.7/32", desktops: [] };
    for (const [width, scheme] of [[390, "light"], [1280, "dark"]]) {
      let rows = [wide, one], lost = [], looks = 0;
      start(model("desktop-networks", { offers: ["network", "desktops"] }), {
        "GET network": () => [200, edge()],
        "GET desktop-networks": () => [200, { networks: rows, outside: lost }],
        "POST desktop-networks/preview-remove": ({ network }) => [200, network === wide.network ? { desktops: wide.desktops, sessions: 2, review: "seen-" + looks++ } : { desktops: [], sessions: 0, review: "seen" }],
        "POST desktop-networks/remove": ({ review }) => { if (review !== "seen-1") return [409, { error: "STALE", message: "What this takes away is different now. Nothing was changed. Look at it again." }]; rows = [one]; lost = wide.desktops; return [200, { network: wide.network, desktops: wide.desktops, sessions: 2, warning: null }]; },
        "POST desktop-networks/preview-change": ({ network }) => network === "nonsense" ? [400, { error: "INVALID", message: "This is neither an IP address nor a network." }] : [200, { desktops: [], sessions: 0, review: "seen" }],
        "POST desktop-networks/change": ({ network }) => { rows = [wide, { network, desktops: [] }]; return [200, { network, desktops: [], sessions: 0, warning: null }]; },
      });
      const p = await open("/native-login/member/portal/administration/desktop-networks", { width, scheme });
      await p.getByRole("button", { name: "Change 192.0.2.7/32" }).click();
      const change = p.getByRole("form", { name: "Change 192.0.2.7/32" });
      const field = change.getByLabel(/New network instead/);
      await field.fill("nonsense"); await change.getByRole("button", { name: "See what changes" }).click();
      await p.getByText(/neither an IP address/).waitFor();
      await field.fill("192.0.2.0/24"); await change.getByRole("button", { name: "See what changes" }).click();
      await change.getByText("No registered desktop is affected.").waitFor();
      assert.equal(sent("desktop-networks/change").length, 0, "looking changes nothing");
      await change.getByRole("button", { name: "Change network" }).click();
      await p.getByText(/192\.0\.2\.0\/24 is allowed instead of 192\.0\.2\.7\/32/).waitFor();
      assert.deepEqual(sent("desktop-networks/change"), [{ from: "192.0.2.7/32", network: "192.0.2.0/24", review: "seen" }]);
      await p.getByRole("button", { name: "Remove 10.0.0.0/8" }).click();
      const remove = p.getByRole("form", { name: "Remove 10.0.0.0/8" });
      await remove.getByText(/If 10\.0\.0\.0\/8 is removed: Lab desk, File desk go out of reach for everybody\. They stay registered\. 2 open desktop sessions end\./).waitFor();
      assert.ok(await fits(p));
      await shot(p, "desktop-networks-remove-" + scheme);
      assert.equal(sent("desktop-networks/remove").length, 0);
      await remove.getByRole("button", { name: "Remove network" }).click();
      // Somebody signed in meanwhile: it is shown again before it is done.
      await p.getByText("What this takes away is different now.", { exact: false }).waitFor();
      await remove.getByRole("button", { name: "See what changes" }).click();
      await remove.getByRole("button", { name: "Remove network" }).click();
      await p.getByText(/10\.0\.0\.0\/8 is not allowed any more, and 2 open desktop sessions ended/).waitFor();
      await p.getByText(/out of reach because no network here has their addresses/).waitFor();
      await close(p);
    }
    // Who does not administer the server has no such task, and where no desktops are opened there is none either.
    for (const admin of [{ authority: "team", team: "lab", offers: [] }, { offers: ["network"] }]) {
      start(model("hub", admin), { "GET network": () => [200, edge()] });
      const p = await open("/native-login/member/portal/administration");
      await p.getByText("Workspace status").first().waitFor();
      assert.equal(await p.getByText("Remote Desktop networks").count(), 0);
      await close(p);
    }
    start(model("hub", { offers: ["network", "desktops"] }), { "GET network": () => [200, edge()] });
    const p = await open("/native-login/member/portal/administration");
    await p.getByRole("button", { name: /Remote Desktop networks/ }).click();
    await p.waitForURL(/administration\/desktop-networks$/);
    await close(p);
  });

  await t.test("everybody else chooses among the desktops they were given and is offered no address to type", async () => {
    for (const [width, scheme] of [[390, "dark"], [1280, "light"]]) {
      start(json("fixtures/applications-empty.json"), { "GET desktops": () => [200, desktops({ mine: [{ id: "studio", name: "Studio" }] })] });
      const p = await open("/native-login/member/", { width, scheme });
      await p.getByRole("button", { name: "Add application" }).click();
      await p.getByRole("radio", { name: /Remote Desktop/ }).check();
      const given = p.getByRole("region", { name: "Desktops you were given" });
      await given.getByText("Studio").waitFor();
      assert.equal(await p.locator("input.dr-input").count(), 0);
      assert.ok(await fits(p));
      await shot(p, "desktop-choose-" + scheme);
      await given.getByRole("button", { name: "Open Studio" }).click();
      await p.waitForURL(/\?app=desktop-studio$/);
      await close(p);
    }
    for (const [state, text] of [[desktops(), /No desktop was given to you yet\. A Platform Administrator registers/], [desktops({ allowed: false }), /RDP is off for your account/], [desktops({ offered: false }), /not set up on this server/]]) {
      start(json("fixtures/applications-empty.json"), { "GET desktops": () => [200, state] });
      const p = await open("/native-login/member/", { width: 390 });
      await p.getByRole("button", { name: "Add application" }).click();
      await p.getByRole("radio", { name: /Remote Desktop/ }).check();
      await p.getByText(text).waitFor();
      assert.equal(await p.locator("input.dr-input").count(), 0);
      // The other types are as before.
      await p.getByRole("radio", { name: /Web application/ }).check();
      assert.equal(await p.getByRole("form", { name: "Add application" }).getByRole("textbox", { name: "Address" }).count(), 1);
      await close(p);
    }
  });

  await t.test("a registered desktop is listed as one, tested, renamed, given its new certificate and deleted where it stands", async () => {
    const page = json("fixtures/applications-desktop-connected.json");
    page.cards[0].id = "desktop-d1"; page.cards[0].title = "IronRDP · Lab desk";
    let certificate = OTHER;
    start(page, {
      "GET desktops": () => [200, desktops({ ...administrator, mine: [{ id: "d1", name: "Lab desk" }] })],
      "POST desktops/test": () => [200, { message: "10.0.0.5 answers, and its certificate is the accepted one." }],
      "POST desktops/check": () => [200, { certificate, subject: "CN=desk", notAfter: null }],
      "POST desktops/change": ({ id }) => [200, { id, warning: null }], "POST desktops/delete": () => [200, { deleted: true, warning: null }],
    });
    for (const [width, scheme] of [[390, "light"], [1280, "dark"]]) {
      calls = [];
      const at = "/native-login/member/?app=desktop-d1", p = await open(at, { width, scheme });
      const row = p.locator('[id="desktop-d1"]');
      if (width > 768) assert.match(await row.innerText(), /Lab desk[\s\S]*Remote Desktop \(RDP\)/);
      const detail = p.locator(".reach-detail");
      await detail.getByText("Where it is", { exact: true }).click();
      await detail.getByText("Set in", { exact: true }).waitFor();
      assert.match(await detail.innerText(), /10\.0\.0\.5[\s\S]*3389[\s\S]*ab12ab12ab12/);
      await detail.getByRole("button", { name: "Test the desktop" }).click();
      await detail.getByText(/is the accepted one/).waitFor();
      await shot(p, "desktop-detail-" + scheme);
      const change = async () => { await detail.getByRole("button", { name: "Change registration" }).click(); return p.getByRole("form", { name: "Change desktop" }); };
      // A name alone needs no look at the desktop, which may be off.
      let form = await change();
      await form.getByLabel("Name", { exact: true }).fill("Lab");
      await Promise.all([p.waitForEvent("load"), form.getByRole("button", { name: "Save", exact: true }).click()]);
      assert.deepEqual(sent("desktops/change"), [{ id: "d1", name: "Lab", host: "10.0.0.5", port: 3389, certificate: PIN }]);
      assert.equal(sent("desktops/check").length, 0);
      form = await change();
      await form.getByRole("button", { name: "Look for a new certificate" }).click();
      await form.getByText("The desktop answers with another certificate").waitFor();
      assert.ok(await fits(p));
      await Promise.all([p.waitForEvent("load"), form.getByRole("button", { name: "Accept and save" }).click()]);
      assert.equal(sent("desktops/change").at(-1).certificate, OTHER);
      await detail.getByRole("button", { name: "Delete desktop" }).click();
      assert.equal(sent("desktops/delete").length, 0, "it asks first");
      await Promise.all([p.waitForURL(/\/native-login\/member\/$/), detail.getByRole("group", { name: "Delete desktop" }).getByRole("button", { name: "Delete desktop" }).click()]);
      assert.deepEqual(sent("desktops/delete"), [{ id: "d1" }]);
      await close(p);
    }
    // Somebody it was given to sees its name and may test it, and one of the server's file is not changed here.
    for (const [state, count] of [[desktops({ mine: [{ id: "d1", name: "Lab desk" }] }), 0], [desktops({ ...administrator, registered: [{ ...desk, managed: false }] }), 0]]) {
      start(page, { "GET desktops": () => [200, state] });
      const p = await open("/native-login/member/?app=desktop-d1"), detail = p.locator(".reach-detail");
      await detail.getByRole("button", { name: "Test the desktop" }).waitFor();
      if (state.mayRegister) await detail.getByText(/set in the server's configuration file/).waitFor();
      else { await p.waitForTimeout(200); assert.doesNotMatch(await detail.innerText(), /10\.0\.0\.5/); }
      assert.equal(await detail.getByRole("button", { name: /Change registration|Delete desktop/ }).count(), count);
      await close(p);
    }
  });

  await t.test("a registration is changed and tested where it stands", async () => {
    start(json("fixtures/applications.json"), {
      "POST applications/change": ({ id }) => [200, { id }], "POST applications/test": () => [200, { message: "https://sales.example.invalid answers, and its certificate is trusted." }],
    });
    const p = await open("/native-login/member/?app=site2", { width: 390 });
    const detail = p.locator(".reach-detail");
    await detail.getByRole("button", { name: "Test the address" }).click();
    await detail.getByText(/answers, and its certificate is trusted/).waitFor();
    await detail.getByRole("button", { name: "Change name or address" }).click();
    await detail.getByLabel("Name").fill("Sales");
    await detail.getByRole("button", { name: "Cancel" }).click();
    assert.equal(sent("applications/change").length, 0);
    await detail.getByRole("button", { name: "Change name or address" }).click();
    assert.equal(await detail.getByLabel("Name").inputValue(), "Sales analytics");
    await detail.getByLabel("Name").fill("Sales");
    await Promise.all([p.waitForEvent("load"), detail.getByRole("button", { name: "Save", exact: true }).click()]);
    assert.deepEqual(sent("applications/change"), [{ id: "site2", name: "Sales", address: "https://sales.example.invalid" }]);
    await close(p);
  });

  await t.test("signed-in browsers are listed with the person's times, and one is signed out whatever else changed", async () => {
    let rows = [{ id: "a", createdAt: "2026-12-28T03:38:00Z", lastSeenAt: "2026-12-28T03:39:00Z", current: true }, { id: "b", createdAt: "2026-12-27T03:38:00Z", deviceLabel: "Safari on iPhone", revocable: true }], n = 0;
    start(model("sessions", { authority: "none", offers: [] }), {
      "GET sessions": () => [200, { revision: "s" + ++n, subject: "uat1", complete: true, sessions: rows }],
      "POST sessions/revoke": (v) => v.expectedRevision === "s" + n ? (rows = rows.slice(0, 1), [200, {}]) : [409, { error: "STALE", message: "" }],
    });
    const p = await open(PORTAL + "administration/sessions", { width: 390 });
    await p.getByText("Signed in 2026-12-28 12:38:00 GMT+9 · last used 2026-12-28 12:39:00 GMT+9").waitFor();
    await p.getByText(/Signed in 2026-12-27 12:38:00 GMT\+9 · last used not recorded/).waitFor();
    assert.equal(await p.getByRole("button", { name: "Sign out", exact: true }).count(), 1, "not the browser this is read in");
    await p.getByRole("button", { name: "Sign out", exact: true }).click(); await p.getByRole("button", { name: "Sign out", exact: true }).click();
    await p.getByText("That browser is signed out of Reach.").waitFor();
    assert.equal(sent("sessions/revoke")[0].sessionId, "b");
    assert.ok(await fits(p));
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
    const chain = "-----BEGIN CERTIFICATE-----\nfixture\n", key = "-----BEGIN PRIVATE KEY-----\nfixture\n";
    start(model("https"), { "GET network": () => [200, edge()], "POST network/import": () => [409, { error: "REFUSED", message: "The key does not belong to the certificate." }] });
    const p = await open(PORTAL + "administration/https");
    // What the page says about the certificate comes from the server a moment after the page itself.
    await p.getByText("Loading…").waitFor({ state: "hidden" }); assert.match(await p.locator("body").innerText(), /until 2027-12-26|Valid until/);
    await p.getByText("Issue one with Let's Encrypt").click(); assert.match(await p.locator("body").innerText(), /This server has no certbot/);
    await p.getByText("Import one").click();
    await p.getByLabel("Certificate file").setInputFiles({ name: "a.pem", mimeType: "text/plain", buffer: Buffer.from(chain) }); await p.getByLabel("Private key file").setInputFiles({ name: "a.key", mimeType: "text/plain", buffer: Buffer.from(key) });
    // Another choice puts an end to the one before, also when it cannot be used.
    await p.getByLabel("Certificate file").setInputFiles({ name: "big.pem", mimeType: "text/plain", buffer: Buffer.alloc(70_000, "x") });
    await p.getByText("big.pem: It has 69 KB", { exact: false }).waitFor(); assert.ok(await p.getByRole("button", { name: "Import certificate" }).isDisabled());
    await p.getByLabel("Certificate file").setInputFiles({ name: "photo.pem", mimeType: "text/plain", buffer: Buffer.from("x") });
    await p.getByText("photo.pem: It is not a PEM file.").waitFor(); assert.ok(await p.getByRole("button", { name: "Import certificate" }).isDisabled());
    await p.getByLabel("Certificate file").setInputFiles({ name: "b.pem", mimeType: "text/plain", buffer: Buffer.from(chain) }); await p.getByText("b.pem will be sent.").waitFor();
    await p.getByRole("button", { name: "Import certificate" }).click(); await p.getByText("The key does not belong to the certificate.").waitFor();
    assert.deepEqual(sent("network/import"), [{ chain, key }]); assert.ok(await p.getByRole("button", { name: "Import certificate" }).isDisabled());
    await close(p);
  });

  await t.test("a restore says what it does, waits for the server and comes back", async () => {
    let state = { contents: [], backups: [{ id: "b1", created: "2026-12-26T00:00:00Z", actor: "root", kind: "manual", bytes: 1500, files: 3 }], limit: 50, waiting: false, restore: null, directory: "/srv/backups", lastRestore: { job: "j0", good: true, id: "b0", time: "2026-12-25T01:00:00Z", text: "An older one" } }, down = 0, asked = 0;
    start(model("backup"), {
      "GET network": () => [200, edge()], "GET backup": () => {
        if (down-- > 0) return [503, { error: "UNAVAILABLE", message: "" }];
        // It answers once before it starts again: the restore waits, and what the older one came to is not its result.
        if (state.restore && ++asked > 1) state = { ...state, waiting: false, restore: null, lastRestore: { job: "j1", good: false, id: "b1", time: "2026-12-26T01:00:00Z", text: "Nothing was changed: the backup is not there any more" } };
        return [200, state];
      },
      "POST backup/restore": () => { down = 1; state = { ...state, waiting: true, restore: { job: "j1", id: "b1", actor: "root", asked: "2026-12-26T00:59:00Z", state: "waiting" } }; return [200, { restarting: true, job: "j1" }]; },
    });
    const p = await open(PORTAL + "administration/backup");
    await p.getByText("2026-12-26 09:00:00 GMT+9").waitFor(); await p.getByRole("button", { name: "Restore" }).click();
    const box = p.getByRole("group", { name: "Restore" }); assert.match(await box.innerText(), /stay as they are now/); assert.equal(sent("backup/restore").length, 0);
    await box.getByRole("button", { name: "Restore" }).click(); await p.getByText("Reach restores the backup").waitFor(); await p.getByText("The last restore did not work").waitFor({ timeout: 12000 });
    assert.equal(await p.getByText("Nothing was changed: the backup is not there any more").count(), 2, "the page says it, and the record of the last one");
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
