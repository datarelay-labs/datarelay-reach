import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import Ajv from "../../browser/node_modules/ajv/dist/ajv.js";
import { chromium } from "../../browser/node_modules/playwright/index.mjs";
const read = (file) => readFileSync(file, "utf8");
const json = (file) => JSON.parse(read(file));
const fixtures = readdirSync("fixtures").map((name) => [
  name,
  json("fixtures/" + name),
]);
const applications = json("fixtures/applications.json");
const reasons = {
  login_required: "Waiting for you to sign in", expired: "Saved sign-in expired",
  none: "No saved sign-in", saved: "Saved sign-in, account not verified",
  human: "You hold control in the trusted viewer", unavailable: "Status unavailable right now",
  ready: "Browser control returned",
};
const pills = {ready:"Connected", login_required:"Waiting for sign-in", expired:"Sign-in expired",
  none:"Not signed in", saved:"Saved sign-in", human:"Human control", unavailable:"Unavailable"};
test("Work identity uses local calendar days and distinct Work IDs", async () => {
  const {transformSync} = await import("esbuild");
  const {code} = transformSync(read("src/ui/work.ts"), {loader:"ts",format:"esm"});
  const {workIdentity} = await import("data:text/javascript," + encodeURIComponent(code));
  const now = Date.UTC(2026,11,20,15,0);
  const a = {label:"Same",id:"ws_abcdef011234",created_ms:now};
  const b = {...a,id:"ws_12345678abcd",created_ms:now+1000};
  const identify = (...items) => workIdentity(items,now,"Asia/Seoul").get(a.id);
  assert.equal(identify(a).line,"Started 00:00");
  assert.equal(identify(a,a).short,undefined);
  assert.equal(identify(a,b).short,"ws_abcdef01");
  assert.equal(identify(a,{...b,label:"Other"}).short,undefined);
  assert.equal(identify(a,{...b,client:"Claude"}).short,undefined);
  assert.equal(identify(a,{...b,created_ms:now+60000}).short,undefined);
  assert.equal(identify({...a,created_ms:now-1,client:"Claude"}).line,"Started 20 Dec 2026, 23:59 · Claude");
});
test("status translations preserve unknown values and separate control from sign-in", async () => {
  const { transformSync } = await import("esbuild");
  const { code } = transformSync(read("src/ui/status.ts"), {loader:"ts",format:"esm"});
  const status = await import("data:text/javascript," + encodeURIComponent(code));
  for (const [state,label] of Object.entries({...pills,future:"future"})) {
    const result = status.authStatus(state);
    assert.equal(result.label,label);
    assert.equal(result.tone,({ready:"success",login_required:"warning",expired:"critical"})[state]);
  }
  for (const [fn, labels] of [
    [status.authReason,reasons],
    [status.desktopSignIn,{none:"Not signed in",disconnected:"Disconnected",connecting:"Connecting"}],
    [status.desktopControl,{none:"No one has control",human:"Human has control",ai:"AI has control"}],
    [status.desktopLogin,{link_pending:"Sign-in link issued, not opened yet",form_open:"Sign-in page is open"}],
  ]) {
    for (const [key,value] of Object.entries(labels)) assert.equal(fn(key),value);
    for (const unknown of ["future","constructor"]) assert.equal(fn(unknown),unknown);
  }
  assert.equal(status.desktopLogin(),undefined);
  for (const state of [...Object.keys(reasons),"unknown"])
    assert.equal(status.needsSignIn(state),["expired","login_required"].includes(state));
});
const login = json("fixtures/login.json");
const invalid = [
  { ...login, version: 2 },
  { ...login, extra: true },
  structuredClone(login),
];
delete invalid[2].login.action;
const overview = json("fixtures/overview.json");
for (const stats of [overview.stats.slice(1), [...overview.stats, overview.stats[0]]])
  invalid.push({ ...overview, stats });
for (const [key, value] of [
  ["label", ""], ["label", "a".repeat(65)], ["value", "1".repeat(21)],
  ["value", "-1"], ["detail", "a".repeat(1025)],
]) {
  const bad = structuredClone(overview);
  bad.stats[0][key] = value;
  invalid.push(bad);
}
for (const change of [
  { title: "" }, { title: "a".repeat(81) }, { text: "a".repeat(1101) },
  { path: "https://example.invalid/" },
])
  invalid.push({ ...overview, attention: { ...overview.attention, ...change } });
for (const change of [{kind:"unknown"}, {engines:""}, {engines:"a".repeat(257)}, {unknown:true}])
  invalid.push({...overview, readiness:[{...overview.readiness[0], ...change}]});
for (const [page,key,change] of [["clients","grant",{client:"x".repeat(2049)}],
  ["clients","grant",{created:null}], ["clients","grant",{last_used:"undefined"}],
  ["clients","grant",{unknown:true}], ["files","evidence",{retention:"Permanent"}],
  ["files","evidence",{filename:"../unsafe"}], ["files","evidence",{sha:"x".repeat(257)}]]) {
  const model=json("fixtures/"+page+".json");
  Object.assign(model.cards[0].sections[0][key],change);
  invalid.push(model);
}
for (const change of [{principal:"private"},{client:"private"},{generation:1.5},{created_ms:-1},{last_used_ms:"0"}]) {
  const m = json("fixtures/sessions.json");
  Object.assign(m.cards[0].sections[0].work,change);
  invalid.push(m);
}
const session = {created_ms:0,work_label:"Report",work_id:"id",state:"none",control:"none"};
for (const change of [{account:""},{account:"x".repeat(257)},{sessions:[{}]},
  {sessions:[{...session,client:"private"}]}, {sessions:[{...session,created_ms:-1}]},
  {sessions:[{...session,extra:true}]},{sessions:[{...session,login:"pending"}]},
  {sessions:[{...session,work_id:""}]},{sessions:[{...session,control:42}]}])
  invalid.push({...overview,readiness:[{...overview.readiness[0],...change}]});
test("schema", () => {
  const validate = new Ajv().compile(json("model.schema.json"));
  assert.equal(fixtures.length, 43);
  for (const [name, m] of fixtures)
    assert.ok(validate(m), name + JSON.stringify(validate.errors));
  for (const m of invalid) assert.equal(validate(m), false);
});
test("deterministic dist", () => {
  const snapshot = () => readdirSync("dist").map((f) => [f, read("dist/" + f)]);
  execFileSync(process.execPath, ["build.mjs"]);
  const first = snapshot();
  execFileSync(process.execPath, ["build.mjs"]);
  assert.deepEqual(snapshot(), first);
});
test("bundle restrictions", () => {
  const match = read("dist/portal.js").match(
    /\beval\s*\(|new\s+Function\b|setAttribute\(\s*["']style["']|\.cssText\s*=|\bfetch\s*\(|XMLHttpRequest|WebSocket/,
  );
  assert.equal(match?.[0], undefined);
});
function forms(m) {
  const all = [m.logout, m.login];
  for (const b of [
    ...(m.cards ?? []).flatMap((c) => c.sections),
    ...(m.readiness ?? []),
  ])
    all.push(...(b.forms ?? []));
  return all.filter(Boolean);
}
async function checkForms(p, m, expected = forms(m)) {
  const submitted = await p.evaluate(() => {
    const results = [];
    document.addEventListener("submit", (e) => {
      e.preventDefault();
      const f = e.target;
      results.push([
        f.getAttribute("action"),
        f.method,
        f.getAttribute("aria-label"),
        Array.from(new FormData(f, e.submitter)),
        Array.from(f.querySelectorAll("input[type=hidden]"), (x) => [
          x.name,
          x.value,
        ]),
      ]);
    });
    for (const f of document.forms) {
      for (const x of f.querySelectorAll("input:not([type=hidden]),textarea")) {
        if (x.type === "checkbox") {
          if (!x.required || f.checkValidity())
            throw Error("Missing confirmation gate");
          x.checked = true;
        } else
          x.value = x.type === "url" ? "https://example.invalid" : "fixture";
      }
      f.requestSubmit(f.querySelector("button"));
    }
    return results;
  });
  assert.deepEqual(
    submitted,
    expected.map((f) => {
      const hidden = f.fields.map((x) => [x.name, x.value]);
      return [
        f.action,
        f.method,
        f.submit.label,
        [
          ...hidden,
          ...(f.inputs ?? []).map((x) => [
            x.name,
            x.name === "genericOrigin" ? "https://example.invalid" : "fixture",
          ]),
          ...(f.confirm ? [[f.confirm.name, "yes"]] : []),
        ],
        hidden,
      ];
    }),
  );
}
async function hygiene(p) {
  assert.doesNotMatch(await p.locator(".reach-width").innerText(),
    /\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b|\d{4}-\d\d-\d\dT\d\d:\d\d|\bnone\b|state\s*·|No pending login/i);
}
async function checkDesktop(root, session, section) {
  const details = root.locator("details:has(> summary:text-is('Details'))");
  assert.equal(await details.count(),1);
  assert.equal(await details.evaluate(d => d.open),false);
  const values = await details.locator("dd").allTextContents();
  const expected = [session.work_id];
  if (section === "target") {
    assert.equal(await details.locator("code").textContent(),session.work_id);
    expected[0] = await root.locator(".reach-start").getAttribute("title");
    assert.ok(expected[0]);
  }
  const text = await root.innerText();
  if (section !== "work") {
    expected.push(session.state);
    assert.ok(text.includes(session.work_label + ": " + (session.state === "none" ? "Not signed in" : "Disconnected")));
    if (session.login) {
      expected.push(session.login);
      assert.ok(text.includes("Sign-in link issued, not opened yet"));
    }
  }
  if (section !== "authentication") {
    expected.push(session.control);
    assert.ok(text.includes("No one has control"));
  } else assert.doesNotMatch(text,/control/i);
  assert.deepEqual(values, expected);
}
async function checkIdentities(p,items,page) {
  const rows = p.locator(".reach-list > li");
  const chips = p.getByRole("button",{name:"Copy Work ID for Research",exact:true});
  assert.deepEqual(await chips.allTextContents(),["ws_33333333","ws_44444444"]);
  await p.evaluate(() => Object.defineProperty(navigator,"clipboard",{configurable:true,value:{
    writeText:async value => { window.copied = value; },
  }}));
  const starts = new Map();
  for (const [i,c] of items.entries()) {
    const b = c.sections[0], d = b.sessions?.[0];
    if (!b.work && !d) continue;
    const id = b.work?.id ?? d.work_id;
    const row = rows.nth(i), line = row.locator(".reach-start");
    assert.ok(await line.isVisible());
    assert.match(await line.innerText(),/^Started .*\d\d:\d\d/);
    starts.set(id,await line.innerText());
    assert.ok(await line.evaluate(el => {
      const action = el.closest("li").querySelector("form button");
      return el.title && !!(el.compareDocumentPosition(action) & Node.DOCUMENT_POSITION_FOLLOWING);
    }));
    const visible = await row.innerText();
    assert.ok(!visible.includes(id));
    assert.doesNotMatch(visible,/Generation|Last used|\d{4}-\d\d-\d\dT/);
    assert.equal(await row.locator("details:not(.reach-menu) code").textContent(),id);
    if (page === "target") {
      assert.equal(await row.getByText("Human control",{exact:true}).count(),0);
      const data = await row.locator("form").evaluate(f => Object.fromEntries(new FormData(f)));
      assert.deepEqual([data.work,data.id,data.generation],[id,c.title.endsWith("Office")?"office":"studio",id[3]]);
    } else if (page === "sessions" && d && !b.work) {
      assert.ok(visible.includes(d.work_label + ": Connected · Human has control"));
      const diagnostics = row.locator("details:not(.reach-menu)");
      assert.deepEqual(await diagnostics.locator("dt").allTextContents(), ["Started","State","Control"]);
      assert.deepEqual((await diagnostics.locator("dd").allTextContents()).slice(1), [d.state,d.control]);
    } else if (b.work) {
      const human = id[3] === "1" || id[3] === "3";
      assert.equal(await row.getByText("Human control",{exact:true}).count(),Number(human));
      if (human) assert.ok(visible.includes("You have control") && visible.includes(id[3]==="1"?"Office":"Example"));
      assert.ok((await row.locator("details:not(.reach-menu)").textContent()).includes(b.browsers[0].control));
    }
    const chip = row.locator(".reach-work-id");
    if (await chip.count()) {
      await chip.click();
      assert.equal(await p.evaluate(() => window.copied),id);
      assert.equal(await row.getByRole("status").innerText(),"Copied");
    }
  }
  const times = [...starts.values()];
  assert.notEqual(times[0],times[1]);
  assert.equal(times[2],times[3]);
  assert.match(times[0],/ · Claude$/);
  await p.evaluate(() => Object.defineProperty(navigator,"clipboard",{value:undefined}));
  await chips.first().click();
  assert.equal(await p.evaluate(() => getSelection().toString()),"ws_"+"3".repeat(32));
  assert.ok(await p.getByText("Press Ctrl+C",{exact:true}).isVisible());
  await p.locator(".reach-list details[open] > summary").click();
}
async function checkAuthentication(detail) {
  const header = detail.locator(".reach-panel > header > .reach-line + div");
  const section = detail.locator("section").filter({has: detail.page().getByRole("heading", {name:"Authentication", exact:true})});
  const body = section.locator(":scope > div");
  assert.ok(await body.isVisible());
  assert.equal(await body.innerText(), await header.innerText());
  const note = detail.getByText("Disconnecting forgets the saved sign-in and keeps the registration.",{exact:true});
  assert.equal(await note.count(),1);
  assert.ok(await note.evaluate(el => el.closest(".reach-menu form")?.getAttribute("aria-describedby") === el.id &&
    el.nextElementSibling.matches("button,label.reach-confirm") && el.closest("form").querySelector('input[value="disconnect"]')));
  assert.equal(await note.isVisible(),false);
  return note;
}

async function checkDesktopDetail(detail, app) {
  const {sessions, forms = []} = app.sections[1];
  const panel = detail.locator(".reach-panel");
  if (app.sections[1].connection) {
    assert.equal(sessions.length,0);
    assert.equal(await panel.locator("form").count(),0);
    assert.equal(await panel.locator("header .reach-pill").count(),1);
    assert.deepEqual(await panel.locator("h3").allTextContents(),["Registration","Target sign-in","AI client access","Work"]);
    assert.equal(await panel.locator("[aria-current=step]").count(),1);
    assert.match(await panel.innerText(),/Ask your AI client to open Work/);
    assert.doesNotMatch(await panel.innerText(),/Disconnected/);
    return [];
  }
  assert.equal(await panel.locator(":scope > *").count(), 2);
  assert.equal(await panel.locator("header .reach-pill").count(), 1);
  assert.equal(await panel.locator("details,h3").count(), 0);
  assert.doesNotMatch(await panel.innerText(), /Work ID|State|Control: none|Alias|Registration|Authentication|Requested account|Engines|Origin|[a-f0-9]{32}/i);
  const body = panel.locator("section");
  const rows = body.locator(":scope > div");
  assert.equal(await rows.count(), sessions.length);
  if (!sessions.length) assert.equal(await body.innerText(), "연결된 세션 없음");
  const names = new Set();
  const expected = [];
  for (const [i, session] of sessions.entries()) {
    const row = rows.nth(i);
    const name = await row.locator(":scope > span").first().innerText();
    if (sessions.filter(x => x.work_label === session.work_label).length > 1) {
      assert.ok(name.startsWith(session.work_label + " · started "));
      const time = await row.evaluate((_, ms) => new Intl.DateTimeFormat("en-GB", {
        hourCycle:"h23", timeStyle:"medium"
      }).format(ms), session.created_ms);
      assert.ok(name.includes(time));
    } else assert.equal(name, session.work_label);
    assert.ok(!names.has(name));
    names.add(name);
    const waiting = ["none","disconnected"].includes(session.state);
    const holder = {human:"Human has control", ai:"AI has control"}[session.control];
    const words = [name, waiting ? "Sign in" : holder].filter(Boolean);
    assert.equal((await row.innerText()).replace(/\s+/g," "), words.join(" "));
    assert.equal(await row.locator("form").count(), Number(waiting));
    if (!waiting) continue;
    assert.equal(await row.locator("button").innerText(), "Sign in");
    const post = await row.locator("form").evaluate(f => Object.fromEntries(new FormData(f)));
    assert.deepEqual(post, {id:app.id.slice(8), generation:session.login_generation,
      work:session.work_id, site:"", action:"login", surface:"desktop"});
    expected.push(forms.find(f => f.fields.some(x => x.name === "work" && x.value === session.work_id)));
  }
  assert.equal(expected.length, forms.length);
  return expected;
}

async function checkApplications(p, m, width) {
  const apps = m.cards.filter(c => c.sections[0]?.title === "Registration");
  const list = p.locator(".reach-master"), detail = p.locator(".reach-detail");
  const links = list.locator("li a");
  assert.equal(await links.count(), apps.length);
  assert.equal(await list.locator("li form").count(), 0);
  assert.equal(await list.locator("form:visible").count(), 0);
  const shared = forms({...m, cards:m.cards.filter(c => !apps.includes(c))});
  if (!apps.length) {
    assert.equal(await detail.count(), 0);
    assert.ok((await list.innerText()).includes(shared.length > 1 ? "No registered applications." : m.empty));
    return checkForms(p,m,shared);
  }
  assert.equal(await detail.isVisible(), width >= 768);
  if (apps.length === 1 && apps[0].sections[0].kind === "Desktop target") {
    await links.first().click();
    assert.equal(await detail.locator("h2").innerText(), "Office");
    const posts = await checkDesktopDetail(detail, apps[0]);
    await geometry(p);
    return checkForms(p, m, [...shared, ...posts]);
  }
  if (width >= 768) {
    assert.equal(await detail.locator("h2").innerText(), apps[1].title);
    const left = await list.boundingBox(), right = await detail.boundingBox();
    assert.ok(left.x + left.width <= right.x);
  }
  await list.locator("summary").click();
  await geometry(p);
  await list.locator("summary").click();
  for (const [i,app] of apps.entries()) {
    await links.nth(i).click();
    const id = app.id.replace(/^site-/, "");
    assert.equal(new URL(p.url()).searchParams.get("app"), id);
    assert.equal(await list.isVisible(), width >= 768);
    assert.equal(await detail.locator("h2").innerText(), app.title.replace(/^IronRDP · /,""));
    assert.deepEqual(await detail.locator("h3").allTextContents(), app.sections[0].kind === "Desktop target" ? [] : app.sections.map(s => s.title));
    assert.equal(await detail.locator("input:visible,textarea:visible,.dr-button--danger:visible").count(), 0);
    const [r,a,w] = app.sections;
    assert.equal(await p.locator("h1").count(),1);
    assert.equal(await detail.locator("form:has(input[name=action][value=login])").count(),r.kind === "Desktop target" ? (a.forms ?? []).length : 1);
    const expected = [...shared];
    if (r.forms) {
      assert.equal(await p.locator("#"+app.id+" [data-auth]").getAttribute("data-auth"), a.auth);
      assert.equal(await p.locator("#"+app.id+" [data-auth]").textContent(),pills[a.auth]);
      const primary = ["none","saved","expired","login_required"].includes(a.auth);
      assert.equal(await detail.locator("header .dr-button--primary").count(), Number(primary));
      const login = detail.locator('form:has(input[name=action][value=login])');
      assert.equal(await detail.locator(".reach-panel > header form").count(),1);
      assert.ok(await login.isVisible());
      assert.equal(await login.locator("button").innerText(),a.auth === "expired" ? "Sign in again" : primary ? "Start sign-in" : "Open trusted viewer");
      assert.equal(await detail.locator(".reach-panel > header > div:not(.reach-line)").filter({hasText:reasons[a.auth]}).count(),1);
      assert.ok(await detail.locator(".reach-panel > header .reach-line").getByText(pills[a.auth],{exact:true}).isVisible());
      if (r.account) for (const label of ["Requested account ", "Requested DP account "])
        assert.ok((await detail.innerText()).includes(label + r.account + " (not verified)"));
      const note = await checkAuthentication(detail);
      if (a.links) assert.equal(await detail.locator("header a").getAttribute("href"),"#pending-logins");
      expected.push(a.forms[0],r.forms[0],r.forms[2],r.forms[1],a.forms[1],...w.forms);
      const summaries = await detail.locator(".reach-menu > summary").all();
      assert.equal(summaries.length, 3);
      for (const summary of summaries) {
        await summary.focus();
        await p.keyboard.press("Enter");
        assert.ok(await summary.evaluate(el => el.parentElement.open));
        if (await summary.locator("..").locator('input[value="disconnect"]').count()) assert.ok(await note.isVisible());
        // The keys come from a person, who sees the menu before going on: its content is laid out by then.
        await summary.locator("..").locator(".dr-button--danger").waitFor();
        await p.keyboard.press("Tab");
        assert.ok(await summary.evaluate(el => el.parentElement.contains(document.activeElement)));
        assert.equal(await summary.locator("..").locator(".dr-button--danger:visible").count(), 1);
        assert.equal(await detail.locator(".reach-menu .dr-button--danger:visible").count(), 1);
        await geometry(p);
        await p.keyboard.press("Escape");
        assert.ok(await summary.evaluate(el => !el.parentElement.open && el === document.activeElement));
      }
      assert.equal(await detail.locator(".reach-menu .dr-button--danger").count(), 3);
    }
    if (r.kind === "Desktop target") expected.push(...await checkDesktopDetail(detail, app));
    await hygiene(p);
    await geometry(p);
    await checkForms(p,m,expected);
    if (width < 768) {
      await p.locator(".reach-back").click();
      assert.ok(await list.isVisible());
      assert.ok(!await detail.isVisible());
    }
  }
  await p.goBack();
  await p.waitForFunction(() => document.querySelector(".reach-detail h2").textContent ===
    (innerWidth < 768 ? "Office" : [...document.querySelectorAll(".reach-master li a")].at(-2).textContent));
  await p.goForward();
  await p.waitForFunction(() => innerWidth < 768 ? !document.querySelector(".reach-detail").offsetWidth :
    document.querySelector(".reach-detail h2").textContent === "Office");
}
async function geometry(p) {
  const failures = await p.evaluate(() => {
    const bad = [];
    const previous = document.activeElement;
    if (
      document.documentElement.scrollWidth !==
      document.documentElement.clientWidth
    )
      bad.push("document overflow");
    for (const x of document.querySelectorAll("button,a,input,textarea,summary")) {
      if (!x.getClientRects().length || x.closest("[inert],[aria-hidden=true]"))
        continue;
      if (x.matches(".dr-shell__skip-link")) x.focus();
      const r = x.getBoundingClientRect();
      if (x.matches('input[name="confirm"]')) {
        const button = x.form.querySelector("button").getBoundingClientRect();
        const misplaced = r.left !== button.left || r.bottom >= button.top;
        if (misplaced ||
            r.width < 24 || r.height < 24)
          bad.push(["confirmation", r.left, button.left, r.width, r.height]);
      }
      if (
        r.left < -0.5 ||
        r.right > innerWidth + 0.5 ||
        !r.width ||
        !r.height ||
        x.scrollWidth > x.clientWidth + 1
      )
        bad.push([
          x.outerHTML.slice(0, 96),
          r.left,
          r.right,
          x.clientWidth,
          x.scrollWidth,
        ]);
      for (let a = x.parentElement; a; a = a.parentElement) {
        const b = a.getBoundingClientRect();
        if (
          ["hidden", "clip"].includes(getComputedStyle(a).overflowX) &&
          (r.left < b.left - 1 || r.right > b.right + 1)
        )
          bad.push("clipped " + x.tagName);
      }
    }
    for (const el of document.querySelectorAll("h1,h2,h3,.reach-width *,.dr-auth-layout *")) {
      if (!el.getClientRects().length || el.closest("[inert],[aria-hidden=true]") ||
          ![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) continue;
      if (el.clientWidth && (el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1))
        bad.push(["text overflow", el.className, el.clientWidth, el.scrollWidth]);
    }
    for (const el of document.querySelectorAll(".reach-label a"))
      if (getComputedStyle(el).textDecorationLine !== "none") bad.push("underlined name");
    for (const el of document.querySelectorAll(".reach-number"))
      if (parseFloat(getComputedStyle(el).fontSize) < 28) bad.push("small number");
    for (const el of document.querySelectorAll(".reach-width,.dr-shell__page-heading"))
      if (el.clientWidth > (el.matches(".reach-prose") ? 44 : 72)*16) bad.push("width");
    for (const el of document.querySelectorAll(".dr-card,.reach-detail,li"))
      if (el.querySelectorAll(".dr-button--primary").length > 1) bad.push("primary");
    for (const el of document.querySelectorAll(".dr-button--danger"))
      if (!el.closest(".reach-menu")) bad.push("danger outside menu");
    previous.focus();
    return bad;
  });
  if (failures.length) console.error("Geometry", failures);
  assert.deepEqual(failures, []);
}
async function contrast(p) {
  const failures = await p.evaluate(() => {
    const rgb = color => {
      const channels = color.match(/[\d.]+/g).map(Number);
      return color.startsWith("color(srgb") ?
        channels.map((n,i) => i < 3 ? n*255 : n) : channels;
    };
    const lum = color => color.slice(0,3).reduce((sum,n,i) => {
      const c = n/255;
      return sum + [0.2126,0.7152,0.0722][i]*(c <= 0.04045 ? c/12.92 : ((c+0.055)/1.055)**2.4);
    },0);
    const failures = new Set();
    for (const el of document.querySelectorAll(".reach-width *, .dr-shell__page-heading *, .dr-auth-layout *")) {
      if (!el.getClientRects().length || ![...el.childNodes].some(n=>n.nodeType===3 && n.textContent.trim())) continue;
      const bg = [0,0,0];
      let alpha = 1;
      for (let a=el; a && alpha; a=a.parentElement) {
        const color = rgb(getComputedStyle(a).backgroundColor);
        const opacity = color[3] ?? 1;
        for (let i=0;i<3;i++) bg[i]+=color[i]*opacity*alpha;
        alpha*=1-opacity;
      }
      const fg=rgb(getComputedStyle(el).color);
      const [a,b]=[lum(fg),lum(bg)].sort((x,y)=>x-y);
      if ((b+.05)/(a+.05)<4.5) failures.add([el.className || el.tagName,fg,bg].join("/"));
    }
    return [...failures];
  });
  if (failures.length) console.error("Contrast", failures);
  assert.deepEqual(failures,[]);
}
test("Chromium", async (t) => {
  const policy = json("csp.json").portal;
  let model;
  let pendingCount = 2;
  function pendingRegion() {
    if (model?.page !== "target" || model.notice) return "";
    const links = Array.from({length: pendingCount}, (_,i) =>
      `<li><a href="/native-login/fixture-${i}">Open trusted login ${i+1}</a> (expires 2027-01-01)</li>`).join("");
    return `<div id="pending-logins">${links ? "<ul>"+links+"</ul>" : "<p>None.</p>"}</div>`;
  }
  const server = createServer((req, res) => {
    if (req.url === "/native-login/member/pending.js") {
      res.setHeader("Content-Type", "text/javascript");
      return res.end(read("../crates/reach-gateway/src/member/pending.js"));
    }
    if (req.url === "/native-login/member/pending")
      return res.end("<p>Updated pending link</p>");
    if (req.url === "/continuation") {
      const entry = structuredClone(login);
      entry.login.fields = [];
      res.setHeader("Content-Type", "text/html");
      return res.end(`<!doctype html><meta charset="utf-8"><div id="reach-root"><form action="/native-login/member/session"><input type="hidden" name="next" value="/native-login/desktop/fixture"><input type="hidden" name="resume" value="fixture"></form></div><script type="application/json" id="reach-model">${JSON.stringify(entry)}</script><script defer src="/assets/portal.js"></script>`);
    }
    if (req.url === "/native-login/member/portal/target") {
      res.setHeader("Content-Security-Policy", policy.replace("connect-src 'none'", "connect-src 'self'"));
      res.setHeader("Content-Type", "text/html");
      return res.end(`<!doctype html><meta charset="utf-8"><div id="reach-root"><div id="pending-logins">Original pending link</div><script defer src="/native-login/member/pending.js"></script></div><script type="application/json" id="reach-model">${read("fixtures/target.json")}</script><script defer src="/assets/portal.js"></script>`);
    }
    res.setHeader("Content-Security-Policy", policy);
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    if (["/assets/portal.css", "/assets/portal.js"].includes(req.url)) {
      res.setHeader(
        "Content-Type",
        req.url.endsWith("css") ? "text/css" : "text/javascript",
      );
      return res.end(read("dist/" + req.url.split("/").pop()));
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    const responseModel = req.url.startsWith("/native-login/member/?app=") ? applications : model;
    res.end(
      `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/assets/portal.css"><div id="reach-root"><p id="fallback">Fallback</p>${pendingRegion()}</div><script type="application/json" id="reach-model">${JSON.stringify(responseModel).replaceAll("<", "\\u003c")}</script><script type="module" src="/assets/portal.js"></script>`,
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const browser = await chromium.launch({ chromiumSandbox: true });
  t.after(() => browser.close());
  const p = await browser.newPage({
    permissions: ["clipboard-read", "clipboard-write"],
    colorScheme: "dark",
  });
  const errors = [];
  p.setDefaultTimeout(2500);
  p.on("console", (e) => {
    if (e.type() === "error") errors.push(e.text());
  });
  p.on("pageerror", (e) => errors.push(e.message));
  await p.addInitScript(() => {
    window.violations = [];
    document.addEventListener("securitypolicyviolation", (e) =>
      window.violations.push(e.violatedDirective),
    );
  });
  const url = "http://127.0.0.1:" + server.address().port;
  for (const width of [360, 390, 430, 768, 1024, 1280, 2576]) {
    await p.setViewportSize({ width, height: 840 });
    if ([360,1280].includes(width)) await t.test("Scoped Browser and Native connections " + width, async () => {
      model = structuredClone(applications);
      const app = model.cards.find(c => c.id === "site-site1");
      const [,auth,work] = app.sections;
      const registration = {id:"site1", alias:app.title, reference:"https://example.invalid"};
      const target_auth = {evidence:"You returned control; Reach has not verified the account on the site", control_owner:"AI", save_phase:"Saved", scope:"Report · 111111"};
      const state = {status:"connected", reason:"Browser control returned", next_action:"Check status", target_auth};
      const row = {id:"work-111111", generation:"7", label:target_auth.scope, ...state};
      auth.connection = {kind:"browser", registration, ai_access:"1 active grant across your account",
        ...state, reason:"Browser control returned · 1 Work(s) waiting for sign-in", impacts:{},
        works:[row, {...row, id:"work-222222", label:"Report · 222222", status:"action_required",
          reason:"Finish signing in", next_action:"Start sign-in",
          target_auth:{...target_auth, scope:"Report · 222222", control_owner:"Human", evidence:"Finish signing in", save_phase:"Unknown"}}]};
      auth.auth = "ready";
      const candidate = {status:"action_required", reason:"Candidate. Reach does not yet report why",
        next_action:"Ask your AI client to verify the tenant",
        target_auth:{...target_auth, evidence:"Candidate", control_owner:"None", save_phase:"Not applicable"}};
      work.connection = {...auth.connection, kind:"native_api", ...candidate, works:[{...row,...candidate}]};
      await p.goto(url + "/?app=site1");
      const panel = p.locator(".reach-detail .reach-panel");
      await panel.waitFor();
      assert.deepEqual(await panel.locator("h3").allTextContents(),["Registration","Target sign-in","AI client access","Work"]);
      assert.equal(await panel.locator("[aria-current=step]").count(),2);
      const text = await panel.innerText();
      for (const value of [state.target_auth.evidence,"Report · 111111","Report · 222222","1 Work(s) waiting for sign-in",candidate.next_action]) assert.ok(text.includes(value));
      assert.doesNotMatch(text,/login complete|Redo sign-in/i);
      await geometry(p);
    });
    if ([360,1280].includes(width)) await t.test("Desktop login joins by Work and generation " + width, async () => {
      model = json("fixtures/applications-desktop-waiting.json");
      const block = model.cards[0].sections[1];
      const first = block.sessions[0];
      const second = {...first, work_id:"ws_" + "b".repeat(32), login_generation:"8"};
      block.sessions.push(second);
      const formFor = (work, generation) => {
        const form = structuredClone(block.forms[0]);
        form.fields.find(f => f.name === "work").value = work;
        form.fields.find(f => f.name === "generation").value = generation;
        return form;
      };
      const valid = formFor(second.work_id, "8");
      block.forms = [valid, formFor(first.work_id,"6"), formFor("unrelated","7"), block.forms[0]];
      await p.goto(url + "/?app=desktop-office");
      const rows = p.locator(".reach-detail section > div");
      await rows.first().waitFor();
      assert.equal(await rows.count(), 2);
      for (const [i, session] of block.sessions.entries()) {
        const row = rows.nth(i);
        assert.ok((await row.innerText()).includes(" · " + session.work_id.slice(-6)));
        const fields = await row.locator("form").evaluate(f => Object.fromEntries(new FormData(f)));
        assert.deepEqual([fields.work,fields.generation],[session.work_id,session.login_generation]);
      }
      block.forms.pop();
      await p.reload();
      await rows.first().waitFor();
      assert.equal(await rows.first().locator("form").count(), 0);
      assert.equal(await rows.last().locator("form").count(), 1);
      await geometry(p);
    });
    await t.test("Unknown application status " + width, async () => {
      model = structuredClone(applications);
      model.cards[0].sections[1].auth = "future";
      await p.goto(url + "/?app=site2");
      const header = p.locator(".reach-detail .reach-panel > header");
      await header.waitFor();
      assert.equal(await header.locator(".reach-pill").innerText(),"future");
      assert.equal(await header.locator(":scope > div:not(.reach-line)").filter({hasText:/^future$/}).count(),1);
      await checkAuthentication(p.locator(".reach-detail"));
      assert.equal(await p.locator("#site-site2 [data-auth]").textContent(),"future");
      await geometry(p);
      assert.deepEqual(await p.evaluate(() => window.violations), []);
    });
    for (const [name, m] of fixtures) {
      await t.test(name + " " + width, async () => {
        model = m;
        await p.goto(url);
        await p
          .locator("[data-dr-theme=dark]")
          .first()
          .waitFor({ timeout: 2000 });
        if (m.nav.length && width < 768)
          await p.waitForSelector("aside[inert],aside[aria-hidden=true]", {
            state: "attached",
            timeout: 2000,
          });
        assert.equal(await p.locator("#fallback").count(), 0);
        assert.equal(await p.locator("h1").count(), 1);
        assert.equal(await p.locator("h1").innerText(), m.title);
        const levels = await p.locator("h1:visible,h2:visible,h3:visible").evaluateAll(nodes => nodes.map(n => Number(n.tagName[1])));
        for (let i=1;i<levels.length;i++) assert.ok(levels[i] <= levels[i-1]+1);
        if (m.nav.length || m.page === "login") {
          const brand = m.page === "login" ? ".dr-auth-layout__product" : ".dr-shell__product-name";
          assert.equal(await p.locator(brand).textContent(), "Reach");
          assert.equal(await p.locator(".dr-auth-layout__product-subtitle, .dr-shell__product-subtitle").textContent(), "Member portal");
        }
        if (m.page === "overview") {
          assert.doesNotMatch(await p.locator(".reach-width").innerText(),/\bReport\b|ws_|Started \d/);
          const cards = p.locator('[data-columns="3"] .dr-card');
          assert.equal(await cards.count(), m.stats ? 3 : 0);
          if (m.stats) {
            const boxes = await cards.evaluateAll(xs => xs.map(x => x.getBoundingClientRect().toJSON()));
            for (const [i, stat] of m.stats.entries()) {
              assert.equal(await cards.nth(i).locator(".reach-label").innerText(), stat.label);
              assert.equal(await cards.nth(i).locator("strong").innerText(), stat.value);
              if (stat.detail) assert.ok((await cards.nth(i).innerText()).includes(stat.detail));
              if (i && width < 768) {
                assert.equal(boxes[i].left, boxes[0].left);
                assert.ok(boxes[i].top >= boxes[i - 1].bottom);
              } else if (i) assert.equal(boxes[i].top, boxes[0].top);
            }
          }
          const warning = p.locator(".reach-width > .dr-card").filter({ hasText: "Sign-in needed for" });
          const needed = m.readiness.filter(b => ["login_required","expired"].includes(b.auth));
          assert.equal(await warning.count(), Number(needed.length > 0));
          if (needed.length) {
            assert.ok((await warning.innerText()).includes(m.attention.title));
            assert.equal(await warning.locator(".dr-button--primary").count(), 0);
            assert.equal(await warning.locator(".dr-button--secondary").count(), 0);
            assert.ok((await warning.boundingBox()).y < (await cards.first().boundingBox()).y);
            const links = warning.locator("a");
            assert.equal(await links.count(),needed.length);
            const box = await links.first().boundingBox();
            if (width <= 430) assert.ok(box.y >= 0 && box.y + box.height <= p.viewportSize().height);
            for (const [i,row] of needed.entries()) {
              const link = links.nth(i);
              const app = applications.cards.find(c => c.title === row.title);
              assert.equal(await link.getAttribute("href"),"/native-login/member/?app="+app.id.slice(5));
              assert.ok((await link.innerText()).includes(row.title));
              assert.ok((await link.innerText()).includes(reasons[row.auth]));
              if (row.account) assert.ok((await link.innerText()).includes("Requested account "+row.account+" · not verified"));
              assert.equal(await link.getAttribute("aria-label"),row.title+", "+reasons[row.auth]+", view app");
              if (!i) { await link.focus(); await p.keyboard.press("Shift+Tab"); }
              await p.keyboard.press("Tab");
              assert.ok(await link.evaluate(el => {
                const cta = el.lastElementChild, box = cta.getBoundingClientRect();
                return document.activeElement === el && getComputedStyle(el).outlineStyle !== "none" &&
                  el.getBoundingClientRect().height >= 44 && box.left >= el.firstElementChild.getBoundingClientRect().right &&
                  box.right <= innerWidth && box.width > 0 && cta.innerText === "View app →" &&
                  cta.querySelector("[aria-hidden=true]")?.textContent === "→";
              }));
            }
            assert.ok(await p.getByText("Waiting for sign-in", { exact: true }).isVisible());
          }
        }
        if (m.tasks) {
          const tasks = p.locator("[data-group-id] .reach-list > li");
          assert.equal(await tasks.count(), m.tasks.length);
          assert.equal(await p.locator("[data-group-id] .dr-card__body:empty:visible").count(), 0);
          for (const [i, task] of m.tasks.entries()) {
            const text = await tasks.nth(i).textContent();
            assert.ok(text.includes(task.description));
            assert.ok(text.includes(task.availability.replace("_", " ")));
          }
        }
        if (m.nav.length) assert.ok((await p.locator(".dr-shell__page-heading p").innerText()).trim());
        if (["overview","applications","target"].includes(m.page)) await hygiene(p);
        if (m.page === "target" && !m.notice) {
          assert.equal(await p.locator("#pending-logins").evaluate(el=>el.outerHTML),pendingRegion());
          assert.equal(await p.locator(".reach-steps li").count(),3);
          assert.ok((await p.locator(".reach-width").innerText()).includes("Signing in alone does not hand back control."));
          assert.equal(await p.locator("#pending-logins a").count(), pendingCount);
          assert.equal(await p.getByRole("button", {name:"Start desktop login", exact:true}).count(), name === "target.json" ? 5 : 0);
        }
        if (name === "target.json") {
          for (const start of await p.getByRole("button", {name:"Start desktop login", exact:true}).all()) {
            assert.ok(await start.isVisible());
            assert.ok(await start.evaluate(el => el.matches(".dr-button--secondary") &&
              !el.closest(".reach-menu") && !el.closest("li").querySelector(".reach-menu")));
            // One click starts the login: no per-item checkbox, and it opens in a new tab.
            assert.equal(await start.evaluate(el => el.form.querySelectorAll("input[type=checkbox]").length), 0);
            assert.equal(await start.evaluate(el => el.form.checkValidity() && el.form.target), "_blank");
          }
        }
        const headings = await p.locator("h2").allTextContents();
        if (m.page === "overview") {
          assert.deepEqual(headings, [...(m.attention ? [m.attention.title] : []), "Application readiness"]);
          const rows = p.locator(".reach-list li");
          assert.equal(await rows.count(), m.readiness.length);
          assert.equal(await rows.locator(".dr-button").count(),0);
          for (const row of await rows.all()) assert.doesNotMatch(await row.innerText(),/Report:|No desktop session|has control|link issued|open Work/);
          for (const [i,row] of m.readiness.entries()) {
            assert.ok(!("sessions" in row) && !("work" in row));
            if (row.auth) assert.ok(await rows.nth(i).getByText(pills[row.auth],{exact:true}).isVisible());
            const text = await rows.nth(i).textContent();
            assert.ok(text.includes(row.title) && text.includes(row.kind));
            assert.equal(await rows.nth(i).locator("a").getAttribute("href"), row.links[0].path);
          }
          if (m.stats && !m.readiness.length) assert.ok(await p.getByText("No registered applications.").isVisible());
        } else if (m.cards && !["applications","team"].includes(m.page) && !m.notice) {
          const titles = {
            clients: ["Your Reach address","Connect a client","Your connections"],
            sessions: ["Active Work"], files: ["Available files"],
            target: ["Pending trusted logins","Registered applications"],
            "sign-ins": ["Your sign-ins"],
          };
          assert.deepEqual(headings, titles[m.page]);
          const items = m.cards.filter(c=>c.id !== "pending-logins");
          const rows = p.locator(".reach-list > li");
          assert.equal(await rows.count(),items.length);
          for (const [i,c] of items.entries()) {
            const row = rows.nth(i), b = c.sections[0];
            assert.equal(await row.locator(".reach-label").innerText(),b.evidence?.filename ?? c.title);
            const text = await row.textContent();
            if (b.grant) {
              assert.doesNotMatch(await row.innerText(), /\b(?:none|null|undefined)\b/i);
              for (const [key,label] of [["created","Connected"],["last_used","Last used"]]) {
                const term = row.locator("dt").filter({hasText:new RegExp("^"+label+"$")});
                assert.equal(await term.count(), Number(key in b.grant));
                if (key in b.grant) assert.equal(await term.locator("xpath=../dd").innerText(), b.grant[key]);
              }
            }
            if (m.page === "target" && b.auth) assert.ok(await row.getByText(pills[b.auth] ?? b.auth,{exact:true}).isVisible());
            if (m.page === "target" && b.sessions) await checkDesktop(row,b.sessions[0],"target");
            for (const value of [...b.lines,...Object.values(b.grant ?? {}),...Object.values(b.evidence ?? {})])
              assert.ok(text.includes(value),value);
            if (m.page !== "target") {
              const confirmed = (b.forms ?? []).filter(f => f.confirm);
              assert.deepEqual(await row.locator(".reach-menu form:has(input[required][type=checkbox]) .dr-button--danger").allTextContents(),
                confirmed.map(f => f.submit.label));
            }
            if (b.evidence) {
              assert.equal(await row.locator("summary code").innerText(), b.evidence.sha.slice(0,12));
              assert.equal(await row.locator("summary code").getAttribute("title"), b.evidence.sha);
              assert.deepEqual(await row.locator("button:visible").allTextContents(),["Download"]);
            }
          }
          if (["target.json","sessions.json"].includes(name)) await checkIdentities(p,items,m.page);
          if (!items.length && m.page !== "target") {
            const empty = {clients:"No connected clients yet",sessions:"No open Work",files:"No available evidence","sign-ins":"No items available."};
            assert.ok(await p.getByText(empty[m.page],{exact:true}).isVisible());
          }
        }
        if (m.tasks && !m.tasks.length) {
          assert.equal(await p.locator("[data-testid=foundation-administration-hub]").count(), 0);
          assert.deepEqual(headings, []);
        }
        if (m.tasks?.length) {
          // The Foundation Administration Hub owns the four group headings and their order.
          assert.deepEqual(headings, [
            "Access & security",
            "Platform & network",
            "Lifecycle & recovery",
            "Operations & audit",
          ]);
          const groups = p.locator("[data-group-id]");
          assert.equal(await groups.count(), 4);
          assert.equal(await groups.locator("button,a,input,select,textarea,summary,[role=button]").count(), 0);
          const boxes = await groups.evaluateAll(xs => xs.map(x => x.getBoundingClientRect().toJSON()));
          if (width >= 1024) {
            assert.equal(boxes[0].top, boxes[1].top);
            assert.equal(boxes[2].top, boxes[3].top);
            assert.ok(boxes[1].left >= boxes[0].right && boxes[2].top >= boxes[0].bottom);
            assert.equal(boxes[0].left, boxes[2].left);
            assert.equal(boxes[1].left, boxes[3].left);
          }
          if (width <= 767) for (const [i,box] of boxes.entries()) {
            assert.equal(box.left, boxes[0].left);
            if (i) assert.ok(box.top >= boxes[i-1].bottom);
          }
          assert.doesNotMatch(await p.locator("body").innerText(), /TLS, platform accounts|Display timezone|Retention policy|Configuration history/);
          // Every task stays in the group the Core put it in, with the Core's own text.
          const ids = {
            "Access & Security": "access-security",
            "Platform & Network": "platform-network",
            "Lifecycle & Recovery": "lifecycle-recovery",
            "Operations & Audit": "operations-audit",
          };
          for (const task of m.tasks) {
            const group = p.locator(`[data-group-id="${ids[task.group]}"]`);
            const text = await group.locator("li", { hasText: task.label }).textContent();
            assert.ok(text.includes(task.description));
            assert.ok(text.includes(task.availability.replace("_", " ")));
          }
        }
        if (m.nav.length)
          assert.equal(
            await p.locator("[aria-current=page]").innerText(),
            m.nav.find((n) => n.current).label,
          );
        if (m.notice)
          assert.ok(
            (await p.locator("#reach-root").textContent()).includes(
              m.notice.text,
            ),
          );
        for (const summary of await p.locator(".reach-menu > summary:visible").all()) {
          assert.match(await summary.getAttribute("aria-label"),/^More actions for .+/);
          await summary.press("Enter");
          assert.ok(await summary.evaluate(el => el.parentElement.open));
          await geometry(p);
          await p.keyboard.press("Tab");
          await p.keyboard.press("Escape");
          assert.ok(await summary.evaluate(el => !el.parentElement.open && el === document.activeElement));
          await summary.press("Enter");
          await p.locator("h1").click();
          assert.ok(await summary.evaluate(el => !el.parentElement.open));
        }
        await geometry(p);
        if (m.nav.length && width < 768) {
          const toggle = p.getByRole("button", { name: "Open navigation" });
          await toggle.press("Enter");
          await p.waitForSelector("[data-mobile-open=true]");
          await p.evaluate(() =>
            Promise.all(document.getAnimations().map((a) => a.finished)),
          );
          await geometry(p);
          await p
            .getByRole("navigation")
            .getByRole("button")
            .first()
            .press("Escape");
          await p.waitForSelector("[data-mobile-open=false]", {
            timeout: 2000,
          });
        }
        if (m.page === "team") {
          assert.deepEqual(await p.locator(".reach-width h2").allInnerTexts(), m.cards.map(card => card.title));
          assert.doesNotMatch(await p.locator("body").innerText(), /AI clients have open|Ending Work closes/);
          const blocks = m.cards.flatMap(card => card.sections), rows = p.locator(".reach-list > li");
          assert.equal(await rows.count(), blocks.length);
          for (const [i, block] of blocks.entries()) {
            const row = rows.nth(i), forms = block.forms ?? [];
            for (const line of [block.title, ...block.lines]) assert.ok((await row.innerText()).includes(line));
            // Only what takes nothing away is on the row; the rest waits behind its menu.
            assert.equal(await row.locator("form:visible").count(), forms.filter(form => !form.confirm).length);
            assert.equal(await row.locator("details").count(), Number(forms.some(form => form.confirm)));
          }
        }
        if (m.secret) {
          assert.equal(await p.locator("code").innerText(), m.secret);
          assert.ok(await p.getByRole("button", { name: "Copy", exact: true }).isVisible());
          assert.equal(await p.getByRole("link", { name: m.back.label, exact: true }).getAttribute("href"), m.back.path);
        }
        if (m.page === "applications") await checkApplications(p, m, width);
        else await checkForms(p, m);
        if (m.page === "overview" && m.attention) {
          for (const row of m.readiness.filter(b => ["expired","login_required"].includes(b.auth))) {
            await p.locator(".reach-attention a").filter({hasText:row.title}).click();
            const header = p.locator(".reach-detail header").first();
            await header.waitFor();
            assert.equal(await header.locator("h2").innerText(),row.title);
            assert.ok((await header.innerText()).includes(reasons[row.auth]));
            await hygiene(p);
            await geometry(p);
            assert.deepEqual(await p.evaluate(() => window.violations), []);
            await p.goto(url);
            await p.locator(".reach-attention").waitFor();
          }
        }
        if (m.address) {
          await p.locator("#copy-mcp").click();
          await p.waitForFunction(
            () =>
              document.querySelector("#copy-status").textContent === "Copied",
            null,
            { timeout: 2000 },
          );
          assert.equal(
            await p.evaluate(() => navigator.clipboard.readText()),
            m.address,
          );
          await p.evaluate(() =>
            Object.defineProperty(navigator, "clipboard", { value: undefined }),
          );
          await p.locator("#copy-mcp").click();
          await p.waitForFunction(
            () =>
              document.querySelector("#copy-status").textContent ===
              "Press Ctrl+C",
          );
          assert.equal(
            await p.evaluate(() => getSelection().toString()),
            m.address,
          );
        }
        assert.deepEqual(await p.evaluate(() => window.violations), []);
        assert.deepEqual(errors.splice(0), []);
      });
    }
  }
  for (const colorScheme of ["dark", "light"]) {
    await p.emulateMedia({ colorScheme });
    for (const width of [360, 390, 430, 768, 1024, 1280, 2576]) {
      await p.setViewportSize({ width, height: 800 });
      for (const [name, m] of fixtures) {
        const isPublic = ["public", "docs"].includes(m.page);

        await t.test(`${name} ${colorScheme} ${width}x800`, async () => {
          model = m;
          await p.goto(url);
          const root = p.locator(`#reach-root > [data-dr-theme="${colorScheme}"]`);
          await root.waitFor();
          if (m.nav.length && width < 768)
            await p.waitForSelector("aside[inert],aside[aria-hidden=true]", {
              state: "attached",
            });
          await geometry(p);
          if (m.page === "overview" && [360,1280].includes(width)) {
            const rows = root.locator(".reach-attention > a");
            assert.equal(await rows.count(), m.readiness.filter(b => ["login_required","expired"].includes(b.auth)).length);
            for (const row of await rows.all()) {
              const style = await row.evaluate(el => ({
                decoration: getComputedStyle(el).textDecorationLine,
                color: getComputedStyle(el).color,
                primary: getComputedStyle(el.closest(".dr-card")).color,
                reason: getComputedStyle(el.querySelector("strong + span")).color,
                action: getComputedStyle(el.lastElementChild).color,
              }));
              assert.equal(style.decoration, "none");
              assert.equal(style.color, style.primary);
              assert.notEqual(style.action, style.reason);
            }
          }
          await contrast(p);
          for (const summary of await p.locator(".reach-menu > summary:visible").all()) {
            await summary.press("Enter");
            await contrast(p);
            await summary.press("Escape");
          }
          if (isPublic) {
            const result = await root.evaluate((theme) => {
              function background(y) {
                for (let el = document.elementFromPoint(10, y); el; el = el.parentElement) {
                  const color = getComputedStyle(el).backgroundColor;
                  if (color !== "rgba(0, 0, 0, 0)") return color;
                }
                return null;
              }
              return {
                fills: theme.getBoundingClientRect().height >= innerHeight,
                theme: getComputedStyle(theme).backgroundColor,
                top: background(5),
                bottom: background(innerHeight - 5),
              };
            });
            assert.ok(result.fills);
            assert.ok(result.top);
            assert.equal(result.top, result.theme);
            assert.equal(result.bottom, result.theme);
          }
          if (m.tasks) {
            const cards = root.locator("[data-group-id] .dr-card");
            assert.equal(await cards.count(), m.tasks.length ? 4 : 0);
            assert.equal(await cards.locator("li").count(), m.tasks.length);
            const defects = await cards.evaluateAll((nodes) => nodes.flatMap((card) => {
              const bad = [];
              for (const el of card.querySelectorAll(".dr-card__body, .dr-card__actions, [class*='__footer'], footer")) {
                const empty = !el.childElementCount && !el.textContent.trim();
                if (empty && getComputedStyle(el).display !== "none") bad.push(el.className);
                if (!empty && !el.getClientRects().length) bad.push("hidden " + el.className);
              }
              if (card.querySelector(".dr-card__body:empty")) {
                const header = card.querySelector(".dr-card__header");
                const gap = card.getBoundingClientRect().bottom - header.getBoundingClientRect().bottom;
                if (gap > parseFloat(getComputedStyle(card).borderBottomWidth) + 0.5 ||
                    getComputedStyle(header).borderBottomWidth !== "0px")
                  bad.push(card.querySelector(".dr-card__title").textContent);
              }
              return bad;
            }));
            assert.deepEqual(defects, []);
          }
          // Compare layout with Foundation's original theme min-height in the same DOM.
          const [current, original] = await root.evaluate((theme) => {
            const rule = [...document.styleSheets[0].cssRules].find(
              (r) => r.selectorText === "#reach-root > .dr-theme",
            );
            const measure = () => [
              document.documentElement.scrollHeight,
              ...[...theme.children].map((el) => el.getBoundingClientRect().toJSON()),
            ];
            const before = measure();
            const height = rule.style.minHeight;
            rule.style.removeProperty("min-height");
            const after = measure();
            rule.style.minHeight = height;
            return [before, after];
          });
          assert.deepEqual(current, original);
          assert.deepEqual(await p.evaluate(() => window.violations), []);
          assert.deepEqual(errors.splice(0), []);
        });
      }
    }
  }
  await p.emulateMedia({ colorScheme: "dark" });
  await t.test("Sign-in pair stays centered and detects the original layout", async () => {
    model = login;
    await p.goto(url);
    await p.waitForSelector(".dr-auth-card");
    for (const width of [1280,1920,2576]) {
      await p.setViewportSize({width,height:900});
      const [current, original, restored] = await p.evaluate(() => {
        const rule = [...document.styleSheets[0].cssRules].flatMap(r => [...(r.cssRules ?? [])])
          .find(r => r.selectorText === ".dr-auth-layout" && r.style.justifyContent === "center");
        const measure = () => Math.abs(document.querySelector(".dr-auth-layout__identity").getBoundingClientRect().left -
          (innerWidth - document.querySelector(".dr-auth-card").getBoundingClientRect().right));
        const before = measure();
        const css = rule.style.cssText;
        let originalGap;
        try {
          rule.style.cssText = "";
          originalGap = measure();
        } finally { rule.style.cssText = css; }
        return [before, originalGap, measure()];
      });
      assert.ok(current <= 2 && restored <= 2);
      assert.ok(original > 2, "Old layout must fail centering at " + width);
      await geometry(p);
    }
  });
  await t.test("Continuation survives mount outside the model", async () => {
    await p.goto(url + "/continuation");
    const resume = p.locator("[data-dr-theme] form input[name=resume]");
    assert.equal(await resume.inputValue(), "fixture");
    assert.equal(await resume.count(), 1);
    const next = p.locator("[data-dr-theme] form input[name=next]");
    assert.equal(await next.inputValue(), "/native-login/desktop/fixture");
    assert.equal(await next.count(), 1);
  });
  for (pendingCount of [0,1,2]) {
    model = json("fixtures/target.json");
    await p.goto(url);
    await p.locator("[data-dr-theme] #pending-logins").waitFor();
    assert.equal(await p.locator("#pending-logins li a").count(),pendingCount);
    assert.doesNotMatch(JSON.stringify(model),/native-login\/fixture/);
  }
  await t.test("Target retains its polling region after React mounts", async () => {
    await p.clock.install();
    await p.goto(url + "/native-login/member/portal/target");
    await p.locator("[data-dr-theme] #pending-logins").waitFor();
    assert.equal(await p.locator("#pending-logins").innerText(), "Original pending link");
    await p.clock.fastForward(3000);
    await p.getByText("Updated pending link").waitFor();
    assert.equal(await p.locator("#pending-logins").count(), 1);
    assert.deepEqual(await p.evaluate(() => window.violations), []);
  });
  for (model of invalid) {
    await p.goto(url);
    assert.ok(await p.locator("#fallback").isVisible());
  }
  assert.deepEqual(errors, []);
});

test("navigation paints the portal surface before portal.js mounts", async (t) => {
  // A menu click is a new document: the server-rendered fallback arrives first
  // and portal.js (deferred) mounts later. That gap must not flash white.
  const fixture = JSON.parse(read("fixtures/overview.json"));
  let scriptMode = "slow";
  const server = createServer((req, res) => {
    if (req.url === "/assets/portal.css") {
      res.setHeader("Content-Type", "text/css");
      return res.end(read("dist/portal.css"));
    }
    if (req.url === "/assets/portal.js") {
      if (scriptMode === "missing") {
        res.writeHead(404);
        return res.end();
      }
      res.setHeader("Content-Type", "text/javascript");
      return setTimeout(() => res.end(read("dist/portal.js")), 1000);
    }
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.end(
      `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{background:white;color:#182939;max-width:64rem;margin:auto}</style><link rel="stylesheet" href="/assets/portal.css"><div id="reach-root"><p id="fallback">Fallback <a href="/x">link</a></p></div><script type="application/json" id="reach-model">${JSON.stringify(fixture).replaceAll("<", "\\u003c")}</script><script defer src="/assets/portal.js"></script>`,
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const browser = await chromium.launch({ chromiumSandbox: true });
  t.after(() => browser.close());
  const url = "http://127.0.0.1:" + server.address().port;
  const paint = (p) =>
    p.evaluate(() => ({
      html: getComputedStyle(document.documentElement).backgroundColor,
      body: getComputedStyle(document.body).backgroundColor,
      fallback: getComputedStyle(document.getElementById("fallback") ?? document.body).visibility,
    }));
  for (const [scheme, surface] of [
    ["dark", "rgb(26, 26, 26)"],
    ["light", "rgb(252, 252, 252)"],
  ]) {
    await t.test("before mount, " + scheme, async () => {
      scriptMode = "slow";
      const p = await browser.newPage({ colorScheme: scheme });
      // DOMContentLoaded waits for the deferred script; look before it runs.
      await p.goto(url, { waitUntil: "commit" });
      await p.locator("#fallback").waitFor({ state: "attached" });
      const early = await paint(p);
      assert.equal(early.html, surface);
      assert.equal(early.body, "rgba(0, 0, 0, 0)");
      assert.equal(early.fallback, "hidden");
      await p.locator("[data-dr-theme=" + scheme + "]").first().waitFor({ timeout: 4000 });
      assert.equal((await paint(p)).html, surface);
      await p.close();
    });
  }
  await t.test("fallback is shown, readable, when the script never mounts", async () => {
    scriptMode = "missing";
    const p = await browser.newPage({ colorScheme: "dark" });
    await p.goto(url, { waitUntil: "load" });
    await p.waitForFunction(() => getComputedStyle(document.getElementById("fallback")).visibility === "visible", null, { timeout: 4000 });
    const colours = await p.evaluate(() => ({
      text: getComputedStyle(document.getElementById("fallback")).color,
      link: getComputedStyle(document.querySelector("#fallback a")).color,
    }));
    assert.equal(colours.text, "rgb(236, 236, 236)");
    assert.equal(colours.link, "rgb(138, 180, 248)");
    await p.close();
  });
});

test("whole rows select, sign-in opens a new tab, Sessions explains open Work", async (t) => {
  const apps = JSON.parse(read("fixtures/applications.json"));
  const sessions = JSON.parse(read("fixtures/sessions.json"));
  const policy = json("csp.json").portal;
  let model = apps;
  let documents = 0;
  const server = createServer((req, res) => {
    if (req.url === "/assets/portal.css" || req.url === "/assets/portal.js") {
      res.setHeader("Content-Type", req.url.endsWith("css") ? "text/css" : "text/javascript");
      return res.end(read("dist/" + req.url.split("/").pop()));
    }
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    documents += 1;
    res.setHeader("Content-Security-Policy", policy);
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.end(
      `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/assets/portal.css"><div id="reach-root"></div><script type="application/json" id="reach-model">${JSON.stringify(model).replaceAll("<", "\\u003c")}</script><script defer src="/assets/portal.js"></script>`,
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const browser = await chromium.launch({ chromiumSandbox: true });
  t.after(() => browser.close());
  const base = "http://127.0.0.1:" + server.address().port + "/native-login/member/portal/";
  const open = async (width = 1280) => {
    const p = await browser.newPage({ colorScheme: "dark", viewport: { width, height: 900 } });
    await p.goto(base + "applications");
    await p.locator(".reach-detail h2").waitFor();
    return p;
  };
  await t.test("clicking anywhere on a row selects that application", async () => {
    const p = await open();
    const rows = p.locator(".reach-master .reach-list > li");
    assert.ok((await rows.count()) >= 3);
    for (const [index, where] of [[2, "middle"], [0, "right"], [1, "right"]]) {
      const row = rows.nth(index);
      const name = (await row.locator(".reach-label a").innerText()).trim();
      const box = await row.boundingBox();
      // Not the name text: the empty part of the row, low in the box.
      await p.mouse.click(box.x + box.width * (where === "right" ? 0.62 : 0.5), box.y + box.height - 6);
      await p.waitForFunction((n) => document.querySelector(".reach-detail h2")?.textContent === n, name);
      assert.ok(new URL(p.url()).searchParams.get("app"));
    }
    await p.close();
  });
  await t.test("sign-in starts in a second tab; other forms stay in place", async () => {
    const p = await open();
    const start = p.locator(".reach-detail form[aria-label='Start or redo sign-in']").first();
    assert.equal(await start.getAttribute("target"), "_blank");
    const [popup] = await Promise.all([p.context().waitForEvent("page"), start.locator("button").click()]);
    assert.ok(popup, "sign-in opened a second tab");
    await popup.close();
    for (const other of await p.locator("form:not([aria-label='Start or redo sign-in'])").all())
      assert.equal(await other.getAttribute("target"), null);
    await p.close();
  });
  await t.test("the portal tab reloads once when you come back from sign-in", async () => {
    const p = await open();
    const before = documents;
    await p.evaluate(() => window.dispatchEvent(new Event("focus")));
    await p.waitForTimeout(600);
    assert.equal(documents, before, "focus without leaving does not reload");
    await p.evaluate(() => window.dispatchEvent(new Event("blur")));
    await Promise.all([p.waitForNavigation({ timeout: 4000 }), p.evaluate(() => window.dispatchEvent(new Event("focus")))]);
    assert.equal(documents, before + 1);
    await p.close();
  });
  await t.test("Sessions says it lists open Work only", async () => {
    model = sessions;
    const p = await browser.newPage({ colorScheme: "dark" });
    await p.goto(base + "sessions");
    const note = p.locator("text=Sessions lists Work that is open now");
    await note.waitFor({ timeout: 4000 });
    assert.match(await note.innerText(), /saved sign-in/);
    await p.close();
    model = apps;
  });
});

test("Reach symbol: portfolio geometry, one-line product name, symbol-only collapsed sidebar, readable 16px favicon", async (t) => {
  // Source files: the symbol keeps the geometry of the Reach card in the DataRelay Labs
  // portfolio; the favicon is a separate, simplified drawing.
  const symbol = read("assets/brand/reach-symbol.svg");
  for (const part of [
    'stroke-width="2.5"', 'stroke-linecap="round"', 'stroke-linejoin="round"', "#2dd4bf",
    '<rect x="2" y="3" width="44" height="36" rx="5"/>',
    "M2 13h44M10 8h2m4 0h2m4 0h2M12 24h14m-14 7h10", "m30 20 10 8-5 1-2 5z",
  ])
    assert.ok(symbol.includes(part), part);
  const favicon = read("assets/brand/reach-favicon.svg");
  assert.equal(read("dist/reach-favicon.svg"), favicon, "dist carries the repository asset unchanged");
  assert.equal(
    json("dist/manifest.json").files["reach-favicon.svg"].sha256,
    createHash("sha256").update(favicon).digest("hex"),
  );
  assert.doesNotMatch(favicon, /<style|<script|<image|<text|M12 24h14|M10 8h2/, "favicon is plain shapes only");
  assert.match(favicon, /<path d="M15\.5 13v14\.4[^"]*" fill="#2dd4bf"/, "the pointer is a filled shape");

  const policy = json("csp.json").portal;
  const assets = {
    "/assets/portal.css": ["text/css", "dist/portal.css"],
    "/assets/portal.js": ["text/javascript", "dist/portal.js"],
    "/assets/reach-favicon.svg": ["image/svg+xml", "dist/reach-favicon.svg"],
  };
  let model;
  const server = createServer((req, res) => {
    if (assets[req.url]) {
      res.setHeader("Content-Type", assets[req.url][0]);
      return res.end(read(assets[req.url][1]));
    }
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    res.setHeader("Content-Security-Policy", policy);
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.end(
      `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/assets/reach-favicon.svg"><link rel="stylesheet" href="/assets/portal.css"><div id="reach-root"></div><script type="application/json" id="reach-model">${JSON.stringify(model).replaceAll("<", "\\u003c")}</script><script defer src="/assets/portal.js"></script>`,
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const browser = await chromium.launch({ chromiumSandbox: true });
  t.after(() => browser.close());
  const url = "http://127.0.0.1:" + server.address().port + "/native-login/member/portal/overview";
  const page = async (fixture, scheme, width) => {
    model = json("fixtures/" + fixture);
    const p = await browser.newPage({ colorScheme: scheme, viewport: { width, height: 800 } });
    p.errors = [];
    p.on("console", (e) => e.type() === "error" && p.errors.push(e.text()));
    p.on("pageerror", (e) => p.errors.push(e.message));
    await p.addInitScript(() => {
      window.violations = [];
      document.addEventListener("securitypolicyviolation", (e) => window.violations.push(e.violatedDirective));
    });
    await p.goto(url);
    await p.locator("[data-dr-theme=" + scheme + "]").first().waitFor({ timeout: 4000 });
    return p;
  };
  // Box relations of two elements: same line, in order, and the third below them.
  const layout = (p, first, second, below) =>
    p.evaluate(([a, b, c]) => {
      const box = (s) => document.querySelector(s).getBoundingClientRect();
      const x = box(a), y = box(b), z = box(c);
      return {
        sameLine: Math.abs((x.top + x.bottom) / 2 - (y.top + y.bottom) / 2),
        gap: y.left - x.right,
        below: z.top - Math.max(x.bottom, y.bottom),
        fits: Math.max(x.right, y.right, z.right) <= document.documentElement.clientWidth,
      };
    }, [first, second, below]);
  const symbolFacts = (p, selector) =>
    p.locator(selector).evaluate(async (img) => {
      await img.decode();
      const c = document.createElement("canvas");
      c.width = 96;
      c.height = 84;
      const g = c.getContext("2d");
      g.drawImage(img, 0, 0, 96, 84);
      const d = g.getImageData(0, 0, 96, 84).data;
      let top = [0, 0, 0, 0];
      for (let i = 0; i < d.length; i += 4) if (d[i + 3] > top[3]) top = [d[i], d[i + 1], d[i + 2], d[i + 3]];
      const r = img.getBoundingClientRect();
      return { loaded: img.complete && img.naturalWidth === 48, width: r.width, height: r.height, stroke: top.slice(0, 3) };
    });
  const strokes = { dark: [45, 212, 191], light: [13, 148, 136] };
  for (const scheme of ["dark", "light"]) {
    await t.test("portal sidebar, " + scheme, async () => {
      const p = await page("overview.json", scheme, 1280);
      const mark = await symbolFacts(p, ".dr-shell__brand-mark img.reach-mark");
      assert.ok(mark.loaded);
      assert.ok(mark.width >= 30 && mark.width <= 38 && mark.height <= 34, JSON.stringify(mark));
      assert.deepEqual(mark.stroke, strokes[scheme], "teal on the dark portal, darker teal on the light one");
      assert.equal(await p.locator(".dr-shell__wordmark").textContent(), "DataRelay");
      assert.equal(await p.locator(".dr-shell__product-name").innerText(), "Reach");
      assert.equal(await p.locator(".dr-shell__product-subtitle").innerText(), "Member portal");
      const lines = await layout(p, ".dr-shell__wordmark", ".dr-shell__product-name", ".dr-shell__product-subtitle");
      assert.ok(lines.sameLine <= 3, "DataRelay and Reach share one line: " + JSON.stringify(lines));
      assert.ok(lines.gap >= 0 && lines.gap <= 12, JSON.stringify(lines));
      assert.ok(lines.below >= -1, "Member portal sits below: " + JSON.stringify(lines));
      const order = await p.evaluate(() => {
        const m = document.querySelector(".dr-shell__brand-mark img").getBoundingClientRect();
        const w = document.querySelector(".dr-shell__wordmark").getBoundingClientRect();
        return w.left - m.right;
      });
      assert.ok(order > 0, "the symbol comes first");
      const copy = await p.locator(".dr-shell__brand-copy").evaluate((n) => [n.scrollWidth, n.clientWidth]);
      assert.ok(copy[0] <= copy[1], "brand text is not clipped " + copy);
      // Collapsed: the Foundation keeps only the product mark, which is the Reach symbol.
      await p.getByRole("button", { name: "Collapse navigation" }).click();
      await p.locator('[data-sidebar-collapsed="true"]').waitFor();
      assert.equal(await p.locator(".dr-shell__brand-copy").count(), 0);
      assert.equal((await p.locator(".dr-shell__brand").innerText()).trim(), "");
      const small = await symbolFacts(p, ".dr-shell__brand-mark img.reach-mark");
      assert.ok(small.loaded && small.width <= 38 && small.height <= 34);
      assert.deepEqual(await p.evaluate(() => window.violations), []);
      assert.deepEqual(p.errors, []);
      await p.close();
    });
    await t.test("portal sidebar on 360 px, " + scheme, async () => {
      const p = await page("overview.json", scheme, 360);
      await p.getByRole("button", { name: "Open navigation" }).click();
      await p.locator('[data-mobile-open="true"]').waitFor();
      const mark = await symbolFacts(p, ".dr-shell__brand-mark img.reach-mark");
      assert.ok(mark.loaded && mark.height > 0);
      const lines = await layout(p, ".dr-shell__wordmark", ".dr-shell__product-name", ".dr-shell__product-subtitle");
      assert.ok(lines.sameLine <= 3 && lines.below >= -1 && lines.fits, JSON.stringify(lines));
      assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= 360), "no sideways scroll");
      await p.close();
    });
    for (const width of [1280, 360]) {
      await t.test("sign-in page " + width + " px, " + scheme, async () => {
        const p = await page("login.json", scheme, width);
        const mark = await symbolFacts(p, ".dr-auth-layout__mark img.reach-mark");
        assert.ok(mark.loaded && mark.width >= 50 && mark.width <= 60, JSON.stringify(mark));
        assert.deepEqual(mark.stroke, strokes[scheme]);
        assert.equal(await p.locator(".dr-auth-layout__wordmark").textContent(), "DataRelay");
        assert.equal(await p.locator(".dr-auth-layout__product").innerText(), "Reach");
        const lines = await layout(p, ".dr-auth-layout__wordmark", ".dr-auth-layout__product", ".dr-auth-layout__product-subtitle");
        assert.ok(lines.sameLine <= 4 && lines.gap >= 0 && lines.below >= -1 && lines.fits, JSON.stringify(lines));
        assert.equal(await p.locator(".dr-auth-layout__product-subtitle").innerText(), "Member portal");
        const first = await p.evaluate(() => document.querySelector(".dr-auth-layout__mark").getBoundingClientRect().bottom <= document.querySelector(".dr-auth-layout__wordmark").getBoundingClientRect().top + 1);
        assert.ok(first, "symbol above the product name");
        assert.deepEqual(await p.evaluate(() => window.violations), []);
        assert.deepEqual(p.errors, []);
        await p.close();
      });
    }
  }
  await t.test("favicon: linked, same-origin, and the pointer survives at 16 px", async () => {
    const p = await page("login.json", "dark", 1280);
    const icon = await p.evaluate(async () => {
      const link = document.querySelector('link[rel="icon"]');
      const img = new Image();
      img.src = link.href;
      await img.decode();
      const c = document.createElement("canvas");
      c.width = c.height = 16;
      const g = c.getContext("2d");
      g.drawImage(img, 0, 0, 16, 16);
      const px = (x, y) => Array.from(g.getImageData(x, y, 1, 1).data);
      let pointer = 0;
      for (let y = 7; y < 14; y++) for (let x = 7; x < 13; x++) if (px(x, y)[1] > 150) pointer += 1;
      return { type: link.type, same: new URL(link.href).origin === location.origin, size: img.naturalWidth, cursor: px(9, 10), inside: px(5, 10), pointer };
    });
    assert.equal(icon.type, "image/svg+xml");
    assert.ok(icon.same);
    assert.equal(icon.size, 32);
    assert.ok(icon.cursor[1] > 150 && icon.cursor[0] < 100, "pointer pixel is teal " + icon.cursor);
    assert.ok(icon.inside[1] < 80, "window interior is dark " + icon.inside);
    assert.ok(icon.pointer >= 12, "pointer covers a readable patch at 16 px: " + icon.pointer);
    assert.deepEqual(await p.evaluate(() => window.violations), []);
    await p.close();
  });
});
