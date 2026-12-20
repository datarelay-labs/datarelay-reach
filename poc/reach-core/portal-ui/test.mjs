import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import Ajv from "../../browser/node_modules/ajv/dist/ajv.js";
import { chromium } from "../../browser/node_modules/playwright/index.mjs";
const read = (file) => readFileSync(file, "utf8");
const json = (file) => JSON.parse(read(file));
const fixtures = readdirSync("fixtures").map((name) => [
  name,
  json("fixtures/" + name),
]);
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
test("schema", () => {
  const validate = new Ajv().compile(json("model.schema.json"));
  assert.equal(fixtures.length, 30);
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
async function checkForms(p, m) {
  const expected = forms(m);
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
async function geometry(p) {
  const failures = await p.evaluate(() => {
    const bad = [];
    const previous = document.activeElement;
    if (
      document.documentElement.scrollWidth !==
      document.documentElement.clientWidth
    )
      bad.push("document overflow");
    for (const x of document.querySelectorAll("button,a,input,textarea")) {
      if (!x.getClientRects().length || x.closest("[inert],[aria-hidden=true]"))
        continue;
      if (x.matches(".dr-shell__skip-link")) x.focus();
      const r = x.getBoundingClientRect();
      if (x.matches('input[name="confirm"]')) {
        const button = x.form.querySelector("button").getBoundingClientRect();
        if (r.left !== button.left || r.bottom >= button.top ||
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
    previous.focus();
    return bad;
  });
  assert.deepEqual(failures, []);
}
test("Chromium", async (t) => {
  const policy = json("csp.json").portal;
  let model;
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
      return res.end(`<!doctype html><div id="reach-root"><form action="/native-login/member/session"><input type="hidden" name="resume" value="fixture"></form></div><script type="application/json" id="reach-model">${JSON.stringify(entry)}</script><script defer src="/assets/portal.js"></script>`);
    }
    if (req.url === "/native-login/member/portal/target") {
      res.setHeader("Content-Security-Policy", policy.replace("connect-src 'none'", "connect-src 'self'"));
      res.setHeader("Content-Type", "text/html");
      return res.end(`<!doctype html><div id="reach-root"><div id="pending-logins">Original pending link</div><script defer src="/native-login/member/pending.js"></script></div><script type="application/json" id="reach-model">${read("fixtures/target.json")}</script><script defer src="/assets/portal.js"></script>`);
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
    res.end(
      `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/assets/portal.css"><div id="reach-root"><p id="fallback">Fallback</p></div><script type="application/json" id="reach-model">${JSON.stringify(model).replaceAll("<", "\\u003c")}</script><script type="module" src="/assets/portal.js"></script>`,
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
  for (const width of [360, 390, 430, 1280]) {
    await p.setViewportSize({ width, height: 840 });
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
        assert.equal(await p.locator("h1").innerText(), m.title);
        if (m.nav.length || m.page === "login") {
          const brand = m.page === "login" ? ".dr-auth-layout__product" : ".dr-shell__product-name";
          assert.equal(await p.locator(brand).textContent(), "Reach");
          assert.equal(await p.locator(".dr-auth-layout__product-subtitle, .dr-shell__product-subtitle").textContent(), "Member portal");
        }
        if (m.page === "overview") {
          const cards = p.locator(".reach-stats .dr-card");
          assert.equal(await cards.count(), m.stats ? 3 : 0);
          if (m.stats) {
            const boxes = await cards.evaluateAll(xs => xs.map(x => x.getBoundingClientRect().toJSON()));
            for (const [i, stat] of m.stats.entries()) {
              assert.equal(await cards.nth(i).locator(".dr-card__title").innerText(), stat.label);
              assert.equal(await cards.nth(i).locator("strong").innerText(), stat.value);
              if (stat.detail) assert.ok((await cards.nth(i).innerText()).includes(stat.detail));
              if (i && width < 768) {
                assert.equal(boxes[i].left, boxes[0].left);
                assert.ok(boxes[i].top >= boxes[i - 1].bottom);
              } else if (i) assert.equal(boxes[i].top, boxes[0].top);
            }
          }
          const warning = p.locator(".dr-alert--warning").filter({ hasText: "Sign-in needed for" });
          const needed = m.readiness.some(b => b.lines.includes("login_required"));
          assert.equal(await warning.count(), Number(needed));
          if (needed) {
            assert.ok((await warning.innerText()).includes(m.attention.text));
            assert.equal(await warning.locator("a").getAttribute("href"), m.attention.path);
            assert.ok(await p.getByText("Sign-in required", { exact: true }).isVisible());
          }
        }
        if (m.tasks) {
          const tasks = p.locator(".dr-admin__task-grid .dr-card");
          assert.equal(await tasks.count(), m.tasks.length);
          assert.equal(await tasks.locator(".dr-card__body:empty:visible").count(), 0);
          for (const [i, task] of m.tasks.entries()) {
            const text = await tasks.nth(i).textContent();
            assert.ok(text.includes(task.description));
            assert.ok(text.includes(task.availability.replace("_", " ")));
          }
        }
        if (m.page === "target" && m.subtitle)
          assert.ok((await p.locator(".dr-alert--info").allTextContents()).includes(m.subtitle));
        const headings = await p.locator("h2").allTextContents();
        if (m.cards)
          assert.deepEqual(headings, [
            ...(m.address ? ["Common MCP endpoint"] : []),
            ...m.cards.map((c) => c.title),
            ...(m.readiness?.length ? ["Readiness"] : []),
          ]);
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
          assert.equal(await p.locator("[data-testid=foundation-administration-hub]").count(), 1);
          assert.equal(await p.locator(".dr-admin-hub__group").count(), 4);
          // Members can only read this view: no Open or Manage action may be offered.
          assert.equal(await p.locator(".dr-admin-hub button").count(), 0);
          assert.equal(await p.locator(".dr-admin-hub a").count(), 0);
          // Every task stays in the group the Core put it in, with the Core's own text.
          const ids = {
            "Access & Security": "access-security",
            "Platform & Network": "platform-network",
            "Lifecycle & Recovery": "lifecycle-recovery",
            "Operations & Audit": "operations-audit",
          };
          for (const task of m.tasks) {
            const group = p.locator(`.dr-admin-hub__group[data-group-id="${ids[task.group]}"]`);
            const text = await group.locator(".dr-card", { hasText: task.label }).textContent();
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
        for (const b of m.cards?.flatMap((c) => c.sections) ?? [])
          assert.ok(
            (await p.locator("h3").allTextContents()).includes(b.title),
          );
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
        await checkForms(p, m);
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
    for (const width of [360, 390, 430, 1280]) {
      await p.setViewportSize({ width, height: 800 });
      for (const [name, m] of fixtures) {
        const isPublic = ["public", "docs"].includes(m.page);
        if (!isPublic && !m.tasks && !["login.json", "overview.json"].includes(name))
          continue;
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
            const cards = root.locator(".dr-admin__task-grid .dr-card");
            assert.equal(await cards.count(), m.tasks.length);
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
  await t.test("Continuation survives mount outside the model", async () => {
    await p.goto(url + "/continuation");
    const resume = p.locator("[data-dr-theme] form input[name=resume]");
    assert.equal(await resume.inputValue(), "fixture");
    assert.equal(await resume.count(), 1);
  });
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
