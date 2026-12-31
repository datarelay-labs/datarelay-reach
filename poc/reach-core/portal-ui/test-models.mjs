import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import Ajv from "../../browser/node_modules/ajv/dist/ajv.js";

const dir = process.env.REACH_PORTAL_MODEL_DUMP;
assert.ok(dir, "Set REACH_PORTAL_MODEL_DUMP to the gateway test dump directory");
const validate = new Ajv().compile(JSON.parse(readFileSync("model.schema.json","utf8")));
const pages = new Set();
const files = readdirSync(dir).filter(name => name.endsWith(".json"));
for (const name of files) {
  const model = JSON.parse(readFileSync(dir + "/" + name, "utf8"));
  assert.ok(validate(model), name + JSON.stringify(validate.errors));
  assert.doesNotMatch(JSON.stringify(model), /"(?:cookie|token|access_token|refresh_token|resume)"\s*:/i, name);
  if (model.page === "applications") {
    for (const card of model.cards.filter(c => c.sections[0]?.kind === "Desktop target")) {
      const {sessions = [], forms = [], connection} = card.sections[1];
      assert.equal(connection.kind, "rdp");
      assert.equal(connection.registration.id, card.id.slice(8));
      assert.equal(connection.works.length, sessions.length);
      for (const row of connection.works) {
        const session = sessions.find(s => s.work_id === row.id);
        assert.ok(session);
        if (session.login_generation) assert.equal(row.generation,session.login_generation);
        if (session.login) assert.equal(row.next_action,"Finish the sign-in page you opened");
      }
      const waiting = sessions.filter(s => ["none","disconnected"].includes(s.state));
      assert.equal(forms.length, waiting.length, name);
      for (const session of waiting) {
        assert.match(session.login_generation, /^[0-9]{1,20}$/);
        const matches = forms.filter(f => f.fields.some(x => x.name === "work" && x.value === session.work_id));
        assert.equal(matches.length, 1, name);
        const [form] = matches;
        assert.equal(form.method, "post");
        assert.equal(form.action, "/native-login/member/portal");
        assert.equal(form.fields.length, 6);
        assert.deepEqual(Object.fromEntries(form.fields.map(f => [f.name, f.value])), {
          id:card.id.slice(8), generation:session.login_generation, work:session.work_id,
          site:"", action:"login", surface:"desktop",
        });
      }
    }
    for (const card of model.cards.filter(c => c.id?.startsWith("site-"))) {
      const [registration, authentication] = card.sections;
      assert.ok(registration.kind && registration.engines && authentication.auth, name);
      const c = authentication.connection;
      assert.equal(c.kind, "browser");
      assert.equal("site-" + c.registration.id, card.id);
      assert.equal(c.registration.alias,card.title);
      assert.ok(c.impacts.disconnect && c.impacts.remove && c.impacts.close);
      assert.equal(card.sections[2].connection?.kind,registration.kind === "DP" ? "native_api" : undefined);
      assert.doesNotMatch(JSON.stringify(c),/\/native-login\/|login complete/i);
      assert.ok(registration.forms.every(f => f.fields.some(x =>
        x.name === "site_id" && "site-" + x.value === card.id)), name);
    }
  }
  if (model.page === "overview") {
    for (const row of model.readiness) {
      assert.ok(row.kind && row.links.length === 1, name);
      assert.equal(row.sessions, undefined);
      assert.equal(row.work, undefined);
      assert.equal(row.browsers, undefined);
      if (row.kind === "Desktop target") {
        assert.deepEqual(row.lines, []);
        assert.equal(row.auth, undefined);
      } else {
        assert.match(row.auth, /^(ready|saved|human|unavailable|expired|login_required|none)$/);
        if (row.kind === "DP") assert.ok(row.account);
      }
    }
  }
  if (model.page === "sessions") {
    for (const block of model.cards.flatMap(c => c.sections)) {
      if (!block.work) continue;
      const fields = Object.fromEntries(block.forms[0].fields.map(f => [f.name, f.value]));
      assert.equal(block.work.id, fields.id);
      assert.equal(String(block.work.generation), fields.generation);
      assert.equal(block.work.client, "Claude");
      assert.doesNotMatch(JSON.stringify(block), /principal|grant-0|abcdef123456/);
    }
  }
  if (["applications","target","sessions"].includes(model.page)) {
    for (const card of model.cards) {
      for (const block of card.sections) {
        for (const session of block.sessions ?? []) {
          assert.ok(Number.isSafeInteger(session.created_ms));
          assert.ok(!block.lines.join(" ").includes(session.work_id));
          if (model.page !== "applications") assert.equal(session.login_generation, undefined);
          if (model.page === "target") {
            for (const form of block.forms ?? [])
              assert.equal(form.fields.find(f=>f.name === "work").value,session.work_id);
          }
        }
      }
    }
  }
  pages.add(model.page);
}
// "password" stands alone in the gateway test administration_pages_fit_the_schema.
// Groups are a page of the Administration since the owner's acceptance round (UAT-02). The page "team" is not made any more.
assert.deepEqual([...pages].sort(), ["admin","administration","applications","clients","docs","files","login","overview",
  "public","sessions","sign-ins"]);
// Target login redirects to Applications. No standalone model is emitted.
assert.ok(!pages.has("target"));
for (const page of ["clients","files"]) {
  const rows = files.map(name => JSON.parse(readFileSync(dir+"/"+name,"utf8")))
    .filter(m => m.page === page).flatMap(m => m.cards.flatMap(c => c.sections));
  assert.ok(rows.length);
  for (const row of rows) {
    const fields = Object.fromEntries(row.forms[0].fields.map(f=>[f.name,f.value]));
    if (page === "clients") {
      assert.equal(row.grant.id,fields.id);
      assert.equal(row.grant.scope,"mcp:tools");
      assert.equal(row.grant.created,"2023-11-14T22:13:20.000Z");
      assert.equal(row.grant.last_used,row.grant.id === "grant-0" ? "2023-11-15T22:13:20.000Z" : undefined);
      assert.ok(row.lines.includes("Client "+row.grant.client));
    } else {
      assert.equal(row.evidence.filename,"reach-capture-"+row.evidence.sha.slice(0,12)+".png");
      assert.equal(row.evidence.retention,fields.work === "member" ? "Kept" : "Temporary");
    }
  }
}


// A connection and every nested record use the same closed schema as the rest of v1.
const emptyDesktop = JSON.parse(readFileSync("fixtures/applications-desktop-empty.json","utf8"));
assert.ok(validate(emptyDesktop), JSON.stringify(validate.errors));
for (const key of ["registration", "target_auth", "impacts", null]) {
  const invalid = structuredClone(emptyDesktop);
  const c = invalid.cards[0].sections[1].connection;
  (key ? c[key] : c).unexpected = "private";
  assert.equal(validate(invalid), false);
}
// "ready" is a state since a public site needs no sign-in (UAT-09). A word nobody defined is still none.
for (const change of [{status:"online"}, {next_action:""}, {works:[{principal:"private"}]}]) {
  const invalid = structuredClone(emptyDesktop);
  Object.assign(invalid.cards[0].sections[1].connection,change);
  assert.equal(validate(invalid), false);
}

console.log(files.length + " models validated across " + pages.size + " pages");
