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
    for (const card of model.cards.filter(c => c.id?.startsWith("site-"))) {
      const [registration, authentication] = card.sections;
      assert.ok(registration.kind && registration.engines && authentication.auth, name);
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
assert.equal(pages.size, 10);
for (const page of ["clients","files"]) {
  const rows = files.map(name => JSON.parse(readFileSync(dir+"/"+name,"utf8")))
    .filter(m => m.page === page).flatMap(m => m.cards.flatMap(c => c.sections));
  assert.ok(rows.length);
  for (const row of rows) {
    const fields = Object.fromEntries(row.forms[0].fields.map(f=>[f.name,f.value]));
    if (page === "clients") {
      assert.equal(row.grant.id,fields.id);
      assert.equal(row.grant.scope,"mcp:tools");
      assert.ok(row.lines.includes("Client "+row.grant.client));
    } else {
      assert.equal(row.evidence.filename,"reach-capture-"+row.evidence.sha.slice(0,12)+".png");
      assert.equal(row.evidence.retention,fields.work === "member" ? "Kept" : "Temporary");
    }
  }
}
console.log(files.length + " models validated across " + pages.size + " pages");
