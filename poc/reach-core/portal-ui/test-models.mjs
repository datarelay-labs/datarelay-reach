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
  pages.add(model.page);
}
assert.equal(pages.size, 10);
console.log(files.length + " models validated across " + pages.size + " pages");
