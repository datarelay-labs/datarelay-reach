import {createRequire} from "node:module";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

const requireBrowser = createRequire(new URL("../../../../browser/package.json", import.meta.url));
const {chromium} = requireBrowser("playwright");
const base = process.argv[2];
const cookies = JSON.parse(readFileSync(0, "utf8"));
const prefix = "/native-login/member/";
const browser = await chromium.launch();
try {
  const anonymous = await browser.newPage();
  assert.equal((await anonymous.goto(base + prefix + "pending")).status(), 401);
  await anonymous.goto(base + prefix);
  assert.equal(await anonymous.locator('input[name="code"][type="password"]').count(), 1);
  await anonymous.close();
  for (const [index, pair] of cookies.entries()) {
    const member = index === 0 ? "alice" : "bobby";
    const other = index === 0 ? "bobby" : "alice";
    const context = await browser.newContext();
    try {
      await context.addCookies([{name:"__Host-isoc_member",value:pair.split("=")[1],
        domain:"127.0.0.1",path:"/",httpOnly:true,secure:true,sameSite:"Strict"}]);
      const page = await context.newPage();
      await page.goto(base + prefix);
      const forms = await page.locator("form").count();
      assert.equal(await page.title(), "DataRelay Reach");
      const poll = await page.waitForResponse(r => r.url() === base + prefix + "pending");
      assert.equal(poll.status(), 200);
      const ownsLink = async name => page.locator("#pending-logins a[href$='/" + name + "/']").count();
      assert.equal(await ownsLink(member), 1);
      assert.equal(await ownsLink(other), 0);
      assert.equal(await page.locator("form").count(), forms);
    } finally { await context.close(); }
  }
} finally { await browser.close(); }
