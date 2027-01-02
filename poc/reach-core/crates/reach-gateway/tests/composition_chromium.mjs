import {createRequire} from "node:module";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

const {chromium} = createRequire(new URL("../../../../browser/package.json", import.meta.url))("playwright");
const [base, desktop] = process.argv.slice(2);
const [owner, alice, bobby] = JSON.parse(readFileSync(0, "utf8"));
const browser = await chromium.launch();
const open = async cookie => {
  const context = await browser.newContext();
  if (cookie) {
    const [name, value] = cookie.split("=");
    await context.addCookies([{name,value,domain:"127.0.0.1",path:"/",httpOnly:true,secure:true,sameSite:"Strict"}]);
  }
  return context.newPage();
};
try {
  const anonymous = await open();
  await anonymous.goto(base + "/native-login/owner/");
  assert.equal(await anonymous.locator('input[name="secret"][type="password"]').count(), 1);
  const ownerPage = await open(owner);
  await ownerPage.goto(base + "/native-login/owner/");
  assert.equal(await ownerPage.getByRole("link",{name:"Open trusted login 1"}).count(), 1);
  const foreign = await open(bobby);
  assert.equal((await foreign.goto(base + desktop)).status(), 400);
  const site = "/native-login/site-add?site_id=11111111-2222-3333-4444-555555555555";
  assert.equal((await foreign.goto(base + site)).status(), 404);
  await anonymous.goto(base + site);
  await anonymous.getByRole("heading",{name:"Sign in to continue"}).waitFor();
  assert.equal(new URL(anonymous.url()).searchParams.get("b"),"1");
  const page = await open(alice);
  assert.equal((await page.goto(base + desktop)).status(), 200);
  await page.getByLabel("Remote username").fill("human");
  await page.getByLabel("Remote password").fill("synthetic-remote-password");
  const sent = [];
  page.on("request", req => { if (req.method()==="POST" && req.url()===base+desktop) sent.push(req); });
  // Pressed again while the desktop is still answering: the browser drops its first request and makes a second.
  const box = await page.getByRole("button",{name:"Sign in"}).boundingBox();
  for (const wait of [250, 0]) {
    await page.mouse.click(box.x + 5, box.y + 5);
    await new Promise(resolve => setTimeout(resolve, wait));
  }
  await page.getByRole("heading",{name:"Connected"}).waitFor({timeout:10000});
  assert.equal(sent.length, 2);
  assert.equal((await sent[0].allHeaders()).origin,"null");
  // The browser that sent the form is told its answer again, with nothing to send; another person's is refused.
  assert.equal((await page.goto(base + desktop)).status(), 200);
  await page.getByText("already sent").waitFor();
  assert.equal(await page.getByLabel("Remote password").count(), 0);
  assert.equal((await foreign.goto(base + desktop)).status(), 400);
} finally {
  await browser.close();
}
