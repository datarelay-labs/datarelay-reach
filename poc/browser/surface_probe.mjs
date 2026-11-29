// Credential-free browser surface probe; no login, form submission, or session export.
import { chromium } from "playwright";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

export function settings(target, pin = "") {
  const u = new URL(target);
  if (u.protocol !== "https:" || u.username || u.password ||
      u.pathname !== "/" || u.search || u.hash || /\s/.test(target))
    throw new Error("explicit HTTPS origin required");
  if (pin) {
    if (!/^sha256\/\/[A-Za-z0-9+/]{43}=$/.test(pin))
      throw new Error("invalid public-key pin");
    const raw = Buffer.from(pin.slice(8), "base64");
    if (raw.length !== 32 || raw.toString("base64") !== pin.slice(8))
      throw new Error("invalid public-key pin");
  }
  return {origin:u.origin,pin:pin.slice(8)};
}

export function allowedRequest(target, url, method, resourceType) {
  try {
    const u = new URL(url);
    // No form submission, writes, cross-origin requests or authentication POST.
    return u.origin === target && (method === "GET" || method === "HEAD") &&
      ["document","script","stylesheet","image","font","xhr","fetch","other","manifest","media"].includes(resourceType);
  } catch { return false; }
}

export async function inspectSurface(target, pin) {
  const cfg = settings(target, pin);
  let browser;
  try {
    browser = await chromium.launch({headless:true,chromiumSandbox:true,
      args:["--no-proxy-server",...(cfg.pin?["--ignore-certificate-errors-spki-list="+cfg.pin]:[])],
      timeout:15000});
    const context = await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
    await context.route("**/*", route => allowedRequest(cfg.origin,
      route.request().url(),route.request().method(),route.request().resourceType())
      ? route.continue() : route.abort());
    await context.routeWebSocket("**/*", ws => ws.close());
    const page = await context.newPage();
    await page.goto(cfg.origin+"/",{waitUntil:"domcontentloaded",timeout:20000});
    const username = page.locator("input[name=username]");
    const password = page.locator("input[name=password]");
    const next = page.getByRole("button",{name:"Next",exact:true});
    await username.waitFor({state:"visible",timeout:15000});
    const actual = new URL(page.url());
    const result = {root_navigation:actual.origin===cfg.origin && actual.pathname==="/login",
      username_field:await username.isVisible(),password_field:await password.isVisible(),
      next_button:await next.isVisible(),credentials_submitted:false};
    result.preflight = result.root_navigation && result.username_field &&
      result.password_field && result.next_button;
    return result;
  } finally { if(browser) await browser.close(); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await inspectSurface(process.argv[2],process.argv[3]||"");
    console.log(JSON.stringify(result));
    if (!result.preflight) process.exitCode=1;
  } catch {
    console.log(JSON.stringify({preflight:false,credentials_submitted:false,
      error:"native browser surface preflight failed"}));
    process.exitCode=1;
  }
}
