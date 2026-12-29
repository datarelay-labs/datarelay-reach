// A person's own browser window on the pages the Core serves, for the scenarios that look at them: Chromium at the trusted
// address, over TLS, with the person's session.
import http from "node:http";
import https from "node:https";
import { createRequire } from "node:module";
import { createRelayCertificate } from "../../../../../browser/pinned_browser_proxy.mjs";

const { chromium } = createRequire(new URL("../../../../../browser/package.json", import.meta.url))("playwright");

export async function personsWindows({ addr, origin }) {
  const [host, port] = addr.split(":");
  const { key, cert } = await createRelayCertificate();
  // Slowed down on request, as a poor line would be: so many bytes a second.
  let rate = Infinity;
  const bytes = { down: 0 };
  const edge = https.createServer({ key, cert }, (request, response) => {
    const upstream = http.request({ host, port: Number(port), method: request.method, path: request.url, headers: { ...request.headers, host: addr } }, answer => {
      response.writeHead(answer.statusCode, answer.headers);
      answer.on("data", chunk => {
        bytes.down += chunk.length;
        const free = response.write(chunk);
        if (rate !== Infinity) { answer.pause(); setTimeout(() => answer.resume(), chunk.length / rate * 1000); }
        else if (!free) { answer.pause(); response.once("drain", () => answer.resume()); }
      });
      answer.on("end", () => response.end());
      answer.on("error", () => response.destroy());
    });
    upstream.on("error", () => response.destroy());
    response.on("close", () => upstream.destroy());
    request.pipe(upstream);
  });
  await new Promise(done => edge.listen(0, "127.0.0.1", done));
  const name = new URL(origin).hostname;
  const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP ${name}:443 127.0.0.1:${edge.address().port}`] });
  return {
    bytes,
    slow: value => { rate = value ?? Infinity; },
    async window(cookie, options = {}) {
      const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1366, height: 768 }, ...options });
      await context.addCookies(cookie.split("; ").map(pair => { const at = pair.indexOf("="); return { name: pair.slice(0, at), value: pair.slice(at + 1), url: origin, secure: true }; }));
      return context;
    },
    async close() { await browser.close(); edge.closeAllConnections(); edge.close(); },
  };
}

/** What the viewer in this page says. */
export const said = page => page.evaluate(() => {
  const text = id => document.getElementById(id)?.textContent ?? "";
  const shown = id => { const element = document.getElementById(id); return Boolean(element && element.getClientRects().length && !element.closest("[hidden]")); };
  return { control: text("control"), state: document.getElementById("bar")?.dataset.control, link: document.getElementById("bar")?.dataset.link, status: text("status"),
    address: document.getElementById("tab-origin")?.title ?? document.getElementById("target")?.title, over: shown("notice") ? text("notice-title") : null,
    buttons: ["return", "take", "close", "more"].filter(shown), picture: document.getElementById("screen")?.src ?? "" };
});
export const until = async (page, wanted, ms = 15000) => {
  const end = Date.now() + ms;
  let last;
  do { last = await said(page).catch(() => null); if (last && wanted(last)) return last; await new Promise(done => setTimeout(done, 50)); } while (Date.now() < end);
  return null;
};
