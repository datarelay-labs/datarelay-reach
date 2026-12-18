// Real Chromium through a fixture TLS proxy to the Rust HTTP viewer and back
// to the unchanged Node viewer driver. No upstream or real account is used.
import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {once} from "node:events";
import {createInterface} from "node:readline";
import http from "node:http";
import https from "node:https";
import {createRelayCertificate} from "../../browser/pinned_browser_proxy.mjs";
import {waitForSettledViewer} from "../../browser/viewer_settle.mjs";
import {createViewerDriverHost} from "../../browser/viewer_driver.mjs";
import {serveViewerDriver} from "../../browser/viewer_socket.mjs";

const requireBrowser = createRequire(new URL("../../browser/package.json", import.meta.url));
const {chromium} = requireBrowser("playwright");
const [port, socket] = process.argv.slice(2);
const {key, cert, pin} = await createRelayCertificate();
const proxy = https.createServer({key, cert}, (req, res) => {
  const upstream = http.request({host:"127.0.0.1", port, method:req.method, path:req.url, headers:req.headers}, result => {
    res.writeHead(result.statusCode, result.headers);
    result.on("error", () => res.destroy());
    result.pipe(res);
  });
  upstream.on("error", () => res.destroy());
  res.once("close", () => upstream.destroy());
  req.pipe(upstream);
});
const input = createInterface({input:process.stdin})[Symbol.asyncIterator]();
let browser;
let driver;
try {
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const origin = "https://127.0.0.1:" + proxy.address().port;
  browser = await chromium.launch({
    headless:true, chromiumSandbox:true, args:["--no-proxy-server", "--ignore-certificate-errors-spki-list=" + pin],
  });
  const productContext = await browser.newContext({viewport:{width:1024,height:640}});
  const product = await productContext.newPage();
  await product.setContent('<!doctype html><meta charset="utf-8"><input id="login" autofocus aria-label="Test login">');
  const signal = new AbortController();
  const host = createViewerDriverHost();
  let returned = false;
  driver = await serveViewerDriver({path:socket, attachDriver:({onEnded}) => host.attach({
    page:product, signal:signal.signal, returnControl:async () => { returned = true; return true; }, onEnded,
  })});
  process.stdout.write(origin + "\n");
  const message = await input.next();
  assert.equal(message.done, false);
  assert.match(message.value, /^[a-f0-9-]{36}$/u);
  const url = origin + "/native-login/" + message.value + "/";
  const human = await browser.newContext({serviceWorkers:"block", viewport:{width:1280,height:1000}});
  const viewer = await human.newPage();
  assert.equal((await viewer.goto(url)).status(), 404);
  await human.addCookies([{name:"fixture_owner",value:"viewer-owner",url:origin}]);
  assert.equal((await viewer.goto(url)).status(), 200);
  await viewer.waitForFunction(() => document.getElementById("screen")?.naturalWidth > 0, null, {timeout:15000});
  await waitForSettledViewer(viewer, product);
  const box = await product.locator("#login").boundingBox();
  const viewport = product.viewportSize();
  const pixels = await viewer.evaluate(() => {
    const rect = document.getElementById("screen").getBoundingClientRect();
    return {left:rect.left, top:rect.top, width:rect.width, height:rect.height};
  });
  await viewer.mouse.click(
    pixels.left + (box.x + box.width / 2) * pixels.width / viewport.width,
    pixels.top + (box.y + box.height / 2) * pixels.height / viewport.height,
  );
  await viewer.keyboard.type("synthetic-input");
  await product.waitForFunction(() => document.getElementById("login").value === "synthetic-input", null, {timeout:15000});
  const result = await viewer.evaluate(async () => (await fetch("return", {method:"POST"})).status);
  assert.equal(result, 204);
  assert.equal(returned, true);
  assert.deepEqual(product.viewportSize(), {width:1024,height:640});
  // The browser trusts the relay through its SPKI pin; a Playwright API request context would not, so ask from the page.
  assert.equal(await viewer.evaluate(async address => (await fetch(address)).status, url), 404);
} finally {
  await driver?.close();
  await browser?.close();
  proxy.closeAllConnections();
  await new Promise(resolve => proxy.close(resolve));
  process.stdin.destroy();
}
