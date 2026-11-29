// Actual transport smoke using a disposable Xvfb display and synthetic VNC authentication.
import assert from "node:assert/strict";
import net from "node:net";
import {readFile} from "node:fs/promises";
import { chromium } from "playwright";

async function securityTypes() {
  const socket=net.createConnection({host:"127.0.0.1",port:15900});
  const iter=socket[Symbol.asyncIterator]();
  let buffer=Buffer.alloc(0);
  async function read(n) {
    while(buffer.length<n) {
      const next=await iter.next();
      if(next.done) throw new Error("RFB ended");
      buffer=Buffer.concat([buffer,next.value]);
    }
    const v=buffer.subarray(0,n);buffer=buffer.subarray(n);return v;
  }
  socket.setTimeout(3000,()=>socket.destroy(new Error("RFB timeout")));
  try {
    const version=(await read(12)).toString("ascii");
    assert.match(version,/^RFB 003\.00[378]\n$/);
    socket.write("RFB 003.008\n");
    const n=(await read(1))[0];
    assert.ok(n>0);
    const types=[...await read(n)];
    assert.ok(types.includes(2),"VNC authentication not offered");
    assert.ok(!types.includes(1),"Unauthenticated VNC must not be offered");
    return types;
  } finally {socket.destroy();}
}
let headed, viewer;
try {
  const types=await securityTypes();
  headed=await chromium.launch({headless:false,chromiumSandbox:true,
    args:["--no-proxy-server"],timeout:15000});
  const hc=await headed.newContext();
  const hp=await hc.newPage();
  await hp.goto("data:text/html,<title>Synthetic private desktop</title><h1>Private display smoke</h1>");
  assert.equal(await hp.title(),"Synthetic private desktop");
  viewer=await chromium.launch({headless:true,chromiumSandbox:true,
    args:["--no-proxy-server"],timeout:15000});
  const page=await viewer.newPage();
  await page.goto("http://127.0.0.1:16080/vnc.html",{waitUntil:"domcontentloaded"});
  assert.match(await page.title(),/noVNC/i);
  await page.locator("#noVNC_connect_button").waitFor({state:"visible",timeout:10000});
  await page.locator("#noVNC_connect_button").click();
  await page.locator("#noVNC_password_input").waitFor({state:"visible",timeout:10000});
  // Only this self-test's synthetic VNC credential; never a real DP/operator credential.
  const fixturePassword=await readFile(process.argv[2],"utf8");
  assert.match(fixturePassword,/^[0-9a-f]{8}$/);
  await page.locator("#noVNC_password_input").fill(fixturePassword);
  await page.locator("#noVNC_credentials_button").click();
  await page.locator("html.noVNC_connected").waitFor({timeout:10000});
  await page.locator("canvas").first().waitFor({state:"visible",timeout:10000});
  console.log(JSON.stringify({loopback_only:true,headed_chromium:true,novnc_loaded:true,
    vnc_auth_required:true,synthetic_vnc_connected:true,rfb_security_types:types,real_dp_accessed:false}));
} finally {
  if(viewer) await viewer.close();
  if(headed) await headed.close();
}
