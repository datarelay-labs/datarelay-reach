// Human-operated native browser proof. Never fills, reads, or submits login fields.
import { chromium } from "playwright";
import { createInterface } from "node:readline/promises";
import { mkdtemp, rm, statfs } from "node:fs/promises";
import { join } from "node:path";
import { settings } from "./surface_probe.mjs";

const TMPFS_MAGIC = 0x01021994;
const result = {native_login_verified:false,current_user_read:false,native_logout_verified:false};
const graphical = !!(process.stdin.isTTY && process.stdout.isTTY && process.env.DISPLAY);
let browser, dir, ui;
async function main() {
  if (!graphical)
    throw new Error("A human-operated graphical Linux terminal is required.");
  if ((await statfs("/dev/shm")).type !== TMPFS_MAGIC)
    throw new Error("Memory-backed workspace is required.");
  const cfg=settings(process.argv[2],process.argv[3]||"");
  if(process.argv.length>4) throw new Error("Only approved origin and optional public pin accepted.");
  dir=await mkdtemp(join("/dev/shm","isoc-native-ui-"));
  // Browser temporary profile and cache in tmpfs. Do not use a persistent context.
  process.env.TMPDIR=dir;
  process.env.XDG_CACHE_HOME=dir;
  process.env.XDG_CONFIG_HOME=dir;
  delete process.env.SSLKEYLOGFILE;
  delete process.env.DEBUG;
  delete process.env.PWDEBUG;
  browser=await chromium.launch({headless:false,chromiumSandbox:true,
    args:["--no-proxy-server","--disable-background-networking",
          ...(cfg.pin?["--ignore-certificate-errors-spki-list="+cfg.pin]:[])],
    timeout:15000});
  const ctx=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
  // The native UI must remain functional. Do not intercept credential bodies or headers.
  await ctx.route("**/*",route=>{
    const u=new URL(route.request().url());
    return u.origin===cfg.origin?route.continue():route.abort();
  });
  await ctx.routeWebSocket("**/*",ws=>{
    const u=new URL(ws.url());
    if(u.protocol==="wss:" && "https://"+u.host===cfg.origin) ws.connectToServer();
    else ws.close();
  });
  const page=await ctx.newPage();
  await page.goto(cfg.origin+"/",{waitUntil:"domcontentloaded",timeout:20000});
  async function authenticationStatus(){
    if(new URL(page.url()).origin!==cfg.origin) return null;
    return page.evaluate(async(expected)=>{
      if(location.origin!==expected) return null;
      const r=await fetch("/auth/is_authenticated",{credentials:"same-origin",redirect:"error",cache:"no-store"});
      if(!r.ok) return null;
      const v=await r.json();
      return typeof v.isAuthenticated==="boolean"?v.isAuthenticated:null;
    },cfg.origin);
  }
  if(await authenticationStatus()!==false) throw new Error("Unexpected initial session state.");
  ui=createInterface({input:process.stdin,output:process.stdout});
  console.log("Approved native DP:",cfg.origin);
  console.log("Use the visible product browser to sign in normally. Do not enter credentials in this terminal.");
  await ui.question("When the normal UI is fully logged in, press Enter here (no other input): ");
  result.native_login_verified=await authenticationStatus()===true;
  if(!result.native_login_verified) throw new Error("Native authentication not established.");
  {
    // Only a fixed read. Never return raw account metadata or session material.
    result.current_user_read=await page.evaluate(async(expected)=>{
      if(location.origin!==expected) return false;
      const r=await fetch("/auth/getcurrentuser",{credentials:"same-origin",redirect:"error",cache:"no-store"});
      if(!r.ok) return false;
      const v=await r.json();
      return !!v.data && typeof v.data==="object" &&
             ["name","email","user_id"].some(k=>typeof v.data[k]==="string" && v.data[k].length>0);
    },cfg.origin);
  }
  console.log("Use the product's normal current-session Logout button. Do not clear all sessions.");
  await ui.question("After native logout, press Enter here: ");
  result.native_logout_verified=await authenticationStatus()===false;
}
try {
  await main();
} catch(e) {
  // Suppress browser/network traces. Only fixed operator-safe messages.
  result.error=graphical?"Native graphical proof incomplete; verify normal UI.":"Human-operated graphical terminal with DISPLAY required.";
} finally {
  if(ui) ui.close();
  if(browser) await browser.close().catch(()=>{});
  if(dir) await rm(dir,{recursive:true,force:true});
}
console.log(JSON.stringify(result));
if(!result.native_login_verified||!result.current_user_read||!result.native_logout_verified)
  process.exitCode=1;
