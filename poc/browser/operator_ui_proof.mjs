// Human-operated native browser proof. Never fills, reads, or submits login fields.
import { chromium } from "playwright";
import { createInterface } from "node:readline/promises";
import { mkdtemp, rm, statfs, stat, realpath } from "node:fs/promises";
import { join } from "node:path";
import { homedir } from "node:os";
import { settings } from "./surface_probe.mjs";
import { createReadProof } from "./read_catalog.mjs";
import { askUiIdentifier } from "./operator_input.mjs";
import { verifyNativeLogout } from "./logout_proof.mjs";
import { requestCurrentSessionLogout } from "./native_logout.mjs";
const batch=process.env.ISOC_POC_BATCH==="1";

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
  const batchRunner=batch?(await import("../mcp/native_read_batch.mjs")).runNativeReadBatch:null;
  if(process.argv.length>4) throw new Error("Only approved origin and optional public pin accepted.");
  // If launched by private_novnc, nest browser files in the wrapper's owned
  // memory workspace so outer cleanup also removes them after a signal.
  let parent="/dev/shm";
  if(process.env.TMPDIR?.startsWith("/dev/shm/isoc-novnc.")){
    const candidate=await realpath(process.env.TMPDIR);
    const meta=await stat(candidate);
    if(!/^\/dev\/shm\/isoc-novnc\.[A-Za-z0-9]+$/.test(candidate) ||
       !meta.isDirectory() || meta.uid!==process.getuid() || (meta.mode&0o077)!==0 ||
       (await statfs(candidate)).type!==TMPFS_MAGIC)
      throw new Error("Invalid private memory workspace.");
    parent=candidate;
  }
  dir=await mkdtemp(join(parent,"isoc-native-ui-"));
  process.env.PLAYWRIGHT_BROWSERS_PATH=process.env.PLAYWRIGHT_BROWSERS_PATH ||
    join(homedir(),".cache","ms-playwright");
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
  await page.locator("input[name=username]").waitFor({state:"visible",timeout:15000});
  const proof=createReadProof(page,cfg.origin);
  if((await proof.status()).authenticated!==false) throw new Error("Unexpected initial session state.");
  ui=createInterface({input:process.stdin,output:process.stdout});
  console.log("Approved native DP:",cfg.origin);
  console.log("Use the visible product browser to sign in normally. Do not enter credentials in this terminal.");
  await ui.question("When the normal UI is fully logged in, press Enter here (no other input): ");
  result.native_login_verified=(await proof.status()).authenticated===true;
  if(!result.native_login_verified) throw new Error("Native authentication not established.");
  if(batchRunner){
    Object.assign(result,await batchRunner(proof,
      ()=>requestCurrentSessionLogout(page,cfg.origin,proof),verifyNativeLogout));
    result.current_user_read=result.mcp_native_read===true;
    return;
  }
  result.ui_identity_match=false;
  result.identity_comparison="NOT_RUN";
  result.preferences_candidate="NOT_RUN";
  try {
    console.log("Open the native account/profile view. Only ONE visible username or email is needed; no user_id.");
    const identifier=await askUiIdentifier(ui);
    const compared=await proof.compareVisibleIdentifier(identifier);
    result.current_user_read=compared.current_user_read===true;
    result.ui_identity_match=compared.identity_match===true;
    result.identity_comparison=identifier===null?"SKIPPED":result.ui_identity_match?"MATCH":"MISMATCH";
    // Separate optional discovery candidate; never register it as a verified operation.
    if(result.ui_identity_match) {
      console.log("Optional read-only preferences check: open your own UI preferences.");
      console.log("Use exact IANA time zone and language code if both are identifiable; otherwise press Enter to skip.");
      const timezone=(await ui.question("UI timezone (e.g. UTC / Asia/Seoul, Enter to skip): ")).trim();
      if(timezone) {
        const language=(await ui.question("UI language code (e.g. en / ko): ")).trim();
        try {
          const prefs=await proof.inspectPreferences(timezone,language);
          result.preferences_candidate=prefs;
        } catch { result.preferences_candidate={preferences_read:false,timezone_match:false,language_match:false}; }
      } else result.preferences_candidate="NOT_RUN";
    } else result.preferences_candidate="NOT_RUN";
  } catch {
    result.read_check_error="Read or comparison incomplete; continue to native logout.";
    console.log(result.read_check_error);
  }
  console.log("Use the product's normal current-session Logout button. Do not clear all sessions.");
  await ui.question("After native logout, press Enter here: ");
  Object.assign(result,await verifyNativeLogout(proof));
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
if(!result.native_login_verified||!result.current_user_read||!result.native_logout_verified||
   !result.post_logout_read_denied||
   (batch?!(result.mcp_sdk_connected&&result.mcp_tools_verified&&result.mcp_native_read&&
      result.mcp_invalid_input_denied&&result.mcp_unknown_operation_denied&&result.mcp_post_logout_denied):!result.ui_identity_match))
  process.exitCode=1;
