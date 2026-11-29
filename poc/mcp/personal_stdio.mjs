// Personal graphical Linux stdio candidate. Operator config only; AI cannot
// specify credentials, origins, account or session IDs through MCP.
import {chromium} from "../browser/node_modules/playwright/index.mjs";
import {mkdtemp,mkdir,rm,statfs} from "node:fs/promises";
import {join} from "node:path";
import {homedir} from "node:os";
import {settings} from "../browser/surface_probe.mjs";
import {createReadProof} from "../browser/read_catalog.mjs";
import {requestCurrentSessionLogout} from "../browser/native_logout.mjs";
import {verifyNativeLogout} from "../browser/logout_proof.mjs";
import {bindNativeIdentity} from "./bound_identity.mjs";
import {createReadMcpServer} from "./native_read_batch.mjs";
import {StdioServerTransport} from "@modelcontextprotocol/sdk/server/stdio.js";

let dir,browser,page,raw,server,gateway,origin,closing,logoutResult;
const log=s=>process.stderr.write(s+"\n");
function logoutOnce(){
 if(!logoutResult)logoutResult=(async()=>{
   if(!raw||!page||page.isClosed())return {native_logout_verified:false,post_logout_read_denied:false};
   try{
     await requestCurrentSessionLogout(page,origin,raw);
     return await verifyNativeLogout(raw,{attempts:1});
   }catch{return {native_logout_verified:false,post_logout_read_denied:false};}
 })();
 return logoutResult;
}
function shutdown(){
 if(closing)return closing;
 closing=(async()=>{
   gateway?.close();
   if(raw){
     const r=await logoutOnce();
     log(r.logout_check==="PASS"?"Native logout verified.":"Native logout not verified.");
   }
   await server?.close().catch(()=>{});
   await browser?.close().catch(()=>{});
   if(dir)await rm(dir,{recursive:true,force:true});
 })();
 return closing;
}
async function start(){
 if(process.platform!=="linux"||process.getuid()===0||!process.env.DISPLAY||
    process.env.ISOC_PERSONAL_LAUNCH!=="1"||process.argv.length!==4)
   throw Error("Trusted graphical Linux operator launch required");
 const cfg=settings(process.argv[2]);origin=cfg.origin;
 const account=process.argv[3];
 if(!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account))throw Error("Exact operator-selected username required");
 if((await statfs("/dev/shm")).type!==0x01021994)throw Error("Memory workspace required");
 process.umask(0o077);
 dir=await mkdtemp(join("/dev/shm","isoc-personal-"));
 process.env.PLAYWRIGHT_BROWSERS_PATH=join(homedir(),".cache","ms-playwright");
 const runtime=join(dir,"runtime");await mkdir(runtime,{mode:0o700});
 process.env.TMPDIR=dir;process.env.XDG_CACHE_HOME=dir;process.env.XDG_CONFIG_HOME=dir;
 process.env.XDG_RUNTIME_DIR=runtime;
 delete process.env.SSLKEYLOGFILE;delete process.env.DEBUG;delete process.env.PWDEBUG;
 browser=await chromium.launch({headless:false,chromiumSandbox:true,
   args:["--no-proxy-server","--disable-background-networking"],timeout:15000});
 const ctx=await browser.newContext({serviceWorkers:"block",acceptDownloads:false,ignoreHTTPSErrors:false});
 await ctx.route("**/*",route=>{
   try{return new URL(route.request().url()).origin===origin?route.continue():route.abort();}
   catch{return route.abort();}
 });
 await ctx.routeWebSocket("**/*",ws=>{
   try{const u=new URL(ws.url());if(u.protocol==="wss:"&&"https://"+u.host===origin)ws.connectToServer();else ws.close();}
   catch{ws.close();}
 });
 page=await ctx.newPage();
 await page.goto(origin+"/",{waitUntil:"domcontentloaded",timeout:20000});
 raw=createReadProof(page,origin);
 if((await raw.status()).authenticated!==false)throw Error("Fresh anonymous context required");
 ({server,gateway}=createReadMcpServer(bindNativeIdentity(raw,account),{name:"isoc-personal-read-poc",logoutCurrent:logoutOnce}));
 const transport=new StdioServerTransport(process.stdin,process.stdout,{maxBufferSize:65536});
 server.onerror=()=>log("MCP protocol error.");
 await server.connect(transport);
 server.onclose=()=>{gateway.close();void shutdown().catch(()=>{process.exitCode=1;});};
 // stdio is protocol-only; status instructions go to stderr.
 log("Sign in normally in the dedicated product browser. MCP tools require the operator-selected account. Close the client or browser to end this instance.");
 page.on("close",()=>{void shutdown().catch(()=>{process.exitCode=1;});});
 browser.on("disconnected",()=>{void shutdown().catch(()=>{process.exitCode=1;});});
 process.stdin.once("end",()=>{void shutdown().catch(()=>{process.exitCode=1;});});
}
for(const s of ["SIGINT","SIGTERM","SIGHUP"])process.once(s,()=>{
 void shutdown().then(()=>process.exit(0),()=>process.exit(1));
});
try{await start();}
catch{log("Personal read Gateway startup failed. Requires approved HTTPS origin with normal certificate trust and a trusted graphical Linux session.");process.exitCode=1;await shutdown().catch(()=>{});}
