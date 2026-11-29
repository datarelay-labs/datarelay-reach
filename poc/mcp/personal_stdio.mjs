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
import {openPrivateSocket,verifyWrapperWorkspace} from "./private_socket.mjs";

let dir,browser,page,raw,server,gateway,origin,closing,logoutResult,socketListener;
const socketMode=process.argv[2]==="--socket";
const log=s=>process.stderr.write(s+"\n");
function logoutOnce(){
 if(!logoutResult)logoutResult=(async()=>{
   if(!raw||!page||page.isClosed())return {native_logout_verified:false,post_logout_read_denied:false};
   const unknown={native_logout_verified:false,post_logout_read_denied:false};
   let timer;
   try{
     return await Promise.race([(async()=>{
       await requestCurrentSessionLogout(page,origin,raw);
       return await verifyNativeLogout(raw,{attempts:1});
     })(),new Promise(resolve=>{timer=setTimeout(()=>resolve(unknown),60000);})]);
   }catch{return unknown;}
   finally{clearTimeout(timer);}
 })();
 return logoutResult;
}
function shutdown(){
 if(closing)return closing;
 closing=(async()=>{
   gateway?.close();
   await socketListener?.close().catch(()=>{});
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
    process.env.ISOC_PERSONAL_LAUNCH!=="1"||process.argv.length!==(socketMode?5:4)||
    (socketMode&&!(process.stdin.isTTY&&process.stdout.isTTY&&process.stderr.isTTY)))
   throw Error("Trusted graphical Linux operator launch required");
 const cfg=settings(process.argv[socketMode?3:2]);origin=cfg.origin;
 const account=process.argv[socketMode?4:3];
 if(!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account))throw Error("Exact operator-selected username required");
 if((await statfs("/dev/shm")).type!==0x01021994)throw Error("Memory workspace required");
 process.umask(0o077);
 const parent=socketMode&&process.env.TMPDIR?.startsWith("/dev/shm/isoc-novnc.")?
   await verifyWrapperWorkspace(process.env.TMPDIR):"/dev/shm";
 dir=await mkdtemp(join(parent,"isoc-personal-"));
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
 const finish=()=>{gateway.close();void shutdown().catch(()=>{process.exitCode=1;});};
 server.onerror=()=>log("MCP protocol error.");
 server.onclose=finish;
 page.on("close",finish);
 browser.on("disconnected",finish);
 if(socketMode){
   const opened=await openPrivateSocket(dir,async socket=>{
     if(closing){socket.destroy();return;}
     await server.connect(new StdioServerTransport(socket,socket,{maxBufferSize:65536}));
   },finish);
   if(closing){await opened.close();return;}
   socketListener=opened;
   // Path is not a credential. The owning Linux user's filesystem permissions
   // authorize the sole local client. No session data or arbitrary relay.
   log("Private MCP socket: "+opened.path);
   log("Attach with the trusted same-user stdio client. Disconnect ends this instance.");
 }else{
   await server.connect(new StdioServerTransport(process.stdin,process.stdout,{maxBufferSize:65536}));
   process.stdin.once("end",finish);
 }
 log("Sign in normally in the dedicated product browser. MCP tools require the operator-selected account.");
}
for(const s of ["SIGINT","SIGTERM","SIGHUP"])process.once(s,()=>{
 void shutdown().then(()=>process.exit(0),()=>process.exit(1));
});
try{await start();}
catch{log("Personal read Gateway startup failed. Requires approved HTTPS origin with normal certificate trust and a trusted graphical Linux session.");process.exitCode=1;await shutdown().catch(()=>{});}
