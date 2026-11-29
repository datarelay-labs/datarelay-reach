// Single-operator development Gateway. Native DP secrets stay in the
// actual product UI reached only over the existing private SSH display.
import {app,session} from "electron";
import {lstatSync,realpathSync,statfsSync,mkdtempSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {settings} from "../browser/target_settings.mjs";
import {openRemoteGateway} from "../mcp/remote_gateway.mjs";
import {createOperatorConsent} from "../mcp/operator_consent.mjs";
import {openNativeBinding} from "./native_binding.mjs";
const RESOURCE="https://dp.isoc.ooo/mcp",PORT=18545;
const REDIRECTS=["https://chatgpt.com/connector_platform_oauth_redirect","https://claude.ai/api/mcp/auth_callback"];
let gateway,stopping;
const log=s=>process.stderr.write(s+"\n");
function stop(code=0){
 if(!stopping)stopping=(async()=>{
   try{await gateway?.close();}catch{code=1;}
   app.exit(code);
 })();
 return stopping;
}
async function start(){
 if(process.platform!=="linux"||process.getuid()===0||process.env.ISOC_REMOTE_LAUNCH!=="1"||
 !process.env.DISPLAY||!process.env.XAUTHORITY||!(process.stdin.isTTY&&process.stdout.isTTY&&process.stderr.isTTY)||
 process.argv.length!==6||process.argv[2]!=="--operator-gateway")throw Error("Trusted interactive launch required");
 const [, , ,origin,pin,account]=process.argv,cfg=settings(origin,pin);
 if(!cfg.pin||typeof account!=="string"||!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account))throw Error("Explicit DP/account/pin required");
 const work=process.env.TMPDIR;
 if(typeof work!=="string"||!/^\/dev\/shm\/isoc-novnc\.[A-Za-z0-9]{8}$/.test(work)||
 realpathSync(work)!==work||(statfsSync(work).type!==0x01021994))throw Error("Private tmpfs wrapper required");
 const st=lstatSync(work);
 if(!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o077)!==0)throw Error("Private owned wrapper required");
 const dir=mkdtempSync(join(work,"electron-"));
 mkdirSync(join(dir,"user"),{mode:0o700});mkdirSync(join(dir,"sessions"),{mode:0o700});
 app.setPath("userData",join(dir,"user"));app.setPath("sessionData",join(dir,"sessions"));
 app.commandLine.appendSwitch("disable-background-networking");app.commandLine.appendSwitch("no-proxy-server");
 app.enableSandbox();app.on("window-all-closed",()=>{});
 await app.whenReady();
 // Only dedicated nonpersistent partitions may communicate with the DP.
 session.defaultSession.webRequest.onBeforeRequest((_d,cb)=>cb({cancel:true}));
 session.defaultSession.setPermissionRequestHandler((_wc,_p,cb)=>cb(false));
 session.defaultSession.setPermissionCheckHandler(()=>false);
 session.defaultSession.on("will-download",e=>e.preventDefault());
 const consent=createOperatorConsent({callbackOrigins:REDIRECTS.map(r=>new URL(r).origin)});
 gateway=await openRemoteGateway({resource:RESOURCE,redirects:REDIRECTS,approve:consent.approve,consentRouter:consent.router,port:PORT,maxSessions:1,onDiagnostic:event=>log("Gateway diagnostic: "+JSON.stringify(event)),
   createNativeBinding:async(_owner,revoke)=>{
     log("OAuth connection approved. Opening native DP login window.");
     try{
       const binding=await openNativeBinding({origin:cfg.origin,pin,account,visible:true,
         onClosed:async()=>{try{await revoke();}finally{await stop();}}});
       log("Native DP login window ready. Open the private noVNC display now.");
       return binding;
     }catch(e){log("Native DP login window failed to open.");throw e;}
   }});
 log("Development Gateway ready (one enrollment; private DP display).");
 log("Connect: "+RESOURCE);
 log("One-time enrollment code (enter only in the HTTPS consent page, never in AI chat): "+consent.takeCode());
 log("Wait for Native DP login window ready before opening noVNC. Until then the private display may be blank. OTP stays in the native product UI.");
 log("Use this single connection; Ctrl+C ends the trial. The wrapper has a 20-minute limit.");
}
for(const sig of ["SIGINT","SIGTERM","SIGHUP"])process.once(sig,()=>{void stop();});
void start().catch(()=>{log("Development Gateway startup failed (trusted terminal, tmpfs, runtime or port).");void stop(1);});
