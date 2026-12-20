// Shared deployment candidate: operator-owned, secret-free configuration.
// No authentication fallback, product endpoint, public bind or dynamic code.
import {parseDesktopRuntime} from "../mcp/desktop_targets.mjs";
import {isAbsolute,join} from "node:path";
import {openSessionPersistence} from "../mcp/browser_mcp_server.mjs";
import {createGrantStore} from "../mcp/oauth_grant_store.mjs";
import {createServer} from "node:net";
import {access,open,statfs,constants} from "node:fs/promises";
import {createRequire} from "node:module";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {createRedirectPolicy} from "../mcp/redirect_policy.mjs";
import {checkRustExecution} from "./native_execution.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";
import {openPlaywrightRuntime} from "./playwright_controller.mjs";
const run=promisify(execFile);
const browserRequire=createRequire(new URL("../browser/package.json",import.meta.url));
const fields=["version","mode","resource","redirects","port","maxSessions"];
const MAX_BYTES=8192;
function invalid(configKey){
 const e=Error(configKey?"Invalid deployment configuration: "+configKey:"Invalid deployment configuration");
 e.code="INVALID_DEPLOYMENT_CONFIG";
 if(configKey)e.configKey=configKey;
 return e;
}
function browserSetting(value,key,field){
 try{
   if(typeof value!=="string"||!value)throw invalid(key);
   if(field==="locale")return Intl.getCanonicalLocales(value)[0];
   if(/^[+-]/u.test(value))throw invalid(key);
   new Intl.DateTimeFormat(undefined,{timeZone:value});
   return value;
 }catch{throw invalid(key);}
}
function parseBrowserSettings(raw){
 const browserTimezoneId=Object.hasOwn(raw,"browserTimezoneId")?
   browserSetting(raw.browserTimezoneId,"browserTimezoneId","timezoneId"):"Asia/Seoul";
 const locale=Object.hasOwn(raw,"browserLocale")?{browserLocale:browserSetting(raw.browserLocale,"browserLocale","locale")}:{};
 const members=Object.hasOwn(raw,"memberBrowserSettings")?raw.memberBrowserSettings:{};
 if(!members||Object.getPrototypeOf(members)!==Object.prototype)throw invalid("memberBrowserSettings");
 const memberBrowserSettings=Object.freeze(Object.fromEntries(Object.entries(members).map(([member,settings])=>{
   if(!settings||Object.getPrototypeOf(settings)!==Object.prototype||
      Object.keys(settings).some(key=>!["timezoneId","locale"].includes(key)))throw invalid("memberBrowserSettings");
   return [member,Object.freeze(Object.fromEntries(Object.entries(settings).map(([key,value])=>
     [key,browserSetting(value,"memberBrowserSettings."+key,key)])))];
 })));
 return {browserTimezoneId,...locale,memberBrowserSettings};
}
export function resolveMemberBrowserSettings(config,member){
 const override=typeof member==="string"&&Object.hasOwn(config.memberBrowserSettings,member)?config.memberBrowserSettings[member]:{};
 const locale=override.locale??config.browserLocale;
 return {timezoneId:override.timezoneId??config.browserTimezoneId,...(locale===undefined?{}:{locale})};
}
export function validateDeploymentConfig(raw){
 if(!raw||Object.getPrototypeOf(raw)!==Object.prototype||Object.keys(raw).some(k=>!["rustProfile","idleTtlMs","memberIdleTtlMs","siteIdleTtlMs","maxConnectionsPerMember","maxSitesPerConnection","maxActiveSitesPerConnection","maxActiveSitesPerService","sessionState","oauthGrants","browserTimezoneId","browserLocale","memberBrowserSettings","runtime_metrics_interval_ms","rdp"].includes(k)&&!fields.includes(k))||fields.some(k=>!Object.hasOwn(raw,k)))throw invalid();
 if(["idleTtlMs","memberIdleTtlMs","siteIdleTtlMs"].some(key=>Object.hasOwn(raw,key)&&
    (!Number.isSafeInteger(raw[key])||raw[key]<1||raw[key]>2147483647))||
    (Object.hasOwn(raw,"maxConnectionsPerMember")&&(!Number.isSafeInteger(raw.maxConnectionsPerMember)||raw.maxConnectionsPerMember<1||raw.maxConnectionsPerMember>20))||
    (Object.hasOwn(raw,"maxActiveSitesPerService")&&(!Number.isSafeInteger(raw.maxActiveSitesPerService)||raw.maxActiveSitesPerService<1))||
    (["maxSitesPerConnection","maxActiveSitesPerConnection"].some(key=>Object.hasOwn(raw,key)&&(!Number.isSafeInteger(raw[key])||raw[key]<1||raw[key]>20)))||
    (Object.hasOwn(raw,"rustProfile")&&!["debug","release"].includes(raw.rustProfile))||raw.version!==1||!["personal","central"].includes(raw.mode)||typeof raw.resource!=="string"||raw.resource.length>2048||
    !Number.isSafeInteger(raw.port)||raw.port<1024||raw.port>65535||
    !Number.isSafeInteger(raw.maxSessions)||raw.maxSessions<1||raw.maxSessions>20||
    (raw.mode==="personal"&&raw.maxSessions!==1))throw invalid();
 try{
   const u=new URL(raw.resource);
   if(u.href!==raw.resource||u.protocol!=="https:"||u.username||u.password||u.search||u.hash||/[?#]/u.test(raw.resource)||u.pathname!=="/mcp")throw invalid();
   createRedirectPolicy(raw.redirects);
 }catch{throw invalid();}
 const runtime_metrics_interval_ms=Object.hasOwn(raw,"runtime_metrics_interval_ms")?raw.runtime_metrics_interval_ms:60000;
 if(!Number.isSafeInteger(runtime_metrics_interval_ms)||
    (runtime_metrics_interval_ms!==0&&runtime_metrics_interval_ms<1000))throw invalid("runtime_metrics_interval_ms");
 const state=Object.hasOwn(raw,"sessionState")?raw.sessionState:{};
 if(!state||Object.getPrototypeOf(state)!==Object.prototype||
    Object.keys(state).some(key=>!["enabled","directory","maxAgeMs","periodicMs"].includes(key)))throw invalid();
 const {enabled=false,directory,maxAgeMs=24*60*60*1000,periodicMs=60000}=state;
 if(typeof enabled!=="boolean"||
    (directory!==undefined&&(typeof directory!=="string"||!isAbsolute(directory)||/[\x00-\x1f\x7f]/u.test(directory)))||
    ![maxAgeMs,periodicMs].every(ms=>Number.isSafeInteger(ms)&&ms>0&&ms<=2147483647))throw invalid();
 // OAuth grants kept across a restart: off unless asked for, and only where there are members to keep them for.
 const grants=Object.hasOwn(raw,"oauthGrants")?raw.oauthGrants:{};
 if(!grants||Object.getPrototypeOf(grants)!==Object.prototype||Object.keys(grants).some(key=>!["enabled","directory"].includes(key)))throw invalid();
 const {enabled:grantsEnabled=false,directory:grantsDirectory}=grants;
 if(typeof grantsEnabled!=="boolean"||(grantsEnabled&&raw.mode!=="central")||
    (grantsDirectory!==undefined&&(typeof grantsDirectory!=="string"||!isAbsolute(grantsDirectory)||/[\x00-\x1f\x7f]/u.test(grantsDirectory))))throw invalid();
 let rdp;
 if(Object.hasOwn(raw,"rdp")){
   try{rdp=parseDesktopRuntime(raw.rdp);if(!rdp||raw.mode!=="central")throw invalid("rdp");}
   catch{throw invalid("rdp");}
 }
 const siteIdleTtlMs=raw.siteIdleTtlMs??raw.idleTtlMs;
 const oauthGrants=Object.freeze({enabled:grantsEnabled,...(grantsDirectory===undefined?{}:{directory:grantsDirectory})});
 const sessionState=Object.freeze({enabled,...(directory===undefined?{}:{directory}),maxAgeMs,periodicMs});
 return Object.freeze({version:1,mode:raw.mode,resource:raw.resource,redirects:Object.freeze([...raw.redirects]),port:raw.port,maxSessions:raw.maxSessions,runtime_metrics_interval_ms,sessionState,oauthGrants,...(rdp?{rdp}:{}),...parseBrowserSettings(raw),...(Object.hasOwn(raw,"rustProfile")?{rustProfile:raw.rustProfile}:{}),
   ...(Object.hasOwn(raw,"memberIdleTtlMs")?{memberIdleTtlMs:raw.memberIdleTtlMs}:{}),
   ...(siteIdleTtlMs===undefined?{}:{siteIdleTtlMs}),
   ...(Object.hasOwn(raw,"maxConnectionsPerMember")?{maxConnectionsPerMember:raw.maxConnectionsPerMember}:{}),
   ...Object.fromEntries(["maxSitesPerConnection","maxActiveSitesPerConnection","maxActiveSitesPerService"].filter(key=>Object.hasOwn(raw,key)).map(key=>[key,raw[key]]))});
}
export async function readDeploymentConfig(path){
 let file;
 try{
   file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   const stat=await file.stat();
   if(!stat.isFile()||stat.size>MAX_BYTES)throw invalid();
   const buf=Buffer.alloc(MAX_BYTES+1);
   let size=0;
   while(size<buf.length){const {bytesRead}=await file.read(buf,size,buf.length-size,null);if(!bytesRead)break;size+=bytesRead;}
   if(size>MAX_BYTES)throw invalid();
   return validateDeploymentConfig(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(buf.subarray(0,size))));
 }catch(error){throw error?.code==="INVALID_DEPLOYMENT_CONFIG"?error:invalid();}finally{await file?.close();}
}
async function checkPort(port){
 const server=createServer(socket=>socket.destroy());
 return new Promise(resolve=>{
   server.once("error",()=>resolve(false));
   server.listen({host:"127.0.0.1",port,exclusive:true},()=>server.close(err=>resolve(!err)));
 });
}
// Point-in-time availability only. Runtime still checks its own bind and
// mandatory trusted controller; never interpret this as login readiness.
export async function deploymentPreflight(raw){
 const c=validateDeploymentConfig(raw);
 const [rustExecution,loopbackPortAvailable]=await Promise.all([checkRustExecution(c.rustProfile),checkPort(c.port)]);
 return Object.freeze({mode:c.mode,port:c.port,max_sessions:c.maxSessions,rust_profile:c.rustProfile??"debug",rust_execution:rustExecution,loopback_port_available:loopbackPortAvailable,
   prerequisites_ready:rustExecution&&loopbackPortAvailable,native_login_verified:false});
}
export async function openConfiguredNativeRuntime(raw,{controller,onDiagnostic}={}){
 const c=validateDeploymentConfig(raw);
 // The configured user-facing deployment uses the existing browser-only
 // connection consent. It never substitutes for the trusted native controller.
 return openNativeRuntime({resource:c.resource,redirects:c.redirects,port:c.port,maxSessions:c.maxSessions,controller,onDiagnostic,rustProfile:c.rustProfile,browserConsent:true});
}


export async function playwrightDeploymentPreflight(raw){
 const base=await deploymentPreflight(raw);
 const [browser,tmpfs,openssl]=await Promise.all([
   Promise.resolve().then(async()=>{
     if(browserRequire("playwright/package.json").version!=="1.63.0")return false;
     const browser=browserRequire("playwright").chromium;
     await access(browser.executablePath(),constants.X_OK);
     return true;
   }).catch(()=>false),
   statfs("/dev/shm").then(stat=>stat.type===0x01021994,()=>false),
   run("openssl",["version"],{timeout:5000,maxBuffer:4096}).then(()=>true,()=>false)
 ]);
 return Object.freeze({...base,playwright_ready:browser,memory_profile_available:tmpfs,openssl_available:openssl,
   prerequisites_ready:base.prerequisites_ready&&browser&&tmpfs&&openssl});
}

export async function openConfiguredPlaywrightRuntime(raw,{ownerChannel,onDiagnostic,browserOperationTimeoutMs,browserSettingsForMember,desktopForMember}={}){
 const c=validateDeploymentConfig(raw);
 const parent=process.env.STATE_DIRECTORY||ownerChannel?.registryDirectory;
 const persistence=c.sessionState.enabled?await openSessionPersistence({
   ...c.sessionState,directory:c.sessionState.directory??(parent?join(parent,"session-state"):undefined),
   registry:ownerChannel?.registry,memberIds:ownerChannel?.memberIds,onDiagnostic
 }):null;
 // Kept OAuth grants: a store that cannot be opened, or a channel that cannot vouch for a member, stops the start.
 let grantStore=null;
 if(c.oauthGrants.enabled){
   const root=c.oauthGrants.directory??(parent?join(parent,"oauth"):undefined);
   try{
     if(typeof ownerChannel?.memberFingerprint!=="function")throw invalid();
     grantStore=await createGrantStore({directory:root});
   }catch{await persistence?.close?.();const e=Error("Invalid OAuth grant storage configuration");e.code="INVALID_OAUTH_GRANT_CONFIG";throw e;}
 }
 ownerChannel?.attachSessionPersistence?.(persistence);
 return openPlaywrightRuntime({desktopForMember,sessionPersistence:persistence,...(grantStore===null?{}:{grantStore,memberFingerprint:ownerChannel.memberFingerprint}),resource:c.resource,redirects:c.redirects,port:c.port,maxSessions:c.maxSessions,
   // Site consent is exposed only by the central member channel.
   ownerChannel:{...ownerChannel,...(c.mode==="central"?{}:{siteConsent:undefined}),
     idleTtlMs:c.siteIdleTtlMs??ownerChannel?.idleTtlMs,
     browserSettingsForMember:browserSettingsForMember??(member=>resolveMemberBrowserSettings(c,member))},
   maxConnectionsPerMember:c.maxConnectionsPerMember,maxSitesPerConnection:c.maxSitesPerConnection,maxActiveSitesPerConnection:c.maxActiveSitesPerConnection,maxActiveSitesPerService:c.maxActiveSitesPerService,
   onDiagnostic,browserOperationTimeoutMs,rustProfile:c.rustProfile,browserConsent:true,
   // Human login plus MFA needs minutes; leave 30 s of the 5-minute approval for post-login verification.
   approvalTimeoutMs:300000,nativeLoginWaitMs:Math.min(ownerChannel?.loginTtlMs??30000,270000),
   // The pre-approval member sign-in window follows the human login window, never the 120 s approval click.
   consentResumeTtlMs:Math.min(Math.max(ownerChannel?.loginTtlMs??600000,120000),900000)});
}
