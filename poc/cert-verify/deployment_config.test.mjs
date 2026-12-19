import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:net";
import {randomBytes,createHash} from "node:crypto";
import {mkdtemp,writeFile,symlink,rm,readFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {resolveMemberBrowserSettings,validateDeploymentConfig,readDeploymentConfig,deploymentPreflight,openConfiguredNativeRuntime,playwrightDeploymentPreflight,openConfiguredPlaywrightRuntime} from "./deployment_config.mjs";
const base={version:1,mode:"personal",resource:"https://gateway.example.invalid/mcp",redirects:["https://client.example.invalid/callback"],port:18546,maxSessions:1};
test("shared deployment configuration rejects unknown fields, invalid resource and capacity",()=>{
 const c=validateDeploymentConfig(base);
 assert.equal(validateDeploymentConfig({...base,rustProfile:"release"}).rustProfile,"release");assert.ok(Object.isFrozen(c)&&Object.isFrozen(c.redirects));
 assert.equal(validateDeploymentConfig({...base,mode:"central",maxSessions:20}).maxSessions,20);
 const lifecycle=validateDeploymentConfig({...base,idleTtlMs:60000,maxSitesPerConnection:3,maxActiveSitesPerConnection:2});
 assert.equal(lifecycle.siteIdleTtlMs,60000);
 assert.equal(lifecycle.memberIdleTtlMs,undefined);
 const split=validateDeploymentConfig({...base,idleTtlMs:60,siteIdleTtlMs:100,memberIdleTtlMs:200,maxConnectionsPerMember:2,maxActiveSitesPerService:25});
 assert.equal(split.siteIdleTtlMs,100);
 assert.equal(split.maxActiveSitesPerService,25);
 assert.equal(c.siteIdleTtlMs,undefined);
 assert.equal(split.memberIdleTtlMs,200);
 assert.equal(split.maxConnectionsPerMember,2);
 assert.equal(lifecycle.maxSitesPerConnection,3);
 assert.equal(lifecycle.maxActiveSitesPerConnection,2);
 for(const x of [{maxActiveSitesPerService:0},{memberIdleTtlMs:0},{siteIdleTtlMs:0},{maxConnectionsPerMember:0},{idleTtlMs:0},{idleTtlMs:2147483648},{maxSitesPerConnection:0},{maxSitesPerConnection:21},{maxActiveSitesPerConnection:0},{maxActiveSitesPerConnection:21},{password:"fixture"},{rustProfile:"../release"},{rustProfile:null},{mode:"other"},{version:2},{maxSessions:2},{port:0},{resource:"http://gateway.example.invalid/mcp"},{resource:"https://gateway.example.invalid/mcp?"},{redirects:["http://external.example.invalid/callback"]},{maxSessions:0}]){
  assert.throws(()=>validateDeploymentConfig({...base,...x}),{code:"INVALID_DEPLOYMENT_CONFIG"});
 }
});
test("browser settings resolve each member field independently and preserve Chromium's default locale",()=>{
 const defaults=validateDeploymentConfig(base);
 assert.deepEqual(resolveMemberBrowserSettings(defaults,"alice"),{timezoneId:"Asia/Seoul"});
 const config=validateDeploymentConfig({...base,browserTimezoneId:"Europe/London",browserLocale:"en-gb",
   memberBrowserSettings:{alice:{timezoneId:"Asia/Seoul"},bob:{locale:"fr-CA"}}});
 assert.deepEqual(resolveMemberBrowserSettings(config,"alice"),{timezoneId:"Asia/Seoul",locale:"en-GB"});
 assert.deepEqual(resolveMemberBrowserSettings(config,"bob"),{timezoneId:"Europe/London",locale:"fr-CA"});
 assert.deepEqual(resolveMemberBrowserSettings(config,"constructor"),{timezoneId:"Europe/London",locale:"en-GB"});
});
test("invalid browser configuration names the rejected key without including member data",async t=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-browser-config-"));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const path=join(directory,"deployment.json");
 for(const [fields,key] of [
   [{browserTimezoneId:"Invalid/Zone"},"browserTimezoneId"],
   [{browserTimezoneId:"+09:00"},"browserTimezoneId"],
   [{browserLocale:"en_US"},"browserLocale"],
   [{memberBrowserSettings:{alice:{timezoneId:"Invalid/Zone",locale:"ko-KR"}}},"memberBrowserSettings.timezoneId"],
   [{memberBrowserSettings:{alice:{timezoneId:"Asia/Seoul",locale:"en_US"}}},"memberBrowserSettings.locale"],
   [{memberBrowserSettings:{alice:null}},"memberBrowserSettings"]
 ]){
   await writeFile(path,JSON.stringify({...base,...fields}));
   await assert.rejects(readDeploymentConfig(path),{code:"INVALID_DEPLOYMENT_CONFIG",configKey:key,
     message:"Invalid deployment configuration: "+key});
 }
});
test("configuration loader rejects nonregular, oversized and malformed files",async()=>{
 const d=await mkdtemp(join(tmpdir(),"isoc-config-"));
 try{
  const p=join(d,"valid.json");await writeFile(p,JSON.stringify(base));
  assert.deepEqual(await readDeploymentConfig(p),validateDeploymentConfig(base));
  const link=join(d,"link.json");await symlink(p,link);
  await assert.rejects(readDeploymentConfig(link),{code:"INVALID_DEPLOYMENT_CONFIG"});
  await assert.rejects(readDeploymentConfig(d),{code:"INVALID_DEPLOYMENT_CONFIG"});
  await writeFile(p," ".repeat(8193));
  await assert.rejects(readDeploymentConfig(p),{code:"INVALID_DEPLOYMENT_CONFIG"});
  await writeFile(p,"{");
  await assert.rejects(readDeploymentConfig(p),{code:"INVALID_DEPLOYMENT_CONFIG"});
 }finally{await rm(d,{recursive:true,force:true});}
});
test("deployment preflight detects occupied port without changing service and never claims login",async()=>{
 const s=createServer();await new Promise(r=>s.listen(0,"127.0.0.1",r));const port=s.address().port;
 try{
  const result=await deploymentPreflight({...base,port});
  assert.equal(result.loopback_port_available,false);assert.equal(result.prerequisites_ready,false);assert.equal(result.native_login_verified,false);assert.equal(s.listening,true);
 }finally{await new Promise(r=>s.close(r));}
 assert.equal((await deploymentPreflight({...base,port})).loopback_port_available,true);
 await assert.rejects(openConfiguredNativeRuntime({...base,port}),{code:"TRUSTED_LOGIN_CONTROLLER_REQUIRED"});
});

test("development ingress candidate matches the dedicated runtime port and resource",async()=>{
 const root=new URL("../../deploy/",import.meta.url);
 const config=validateDeploymentConfig(JSON.parse(await readFile(new URL("dev/dp.example.json",root),"utf8")));
 const ingress=await readFile(new URL("dev/dp.isoc.ooo.conf",root),"utf8");
 assert.equal(config.mode,"central");
 assert.equal(config.rustProfile,"release");
 assert.equal(config.resource,"https://dp.isoc.ooo/mcp");
 const ports=[...ingress.matchAll(/127[.]0[.]0[.]1:([0-9]+)/g)].map(m=>Number(m[1]));
 // MCP/OAuth routes and the trusted native-login subtree: proxy_pass and Host each.
 assert.deepEqual(ports,Array(6).fill(config.port));
 assert.match(ingress,/location \^~ \/native-login\/ \{/);
 for(const name of ["personal.example.json","central.example.json"]){
  const other=validateDeploymentConfig(JSON.parse(await readFile(new URL(name,root),"utf8")));
  assert.notEqual(config.port,other.port);
 }
 assert.notEqual(config.port,18545);
});

test("configured deployment requires browser consent before calling its trusted controller",async()=>{
 const s=createServer();await new Promise(r=>s.listen(0,"127.0.0.1",r));const port=s.address().port;
 await new Promise(r=>s.close(r));
 let approvals=0,preparations=0,closed=0;
 const rustProfile=process.env.ISOC_TEST_RUST_PROFILE??"debug";
 const preflight=await deploymentPreflight({...base,port,rustProfile});
 assert.equal(preflight.rust_profile,rustProfile);
 assert.equal(preflight.rust_execution,true);
 const runtime=await openConfiguredNativeRuntime({...base,port,rustProfile},{controller:{
   ready:async()=>true,approve:async()=>{approvals++;return false;},
   prepareNativeBinding:async()=>{preparations++;throw Error("unexpected allocation");},
   close:async()=>{closed++;}
 }});
 const origin=new URL(base.resource).origin,local=new URL(runtime.url).origin;
 try{
   const reg=await fetch(local+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:base.redirects,token_endpoint_auth_method:"none"})});
   assert.equal(reg.status,201);const client=await reg.json();
   const challenge=createHash("sha256").update(randomBytes(32)).digest("base64url");
   const q={client_id:client.client_id,redirect_uri:base.redirects[0],response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource:base.resource};
   const form=await fetch(local+"/authorize?"+new URLSearchParams(q),{redirect:"manual"});
   assert.equal(form.status,200);assert.match(form.headers.get("content-type"),/^text\/html/);
   const html=await form.text();assert.match(html,/Approve MCP connection/);
   const nonce=html.match(/name="request" value="([A-Za-z0-9_-]{43})"/)?.[1];assert.ok(nonce);
   assert.equal(approvals,0);assert.equal(preparations,0);
   const post=(request,decision,from=origin)=>fetch(local+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:from,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision})});
   assert.equal((await post(nonce,"approve","https://foreign.invalid")).status,403);
   assert.equal(approvals,0);
   const denied=await post(nonce,"approve");
   assert.equal(denied.status,302);assert.equal(new URL(denied.headers.get("location")).searchParams.get("error"),"access_denied");
   assert.equal(approvals,1);assert.equal(preparations,0);
   assert.equal((await post(nonce,"approve")).status,403);
   assert.equal(approvals,1);assert.equal(runtime.stats().runtimeStarts,0);
 }finally{await runtime.close();}
 assert.equal(closed,1);
});


test("configured Playwright preflight reports prerequisites without opening an owner session",async()=>{
 const s=createServer();await new Promise(r=>s.listen(0,"127.0.0.1",r));
 const port=s.address().port;
 try{
   const result=await playwrightDeploymentPreflight({...base,port});
   for(const key of ["playwright_ready","memory_profile_available","openssl_available"])
     assert.equal(typeof result[key],"boolean");
   assert.equal(result.loopback_port_available,false);
   assert.equal(result.prerequisites_ready,false);
   assert.equal(result.native_login_verified,false);
   await assert.rejects(openConfiguredPlaywrightRuntime({...base,port}),/Trusted Playwright controller configuration required/);
   assert.equal(s.listening,true);
 }finally{await new Promise(r=>s.close(r));}
});


test("session state settings default off and validate independent paths and intervals",()=>{
 assert.deepEqual(validateDeploymentConfig(base).sessionState,{enabled:false,maxAgeMs:86400000,periodicMs:60000});
 const sessionState={enabled:true,directory:"/var/lib/isoc/session-state",maxAgeMs:1000,periodicMs:100};
 assert.deepEqual(validateDeploymentConfig({...base,sessionState}).sessionState,sessionState);
 for(const state of [null,[],{enabled:1},{directory:"relative"},{directory:""},{directory:12},
   {directory:"/bad\u0000dir"},{periodicMs:0},{periodicMs:2147483648},{maxAgeMs:-1},{maxAgeMs:1.5},{key:"reserved"}])
   assert.throws(()=>validateDeploymentConfig({...base,sessionState:state}),{code:"INVALID_DEPLOYMENT_CONFIG"});
});

test("enabled session state fails before runtime start when its directory or key is unusable",async()=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-state-config-"));
 try{
   const ownerChannel={registry:{list:()=>[]},memberIds:()=>[]};
   const file=join(directory,"not-a-directory");
   await writeFile(file,"");
   const start=path=>openConfiguredPlaywrightRuntime({...base,sessionState:{enabled:true,directory:path}},{ownerChannel});
   await assert.rejects(start(file),{code:"INVALID_SESSION_STATE_CONFIG"});
   await rm(file);
   await writeFile(join(directory,"state.key"),randomBytes(32),{mode:0o644});
   await assert.rejects(start(directory),{code:"INVALID_SESSION_STATE_CONFIG"});
 }finally{await rm(directory,{recursive:true,force:true});}
});

test("kept OAuth grants default off, validate their directory and need a central deployment",()=>{
 assert.deepEqual(validateDeploymentConfig(base).oauthGrants,{enabled:false});
 const central={...base,mode:"central",maxSessions:3};
 assert.deepEqual(validateDeploymentConfig({...central,oauthGrants:{enabled:true}}).oauthGrants,{enabled:true});
 const oauthGrants={enabled:true,directory:"/var/lib/isoc/oauth"};
 assert.deepEqual(validateDeploymentConfig({...central,oauthGrants}).oauthGrants,oauthGrants);
 for(const value of [null,[],{enabled:1},{directory:"relative"},{directory:""},{directory:12},{directory:"/bad\u0000dir"},{key:"reserved"},{ttl:1}])
  assert.throws(()=>validateDeploymentConfig({...central,oauthGrants:value}),{code:"INVALID_DEPLOYMENT_CONFIG"});
 assert.throws(()=>validateDeploymentConfig({...base,oauthGrants:{enabled:true}}),{code:"INVALID_DEPLOYMENT_CONFIG"},"a personal deployment has no members to keep grants for");
});

test("enabled OAuth grant storage fails before the runtime starts when it cannot work",async()=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-oauth-config-"));
 try{
  const central={...base,mode:"central",maxSessions:3};
  const file=join(directory,"not-a-directory");
  await writeFile(file,"");
  const ownerChannel={registry:{list:()=>[]},memberIds:()=>[],memberFingerprint:()=>null};
  const start=(path,channel=ownerChannel)=>openConfiguredPlaywrightRuntime({...central,oauthGrants:{enabled:true,directory:path}},{ownerChannel:channel});
  await assert.rejects(start(file),{code:"INVALID_OAUTH_GRANT_CONFIG"});
  await assert.rejects(start(directory,{...ownerChannel,memberFingerprint:undefined}),{code:"INVALID_OAUTH_GRANT_CONFIG"},"no member fingerprint, no kept grants");
 }finally{await rm(directory,{recursive:true,force:true});}
});
