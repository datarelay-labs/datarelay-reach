import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {mkdtemp,readdir,rm,stat,copyFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import {setTimeout as delay} from "node:timers/promises";
import {createBrowserWorkspace,forgetParkedSites} from "./browser_workspace.mjs";
import {createBrowserMcpServer,openSessionPersistence} from "./browser_mcp_server.mjs";
import {createMemberChannel} from "./member_channel.mjs";

const member="alice",resource="https://gateway.example.test/mcp",origin="https://app.example.test";
const options={owner:"connection",member,resource};
const secret="fixture-value-that-must-never-be-logged";
const state=(value,stored=null)=>({cookies:[{name:"sid",value,domain:"app.example.test",path:"/",expires:-1}],
 origins:stored===null?[]:[{origin,localStorage:[{name:"token",value:stored}]}]});
const key=(site,owner=member)=>({member:owner,siteId:site.site_id,origin:site.origin});
const memberPath=(directory,owner)=>join(directory,createHash("sha256").update(owner).digest("hex"));

async function setup(t,{periodicMs=60000,clock=Date.now,maxAgeMs=60000}={}){
 const root=await mkdtemp(join(tmpdir(),"isoc-wiring-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const roster=[{id:member,codeHash:"a".repeat(64)},{id:"bob",codeHash:"b".repeat(64)}];
 const validated=async origin=>({origin,pin:"fixture-pin",source:"ca"});
 const channel=createMemberChannel({origin:new URL(resource).origin,members:roster,
   dpPolicy:{validate:validated,validateSite:validated},loginTtlMs:60000,maxSessions:2,
   genericEnabled:true,registryDirectory:join(root,"registry")});
 const {registry}=channel;
 const {sites:[first,second]}=await registry.add(member,[
   {origin,kind:"dp",alias:"first",account:"a"},{origin,kind:"dp",alias:"second",account:"b"}
 ]);
 const {sites:[other]}=await registry.add("bob",[{origin,kind:"dp",account:"a"}]);
 const directory=join(root,"state"),diagnostics=[];
 const settings={directory,registry,memberIds:channel.memberIds,maxAgeMs,periodicMs,onDiagnostic:event=>diagnostics.push(event)};
 const persistence=await openSessionPersistence(settings);
 const saves=[];
 const store={...persistence.store,save:async data=>{const result=await persistence.store.save(data);saves.push(data.siteId);return result;}};
 channel.attachSessionPersistence(persistence);
 const build=extra=>createBrowserWorkspace({...options,registry,now:clock,
   sessionPersistence:{...persistence,store},...extra});
 const files=async(owner=member)=>(await readdir(memberPath(directory,owner)).catch(error=>{
   if(error.code==="ENOENT")return [];
   throw error;
 })).sort();
 const seed=(site,owner=member)=>persistence.store.save({...key(site,owner),state:state(secret)});
 return {channel,registry,first,second,other,store,directory,build,files,seed,saves,diagnostics,settings,roster};
}

function fake(initialPhase="human"){
 let phase=initialPhase,value=secret,captures=0,stored=null;
 const status=async()=>({authenticated:phase==="ai",current_user_read:phase==="ai"});
 return {
   proof:{status,compareVisibleIdentifier:status},
   dispose:async()=>{phase="closed";}, captureState:async()=>{captures++;return phase==="ai"?state(value,stored):null;},
   captures:()=>captures, phase:next=>{phase=next;}, rotate:next=>{value=next;}, rotateStorage:next=>{stored=next;}
 };
}
async function begin(f,workspace,record,handle,connection=options.owner){
 const activated=await workspace.registered.activate(record.site_id);
 assert.ok(activated.login_url);
 const profile=await f.registry.prepare(record);
 let wiring;
 const begun=workspace.beginSite({connection,member,request:new URL(activated.login_url).searchParams.get("request"),profile,
   prepare:async value=>{wiring=value;return handle;}});
 assert.ok(begun);
 await begun.binding;
 return {...begun,wiring,handBack:()=>begun.verify(async()=>{handle.phase("ai");return true;})};
}

test("restore uses the registered binding and failed proof drops only its file and reports a login link",async t=>{
 const f=await setup(t);
 await f.seed(f.first);await f.seed(f.second);await f.seed(f.other,"bob");
 const handles=[];
 let outcome="RESTORED";
 const workspace=f.build({prepareRegistered:async({restoreState,onRestoreResult,onViewer})=>{
   assert.equal(restoreState.cookies[0].value===secret,true);
   await onRestoreResult({outcome});
   const handle=fake(outcome==="RESTORED"?"ai":"human");
   handles.push(handle);
   onViewer("https://gateway.example.test/native-login/fixture/");
   return handle;
 }});
 const before=await f.files(),bob=await f.files("bob");
 assert.equal(before.length,2);
 assert.equal((await workspace.registered.activate(f.first.site_id)).auth_state,"ready");
 assert.equal(workspace.resolve(f.first.site_id,undefined,false)?.site.phase,"ai");
 assert.equal(await workspace.closeSite(f.first.site_id,"closed_idle"),true);
 assert.deepEqual(await f.files(),before);
 outcome="FAILED";
 const result=await workspace.registered.activate(f.first.site_id);
 assert.equal(result.status,"AUTH_REQUIRED");
 assert.match(result.login_url,/^https:\/\/gateway\.example\.test\/native-login\//u);
 assert.equal(workspace.resolve(f.first.site_id,undefined,false),null);
 assert.deepEqual(await f.files(),[f.second.site_id+".enc"]);
 assert.deepEqual(await f.files("bob"),bob);
 assert.equal(handles.at(-1).captures(),0);
 // Each restore attempt is traceable by fixed outcome words, so an expired sign-in can be told apart from a failed restore.
 const trace=f.diagnostics.filter(event=>["LOADED","RESTORED","RESTORE_FAILED","NO_STATE"].includes(event.outcome));
 assert.deepEqual(trace.map(event=>event.outcome),["LOADED","RESTORED","LOADED","RESTORE_FAILED"]);
 for(const event of f.diagnostics.filter(event=>event.kind==="session_state"&&event.outcome!=="LOGIN_REQUIRED"))
   assert.deepEqual(Object.keys(event).sort(),["kind","outcome","site_id"]);
 assert.deepEqual(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED"),[
   {kind:"session_state",outcome:"LOGIN_REQUIRED",reason:"RESTORE_FAILED",site_id:f.first.site_id}]);
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false);
 await workspace.close();
});

test("a failed restore keeps the refusing step in the trace and still drops only its own file",async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 const workspace=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"FAILED",reason:"identity_mismatch"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("human");
 }});
 assert.equal((await workspace.registered.activate(f.first.site_id)).status,"AUTH_REQUIRED");
 const failed=f.diagnostics.filter(event=>event.outcome==="RESTORE_FAILED");
 assert.deepEqual(failed.map(event=>event.reason),["identity_mismatch"]);
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false);
 await workspace.close();
});

test("hand-back, periodic cookie change, native idle, eviction and shutdown save once per trigger",{timeout:60000},async t=>{
 const f=await setup(t,{periodicMs:20});
 const workspace=f.build({capacity:1});
 const handle=fake();
 const first=await begin(f,workspace,f.first,handle);
 await delay(50);
 assert.equal(handle.captures(),0);
 assert.equal(await first.handBack(),true);
 assert.deepEqual(f.saves,[f.first.site_id]);
 await delay(60);
 assert.deepEqual(f.saves,[f.first.site_id]);
 handle.rotate("rotated");
 // Until the save is there, however long this disk takes to write it: the test's own limit is the only clock.
 while(f.saves.length<2)await delay(10);
 assert.deepEqual(f.saves,[f.first.site_id,f.first.site_id]);
 await delay(60);
 assert.equal(f.saves.length,2);
 assert.equal(await first.wiring.beforeIdleClose(handle),true);
 await workspace.nativeEnded(workspace.resolve(f.first.site_id,undefined,false).site,"idle");
 assert.equal(f.saves.length,3);
 const reconnect=await begin(f,workspace,f.first,fake());
 assert.equal(reconnect.wiring.restoreState.cookies[0].value,"rotated");
 assert.equal(await reconnect.handBack(),true);
 const second=await begin(f,workspace,f.second,fake());
 assert.deepEqual(f.saves.slice(3),[f.first.site_id,f.first.site_id]);
 assert.equal(await second.handBack(),true);
 await workspace.close();
 assert.deepEqual(f.saves.slice(5),[f.second.site_id,f.second.site_id]);
});

test("human phase cannot write even if a handle returns data, null after AI preserves the existing file",async t=>{
 const f=await setup(t,{periodicMs:10});
 await f.seed(f.first);
 const workspace=f.build();
 const handle=fake("ai");
 const site=await begin(f,workspace,f.first,handle);
 assert.equal(await site.wiring.beforeIdleClose(handle),false);
 await delay(30);
 assert.deepEqual(f.saves,[]);
 assert.equal(handle.captures(),0);
 assert.equal(await site.handBack(),true);
 handle.phase("human");
 await delay(35);
 await workspace.close();
 assert.deepEqual(f.saves,[f.first.site_id]);
 assert.deepEqual(await f.files(),[f.first.site_id+".enc"]);
});

test("native logout, offline revoke, site removal and roster removal isolate files",async t=>{
 const f=await setup(t);
 for(const [record,owner] of [[f.first,member],[f.second,member],[f.other,"bob"]])await f.seed(record,owner);
 let workspace=f.build();
 const first=await begin(f,workspace,f.first,fake());
 await first.handBack();
 const primary=workspace.resolve(f.first.site_id,undefined,false).site;
 const api=createBrowserMcpServer(null,{workspace,primarySite:primary,browserControlAvailable:()=>true});
 const bob=await f.files("bob");
 assert.equal((await f.files()).length,2);
 const result=await api.handlers.callTool({params:{name:"logout",arguments:{site_id:f.first.site_id}}});
 assert.equal(JSON.parse(result.content[0].text).status,"OK");
 assert.deepEqual(await f.files(),[f.second.site_id+".enc"]);
 assert.ok((await workspace.registered.activate(f.first.site_id)).login_url);
 assert.equal(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED").at(-1).reason,"LOGOUT");
 await workspace.close();
 workspace=f.build();
 assert.equal(await workspace.registered.close(f.second.site_id),true);
 assert.deepEqual(await f.files(),[]);
 await f.seed(f.first);await f.seed(f.second);
 assert.equal((await f.registry.change(member,f.first.site_id,null)).status,"OK");
 assert.deepEqual(await f.files(),[f.second.site_id+".enc"]);
 assert.deepEqual(f.channel.reload([f.roster[1]]).ended,[member]);
 await f.channel.revokeSessionState(member);
 assert.deepEqual(await f.files(),[]);
 assert.deepEqual(await f.files("bob"),bob);
 await workspace.close();
});

test("activation deletes stale or expired snapshots and never restores a blob copied across identity scope",async t=>{
 let now=Date.now();
 const f=await setup(t,{clock:()=>now,maxAgeMs:100});
 await f.seed(f.first);await f.seed(f.second);await f.seed(f.other,"bob");
 const source=join(memberPath(f.directory,member),f.first.site_id+".enc");
 const wrongSite=join(memberPath(f.directory,member),f.second.site_id+".enc");
 const wrongOwner=join(memberPath(f.directory,"bob"),f.other.site_id+".enc");
 await copyFile(source,wrongSite);
 await copyFile(source,wrongOwner);
 assert.equal(await f.store.load(key(f.second)),null);
 assert.equal(await f.store.load(key(f.other,"bob")),null);
 assert.equal(await f.store.load({...key(f.first),origin:"https://wrong.example.test"}),null);
 assert.deepEqual(await f.files(),[]);
 assert.deepEqual(await f.files("bob"),[]);
 await f.store.save({...key(f.first),state:{...state(secret),nativeExpiresAt:now-1}});
 const workspace=f.build();
 const expired=await begin(f,workspace,f.first,fake());
 assert.equal(expired.wiring.restoreState,undefined);
 await expired.cancel();
 await f.seed(f.first);
 const reopened=f.build({sessionPersistence:{store:f.store,maxAgeMs:1,periodicMs:60000}});
 await delay(10);
 assert.equal((await begin(f,reopened,f.first,fake())).wiring.restoreState,undefined);
 assert.deepEqual(await f.files(),[]);
 await reopened.close();
 await workspace.close();
});

test("activation journals native and stored-state expiry as the reason for human sign-in",async t=>{
 let now=Date.now();
 const f=await setup(t,{clock:()=>now,maxAgeMs:60000});
 const workspace=f.build({prepareRegistered:()=>assert.fail("expired state must not be restored")});
 await f.store.save({...key(f.first),state:{...state(secret),nativeExpiresAt:now-1}});
 assert.ok((await workspace.registered.activate(f.first.site_id)).login_url);
 await f.seed(f.second);
 now+=120000;
 assert.ok((await workspace.registered.activate(f.second.site_id)).login_url);
 assert.deepEqual(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED").map(event=>event.reason),["NATIVE_EXPIRED","EXPIRED"]);
 assert.deepEqual(await f.files(),[]);
 await workspace.close();
});

test("a snapshot without a native expiry is restored, not treated as expired",async t=>{
 const f=await setup(t);
 await f.store.save({...key(f.first),state:{...state(secret),nativeExpiresAt:null}});
 const workspace=f.build();
 const opened=await begin(f,workspace,f.first,fake());
 assert.ok(opened.wiring.restoreState);
 assert.deepEqual(await f.files(),[f.first.site_id+".enc"]);
 await opened.cancel();
 await workspace.close();
});

test("startup enforces modes and removes snapshots of members missing on restart",async t=>{
 const f=await setup(t);
 await f.seed(f.first);await f.seed(f.other,"bob");
 const mode=async path=>(await stat(path)).mode&0o777;
 assert.equal(await mode(f.directory),0o700);
 assert.equal(await mode(join(f.directory,"state.key")),0o600);
 assert.equal(await mode(memberPath(f.directory,member)),0o700);
 assert.equal(await mode(join(memberPath(f.directory,member),f.first.site_id+".enc")),0o600);
 f.channel.reload([f.roster[0]]);
 await openSessionPersistence(f.settings);
 assert.deepEqual(await f.files(),[f.first.site_id+".enc"]);
 assert.deepEqual(await f.files("bob"),[]);
});

test("capture and storage failures report fixed diagnostics, and public contexts never capture",async t=>{
 const f=await setup(t);
 const handle=fake("ai");
 const publicSite=f.build();
 publicSite.addPrimary({origin},Promise.resolve(handle),null,"ai");
 await publicSite.close();
 assert.equal(handle.captures(),0);
 const workspace=f.build({sessionPersistence:{...f.settings,store:{...f.store,save:async()=>{throw Error(secret);}}}});
 const site=await begin(f,workspace,f.first,handle);
 assert.equal(await site.handBack(),true);
 assert.deepEqual(f.diagnostics.filter(event=>event.outcome.endsWith("_FAILED")),[{kind:"session_state",outcome:"SAVE_FAILED",site_id:f.first.site_id}]);
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false);
 await workspace.close();
});

test("a registered route reporting AUTH_REQUIRED stops later snapshots even while the binding can capture",async t=>{
 const f=await setup(t,{periodicMs:10});
 const workspace=f.build();
 const handle=fake();
 const site=await begin(f,workspace,f.first,handle);
 assert.equal(await site.handBack(),true);
 const route=workspace.resolve(f.first.site_id,undefined,false);
 await workspace.track(route,()=>({isError:true,content:[{type:"text",text:'{"status":"AUTH_REQUIRED"}'}]}));
 handle.rotate("changed-after-auth-required");
 await delay(40);
 await workspace.close();
 assert.deepEqual(f.saves,[f.first.site_id]);
 assert.deepEqual(await f.files(),[f.first.site_id+".enc"]);
});

test("a call cut short because its MCP session was superseded does not stop later snapshots of the site",async t=>{
 const f=await setup(t,{periodicMs:10});
 const workspace=f.build();
 let release;
 const gate=new Promise(resolve=>{release=resolve;});
 const handle={...fake(),browserControlAvailable:()=>true,ui:{snapshot:async()=>{await gate;return {status:"OK",data:{items:[]}};}}};
 const site=await begin(f,workspace,f.first,handle);
 assert.equal(await site.handBack(),true);
 const api=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>true});
 // A client that reconnects supersedes its old MCP session; a call still running on the old one is answered with the fixed
 // stale-session guidance and its child servers close, so the operation that completes afterwards is refused as AUTH_REQUIRED.
 const running=api.handlers.callTool({params:{name:"browser_snapshot",arguments:{site_id:f.first.site_id}}},{});
 await delay(30);
 api.handlers.close();
 release();
 const refused=JSON.parse((await running).content[0].text);
 assert.equal(refused.status,"AUTH_REQUIRED","the old session's call is refused because its session ended, not because the sign-in ended");
 handle.rotate("changed-after-the-old-session-ended");
 await delay(60);
 await workspace.close();
 assert.ok(f.saves.length>=2,"the site's sign-in is still valid, so its state keeps being saved: "+JSON.stringify(f.saves));
});

test("a sign-out reported by the page in a live MCP session leaves the saved state alone",async t=>{
 const f=await setup(t,{periodicMs:10});
 assert.equal((await f.registry.change(member,f.second.site_id,null)).status,"OK");
 const workspace=f.build();
 const handle={...fake(),browserControlAvailable:()=>true,ui:{snapshot:async()=>({status:"AUTH_REQUIRED"})}};
 const site=await begin(f,workspace,f.first,handle);
 assert.equal(await site.handBack(),true);
 const api=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>true});
 t.after(()=>api.handlers.close());
 const refused=JSON.parse((await api.handlers.callTool({params:{name:"browser_snapshot",arguments:{}}},{})).content[0].text);
 // The handler answers the page's sign-out with its re-authentication step (this fixture cannot re-authenticate).
 assert.notEqual(refused.status,"OK");
 handle.rotate("changed-after-the-page-signed-out");
 await delay(60);
 await workspace.close();
 assert.deepEqual(f.saves,[f.first.site_id],"the signed-out page must not overwrite the saved state");
});

test("after a superseded session's call was refused, a sign-out the next session reports still leaves the saved state alone",async t=>{
 const f=await setup(t,{periodicMs:10});
 assert.equal((await f.registry.change(member,f.second.site_id,null)).status,"OK");
 const workspace=f.build();
 let release;
 const gate=new Promise(resolve=>{release=resolve;});
 let signedOut=false;
 const handle={...fake(),browserControlAvailable:()=>true,
   ui:{snapshot:async()=>{if(!signedOut){await gate;return {status:"OK",data:{items:[]}};}return {status:"AUTH_REQUIRED"};}}};
 const site=await begin(f,workspace,f.first,handle);
 assert.equal(await site.handBack(),true);
 const old=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>true});
 const running=old.handlers.callTool({params:{name:"browser_snapshot",arguments:{}}},{});
 await delay(30);
 old.handlers.close();
 release();
 await running;
 signedOut=true;
 const fresh=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>true});
 t.after(()=>fresh.handlers.close());
 const refused=JSON.parse((await fresh.handlers.callTool({params:{name:"browser_snapshot",arguments:{}}},{})).content[0].text);
 assert.notEqual(refused.status,"OK");
 const before=f.saves.length;
 handle.rotate("changed-after-the-page-signed-out");
 await delay(60);
 await workspace.close();
 assert.equal(f.saves.length,before,"the new session reports a genuine sign-out, so nothing is saved afterwards");
});

test("every site closure leaves a fixed-vocabulary diagnostic naming why it closed (capacity, idle, shutdown)",async t=>{
 const f=await setup(t,{periodicMs:60000});
 const workspace=f.build({capacity:1});
 const first=await begin(f,workspace,f.first,fake());
 assert.equal(await first.handBack(),true);
 const second=await begin(f,workspace,f.second,fake());
 assert.equal(await second.handBack(),true);
 await workspace.nativeEnded(workspace.resolve(f.second.site_id,undefined,false).site,"idle");
 await workspace.close();
 const closed=f.diagnostics.filter(event=>String(event.outcome).startsWith("CLOSED_"));
 assert.deepEqual(closed.map(event=>[event.outcome,event.site_id]),[
  ["CLOSED_CAPACITY",f.first.site_id],["CLOSED_IDLE",f.second.site_id]],"the evicted site says capacity, the idle one says idle");
 assert.deepEqual(closed.map(event=>event.reason),["EVICTED",undefined]);
 for(const event of closed)assert.deepEqual(Object.keys(event).filter(key=>key!=="reason").sort(),["kind","outcome","site_id"]);
 assert.equal(JSON.stringify(closed).includes(secret),false);
});

// A NO_STATE line used to be ambiguous: nothing had ever been saved, or a saved state was discarded. The journal now names which.
test("NO_STATE says whether nothing was saved or a saved state was thrown away",async t=>{
 const f=await setup(t);
 await f.store.save({...key(f.first),state:{cookies:[{name:"gone",value:"x",domain:"app.example.test",path:"/",expires:1}],origins:[]}});
 const workspace=f.build({prepareRegistered:async({restoreState,onViewer})=>{
   assert.equal(restoreState,undefined);
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("human");
 }});
 assert.ok((await workspace.registered.activate(f.first.site_id)).login_url);
 assert.ok((await workspace.registered.activate(f.second.site_id)).login_url);
 const rows=f.diagnostics.filter(event=>event.outcome==="NO_STATE");
 assert.deepEqual(rows.map(event=>[event.site_id,event.reason]),[[f.first.site_id,"EMPTY"],[f.second.site_id,"ABSENT"]]);
 for(const event of rows)assert.deepEqual(Object.keys(event).sort(),["kind","outcome","reason","site_id"]);
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false);
 await workspace.close();
});

// CLOSED_ERROR was one word for many different ends. A session that closes because of a failure now says which step failed,
// from a fixed vocabulary, so a closed hand-over session can be explained from the journal.
test("CLOSED_ERROR names the step that failed",async t=>{
 const f=await setup(t);
 const workspace=f.build({capacity:2});
 const refused=await begin(f,workspace,f.first,fake());
 assert.equal(await refused.verify(async()=>false),false);
 const unknown=await begin(f,workspace,f.second,fake());
 assert.equal(await unknown.verify(async()=>{throw Error("secret "+secret);}),false);
 await delay(20);
 assert.ok((await workspace.registered.activate(f.first.site_id)).login_url);
 assert.equal(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED").at(-1).reason,"handback_refused");
 const closed=f.diagnostics.filter(event=>event.outcome==="CLOSED_ERROR");
 assert.deepEqual(closed.map(event=>[event.site_id,event.reason]),[[f.first.site_id,"handback_refused"],[f.second.site_id,"verify_error"]]);
 for(const event of closed)assert.deepEqual(Object.keys(event).sort(),["kind","outcome","reason","site_id"]);
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false,"the cause is a fixed word, never error text");
 await workspace.close();
});

test("a restored session is ready but unverified, and a person's sign-in is reported as signed in by the user",async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 const workspace=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"RESTORED"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("ai");
 }});
 // Saved browser state that loads and shows no sign-in form is not proof that the application still accepts it.
 const restored=await workspace.registered.activate(f.first.site_id);
 assert.equal(restored.auth_state,"ready");
 assert.equal(restored.auth_evidence,"restored_unverified");
 assert.match(restored.auth_note,/not confirmed/u);
 assert.equal(JSON.stringify(restored).includes(secret),false);
 await workspace.close();

 const signedIn=f.build();
 const first=await begin(f,signedIn,f.second,fake());
 assert.equal(await first.handBack(),true);
 const status=await signedIn.registered.activate(f.second.site_id);
 assert.equal(status.auth_state,"ready");
 assert.equal(status.auth_evidence,"signed_in_by_user");
 assert.equal("auth_note" in status,false,"nothing to caution about after a person signed in");
 await signedIn.close();
});

test("without a session there is no auth evidence to report",async t=>{
 const f=await setup(t);
 const workspace=f.build();
 const none=await workspace.registered.activate(f.first.site_id);
 assert.notEqual(none.auth_state,"ready");
 assert.equal("auth_evidence" in none,false);
 await workspace.close();
});

for(const scenario of [
 {name:"a forced sign-in by the person replaces restored evidence",handoff:false,expected:"signed_in_by_user"},
 {name:"handing control over and back does not upgrade restored evidence",handoff:true,expected:"restored_unverified"}
])test("restored session: "+scenario.name,async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 let verify=null;
 const workspace=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"RESTORED"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return {...fake("ai"),reauthenticate:async handBack=>{verify=handBack;return "https://gateway.example.test/native-login/11111111-1111-1111-1111-111111111111/";}};
 }});
 assert.equal((await workspace.registered.activate(f.first.site_id)).auth_evidence,"restored_unverified");
 if(scenario.handoff)await workspace.registered.requestControl(f.first.site_id);
 else await workspace.registered.activate(f.first.site_id,"redo");
 assert.equal(typeof verify,"function","the person was handed the browser");
 assert.deepEqual(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED").map(event=>event.reason),scenario.handoff?[]:["FORCE"]);
 assert.equal(await verify(async()=>true),true);
 const after=await workspace.registered.activate(f.first.site_id);
 assert.equal(after.auth_state,"ready");
 assert.equal(after.auth_evidence,scenario.expected);
 assert.equal("auth_note" in after,scenario.expected==="restored_unverified");
 await workspace.close();
});

// What the AI reads: every tool result for a restored site says the sign-in is not confirmed, so none can be taken as proof.
test("restored site: site_list, site_login, site_request_control and auth_status all carry the unverified evidence",async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 const workspace=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"RESTORED"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return {...fake("ai"),reauthenticate:async()=>"https://gateway.example.test/native-login/11111111-1111-1111-1111-111111111111/"};
 }});
 const id=f.first.site_id;
 const make=primarySite=>{
   const {handlers,server}=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false,
     ...(primarySite?{primarySite}:{})});
   t.after(()=>server.close());
   return async(name,args={})=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 };
 const call=make();
 t.after(()=>workspace.close());
 const login=await call("site_login",{site_id:id});
 assert.equal(login.auth_state,"ready");
 assert.equal(login.auth_evidence,"restored_unverified");
 assert.match(login.auth_note,/not confirmed/u);
 const listed=(await call("site_list")).sites.find(site=>site.site_id===id);
 assert.equal(listed.auth_state,"ready");
 assert.equal(listed.auth_evidence,"restored_unverified");
 assert.match(listed.auth_note,/not confirmed/u);
 const explicit=await call("auth_status",{site_id:id});
 assert.equal(explicit.authenticated,true);
 assert.equal(explicit.auth_evidence,"restored_unverified");
 assert.match(explicit.auth_note,/not confirmed/u);
 // The primary site's own status takes a shorter form; it must not say more than the others.
 await f.registry.change(member,f.second.site_id,null);
 const implicit=await make({id})("auth_status");
 assert.equal(implicit.status,"OK");
 assert.equal(implicit.authenticated,true);
 assert.equal(implicit.auth_evidence,"restored_unverified",JSON.stringify(implicit));
 assert.match(implicit.auth_note??"",/not confirmed/u);
 const control=await call("site_request_control",{site_id:id});
 assert.equal(control.status,"OK");
 assert.ok(control.control_url||control.control==="human",JSON.stringify(control).slice(0,300));
 assert.ok(["restored_unverified"].includes(control.auth_evidence)||control.auth_state!=="ready",JSON.stringify(control).slice(0,300));
});

// A restore that fails gives nothing to look at afterwards, because the failed state is deleted. What a stored sign-in looks like
// (how many cookies, which kinds, when they expire, how many storage keys) is therefore written down when it is saved and when it
// is loaded: counts only, never a name or a value.
const richState=()=>{
 const soon=Math.floor(Date.now()/1000);
 return {cookies:[
  {name:"sid",value:secret,domain:"app.example.test",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"},
  {name:"persist-name",value:secret,domain:"app.example.test",path:"/",expires:soon+3600,httpOnly:false,secure:true,sameSite:"None"},
  {name:"other-name",value:secret,domain:"app.example.test",path:"/",expires:soon+7200,httpOnly:false,secure:false,sameSite:"Strict"}],
  origins:[{origin,localStorage:[{name:"key-one",value:secret},{name:"key-two",value:secret}]}]};
};
const expectedShape={cookies:3,session_only:1,persistent:2,http_only:1,secure:2,same_site_none:1,same_site_lax:1,same_site_strict:1,origins:1,local_storage_keys:2};

test("a saved and a loaded sign-in are described by counts only, so a failed restore can be explained",async t=>{
 const f=await setup(t);
 const workspace=f.build();
 const handle=fake();
 handle.captureState=async()=>richState();
 const first=await begin(f,workspace,f.first,handle);
 assert.equal(await first.handBack(),true);
 const saved=f.diagnostics.filter(event=>event.kind==="session_state_shape"&&event.phase==="saved");
 assert.equal(saved.length,1);
 assert.equal(saved[0].site_id,f.first.site_id);
 assert.equal(saved[0].trigger,"handback");
 for(const [key,value] of Object.entries(expectedShape))assert.equal(saved[0][key],value,key);
 assert.ok(saved[0].earliest_expiry_s>=3590&&saved[0].earliest_expiry_s<=3600,String(saved[0].earliest_expiry_s));
 await workspace.closeSite(f.first.site_id,"closed_idle");
 const loader=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"RESTORED"});onViewer("https://gateway.example.test/native-login/fixture/");return fake("ai");}});
 await loader.registered.activate(f.first.site_id);
 const loaded=f.diagnostics.filter(event=>event.kind==="session_state_shape"&&event.phase==="loaded");
 assert.equal(loaded.length,1);
 for(const [key,value] of Object.entries(expectedShape))assert.equal(loaded[0][key],value,key);
 assert.ok(Number.isSafeInteger(loaded[0].age_s)&&loaded[0].age_s>=0);
 const text=JSON.stringify(f.diagnostics.filter(event=>event.kind==="session_state_shape"));
 for(const forbidden of [secret,"sid","persist-name","other-name","key-one","key-two"])assert.equal(text.includes(forbidden),false,forbidden);
 await loader.close();
 await workspace.close();
});

// A restore carries cookies and localStorage only. When a sign-in is saved the browser also says how much sessionStorage and
// IndexedDB it holds, as counts, so that a failed restore can be matched against what the restore could not bring back. A binding
// that cannot tell, or a load, adds nothing.
test("a saved sign-in also reports sessionStorage and IndexedDB usage as counts, and a binding that cannot tell adds nothing",async t=>{
 const f=await setup(t);
 const workspace=f.build();
 const handle=fake();
 handle.captureState=async()=>richState();
 handle.storageUsage=async()=>({session_storage_keys:3,indexeddb_databases:2,indexeddb_records:40,secret_name:secret});
 const first=await begin(f,workspace,f.first,handle);
 assert.equal(await first.handBack(),true);
 const saved=f.diagnostics.filter(event=>event.kind==="session_state_shape"&&event.phase==="saved");
 assert.equal(saved.length,1);
 assert.equal(saved[0].session_storage_keys,3);
 assert.equal(saved[0].indexeddb_databases,2);
 assert.equal(saved[0].indexeddb_records,40);
 assert.equal(JSON.stringify(saved).includes(secret),false);
 await workspace.closeSite(f.first.site_id,"closed_idle");
 const loader=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"RESTORED"});onViewer("https://gateway.example.test/native-login/fixture/");return fake("ai");}});
 await loader.registered.activate(f.first.site_id);
 const loaded=f.diagnostics.filter(event=>event.kind==="session_state_shape"&&event.phase==="loaded");
 assert.equal(loaded.length,1);
 assert.equal(loaded[0].session_storage_keys,undefined);
 await loader.close();
 await workspace.close();
});

test("a binding without a usage reading still saves and reports its shape",async t=>{
 const f=await setup(t);
 const workspace=f.build();
 const handle=fake();
 handle.captureState=async()=>richState();
 handle.storageUsage=async()=>{throw Error("page unavailable");};
 const first=await begin(f,workspace,f.first,handle);
 assert.equal(await first.handBack(),true);
 const saved=f.diagnostics.filter(event=>event.kind==="session_state_shape"&&event.phase==="saved");
 assert.equal(saved.length,1);
 assert.equal(saved[0].cookies,3);
 assert.equal(saved[0].session_storage_keys,undefined);
 await workspace.close();
});

// An application can refresh what it keeps in local storage without touching its cookies. The periodic save compared only the
// cookies, so that change was never written, and a session restored after an unclean stop fell back to the older stored data.
test("a periodic save notices a change that is only in local storage",{timeout:60000},async t=>{
 const f=await setup(t,{periodicMs:20});
 const workspace=f.build({capacity:1});
 const handle=fake();
 const first=await begin(f,workspace,f.first,handle);
 assert.equal(await first.handBack(),true);
 assert.deepEqual(f.saves,[f.first.site_id]);
 await delay(60);
 assert.deepEqual(f.saves,[f.first.site_id],"an unchanged session is not written again");
 // Only the triggers a person can observe are announced, so a save that announced nothing is the periodic one.
 const announced=()=>f.diagnostics.filter(event=>String(event.outcome).startsWith("SAVED_")).length;
 assert.equal(announced(),1,"the hand-back save is the only announced one so far");
 handle.rotateStorage(secret);
 while(f.saves.length<2)await delay(10);
 assert.deepEqual(f.saves,[f.first.site_id,f.first.site_id],"the local storage change is written by the periodic save");
 assert.equal(announced(),1,"the second save announced nothing, so the periodic trigger wrote it");
 const saved=await f.store.load(key(f.first));
 assert.deepEqual(saved.state.origins,[{origin,localStorage:[{name:"token",value:secret}]}]);
 assert.equal(saved.state.cookies[0].value,secret,"the cookies did not change");
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false);
 await workspace.close();
});

test("C13 one human sign-in survives repeated calls, replacement, restart, idle and site_close",async t=>{
 const f=await setup(t);
 const id=f.first.site_id;
 let restoreAttempts=0,loginRequests=0,upstreamSignedIn=true,preserved=false;
 const prepareRegistered=async({restoreState,onRestoreResult,onViewer})=>{
   restoreAttempts++;
   assert.equal(restoreState.cookies[0].value,secret);
   if(upstreamSignedIn){
     await onRestoreResult({outcome:"RESTORED"});
     return {...fake("ai"),preserveSession:()=>{preserved=true;}};
   }
   await onRestoreResult({outcome:"FAILED",reason:"sign_in_form"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake();
 };
 let workspace=f.build({prepareRegistered});
 let api;
 const connect=()=>{
   api?.handlers.close();
   api=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>true});
 };
 t.after(async()=>{api?.handlers.close();await workspace.close();});
 const call=async(name,site_id=id,extra={})=>{
   const result=await api.handlers.callTool({params:{name,arguments:{site_id,...extra}}});
   return JSON.parse(result.content[0].text);
 };
 const expectReady=async()=>{
   const result=await call("site_login");
   if(result.login_url)loginRequests++;
   assert.equal(result.auth_state,"ready",JSON.stringify(result));
   assert.equal(loginRequests,0);
 };
 const timeline=()=>f.diagnostics.filter(row=>["LOADED","RESTORED"].includes(row.outcome)).map(row=>row.outcome);
 const signedIn=await begin(f,workspace,f.first,fake());
 assert.equal(await signedIn.handBack(),true);
 connect();
 await expectReady();
 await expectReady();
 assert.equal(restoreAttempts,0);

 assert.equal(workspace.suspend(),true);
 assert.equal(await workspace.adopt({owner:"replacement",member,matches:()=>true}),true);
 connect();
 await expectReady();
 assert.equal(restoreAttempts,0);

 await workspace.close();
 const reopened=await openSessionPersistence(f.settings);
 workspace=f.build({owner:"restart",sessionPersistence:reopened,prepareRegistered});
 connect();
 await expectReady();
 assert.deepEqual(timeline(),["LOADED","RESTORED"]);

 const idle=workspace.resolve(id,undefined,false).site;
 assert.equal(await workspace.nativeEnded(idle,"idle"),true);
 await expectReady();
 assert.deepEqual(timeline(),["LOADED","RESTORED","LOADED","RESTORED"]);

 assert.equal((await call("site_close")).status,"OK");
 assert.equal(preserved,true);
 await expectReady();
 assert.deepEqual(timeline(),["LOADED","RESTORED","LOADED","RESTORED","LOADED","RESTORED"]);
 assert.equal(restoreAttempts,3);
 assert.deepEqual(f.diagnostics.filter(row=>row.outcome==="LOGIN_REQUIRED").map(row=>row.reason),["ABSENT"]);

 const other=f.build({member:"bob",prepareRegistered});
 t.after(()=>other.close());
 assert.equal((await other.registered.activate(id)).status,"SITE_UNAVAILABLE");
 assert.ok((await other.registered.activate(f.other.site_id)).login_url);
 assert.equal(restoreAttempts,3);

 assert.equal((await call("site_close")).status,"OK");
 upstreamSignedIn=false;
 assert.ok((await call("site_login")).login_url);
 assert.equal(restoreAttempts,4);
 assert.deepEqual(await f.files(),[]);
 assert.equal((await call("logout")).status,"OK");
 assert.ok((await call("site_login")).login_url);
 assert.equal(restoreAttempts,4);
 assert.deepEqual(f.diagnostics.filter(row=>row.outcome==="LOGIN_REQUIRED").map(row=>row.reason),
   ["ABSENT","ABSENT","sign_in_form","LOGOUT"]);
});

test("logout submitted while activation loads state removes the restored session before the next activation",async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 let loaded,resume;
 const loading=new Promise(resolve=>{loaded=resolve;});
 const blocked=new Promise(resolve=>{resume=resolve;});
 const id=f.first.site_id;
 const store={...f.store,load:async args=>{
   const snapshot=await f.store.load(args);
   loaded();
   await blocked;
   return snapshot;
 }};
 const workspace=f.build({sessionPersistence:{...f.settings,store},
   prepareRegistered:async({onRestoreResult})=>{
     await onRestoreResult({outcome:"RESTORED"});
     return fake("ai");
   }});
 t.after(()=>workspace.close());
 const first=workspace.registered.activate(id);
 await loading;
 const logout=workspace.registered.close(id,"closed_logout");
 resume();
 assert.equal((await first).auth_state,"ready");
 assert.equal(await logout,true);
 assert.deepEqual(await f.files(),[]);
 assert.ok((await workspace.registered.activate(id)).login_url);
 assert.equal(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED").at(-1).reason,"LOGOUT");
});

test("C19 same-member connections restore the same sign-in into independent pages",async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 const siteOwners=new Map(),siteCapacity={limit:2,usage:0};
 let live=0,peak=0,restores=0;
 const prepareRegistered=async({restoreState,onRestoreResult})=>{
   assert.equal(restoreState.cookies[0].value,restores<2?secret:"second-save");
   const binding=fake("ai");
   restores++;
   peak=Math.max(peak,++live);
   await onRestoreResult({outcome:"RESTORED"});
   return {...binding,dispose:async()=>{await binding.dispose();live--;}};
 };
 const a=f.build({siteOwners,siteCapacity,prepareRegistered});
 const b=f.build({owner:"second-connection",siteOwners,siteCapacity,prepareRegistered});
 const bob=f.build({owner:"bob-connection",member:"bob",siteOwners,siteCapacity,prepareRegistered});
 try{
   assert.equal((await a.registered.activate(f.first.site_id)).auth_state,"ready");
   assert.equal((await bob.registered.activate(f.first.site_id)).status,"SITE_UNAVAILABLE");
   assert.equal((await b.registered.activate(f.first.site_id)).auth_state,"ready");
   const id=f.first.site_id;
   const left=a.resolve(id,undefined,true),right=b.resolve(id,undefined,true);
   assert.ok(left&&right);
   assert.notEqual(left.page,right.page);
   assert.equal(a.resolve(id,right.page,true),null);
   assert.equal(b.resolve(id,left.page,true),null);
   assert.equal(bob.resolve(id,left.page,true),null);
   assert.equal(bob.authStatus(id),null);
   assert.equal(bob.registered.close(id,"closed_logout"),true);
   assert.equal(restores,2);
   assert.equal(peak,2);
   assert.equal(a.authStatus(id).state,"ready");
   assert.equal(b.authStatus(id).state,"ready");
   const aBinding=await left.site.binding,bBinding=await right.site.binding;
   aBinding.rotate("first-save");
   bBinding.rotate("second-save");
   await a.markReady(left.site);
   await b.markReady(right.site);
   assert.equal((await f.store.load(key(f.first))).state.cookies[0].value,"second-save");
   assert.deepEqual(f.diagnostics.filter(event=>event.kind==="concurrent_site_sessions"),
     [{kind:"concurrent_site_sessions",site_id:id,count:2}]);
   // B is newer, but A's operation makes B the only eligible victim.
   let release;
   const running=a.track(left,()=>new Promise(resolve=>{release=resolve;}));
   await Promise.resolve();
   try{
     assert.equal((await bob.registered.activate(f.other.site_id)).auth_state,"login_required");
     assert.equal(a.live(left),true);
     assert.equal(b.authStatus(id).state,"closed_idle");
   }finally{release({});await running;}
   await bob.registered.close(f.other.site_id);
   assert.equal((await b.registered.activate(id)).auth_state,"ready");
   assert.equal(await a.registered.close(id,"closed_logout"),true);
   assert.equal(a.authStatus(id).state,"closed_logout");
   assert.equal(b.authStatus(id).state,"closed_logout");
   assert.deepEqual(await f.files(),[]);
 }finally{await Promise.all([a.close(),b.close(),bob.close()]);}
});

test("C19 pending human login returns SITE_BUSY without a second prompt; expiry and redo affect only the caller",async t=>{
 const f=await setup(t);
 const siteOwners=new Map(),siteCapacity={limit:1,usage:0},id=f.first.site_id;
 const a=f.build({siteOwners,siteCapacity});
 let restores=0;
 const b=f.build({owner:"second-connection",siteOwners,siteCapacity,prepareRegistered:async({restoreState,onRestoreResult})=>{
   assert.equal(restoreState.cookies[0].value,secret);
   restores++;
   await onRestoreResult({outcome:"RESTORED"});
   return fake("ai");
 }});
 t.after(()=>Promise.all([a.close(),b.close()]));
 const handle=fake();
 let handBack;
 handle.reauthenticate=async callback=>{
   handBack=callback;
   return new URL("/native-login/"+randomUUID()+"/",resource).href;
 };
 const login=await begin(f,a,f.first,handle);
 assert.deepEqual(await b.registered.activate(id),{status:"SITE_BUSY",site_id:id,reason:"LOGIN_IN_PROGRESS"});
 assert.equal(b.authStatus(id),null);
 assert.equal(restores,0);
 assert.equal(await login.handBack(),true);
 assert.equal((await b.registered.activate(id)).status,"LIMIT_EXCEEDED");
 assert.equal(a.authStatus(id).state,"ready");
 siteCapacity.limit=2;
 assert.equal((await b.registered.activate(id)).auth_state,"ready");
 const peer=b.resolve(id,undefined,true);
 for(const reason of ["expired","redo"]){
   assert.ok((await a.registered.activate(id,reason)).login_url);
   assert.equal(b.live(peer),true);
   assert.equal(await f.store.exists(key(f.first)),false);
   assert.equal(await handBack(async()=>true),true);
   assert.equal(await f.store.exists(key(f.first)),true);
 }
 assert.equal(a.suspend(),true);
 assert.equal(await a.adopt({owner:"replacement",member,matches:()=>true}),true);
 assert.equal(a.authStatus(id).state,"ready");
 assert.equal(b.live(peer),true);
 assert.equal((await a.registered.change(id,null,{close:a.registered.close})).status,"OK");
 assert.equal(a.authStatus(id).state,"closed_revoked");
 assert.equal(b.authStatus(id).state,"closed_revoked");
});

test("connection and service LRU limits span workspaces and restore only the same member's state",async t=>{
 const f=await setup(t);
 const siteOwners=new Map(),siteCapacity={limit:3,usage:0};
 const third=(await f.registry.add(member,[{origin,kind:"dp",account:"c"}])).sites[0];
 const bobSecond=(await f.registry.add("bob",[{origin,kind:"dp",account:"b"}])).sites[0];
 const shared={siteOwners,siteCapacity,capacity:2};
 let restores=0;
 const a=f.build({...shared,prepareRegistered:async({restoreState,onRestoreResult})=>{
   assert.equal(restoreState.cookies[0].value,secret);
   restores++;
   await onRestoreResult({outcome:"RESTORED"});
   return fake("ai");
 }});
 const aPeer=f.build({...shared,owner:"second-connection"});
 const b=f.build({...shared,owner:"bob-connection",member:"bob",prepareRegistered:()=>assert.fail("foreign sign-in restored")});
 t.after(async()=>{await Promise.all([a.close(),aPeer.close(),b.close()]);});
 assert.equal(await (await begin(f,a,f.first,fake())).handBack(),true);
 assert.equal(await (await begin(f,aPeer,f.second,fake(),"second-connection")).handBack(),true);
 // A peer's claim does not count toward this connection's cap.
 assert.equal(await (await begin(f,aPeer,third,fake(),"second-connection")).handBack(),true);
 assert.equal(aPeer.authStatus(f.second.site_id).state,"ready");
 assert.equal(a.authStatus(f.first.site_id).state,"ready");
 let release;
 const inFlight=a.track(a.resolve(f.first.site_id,undefined,false),()=>new Promise(resolve=>{release=resolve;}));
 await Promise.resolve();
 // The service limit evicts the oldest eligible peer and leaves the operation alone.
 assert.equal((await b.registered.activate(f.other.site_id)).auth_state,"login_required");
 assert.equal(aPeer.authStatus(f.second.site_id).state,"closed_idle");
 assert.equal(a.authStatus(f.first.site_id).state,"ready");
 release({});
 await inFlight;
 assert.equal((await b.registered.activate(bobSecond.site_id)).auth_state,"login_required");
 assert.equal(aPeer.authStatus(third.site_id).state,"closed_idle");
 await b.registered.close(f.other.site_id,"closed_logout");
 assert.equal((await a.registered.activate(third.site_id)).auth_state,"ready");
 assert.equal((await a.registered.activate(f.second.site_id)).auth_state,"ready");
 assert.equal(a.authStatus(f.first.site_id).state,"closed_idle");
 assert.ok(await f.store.exists(key(f.first)));
 assert.equal(await f.store.load(key(f.first,"bob")),null);
 assert.equal((await a.registered.activate(f.first.site_id)).auth_state,"ready");
 assert.equal(restores,3);
 assert.equal(await a.registered.close(f.first.site_id,"closed_logout"),true);
 assert.equal((await a.registered.activate(f.first.site_id)).auth_state,"login_required");
 assert.equal(restores,3);
 const evicted=f.diagnostics.filter(event=>event.outcome==="CLOSED_CAPACITY");
 assert.deepEqual(evicted.map(event=>[event.site_id,event.reason]),[[f.second.site_id,"EVICTED"],[third.site_id,"EVICTED"],[f.first.site_id,"EVICTED"],[third.site_id,"EVICTED"]]);
});

test("passive upstream ends close the site, delete its snapshot and journal a fixed reason",async t=>{
 const f=await setup(t);
 const workspace=f.build();
 t.after(()=>workspace.close());
 for(const [record,reason] of [[f.first,"UPSTREAM_EXPIRED"],[f.second,"UPSTREAM_SIGNED_OUT"]]){
   assert.equal(await (await begin(f,workspace,record,fake())).handBack(),true);
   assert.ok(await f.store.exists(key(record)));
   await workspace.nativeEnded(workspace.resolve(record.site_id,undefined,false).site,reason);
   assert.equal(workspace.authStatus(record.site_id).state,"closed_expired");
   assert.equal(await f.store.exists(key(record)),false);
   assert.equal((await workspace.registered.activate(record.site_id)).auth_state,"expired");
   assert.deepEqual(f.diagnostics.findLast(event=>event.outcome==="CLOSED_EXPIRED"),
     {kind:"session_state",site_id:record.site_id,outcome:"CLOSED_EXPIRED",reason});
 }
 for(const canary of [secret,origin,member,resource])assert.equal(JSON.stringify(f.diagnostics).includes(canary),false);
});

test("capacity keeps a working browser when its encrypted final snapshot fails",async t=>{
 const f=await setup(t);
 let failSave=false;
 const store={...f.store,save:data=>failSave?Promise.reject(Error("synthetic write failure")):f.store.save(data)};
 const workspace=f.build({capacity:1,siteCapacity:{limit:20,usage:0},sessionPersistence:{...f.settings,store}});
 t.after(()=>workspace.close());
 assert.equal(await (await begin(f,workspace,f.first,fake())).handBack(),true);
 failSave=true;
 assert.equal((await workspace.registered.activate(f.second.site_id)).status,"LIMIT_EXCEEDED");
 assert.equal(workspace.authStatus(f.first.site_id).state,"ready");
 assert.equal(f.diagnostics.some(event=>event.outcome==="CLOSED_CAPACITY"),false);
 assert.ok(await store.exists(key(f.first)));
 failSave=false;
 assert.equal((await workspace.registered.activate(f.second.site_id)).auth_state,"login_required");
 assert.equal(workspace.authStatus(f.first.site_id).state,"closed_idle");
});

test("a holder's local expiry retains the sign-in while a peer is open",async t=>{
 let clock=Date.now();
 const f=await setup(t,{clock:()=>clock});
 const siteOwners=new Map(),left=fake(),right=fake();
 left.sessionExpiresAt=()=>clockStart+1000;
 const clockStart=clock;
 const a=f.build({siteOwners}),b=f.build({siteOwners,owner:"peer"});
 const c=f.build({siteOwners,owner:"third",prepareRegistered:async({restoreState,onRestoreResult})=>{
   assert.equal(restoreState.cookies[0].value,"peer-state");
   await onRestoreResult({outcome:"RESTORED"});
   return fake("ai");
 }});
 t.after(()=>Promise.all([a.close(),b.close(),c.close()]));
 const id=f.first.site_id;
 assert.equal(await (await begin(f,a,f.first,left)).handBack(),true);
 right.rotate("peer-state");
 assert.equal(await (await begin(f,b,f.first,right,"peer")).handBack(),true);
 const leftSite=a.resolve(id,undefined,false).site;
 await a.markReady(leftSite); // The shared record now carries A's earlier deadline.
 clock+=1001;
 assert.equal(await a.nativeEnded(leftSite,"expired"),true);
 assert.equal(await f.store.exists(key(f.first)),true);
 assert.equal((await c.registered.activate(id)).auth_state,"ready");
 assert.equal(await b.registered.close(id,"closed_logout"),true);
 assert.equal(await f.store.exists(key(f.first)),false);
});

for(const failure of ["missing","throws"]){
 test("logout closes a live browser when registry lookup "+failure,async t=>{
  const f=await setup(t);
  let unavailable=false,disposed=false;
  const workspace=f.build({registry:{...f.registry,select:(...args)=>{
    if(!unavailable)return f.registry.select(...args);
    if(failure==="throws")throw Error("registry unavailable");
    return {};
  }}});
  const binding=fake();
  binding.dispose=async()=>{disposed=true;};
  assert.equal(await (await begin(f,workspace,f.first,binding)).handBack(),true);
  unavailable=true;
  assert.equal(await workspace.close("closed_logout"),true);
  assert.equal(disposed,true);
 });
}

test("failed member-wide cleanup is visible and releases the claim after the cleanup bound",async t=>{
 const f=await setup(t);
 const id=f.first.site_id,siteOwners=new Map(),siteCapacity={limit:1,usage:0};
 const cleanupBound=Promise.withResolvers();
 const a=f.build({siteOwners,siteCapacity,waitCleanup:()=>cleanupBound.promise});
 const b=f.build({owner:"peer",siteOwners,siteCapacity});
 t.after(()=>Promise.all([a.close(),b.close()]));
 const binding=fake();
 binding.dispose=async()=>{throw Error("private cleanup error");};
 assert.equal(await (await begin(f,a,f.first,binding)).handBack(),true);
 assert.equal(await a.registered.close(id,"closed_logout"),false);
 assert.equal(b.registered.status(id).reason,"CLEANUP_INCOMPLETE");
 assert.equal((await b.registered.activate(id)).status,"SITE_BUSY");
 cleanupBound.resolve();
 await new Promise(setImmediate);
 assert.equal(siteOwners.size,0);
 assert.equal((await b.registered.activate(id)).status,"OK");
 assert.ok(f.diagnostics.some(event=>event.reason==="CLEANUP_TIMEOUT"));
});

test("a stalled cleanup past its bound frees the claim but keeps the browser counted until disposal ends",async t=>{
 const f=await setup(t);
 const id=f.first.site_id,siteOwners=new Map(),siteCapacity={limit:1,usage:0};
 const cleanupBound=Promise.withResolvers(),stalled=Promise.withResolvers();
 const a=f.build({siteOwners,siteCapacity,waitCleanup:()=>cleanupBound.promise});
 const b=f.build({owner:"peer",siteOwners,siteCapacity});
 t.after(()=>{stalled.resolve();return Promise.all([a.close(),b.close()]);});
 const binding=fake();
 let disposed=false;
 binding.dispose=async()=>{await stalled.promise;disposed=true;};
 assert.equal(await (await begin(f,a,f.first,binding)).handBack(),true);
 const closing=a.registered.close(id,"closed_logout");
 cleanupBound.resolve();
 await new Promise(setImmediate);
 assert.equal(siteOwners.size,0);
 assert.equal(disposed,false);
 assert.equal(siteCapacity.lingering,1);
 assert.equal((await b.registered.activate(id)).status,"LIMIT_EXCEEDED");
 stalled.resolve();
 await closing;
 await new Promise(setImmediate);
 assert.equal(disposed,true);
 assert.equal(siteCapacity.lingering,0);
 assert.equal((await b.registered.activate(id)).status,"OK");
});

test("direct activation waits for the workspace's viewer and reopens a detached viewer",async t=>{
 const f=await setup(t);
 const id=f.first.site_id,a=f.build(),viewerLease=new AbortController();
 t.after(()=>a.close());
 const pending=await a.registered.activate(id);
 const start=Promise.withResolvers(),continueLaunch=Promise.withResolvers();
 const url=new URL("/native-login/"+randomUUID()+"/",resource).href;
 const opened=a.beginSite({connection:options.owner,member,request:new URL(pending.login_url).searchParams.get("request"),
   profile:await f.registry.prepare(f.first),prepare:async ({onViewer})=>{
     start.resolve();
     await continueLaunch.promise;
     onViewer(url,viewerLease.signal);
     return fake();
   }});
 await start.promise;
 const direct=a.registered.activate(id,undefined,{viewer:true});
 // A turn of the event loop lets the direct activation reach the suspended viewer startup.
 const raced=await Promise.race([direct,new Promise(resolve=>setImmediate(()=>resolve("waiting")))]);
 continueLaunch.resolve();
 assert.equal(raced,"waiting");
 assert.equal((await direct).login_url,url);
 await opened.binding;
 viewerLease.abort();
 const replacement=await a.registered.activate(id,undefined,{viewer:true});
 assert.equal(replacement.status,"OK");
 assert.ok(new URL(replacement.login_url).searchParams.has("request"));
});

test("registered MCP routing accepts a live page id across two site activations",async t=>{
 const f=await setup(t);
 const workspace=f.build();
 t.after(()=>workspace.close());
 const [a,b]=[f.first,f.second];
 for(const [record,label] of [[a,"alpha"],[b,"beta"]]){
   const binding={...fake(),browserControlAvailable:()=>true,ui:{snapshot:()=>({status:"OK",data:{label}})}};
   assert.equal(await (await begin(f,workspace,record,binding)).handBack(),true);
 }
 const route=workspace.resolve(a.site_id,undefined,true);
 const binding=await route.site.binding;
 const {handlers}=createBrowserMcpServer(null,{workspace,primarySite:route.site,browserUi:binding.ui,browserControlAvailable:binding.browserControlAvailable});
 const call=async(name,args)=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 for(const record of [a,b,a])assert.equal((await call("site_login",{site_id:record.site_id})).auth_state,"ready");
 const seen=await call("browser_snapshot",{page_id:route.page});
 assert.equal(seen.status,"OK",JSON.stringify(seen));
 assert.equal(seen.page_id,route.page);
 assert.equal(seen.data.label,"alpha");
 assert.equal((await call("browser_snapshot",{site_id:b.site_id,page_id:route.page})).status,"ROUTE_UNAVAILABLE");
});

test("C30 a restore whose browser cannot reach the site keeps the saved sign-in and says the site is unavailable, not signed out",async t=>{
 const f=await setup(t);
 await f.seed(f.first);
 let reachable=false;
 const workspace=f.build({prepareRegistered:async({onRestoreResult,onViewer})=>{
   if(!reachable)throw Object.assign(Error("page.goto: Timeout 15000ms exceeded. "+secret),{name:"TimeoutError"});
   await onRestoreResult({outcome:"RESTORED"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("ai");
 }});
 const before=await f.files();
 const failed=await workspace.registered.activate(f.first.site_id);
 assert.equal(failed.status,"SITE_UNAVAILABLE");
 assert.equal(failed.cause,"navigation_timeout");
 assert.equal(failed.retryable,true);
 assert.equal(failed.login_url,undefined,"an unreachable site is not a reason to ask the person to sign in again");
 assert.deepEqual(await f.files(),before,"the saved sign-in is kept");
 assert.deepEqual(f.diagnostics.filter(event=>event.outcome==="LOGIN_REQUIRED"),[]);
 assert.deepEqual(f.diagnostics.filter(event=>event.outcome==="RESTORE_UNAVAILABLE").map(event=>event.reason),["navigation_timeout"]);
 assert.equal(JSON.stringify(f.diagnostics).includes(secret),false);
 reachable=true;
 const restored=await workspace.registered.activate(f.first.site_id);
 assert.equal(restored.status,"OK");
 assert.equal(restored.auth_state,"ready","once the site answers, the same saved sign-in is used without a person");
 await workspace.close();
});

test("C30 a saved sign-in that cannot be applied still falls back to a person's sign-in, and a broken browser is not retryable",async t=>{
 const f=await setup(t);
 await f.seed(f.first);await f.seed(f.second);
 const workspace=f.build({prepareRegistered:async({restoreState,onViewer,profile})=>{
   if(restoreState&&profile.site_id===f.first.site_id)throw Object.assign(Error("state apply"),{code:"SESSION_STATE_APPLY_FAILED"});
   if(restoreState)throw Error("browserType.launchPersistentContext: Executable doesn't exist at /x");
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("human");
 }});
 const fallback=await workspace.registered.activate(f.first.site_id);
 assert.ok(fallback.login_url,"restore_failed keeps the earlier behaviour: the person is asked to sign in");
 const broken=await workspace.registered.activate(f.second.site_id);
 assert.equal(broken.status,"SITE_UNAVAILABLE");
 assert.equal(broken.cause,"browser_launch");
 assert.equal(broken.retryable,false);
 await workspace.close();
});

test("C30 a redirect loop or an unknown failure during restore still falls back to a person's sign-in; a logout during restore is AUTH_REQUIRED",async t=>{
 const f=await setup(t);
 await f.seed(f.first);await f.seed(f.second);
 let workspace;
 workspace=f.build({prepareRegistered:async({restoreState,onViewer,profile})=>{
   if(restoreState&&profile.site_id===f.first.site_id)throw Error("page.goto: net::ERR_TOO_MANY_REDIRECTS at https://app.example.test/");
   if(restoreState){void workspace.close();throw Error("page.goto: Timeout 15000ms exceeded.");}
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("human");
 }});
 const loop=await workspace.registered.activate(f.first.site_id);
 assert.ok(loop.login_url,"a redirect loop may come from the saved state, so the person can sign in again");
 const ended=await workspace.registered.activate(f.second.site_id);
 assert.equal(ended.status,"AUTH_REQUIRED");
});

// C31 (N-12, Issue #2 P0-01): a site closed to make room keeps its saved sign-in, but the caller and site_list said nothing about it
// (auth_state "none", as if never signed in). The caller that caused the closure now hears which of its sites closed and that the
// sign-in is kept; site_list shows the same until the site opens again, which restores it without a person.
test("C31 a site closed for capacity is named to the caller and listed as kept until it opens again",async t=>{
 const f=await setup(t);
 const workspace=f.build({capacity:1,siteCapacity:{limit:20,usage:0},prepareRegistered:async({onRestoreResult,onViewer})=>{
   await onRestoreResult({outcome:"RESTORED"});
   onViewer("https://gateway.example.test/native-login/fixture/");
   return fake("ai");
 }});
 t.after(()=>workspace.close());
 assert.equal(await (await begin(f,workspace,f.first,fake())).handBack(),true);
 const second=await workspace.registered.activate(f.second.site_id);
 assert.equal(second.auth_state,"login_required");
 assert.deepEqual(second.closed_to_make_room,[{site_id:f.first.site_id,alias:workspace.registered.status(f.first.site_id).alias,saved_sign_in:true}]);
 const listed=workspace.registered.status(f.first.site_id);
 assert.equal(listed.auth_state,"none","no live session, so not ready");
 assert.equal(listed.saved_sign_in,true);
 assert.equal(listed.closed_reason,"capacity");
 assert.equal(JSON.stringify(second).includes(secret),false);
 await workspace.registered.close(f.second.site_id,"closed_logout");
 const again=await workspace.registered.activate(f.first.site_id);
 assert.equal(again.auth_state,"ready","the kept sign-in restores without a person");
 assert.equal(again.saved_sign_in,undefined);
 assert.equal(again.closed_reason,undefined);
 assert.equal(again.closed_to_make_room,undefined,"nothing else was closed");
});

test("C31 a site whose saved sign-in was removed is no longer listed as kept",async t=>{
 const f=await setup(t);
 const workspace=f.build({capacity:1,siteCapacity:{limit:20,usage:0}});
 t.after(()=>workspace.close());
 assert.equal(await (await begin(f,workspace,f.first,fake())).handBack(),true);
 await workspace.registered.activate(f.second.site_id);
 assert.equal(workspace.registered.status(f.first.site_id).saved_sign_in,true);
 await workspace.registered.close(f.second.site_id,"closed_logout");
 assert.equal((await workspace.registered.activate(f.first.site_id,"redo")).auth_state,"login_required");
 assert.equal(workspace.registered.status(f.first.site_id).saved_sign_in,undefined);
 assert.equal(await workspace.registered.close(f.first.site_id,"closed_by_request"),true);
 assert.equal(workspace.registered.status(f.first.site_id).session_state,"none");
 assert.equal(workspace.registered.status(f.first.site_id).saved_sign_in,undefined,"the redo removed the saved sign-in, so nothing is kept");
});

test("C31 every connection of the member sees a kept sign-in; another member's closed site is never named; revocation forgets it",async t=>{
 const f=await setup(t);
 const siteOwners=new Map(),siteCapacity={limit:2,usage:0};
 const third=(await f.registry.add(member,[{origin,kind:"dp",account:"c"}])).sites[0];
 const shared={siteOwners,siteCapacity,capacity:2};
 const a=f.build(shared);
 const aPeer=f.build({...shared,owner:"second-connection"});
 const b=f.build({...shared,owner:"bob-connection",member:"bob"});
 t.after(async()=>{await Promise.all([a.close(),aPeer.close(),b.close()]);});
 assert.equal(await (await begin(f,a,f.first,fake())).handBack(),true);
 assert.equal(await (await begin(f,aPeer,f.second,fake(),"second-connection")).handBack(),true);
 const opened=await aPeer.registered.activate(third.site_id);
 assert.deepEqual(opened.closed_to_make_room?.map(entry=>[entry.site_id,entry.saved_sign_in]),[[f.first.site_id,true]],
   "the other connection's site of the same member was closed, and its sign-in was saved");
 for(const view of [a,aPeer]){
   assert.equal(view.registered.status(f.first.site_id).saved_sign_in,true);
   assert.equal(view.registered.status(f.first.site_id).closed_reason,"capacity");
 }
 const foreign=await b.registered.activate(f.other.site_id);
 assert.equal(foreign.closed_to_make_room,undefined,"bob's call closed alice's site, which is never named to bob");
 assert.equal(JSON.stringify(b.registered.list()).includes(f.second.site_id),false);
 assert.equal(b.registered.list().some(site=>site.saved_sign_in),false);
 assert.equal(aPeer.registered.status(f.second.site_id).saved_sign_in,true,"alice still sees her own site as kept");
 forgetParkedSites(siteOwners,member);
 assert.equal(a.registered.status(f.first.site_id).saved_sign_in,undefined);
 assert.equal(aPeer.registered.status(f.second.site_id).saved_sign_in,undefined);
});

test("C31 a logout of a closed, kept site removes its saved sign-in and the kept mark",async t=>{
 const f=await setup(t);
 const workspace=f.build({capacity:1,siteCapacity:{limit:20,usage:0}});
 t.after(()=>workspace.close());
 assert.equal(await (await begin(f,workspace,f.first,fake())).handBack(),true);
 await workspace.registered.activate(f.second.site_id);
 assert.equal(workspace.registered.status(f.first.site_id).saved_sign_in,true);
 assert.equal(await workspace.registered.close(f.first.site_id,"closed_logout"),true);
 assert.equal(await f.store.exists(key(f.first)),false);
 assert.equal(workspace.registered.status(f.first.site_id).saved_sign_in,undefined);
});
