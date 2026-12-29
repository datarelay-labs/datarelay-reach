// OAuth grants that survive a normal service restart (S2). Persistence is opt-in (a store is passed in) and must not
// change any policy: idle and absolute lifetime, rotation, replay revoke, client revoke and shutdown semantics stay the
// same. Only digests of refresh tokens are written, encrypted; never a token, an access token or a retry result.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtemp,readFile,readdir,rm,stat,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
import {createGrantStore} from "./oauth_grant_store.mjs";
const resource="https://fixture.invalid/mcp",callback="https://client.invalid/callback",url=new URL(resource);

async function world(options={}){
 const directory=await mkdtemp(join(tmpdir(),"isoc-oauth-"));
 const state={offset:0,events:[],directory};
 const clock=()=>Date.now()+state.offset;
 const boot=async(extra={})=>{
  const store=extra.store??await createGrantStore({directory,clock});
  let owner;
  const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async request=>{owner=request.connection_id;return true;},maxGrants:2,clock,
   clientMetadata:false,validationTimeoutMs:2000,store,onDiagnostic:event=>state.events.push(event),...options,...extra.options});
  const restored=await e.restore();
  return {e,store,restored,owner:()=>owner};
 };
 const register=run=>run.e.provider.clientsStore.registerClient({client_id:"dcr-"+randomBytes(4).toString("hex"),client_id_issued_at:1,redirect_uris:[callback],token_endpoint_auth_method:"none"});
 const login=async(run,client)=>{
  let location;
  await run.e.provider.authorize(client,{redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:url},{redirect:(_status,to)=>location=to});
  return run.e.provider.exchangeAuthorizationCode(client,new URL(location).searchParams.get("code"),"fixture",callback,url);
 };
 const rotate=(run,client,token)=>run.e.provider.exchangeRefreshToken(client,token,undefined,url);
 const advance=seconds=>{state.offset+=seconds*1000;};
 const finish=async(...runs)=>{for(const run of runs)await run.e.close();await rm(directory,{recursive:true,force:true});};
 return {state,boot,register,login,rotate,advance,finish};
}
const outcomes=w=>w.state.events.filter(event=>event.kind==="oauth_state").map(event=>event.outcome);

test("a grant and its newest refresh token survive a restart and keep working",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  const second=await w.rotate(a,client,first.refresh_token);
  const id=a.owner();
  await a.e.close();
  b=await w.boot();
  assert.equal(b.restored.grants,1);
  assert.equal(b.e.hasGrant(id),true);
  assert.equal(b.e.provider.clientsStore.getClient(client.client_id)?.client_id,client.client_id);
  assert.equal(await b.e.authorizeToken(second.access_token),null,"access tokens are never persisted");
  const third=await w.rotate(b,client,second.refresh_token);
  assert.equal(await b.e.authorizeToken(third.access_token),id);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a spent refresh token is still a replay after a restart and ends the grant",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  const second=await w.rotate(a,client,first.refresh_token);
  await a.e.close();
  b=await w.boot();
  w.advance(120);
  await assert.rejects(w.rotate(b,client,first.refresh_token));
  await assert.rejects(w.rotate(b,client,second.refresh_token),"the replay ended the whole grant");
  assert.equal(b.e.hasGrant(a.owner()),false);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("the stored file is encrypted, private and holds only digests",{timeout:15000},async()=>{
 const w=await world();let a;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  const second=await w.rotate(a,client,first.refresh_token);
  const names=await readdir(w.state.directory);
  const file=names.find(name=>name.endsWith(".enc"));
  assert.ok(file,"an encrypted state file exists: "+names);
  const mode=(await stat(join(w.state.directory,file))).mode&0o777;
  assert.equal(mode,0o600);
  assert.equal((await stat(w.state.directory)).mode&0o777,0o700);
  const raw=(await readFile(join(w.state.directory,file))).toString("latin1");
  for(const text of [first.refresh_token,second.refresh_token,first.access_token,second.access_token,a.owner(),client.client_id,"refresh_token","redirect"])
   assert.equal(raw.includes(text),false,"ciphertext does not contain "+text.slice(0,8));
  const {snapshot}=await a.store.load();
  const text=JSON.stringify(snapshot);
  for(const secret of [first.refresh_token,second.refresh_token,first.access_token,second.access_token])assert.equal(text.includes(secret),false);
  assert.deepEqual(Object.keys(snapshot).sort(),["clients","grants","refresh","savedAt","spent"]);
  for(const entry of snapshot.spent)assert.deepEqual(Object.keys(entry).sort(),["at","client","digest","owner"],"no retry result is stored");
  for(const entry of snapshot.refresh)assert.match(entry.digest,/^[a-f0-9]{64}$/u);
 }finally{await w.finish(a);}
});

test("a tampered, truncated or foreign-key file is refused, deleted and starts empty",{timeout:15000},async()=>{
 for(const damage of ["flip","truncate","key"]){
  const w=await world();let a,b;
  try{
   a=await w.boot();
   const client=w.register(a);
   await w.login(a,client);
   await a.e.close();
   const file=join(w.state.directory,(await readdir(w.state.directory)).find(name=>name.endsWith(".enc")));
   const bytes=await readFile(file);
   if(damage==="flip"){bytes[bytes.length-20]^=1;await writeFile(file,bytes);}
   if(damage==="truncate")await writeFile(file,bytes.subarray(0,20));
   if(damage==="key")await writeFile(join(w.state.directory,"oauth-grants.key"),randomBytes(32));
   b=await w.boot();
   assert.equal(b.restored.grants,0,damage);
   assert.equal(b.e.hasGrant(a.owner()),false,damage);
   assert.ok(outcomes(w).includes("REJECTED"),damage);
   await assert.rejects(stat(file),"the unusable file is removed");
  }finally{await w.finish(...[a,b].filter(Boolean));}
 }
});

test("idle lifetime and absolute lifetime still apply across a restart",{timeout:15000},async()=>{
 const idle=await world();let a,b;
 try{
  a=await idle.boot();
  const client=idle.register(a);
  const first=await idle.login(a,client);
  await a.e.close();
  idle.advance(25*3600);
  b=await idle.boot();
  assert.equal(b.restored.grants,0,"an idle grant is not brought back");
  await assert.rejects(idle.rotate(b,client,first.refresh_token));
 }finally{await idle.finish(...[a,b].filter(Boolean));}
 const hard=await world({grantTtlSeconds:3600,maxGrantLifetimeSeconds:7200});let c,d,e;
 try{
  c=await hard.boot();
  const client=hard.register(c);
  let token=(await hard.login(c,client)).refresh_token;
  for(let step=0;step<3;step++){hard.advance(2000);token=(await hard.rotate(c,client,token)).refresh_token;}
  await c.e.close();
  d=await hard.boot();
  assert.equal(d.restored.grants,1);
  hard.advance(1300);
  await assert.rejects(hard.rotate(d,client,token),"the absolute limit of the original grant is kept, not extended by the restart");
 }finally{await hard.finish(...[c,d,e].filter(Boolean));}
});

test("every revoke deletes the stored copy, but shutting down does not",{timeout:20000},async()=>{
 for(const how of ["client","connection","replay","shutdown"]){
  const w=await world();let a,b;
  try{
   a=await w.boot();
   const client=w.register(a);
   const first=await w.login(a,client);
   const second=await w.rotate(a,client,first.refresh_token);
   const id=a.owner();
   if(how==="client")await a.e.provider.revokeToken(client,{token:second.refresh_token});
   if(how==="connection")await a.e.revokeConnection(id);
   if(how==="replay"){w.advance(120);await assert.rejects(w.rotate(a,client,first.refresh_token));}
   await a.e.close();
   b=await w.boot();
   assert.equal(b.restored.grants,how==="shutdown"?1:0,how);
   assert.equal(b.e.hasGrant(id),how==="shutdown",how);
   if(how!=="shutdown")await assert.rejects(w.rotate(b,client,second.refresh_token),how);
  }finally{await w.finish(...[a,b].filter(Boolean));}
 }
});

test("a rotation is stored before the new tokens are returned",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  const second=await w.rotate(a,client,first.refresh_token);
  // Read the file as a second process would, while the first one is still running and without closing it.
  b=await w.boot({store:await createGrantStore({directory:w.state.directory,clock:()=>Date.now()+w.state.offset})});
  assert.equal(b.restored.grants,1);
  const third=await w.rotate(b,client,second.refresh_token);
  assert.ok(third.refresh_token);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a failed write never blocks a refresh and never leaves an older state to be resurrected",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  await a.e.close();
  let failing=true;
  const inner=await createGrantStore({directory:w.state.directory,clock:()=>Date.now()+w.state.offset});
  const flaky={...inner,save:async snapshot=>{if(failing)throw new Error("disk full");return inner.save(snapshot);}};
  b=await w.boot({store:flaky});
  assert.equal(b.restored.grants,1);
  const second=await w.rotate(b,client,first.refresh_token);
  assert.ok(second.refresh_token,"the refresh still succeeds");
  assert.ok(outcomes(w).includes("SAVE_FAILED"));
  await b.e.close();
  failing=false;
  const c=await w.boot();
  assert.equal(c.restored.grants,0,"the stale pre-rotation state was removed, so the rotated-away token cannot be used again");
  await c.e.close();
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("only grants the owner of the provider chooses to keep are written",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  const keep=new Set();
  a=await w.boot({options:{persistGrant:id=>keep.has(id)}});
  const client=w.register(a);
  await w.login(a,client);
  const id=a.owner();
  await a.e.close();
  b=await w.boot();
  assert.equal(b.restored.grants,0,"a grant that is not persistable leaves nothing behind");
  assert.equal(b.e.hasGrant(id),false);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a client that owns no stored grant is not stored, and restored grants respect the capacity",{timeout:15000},async()=>{
 const w=await world({maxGrants:2});let a,b;
 try{
  a=await w.boot();
  const owning=w.register(a),idle=w.register(a);
  await w.login(a,owning);
  await a.e.close();
  b=await w.boot({options:{maxGrants:1}});
  assert.ok(b.e.provider.clientsStore.getClient(owning.client_id));
  assert.equal(b.e.provider.clientsStore.getClient(idle.client_id),undefined);
  assert.equal(b.restored.grants,1);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a registered client without an issue time is stored and restored like any other",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=a.e.provider.clientsStore.registerClient({client_id:"dcr-no-time",redirect_uris:[callback],token_endpoint_auth_method:"none"});
  const first=await w.login(a,client);
  await a.e.close();
  b=await w.boot();
  assert.equal(b.restored.grants,1);
  assert.ok((await w.rotate(b,client,first.refresh_token)).refresh_token);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a store made while another refresh is still being proven does not lose that grant",{timeout:15000},async()=>{
 let proving=false,release;
 const w=await world({validateGrant:async()=>{if(!proving)return true;return new Promise(resolve=>{release=resolve;});}});let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  const id=a.owner();
  proving=true;
  const pending=w.rotate(a,client,first.refresh_token);
  for(let attempt=0;attempt<100&&!release;attempt++)await new Promise(resolve=>setTimeout(resolve,5));
  assert.ok(release,"the refresh is waiting for its proof");
  // Another change forces a new copy of the state while the first refresh has consumed its token but has no successor yet.
  proving=false;
  const other=w.register(a);
  await w.login(a,other);
  const {snapshot}=await a.store.load();
  assert.ok(snapshot.grants.some(grant=>grant.id===id),"the grant is still stored");
  assert.ok(snapshot.refresh.some(entry=>entry.owner===id),"with a token a restart can still use");
  assert.equal(snapshot.spent.filter(entry=>entry.owner===id).length,0,"and that token is not also recorded as spent");
  release(true);
  const second=await pending;
  const after=(await a.store.load()).snapshot;
  assert.equal(after.refresh.filter(entry=>entry.owner===id).length,1,"once the refresh completed only the successor is live");
  assert.equal(after.spent.filter(entry=>entry.owner===id).length,1);
  await a.e.close();
  b=await w.boot();
  assert.ok((await w.rotate(b,client,second.refresh_token)).refresh_token);
 }finally{release?.(true);await w.finish(...[a,b].filter(Boolean));}
});

test("a revoke that arrives while the first tokens are being stored ends the grant and the client gets no tokens",{timeout:15000},async()=>{
 const w=await world();let a,release,entered;
 try{
  const inner=await createGrantStore({directory:w.state.directory,clock:()=>Date.now()+w.state.offset});
  const gate=new Promise(resolve=>{entered=resolve;});
  let first=true;
  const slow={...inner,save:async snapshot=>{if(first){first=false;entered();await new Promise(resolve=>{release=resolve;});}return inner.save(snapshot);}};
  a=await w.boot({store:slow});
  const client=w.register(a);
  const login=w.login(a,client);
  const outcome=login.then(()=>"tokens",()=>"refused");
  await gate;
  const id=a.owner();
  const revoking=a.e.revokeConnection(id);
  await new Promise(resolve=>setTimeout(resolve,20));
  release();
  await revoking;
  assert.equal(await outcome,"refused");
  assert.equal(a.e.hasGrant(id),false);
 }finally{release?.();await w.finish(...[a].filter(Boolean));}
});

test("a client registered under a path with a tilde does not stop any grant from being stored",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const plain=w.register(a);
  const first=await w.login(a,plain);
  const tilde=a.e.provider.clientsStore.registerClient({client_id:"https://client.invalid/~user/oauth client.json".replace(" ","-"),redirect_uris:[callback],token_endpoint_auth_method:"none"});
  await w.login(a,tilde);
  await a.e.close();
  b=await w.boot({options:{clientMetadata:false}});
  assert.equal(b.restored.grants,2,"both grants are stored");
  assert.ok((await w.rotate(b,plain,first.refresh_token)).refresh_token);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("only the newest spent tokens of a grant are stored, so the file stays small and the latest replay is still caught",{timeout:30000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  let current=await w.login(a,client);const issued=[current.refresh_token];
  for(let i=0;i<150;i++){current=await w.rotate(a,client,current.refresh_token);issued.push(current.refresh_token);}
  const {snapshot}=await a.store.load();
  assert.ok(snapshot.spent.length<=64,"at most 64 spent tokens per grant are stored: "+snapshot.spent.length);
  await a.e.close();
  b=await w.boot();
  w.advance(120);
  await assert.rejects(w.rotate(b,client,issued[issued.length-2]));
  assert.equal(b.e.hasGrant(a.owner()),false,"a recent stale token still ends the grant after a restart");
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a store that never answers delays neither the revoke nor a refresh for long, and does not hang shutdown",{timeout:15000},async()=>{
 const w=await world({saveTimeoutMs:150});let a;
 try{
  const inner=await createGrantStore({directory:w.state.directory,clock:()=>Date.now()+w.state.offset});
  let hang=false;
  const stuck={...inner,save:async snapshot=>{if(hang)return new Promise(()=>{});return inner.save(snapshot);},clear:async()=>{if(hang)return new Promise(()=>{});return inner.clear();}};
  a=await w.boot({store:stuck});
  const client=w.register(a);
  const first=await w.login(a,client);
  hang=true;
  const started=Date.now();
  const second=await w.rotate(a,client,first.refresh_token);
  assert.ok(second.refresh_token);
  assert.ok(Date.now()-started<2000,"the refresh waited for the timeout, not for ever");
  assert.ok(outcomes(w).includes("SAVE_FAILED"));
  await a.e.revokeConnection(a.owner());
  await a.e.close();
 }finally{await w.finish(...[a].filter(Boolean));}
});

test("restoring twice, or into a tighter policy, never keeps more than the policy allows",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  a=await w.boot();
  const client=w.register(a);
  const first=await w.login(a,client);
  const second=await w.rotate(a,client,first.refresh_token);
  await a.e.close();
  b=await w.boot({options:{grantTtlSeconds:120,maxGrantLifetimeSeconds:600}});
  assert.equal(b.restored.grants,1);
  assert.deepEqual(await b.e.restore(),{grants:1,list:[]},"a second restore changes nothing");
  w.advance(121);
  await assert.rejects(w.rotate(b,client,second.refresh_token),"the stored idle deadline is cut to the current, shorter limit");
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("the store survives a half-written key, removes stale temporary files and keeps the directory private",{timeout:15000},async()=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-oauth-store-"));
 try{
  await writeFile(join(directory,"oauth-grants.key"),Buffer.alloc(0));
  await writeFile(join(directory,"oauth-grants.enc.deadbeef.tmp"),"stale");
  const store=await createGrantStore({directory});
  assert.deepEqual(await readdir(directory).then(names=>names.filter(name=>name.endsWith(".tmp"))),[]);
  await store.save({clients:[],grants:[],refresh:[],spent:[]});
  assert.equal((await store.load()).reason,"LOADED");
  assert.equal((await stat(join(directory,"oauth-grants.key"))).size,32);
  assert.equal((await stat(directory)).mode&0o777,0o700);
 }finally{await rm(directory,{recursive:true,force:true});}
});

test("a write that is slow, and so given up on by its caller, can never land after a newer write",{timeout:15000},async()=>{
 // The slow write is held until the test lets it go. The time a caller waits is long enough for a write that is not held, on
 // a disk others use as well.
 const w=await world({saveTimeoutMs:1500});let a,b,release;
 try{
  const inner=await createGrantStore({directory:w.state.directory,clock:()=>Date.now()+w.state.offset});
  const held=new Promise(resolve=>{release=resolve;}),writes=[];
  const slow={...inner,save:snapshot=>{const nth=writes.length+1,write=(async()=>{if(nth===2)await held;return inner.save(snapshot);})();writes.push(write);return write;}};
  a=await w.boot({store:slow});
  const client=w.register(a);
  const first=await w.login(a,client);
  const second=await w.rotate(a,client,first.refresh_token);
  assert.ok(second.refresh_token,"the caller was answered after its timeout, before the slow write ended");
  const revoked=a.e.revokeConnection(a.owner());
  release();
  await revoked;
  // Every write that was begun has ended, the newer one among them.
  for(let seen=0;seen<writes.length||seen<3;){seen=writes.length;await Promise.allSettled(writes);await new Promise(resolve=>setTimeout(resolve,10));}
  b=await w.boot();
  assert.equal(b.restored.grants,0,"the revoked grant was not brought back by the late write");
 }finally{release?.();await w.finish(...[a,b].filter(Boolean));}
});

test("a grant whose first tokens could not be handed out because it was invalidated meanwhile is ended, not left holding a slot",{timeout:15000},async()=>{
 const revoked=[];
 const w=await world({onRevoke:async(id,reason)=>{revoked.push(reason);}});let a,release,entered;
 try{
  const inner=await createGrantStore({directory:w.state.directory,clock:()=>Date.now()+w.state.offset});
  const gate=new Promise(resolve=>{entered=resolve;});
  let first=true;
  const slow={...inner,save:async snapshot=>{if(first){first=false;entered();await new Promise(resolve=>{release=resolve;});}return inner.save(snapshot);}};
  a=await w.boot({store:slow});
  const client=w.register(a);
  const outcome=w.login(a,client).then(()=>"tokens",()=>"refused");
  await gate;
  const id=a.owner();
  a.e.invalidateConnection(id);
  release();
  assert.equal(await outcome,"refused");
  assert.equal(a.e.hasGrant(id),false);
  assert.deepEqual(revoked,["refresh_failed"],"the native side is told the grant ended");
 }finally{release?.();await w.finish(...[a].filter(Boolean));}
});

test("a grant carries a small note chosen by the provider's owner through a restart, and restore hands it back",{timeout:15000},async()=>{
 const w=await world();let a,b;
 try{
  const note=id=>JSON.stringify({member:"member-1",fingerprint:"f".repeat(64),id:id.slice(0,8)});
  a=await w.boot({options:{grantExtra:note}});
  const client=w.register(a);
  await w.login(a,client);
  const id=a.owner();
  await a.e.close();
  b=await w.boot({options:{grantExtra:note}});
  assert.deepEqual(b.restored.list,[{id,extra:note(id)}]);
  assert.equal(b.restored.grants,1);
 }finally{await w.finish(...[a,b].filter(Boolean));}
});

test("a note that is too long or throws is not stored, and the grant is then not kept",{timeout:15000},async()=>{
 for(const grantExtra of [()=>"x".repeat(2000),()=>{throw new Error("fixture");}]){
  const w=await world();let a,b;
  try{
   a=await w.boot({options:{grantExtra}});
   const client=w.register(a);
   await w.login(a,client);
   await a.e.close();
   b=await w.boot({options:{grantExtra}});
   assert.equal(b.restored.grants,0);
  }finally{await w.finish(...[a,b].filter(Boolean));}
 }
});
