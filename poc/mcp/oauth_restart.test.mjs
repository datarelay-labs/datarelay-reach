// A normal service restart must not make a member reconnect the connector, as long as nothing that ends a grant has
// happened: the grant, its refresh token and the member's standing are checked again by the new process, and anything
// that would have ended the grant before the restart (revoke, logout, idle limit, absolute limit, a removed member, a
// changed invitation) still ends it. Only grants that need no browser login are kept; the rest start from sign-in again.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {openRemoteGateway} from "./remote_gateway.mjs";
import {createGrantStore} from "./oauth_grant_store.mjs";
import {memberConnectionProfile} from "./browser_workspace.mjs";
const resource="https://fixture.invalid/mcp",origin=new URL(resource).origin,redirect="https://client.invalid/callback";
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

async function world(){
 const directory=await mkdtemp(join(tmpdir(),"isoc-restart-"));
 const clock={now:Date.now()};
 const fingerprints={alice:"a".repeat(64),bob:"b".repeat(64),carol:"d".repeat(64)};
 const profile={key:memberConnectionProfile};
 const history={notes:[],approvals:[],allocations:0,disposed:0,revokedStates:[]};
 const live=[];
 const behaviour={approve:"yes",saved:[],bindHang:false,hangs:[]};
 const boot=async(options={})=>{
  const real=options.store===null?null:await createGrantStore({directory,clock:()=>clock.now});
  const store=real===null?null:{...real,save:async snapshot=>{behaviour.saved.push(snapshot);return real.save(snapshot);}};
  const gateway=await openRemoteGateway({resource,redirects:[redirect],browserConsent:true,maxSessions:3,enrollmentClock:()=>clock.now,nativeLoginWaitMs:15000,nativeLoginPollMs:20,
   consentIdentify:req=>/(?:^|; )m=(alice|bob|carol)/.exec(req.headers.cookie??"")?.[1]??null,
   consentSignInPath:"/native-login/member/",consentLoginLink:()=>null,
   approve:async(_request,context)=>{history.approvals.push(context?.member);behaviour.onApprove?.(context?.member);if(behaviour.approveDelay)await pause(behaviour.approveDelay);if(behaviour.approve==="deny")return false;if(behaviour.approve==="hang-alice"&&context?.member==="alice")return new Promise(()=>{});if(behaviour.approve==="hang")return new Promise(()=>{});return true;},
   approvedProfileKey:()=>profile.key,preparePublic:async()=>{throw Error("not used");},
   prepareNativeBinding:async()=>{history.allocations++;if(behaviour.bindDelay)await pause(behaviour.bindDelay);if(behaviour.bindHang)await new Promise(resolve=>behaviour.hangs.push(resolve));
    const status=async()=>({authenticated:true,current_user_read:true});
    return {proof:{status,compareVisibleIdentifier:status},dispose:async()=>{history.disposed++;},close:async()=>{}};},
   onDiagnostic:event=>{if(event?.kind==="native_approval")history.notes.push(event.reason);},sessionPersistence:{store:{removeMember:async()=>{}}},revokeSessionState:async member=>{history.revokedStates.push(member);},
   ...(store===null?{}:{grantStore:store,memberFingerprint:member=>fingerprints[member]??null}),...options.gateway});
  live.push(gateway);
  const base=new URL(gateway.url).origin;
  const form=body=>({method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams(body)});
  return {gateway,base,form};
 };
 const register=async server=>{
  const reg=await fetch(server.base+"/register",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
  return reg.json();
 };
 async function authorize(server,client,member,{lenient=false}={}){
  const verifier=randomBytes(32).toString("base64url");
  const args={client_id:client.client_id,redirect_uri:redirect,response_type:"code",code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource,state:"s"};
  const page=await fetch(server.base+"/authorize?"+new URLSearchParams(args),{redirect:"manual",headers:{Cookie:"m="+member}});
  assert.equal(page.status,200);
  const request=(await page.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  const post=await fetch(server.base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:"m="+member,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision:"approve"})});
  const cookie=post.headers.getSetCookie().find(value=>value.startsWith("__Host-isoc_oauth_return="))?.split(";")[0];
  await post.body.cancel();
  let location=null;
  for(let attempt=0;attempt<300&&!location;attempt++){
   const next=await fetch(server.base+"/authorize?continue=1",{redirect:"manual",headers:{Cookie:["m="+member,cookie].join("; ")}});
   if(next.status===302&&next.headers.get("location").startsWith(redirect))location=new URL(next.headers.get("location"));
   await next.body.cancel();
   if(!location)await pause(20);
  }
  assert.ok(location,"the authorization completes");
  server.lastError=location.searchParams.get("error")+":"+(location.searchParams.get("error_description")??"");
  if(lenient&&!location.searchParams.get("code"))return null;
  const response=await fetch(server.base+"/token",server.form({grant_type:"authorization_code",client_id:client.client_id,code:location.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource}));
  assert.equal(response.status,200);
  return response.json();
 }
 const refresh=async(server,client,token)=>fetch(server.base+"/token",server.form({grant_type:"refresh_token",client_id:client.client_id,refresh_token:token,resource}));
 const mcp=(server,token,body,sid)=>fetch(server.gateway.url,{method:"POST",headers:{Authorization:"Bearer "+token,Accept:"application/json, text/event-stream","Content-Type":"application/json",
  ...(sid?{"Mcp-Session-Id":sid,"MCP-Protocol-Version":"2025-06-18"}:{})},body:JSON.stringify(body)});
 const initialize=async(server,token)=>{
  const response=await mcp(server,token,{jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}});
  const status=response.status;const sid=response.headers.get("mcp-session-id");await response.body.cancel();
  if(status===200){const done=await mcp(server,token,{jsonrpc:"2.0",method:"notifications/initialized"},sid);await done.body.cancel();}
  return {status,sid};
 };
 const finish=async()=>{for(const gateway of live)await gateway.close().catch(()=>{});await rm(directory,{recursive:true,force:true});};
 return {clock,fingerprints,profile,history,behaviour,directory,boot,register,authorize,refresh,initialize,mcp,finish};
}
const status=async response=>{const value=response.status;await response.body.cancel();return value;};

test("a restart keeps the connector signed in: the stored refresh token is accepted and the member's session works again",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  assert.equal((await w.initialize(one,tokens.access_token)).status,200);
  await one.gateway.close();
  const approvalsBefore=w.history.approvals.length;
  const two=await w.boot();
  assert.equal(await status(await w.mcp(two,tokens.access_token,{jsonrpc:"2.0",id:2,method:"tools/list"})),401,"access tokens are not kept, the client must refresh");
  const response=await w.refresh(two,client,tokens.refresh_token);
  assert.equal(response.status,200);
  const next=await response.json();
  assert.equal((await w.initialize(two,next.access_token)).status,200,"a new MCP session on the same grant");
  assert.equal(w.history.approvals.length,approvalsBefore+1,"the member was checked again, once, without a sign-in");
  assert.equal(w.history.approvals.at(-1),"alice");
  assert.equal(w.history.allocations,2,"no browser login was started for the restored grant: one binding per boot, both member-only");
 }finally{await w.finish();}
});

test("everything that ended a grant before the restart still ends it",{timeout:60000},async()=>{
 for(const how of ["client revoke","revoke member","idle limit","member removed","invitation changed","logout of the connector"]){
  const w=await world();
  try{
   const one=await w.boot();
   const client=await w.register(one);
   const tokens=await w.authorize(one,client,"alice");
   if(how==="client revoke"){await status(await fetch(one.base+"/revoke",one.form({client_id:client.client_id,token:tokens.refresh_token})));}
   if(how==="revoke member")await one.gateway.revokeMember("alice");
   if(how==="logout of the connector"){await status(await fetch(one.base+"/revoke",one.form({client_id:client.client_id,token:tokens.access_token})));}
   await one.gateway.close();
   if(how==="idle limit")w.clock.now+=25*3600*1000;
   if(how==="member removed")w.fingerprints.alice=undefined;
   if(how==="invitation changed")w.fingerprints.alice="c".repeat(64);
   const two=await w.boot();
   assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400,how);
   assert.equal((await w.initialize(two,tokens.access_token)).status,401,how);
   if(how==="invitation changed"||how==="member removed")assert.ok(w.history.revokedStates.includes("alice"),how+": the stored sign-ins of that member are removed too");
  }finally{await w.finish();}
 }
});

test("a grant that needed a browser sign-in is not kept, and a restart never starts one by itself",{timeout:30000},async()=>{
 const w=await world();
 try{
  w.profile.key="target-one";
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  const allocationsBefore=w.history.allocations;
  const two=await w.boot();
  assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400);
  assert.equal(w.history.allocations,allocationsBefore,"no sign-in was started");
 }finally{await w.finish();}
});

test("if the member now needs a sign-in, the stored grant is dropped without starting one",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  w.profile.key="target-one";
  const allocationsBefore=w.history.allocations;
  const two=await w.boot();
  assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400);
  assert.equal(w.history.allocations,allocationsBefore);
 }finally{await w.finish();}
});

test("without a store the behaviour is the one before: a restart ends every grant",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot({store:null});
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  const two=await w.boot({store:null});
  assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400);
 }finally{await w.finish();}
});

test("a restored grant can be refreshed repeatedly and survives a second restart",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  let tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  for(let restart=0;restart<2;restart++){
   const next=await w.boot();
   const response=await w.refresh(next,client,tokens.refresh_token);
   assert.equal(response.status,200,"restart "+restart);
   tokens=await response.json();
   assert.equal((await w.initialize(next,tokens.access_token)).status,200);
   await next.gateway.close();
  }
 }finally{await w.finish();}
});

test("a restore that hangs on one grant does not stop the service from starting and costs no member sign-ins",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  w.behaviour.approve="hang";
  const started=Date.now();
  const two=await w.boot({gateway:{approvalTimeoutMs:300,nativeLoginWaitMs:200}});
  assert.ok(Date.now()-started<10000,"the service started");
  assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400);
  assert.deepEqual(w.history.revokedStates,[],"the member's stored sign-ins are not touched by a failed restore");
 }finally{await w.finish();}
});

test("a grant that cannot be brought back for a passing reason ends without removing the member's sign-ins",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  w.behaviour.approve="deny";
  const two=await w.boot();
  assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400);
  assert.deepEqual(w.history.revokedStates,[]);
 }finally{await w.finish();}
});

test("a start that fails after the grants were restored neither removes sign-ins nor loses the stored grants",{timeout:30000},async()=>{
 const w=await world();
 const {createServer}=await import("node:net");
 const blocker=createServer();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  await new Promise(resolve=>blocker.listen(0,"127.0.0.1",resolve));
  await assert.rejects(w.boot({gateway:{port:blocker.address().port}}));
  assert.deepEqual(w.history.revokedStates,[],"no sign-in was removed by the failed start");
  const again=await w.boot();
  assert.equal(await status(await w.refresh(again,client,tokens.refresh_token)),200,"the grant is still there for the next start");
 }finally{await new Promise(resolve=>blocker.close(resolve));await w.finish();}
});

test("a stored grant waiting its turn is not dropped from the file because another one failed first",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const alice=await w.authorize(one,client,"alice");
  const bob=await w.authorize(one,client,"bob");
  await one.gateway.close();
  w.fingerprints.alice="c".repeat(64);
  const two=await w.boot();
  const store=await createGrantStore({directory:w.directory,clock:()=>w.clock.now});
  const {snapshot}=await store.load();
  assert.equal(snapshot.grants.length,1,"only the grant that was brought back is stored");
  assert.equal(await status(await w.refresh(two,client,alice.refresh_token)),400);
  assert.equal((await w.refresh(two,client,bob.refresh_token)).status,200);
 }finally{await w.finish();}
});

test("two stored grants of one member are both restored",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  await w.authorize(one,client,"alice");
  await one.gateway.close();
  const store=await createGrantStore({directory:w.directory,clock:()=>w.clock.now});
  const {snapshot}=await store.load();
  const twin={...snapshot.grants[0],id:"00000000-0000-4000-8000-0000000000aa"};
  const fake={digest:"d".repeat(64),owner:twin.id,client:twin.client,expires:snapshot.refresh[0].expires};
  await store.save({...snapshot,grants:[...snapshot.grants,twin],refresh:[...snapshot.refresh,fake]});
  const before=w.history.approvals.length;
  await w.boot();
  assert.equal(w.history.approvals.length-before,2,"both connections are rehydrated");
  const after=(await store.load()).snapshot;
  assert.equal(after.grants.length,2);
 }finally{await w.finish();}
});

test("a member removed or changed while the service was starting is caught right after the restore",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const tokens=await w.authorize(one,client,"alice");
  await one.gateway.close();
  let calls=0;
  const two=await w.boot({gateway:{memberFingerprint:member=>{calls++;return calls===1?w.fingerprints[member]:"e".repeat(64);}}});
  assert.equal(await status(await w.refresh(two,client,tokens.refresh_token)),400);
  assert.ok(w.history.revokedStates.includes("alice"));
 }finally{await w.finish();}
});

test("a grant that expires while another one is being restored is not brought back and holds nothing",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const alice=await w.authorize(one,client,"alice");
  const bob=await w.authorize(one,client,"bob");
  await one.gateway.close();
  // Alice's restore takes the whole approval timeout; by then Bob's stored grant has lapsed.
  w.behaviour.approve="hang-alice";
  w.behaviour.onApprove=member=>{if(member==="alice")w.clock.now+=25*3600*1000;};
  const two=await w.boot({gateway:{approvalTimeoutMs:300,nativeLoginWaitMs:200}});
  assert.equal(w.history.allocations-w.history.disposed,0,"no native entry or lease is left behind");
  assert.equal(await status(await w.refresh(two,client,bob.refresh_token)),400);
  assert.equal(await status(await w.refresh(two,client,alice.refresh_token)),400);
 }finally{await w.finish();}
});

test("the restore as a whole is bounded: grants after the budget are ended, not tried",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  await w.authorize(one,client,"alice");
  await w.authorize(one,client,"bob");
  await w.authorize(one,client,"carol");
  await one.gateway.close();
  w.behaviour.approve="hang";
  const before=w.history.approvals.length;
  await w.boot({gateway:{approvalTimeoutMs:300,nativeLoginWaitMs:200}});
  assert.ok(w.history.approvals.length-before<=2,"the third grant was not tried");
 }finally{await w.finish();}
});

test("a grant kept across a restore keeps the note it was stored with while a later grant fails",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  await w.authorize(one,client,"alice");
  await w.authorize(one,client,"bob");
  await one.gateway.close();
  // Alice comes back first; the invitation rotates before Bob's turn, which fails and saves the file.
  w.behaviour.onApprove=member=>{if(member==="alice")w.fingerprints.alice="f".repeat(64);};
  w.fingerprints.bob="9".repeat(64);
  w.behaviour.saved.length=0;
  await w.boot();
  const notes=w.behaviour.saved.flatMap(snapshot=>snapshot.grants.map(grant=>JSON.parse(grant.extra).f));
  assert.ok(notes.length>0);
  assert.ok(!notes.includes("f".repeat(64)),"the rotated fingerprint was never written into a stored note");
 }finally{await w.finish();}
});

test("a grant that lapses while its own restore is running ends and releases what it took",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const alice=await w.authorize(one,client,"alice");
  await one.gateway.close();
  w.behaviour.onApprove=()=>{w.clock.now+=25*3600*1000;};
  w.behaviour.approveDelay=1500;
  const two=await w.boot({gateway:{approvalTimeoutMs:5000,nativeLoginWaitMs:200}});
  assert.equal(w.history.allocations-w.history.disposed,0,"no native entry or lease is left behind");
  assert.equal(await status(await w.refresh(two,client,alice.refresh_token)),400);
 }finally{await w.finish();}
});

test("a native binding that never settles does not keep its slot after the approval has ended",{timeout:30000},async()=>{
 const w=await world();
 try{
  const server=await w.boot({gateway:{approvalTimeoutMs:400,nativeLoginWaitMs:200,cleanupTimeoutMs:300}});
  const client=await w.register(server);
  w.behaviour.bindHang=true;
  // The world allows three native entries; three attempts that never settle must not use them up.
  for(const member of ["alice","bob","carol"])assert.equal(await w.authorize(server,client,member,{lenient:true}),null);
  w.behaviour.bindHang=false;
  const tokens=await w.authorize(server,client,"alice").catch(error=>{throw Error(error.message+" notes="+w.history.notes.join(",")+" last="+server.lastError);});
  assert.equal((await w.initialize(server,tokens.access_token)).status,200,"the member can connect once the stuck attempts are over");
  const bob=await w.authorize(server,client,"bob");
  assert.equal((await w.initialize(server,bob.access_token)).status,200,"so can the others, the slots are free");
 }finally{await w.finish();}
});

test("a binding that settles after its approval ended is released, and nothing it took is kept",{timeout:30000},async()=>{
 const w=await world();
 try{
  const server=await w.boot({gateway:{approvalTimeoutMs:400,nativeLoginWaitMs:200,cleanupTimeoutMs:300}});
  const client=await w.register(server);
  w.behaviour.bindHang=true;
  assert.equal(await w.authorize(server,client,"alice",{lenient:true}),null);
  w.behaviour.bindHang=false;
  for(const release of w.behaviour.hangs.splice(0))release();
  await pause(300);
  assert.equal(w.history.allocations-w.history.disposed,0,"the late binding was disposed");
  const tokens=await w.authorize(server,client,"alice");
  assert.equal((await w.initialize(server,tokens.access_token)).status,200);
 }finally{await w.finish();}
});

test("a member whose attempt never settled can authorize again, and other members are not affected",{timeout:30000},async()=>{
 const w=await world();
 try{
  const server=await w.boot({gateway:{approvalTimeoutMs:400,nativeLoginWaitMs:200,cleanupTimeoutMs:300}});
  const client=await w.register(server);
  w.behaviour.bindHang=true;
  assert.equal(await w.authorize(server,client,"alice",{lenient:true}),null);
  w.behaviour.bindHang=false;
  const bob=await w.authorize(server,client,"bob");
  assert.equal((await w.initialize(server,bob.access_token)).status,200,"another member is not affected");
  const alice=await w.authorize(server,client,"alice");
  assert.equal((await w.initialize(server,alice.access_token)).status,200,"the member can try again");
 }finally{await w.finish();}
});

test("replay window: a stale refresh token used right after a restart does not end the grant its successor lives in",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const first=await w.authorize(one,client,"alice");
  const rotated=await(await w.refresh(one,client,first.refresh_token)).json();
  // Without a restart the same stale token inside the window is the client asking again and gets the same answer.
  assert.equal((await w.refresh(one,client,first.refresh_token)).status,200);
  await one.gateway.close();
  w.history.revokedStates.length=0;
  const two=await w.boot();
  // After the restart the answer cannot be given again (the new tokens are not stored), but the grant is not a replay victim.
  assert.equal(await status(await w.refresh(two,client,first.refresh_token)),400);
  assert.deepEqual(w.history.revokedStates,[],"no stored sign-in was removed");
  assert.equal((await w.refresh(two,client,rotated.refresh_token)).status,200,"the client that has the successor carries on");
 }finally{await w.finish();}
});

test("replay contract is unchanged after a restart: the same stale token after the window ends the grant",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const first=await w.authorize(one,client,"alice");
  const rotated=await(await w.refresh(one,client,first.refresh_token)).json();
  await one.gateway.close();
  w.history.revokedStates.length=0;
  const two=await w.boot();
  w.clock.now+=61*1000;
  assert.equal(await status(await w.refresh(two,client,first.refresh_token)),400);
  assert.ok(w.history.revokedStates.includes("alice"),"a replay outside the window is still a security event");
  assert.equal(await status(await w.refresh(two,client,rotated.refresh_token)),400,"and ends the grant");
 }finally{await w.finish();}
});

test("replay window: only the newest spent token gets the benefit, a token two refreshes back still ends the grant",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const first=await w.authorize(one,client,"alice");
  const second=await(await w.refresh(one,client,first.refresh_token)).json();
  const third=await(await w.refresh(one,client,second.refresh_token)).json();
  await one.gateway.close();
  w.history.revokedStates.length=0;
  const two=await w.boot();
  assert.equal(await status(await w.refresh(two,client,first.refresh_token)),400);
  assert.ok(w.history.revokedStates.includes("alice"),"an older token is a replay");
  assert.equal(await status(await w.refresh(two,client,third.refresh_token)),400);
 }finally{await w.finish();}
});

test("repeated restarts leave no slot or lease behind, and a restart after the idle limit brings nothing back",{timeout:30000},async()=>{
 const w=await world();
 try{
  const one=await w.boot();
  const client=await w.register(one);
  const alice=await w.authorize(one,client,"alice");
  const bob=await w.authorize(one,client,"bob");
  await one.gateway.close();
  const open=()=>w.history.allocations-w.history.disposed;
  assert.equal(open(),0,"closing releases everything");
  for(let round=0;round<3;round++){
   const server=await w.boot();
   assert.equal(open(),2,"both members hold exactly one lease each");
   if(round===0)assert.equal((await w.refresh(server,client,alice.refresh_token)).status,200);
   await server.gateway.close();
   assert.equal(open(),0,"no lease is left after the restart "+round);
  }
  // Past the idle limit nothing is brought back and nothing is allocated.
  w.clock.now+=25*3600*1000;
  const allocations=w.history.allocations;
  const late=await w.boot();
  assert.equal(w.history.allocations,allocations,"an expired grant allocates nothing");
  assert.equal(await status(await w.refresh(late,client,bob.refresh_token)),400);
 }finally{await w.finish();}
});
