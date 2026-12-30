// Three lifetimes, kept apart: the MCP transport (one HTTP session), the OAuth grant (tokens) and the member's
// DP native session (the trusted browser signed in to the DP). Token refresh, parallel calls, a reconnect or a
// lost grant must not end the DP session; only a real DP-session end, explicit logout, idle limit, removal of the
// member, shutdown or a replayed refresh token (a security event) does.
import "./session_persistence_wiring.test.mjs";
import {memberConnectionProfile} from "./browser_workspace.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash,randomUUID} from "node:crypto";
import {createMemberChannel,hashInvitation} from "./member_channel.mjs";
import {openRemoteGateway} from "./remote_gateway.mjs";
const resource="https://fixture.invalid/mcp",origin=new URL(resource).origin,redirect="https://client.invalid/callback";
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function until(check,what,ms=5000){
 for(let waited=0;waited<ms;waited+=10){if(await check())return;await pause(10);}
 assert.fail("timed out: "+what);
}

async function harness(options={}){
 let now=Date.now();
 const state={authenticated:true,approvals:0,allocations:0,disposed:0,onClosed:null,members:[]};
 const gateway=await openRemoteGateway({resource,redirects:[redirect],browserConsent:true,maxSessions:3,enrollmentClock:()=>now,nativeLoginWaitMs:15000,nativeLoginPollMs:20,
  consentIdentify:req=>/(?:^|; )m=(alice|bob)/.exec(req.headers.cookie??"")?.[1]??null,
  consentSignInPath:"/native-login/member/",consentLoginLink:()=>null,
  approve:async(_request,context)=>{state.approvals++;state.members.push(context?.member);return true;},
  prepareNativeBinding:async(_request,onClosed)=>{state.allocations++;state.onClosed=onClosed;
   const status=async()=>({authenticated:state.authenticated,current_user_read:state.authenticated});
   return {proof:{status,compareVisibleIdentifier:status},dispose:async()=>{state.disposed++;},close:async()=>{}};},
  ...options});
 const base=new URL(gateway.url).origin;
 const register=async()=>{
  const response=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},
   body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
  assert.equal(response.status,201);
  return response.json();
 };
 const client=await register();
 const form=body=>({method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams(body)});
 // One complete connection of a member: consent, the same-tab flight, then the token exchange.
 async function authorize(member,{memberCookie="m="+member,expectedStatus=200,oauthClient=client}={}){
  const verifier=randomBytes(32).toString("base64url");
  const args={client_id:oauthClient.client_id,redirect_uri:redirect,response_type:"code",code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource,state:"s"};
  const page=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual",headers:{Cookie:memberCookie}});
  assert.equal(page.status,expectedStatus);
  if(expectedStatus!==200){await page.body.cancel();return null;}
  const request=(await page.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  const post=await fetch(base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:memberCookie,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision:"approve"})});
  const cookie=post.headers.getSetCookie().find(value=>value.startsWith("__Host-isoc_oauth_return="))?.split(";")[0];
  await post.body.cancel();
  let location=null;
  for(let attempt=0;attempt<300&&!location;attempt++){
   const next=await fetch(base+"/authorize?continue=1",{redirect:"manual",headers:{Cookie:[memberCookie,cookie].join("; ")}});
   if(next.status===302&&next.headers.get("location").startsWith(redirect))location=new URL(next.headers.get("location"));
   await next.body.cancel();
   if(!location)await pause(20);
  }
  assert.ok(location,"the authorization completes");
  const response=await fetch(base+"/token",form({grant_type:"authorization_code",client_id:oauthClient.client_id,code:location.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource}));
  assert.equal(response.status,200);
  return response.json();
 }
 const refresh=token=>fetch(base+"/token",form({grant_type:"refresh_token",client_id:client.client_id,refresh_token:token,resource}));
 const mcp=(token,body,sid)=>fetch(gateway.url,{method:"POST",headers:{Authorization:"Bearer "+token,Accept:"application/json, text/event-stream","Content-Type":"application/json",
  ...(sid?{"Mcp-Session-Id":sid,"MCP-Protocol-Version":"2025-06-18"}:{})},body:JSON.stringify(body)});
 const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
 const initialize=async token=>{
  const response=await mcp(token,init);
  assert.equal(response.status,200);
  const sid=response.headers.get("mcp-session-id");
  await response.body.cancel();
  const done=await mcp(token,{jsonrpc:"2.0",method:"notifications/initialized"},sid);await done.body.cancel();
  return sid;
 };
 const list=async(token,sid,id)=>{const r=await mcp(token,{jsonrpc:"2.0",id,method:"tools/list"},sid);const status=r.status;await r.body.cancel();return status;};
 const advance=hours=>{now+=hours*3600*1000;};
 const expire=()=>advance(25);
 const revoke=token=>fetch(base+"/revoke",form({client_id:client.client_id,token})).then(async response=>{
  assert.equal(response.status,200);
  await response.body.cancel();
 });
 return {gateway,state,base,client,register,authorize,refresh,mcp,initialize,list,advance,expire,revoke};
}

test("refresh, parallel calls and a lost refresh response keep one MCP session and one DP session",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const first=await h.authorize("alice");
  const sid=await h.initialize(first.access_token);
  const sequential=[];for(let id=2;id<7;id++)sequential.push(await h.list(first.access_token,sid,id));
  assert.deepEqual(sequential,[200,200,200,200,200]);
  assert.deepEqual(await Promise.all([10,11,12,13,14].map(id=>h.list(first.access_token,sid,id))),[200,200,200,200,200]);

  // The client refreshes while requests on the previous token are still running; one response is lost and retried.
  const [a,b]=await Promise.all([h.refresh(first.refresh_token),h.refresh(first.refresh_token)]);
  assert.equal(a.status,200);assert.equal(b.status,200);
  const tokenA=await a.json(),tokenB=await b.json();
  assert.equal(tokenA.access_token,tokenB.access_token);assert.equal(tokenA.refresh_token,tokenB.refresh_token);
  assert.deepEqual(await Promise.all([20,21,22].map(id=>h.list(first.access_token,sid,id))),[200,200,200],"in flight on the previous token");
  assert.deepEqual(await Promise.all([30,31,32].map(id=>h.list(tokenA.access_token,sid,id))),[200,200,200],"on the new token, same MCP session");
  const retry=await h.refresh(first.refresh_token);
  assert.equal(retry.status,200);assert.equal((await retry.json()).refresh_token,tokenA.refresh_token);
  const next=await h.refresh(tokenA.refresh_token);
  assert.equal(next.status,200);const tokenC=await next.json();
  assert.equal(await h.list(tokenC.access_token,sid,40),200);
  assert.equal(h.state.allocations,1,"one DP native session");
  assert.equal(h.state.disposed,0,"token churn never ends it");
 }finally{await h.gateway.close();}
});

test("a second MCP session joins the connection, keeps the DP session and leaves the first usable (C20)",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const tokens=await h.authorize("alice");
  const before=await h.initialize(tokens.access_token);
  const after=await h.initialize(tokens.access_token);
  assert.notEqual(before,after);
  assert.equal(await h.list(tokens.access_token,after,2),200);
  assert.equal(await h.list(tokens.access_token,before,3),200,"the earlier transport session stays usable");
  assert.equal(h.state.allocations,1);assert.equal(h.state.disposed,0);
 }finally{await h.gateway.close();}
});

test("a grant that ends without a security event keeps the member's DP session, and the next authorization adopts it",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const first=await h.authorize("alice");
  const sid=await h.initialize(first.access_token);
  h.expire();
  assert.equal(await h.list(first.access_token,sid,2),401);

  const second=await h.authorize("alice");
  assert.equal(h.state.allocations,1,"no new DP login or browser");
  assert.equal(h.state.approvals,1,"no second DP admission");
  const again=await h.initialize(second.access_token);
  assert.equal(await h.list(second.access_token,again,2),200);

  // Another member never adopts it.
  const other=await h.authorize("bob");
  assert.equal(h.state.allocations,2);assert.ok(other.access_token);

  // Removing the member ends the DP session, including one that no grant currently uses.
  h.expire();
  assert.equal(h.state.disposed,0);
  assert.equal(await h.gateway.revokeMember("alice"),1);
  assert.equal(h.state.disposed,1);
 }finally{await h.gateway.close();}
});

test("a DP session that is no longer signed in is not adopted: the member signs in again",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const first=await h.authorize("alice");
  // The refresh finds the DP session gone: the grant ends, the DP session record stays until it is checked.
  h.state.authenticated=false;
  const failed=await h.refresh(first.refresh_token);
  assert.equal(failed.status,400);await failed.body.cancel();
  await pause(100);
  assert.equal(h.state.disposed,0);
  // The next authorization verifies it, finds it dead, ends it and starts a fresh DP login.
  const second=h.authorize("alice");
  await until(()=>h.state.allocations===2,"a new DP login starts");
  assert.equal(h.state.disposed,1,"the dead DP session was ended first");
  h.state.authenticated=true;
  assert.ok((await second).access_token);
 }finally{await h.gateway.close();}
});

test("a replayed refresh token is a security event: grant and DP session both end",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const first=await h.authorize("alice");
  const one=await (await h.refresh(first.refresh_token)).json();
  const two=await (await h.refresh(one.refresh_token)).json();
  assert.ok(two.access_token);
  const replay=await h.refresh(first.refresh_token);
  assert.equal(replay.status,400);await replay.body.cancel();
  await until(()=>h.state.disposed===1,"DP session ended by the replay");
  const stale=await h.refresh(two.refresh_token);assert.equal(stale.status,400);await stale.body.cancel();
 }finally{await h.gateway.close();}
});

test("the DP session ending by itself (idle limit, DP logout) ends the grant too",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const first=await h.authorize("alice");
  const sid=await h.initialize(first.access_token);
  h.state.onClosed();
  await until(()=>h.state.disposed===1,"disposed");
  assert.equal(await h.list(first.access_token,sid,2),401);
  const refreshed=await h.refresh(first.refresh_token);assert.equal(refreshed.status,400);await refreshed.body.cancel();
 }finally{await h.gateway.close();}
});

test("a DP session adopted by a flight that never completes goes back to waiting, it is not logged out",{timeout:30000},async()=>{
 const h=await harness();
 try{
  const first=await h.authorize("alice");
  h.expire();
  // The DP session is checked again at the token exchange; if that fails the exchange is abandoned.
  const verifier=randomBytes(32).toString("base64url");
  const args={client_id:h.client.client_id,redirect_uri:redirect,response_type:"code",code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource,state:"s"};
  const page=await fetch(h.base+"/authorize?"+new URLSearchParams(args),{redirect:"manual",headers:{Cookie:"m=alice"}});
  const request=(await page.text()).match(/name="request" value="([A-Za-z0-9_-]{43})"/)[1];
  const post=await fetch(h.base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:origin,Cookie:"m=alice","Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision:"approve"})});
  const cookie=post.headers.getSetCookie().find(value=>value.startsWith("__Host-isoc_oauth_return="))?.split(";")[0];await post.body.cancel();
  let location=null;
  for(let attempt=0;attempt<300&&!location;attempt++){
   const next=await fetch(h.base+"/authorize?continue=1",{redirect:"manual",headers:{Cookie:["m=alice",cookie].join("; ")}});
   if(next.status===302&&next.headers.get("location").startsWith(redirect))location=new URL(next.headers.get("location"));
   await next.body.cancel();if(!location)await pause(20);
  }
  h.state.authenticated=false;
  const exchange=await fetch(h.base+"/token",{method:"POST",headers:{Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:h.client.client_id,code:location.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource})});
  assert.equal(exchange.status,400);await exchange.body.cancel();
  await pause(100);
  assert.equal(h.state.disposed,0);
  h.state.authenticated=true;
  const third=await h.authorize("alice");
  assert.ok(third.access_token);
  assert.equal(h.state.allocations,1);
 }finally{await h.gateway.close();}
});

test("a request that needs an MCP session says why it was refused, with fixed vocabulary only",{timeout:30000},async()=>{
 const events=[];
 const h=await harness({onDiagnostic:event=>events.push(event)});
 try{
  const tokens=await h.authorize("alice");
  const noSession=await h.mcp(tokens.access_token,{jsonrpc:"2.0",id:5,method:"tools/call",params:{name:"anything"}});
  assert.equal(noSession.status,400);await noSession.body.cancel();
  const probe=await fetch(h.gateway.url,{headers:{Authorization:"Bearer "+tokens.access_token,Accept:"text/event-stream"}});
  assert.equal(probe.status,400);await probe.body.cancel();
  const odd=await h.mcp(tokens.access_token,{jsonrpc:"2.0",id:6,method:"x".repeat(300)});
  assert.equal(odd.status,400);await odd.body.cancel();
  const reasons=events.filter(event=>event.reason).map(event=>event.reason);
  assert.ok(reasons.includes("session_required_post_tools_call"),String(reasons));
  assert.ok(reasons.includes("session_required_get"),String(reasons));
  assert.ok(reasons.includes("session_required_post_other"),String(reasons));
 }finally{await h.gateway.close();}
});

test("a kept DP session is taken over only by its own member and only for the same DP target",{timeout:30000},async()=>{
 const keys={};
 const h=await harness({maxConnectionsPerMember:1,adoptionKey:member=>keys[member]??"target-one"});
 try{
  const first=await h.authorize("alice");
  h.expire();
  assert.equal(h.state.disposed,0);

  // Another member connecting meanwhile starts their own DP session and never touches alice's.
  await h.authorize("bob");
  assert.equal(h.state.allocations,2);assert.equal(h.state.disposed,0);

  // Alice changed her DP target: the kept session belongs to the old one, so it is ended and she signs in again.
  keys.alice="target-two";
  const second=await h.authorize("alice");
  assert.ok(second.access_token);
  assert.equal(h.state.disposed,1,"the session of the previous DP target was ended");
  assert.equal(h.state.allocations,3);

  // Same target afterwards: adopted again, no new login.
  await h.authorize("alice");
  assert.equal(h.state.allocations,3);assert.equal(h.state.disposed,1);
 }finally{await h.gateway.close();}
});

test("C01 a refused session request answers with a JSON-RPC error that tells the client what to do, and statuses stay unchanged",{timeout:30000},async()=>{
 const events=[];
 const h=await harness({onDiagnostic:event=>events.push(event)});
 try{
  const tokens=await h.authorize("alice");
  const rpc=async response=>{const status=response.status,body=JSON.parse(await response.text());return {status,body};};
  const missing=await rpc(await h.mcp(tokens.access_token,{jsonrpc:"2.0",id:5,method:"tools/call",params:{name:"anything"}}));
  assert.equal(missing.status,400);
  assert.deepEqual(Object.keys(missing.body).sort(),["error","id","jsonrpc"]);
  assert.equal(missing.body.jsonrpc,"2.0");assert.equal(missing.body.id,null);
  assert.equal(typeof missing.body.error.code,"number");
  assert.match(missing.body.error.message,/Mcp-Session-Id header required/);
  const get=await rpc(await fetch(h.gateway.url,{headers:{Authorization:"Bearer "+tokens.access_token,Accept:"text/event-stream"}}));
  assert.equal(get.status,400);assert.match(get.body.error.message,/Mcp-Session-Id header required/);
  const unknown=await rpc(await h.mcp(tokens.access_token,{jsonrpc:"2.0",id:6,method:"tools/list"},"00000000-0000-4000-8000-000000000000"));
  assert.equal(unknown.status,404);assert.equal(unknown.body.id,null);
  assert.match(unknown.body.error.message,/Session not found; send a new initialize request without the old session id/);
  // Authentication failures keep their existing generic body and status.
  const anonymous=await rpc(await h.mcp("not-a-token",{jsonrpc:"2.0",id:7,method:"tools/list"}));
  assert.equal(anonymous.status,401);assert.deepEqual(anonymous.body,{error:"authentication_required"});
  // Server diagnostics keep their fixed vocabulary.
  const reasons=events.filter(event=>event.reason).map(event=>event.reason);
  assert.ok(reasons.includes("session_required_post_tools_call"),String(reasons));
  assert.ok(reasons.includes("session_not_found"),String(reasons));
 }finally{await h.gateway.close();}
});

test("UB14 explicit OAuth revocation destroys the retained browser and ends its grant",{timeout:30000},async()=>{
 const h=await harness({adoptionKey:()=>"fixture"});
 try{
  const first=await h.authorize("alice"),sid=await h.initialize(first.access_token);
  await h.revoke(first.refresh_token);
  assert.equal(await h.list(first.access_token,sid,2),401);
  await until(()=>h.state.disposed===1,"revoked browser disposed");
  assert.ok((await h.authorize("alice")).access_token);
  assert.equal(h.state.allocations,2);
 }finally{await h.gateway.close();}
});

test("UB14 the replacement grant owns the surviving sites and the former grant cannot reach them",{timeout:30000},async()=>{
 let sites,disposed=0;
 const h=await harness({
  maxConnectionsPerMember:1,
  adoptionKey:()=>JSON.stringify([false,"https://primary.invalid","pin","fixture-account"]),
  siteConsentRouter:controller=>{sites=controller;return (_req,_res,next)=>next();},
  matchSiteProfile:(member,profile)=>member==="alice"&&profile.origin==="https://keep.invalid"
 });
 try{
  let id=2;
  async function call(token,sid,name,args={}){
   const r=await h.mcp(token,{jsonrpc:"2.0",id:id++,method:"tools/call",params:{name,arguments:args}},sid);
   assert.equal(r.status,200);
   const rpc=await r.json();
   assert.ok(rpc.result,JSON.stringify(rpc));
   return JSON.parse(rpc.result.content[0].text);
  }
  const first=await h.authorize("alice"),sid=await h.initialize(first.access_token);
  const handles=[];
  for(const origin of ["https://keep.invalid","https://changed.invalid"]){
   const pending=await call(first.access_token,sid,"site_add");
   const attempt=sites.begin("alice",new URL(pending.url).searchParams.get("request"),{origin},()=>({
    browserControlAvailable:()=>true,ui:{snapshot:()=>({status:"OK",data:{origin}})},
    dispose:async()=>{disposed++;}
   }));
   assert.equal(await attempt.verify(),true);
   handles.push(pending.site_id);
  }
  const replacement=await h.authorize("alice");
  assert.equal(await h.list(first.access_token,sid,99),401);
  assert.equal(h.state.allocations,1);
  const reconnected=await h.initialize(replacement.access_token);
  const firstCall=await call(replacement.access_token,reconnected,"browser_snapshot",{site_id:handles[0]});
  assert.equal(firstCall.status,"OK");
  assert.equal(firstCall.data.origin,"https://keep.invalid");
  assert.equal(firstCall.login_url,undefined);
  assert.equal(firstCall.control_url,undefined);
  assert.equal((await call(replacement.access_token,reconnected,"auth_status",{site_id:handles[1]})).state,"closed_revoked");
  assert.equal(disposed,1);
  await h.revoke(replacement.refresh_token);
  await until(()=>disposed===2&&h.state.disposed===1,"every revoked site closes");
 }finally{await h.gateway.close();}
});

test("C19 registered control links select their own connection and hard revocation closes all holders",async()=>{
 const record={site_id:randomUUID(),origin:"https://c19.example",kind:"generic",generic:true};
 let sites,disposed=0,prepareCount=0,saved;
 const registry={
   list:member=>member==="alice"?[record]:[],
   select:(member,id)=>member==="alice"&&id===record.site_id?{status:"OK",site:record}:{status:"SITE_UNAVAILABLE"},
   changing:()=>false,prepare:async()=>record
 };
 const binding=()=>{
   // Like a real binding: the page's ui is the binding's ui and stays the same object on every listing.
   const page=randomUUID(),ui={snapshot:()=>({status:"OK",data:{page}})};
   return {browserControlAvailable:()=>true,ui,listPages:()=>[{id:page,ui}],
     captureState:async()=>({cookies:[],origins:[]}),dispose:async()=>{disposed++;},
     reauthenticate:async()=>origin+"/native-login/"+randomUUID()+"/"};
 };
 const h=await harness({registry,adoptionKey:()=>memberConnectionProfile,preparePublic:()=>assert.fail(),
   siteConsentRouter:controller=>{sites=controller;return (_req,_res,next)=>next();},
   sessionPersistence:{periodicMs:60000,store:{
     load:async()=>saved,save:async({state})=>{saved={state,savedAt:Date.now()};},remove:async()=>{saved=undefined;},
     removeMember:async()=>{saved=undefined;}
   }},
   prepareRegistered:async({onRestoreResult})=>{prepareCount++;await onRestoreResult({outcome:"RESTORED"});return binding();}
 });
 try{
   let requestId=2;
   const connect=async (member,oauthClient)=>{
     const {access_token,refresh_token}=await h.authorize(member,{oauthClient});
     const sid=await h.initialize(access_token);
     return {refresh_token,call:async(name,args={site_id:record.site_id})=>{
       const response=await h.mcp(access_token,{jsonrpc:"2.0",id:requestId++,method:"tools/call",params:{name,arguments:args}},sid);
       assert.equal(response.status,200);
       return JSON.parse((await response.json()).result.content[0].text);
     }};
   };
   const a=await connect("alice"),b=await connect("alice",await h.register());
   assert.equal((await b.call("auth_status")).active,false);
   const opened=await sites.activate("alice",record.site_id);
   const attempt=sites.begin("alice",new URL(opened.login_url).searchParams.get("request"),record,binding);
   assert.equal(await attempt.verify(),true);
   assert.equal((await b.call("site_login")).auth_state,"ready");
   assert.equal(prepareCount,1);
   assert.equal((await b.call("site_close")).status,"OK");
   saved=undefined;
   const deferred=await b.call("site_login");
   const bScope=new URL(deferred.login_url).searchParams.get("workspace");
   const pending=await sites.activate("alice",record.site_id,bScope);
   const viewer=origin+"/native-login/"+randomUUID()+"/";
   const signIn=sites.begin("alice",new URL(pending.login_url).searchParams.get("request"),record,options=>{
     options.onViewer(viewer);
     return binding();
   });
   await signIn.binding;
   assert.equal((await sites.activate("alice",record.site_id,bScope)).login_url,viewer);
   assert.equal(await sites.activate("bob",record.site_id,bScope),undefined);
   assert.equal(await signIn.verify(),true);
   const aPage=(await a.call("browser_snapshot")).data.page,bPage=(await b.call("browser_snapshot")).data.page;
   assert.notEqual(aPage,bPage);
   assert.equal((await a.call("browser_snapshot",{site_id:record.site_id,page_id:bPage})).status,"ROUTE_UNAVAILABLE");
   const control=await b.call("site_request_control");
   assert.equal(control.control,"human");
   const scope=new URL(control.control_url).searchParams.get("workspace");
   assert.ok(scope);
   assert.equal((await sites.activate("alice",record.site_id,scope)).control,"human");
   assert.equal(await sites.activate("bob",record.site_id,scope),undefined);
   assert.equal((await a.call("browser_snapshot")).data.page,aPage);
   await h.revoke(a.refresh_token);
   await until(()=>disposed===3,"hard revoke closes both registered browsers");
   assert.equal((await b.call("auth_status")).active,false);
 }finally{await h.gateway.close();}
});

test("C14 three same-member grants stay usable and the fourth replaces only the least recently used",async()=>{
 const events=[],removed=[];
 const h=await harness({maxSessions:4,adoptionKey:()=>null,onDiagnostic:event=>events.push(event),
  sessionPersistence:{store:{}},revokeSessionState:async member=>{removed.push(member);}});
 try{
  const connect=async member=>{
   const tokens=await h.authorize(member);
   return {...tokens,sid:await h.initialize(tokens.access_token)};
  };
  const use=async (connection,id,expected=200)=>{
   const response=await h.mcp(connection.access_token,{jsonrpc:"2.0",id,method:"tools/call",
    params:{name:"auth_status",arguments:{}}},connection.sid);
   assert.equal(response.status,expected);
   if(expected===200)assert.ok((await response.json()).result);
   else await response.body.cancel();
  };
  const a=await connect("alice"),b=await connect("alice"),c=await connect("alice"),bob=await connect("bob");
  await use(b,2);
  await use(a,3);
  const foreign=await h.list(bob.access_token,a.sid,4);
  assert.ok(foreign===400||foreign===404);
  const d=await connect("alice");
  await use(c,5,401);
  assert.equal((await h.refresh(c.refresh_token)).status,400);
  assert.ok(events.some(event=>event.reason==="ended_replaced"));
  await use(a,6);await use(b,7);await use(d,8);
  assert.equal(await h.gateway.revokeMember("alice"),3);
  await use(a,9,401);await use(b,10,401);await use(d,11,401);
  assert.ok(removed.length&&removed.every(member=>member==="alice"));
  await use(bob,12);
 }finally{await h.gateway.close();}
});

test("C14 a 23-hour Reach sign-in can adopt a native session, and 25 idle hours requires Reach sign-in",async()=>{
 let now=Date.now();
 const invitation="a".repeat(40);
 const channel=createMemberChannel({origin,members:[{id:"alice",codeHash:hashInvitation(invitation)}],
  dpPolicy:{validate:async()=>null},loginTtlMs:60000,maxSessions:3,clock:()=>now});
 const events=[];
 const h=await harness({maxConnectionsPerMember:1,nativeLoginRouter:channel.router,
  consentIdentify:channel.identify,adoptionKey:()=>null,onDiagnostic:event=>events.push(event)});
 try{
  const login=await fetch(h.base+"/native-login/member/session",{method:"POST",redirect:"manual",
   headers:{Origin:origin},body:new URLSearchParams({member:"alice",code:invitation})});
  assert.equal(login.status,303);
  const memberCookie=login.headers.getSetCookie()[0].split(";")[0];
  await login.body.cancel();
  await h.authorize("alice",{memberCookie});
  now+=23*3600*1000;
  const second=await h.authorize("alice",{memberCookie});
  assert.ok(second.access_token);
  assert.equal(h.state.allocations,1);
  assert.ok(events.some(event=>event.reason==="native_adopted"));
  now+=25*3600*1000;
  await h.authorize("alice",{memberCookie,expectedStatus:401});
  assert.equal(h.state.allocations,1);
 }finally{await h.gateway.close();await channel.close();}
});
