// Token endpoint admission: the real SDK router and the real enrollment provider behind the real guard, over HTTP.
// The 2026-12-12 ChatGPT run lost a working connection twice at exactly the 51st token request of a 15-minute window,
// because the SDK's per-address bucket is one bucket for every user behind the proxy.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {once} from "node:events";
import {createServer} from "node:http";
import express from "express";
import {mcpAuthRouter} from "@modelcontextprotocol/sdk/server/auth/router.js";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
import {createTokenRateGuard,tokenLimits} from "./token_rate_guard.mjs";

const resource="https://fixture.invalid/mcp",callback="https://client.invalid/callback",url=new URL(resource);
const SHARED="shared-client";

async function service({limits,clients=[SHARED],users=0,guard=true,clock}={}){
 const events=[],diagnostics=[];
 const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async()=>true,
  maxGrants:Math.max(users,2),validationTimeoutMs:2000,clientMetadata:false,validateGrant:async()=>true,onRevoke:async()=>{},
  onDiagnostic:event=>events.push(event)});
 for(const id of clients)e.provider.clientsStore.registerClient({client_id:id,client_id_issued_at:1,redirect_uris:[callback],token_endpoint_auth_method:"none"});
 const app=express();
 if(guard)app.use("/token",createTokenRateGuard({connectionOf:e.connectionOfRefresh,limits,clock,onDiagnostic:event=>diagnostics.push(event)}));
 const server=createServer(app);
 // The SDK mounts its own limiter unless it is turned off; the guard replaces it, so the router is built exactly as the gateway builds it.
 app.use(mcpAuthRouter({provider:e.provider,issuerUrl:new URL("http://127.0.0.1"),resourceServerUrl:url,scopesSupported:["mcp:tools"],
  ...(guard?{tokenOptions:{rateLimit:false}}:{})}));
 server.listen(0,"127.0.0.1");await once(server,"listening");
 const base="http://127.0.0.1:"+server.address().port;
 const connections=[];
 for(let n=0;n<users;n++){
  const client=await e.provider.clientsStore.getClient(SHARED);
  let location;
  await e.provider.authorize(client,{redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:url},{redirect:(_s,to)=>location=to});
  const first=await e.provider.exchangeAuthorizationCode(client,new URL(location).searchParams.get("code"),"fixture",callback,url);
  connections.push({refresh:first.refresh_token,access:first.access_token,statuses:[]});
 }
 const post=async(body,headers={})=>{
  const response=await fetch(base+"/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",...headers},body:new URLSearchParams(body)});
  return {status:response.status,headers:response.headers,body:await response.json().catch(()=>null)};
 };
 const refresh=async(connection,client=SHARED)=>{
  const result=await post({grant_type:"refresh_token",client_id:client,refresh_token:connection.refresh,resource});
  connection.statuses.push(result.status);
  if(result.status===200)connection.refresh=result.body.refresh_token;
  return result;
 };
 return {e,post,refresh,connections,events,diagnostics,base,close:async()=>{server.closeAllConnections();await new Promise(r=>server.close(r));await e.close();}};
}

test("the SDK default is one shared bucket: the 51st token request of a window is refused whoever sends it",{timeout:60000},async()=>{
 // Reproduces the incident on the unguarded router: two connections sharing the one address spend one allowance of 50.
 const s=await service({users:2,guard:false});
 try{
  const [a,b]=s.connections;
  const statuses=[];
  for(let i=0;i<25;i++){statuses.push((await s.refresh(a)).status);statuses.push((await s.refresh(b)).status);}
  assert.deepEqual(statuses.slice(0,50).every(status=>status===200),true);
  assert.equal((await s.refresh(a)).status,429,"the 51st request of the window is refused");
  assert.equal((await s.refresh(b)).status,429,"and so is the other, innocent connection");
 }finally{await s.close();}
});

test("ten connections of one client each make 220 refreshes without a single refusal",{timeout:120000},async()=>{
 const s=await service({users:10});
 try{
  await Promise.all(s.connections.map(async connection=>{for(let i=0;i<220;i++)await s.refresh(connection);}));
  for(const connection of s.connections){
   assert.equal(connection.statuses.length,220);
   assert.ok(connection.statuses.every(status=>status===200),"every legitimate refresh is answered: "+[...new Set(connection.statuses)]);
  }
  assert.equal(s.diagnostics.length,0);
 }finally{await s.close();}
});

test("one connection past its own allowance is refused with a reason and Retry-After, and no other connection is affected",{timeout:30000},async()=>{
 const s=await service({users:2,limits:{connection:5}});
 try{
  const [a,b]=s.connections;
  const tokens=[a.refresh,b.refresh];
  for(let i=0;i<5;i++)assert.equal((await s.refresh(a)).status,200);
  const refused=await s.refresh(a);
  assert.equal(refused.status,429);
  assert.equal(refused.body.error,"too_many_requests");
  assert.equal(refused.body.limit_scope,"connection");
  assert.equal(refused.body.limit,5);
  const wait=Number(refused.headers.get("retry-after"));
  assert.ok(Number.isInteger(wait)&&wait>=1&&wait<=tokenLimits.windowMs/1000,"Retry-After is whole seconds inside the window: "+wait);
  assert.equal(refused.body.retry_after_seconds,wait);
  assert.equal(refused.headers.get("ratelimit-remaining"),"0");
  assert.match(refused.body.error_description,/Retry after \d+ seconds/u);
  for(let i=0;i<5;i++)assert.equal((await s.refresh(b)).status,200,"the other connection of the same client keeps its allowance");
  assert.deepEqual(s.diagnostics.map(({kind,scope,limit})=>({kind,scope,limit})),[{kind:"oauth_token_limit",scope:"connection",limit:5}]);
  assert.doesNotMatch(JSON.stringify([s.diagnostics,refused.body]),new RegExp([...tokens,a.refresh,b.refresh,SHARED].join("|"),"u"),"no token or client id is reported");
 }finally{await s.close();}
});

test("invalid and forged token floods are bounded and never take a live connection's allowance",{timeout:120000},async()=>{
 const s=await service({users:3});
 try{
  const forged=()=>randomBytes(32).toString("base64url");
  // The same client, many invalid tokens: refused as invalid_grant until the client allowance is gone, then as 429.
  const first=[];
  for(let i=0;i<tokenLimits.client+10;i++)first.push((await s.post({grant_type:"refresh_token",client_id:SHARED,refresh_token:forged(),resource})).status);
  assert.deepEqual([...new Set(first.slice(0,tokenLimits.client))],[400]);
  assert.deepEqual([...new Set(first.slice(tokenLimits.client))],[429]);
  // Rotating client ids to dodge the per-client allowance meets the service-wide bucket for requests without a live token.
  let limited=null;
  for(let i=0;i<tokenLimits.unauthenticated+20&&!limited;i++){
   const result=await s.post({grant_type:"refresh_token",client_id:"forged-"+i,refresh_token:forged(),resource});
   if(result.status===429)limited=result;
  }
  assert.ok(limited,"the unauthenticated bucket is bounded");
  assert.equal(limited.body.limit_scope,"unauthenticated");
  assert.ok(Number(limited.headers.get("retry-after"))>=1);
  // Meanwhile every real connection still refreshes, rotating as before.
  for(const connection of s.connections)for(let i=0;i<20;i++)assert.equal((await s.refresh(connection)).status,200);
 }finally{await s.close();}
});

test("rotation, replay and revocation are unchanged: a replayed token still ends only its own grant",{timeout:30000},async()=>{
 const s=await service({users:3});
 try{
  const [a,b,c]=s.connections;
  const old=a.refresh;
  assert.equal((await s.refresh(a)).status,200);
  assert.equal((await s.refresh(a)).status,200);
  // A token two rotations old is a replay, not a retry.
  const replay=await s.post({grant_type:"refresh_token",client_id:SHARED,refresh_token:old,resource});
  assert.equal(replay.status,400);
  assert.equal(replay.body.error,"invalid_grant");
  assert.equal((await s.refresh(a)).status,400,"the replayed grant is ended");
  assert.equal((await s.refresh(b)).status,200);
  assert.equal((await s.refresh(c)).status,200);
  // A token another client presents belongs to no connection and cannot spend the owner's allowance.
  const stolen=await s.post({grant_type:"refresh_token",client_id:"other-client",refresh_token:b.refresh,resource});
  assert.ok(stolen.status>=400&&stolen.status<500);
  assert.equal((await s.refresh(b)).status,200,"the owner of the presented token is not charged and not harmed");
 }finally{await s.close();}
});

test("a lost response is retried with the same token without being charged to the unauthenticated bucket",{timeout:30000},async()=>{
 const s=await service({users:1,limits:{unauthenticated:2,client:2}});
 try{
  const [a]=s.connections;
  const token=a.refresh;
  assert.equal((await s.refresh(a)).status,200);
  for(let i=0;i<6;i++){
   const retry=await s.post({grant_type:"refresh_token",client_id:SHARED,refresh_token:token,resource});
   assert.notEqual(retry.status,429,"a retry of the previous token is charged to its connection");
  }
 }finally{await s.close();}
});

test("the allowance is per window: it returns when the window ends",{timeout:30000},async()=>{
 let now=1_000_000;
 const s=await service({users:1,limits:{connection:3,windowMs:60_000},clock:()=>now});
 try{
  const [a]=s.connections;
  for(let i=0;i<3;i++)assert.equal((await s.refresh(a)).status,200);
  const refused=await s.refresh(a);
  assert.equal(refused.status,429);
  assert.equal(refused.headers.get("retry-after"),"60");
  now+=30_000;
  assert.equal((await s.refresh(a)).headers.get("retry-after"),"30");
  now+=30_001;
  assert.equal((await s.refresh(a)).status,200);
 }finally{await s.close();}
});

test("memory stays bounded when every request names a new client",{timeout:60000},async()=>{
 const s=await service({users:1,limits:{maxClientKeys:50,client:1000,unauthenticated:100000}});
 try{
  for(let i=0;i<300;i++)await s.post({grant_type:"refresh_token",client_id:"c-"+i,refresh_token:randomBytes(32).toString("base64url"),resource});
  const [a]=s.connections;
  assert.equal((await s.refresh(a)).status,200);
 }finally{await s.close();}
});

test("a flood of rotating client ids cannot push live connections into a shared bucket",{timeout:120000},async()=>{
 // The independent audit's scenario: fill the client key table with credential-less requests, then use real connections.
 const s=await service({users:2,limits:{maxClientKeys:20,client:1000,unauthenticated:100000,connection:100}});
 try{
  for(let i=0;i<200;i++)await s.post({grant_type:"refresh_token",client_id:"rotating-"+i,refresh_token:randomBytes(32).toString("base64url"),resource});
  const [a,b]=s.connections;
  for(let i=0;i<100;i++)assert.equal((await s.refresh(a)).status,200);
  const over=await s.refresh(a);
  assert.equal(over.status,429);
  assert.equal(over.body.limit_scope,"connection");
  for(let i=0;i<100;i++)assert.equal((await s.refresh(b)).status,200,"the other connection has its own allowance");
 }finally{await s.close();}
});

test("a refused flood stops allocating client keys, and sign-in exchanges have their own allowance",{timeout:120000},async()=>{
 const s=await service({users:1,limits:{unauthenticated:5,client:1000,login:3}});
 try{
  const forged=()=>randomBytes(32).toString("base64url");
  const statuses=[];
  for(let i=0;i<8;i++)statuses.push((await s.post({grant_type:"refresh_token",client_id:"dead-"+i,refresh_token:forged(),resource})).status);
  assert.deepEqual(statuses,[400,400,400,400,400,429,429,429]);
  // Dead-token traffic has used up the unauthenticated bucket; a user signing in is not charged to it.
  const login=[];
  for(let i=0;i<4;i++)login.push(await s.post({grant_type:"authorization_code",client_id:SHARED,code:"not-a-code",code_verifier:"x".repeat(43),redirect_uri:callback,resource}));
  assert.deepEqual(login.map(r=>r.status),[400,400,400,429]);
  assert.equal(login[3].body.limit_scope,"login");
  // And the live connection is still served.
  assert.equal((await s.refresh(s.connections[0])).status,200);
 }finally{await s.close();}
});

test("a failing connection lookup or a malformed body never crashes the process or opens a bypass",{timeout:30000},async()=>{
 const diagnostics=[];
 const app=express();
 app.use("/token",createTokenRateGuard({connectionOf:()=>{throw new Error("boom");},limits:{unauthenticated:2,client:100},onDiagnostic:event=>diagnostics.push(event)}));
 app.post("/token",(_req,res)=>res.status(204).end());
 const server=createServer(app);server.listen(0,"127.0.0.1");await once(server,"listening");
 try{
  const base="http://127.0.0.1:"+server.address().port+"/token";
  const send=body=>fetch(base,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body}).then(r=>r.status);
  // A throwing lookup is treated as no live connection and charged to the unauthenticated bucket.
  assert.equal(await send("grant_type=refresh_token&client_id=a&refresh_token=t"),204);
  // A body the guard cannot parse is charged as well, not waved through.
  assert.equal(await send("a=".padEnd(20000,"b")),204);
  assert.equal(await send("grant_type=refresh_token&client_id=a&refresh_token=t"),429);
  assert.deepEqual(diagnostics.map(({scope})=>scope),["unauthenticated"]);
 }finally{server.closeAllConnections();await new Promise(r=>server.close(r));}
});
