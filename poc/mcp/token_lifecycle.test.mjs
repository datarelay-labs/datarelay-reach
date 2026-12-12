// Token lifecycle of the OAuth grant: the client's normal behaviour (parallel requests, a refresh whose
// response is lost and retried, requests still in flight on the previous access token) must never end the
// connection, while a genuine replay of an old refresh token still revokes the whole grant.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
const resource="https://fixture.invalid/mcp",callback="https://client.invalid/callback",url=new URL(resource);
const client={client_id:"fixture",redirect_uris:[callback]};

async function connect(options={}){
 const state={offset:0,revoked:[],validations:0,validate:async()=>true};
 let owner;
 const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async request=>{owner=request.connection_id;return true;},maxGrants:2,
  clock:()=>Date.now()+state.offset,validationTimeoutMs:2000,
  validateGrant:async(id,signal)=>{state.validations++;return state.validate(id,signal);},
  onRevoke:async(id,reason)=>{state.revoked.push({id,reason});},...options});
 let location;
 await e.provider.authorize(client,{redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:url},{redirect:(_status,to)=>location=to});
 const first=await e.provider.exchangeAuthorizationCode(client,new URL(location).searchParams.get("code"),"fixture",callback,url);
 const rotate=token=>e.provider.exchangeRefreshToken(client,token,undefined,url);
 const advance=seconds=>{state.offset+=seconds*1000;};
 return {e,state,owner,first,rotate,advance};
}

test("parallel refreshes with the same refresh token complete once and return the same tokens",{timeout:10000},async()=>{
 const c=await connect();
 try{
  let release;
  c.state.validate=()=>new Promise(resolve=>{release=resolve;});
  const results=Promise.all([c.rotate(c.first.refresh_token),c.rotate(c.first.refresh_token),c.rotate(c.first.refresh_token)]);
  for(let attempt=0;attempt<50&&!release;attempt++)await new Promise(resolve=>setTimeout(resolve,10));
  release(true);
  const [a,b,d]=await results;
  assert.equal(a.access_token,b.access_token);assert.equal(a.refresh_token,b.refresh_token);assert.equal(a.refresh_token,d.refresh_token);
  assert.equal(c.state.validations,2,"one validation at the code exchange and one for the single refresh");
  assert.deepEqual(c.state.revoked,[]);
  assert.equal(await c.e.authorizeToken(a.access_token),c.owner);
 }finally{await c.e.close();}
});

test("a refresh retried after its response was lost returns the same tokens while the successor is unused",{timeout:10000},async()=>{
 const c=await connect();
 try{
  const next=await c.rotate(c.first.refresh_token);
  c.advance(20);
  const retry=await c.rotate(c.first.refresh_token);
  assert.equal(retry.access_token,next.access_token);assert.equal(retry.refresh_token,next.refresh_token);
  assert.deepEqual(c.state.revoked,[]);
  assert.equal(await c.e.authorizeToken(next.access_token),c.owner);
  // The successor still rotates normally afterwards.
  const third=await c.rotate(next.refresh_token);
  assert.notEqual(third.refresh_token,next.refresh_token);
  assert.deepEqual(c.state.revoked,[]);
 }finally{await c.e.close();}
});

test("a replayed refresh token revokes the grant once its successor was used or the retry window ended",{timeout:10000},async()=>{
 // The successor was already used: this is a stolen or stale copy, not a lost response.
 let c=await connect();
 try{
  const next=await c.rotate(c.first.refresh_token);
  await c.rotate(next.refresh_token);
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(c.state.revoked,[{id:c.owner,reason:"replay"}]);
  assert.equal(await c.e.authorizeToken(next.access_token),null);
 }finally{await c.e.close();}
 // The retry window is over.
 c=await connect();
 try{
  const next=await c.rotate(c.first.refresh_token);
  c.advance(120);
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(c.state.revoked,[{id:c.owner,reason:"replay"}]);
  assert.equal(await c.e.authorizeToken(next.access_token),null);
 }finally{await c.e.close();}
 // Another client can never use the retry window.
 c=await connect();
 try{
  await c.rotate(c.first.refresh_token);
  await assert.rejects(c.e.provider.exchangeRefreshToken({client_id:"other",redirect_uris:[callback]},c.first.refresh_token,undefined,url));
  assert.deepEqual(c.state.revoked,[]);
 }finally{await c.e.close();}
});

test("a request already in flight on the previous access token still succeeds for a short grace, then it expires",{timeout:10000},async()=>{
 const c=await connect();
 try{
  const next=await c.rotate(c.first.refresh_token);
  assert.equal(await c.e.authorizeToken(c.first.access_token),c.owner,"in-flight request on the previous token");
  assert.equal(await c.e.authorizeToken(next.access_token),c.owner);
  c.advance(60);
  assert.equal(await c.e.authorizeToken(c.first.access_token),null,"the previous token does not outlive the grace");
  assert.equal(await c.e.authorizeToken(next.access_token),c.owner);
 }finally{await c.e.close();}
});

test("regular sequential refreshes keep one connection alive past the first hour, within an absolute limit",{timeout:15000},async()=>{
 const c=await connect({grantTtlSeconds:3600});
 try{
  let token=c.first;
  for(let step=0;step<10;step++){
   c.advance(500);
   assert.equal(await c.e.authorizeToken(token.access_token),c.owner,"step "+step);
   token=await c.rotate(token.refresh_token);
  }
  assert.ok(500*10>3600-1,"more than the original one hour has passed");
  assert.equal(await c.e.authorizeToken(token.access_token),c.owner);
  assert.deepEqual(c.state.revoked,[]);
  // Idle: without any refresh the grant ends after an hour.
  c.advance(3700);
  await c.e.sweep();
  assert.equal(await c.e.authorizeToken(token.access_token),null);
  assert.deepEqual(c.state.revoked,[{id:c.owner,reason:"expired"}]);
 }finally{await c.e.close();}
});

test("the grant has an absolute lifetime no refresh can extend",{timeout:15000},async()=>{
 const c=await connect({grantTtlSeconds:3600,maxGrantLifetimeSeconds:7200});
 try{
  let token=c.first,rejected=false;
  for(let step=0;step<40&&!rejected;step++){
   c.advance(600);
   try{token=await c.rotate(token.refresh_token);}catch{rejected=true;}
  }
  assert.equal(rejected,true);
  assert.ok(c.state.offset<=7200*1000+1200*1000);
  assert.equal(await c.e.authorizeToken(token.access_token),null);
 }finally{await c.e.close();}
});

test("a refresh whose native proof fails ends the grant softly, and a client revoke is not a replay",{timeout:10000},async()=>{
 let c=await connect();
 try{
  c.state.validate=async()=>false;
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(c.state.revoked,[{id:c.owner,reason:"refresh_failed"}]);
 }finally{await c.e.close();}
 c=await connect();
 try{
  await c.e.provider.revokeToken(client,{token:c.first.refresh_token});
  assert.deepEqual(c.state.revoked,[{id:c.owner,reason:"client_revoke"}]);
 }finally{await c.e.close();}
});

test("a hundred sequential and parallel authorizations of one token never disturb the grant",{timeout:15000},async()=>{
 const c=await connect();
 try{
  for(let round=0;round<10;round++){
   const results=await Promise.all(Array.from({length:10},()=>c.e.authorizeToken(c.first.access_token)));
   assert.deepEqual([...new Set(results)],[c.owner]);
  }
  assert.deepEqual(c.state.revoked,[]);
 }finally{await c.e.close();}
});

test("a client that refreshes before every call keeps one connection alive; only time ends a grant, never the call count",{timeout:20000},async()=>{
 const c=await connect();
 try{
  let token=c.first;
  for(let call=0;call<300;call++){
   c.advance(10);
   assert.equal(await c.e.authorizeToken(token.access_token),c.owner,"call "+call);
   token=await c.rotate(token.refresh_token);
  }
  assert.deepEqual(c.state.revoked,[],"no revocation of any reason after 300 refreshes");
  assert.equal(await c.e.authorizeToken(token.access_token),c.owner);
 }finally{await c.e.close();}
});

test("after many rotations a recently spent refresh token still revokes the grant when replayed",{timeout:20000},async()=>{
 const c=await connect();
 try{
  let token=c.first,previous;
  for(let call=0;call<100;call++){c.advance(10);previous=token;token=await c.rotate(token.refresh_token);}
  c.advance(120);
  await assert.rejects(c.rotate(previous.refresh_token));
  assert.deepEqual(c.state.revoked,[{id:c.owner,reason:"replay"}]);
 }finally{await c.e.close();}
});

test("default grants expire after 24 idle hours or 48 hours from issue",async()=>{
 const hour=3600;
 const active=await connect();
 try{
  active.advance(23*hour);
  let tokens=await active.rotate(active.first.refresh_token);
  active.advance(23*hour);
  tokens=await active.rotate(tokens.refresh_token);
  active.advance(2*hour+1);
  await assert.rejects(active.rotate(tokens.refresh_token));
 }finally{await active.e.close();}
 const idle=await connect();
 try{
  idle.advance(25*hour);
  await assert.rejects(idle.rotate(idle.first.refresh_token));
 }finally{await idle.e.close();}
});
