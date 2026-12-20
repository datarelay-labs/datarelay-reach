// A refresh that is refused says why, in a fixed vocabulary, so the journal can tell a lost grant after a restart
// from an idle expiry, a replayed token, a revoke or a failed native proof. The 2026-12 journal had 44 refused
// refreshes and no way to explain 24 of them. The diagnostic carries no token, client id, owner or connection id.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
const resource="https://fixture.invalid/mcp",callback="https://client.invalid/callback",url=new URL(resource);
const registered={client_id:"fixture",redirect_uris:[callback]};
const documented={client_id:"https://client.invalid/oauth/client.json",redirect_uris:[callback]};

async function connect(client=registered,options={}){
 const state={offset:0,events:[],valid:true,revoked:[]};
 let owner;
 const e=createEnrollmentProvider({resource,allowedRedirects:[callback],approve:async request=>{owner=request.connection_id;return true;},maxGrants:2,
  clock:()=>Date.now()+state.offset,validationTimeoutMs:2000,clientMetadata:false,
  validateGrant:async()=>state.valid,onRevoke:async(id,reason)=>{state.revoked.push(reason);},
  onDiagnostic:event=>state.events.push(event),...options});
 let location;
 await e.provider.authorize(client,{redirectUri:callback,codeChallenge:randomBytes(32).toString("base64url"),resource:url},{redirect:(_status,to)=>location=to});
 const first=await e.provider.exchangeAuthorizationCode(client,new URL(location).searchParams.get("code"),"fixture",callback,url);
 const rotate=(token,as=client)=>e.provider.exchangeRefreshToken(as,token,undefined,url);
 const refused=()=>state.events.filter(event=>event.kind==="oauth_refresh");
 return {e,state,owner,first,rotate,refused,advance:seconds=>{state.offset+=seconds*1000;}};
}
const reasons=c=>c.refused().map(event=>event.reason);

test("a refresh token the provider never issued is reported as unknown",{timeout:10000},async()=>{
 const c=await connect();
 try{
  await assert.rejects(c.rotate(randomBytes(32).toString("base64url")));
  assert.deepEqual(reasons(c),["unknown_token"]);
  await assert.rejects(c.rotate("not-a-token"));
  assert.deepEqual(reasons(c),["unknown_token","invalid_format"]);
 }finally{await c.e.close();}
});

test("a refresh after the idle limit names the expired grant",{timeout:10000},async()=>{
 const c=await connect();
 try{
  c.advance(25*3600);
  await c.e.sweep();
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(reasons(c),["ended_expired"]);
 }finally{await c.e.close();}
});

test("a replayed refresh token is reported, and the grant it ended is named afterwards",{timeout:10000},async()=>{
 const c=await connect();
 try{
  const next=await c.rotate(c.first.refresh_token);
  c.advance(120);
  await assert.rejects(c.rotate(c.first.refresh_token));
  await assert.rejects(c.rotate(next.refresh_token));
  assert.deepEqual(reasons(c),["replayed","ended_replay"]);
 }finally{await c.e.close();}
});

test("a client revoke and a failed native proof each have their own reason",{timeout:10000},async()=>{
 const revoked=await connect();
 try{
  await revoked.e.provider.revokeToken(registered,{token:revoked.first.refresh_token});
  await assert.rejects(revoked.rotate(revoked.first.refresh_token));
  assert.deepEqual(reasons(revoked),["ended_client_revoke"]);
 }finally{await revoked.e.close();}
 const proof=await connect();
 try{
  proof.state.valid=false;
  await assert.rejects(proof.rotate(proof.first.refresh_token));
  assert.deepEqual(reasons(proof),["native_unavailable"]);
  await assert.rejects(proof.rotate(proof.first.refresh_token));
  assert.equal(reasons(proof).length,2);
  assert.equal(reasons(proof)[1],"ended_refresh_failed","the failed proof ended the grant and the later retry says so");
 }finally{await proof.e.close();}
});

test("a token asked for by another client and a stopped provider are told apart",{timeout:10000},async()=>{
 const c=await connect();
 try{
  await assert.rejects(c.rotate(c.first.refresh_token,{client_id:"someone-else",redirect_uris:[callback]}));
  assert.deepEqual(reasons(c),["client_mismatch"]);
  await c.e.close();
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(reasons(c),["client_mismatch","provider_closed"]);
 }finally{await c.e.close();}
});

test("the diagnostic names the kind of client and nothing that identifies a person, a grant or a token",{timeout:10000},async()=>{
 const registeredRun=await connect(registered),documentedRun=await connect(documented);
 try{
  await assert.rejects(registeredRun.rotate(registeredRun.first.refresh_token,{client_id:"someone-else",redirect_uris:[callback]}));
  await assert.rejects(documentedRun.rotate(documentedRun.first.refresh_token,{client_id:"https://other.invalid/client.json",redirect_uris:[callback]}));
  assert.equal(registeredRun.refused()[0].client_kind,"registered");
  assert.equal(documentedRun.refused()[0].client_kind,"metadata_document");
  for(const run of [registeredRun,documentedRun]){
   const text=JSON.stringify(run.refused());
   for(const secret of [run.first.refresh_token,run.first.access_token,run.owner,registered.client_id,documented.client_id,"someone-else","https://other.invalid/client.json"])
    assert.equal(text.includes(secret),false,"no identifier or token in the diagnostic");
   assert.deepEqual(Object.keys(run.refused()[0]).sort(),["client_kind","kind","reason"]);
  }
 }finally{await registeredRun.e.close();await documentedRun.e.close();}
});

test("the reason a grant ended is kept for a day and not a second longer",{timeout:20000},async()=>{
 const c=await connect();
 try{
  await c.e.provider.revokeToken(registered,{token:c.first.refresh_token});
  c.advance(86399);
  await c.e.sweep();
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(reasons(c),["ended_client_revoke"]);
  c.advance(2);
  await c.e.sweep();
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(reasons(c),["ended_client_revoke","unknown_token"],"after a day the reason is forgotten and the token is simply unknown");
 }finally{await c.e.close();}
});

test("the record of ended grants is capped and keeps the newest tokens, including the current refresh token",{timeout:20000},async()=>{
 const c=await connect();
 try{
  let current=c.first;const issued=[c.first.refresh_token];
  for(let i=0;i<300;i++){current=await c.rotate(current.refresh_token);issued.push(current.refresh_token);}
  await c.e.provider.revokeToken(registered,{token:current.refresh_token});
  await assert.rejects(c.rotate(current.refresh_token));
  await assert.rejects(c.rotate(issued[issued.length-2]));
  await assert.rejects(c.rotate(issued[0]));
  assert.deepEqual(reasons(c),["ended_client_revoke","ended_client_revoke","unknown_token"],"only the oldest tokens fall out of the 256-entry record");
 }finally{await c.e.close();}
});

test("an invalidated grant, a wrong resource and a native proof that times out are told apart",{timeout:10000},async()=>{
 let phase="initial";
 const c=await connect(registered,{validationTimeoutMs:50,validateGrant:async(id,signal)=>phase==="initial"?true:new Promise(()=>{})});
 try{
  await assert.rejects(c.e.provider.exchangeRefreshToken(registered,c.first.refresh_token,undefined,new URL("https://other.invalid/mcp")));
  phase="refresh";
  await assert.rejects(c.rotate(c.first.refresh_token));
  assert.deepEqual(reasons(c),["resource_mismatch","native_timeout"]);
 }finally{await c.e.close();}
 const d=await connect();
 try{
  d.e.invalidateConnection(d.owner);
  await assert.rejects(d.rotate(d.first.refresh_token));
  assert.deepEqual(reasons(d),["grant_invalidated"]);
 }finally{await d.e.close();}
});

test("a diagnostic callback that throws or rejects never changes the refusal",{timeout:10000},async()=>{
 for(const onDiagnostic of [()=>{throw new Error("fixture");},()=>Promise.reject(new Error("fixture"))]){
  const c=await connect(registered,{onDiagnostic});
  try{
   await assert.rejects(c.rotate(randomBytes(32).toString("base64url")),error=>error.message==="Invalid refresh token");
   await new Promise(resolve=>setImmediate(resolve));
   await assert.rejects(c.rotate(c.first.refresh_token,{client_id:"someone-else",redirect_uris:[callback]}),error=>error.message==="Invalid refresh token");
   assert.ok((await c.rotate(c.first.refresh_token)).refresh_token,"the rightful client still refreshes");
  }finally{await c.e.close();}
 }
});
