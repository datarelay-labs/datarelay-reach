import {test} from "node:test";
import assert from "node:assert/strict";
import {createRedirectPolicy,DEFAULT_REDIRECT_POLICY} from "./redirect_policy.mjs";

test("bundled defaults allow well-known remote MCP clients without any configuration",()=>{
 for(const p of [createRedirectPolicy(),createRedirectPolicy([])]){
  for(const url of [
   "https://chatgpt.com/connector_platform_oauth_redirect",
   "https://chatgpt.com/connector/oauth/AbC_123-xyz",
   "https://claude.ai/api/mcp/auth_callback",
   "https://claude.com/api/mcp/auth_callback",
   "https://www.cursor.com/agents/mcp/oauth/callback"]){
   assert.equal(p.callbackAllowed(url),true,url);
   assert.equal(p.registeredCallbackAllowed([url],url),true,url);
  }
  for(const url of [
   "https://chatgpt.com/connector/oauth/",
   "https://chatgpt.com/connector/oauth/a/b",
   "https://chatgpt.com/connector/oauth/abc?x=1",
   "https://chatgpt.com.evil.invalid/connector_platform_oauth_redirect",
   "https://claude.ai/api/mcp/auth_callback/",
   "https://claude.ai/api/mcp/other",
   "http://claude.ai/api/mcp/auth_callback",
   "https://client.invalid/callback"]){
   assert.equal(p.callbackAllowed(url),false,url);
  }
 }
 assert.ok(Object.isFrozen(DEFAULT_REDIRECT_POLICY));
});

test("configuration only adds exact HTTPS callbacks and cannot weaken the defaults",()=>{
 const p=createRedirectPolicy(["https://client.invalid/callback"]);
 assert.equal(p.callbackAllowed("https://client.invalid/callback"),true);
 assert.equal(p.callbackAllowed("https://client.invalid/callback2"),false);
 assert.equal(p.callbackAllowed("https://claude.ai/api/mcp/auth_callback"),true);
 assert.throws(()=>createRedirectPolicy(["http://other.invalid/callback"]));
 assert.throws(()=>createRedirectPolicy(["https://client.invalid/callback?x=1"]));
 assert.throws(()=>createRedirectPolicy("https://client.invalid/callback"));
 assert.throws(()=>createRedirectPolicy(Array.from({length:17},(_,i)=>"https://c"+i+".invalid/cb")));
});

test("native loopback callbacks (Claude Code, Codex, CLI clients) follow RFC 8252 without configuration",()=>{
 const p=createRedirectPolicy();
 for(const host of ["127.0.0.1","[::1]","localhost"]){
  for(const path of ["/callback","/","/oauth/callback","/auth/callback/codex"]){
   const bare="http://"+host+path,ported="http://"+host+":53219"+path;
   assert.equal(p.callbackAllowed(bare),true,bare);
   assert.equal(p.callbackAllowed(ported),true,ported);
   assert.equal(p.registeredCallbackAllowed([bare],ported),true,bare+" -> "+ported);
   assert.equal(p.registeredCallbackAllowed([ported],"http://"+host+":6000"+path),true);
   assert.equal(p.registeredCallbackAllowed([ported],ported),true);
  }
 }
 for(const url of [
  "http://127.0.0.1:0/callback","http://127.0.0.1:6000/callback?x=1","http://127.0.0.1:6000/callback#x",
  "http://127.0.0.1:6000/callback?","http://127.0.0.1:6000/callback#","http://user@127.0.0.1:6000/callback",
  "http://127.0.0.1:6000/a/../b","http://127.0.0.1:6000/%2e%2e/b","http://127.0.0.1:6000//evil","http://127.0.0.1:6000",
  "https://127.0.0.1:6000/callback","http://127.0.0.2:6000/callback","http://localhost.evil.invalid:6000/callback",
  "http://0.0.0.0:6000/callback","http://[::ffff:127.0.0.1]:6000/callback","http://127.0.0.1:99999/callback",
  "http://127.0.0.1:6000/"+"a".repeat(300)]){
  assert.equal(p.callbackAllowed(url),false,url);
 }
 // The loopback host and path stay bound to the registration; only the port may vary.
 assert.equal(p.registeredCallbackAllowed(["http://localhost/callback"],"http://127.0.0.1:6000/callback"),false);
 assert.equal(p.registeredCallbackAllowed(["http://127.0.0.1/callback"],"http://127.0.0.1:6000/other"),false);
 assert.equal(p.registeredCallbackAllowed(["https://claude.ai/api/mcp/auth_callback"],"http://127.0.0.1:6000/callback"),false);
 assert.equal(p.registeredCallbackAllowed(["http://127.0.0.1/callback"],"https://claude.ai/api/mcp/auth_callback"),false);
 assert.equal(p.registeredCallbackAllowed("http://127.0.0.1/callback","http://127.0.0.1:6000/callback"),false);
});

test("policy exposes the HTTPS origins it trusts so CORS never needs a second client list",()=>{
 const p=createRedirectPolicy(["https://client.invalid/callback"]);
 assert.deepEqual([...p.httpsOrigins].sort(),["https://chatgpt.com","https://claude.ai","https://claude.com","https://client.invalid","https://www.cursor.com"]);
 assert.ok(Object.isFrozen(p.httpsOrigins));
});
