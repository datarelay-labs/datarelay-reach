import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {createOperatorConsent} from "./operator_consent.mjs";
import {openRemoteGateway} from "../remote_gateway.mjs";
test("consent page requires one-time trusted operator code, bound to validated OAuth",{timeout:15000},async()=>{
 const consent=createOperatorConsent(),code=consent.takeCode();
 assert.throws(()=>consent.takeCode());
 const resource="https://fixture.invalid/mcp",redirect="https://client.invalid/callback";
 let allocated=0;
 const g=await openRemoteGateway({resource,redirects:[redirect],approve:consent.approve,consentRouter:consent.router,
   createNativeBinding:async()=>{allocated++;throw Error("No MCP allocation expected");}});
 const base=new URL(g.url).origin;
 async function post(path,params,json=false){
   return fetch(base+path,{method:"POST",redirect:"manual",headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
     body:json?JSON.stringify(params):new URLSearchParams(params)});
 }
 try{
   const r=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},true);assert.equal(r.status,201);const c=await r.json();
   const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const params={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:'"><script>alert(1)</script>'};
   const page=await fetch(base+"/authorize?"+new URLSearchParams(params),{redirect:"manual"});
   assert.equal(page.status,200);assert.match(page.headers.get("content-security-policy"),/frame-ancestors 'none'/);
   const html=await page.text();assert.ok(!html.includes(code));assert.ok(!html.includes("<script>"));
   assert.equal((await post("/authorize",{...params,enrollment_code:"x".repeat(32)})).status,403);
   const malformed=await post("/authorize",{...params,code_challenge_method:"plain",enrollment_code:code});
   assert.equal(new URL(malformed.headers.get("location")).searchParams.get("error"),"invalid_request");
   const authorized=await post("/authorize",{...params,enrollment_code:code});
   assert.equal(authorized.status,302);
   const loc=new URL(authorized.headers.get("location"));assert.ok(loc.searchParams.get("code"));assert.equal(loc.searchParams.get("state"),params.state);
   assert.ok(!loc.href.includes(code));
   assert.equal((await post("/authorize",{...params,enrollment_code:code})).status,403);
   assert.equal(allocated,0);
 }finally{await g.close();}
});
