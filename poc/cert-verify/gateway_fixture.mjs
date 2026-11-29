// Actual SDK/consent path with a caller-supplied anonymous native browser.
// The only approval here is a synthetic test code; no DP credentials.
import {randomBytes,createHash} from "node:crypto";
import {createOperatorConsent} from "../mcp/fixtures/operator_consent.mjs";
import {openRemoteGateway} from "../mcp/remote_gateway.mjs";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {StreamableHTTPClientTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js";
export async function verifyGatewayFixture(createNativeBinding){
 const resource="https://dp.isoc.ooo/mcp",redirect="https://fixture.invalid/callback";
 const consent=createOperatorConsent({callbackOrigins:[new URL(redirect).origin]}),code=consent.takeCode();
 let created=0,disposed=0,client,original;
 const g=await openRemoteGateway({resource,redirects:[redirect],approve:consent.approve,consentRouter:consent.router,
   createNativeBinding:async(owner,onClose)=>{created++;original=await createNativeBinding(owner,onClose);
     return {...original,dispose:async()=>{await original.dispose();disposed++;}};}});
 const base=new URL(g.url).origin;
 const post=(path,p,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",
   headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},
   body:json?JSON.stringify(p):new URLSearchParams(p)});
 const out={};
 try{
   const missing=await fetch(g.url);out.oauth_required=missing.status===401&&created===0;await missing.body.cancel();
   const r=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},true);
   if(r.status!==201)throw Error("Fixture client registration failed");
   const c=await r.json(),verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const p={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
   const denied=await post("/authorize",{...p,enrollment_code:"x".repeat(32)});
   out.wrong_enrollment_denied=denied.status===403&&created===0;await denied.body.cancel();
   const a=await post("/authorize",{...p,enrollment_code:code});
   const loc=new URL(a.headers.get("location"));
   out.issuer_match=loc.searchParams.get("iss")==="https://dp.isoc.ooo";
   const t=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,code:loc.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource});
   if(t.status!==200)throw Error("Fixture token failed");
   const token=await t.json();
   const connect=async()=>{
     client=new Client({name:"native-runtime-fixture",version:"1"});
     const transport=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+token.access_token}}});
     await client.connect(transport);return transport;
   };
   let transport=await connect();
   const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
   out.tools=(await client.listTools()).tools.length===6;
   out.native_anonymous=(await call("auth_status")).authenticated===false;
   out.native_protected_denied=(await call("execute_operation",{operation_id:"user.current",parameters:{}})).status==="AUTH_REQUIRED"&&(await original.anonymousDenial()).denied===true;
   await transport.terminateSession();await client.close();client=null;
   transport=await connect();
   out.transport_reconnect_same_binding=created===1&&disposed===0&&(await call("auth_status")).authenticated===false;
   const revoke=await post("/revoke",{client_id:c.client_id,token:token.refresh_token});
   out.revoked_and_disposed=revoke.status===200&&disposed===1;
   await revoke.body.cancel();
   const stale=await fetch(g.url,{headers:{Authorization:"Bearer "+token.access_token}});
   out.revoked_token_denied=stale.status===401;await stale.body.cancel();
   return out;
 }finally{await client?.close().catch(()=>{});await g.close();}
}
