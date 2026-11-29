import {test,expect} from "@playwright/test";
import {randomBytes,createHash} from "node:crypto";
import {createOperatorConsent} from "../../mcp/fixtures/operator_consent.mjs";
import {openRemoteGateway} from "../../mcp/remote_gateway.mjs";
import {Client} from "../../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {StreamableHTTPClientTransport} from "../../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js";

test("real browser submits OAuth consent with valid origin and reaches authenticated MCP without DP login",async({page})=>{
 const consent=createOperatorConsent({callbackOrigins:["https://client.invalid"]}),code=consent.takeCode(),diagnostics=[];
 const resource="https://fixture.invalid/mcp",redirect="https://client.invalid/callback";
 let allocations=0,disposed=0,client;
 const g=await openRemoteGateway({resource,redirects:[redirect],approve:consent.approve,consentRouter:consent.router,onDiagnostic:e=>diagnostics.push(e),
   createNativeBinding:async()=>{allocations++;return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>{throw Error("Anonymous");}},
     dispose:async()=>{disposed++;}};}});
 const base=new URL(g.url).origin;
 const post=(path,p,headers={},json=false)=>fetch(base+path,{method:"POST",redirect:"manual",
   headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded",...headers},
   body:json?JSON.stringify(p):new URLSearchParams(p)});
 try{
   const r=await post("/register",{redirect_uris:[redirect],token_endpoint_auth_method:"none"},{},true);
   expect(r.status).toBe(201);const c=await r.json();
   const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const p={client_id:c.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource,state:"fixture"};
   // Never relax the shared origin boundary for opaque or foreign origins.
   for(const origin of ["null","https://untrusted.invalid"]){
     const denied=await post("/authorize",{...p,enrollment_code:code},{Origin:origin});
     expect(denied.status).toBe(403);await denied.body.cancel();
   }
   expect(allocations).toBe(0);
   // Observe the browser initiating the callback navigation. The fixture host
   // is reserved .invalid; no actual AI-client endpoint is contacted.
   const callback=page.waitForRequest(r=>new URL(r.url()).origin==="https://client.invalid"&&new URL(r.url()).pathname==="/callback");
   await page.route("https://client.invalid/**",route=>route.abort());
   await page.goto(base+"/authorize?"+new URLSearchParams(p));
   await page.locator('input[name="enrollment_code"]').fill(code);
   const response=page.waitForResponse(r=>r.request().method()==="POST"&&r.url()===base+"/authorize");
   await page.getByRole("button",{name:"Approve connection"}).click();
   const res=await response;
   expect(res.status()).toBe(302);
   expect((await res.request().allHeaders()).origin).toBe(base);
   const callbackRequest=await callback;
   expect((await callbackRequest.allHeaders()).referer).toBeUndefined();
   const loc=new URL(callbackRequest.url());
   expect(loc.searchParams.get("state")).toBe(p.state);expect(loc.searchParams.get("iss")).toBe("https://fixture.invalid");
   const tr=await post("/token",{grant_type:"authorization_code",client_id:c.client_id,code:loc.searchParams.get("code"),code_verifier:verifier,redirect_uri:redirect,resource});
   expect(tr.status).toBe(200);const token=await tr.json();
   client=new Client({name:"browser-oauth-fixture",version:"1"});
   const transport=new StreamableHTTPClientTransport(new URL(g.url),{requestInit:{headers:{Authorization:"Bearer "+token.access_token}}});
   await client.connect(transport);
   expect(allocations).toBe(1);
   const status=await client.callTool({name:"auth_status",arguments:{}});
   expect(JSON.parse(status.content[0].text).authenticated).toBe(false);
   expect((await post("/authorize",{...p,enrollment_code:code})).status).toBe(403);
   await post("/revoke",{client_id:c.client_id,token:token.refresh_token});
   expect(disposed).toBe(1);
   expect(diagnostics.filter(x=>x.reason==="host_or_origin")).toHaveLength(2);
 }finally{await client?.close().catch(()=>{});await g.close();}
});
