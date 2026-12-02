import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {createHash} from "node:crypto";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {browserRead} from "../browser/read_catalog.mjs";
import {openPlaywrightBinding} from "../browser/playwright_binding.mjs";
import {allowPlaywrightRequest} from "../browser/playwright_policy.mjs";
import {createRelayCertificate} from "../browser/pinned_browser_proxy.mjs";
import {createReadMcpServer} from "./native_read_batch.mjs";

test("synthetic Chromium login hands back one session for browser tools, PNG delivery and logout",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const build="synthetic-playwright-gateway-build",fixtureDigest=createHash("sha256").update(build).digest("hex");
 let loggedIn=false,tokens=0,logouts=0,revoked=false;
 const hasSession=request=>loggedIn&&request.headers.cookie?.includes("fixture_login=synthetic");
 const server=https.createServer({key,cert},(req,res)=>{
   const json=(data,status=200)=>res.writeHead(status,{"content-type":"application/json"}).end(JSON.stringify(data));
   if(req.url==="/auth/build_hash")return json({data:build});
   if(req.url==="/auth/is_authenticated")return json({isAuthenticated:!!hasSession(req)});
   if(req.url==="/auth/getcurrentuser")return hasSession(req)?
     json({data:{user_id:"fixture-id",name:"synthetic",user_role:"tenant",cust_id:"fixture-tenant",org_id:"fixture-org"}}):json({},403);
   if(req.url==="/local/login/callback"&&req.method==="POST"){
     tokens++;
     loggedIn=true;
     return res.writeHead(204,{"set-cookie":"fixture_login=synthetic; HttpOnly; Secure; Path=/"}).end();
   }
   if(req.url==="/api/auth/logout"&&req.method==="POST"&&hasSession(req)){
     logouts++;
     loggedIn=false;
     return json({});
   }
   if(req.url==="/")return res.writeHead(302,{location:"/login"}).end();
   if(req.url==="/login")return res.writeHead(200,{"content-type":"text/html"}).end(
     '<button onclick="fetch(\'/local/login/callback\',{method:\'POST\'}).then(()=>location.assign(\'/home\'))">Fixture sign in</button>');
   if(req.url==="/cases/case-detail/case-1"&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Fixture case</main>");
   if(req.url==="/api/cases/case-1"&&hasSession(req))
     return json({data:{_id:"case-1",cust_id:"fixture-tenant",status:"New",severity:"Low",size:2,private:"discard"}});
   if(req.url==="/home"&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Fixture dashboard</main><button>Search</button>");
   return json({},403);
 });
 let binding,fixturePage,serverMcp,client;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:15000,sessionTtlMs:15000,
     allowRequest:allowPlaywrightRequest,captureAllowed:surface=>surface==="dashboard",
     attachHuman:async({page})=>{
       fixturePage=page;
       // Supply only this fixture's build fingerprint. The production adapter
       // continues to require its reviewed build and identity evidence.
       const evaluate=page.evaluate.bind(page);
       page.evaluate=(fn,input)=>evaluate(fn,fn===browserRead?{...input,buildDigest:fixtureDigest}:input);
       await page.getByRole("button",{name:"Fixture sign in"}).click();
       await page.waitForURL(origin+"/home");
       return {revoke:async()=>{revoked=true;return true;},close:async()=>{}};
     }});
   const mcp=createReadMcpServer(binding.proof,{browserUi:binding.ui,readArtifact:binding.readArtifact,logoutCurrent:binding.logoutCurrent});
   serverMcp=mcp.server;
   const [ct,st]=InMemoryTransport.createLinkedPair();
   client=new Client({name:"playwright-fixture",version:"0.0.1"});
   await serverMcp.connect(st);
   await client.connect(ct);
   const call=async(name,arguments_={})=>JSON.parse((await client.callTool({name,arguments:arguments_})).content[0].text);
   assert.deepEqual(await call("browser_snapshot"),{status:"AUTH_REQUIRED"});
   assert.equal(await binding.returnControl(),true);
   assert.equal(revoked,true);
   assert.equal(tokens,1);
   assert.deepEqual(await call("browser_navigate",{surface:"dashboard"}),{status:"OK",data:{surface:"dashboard"}});
   assert.deepEqual(await call("browser_snapshot"),{status:"OK",data:{surface:"dashboard",controls:["search"]}});
   assert.deepEqual(await binding.inspectVisibleCase(),{status:"SURFACE_NOT_OBSERVED"});
   assert.deepEqual(await call("browser_navigate",{surface:"case_detail",id:"case-1"}),
     {status:"OK",data:{surface:"case_detail",object:{kind:"case",id:"case-1"}}});
   assert.deepEqual(await binding.inspectVisibleCase(),{status:"OK",data:{id:"case-1",cust_id:"fixture-tenant",
     status:"New",severity:"Low",alert_count:2}});
   assert.equal((await call("browser_navigate",{surface:"dashboard"})).status,"OK");
   const capture=await call("browser_capture",{kind:"element",control:"search"});
   assert.equal(capture.status,"OK");
   const retrieved=(await client.readResource({uri:capture.data.uri})).contents[0];
   const bytes=Buffer.from(retrieved.blob,"base64");
   assert.equal(createHash("sha256").update(bytes).digest("hex"),capture.data.sha256);
   // A model can inspect the same capture visually; the image content is the unmodified original (no re-encoding).
   const viewed=await client.callTool({name:"artifact_view",arguments:{id:capture.data.id}});
   assert.equal(viewed.isError,false);
   assert.equal(viewed.content[0].type,"image");
   assert.equal(viewed.content[0].mimeType,"image/png");
   assert.equal(createHash("sha256").update(Buffer.from(viewed.content[0].data,"base64")).digest("hex"),capture.data.sha256);
   assert.equal((await call("logout")).status,"OK");
   assert.equal(logouts,1);
   assert.equal(fixturePage.isClosed(),true);
   await assert.rejects(client.readResource({uri:capture.data.uri}),/Artifact unavailable/);
   const afterLogout=await client.callTool({name:"artifact_view",arguments:{id:capture.data.id}});
   assert.equal(afterLogout.isError,true);
   assert.ok(afterLogout.content.every(item=>item.type==="text"));
 }finally{
   await client?.close();
   await serverMcp?.close();
   await binding?.dispose();
   if(server.listening)await new Promise(resolve=>server.close(resolve));
 }
});
