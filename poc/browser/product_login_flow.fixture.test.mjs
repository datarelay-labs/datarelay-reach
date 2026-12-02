// Real launcher process + real Gateway + real Playwright binding + real Chromium
// "user" browser, against a synthetic HTTPS DP. It drives the whole front half of
// the product login: OAuth authorize -> connection consent -> owner console ->
// trusted login link -> human viewer showing the actual DP page -> return control.
// The synthetic DP cannot satisfy the production identity proof, so the connection
// must be refused and every resource cleaned up; that refusal is the assertion.
// A real DP login is NOT exercised here.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import http from "node:http";
import {createServer} from "node:net";
import {spawn} from "node:child_process";
import {mkdtemp,writeFile,rm,readdir,readFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash,randomBytes} from "node:crypto";
import {chromium} from "playwright";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {playwrightDeploymentPreflight} from "../cert-verify/deployment_config.mjs";

const secret="flow-owner-secret-0123456789-abcdefghij";
async function freePort(){
 const server=createServer();
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const {port}=server.address();
 await new Promise(resolve=>server.close(resolve));
 return port;
}
const listen=(server,port)=>new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
const owned=async pid=>{
 const names=(await readdir("/dev/shm").catch(()=>[])).filter(name=>/^isoc-playwright-/.test(name));
 const mine=[];
 for(const name of names){
   const marker=await readFile(join("/dev/shm",name,".isoc-owner"),"utf8").catch(()=>"");
   if(marker.startsWith(pid+" "))mine.push(name);
 }
 return mine;
};

async function runFlow(t,scenario){
 const [gatewayPort,frontPort,dpPort]=[await freePort(),await freePort(),await freePort()];
 const dp=await createRelayCertificate(),front=await createRelayCertificate();
 const origin="https://127.0.0.1:"+frontPort,dpOrigin="https://127.0.0.1:"+dpPort;
 const config={version:1,mode:"personal",resource:origin+"/mcp",redirects:["https://client.example.invalid/callback"],port:gatewayPort,maxSessions:1,rustProfile:"debug"};
 if(!(await playwrightDeploymentPreflight(config)).prerequisites_ready)return t.skip("native runtime prerequisites are not installed here");
 const dir=await mkdtemp(join(tmpdir(),"isoc-flow-"));
 let child,browser,dpServer,frontServer,out="",err="";
 try {
   // Synthetic DP: an unauthenticated login page only.
   dpServer=https.createServer({key:dp.key,cert:dp.cert},(req,res)=>{
     if(req.url==="/auth/is_authenticated")return res.writeHead(200,{"content-type":"application/json"}).end(JSON.stringify({isAuthenticated:false}));
     if(req.url==="/"||req.url==="/login")return res.writeHead(200,{"content-type":"text/html"}).end(
       '<!doctype html><title>Synthetic DP</title><body style="margin:0"><button style="position:fixed;inset:0;font-size:40px">Synthetic DP sign in</button></body>');
     return res.writeHead(403,{"content-type":"application/json"}).end("{}");
   });
   await listen(dpServer,dpPort);
   // TLS ingress like the production nginx: public Host/Origin outside, loopback Host inside.
   frontServer=https.createServer({key:front.key,cert:front.cert},(req,res)=>{
     const headers={...req.headers,host:"127.0.0.1:"+gatewayPort};
     delete headers["x-forwarded-for"];
     const upstream=http.request({host:"127.0.0.1",port:gatewayPort,method:req.method,path:req.url,headers},answer=>{
       res.writeHead(answer.statusCode,answer.headers);answer.pipe(res);
     });
     upstream.on("error",()=>{res.writeHead(502).end();});
     req.pipe(upstream);
   });
   await listen(frontServer,frontPort);

   await writeFile(join(dir,"deployment.json"),JSON.stringify(config));
   await writeFile(join(dir,"target.json"),JSON.stringify({version:1,origin:dpOrigin,pin:"sha256//"+dp.pin,account:"flow-test",captureSurfaces:["dashboard"]}));
   await writeFile(join(dir,"owner.secret"),secret+"\n",{mode:0o600});
   const script=fileURLToPath(new URL("../cert-verify/launcher.mjs",import.meta.url));
   child=spawn(process.execPath,[script,"--config",join(dir,"deployment.json"),"--target",join(dir,"target.json"),"--owner-secret-file",join(dir,"owner.secret")],{stdio:["ignore","pipe","pipe"]});
   child.stdout.on("data",chunk=>{out+=chunk;});child.stderr.on("data",chunk=>{err+=chunk;});
   const exited=new Promise(resolve=>child.once("exit",(code,signal)=>resolve({code,signal})));
   for(let attempt=0;attempt<100&&!out.includes('"event":"started"');attempt++)await new Promise(resolve=>setTimeout(resolve,100));
   assert.ok(out.includes('"event":"started"'),err||out);

   // Dynamic client registration (public client, one registered callback).
   const registered=await new Promise((resolve,reject)=>{
     const body=JSON.stringify({client_name:"flow-test",redirect_uris:[config.redirects[0]],token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]});
     const req=https.request({host:"127.0.0.1",port:frontPort,method:"POST",path:"/register",rejectUnauthorized:false,headers:{"content-type":"application/json","content-length":Buffer.byteLength(body)}},res=>{
       const chunks=[];res.on("data",chunk=>chunks.push(chunk));res.on("end",()=>resolve({status:res.statusCode,body:Buffer.concat(chunks).toString()}));
     });
     req.on("error",reject);req.end(body);
   });
   assert.equal(registered.status,201,registered.body);
   const clientId=JSON.parse(registered.body).client_id;
   const challenge=createHash("sha256").update(randomBytes(32)).digest("base64url");

   browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+front.pin]});
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   let callbackUrl=null;
   // The client callback is unreachable by design: read the Gateway's redirect instead of following it.
   context.on("response",response=>{if(response.status()===302&&new URL(response.url()).pathname==="/authorize")callbackUrl=response.headers().location??null;});

   const owner=await context.newPage();
   await owner.goto(origin+"/native-login/owner/");
   await owner.locator("input[name=secret]").fill(secret);
   await owner.getByRole("button",{name:"Sign in"}).click();
   await owner.getByRole("heading",{name:"Pending trusted logins"}).waitFor({timeout:10000});

   const consent=await context.newPage();
   const authorize=origin+"/authorize?"+new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],
     code_challenge:challenge,code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:"flow"});
   await consent.goto(authorize);
   await consent.locator("button[value=approve]").click({noWaitAfter:true});

   // The Gateway holds the authorization while the owner logs in through the trusted viewer.
   const link=owner.getByRole("link",{name:"Open trusted login 1"});
   await link.waitFor({timeout:60000});
   await Promise.all([owner.waitForURL(/\/native-login\/[0-9a-f-]{36}\/$/),link.click()]);
   await owner.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:30000});
   assert.ok(await owner.evaluate(()=>document.getElementById("screen").naturalWidth)>=300,"viewer shows the real DP page screenshot");
   assert.equal(await owner.locator("#text").getAttribute("type"),"password");
   assert.equal((await owner.evaluate(()=>fetch("../../mcp",{method:"POST"}).then(r=>r.status))),401,"viewer session is not an MCP credential");

   if(scenario==="shutdown"){
     // Stopping the service while a human login is pending must close the binding:
     // profile removed, held authorization released, clean exit within the deadline.
     assert.equal((await owned(child.pid)).length,1);
     child.kill("SIGTERM");
     assert.deepEqual(await Promise.race([exited,new Promise((_,reject)=>setTimeout(()=>reject(Error("launcher did not stop")),30000))]),{code:0,signal:null});
     assert.deepEqual(await owned(child.pid),[]);
     assert.match(out,/"event":"shutdown","signal":"SIGTERM","exit_code":0/);
     assert.ok(!out.includes(secret)&&!err.includes(secret));
     return;
   }
   await owner.getByText("Waiting for Stellar Cyber to confirm sign-in.").waitFor();
   assert.equal(await owner.getByRole("button",{name:"Return control"}).isDisabled(),true);
   assert.equal(await owner.evaluate(()=>fetch("return",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}).then(r=>r.status)),425);
   await owner.getByRole("button",{name:"Cancel sign-in"}).click();
   await owner.locator("#notice").waitFor({state:"visible",timeout:30000});
   assert.equal(await owner.locator("#notice-title").innerText(),"Sign-in cancelled");
   // The held authorization ends in a denial redirect, never an authorization code.
   for(let attempt=0;attempt<300&&!callbackUrl;attempt++)await new Promise(resolve=>setTimeout(resolve,200));
   assert.ok(callbackUrl,"authorization ended");
   const callback=new URL(callbackUrl);
   assert.equal(callback.origin+callback.pathname,config.redirects[0]);
   assert.equal(callback.searchParams.get("state"),"flow");
   assert.equal(callback.searchParams.has("code"),false,callbackUrl);
   assert.ok(callback.searchParams.has("error"),callbackUrl);

   // No browser profile remains once the refused connection is cleaned up.
   for(let attempt=0;attempt<50&&(await owned(child.pid)).length;attempt++)await new Promise(resolve=>setTimeout(resolve,200));
   assert.deepEqual(await owned(child.pid),[]);

   child.kill("SIGTERM");
   assert.deepEqual(await Promise.race([exited,new Promise((_,reject)=>setTimeout(()=>reject(Error("launcher did not stop")),20000))]),{code:0,signal:null});
   assert.ok(!out.includes(secret)&&!err.includes(secret));
 } finally {
   if(child&&child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");
   await browser?.close();
   await new Promise(resolve=>frontServer?.close(resolve)??resolve());
   await new Promise(resolve=>dpServer?.close(resolve)??resolve());
   await rm(dir,{recursive:true,force:true});
 }
}
test("owner completes the trusted login front half and a non-DP page is refused with full cleanup",{timeout:120000},t=>runFlow(t,"refuse"));
test("stopping the service during a pending human login closes the binding and exits cleanly",{timeout:120000},t=>runFlow(t,"shutdown"));
