// D09 service path on the real stack: the real launcher process (--members-file),
// the real Gateway, real Playwright bindings and two real Chromium "member"
// browsers with separate cookie jars, against two synthetic HTTPS DPs.
// Two members connect at the same time to different DPs with their own invitation,
// DP address and DP account. It checks isolation (own links only, a foreign member
// cannot open a login viewer) and that each unverifiable hand-back is refused with
// full cleanup. The synthetic DPs cannot satisfy the production identity proof, so a
// real DP login is NOT exercised here.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import http from "node:http";
import {createServer} from "node:net";
import {spawn} from "node:child_process";
import {mkdtemp,writeFile,readFile,rm,readdir} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash,randomBytes} from "node:crypto";
import {chromium} from "playwright";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {playwrightDeploymentPreflight} from "../cert-verify/deployment_config.mjs";
import {addMember} from "../cert-verify/members_cli.mjs";

async function freePort(){
 const server=createServer();
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const {port}=server.address();
 await new Promise(resolve=>server.close(resolve));
 return port;
}
const listen=(server,port)=>new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const owned=async pid=>{
 const names=(await readdir("/dev/shm").catch(()=>[])).filter(name=>/^isoc-playwright-/.test(name));
 const mine=[];
 for(const name of names){
  const marker=await readFile(join("/dev/shm",name,".isoc-owner"),"utf8").catch(()=>"");
  if(marker.startsWith(pid+" "))mine.push(name);
 }
 return mine;
};

test("two members connect at once to different DPs, stay isolated, and each refused hand-back is fully cleaned up",{timeout:180000},async t=>{
 const [gatewayPort,frontPort,dpPortA,dpPortB]=[await freePort(),await freePort(),await freePort(),await freePort()];
 const dpA=await createRelayCertificate(),dpB=await createRelayCertificate(),front=await createRelayCertificate();
 const origin="https://127.0.0.1:"+frontPort;
 const config={version:1,mode:"central",resource:origin+"/mcp",redirects:["https://client.example.invalid/callback"],port:gatewayPort,maxSessions:10,rustProfile:"debug"};
 if(!(await playwrightDeploymentPreflight(config)).prerequisites_ready)return t.skip("native runtime prerequisites are not installed here");
 const dir=await mkdtemp(join(tmpdir(),"isoc-service-"));
 let child,browser,out="",err="";
 const servers=[];
 const hits={A:0,B:0};
 try{
  const synthetic=(cert,label)=>https.createServer({key:cert.key,cert:cert.cert},(req,res)=>{
   hits[label]++;
   if(req.url==="/auth/is_authenticated")return res.writeHead(200,{"content-type":"application/json"}).end(JSON.stringify({isAuthenticated:false}));
   if(req.url==="/"||req.url==="/login")return res.writeHead(200,{"content-type":"text/html"}).end(
    '<!doctype html><title>Synthetic DP '+label+'</title><body style="margin:0"><button style="position:fixed;inset:0;font-size:40px">Synthetic DP '+label+' sign in</button></body>');
   return res.writeHead(403,{"content-type":"application/json"}).end("{}");
  });
  const dpServerA=synthetic(dpA,"A"),dpServerB=synthetic(dpB,"B");
  await listen(dpServerA,dpPortA);await listen(dpServerB,dpPortB);servers.push(dpServerA,dpServerB);
  const frontServer=https.createServer({key:front.key,cert:front.cert},(req,res)=>{
   const headers={...req.headers,host:"127.0.0.1:"+gatewayPort};
   delete headers["x-forwarded-for"];
   const upstream=http.request({host:"127.0.0.1",port:gatewayPort,method:req.method,path:req.url,headers},answer=>{res.writeHead(answer.statusCode,answer.headers);answer.pipe(res);});
   upstream.on("error",()=>{res.writeHead(502).end();});
   req.pipe(upstream);
  });
  await listen(frontServer,frontPort);servers.push(frontServer);

  // Operator: one independent invitation per member and a DP destination policy (no shared secret).
  const rosterPath=join(dir,"members.json");
  const alice=await addMember(rosterPath,"alice"),bob=await addMember(rosterPath,"bob");
  const roster=JSON.parse(await readFile(rosterPath,"utf8"));
  roster.dp={allowCidrs:["127.0.0.0/8"],approvedPins:{["127.0.0.1:"+dpPortA]:"sha256//"+dpA.pin,["127.0.0.1:"+dpPortB]:"sha256//"+dpB.pin}};
  roster.captureSurfaces=["dashboard"];
  await writeFile(rosterPath,JSON.stringify(roster),{mode:0o600});
  await writeFile(join(dir,"deployment.json"),JSON.stringify(config));
  const script=fileURLToPath(new URL("../cert-verify/launcher.mjs",import.meta.url));
  child=spawn(process.execPath,[script,"--config",join(dir,"deployment.json"),"--members-file",rosterPath],{stdio:["ignore","pipe","pipe"]});
  child.stdout.on("data",chunk=>{out+=chunk;});child.stderr.on("data",chunk=>{err+=chunk;});
  const exited=new Promise(resolve=>child.once("exit",(code,signal)=>resolve({code,signal})));
  for(let attempt=0;attempt<100&&!out.includes('"event":"started"');attempt++)await pause(100);
  assert.ok(out.includes('"event":"started"'),err||out);
  assert.match(out,/"mode":"central".*"max_sessions":10/);

  const registered=await new Promise((resolve,reject)=>{
   const body=JSON.stringify({client_name:"service-test",redirect_uris:[config.redirects[0]],token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]});
   const req=https.request({host:"127.0.0.1",port:frontPort,method:"POST",path:"/register",rejectUnauthorized:false,headers:{"content-type":"application/json","content-length":Buffer.byteLength(body)}},res=>{
    const chunks=[];res.on("data",chunk=>chunks.push(chunk));res.on("end",()=>resolve({status:res.statusCode,body:Buffer.concat(chunks).toString()}));
   });
   req.on("error",reject);req.end(body);
  });
  assert.equal(registered.status,201,registered.body);
  const clientId=JSON.parse(registered.body).client_id;

  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+front.pin]});
  const member=async(name,invitation,dpPort,account)=>{
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   const state={name,context,callbackUrl:null};
   context.on("response",response=>{if(response.status()===302&&new URL(response.url()).pathname==="/authorize")state.callbackUrl=response.headers().location??null;});
   state.console=await context.newPage();
   // Connecting before signing in is refused with guidance, not a consent page.
   const early=await state.console.goto(origin+"/authorize?"+new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],code_challenge:createHash("sha256").update(randomBytes(32)).digest("base64url"),code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:name}));
   assert.equal(early.status(),401);
   await state.console.goto(origin+"/native-login/member/");
   await state.console.locator("input[name=member]").fill(name);
   await state.console.locator("input[name=code]").fill(invitation);
   await state.console.getByRole("button",{name:"Sign in"}).click();
   await state.console.getByRole("heading",{name:"Signed in as "+name}).waitFor({timeout:10000});
   await state.console.locator("input[name=address]").fill("127.0.0.1:"+dpPort);
   await state.console.locator("input[name=account]").fill(account);
   await state.console.getByRole("button",{name:"Save"}).click();
   await state.console.getByText(account,{exact:false}).first().waitFor({timeout:15000});
   return state;
  };
  // Wrong invitation never signs in.
  const intruder=await browser.newContext({serviceWorkers:"block"});
  const intruderPage=await intruder.newPage();
  await intruderPage.goto(origin+"/native-login/member/");
  await intruderPage.locator("input[name=member]").fill("alice");
  await intruderPage.locator("input[name=code]").fill(bob.invitation);
  await intruderPage.getByRole("button",{name:"Sign in"}).click();
  assert.equal(await intruderPage.getByRole("heading",{name:/Signed in as/}).count(),0);
  await intruder.close();

  const [a,b]=await Promise.all([member("alice",alice.invitation,dpPortA,"alice-dp"),member("bob",bob.invitation,dpPortB,"bob-dp")]);

  // Each member approves their own connection at the same time.
  const approve=async state=>{
   const page=await state.context.newPage();
   const args=new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],
    code_challenge:createHash("sha256").update(randomBytes(32)).digest("base64url"),code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:state.name});
   await page.goto(origin+"/authorize?"+args);
   await page.locator("button[value=approve]").click({noWaitAfter:true});
   state.consent=page;
  };
  await Promise.all([approve(a),approve(b)]);

  const linkOf=async state=>{
   const link=state.console.getByRole("link",{name:"Open trusted login 1"});
   await link.waitFor({timeout:60000});
   return {link,href:await link.getAttribute("href")};
  };
  const [aliceLink,bobLink]=await Promise.all([linkOf(a),linkOf(b)]);
  assert.notEqual(aliceLink.href,bobLink.href);
  // Each console lists only its own link.
  assert.equal(await a.console.getByRole("link",{name:/Open trusted login/}).count(),1);
  assert.equal(await b.console.getByRole("link",{name:/Open trusted login/}).count(),1);
  assert.ok(!(await a.console.content()).includes(bobLink.href.split("/").filter(Boolean).at(-1)));
  assert.equal((await owned(child.pid)).length,2,"one private browser per member");

  // A member cannot open another member's login viewer.
  const foreign=await b.context.newPage();
  const denied=await foreign.goto(aliceLink.href);
  assert.ok(denied.status()>=400,"foreign viewer must be refused, got "+denied.status());
  assert.equal(await foreign.locator("#screen").count(),0);
  await foreign.close();

  // Each member reaches their own DP through their own viewer.
  const view=async(state,link)=>{
   await Promise.all([state.console.waitForURL(/\/native-login\/[0-9a-f-]{36}\/$/),link.link.click()]);
   await state.console.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:30000});
  };
  await Promise.all([view(a,aliceLink),view(b,bobLink)]);
  assert.ok(hits.A>0&&hits.B>0,"each member's browser reached their own DP");

  // Hand-back without a real DP identity is refused for each member independently.
  const handBack=async state=>{
   await state.console.getByRole("button",{name:"Return control"}).click();
   await state.console.waitForFunction(()=>{const text=document.getElementById("status").textContent;return text&&text!=="Returning control…";},null,{timeout:30000});
   assert.equal(await state.console.locator("#status").innerText(),"Native sign-in could not be verified. Reconnect from your assistant.");
   for(let attempt=0;attempt<300&&!state.callbackUrl;attempt++)await pause(200);
   assert.ok(state.callbackUrl,state.name+" authorization ended");
   const callback=new URL(state.callbackUrl);
   assert.equal(callback.searchParams.get("state"),state.name);
   assert.equal(callback.searchParams.has("code"),false);
   assert.ok(callback.searchParams.has("error"));
  };
  await Promise.all([handBack(a),handBack(b)]);
  for(let attempt=0;attempt<50&&(await owned(child.pid)).length;attempt++)await pause(200);
  assert.deepEqual(await owned(child.pid),[]);

  // Capacity was returned: the same members can start again.
  await Promise.all([approve(a),approve(b)]);
  await Promise.all([a.console.goto(origin+"/native-login/member/"),b.console.goto(origin+"/native-login/member/")]);
  await Promise.all([linkOf(a),linkOf(b)]);

  child.kill("SIGTERM");
  assert.deepEqual(await Promise.race([exited,new Promise((_,reject)=>setTimeout(()=>reject(Error("service did not stop")),30000))]),{code:0,signal:null});
  assert.deepEqual(await owned(child.pid),[]);
  for(const secret of [alice.invitation,bob.invitation])assert.ok(!out.includes(secret)&&!err.includes(secret));
 }finally{
  if(child&&child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");
  await browser?.close();
  for(const server of servers)await new Promise(resolve=>{server.closeAllConnections?.();server.close(resolve);});
  await rm(dir,{recursive:true,force:true});
 }
});
