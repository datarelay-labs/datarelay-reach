// D09 service path on the real stack: the real launcher (service), the real Gateway, real Playwright bindings and real
// Chromium "member" browsers with separate cookie jars, against a synthetic HTTPS web application. One Browser profile
// serves every target. It checks per-member isolation (own sessions, artifacts and viewer links; a foreign member is
// refused), original PNG delivery with SHA-256 integrity, the connection cap and slot recovery, member removal, idle
// disposal and cleanup. A real product login is NOT exercised here.
import {errorContract} from "../mcp/error_contract.mjs";
import {waitForSettledPicture} from "./viewer_settle.mjs";
import {freePorts} from "./free_ports.mjs";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import http from "node:http";
import net,{createServer} from "node:net";
import {execFileSync,spawn} from "node:child_process";
import {mkdtemp,writeFile,readFile,rm,readdir} from "node:fs/promises";
import {readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash,randomBytes,randomUUID} from "node:crypto";
import {chromium} from "playwright";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {playwrightDeploymentPreflight} from "../cert-verify/deployment_config.mjs";
import {startServiceLauncher} from "../cert-verify/launcher.mjs";
import {openConfiguredPlaywrightRuntime} from "../cert-verify/deployment_config.mjs";
import {browserRead,buildDigest} from "./read_catalog.mjs";
import {createPlaywrightController} from "../cert-verify/playwright_controller.mjs";
import {openNativeRuntime} from "../cert-verify/runtime_service.mjs";
import {startApp} from "./generic_fixture_app.mjs";
import {fixtureMcpPostHeaders} from "./service_fixture_http.mjs";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {addMember,removeMember} from "../cert-verify/members_cli.mjs";

const listen=(server,port)=>new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const owned=async(pid,{root="/dev/shm",prefix="isoc-playwright-"}={})=>{
 const names=(await readdir(root).catch(()=>[])).filter(name=>name.startsWith(prefix));
 const mine=[];
 for(const name of names){
  const marker=await readFile(join(root,name,".isoc-owner"),"utf8").catch(()=>"");
  if(marker.startsWith(pid+" "))mine.push(name);
 }
 return mine;
};

function memorySnapshot(pid){
 const rows=execFileSync("ps",["-eo","pid=,ppid=,rss="],{encoding:"utf8"})
  .trim().split("\n").map(line=>line.trim().split(/\s+/u).map(Number));
 const tree=new Set([pid]);
 let previous;
 do{
  previous=tree.size;
  for(const [processId,parent] of rows)if(tree.has(parent))tree.add(processId);
 }while(tree.size!==previous);
 const swapKiB=[...tree].reduce((total,id)=>{
  try{return total+Number(/^VmSwap:\s+(\d+)/mu.exec(readFileSync("/proc/"+id+"/status","utf8"))?.[1]??0);}
  catch{return total;}
 },0);
 return {processes:tree.size,rssKiB:rows.reduce((total,[processId,,rss])=>total+(tree.has(processId)?rss:0),0),swapKiB};
}

function percentiles(samples){
 const sorted=[...samples].sort((a,b)=>a-b);
 return Object.fromEntries([50,95,99].map(rank=>["p"+rank,Math.round(sorted[Math.ceil(rank/100*sorted.length)-1])]));
}

async function runService(t,{authenticate=false,saturate=false,revoke=false,idle=false,genericTarget=false,openGeneric=false,transferRoundTrip=false,queuedReturn=false,wedgedRenderer=false,pendingSignIn=null,publicRoute=false,publicSites=false}={}){
 const [gatewayPort,frontPort,dpPortA,dpPortB,callbackPort]=
  [...await freePorts(5)];
 const dpA=await createRelayCertificate(),dpB=await createRelayCertificate(),front=await createRelayCertificate();
 const origin="https://127.0.0.1:"+frontPort;
 const redirect="https://client.example.invalid/callback";
 const callbackHost=new URL(redirect).hostname;
 const config={version:1,mode:"central",runtime_metrics_interval_ms:0,resource:origin+"/mcp",redirects:[redirect],port:gatewayPort,maxSessions:10,...(genericTarget?{maxConnectionsPerMember:1}:{}),rustProfile:"debug"};
 const readiness=await playwrightDeploymentPreflight(config);
 if(!readiness.prerequisites_ready){
  assert.notEqual(process.env.ISOC_POLICY_FIXTURE_REQUIRED,"1",JSON.stringify(readiness));
  return t.skip("native runtime prerequisites are not installed here");
 }
 const dir=await mkdtemp(join(tmpdir(),"isoc-service-"));
 let child,browser,service,genericApp,out="",err="";
 const servers=[];
 const targets=[];
 const browserOperationTimeoutMs=3000;
 const hits={A:0,B:0},loggedIn=new Set();
 const viewerStreams=new Set();
 const upstreamFailures=new Map();
 const mcpTraffic={received:0,finished:0,client_close_requested:0,client_closed_early:0,gateway_response_aborted:0};
 let stage="setup";
 let viewerBytes=0;
 const users=["alice","bob",...(saturate?Array.from({length:9},(_,index)=>"member-"+(index+3)):[])]
  .map((name,index)=>({name,account:name+"-dp",label:index%2===0?"A":"B"}));
 const build="synthetic-d09-service-build";
 const digest=createHash("sha256").update(build).digest("hex");
 try{
  genericApp=await startApp("a",undefined,{signIn:true});
  const frontServer=https.createServer({key:front.key,cert:front.cert},(req,res)=>{
   const headers={...req.headers,host:"127.0.0.1:"+gatewayPort};
   delete headers["x-forwarded-for"];
   const trackMcp=req.method==="POST"&&req.url==="/mcp";
   const freshClientSocket=saturate&&trackMcp&&req.headers.connection==="close";
   if(freshClientSocket){
    mcpTraffic.client_close_requested++;
    delete headers.connection;
   }
   if(trackMcp)mcpTraffic.received++;
   const upstream=http.request({host:"127.0.0.1",port:gatewayPort,method:req.method,path:req.url,headers},answer=>{
    if(freshClientSocket){
     const responseHeaders={...answer.headers,connection:"close"};
     delete responseHeaders["keep-alive"];
     res.writeHead(answer.statusCode,responseHeaders);
    }else res.writeHead(answer.statusCode,answer.headers);
    answer.once("aborted",()=>{if(trackMcp)mcpTraffic.gateway_response_aborted++;});
    answer.once("error",()=>{if(!res.destroyed)res.destroy();});
    if(saturate&&answer.statusCode===200&&/^\/native-login\/[a-f0-9-]+\/stream$/u.test(req.url)){
     viewerStreams.add(res);
     res.once("close",()=>viewerStreams.delete(res));
     answer.on("data",chunk=>{viewerBytes+=chunk.length;});
    }
    answer.pipe(res);
   });
   res.once("finish",()=>{if(trackMcp)mcpTraffic.finished++;});
   res.once("close",()=>{
    if(trackMcp&&!res.writableFinished)mcpTraffic.client_closed_early++;
    upstream.destroy();
   });
   upstream.on("error",error=>{
    if(!res.destroyed){
     const route=["/register","/token","/mcp","/authorize"].includes(req.url)?req.url:
      req.url.startsWith("/native-login/")?"viewer":"other";
     const code=/^[A-Z0-9_]+$/u.test(error.code??"")?error.code:"UNKNOWN";
     const key=route+":"+code+":"+(upstream.reusedSocket?"reused":"fresh");
     upstreamFailures.set(key,(upstreamFailures.get(key)??0)+1);
    }
    if(!res.headersSent&&!res.destroyed)res.writeHead(502).end();
   });
   req.pipe(upstream);
  });
  await listen(frontServer,frontPort);servers.push(frontServer);
  {
   const clientCallback=https.createServer({key:front.key,cert:front.cert},(req,res)=>{
    const callback=req.method==="GET"&&req.headers.host===callbackHost&&new URL(req.url,redirect).pathname==="/callback";
    res.writeHead(callback?200:404,{"Content-Type":"text/plain","Cache-Control":"no-store"});
    res.end(callback?"Fixture OAuth callback":"Unknown callback");
   });
   await listen(clientCallback,callbackPort);servers.push(clientCallback);
  }

  // Operator: one independent invitation per member and a DP destination policy (no shared secret).
  const rosterPath=join(dir,"members.json");
  for(const user of users)user.invitation=(await addMember(rosterPath,user.name)).invitation;
  const [alice,bob]=users;
  const roster=JSON.parse(await readFile(rosterPath,"utf8"));
  roster.dp={allowCidrs:["127.0.0.0/8"],approvedPins:{["127.0.0.1:"+dpPortA]:"sha256//"+dpA.pin,["127.0.0.1:"+dpPortB]:"sha256//"+dpB.pin}};
  // openGeneric: no operator registration of the app at all. The synthetic app has a private key, so its pin comes through the
  // independent dp.approvedPins mechanism that site_add already honors; a public-CA app would need nothing.
  if(genericApp&&!openGeneric)roster.genericTargets=[{origin:genericApp.origin,pin:genericApp.pin}];
  if(genericApp&&openGeneric)roster.dp.approvedPins["127.0.0.1:"+new URL(genericApp.origin).port]=genericApp.pin;
  roster.captureSurfaces=["dashboard"];
  await writeFile(rosterPath,JSON.stringify(roster),{mode:0o600});
  await writeFile(join(dir,"deployment.json"),JSON.stringify(config));
  const script=fileURLToPath(new URL("../cert-verify/launcher.mjs",import.meta.url));
  let exited,exitCode,handle;
  const captured=Promise.withResolvers(), releaseApproval=Promise.withResolvers();
  if(authenticate){
   const processHandle=handle=new EventEmitter();
   processHandle.exit=code=>{exitCode=code;};
   service=await startServiceLauncher({configPath:join(dir,"deployment.json"),membersPath:rosterPath,...(idle?{idleTtlMs:8000}:{}),
    processHandle,log:line=>{out+=line+"\n";},openRuntime:(raw,{ownerChannel,onDiagnostic})=>{
     const channel={...ownerChannel};
     if(!queuedReturn){
      channel.openBinding=options=>openPlaywrightBinding({...options,attachHuman:async info=>{
       targets.push(info.page);
       return options.attachHuman(info);
      }});
     }
     return openConfiguredPlaywrightRuntime(raw,{onDiagnostic,ownerChannel:channel,
      ...(wedgedRenderer?{browserOperationTimeoutMs}:{})});
    }});
  }else throw Error("every service scenario authenticates");
  const pid=child?.pid??process.pid;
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

  const chromiumArgs=["--no-proxy-server","--ignore-certificate-errors-spki-list="+front.pin];
  // Playwright routing skips redirected requests. Resolve the OAuth callback inside Chromium.
  chromiumArgs.push("--host-resolver-rules=MAP "+callbackHost+" 127.0.0.1:"+callbackPort);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:chromiumArgs});
  const member=async({name,invitation,label,account})=>{
   const dpPort=label==="A"?dpPortA:dpPortB;
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   if(saturate)await context.addInitScript(()=>{
    if(!/^\/native-login\/[a-f0-9-]+\/$/u.test(location.pathname))return;
    const observer=new MutationObserver(()=>{
     if(document.getElementById("screen")?.naturalWidth>0){
      performance.mark("fixture-first-viewer-frame");
      observer.disconnect();
     }
    });
    observer.observe(document,{subtree:true,childList:true});
   });
   const state={name,account,label,context,callbackUrl:null,callbackRequestUrl:null};
   context.on("request",request=>{
    const url=new URL(request.url());
    if(request.isNavigationRequest()&&request.method()==="GET"&&url.origin+url.pathname===redirect){
     state.callbackRequestUrl=url.href;
    }
   });
   context.on("response",response=>{if(response.status()===302&&new URL(response.url()).pathname==="/authorize"){const target=response.headers().location??"";if(target&&!target.startsWith(origin))state.callbackUrl=target;}});
   state.console=await context.newPage();
   // Universal consent resumes at sign-in.
   const resume=authenticate&&name==="alice";
   const resumeWithoutProfile=resume;
   const verifier=randomBytes(32).toString("base64url");
   const early=await state.console.goto(origin+"/authorize?"+new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:name}));
   assert.equal(early.status(),401);
   if(resume)await state.console.getByRole("link",{name:"the team sign-in page"}).click();
   else await state.console.goto(origin+"/native-login/member/");
   await state.console.locator("input[name=member]").fill(name);
   await state.console.locator("input[name=code]").fill(invitation);
   await state.console.getByRole("button",{name:"Sign in"}).click();
   const keepConsentOpen=async()=>{
    await state.console.getByRole("heading",{name:"Approve MCP connection"}).waitFor({timeout:15000});
    assert.doesNotMatch(await state.console.content(),new RegExp(invitation+"|"+account));
    state.resumed={page:state.console,verifier};
    state.console=await context.newPage();
    await state.console.goto(origin+"/native-login/member/");
   };
   if(resumeWithoutProfile)await keepConsentOpen();
   await state.console.getByRole("heading",{name:"Signed in as "+name}).waitFor({timeout:10000});
   if(resumeWithoutProfile){
    await state.console.getByRole("heading",{name:"Registered sites"}).waitFor({timeout:10000});
    assert.equal(await state.console.locator("input[name=origin]").count(),0,
     "O-02: OAuth consent opened before the member registered any site");
   }
   if(genericTarget){
    await state.console.locator("input[name=genericOrigin]").fill(genericApp.origin);
    await state.console.getByRole("button",{name:"Add web application"}).click();
    const saved=state.console.locator("input[name=origin]").first();
    await saved.waitFor({timeout:15000});
    assert.equal(await saved.inputValue(),genericApp.origin);
   }else{
    await state.console.locator("input[name=address]").fill("127.0.0.1:"+dpPort);
    await state.console.locator("input[name=account]").fill(account);
    await state.console.getByRole("button",{name:"Add DP",exact:true}).click();
   }
   if(!genericTarget)await state.console.getByText(account,{exact:false}).first().waitFor({timeout:15000});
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

  const members=await Promise.all((wedgedRenderer?[alice,bob]:[alice]).map(member));
  const [a,b]=members;
  const baseline=saturate?memorySnapshot(pid):null;

  // Each member approves their own connection at the same time.
  const approve=async state=>{
   if(state.resumed){
    const {page,verifier}=state.resumed;
    state.resumed=null;
    state.verifier=verifier;
    state.consent=page;
    await page.locator("button[value=approve]").click({noWaitAfter:true});
    return;
   }
   const page=await state.context.newPage();
   state.verifier=randomBytes(32).toString("base64url");
   state.callbackUrl=null;
   const args=new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],
    code_challenge:createHash("sha256").update(state.verifier).digest("base64url"),code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:state.name});
   await page.goto(origin+"/authorize?"+args);
   await page.locator("button[value=approve]").click({noWaitAfter:true});
   state.consent=page;
  };
  const connectMcp=async state=>{
   for(let attempt=0;attempt<100&&!state.callbackUrl;attempt++)await pause(100);
   const pathname=new URL(state.consent.url()).pathname.replace(/^\/native-login\/[a-f0-9-]+\/$/u,"/native-login/:lease/");
   assert.ok(state.callbackUrl,"authorization ended at "+pathname+" "+
    (out+err).split("\n").filter(line=>/"event":"(native_approval|consent_flight|consent_rejected)"/u.test(line)).slice(-8).join(" | "));
   const callback=new URL(state.callbackUrl);
   assert.equal(callback.origin+callback.pathname,redirect);
   assert.equal(callback.searchParams.get("state"),state.name);
   assert.equal(callback.searchParams.has("error"),false);
   assert.equal(callback.searchParams.get("iss"),origin);
   const code=callback.searchParams.get("code");
   assert.ok(code,"member consent issued an OAuth code");
   {
    await state.consent.waitForURL(callback.href);
    await state.consent.getByText("Fixture OAuth callback",{exact:true}).waitFor();
    assert.equal(state.callbackRequestUrl,callback.href);
   }

   const response=await state.context.request.post(origin+"/token",{ignoreHTTPSErrors:true,form:{
    grant_type:"authorization_code",client_id:clientId,code,code_verifier:state.verifier,
    redirect_uri:config.redirects[0],resource:config.resource}});
   assert.equal(response.status(),200);
   const tokens=await response.json();
   state.token=tokens.access_token;
   state.refreshToken=tokens.refresh_token;
   assert.ok(state.token);
   assert.ok(state.refreshToken);
   const init=await rpc(state,"initialize",{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"d09-fixture",version:"1"}},
    {sessionId:null});
   assert.equal(init.status(),200);
   state.sessionId=init.headers()["mcp-session-id"];
   assert.ok(state.sessionId);
   const ready=await rpc(state,"notifications/initialized",undefined,{notification:true});
   assert.equal(ready.status(),202);
  };
  const rpc=async(state,method,params,{sessionId=state.sessionId,notification=false}={})=>{
   try{
    return await state.context.request.post(origin+"/mcp",{ignoreHTTPSErrors:true,headers:{
     ...(saturate?fixtureMcpPostHeaders:{}),
     Authorization:"Bearer "+state.token,Accept:"application/json, text/event-stream",
     ...(sessionId?{"Mcp-Session-Id":sessionId,"MCP-Protocol-Version":"2025-06-18"}:{})
    },data:{jsonrpc:"2.0",...(!notification?{id:1}:{}),method,params}});
   }catch(error){
    const code=/\b(?:ECONNRESET|ECONNREFUSED|ETIMEDOUT|EPIPE)\b/u.exec(String(error.message))?.[0]??(error.name==="TimeoutError"||/\btimeout\b.*\bexceeded\b/iu.test(String(error.message))?"CLIENT_TIMEOUT":"REQUEST_FAILED");
    const operation=method==="tools/call"?params.name:method;
    throw Error("Fixture client MCP POST "+operation+" failed with "+code);
   }
  };
  const call=async(state,name,args)=>{
   if(!saturate)stage=name==="execute_operation"?name+" "+args.operation_id:name;
   const started=Date.now();
   const response=await rpc(state,"tools/call",{name,arguments:args});
   if(process.env.ISOC_TEST_TIMING){const key=name==="execute_operation"?name+" "+args.operation_id:name;const slot=(globalThis.__isocCallTimes??=new Map()).get(key)??{count:0,ms:0,max:0};const took=Date.now()-started;slot.count++;slot.ms+=took;slot.max=Math.max(slot.max,took);globalThis.__isocCallTimes.set(key,slot);}
   assert.equal(response.status(),200);
   const body=await response.json();
   assert.ok(body.result,JSON.stringify(body));
   return body.result;
  };
  let wedgedProfile;
  await Promise.all(members.slice(0,2).map(approve));


  const linkOf=async state=>{
   const link=state.console.getByRole("link",{name:"Open trusted login 1"});
   await link.waitFor({timeout:60000});
   return {link,href:await link.getAttribute("href")};
  };

  const parseTool=result=>JSON.parse(result.content[0].text);
  const targetOrigin=()=>genericApp.origin;

  const connectWithoutViewer=async states=>{
   const profiles=(await owned(pid)).sort();
   await Promise.all(states.map(connectMcp));
   for(const state of states){
    assert.equal(await (state.listing??state.console).getByRole("link",{name:/Open trusted login/}).count(),0);
    assert.equal(await state.consent.locator("#screen").count(),0);
   }
   assert.deepEqual((await owned(pid)).sort(),profiles,"consent and MCP initialization allocate no Chromium profile");
  };
  const requestViewer=async(state,siteOrigin)=>{
   const listed=parseTool(await call(state,"site_list",{}));
   assert.equal(listed.status,"OK");
   const site=listed.sites.find(site=>site.origin===siteOrigin);
   assert.ok(site,"the intended site is registered to "+state.name);
   assert.equal(site.auth_state,"none");
   assert.equal(site.active,false);
   const args={site_id:site.site_id,surface:"page",url:siteOrigin+"/"};
   const result=await call(state,"browser_navigate",args);
   const handoff=parseTool(result);
   assert.equal(result.isError,true);
   assert.equal(handoff.status,"AUTH_REQUIRED",JSON.stringify(handoff));
   assert.equal(handoff.site_id,site.site_id);
   const login=new URL(handoff.login_url);
   assert.equal(login.origin,origin);
   assert.equal(login.pathname,"/native-login/site-add");
   // The one stable link of the site, not a lease address or a single-use ticket; opening it prepares the viewer.
   assert.equal(login.searchParams.get("site_id"),site.site_id);
   assert.equal(login.searchParams.has("request"),false);
   return login.href;
  };
  const openViewer=async(state,siteOrigin,loginUrl)=>{
   const page=await state.context.newPage();
   // The link itself opens the target's sign-in viewer: no confirmation page and no button to press.
   assert.equal((await page.goto(loginUrl)).status(),200);
   assert.equal(await page.getByRole("button",{name:/Open native sign-in|Start native sign-in/}).count(),0);
   await view(state,page);
   // A web application shows the origin of its current sign-in tab, which may be its identity provider.
   assert.match(await page.locator("#bar #target,#bar #tab-origin").first().innerText(),/^https:\/\/\S+$/u,"the bar names the page being signed in to");
  };

  // Reviewed consent still opens a viewer in the consent tab. Registry-backed
  // consent returns to the client, and the first site navigation supplies a new handoff.
  const view=async(state,page=state.consent)=>{
   await page.waitForURL(/\/native-login\/[0-9a-f-]{36}\/$/,{timeout:60000});
   await page.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:30000});
   if(saturate)state.firstFrameMs=await page.evaluate(()=>performance.getEntriesByName("fixture-first-viewer-frame")[0]?.startTime);
   state.listing=state.console;state.console=page;
  };
  const initial=members.slice(0,2);
  {
   assert.deepEqual(await owned(pid),[],"no browser before the first member grants");
   await connectWithoutViewer(initial);
   const before={...hits},genericStarts=genericApp?.state.signedOutStarts??0;
   const links=await Promise.all(initial.map(state=>requestViewer(state,targetOrigin(state))));
   assert.deepEqual(await owned(pid),[],"tool handoffs require a member to open the viewer");
   if(b){
    assert.notEqual(links[0],links[1]);
    for(const [foreign,ownerLink] of [[b,links[0]],[a,links[1]]]){
     const denied=await foreign.context.request.get(ownerLink,{ignoreHTTPSErrors:true,maxRedirects:0});
     assert.ok(denied.status()>=400,"another member cannot open the sign-in request");
    }
   }
   await openViewer(a,targetOrigin(a),links[0]);
   if(wedgedRenderer){
    const profiles=await owned(pid);
    assert.equal(profiles.length,1);
    [wedgedProfile]=profiles;
   }

   if(pendingSignIn){
    // Converted from the product front-half flow: the viewer shows the real page, it is not an MCP credential, a cancelled
    // sign-in leaves no browser and no usable viewer, and stopping the service while a sign-in is pending cleans up.
    const viewerUrl=a.console.url();
    assert.ok(await a.console.evaluate(()=>document.getElementById("screen").naturalWidth)>=300,"the viewer shows the target page");
    assert.equal(await a.console.evaluate(()=>fetch("../../mcp",{method:"POST"}).then(r=>r.status)),401,"the viewer session is not an MCP credential");
    assert.equal((await owned(pid)).length,1);
    if(pendingSignIn==="shutdown"){
     assert.equal(await service.shutdown.stop("SIGTERM"),0);
     assert.deepEqual(await owned(pid),[]);
     assert.match(out,/"event":"shutdown","signal":"SIGTERM","exit_code":0/u);
     return;
    }
    await a.console.getByRole("button",{name:"Cancel sign-in"}).click();
    await a.console.locator("#notice").waitFor({state:"visible",timeout:30000});
    assert.equal(await a.console.locator("#notice-title").innerText(),"Sign-in cancelled");
    for(let attempt=0;attempt<50&&(await owned(pid)).length;attempt++)await pause(200);
    assert.deepEqual(await owned(pid),[],"no browser profile remains after the cancelled sign-in");
    const retired=await a.context.request.get(viewerUrl,{ignoreHTTPSErrors:true,maxRedirects:0});
    assert.ok(retired.status()>=400,"the cancelled viewer link is retired");
    const listed=parseTool(await call(a,"site_list",{}));
    assert.equal(listed.sites.find(site=>site.origin===genericApp.origin)?.active,false);
    // The member can sign in again with a fresh viewer.
    await openViewer(a,genericApp.origin,await requestViewer(a,genericApp.origin));
    assert.notEqual(a.console.url(),viewerUrl);
    assert.equal((await owned(pid)).length,1);
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.deepEqual(await owned(pid),[]);
    return;
   }
   if(b){
    await openViewer(b,targetOrigin(b),links[1]);
    assert.notEqual(a.console.url(),b.console.url());
    const foreign=await b.context.newPage();
    const denied=await foreign.goto(a.console.url());
    assert.ok(denied.status()>=400,"foreign viewer must be refused, got "+denied.status());
    assert.equal(await foreign.locator("#screen").count(),0);
    await foreign.close();
    assert.equal((await owned(pid)).length,2,"one private browser per member");
   }
  }

  if(authenticate){
   const returnViewer=async(state,button=state.console.getByRole("button",{name:"Return control",exact:true}))=>{
    const endpoint=new URL("return",state.console.url()).href;
    const [returned]=await Promise.all([
     state.console.waitForResponse(response=>response.url()===endpoint&&response.request().method()==="POST"),
     button.click()
    ]);
    assert.equal(returned.status(),204,"the viewer handed control back to MCP");
   };
   {
    const parse=result=>JSON.parse(result.content[0].text);
    const waitForFrame=async (color,state=a)=>{
     await state.console.waitForFunction(expected=>{
      const screen=document.getElementById("screen");
      if(!screen?.naturalWidth)return false;
      const canvas=new OffscreenCanvas(1,1),ctx=canvas.getContext("2d");
      ctx.drawImage(screen,screen.naturalWidth-4,screen.naturalHeight-4,1,1,0,0,1,1);
      return expected.every((value,i)=>Math.abs(value-ctx.getImageData(0,0,1,1).data[i])<12);
     },color,{timeout:15000});
    };
    const submit=async (value,state=a)=>{
     const screen=state.console.locator("#screen");
     await waitForSettledPicture(state.console);
     const {width,height,pageWidth,pageHeight}=await screen.evaluate(img=>({width:img.clientWidth,height:img.clientHeight,pageWidth:img.naturalWidth,pageHeight:img.naturalHeight}));
     // The picture is the page at the size the viewer asked for, so aim by page position: the fixture input centre is at (106,90).
     await screen.click({position:{x:106*width/pageWidth,y:90*height/pageHeight}});
     await state.console.keyboard.insertText(value);
     await state.console.keyboard.press("Enter");
    };
    if(wedgedRenderer){
     const observe=state=>call(state,"browser_observe",{view:"compact"}).then(parse);
     for(const state of [a,b]){
      await waitForFrame([64,96,128],state);
      await submit("fixture-password",state);
      await waitForFrame([128,64,96],state);
      await submit("314159",state);
      await waitForFrame([255,255,255],state);
      await returnViewer(state);
      assert.equal((await observe(state)).status,"OK");
     }
     // Retired DP-era coverage, now on generic sites: each member's artifacts and MCP session belong to that member alone,
     // and the delivered PNG is the original capture (SHA-256 of the delivered bytes equals the one the capture reported).
     for(const [owner,foreign] of [[a,b],[b,a]]){
      const capture=await call(owner,"browser_capture",{kind:"viewport"});
      assert.equal(capture.isError,false);
      const {id,uri,sha256}=parse(capture).data;
      const fetched=await call(owner,"artifact_fetch",{id});
      assert.equal(fetched.isError,false);
      const read=await rpc(owner,"resources/read",{uri});
      assert.equal(read.status(),200);
      const original=(await read.json()).result.contents[0].blob;
      assert.equal(fetched.content[0].resource.blob,original,"the fetch and the resource are the same bytes");
      const bytes=Buffer.from(original,"base64");
      assert.deepEqual([...bytes.subarray(0,8)],[137,80,78,71,13,10,26,10],"the delivered file is a PNG");
      assert.equal(createHash("sha256").update(bytes).digest("hex"),sha256,"the delivered bytes match the reported SHA-256");
      const deniedFetch=await call(foreign,"artifact_fetch",{id});
      assert.equal(deniedFetch.isError,true);
      assert.equal(parse(deniedFetch).status,"ARTIFACT_UNAVAILABLE");
      assert.ok(!deniedFetch.content[0].text.includes(parse(await call(owner,"auth_status",{})).site_id),"the denial names none of the owner's sites");
      const denial=(await (await rpc(foreign,"resources/read",{uri})).json()).error;
      assert.equal(denial.code,-32602);
      assert.match(denial.message,/Artifact unavailable$/u);
      assert.equal((await rpc(foreign,"resources/read",{uri},{sessionId:owner.sessionId})).status(),404,"another member's session id is not usable");
     }
     const matchesProfile=async()=>{
      const pids=await readdir("/proc");
      return (await Promise.all(pids.filter(value=>/^\d+$/u.test(value)).map(async value=>{
       const cmdline=await readFile("/proc/"+value+"/cmdline","utf8").catch(()=>"");
       return cmdline.split("\0").includes("--user-data-dir=/dev/shm/"+wedgedProfile)?value:null;
      }))).filter(Boolean);
     };
     const roots=await matchesProfile();
     assert.ok(roots.length>0,"the wedged user's Chromium exists before timeout");
     const descendants=new Set(roots.map(Number));
     const rows=execFileSync("ps",["-eo","pid=,ppid="],{encoding:"utf8"})
      .trim().split("\n").map(row=>row.trim().split(/\s+/u).map(Number));
     let previous;
     do{
      previous=descendants.size;
      for(const [id,parent] of rows)if(descendants.has(parent))descendants.add(id);
     }while(descendants.size!==previous);
     const processIdentity=async id=>{
      const stat=await readFile("/proc/"+id+"/stat","utf8").catch(()=>"");
      if(!stat)return null;
      const fields=stat.slice(stat.lastIndexOf(")")+2).split(" ");
      return fields[0]==="Z"?null:fields[19];
     };
     const processes=await Promise.all([...descendants].map(async id=>[id,await processIdentity(id)]));
     assert.equal(targets.length,2);
     await targets[0].evaluate(()=>{setTimeout(()=>{for(;;){}},0);});
     const {site_id,page_ids:[page_id]}=parse(await call(a,"auth_status",{}));
     assert.ok(site_id&&page_id);
     const started=performance.now();
     let settled=false;
     const timedOut=call(a,"browser_observe",{view:"compact"}).finally(()=>{settled=true;});
     await Promise.all([
      (async()=>{
       await pause(100);
       assert.equal((await observe(b)).status,"OK");
       assert.equal(settled,false,"the healthy user completed while the wedged user's operation was pending");
      })(),
      (async()=>{
       const result=await timedOut;
       assert.equal(result.isError,true);
       assert.deepEqual(parse(result),{status:"OPERATION_TIMEOUT",site_id,page_id,error:errorContract("OPERATION_TIMEOUT")});
       const elapsed=performance.now()-started;
       assert.ok(elapsed>=browserOperationTimeoutMs-100&&elapsed<browserOperationTimeoutMs+2500,
        "configured browser operation deadline, observed "+Math.round(elapsed)+" ms");
      })()
     ]);
     // A wedged renderer ends only that site; the grant stays so the member can re-authenticate it.
     const closedStatus=parse(await call(a,"auth_status",{}));
     assert.equal(closedStatus.state,"none");
     assert.equal(closedStatus.active,false);
     assert.equal(closedStatus.authenticated,false);
     assert.deepEqual(closedStatus.page_ids,[]);
     assert.equal(parse(await call(a,"artifact_list",{})).status,"ROUTE_UNAVAILABLE");
     const until=performance.now()+15000;
     while((await owned(pid)).includes(wedgedProfile)&&performance.now()<until)await pause(50);
     const remaining=await owned(pid);
     assert.equal(remaining.length,1,"only the healthy user's binding remains");
     assert.ok(!remaining.includes(wedgedProfile));
     assert.deepEqual(await matchesProfile(),[],"no Chromium process with the wedged profile remains");
     const surviving=await Promise.all(processes.map(async([id,identity])=>
      identity!==null&&identity===await processIdentity(id)?id:null));
     assert.deepEqual(surviving.filter(id=>id!==null),[],"no live Chromium descendant remains");
     assert.equal((await observe(b)).status,"OK");
     await requestViewer(a,genericApp.origin);
     assert.deepEqual(await owned(pid),remaining,"reauthentication waits for the member to open the viewer");
     return;
    }
    stage="generic password and MFA";
    await waitForFrame([64,96,128]);
    assert.equal(genericApp.state.signedOutStarts,1);
    await submit("fixture-password");
    await waitForFrame([128,64,96]);
    if(queuedReturn){
     const held=Promise.withResolvers(),release=Promise.withResolvers();
     let returns=0;
     await a.console.route("**/native-login/*/return",route=>{
      returns++;
      return route.continue();
     });
     await a.console.route("**/native-login/*/input",async route=>{
      const {kind,text,key}=route.request().postDataJSON();
      if(kind==="text"&&text==="314159"){
       held.resolve();
       await release.promise;
      }
      if(kind==="key"&&key==="Escape"){
       return route.continue({postData:JSON.stringify({kind,key:"UnrecognizedFixtureKey"})});
      }
      return route.continue();
     });
     const returnButton=a.console.getByRole("button",{name:"Return control",exact:true});
     const mfaPost=a.console.waitForRequest(request=>request.url().endsWith("/input")&&
      request.postDataJSON()?.text==="314159",{timeout:10000});
     const refused=a.console.waitForResponse(response=>response.url().endsWith("/input")&&response.status()===422,
      {timeout:15000});
     try{
      await submit("314159");
      await mfaPost;
      await held.promise;
      await a.console.keyboard.press("Escape");
      await returnButton.click();
      assert.equal(await returnButton.isDisabled(),true);
      assert.equal(returns,0);
      assert.equal(genericApp.state.completedSignIns??0,0);
     }finally{release.resolve();}
     await refused;
     const confirm=a.console.getByRole("button",{name:"Return control without that input",exact:true});
     await confirm.waitFor({timeout:10000});
     await waitForFrame([255,255,255]);
     assert.equal(genericApp.state.completedSignIns,1,"queued verification code and Enter arrived before hand-back");
     assert.equal(returns,0,"refused input requires an explicit decision");
     const pending=parse(await call(a,"auth_status",{}));
     assert.equal(pending.state,"login_required");
     assert.equal(pending.authenticated,false);
     assert.deepEqual(pending.page_ids,[],"no page is available to MCP before confirmation");
     await returnViewer(a,confirm);
     assert.equal(returns,1);
     assert.equal(parse(await call(a,"browser_observe",{view:"compact"})).status,"OK");
     return;
    }
    await submit("314159");
    await waitForFrame([255,255,255]);
    assert.equal(genericApp.state.completedSignIns,1);
    assert.equal(genericApp.state.signedInLoads,1);
    const viewerUrl=a.console.url();
    await returnViewer(a);
    for(const name of ["authenticate","auth_status"])
     assert.equal(parse(await call(a,name,{})).state,"ready");
    const snapshot=parse(await call(a,"browser_snapshot",{}));
    assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
    assert.ok(snapshot.data.items.some(item=>item.name==="Inventory"),JSON.stringify(snapshot));

    const profiles=await owned(pid);
    assert.equal(profiles.length,1);
    const priorGrant={...a};
    await approve(a);
    await connectWithoutViewer([a]);
    assert.equal((await rpc(priorGrant,"tools/list",{})).status(),401);
    assert.match(out,/"event":"native_approval","reason":"native_adopted"/u);
    assert.deepEqual(await owned(pid),profiles);
    assert.equal(genericApp.state.completedSignIns,1);

    const target={surface:"page",path:"/preferences"};
    assert.equal(parse(await call(a,"browser_navigate",target)).status,"OK");
    const observation=parse(await call(a,"browser_observe",{view:"interactive"}));
    assert.equal(observation.status,"OK",JSON.stringify(observation));
    const button=observation.data.items.find(item=>item.name==="Save preferences");
    assert.ok(button,JSON.stringify(observation));
    const action=parse(await call(a,"browser_act_ref",{kind:"click",revision:observation.data.revision,ref:button.ref}));
    assert.equal(action.status,"OK",JSON.stringify(action));
    assert.equal(action.data.outcome,"DISPATCHED");
    assert.equal(genericApp.state.preferencePosts,1);
    assert.ok(action.data.request_failures.some(item=>item.source==="upstream"&&item.status===403),JSON.stringify(action));
    const denied=parse(await call(a,"browser_snapshot",{}));
    assert.equal(denied.status,"OK",JSON.stringify(denied));
    assert.ok(denied.data.items.some(item=>item.name==="Only owners can save preferences"),JSON.stringify(denied));

    {
     // UB05: an original far above the chunk size is delivered through the default service in ordered, verified chunks.
     assert.equal(parse(await call(a,"browser_navigate",{surface:"page",path:"/noise"})).status,"OK");
     assert.equal(targets.length,1);
     const [targetPage]=targets,screenshot=targetPage.screenshot;
     const context=targetPage.context(),newSession=context.newCDPSession;
     let original,big;
     targetPage.screenshot=async function(options){
      const bytes=await screenshot.call(this,options);
      original=Buffer.from(bytes);
      return bytes;
     };
     // A resolution preset captures through CDP without resizing the page, so record that path as well.
     context.newCDPSession=async function(...args){
      const session=await newSession.apply(this,args),send=session.send;
      session.send=async function(method,params){
       const result=await send.call(this,method,params);
       if(method==="Page.captureScreenshot")original=Buffer.from(result.data,"base64");
       return result;
      };
      return session;
     };
     try{big=parse(await call(a,"browser_capture",{kind:"viewport",resolution:"fhd"}));}
     finally{targetPage.screenshot=screenshot;context.newCDPSession=newSession;}
     assert.equal(big.status,"OK",JSON.stringify(big));
     assert.ok(big.data.bytes>2*512*1024,"the capture is large enough to need chunks: "+big.data.bytes);
     const chunkSize=512*1024,parts=[];
     for(const offset of [big.data.bytes,big.data.bytes+1]){
      const denied=await call(a,"artifact_fetch",{id:big.data.id,offset});
      assert.equal(denied.isError,true);
      assert.deepEqual(denied.content.map(item=>item.type),["text"]);
      assert.deepEqual(parse(denied),{status:"INVALID_OFFSET",site_id:big.site_id,error:errorContract("INVALID_OFFSET")});
     }
     const captureSmall=()=>call(a,"browser_capture",{kind:"region",rect:{x:10,y:10,width:20,height:20}});
     for(let offset=0;offset<big.data.bytes;offset+=chunkSize){
      const result=await call(a,"artifact_fetch",offset===0?{id:big.data.id}:{id:big.data.id,offset});
      assert.equal(result.isError,false,JSON.stringify(result.content[1]??result.content[0]).slice(0,200));
      const bytes=Buffer.from(result.content[0].resource.blob,"base64"),info=JSON.parse(result.content[1].text);
      const length=Math.min(chunkSize,big.data.bytes-offset),complete=offset+length===big.data.bytes;
      assert.equal(bytes.length,length);
      assert.deepEqual([info.status,info.bytes,info.sha256,info.offset,info.length,info.next_offset,info.complete],
       ["OK",big.data.bytes,big.data.sha256,offset,length,complete?null:offset+length,complete]);
      assert.equal(info.chunk_sha256,createHash("sha256").update(bytes).digest("hex"));
      parts.push(bytes);
      if(offset===0){
       for(let index=0;index<7;index++)assert.equal(parse(await captureSmall()).status,"OK");
      }
      if(!complete)assert.equal(parse(await captureSmall()).status,"ARTIFACT_LIMIT","partial delivery must not free capacity");
     }
     const whole=Buffer.concat(parts);
     assert.ok(Buffer.isBuffer(original),"recorded the actual Chromium capture");
     assert.equal(whole.length,big.data.bytes);
     assert.ok(whole.equals(original),"reassembled bytes equal the original Chromium PNG");
     assert.equal(createHash("sha256").update(original).digest("hex"),big.data.sha256);
     assert.equal(parse(await captureSmall()).status,"OK","complete delivery makes room for a new capture");
     const evicted=await call(a,"artifact_fetch",{id:big.data.id});
     assert.equal(evicted.isError,true);
     const {expired_at,...expiry}=parse(evicted);
     assert.ok(Number.isFinite(Date.parse(expired_at)));
     assert.deepEqual(expiry,{status:"ARTIFACT_EXPIRED",message:"Capture it again.",error:errorContract("ARTIFACT_EXPIRED"),site_id:big.site_id});
    }
    const spoolDirs=()=>owned(pid,{root:process.env.ISOC_FILE_SPOOL_ROOT??"/dev/shm",prefix:"isoc-files-"});
    if(transferRoundTrip){
     assert.equal((await spoolDirs()).length,1);
     const bytes=Buffer.alloc(512*1024+17,0xa5);
     const sha256=createHash("sha256").update(bytes).digest("hex");
     const staging={upload_id:randomUUID(),name:"résumé packet.pcap",mime_type:"application/x-fixture-packet",
       total_bytes:bytes.length,sha256};
     const put=async(offset,chunk)=>parse(await call(a,"file_put",{...staging,offset,data_base64:chunk.toString("base64")}));
     const size=512*1024;
     assert.equal((await put(0,bytes.subarray(0,size))).data.next_offset,size);
     const staged=(await put(size,bytes.subarray(size))).data;
     assert.equal(staged.kind,"upload");
     assert.equal((await call(a,"artifact_list",{})).isError,false);
     const target={surface:"page",path:genericApp.cfg.base+"/transfer"};
     assert.equal(parse(await call(a,"browser_navigate",target)).status,"OK");
     const seen=parse(await call(a,"browser_observe",{view:"interactive"})).data;
     const file=seen.items.find(item=>item.role==="file"&&item.name==="Hidden file");
     const upload=parse(await call(a,"browser_act_ref",{revision:seen.revision,ref:file.ref,kind:"upload",file_ids:[staged.id]}));
     assert.equal(upload.status,"OK",JSON.stringify(upload));
     assert.deepEqual(genericApp.state.received,[{name:staging.name,mime_type:staging.mime_type,bytes:bytes.length,sha256}]);
     const received=[];
     for(const offset of [0,size]){
       const reply=await call(a,"artifact_fetch",{id:staged.id,offset});
       assert.equal(reply.isError,false);
       const chunk=Buffer.from(reply.content[0].resource.blob,"base64");
       const info=JSON.parse(reply.content[1].text);
       assert.equal(info.chunk_sha256,createHash("sha256").update(chunk).digest("hex"));
       assert.equal(info.sha256,sha256);
       assert.equal(info.complete,offset===size);
       received.push(chunk);
     }
     assert.deepEqual(Buffer.concat(received),bytes);
     // The client's retry after a lost response gets the same first chunk again.
     const retry=await call(a,"artifact_fetch",{id:staged.id,offset:0});
     assert.equal(retry.isError,false);
     assert.deepEqual(Buffer.from(retry.content[0].resource.blob,"base64"),received[0]);
     // Leave one partial transaction for logout to clean up.
     assert.equal((await put(0,bytes.subarray(0,size))).status,"OK");
    }
    if(publicRoute){
     // PC2: the flow of a real ChatGPT client. The public context is returned by Navigate and must stay usable by the
     // next call, even when the client refreshes its token, opens a new MCP session or ends the old one.
     const publicApp=http.createServer((request,response)=>{
      response.writeHead(200,{"Content-Type":"text/html; charset=utf-8"});
      response.end(request.url==="/next"?"<!doctype html><title>Public next</title><h1>Next page</h1><a href=\"/\">Back</a>":
       "<!doctype html><title>Public fixture</title><h1>Public page</h1><a href=\"/next\">Open next</a><button>Public action</button>");
     });
     servers.push(publicApp);
     const [publicPort]=await freePorts(1);
     await listen(publicApp,publicPort);
     // The public context never reaches a private address, so the fixture has a public one. Its connections end here.
     const publicAddress="8.8.4.4",connect=net.createConnection;
     net.createConnection=(options,...rest)=>connect(options?.host===publicAddress?{...options,host:"127.0.0.1"}:options,...rest);
     t.after(()=>{net.createConnection=connect;});
     const publicUrl="http://"+publicAddress+":"+publicPort+"/";
     const refused=parse(await call(a,"browser_navigate",{surface:"page",url:"http://127.0.0.1:"+publicPort+"/"}));
     assert.equal(refused.status,"FORBIDDEN","a public context reaches no loopback address, also when the operator allows the range for sites");
     assert.equal(refused.reason,"destination_not_permitted");
     const outcome=[];
     const step=async(label,run)=>{try{const value=await run();outcome.push([label,value]);return value;}catch(error){outcome.push([label,"THROWN "+String(error.message).slice(0,120)]);return null;}};
     const names=data=>data?.items?.map(item=>item.name)??[];
     const opened=parse(await call(a,"browser_navigate",{surface:"page",url:publicUrl}));
     assert.equal(opened.status,"OK",JSON.stringify(opened));
     assert.equal(opened.site_id,opened.context_id);
     const ids={site_id:opened.site_id,page_id:opened.page_id};
     const observeWith=async(argument=ids)=>{const result=parse(await call(a,"browser_observe",{view:"interactive",...argument}));return [result.status,names(result.data).includes("Public action")];};
     await step("observe in the same session",()=>observeWith());
     const refreshed=await a.context.request.post(origin+"/token",{ignoreHTTPSErrors:true,form:{
      grant_type:"refresh_token",client_id:clientId,refresh_token:a.refreshToken,resource:config.resource}});
     assert.equal(refreshed.status(),200);
     const rotated=await refreshed.json();
     a.token=rotated.access_token;a.refreshToken=rotated.refresh_token;
     await step("observe after a token refresh",()=>observeWith());
     const reconnect=async()=>{
      const init=await rpc(a,"initialize",{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"pc2-fixture",version:"1"}},{sessionId:null});
      if(init.status()!==200)throw Error("initialize "+init.status());
      a.sessionId=init.headers()["mcp-session-id"];
      assert.equal((await rpc(a,"notifications/initialized",undefined,{notification:true})).status(),202);
     };
     await step("new MCP session replaces the old one",reconnect);
     await step("observe in the replacement session",()=>observeWith());
     const ended=await a.context.request.delete(origin+"/mcp",{ignoreHTTPSErrors:true,headers:{
      Authorization:"Bearer "+a.token,"Mcp-Session-Id":a.sessionId,"MCP-Protocol-Version":"2025-06-18"}});
     outcome.push(["client ends its session",ended.status()]);
     await step("new MCP session after the old one ended",reconnect);
     await step("observe after an ended session",()=>observeWith());
     let captured;
     await step("capture by returned ids",async()=>{captured=parse(await call(a,"browser_capture",{kind:"viewport",resolution:"fhd",...ids}));return captured.status;});
     // The registered site is active here, as it is for a real client that also has a DP registered.
     await step("fetch the capture original",async()=>{
      const reply=await call(a,"artifact_fetch",{id:captured.data.id});
      return [reply.isError===true?"ERROR":"OK",reply.isError!==true&&Buffer.from(reply.content[0].resource.blob,"base64").subarray(1,4).toString()==="PNG"];
     });
     const link=parse(await call(a,"browser_observe",{view:"interactive",...ids})).data?.items?.find(item=>item.name==="Open next");
     await step("click a link by returned ids",async()=>{
      const current=parse(await call(a,"browser_observe",{view:"interactive",...ids}));
      const target=current.data?.items?.find(item=>item.name==="Open next");
      const result=parse(await call(a,"browser_act_ref",{kind:"click",revision:current.data.revision,ref:target.ref,...ids}));
      return result.status;
     });
     await step("batch navigates and observes the public page",async()=>{
      const result=parse(await call(a,"browser_batch",{steps:[{op:"navigate",args:{surface:"page",url:publicUrl}},{op:"observe",args:{view:"interactive"}}]}));
      return [result.status,result.site_id===ids.site_id,JSON.stringify(result).includes("Public action")];
     });
     assert.deepEqual(outcome,[
      ["observe in the same session",["OK",true]],
      ["observe after a token refresh",["OK",true]],
      ["new MCP session replaces the old one",undefined],
      ["observe in the replacement session",["OK",true]],
      ["client ends its session",200],
      ["new MCP session after the old one ended",undefined],
      ["observe after an ended session",["OK",true]],
      ["capture by returned ids","OK"],
      ["fetch the capture original",["OK",true]],
      ["click a link by returned ids","OK"],
      ["batch navigates and observes the public page",["OK",true,true]]
     ],JSON.stringify(outcome));
     assert.ok(link);
    }
    if(publicSites){
     // E2E-PUBLIC: the real service stack (launcher, OAuth, HTTP MCP, Chromium) against real public websites with the
     // same call chain a real client uses: Navigate -> Observe -> Act -> Observe -> Capture -> Artifact Fetch.
     const log=(...parts)=>console.error("E2EPUB",...parts.map(part=>typeof part==="string"?part:JSON.stringify(part)));
     const clip=(value,size=300)=>JSON.stringify(value)?.slice(0,size);
     const results=[];
     const observe=async(ids,view="interactive",extra={})=>parse(await call(a,"browser_observe",{view,...ids,...extra}));
     const act=async(ids,seen,item,kind,extra={})=>parse(await call(a,"browser_act_ref",{kind,revision:seen.data.revision,ref:item.ref,...ids,...extra}));
     const fetchOriginal=async id=>{
      const chunks=[];let info;
      for(let offset=0;;){
       const reply=await call(a,"artifact_fetch",{id,offset});
       if(reply.isError)return {error:clip(reply,200)};
       const chunk=Buffer.from(reply.content[0].resource.blob,"base64");
       info=JSON.parse(reply.content[1].text);chunks.push(chunk);offset+=chunk.length;
       if(info.complete)break;
      }
      return {bytes:Buffer.concat(chunks),info};
     };
     const captureAndFetch=async ids=>{
      const capture=parse(await call(a,"browser_capture",{kind:"viewport",resolution:"fhd",...ids}));
      const id=capture.data?.id??capture.data?.artifact_id;
      log("capture",clip(capture,500));
      if(capture.status!=="OK"||!id)return {capture:capture.status,fetched:false};
      const original=await fetchOriginal(id);
      if(original.error)return {capture:"OK",fetched:original.error};
      const png=original.bytes.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
      return {capture:"OK",fetched:true,png,bytes:original.bytes.length,
       sha256_matches:createHash("sha256").update(original.bytes).digest("hex")===original.info.sha256};
     };
     const textOf=value=>JSON.stringify(value??"").toLowerCase();
     const scenario=async(name,run)=>{
      const started=Date.now();
      try{const outcome=await run();results.push({name,ms:Date.now()-started,...outcome});}
      catch(error){results.push({name,ms:Date.now()-started,thrown:String(error.stack??error.message).slice(0,400)});}
      log("scenario",results.at(-1));
     };
     const open=async url=>{
      const nav=parse(await call(a,"browser_navigate",{surface:"page",url}));
      log("navigate",url,clip(nav,400));
      return {nav,ids:{site_id:nav.site_id,page_id:nav.page_id}};
     };

     await scenario("E2E-PUBLIC-01 example.com",async()=>{
      const {nav,ids}=await open("https://example.com/");
      const first=await observe(ids);log("observe",clip(first,700));
      const link=first.data?.items?.find(item=>/more information|learn more/i.test(item.name??""));
      const clicked=link?await act(ids,first,link,"click"):{status:"NO_LINK"};log("click",clip(clicked,300));
      const second=await observe(ids,"overview");log("overview",clip(second,500));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,clicked:clicked.status,after:second.status,...shot};
     });

     await scenario("E2E-PUBLIC-02 naver search",async()=>{
      const {nav,ids}=await open("https://www.naver.com/");
      const first=await observe(ids);log("observe",clip(first,900));
      const box=first.data?.items?.find(item=>["textbox","searchbox","combobox"].includes(item.role)&&/검색|search/i.test(item.name??"")) ??
       first.data?.items?.find(item=>["textbox","searchbox","combobox"].includes(item.role));
      const filled=box?await act(ids,first,box,"fill",{text:"Stellar Cyber"}):{status:"NO_SEARCH_BOX"};log("fill",clip(filled,300));
      // The fill changes the page, so press on a fresh observation of the same field.
      const again=await observe(ids);
      const same=again.data?.items?.find(item=>item.role===box?.role&&item.name===box?.name);
      const pressed=same?await act(ids,again,same,"press",{key:"Enter"}):{status:"NO_SEARCH_BOX"};log("press",clip(pressed,300));
      const second=await observe(ids,"overview");log("overview",clip(second,600));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,filled:filled.status,pressed:pressed.status,after:second.status,
       showsQuery:textOf(second).includes("stellar cyber"),...shot};
     });

     await scenario("E2E-PUBLIC-03 wikipedia network security",async()=>{
      const {nav,ids}=await open("https://en.wikipedia.org/wiki/Network_security");
      const content=await observe(ids,"content",{revision:undefined});log("content",clip(content,500));
      const first=await observe(ids);log("observe",clip(first,500));
      const link=first.data?.items?.find(item=>item.role==="link"&&/^(computer network|cryptography|firewall|authentication)/i.test(item.name??""));
      const clicked=link?await act(ids,first,link,"click"):{status:"NO_LINK"};log("click",clip(clicked,300));
      const second=await observe(ids,"overview");log("overview",clip(second,500));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,clicked:clicked.status,after:second.status,
       titled:textOf(content).includes("network security"),...shot};
     });

     await scenario("E2E-PUBLIC-04 github public repository",async()=>{
      const {nav,ids}=await open("https://github.com/octocat/Hello-World");
      const first=await observe(ids);log("observe",clip(first,900));
      const readme=first.data?.items?.find(item=>/^README/i.test(item.name??""));
      const clicked=readme?await act(ids,first,readme,"click"):{status:"NO_README"};log("click",clip(clicked,300));
      const second=await observe(ids);log("observe2",clip(second,900));
      const raw=second.data?.items?.find(item=>/download raw|^raw$/i.test(item.name??""));
      const downloaded=raw?await act(ids,second,raw,"download"):{status:"NO_RAW_LINK"};log("download",clip(downloaded,500));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,clicked:clicked.status,downloaded:downloaded.status,...shot};
     });

     console.error("E2EPUB-RESULT",JSON.stringify(results));
     // A step that did not succeed is a failed scenario. HTTP 200 from Navigate alone is not success.
     const expected={
      "E2E-PUBLIC-01 example.com":{clicked:"OK"},
      "E2E-PUBLIC-02 naver search":{filled:"OK",pressed:"OK",showsQuery:true},
      "E2E-PUBLIC-03 wikipedia network security":{clicked:"OK",titled:true},
      "E2E-PUBLIC-04 github public repository":{clicked:"OK"}
     };
     const failures=results.flatMap(result=>{
      const want={navigate:"OK",observed:"OK",after:undefined,capture:"OK",fetched:true,png:true,sha256_matches:true,...expected[result.name]};
      return Object.entries(want).filter(([key,value])=>value!==undefined&&result[key]!==value).map(([key,value])=>
       result.name+" "+key+": expected "+JSON.stringify(value)+", got "+JSON.stringify(result[key]));
     });
     assert.deepEqual(failures,[],JSON.stringify(results));
    }
    assert.equal(parse(await call(a,"logout",{})).status,"OK");
    const loggedOut=parse(await call(a,"auth_status",{}));
    assert.equal(loggedOut.state,"none");
    assert.equal(loggedOut.active,false);
    assert.equal(loggedOut.authenticated,false);
    assert.deepEqual(loggedOut.page_ids,[]);
    assert.equal(parse(await call(a,"artifact_list",{})).status,"ROUTE_UNAVAILABLE");
    if(transferRoundTrip)assert.deepEqual(await spoolDirs(),[]);
    assert.deepEqual(await owned(pid),[]);
    const revoked=await a.context.request.post(origin+"/revoke",{ignoreHTTPSErrors:true,headers:{Origin:origin},
     form:{client_id:clientId,token:a.refreshToken}});
    assert.equal(revoked.status(),200);
    if(transferRoundTrip)assert.deepEqual(await spoolDirs(),[]);
    assert.deepEqual(await owned(pid),[]);
    assert.equal((await rpc(a,"tools/list",{})).status(),401);
    const refresh=await a.context.request.post(origin+"/token",{ignoreHTTPSErrors:true,form:{
     grant_type:"refresh_token",client_id:clientId,refresh_token:a.refreshToken,resource:config.resource}});
    assert.equal(refresh.status(),400);
    assert.equal((await refresh.json()).error,"invalid_grant");
    const retired=await a.context.request.get(viewerUrl,{ignoreHTTPSErrors:true,maxRedirects:0});
    assert.ok(retired.status()>=400);
    const signedOutStarts=genericApp.state.signedOutStarts;
    a.console=a.listing;
    await approve(a);
    await connectWithoutViewer([a]);
    await openViewer(a,genericApp.origin,await requestViewer(a,genericApp.origin));
    await waitForFrame([64,96,128]);
    assert.ok(genericApp.state.signedOutStarts>signedOutStarts);
    assert.equal(genericApp.state.completedSignIns,1);
    assert.equal(service.runtime.stats().runtimeStarts,0);
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.deepEqual(await owned(pid),[]);
    return;
   }
  }

  throw Error("every service scenario authenticates against a generic web application and returns above");
 }catch(error){
  const relay=out.split("\n").filter(line=>line.startsWith('{"event":"browser_relay",')).slice(-6);
  t.diagnostic(JSON.stringify({stage,open_viewers:viewerStreams.size,mcp_traffic:mcpTraffic,
   upstream_failures:Object.fromEntries(upstreamFailures),relay}));
  throw error;
 }finally{
  if(child&&child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");
  service?.shutdown.dispose();
  await service?.runtime.close();
  await browser?.close();
  await genericApp?.close();
  for(const server of servers)await new Promise(resolve=>{server.closeAllConnections?.();server.close(resolve);});
  await rm(dir,{recursive:true,force:true});
 }
}
// O-14: the DP-specific Browser is gone, so the service-level tests below run against generic web applications.
// Where each retired DP-era service test's product behaviour is covered now:
//   member/artifact/session isolation, original PNG + SHA-256 -> C06 (two members: own artifact fetch and resource, foreign
//       fetch/read/session id refused, delivered bytes are a PNG whose SHA-256 equals the reported one), UB10 (chunked
//       original bytes), D09 generic target (viewer is per connection);
//   site registration and identity binding -> D09 generic target and UB12 two generic origins (registration, pin, sign-in),
//       bound_identity.test.mjs (account/tenant binding, 24 tests);
//   Native API reads and writes -> playwright_gateway.fixture.test.mjs (real Chromium, Native helpers, tenant scope, no
//       Browser tools on the Native carrier), native_read_batch.test.mjs, read_catalog.test.mjs (every operation's exact
//       request, tenant scope, read-back) and native_catalog_freeze.test.mjs (66 operations, SHA-256);
//   post-install Native configuration -> post_install_audit.test.mjs and the native_post_install_audit step of the
//       playwright_gateway fixture;
//   product_login_flow.fixture.test.mjs (front-half login, viewer is no MCP credential, Cancel sign-in, SIGTERM while pending)
//     -> the two pendingSignIn tests below; the DP identity-proof refusal and the pending-verification Return-control lock
//     went with the reviewed hand-back; viewer completion states stay covered by native_login_view.fixture.test.mjs;
//   the unreviewed-control denial after hand-back -> UB02 (dispatches an unseen control and shows the target's own denial);
//   reviewed read bundle, profile switch (DP<->generic), two DPs hand-back -> removed with the reviewed Browser: there is one
//       Browser profile. Multi-member execute_operation through the real OAuth service returns with the Native composition
//       onto universal sessions (API-D01..D06).
test("D09 a viewer is no MCP credential; Cancel sign-in retires it and the member can sign in again",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,pendingSignIn:"cancel"}));
test("D09 stopping the service while a sign-in is pending closes the binding and exits cleanly",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,pendingSignIn:"shutdown"}));
test("D09 generic target uses the viewer, adopts browser control, and cleans up on logout",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true}));
test("D09 generic target needs no genericTargets entry for the first connection and still reaches the viewer and cleans up",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,openGeneric:true}));
test("C04 default service flushes queued viewer input and asks before returning after a refusal",
 {timeout:120000},t=>runService(t,{authenticate:true,genericTarget:true,queuedReturn:true}));
test("C06 two members never see each other's artifacts or sessions, and a wedged renderer disposes only its own binding",
 {timeout:120000},t=>runService(t,{authenticate:true,genericTarget:true,wedgedRenderer:true}));
test("D09 ten simultaneous generic bindings refuse an eleventh and recover one slot",
 {timeout:240000},t=>runService(t,{authenticate:true,genericTarget:true,saturate:true}));
test("D09 removing a member and sending SIGHUP ends that member's running session immediately and leaves others alone",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,revoke:true}));
test("D09 idle real sessions are closed by the inactivity limit with logout and complete cleanup",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,idle:true}));

test("PC2 a public context stays usable across token refresh, MCP session replacement and an ended session, and routes inside a batch",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,publicRoute:true}));

test("E2E-PUBLIC real public websites through the real service stack",{timeout:600000,skip:process.env.ISOC_E2E_PUBLIC!=="1"},
 t=>runService(t,{authenticate:true,genericTarget:true,publicSites:true}));
test("UB10 universal service stages, attaches and fetches opaque chunks over MCP HTTP",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,transferRoundTrip:true}));

if(process.env.ISOC_TEST_TIMING)process.on("exit",()=>{
 const rows=[...(globalThis.__isocCallTimes??new Map())].sort((x,y)=>y[1].ms-x[1].ms);
 const total=rows.reduce((n,[,v])=>n+v.ms,0);
 console.error("CALL_TIMING total_ms="+total+" calls="+rows.reduce((n,[,v])=>n+v.count,0));
 for(const [key,v] of rows.slice(0,12))console.error("CALL_TIMING "+key+" n="+v.count+" ms="+v.ms+" max="+v.max);
});
