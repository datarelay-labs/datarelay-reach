import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {readdir,readFile} from "node:fs/promises";
import {ownerMarker,processStart} from "./browser_runtime_cleanup.mjs";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {createHash,X509Certificate} from "node:crypto";
import {browserRead,buildDigest} from "./read_catalog.mjs";
import {reviewedBrowserReads} from "./reviewed_browser_reads.mjs";
import {allowPlaywrightRequest,reviewedInitializationRead} from "./playwright_policy.mjs";

test("direct Playwright opens one pinned private page for the trusted login channel",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const requests=[],diagnostics=[];
 let finishScript,scriptSeen;
 const requestedScript=new Promise(resolve=>{scriptSeen=resolve;});
 const server=https.createServer({key,cert},(req,res)=>{
   requests.push(req.url);
   if(req.url==="/")res.writeHead(302,{location:"/login"}).end();
   else if(req.url==="/login")res.writeHead(200,{"content-type":"text/html"}).end(
     '<script defer src="/login-ready.js"></script><main>Fixture sign in</main>');
   else if(req.url==="/login-ready.js"){
     finishScript=()=>res.writeHead(200,{"content-type":"application/javascript"}).end("window.loginReady = true;");
     scriptSeen();
   }
   else res.writeHead(404).end();
 });
 // Other test files run concurrently and allocate their own profiles; only count ours (by owner PID).
 const ours=async()=>{
   const found=[];
   for(const name of (await readdir("/dev/shm")).filter(entry=>/^isoc-playwright-/.test(entry))){
     try{
       if((await readFile("/dev/shm/"+name+"/"+ownerMarker,"utf8")).split(" ")[0]===String(process.pid))found.push(name);
     }catch{}
   }
   return found;
 };
 let binding,page,closed=0,revocations=0,channelSignal;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:5000,sessionTtlMs:5000,
     allowRequest:({url,method,mode})=>mode==="HUMAN"&&method==="GET"&&["/","/login","/login-ready.js"].includes(url.pathname),
     onDiagnostic:event=>diagnostics.push(event),
     attachHuman:async input=>{
       ({page,signal:channelSignal}=input);
       assert.equal(page.url(),origin+"/login");
       assert.equal(await page.locator("main").textContent(),"Fixture sign in");
       return {revoke:async()=>{revocations++;return false;},close:async()=>{closed++;}};
     }});
   await requestedScript;
   assert.deepEqual(diagnostics.filter(event=>event.kind==="login_render").map(event=>event.reason),
     ["browser_started","document_committed","viewer_attached"]);
   assert.equal(await page.evaluate(()=>document.readyState),"interactive");
   finishScript();
   await page.waitForLoadState("domcontentloaded");
   assert.deepEqual(diagnostics.filter(event=>event.kind==="login_render").map(event=>event.reason),
     ["browser_started","document_committed","viewer_attached","dom_content_loaded"]);
   assert.ok(diagnostics.filter(event=>event.kind==="login_render").every(event=>Object.keys(event).sort().join(",")==="kind,ms,reason"));
   assert.deepEqual(await binding.proof.status(),{authenticated:false});
   assert.deepEqual(requests,["/","/login","/login-ready.js"]);
   const created=await ours();
   assert.equal(created.length,1);
   assert.equal((await readFile("/dev/shm/"+created[0]+"/"+ownerMarker,"utf8")).trim(),process.pid+" "+await processStart(process.pid));
   assert.equal(await binding.returnControl(),false);
   await binding.dispose();
   assert.equal(revocations,1);
   assert.equal(closed,1);
   assert.equal(channelSignal.aborted,true);
   assert.equal(page.isClosed(),true);
   assert.deepEqual(await ours(),[]);
   assert.deepEqual(await binding.proof.status(),{authenticated:false,binding_invalid:true});
 }finally{
   await binding?.dispose();
   server.closeAllConnections();
   if(server.listening)await new Promise(resolve=>server.close(resolve));
 }
});

test("G04 real Chromium binding recovers a denied initialization once before AI hand-back",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const build="synthetic-init-recovery-build",digest=createHash("sha256").update(build).digest("hex");
 let loggedIn=false,identityAvailable=false,logins=0,documents=0,reads=0,mutations=0,revoked=false;
 const generic={scripts:0,reads:0,posts:0,unexpected:0};
 const server=https.createServer({key,cert},(req,res)=>{
   const json=data=>res.writeHead(200,{"content-type":"application/json"}).end(JSON.stringify(data));
   if(req.url==="/")return res.writeHead(302,{location:"/login"}).end();
   if(req.url==="/login")return res.writeHead(200,{"content-type":"text/html"}).end('<main>Fixture sign in</main>');
   if(req.url==="/local/login/callback"&&req.method==="POST"){logins++;loggedIn=true;return res.writeHead(204).end();}
   if(req.url==="/auth/is_authenticated")return json({isAuthenticated:loggedIn});
   if(req.url==="/auth/build_hash")return json({data:build});
   if(req.url==="/auth/getcurrentuser"){
     if(!loggedIn||!identityAvailable)return res.writeHead(403).end("{}");
     return json({data:{name:"fixture",user_id:"fixture-user",user_role:"tenant",cust_id:"tenant-fixture",org_id:"org-fixture"}});
   }
   if(req.url==="/api/auth/logout"&&req.method==="POST"){loggedIn=false;return json({});}
   if(req.url==="/home"&&loggedIn){
     documents++;
     return res.writeHead(200,{"content-type":"text/html"}).end(`<main><h1 id="chart">Loading</h1></main>
      <script>window.loadChart=async()=>{const r=await fetch("/api/dashboard/chart-data",{method:"POST",headers:{"Content-Type":"application/json"},body:'{"chart":"fixture"}'});if(r.ok)document.querySelector("#chart").textContent="Chart "+(await r.json()).value;return r.status;};${documents>1?'window.loadChart();':''}</script>`);
   }
   if(req.url==="/api/dashboard/chart-data"&&req.method==="POST"&&loggedIn){reads++;return json({value:42});}
   if(req.url==="/api/unreviewed-effect"){mutations++;return json({});}
   if(req.url==="/dynamic/module-r2.bin"){generic.scripts++;return res.writeHead(200,{"content-type":"application/javascript"}).end("window.genericLoaded=true;");}
   if(req.url==="/generic/data?cust_id=tenant-fixture"){generic.reads++;return json({value:7});}
   if(req.url==="/generic/query"&&req.method==="POST"){generic.posts++;return json({value:8});}
   if(req.url?.startsWith("/generic/")){generic.unexpected++;return json({});}
   return res.writeHead(403).end("{}");
 });
 let binding,page,human;
 const events=[];
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   const hash=value=>createHash("sha256").update(value).digest("hex");
   const contracts=reviewedBrowserReads([{id:"ordinary-fixture",origin,pin:"sha256//"+pin,build_sha256:buildDigest,activation:"ordinary",
     reads:[{method:"GET",path:"/home",destination:"document"},
       {method:"GET",path:"/dynamic/module-r2.bin",destination:"script"},
       {method:"GET",path:"/generic/data",destination:"empty",query:"native_cust_id"},
       {method:"POST",path:"/generic/query",destination:"empty",content_type:"application/json",
        body_sha256:hash('{"query":"fixture"}'),tenant_sha256:hash("tenant-fixture")}]}]);
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"fixture",loginTtlMs:15000,sessionTtlMs:15000,reviewedReads:contracts,
     allowRequest:allowPlaywrightRequest,initializationRead:reviewedInitializationRead,onDiagnostic:e=>events.push(e),
     attachHuman:async info=>{
       human=info;page=info.page;
       // Test-only synthetic build substitution, as in the service fixture.
       const evaluate=page.evaluate.bind(page);
       page.evaluate=(fn,input)=>evaluate(fn,fn===browserRead?{...input,buildDigest:digest}:input);
       return {revoke:async()=>{revoked=true;return true;},close:async()=>{}};
     }});
   assert.equal(await page.evaluate(()=>fetch("/local/login/callback",{method:"POST"}).then(r=>r.status)),204);
   assert.equal(await human.ready(),false);
   await page.goto(origin+"/home");
   assert.equal(await page.evaluate(()=>window.loadChart()),403);
   assert.equal(await page.locator("#chart").textContent(),"Loading");
   assert.equal(await page.evaluate(()=>fetch("/api/unreviewed-effect",{method:"POST"}).then(r=>r.status)),403);
   identityAvailable=true;
   assert.equal(await human.ready(),true);
   const genericReads=()=>page.evaluate(async()=>{
     const data=await fetch("/generic/data?cust_id=tenant-fixture");
     const foreign=await fetch("/generic/data?cust_id=foreign");
     const post=body=>fetch("/generic/query",{method:"POST",headers:{"Content-Type":"application/json"},body});
     const query=await post('{"query":"fixture"}');
     const other=await post('{"query":"foreign"}');
     const script=await new Promise(resolve=>{
       const element=document.createElement("script");element.src="/dynamic/module-r2.bin";
       element.onload=()=>resolve(window.genericLoaded===true);element.onerror=()=>resolve(false);
       document.head.append(element);
     });
     return [data.status,foreign.status,query.status,other.status,script];
   });
   assert.deepEqual(await genericReads(),[200,403,200,403,true]);
   assert.deepEqual(generic,{scripts:1,reads:1,posts:1,unexpected:0});
   assert.equal(await human.returnControl(),true);
   assert.equal(revoked,true);
   await page.getByRole("heading",{name:"Chart 42"}).waitFor({timeout:5000});
   const ready=await binding.ui.ready({target:{surface:"dashboard"},witnesses:[{role:"heading",name:"Chart 42"}],wait_ms:1000});
   assert.equal(ready.data.state,"READY");
   assert.equal(ready.data.initialization_recovery,"REFRESHED");
   assert.deepEqual(await genericReads(),[200,403,200,403,true]);
   assert.deepEqual(generic,{scripts:2,reads:2,posts:2,unexpected:0});
   // Reading readiness drains recent failures. A repeated denial must still
   // be visible even though the journal intentionally deduplicates it.
   const pending={target:{surface:"dashboard"},witnesses:[{role:"heading",name:"Missing fixture witness"}],wait_ms:0};
   await binding.ui.ready(pending);
   for(let i=0;i<2;i++){
     assert.equal(await page.evaluate(()=>fetch("/api/unreviewed-effect",{method:"POST"}).then(r=>r.status)),403);
     const incomplete=await binding.ui.ready(pending);
     assert.notEqual(incomplete.data.state,"READY");
     assert.ok(incomplete.data.request_failures?.some(e=>e.mode==="AI"&&e.source==="policy"&&e.status===403));
     const denied=incomplete.data.blocked.find(e=>e.method==="POST");
     assert.ok(denied);
     assert.ok(events.some(e=>e.kind==="browser_request"&&e.mode==="AI"&&e.source==="policy"&&e.path===denied.path));
   }
   assert.equal(events.filter(e=>e.kind==="browser_request"&&e.mode==="AI"&&e.source==="policy"&&e.category==="effect"&&e.status===403&&e.path.startsWith("route:")).length,2);
   assert.equal(await human.returnControl(),true);
   assert.deepEqual([documents,logins,reads,mutations],[2,1,1,0]);
   assert.ok(events.some(e=>e.kind==="browser_request"&&e.source==="policy"&&e.mode==="HUMAN_AUTHENTICATED"&&e.status===403));
 }finally{
   await binding?.dispose();
   server.closeAllConnections();
   if(server.listening)await new Promise(resolve=>server.close(resolve));
 }
});

test("G01 real Chromium reports same-origin login script HTTP 522 separately from authentication",{timeout:15000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const hits=[];
 const server=https.createServer({key,cert},(req,res)=>{
   hits.push(req.url);
   if(req.url==="/")return res.writeHead(200,{"content-type":"text/html"}).end('<script defer src="/fixture-boot.js"></script><main>Loading</main>');
   if(req.url==="/fixture-boot.js")return res.writeHead(522).end();
   return res.writeHead(404).end();
 });
 let binding,human,returns=0;
 const events=[];
 try{
   await new Promise(r=>server.listen(0,"127.0.0.1",r));
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:8000,sessionTtlMs:8000,
     allowRequest:({url,method,mode})=>mode==="HUMAN"&&method==="GET"&&["/","/fixture-boot.js"].includes(url.pathname),
     loginRetryDelays:[100,100,100],
     onDiagnostic:e=>events.push(e),attachHuman:async info=>{human=info;return {revoke:async()=>{returns++;return false;},close:async()=>{}};}});
   await human.page.waitForLoadState("domcontentloaded");
   assert.ok(human.loadIssue());
   // Bounded automatic recovery: three reloads, then the failure stays visible.
   for(let i=0;i<50&&human.loadIssue()!==true;i++)await new Promise(r=>setTimeout(r,100));
   assert.equal(human.loadIssue(),true);
   assert.equal(await human.page.locator("main").innerText(),"Loading");
   assert.equal(await human.ready(),false);
   assert.equal(returns,0);
   await new Promise(r=>setTimeout(r,600));
   assert.equal(hits.filter(path=>path==="/fixture-boot.js").length,4);
   assert.equal(events.filter(e=>e.kind==="login_render"&&e.reason==="login_retry").length,3);
   assert.ok(events.some(e=>e.kind==="browser_request"&&e.source==="upstream"&&e.status===522&&e.destination==="script"));
 }finally{
   await binding?.dispose();server.closeAllConnections();await new Promise(r=>server.close(r));
 }
});

test("G01 login page recovers from a transient script HTTP 522 by reloading, without bypassing readiness",{timeout:20000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 let bootHits=0;
 const server=https.createServer({key,cert},(req,res)=>{
   if(req.url==="/")return res.writeHead(200,{"content-type":"text/html"}).end('<script defer src="/fixture-boot.js"></script><main>Loading</main>');
   if(req.url==="/fixture-boot.js"){
     if(++bootHits===1)return res.writeHead(522).end();
     return res.writeHead(200,{"content-type":"text/javascript"}).end('document.querySelector("main").innerHTML=\'<input type="password" aria-label="pw">\'');
   }
   return res.writeHead(404).end();
 });
 let binding,human;
 try{
   await new Promise(r=>server.listen(0,"127.0.0.1",r));
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:15000,sessionTtlMs:15000,
     loginRetryDelays:[100,100,100],
     allowRequest:({url,method,mode})=>mode==="HUMAN"&&method==="GET"&&["/","/fixture-boot.js"].includes(url.pathname),
     attachHuman:async info=>{human=info;return {revoke:async()=>false,close:async()=>{}};}});
   await human.page.locator("input[type=password]").waitFor({timeout:8000});
   assert.equal(bootHits,2);
   assert.equal(human.loadIssue(),false);
   assert.equal(await human.ready(),false);
 }finally{
   await binding?.dispose();server.closeAllConnections();await new Promise(r=>server.close(r));
 }
});

// Rev18 Universal Browser Core: with the universal profile the relay adds no path/method rule and the target's own
// response (here a 403 with its own body) reaches the page unchanged. The reviewed profile is the contrast.
async function relayProfile(policyProfile){
 const {key,cert,pin}=await createRelayCertificate();
 const seen=[];
 const server=https.createServer({key,cert},(req,res)=>{
   seen.push(req.method+" "+req.url);
   req.resume();
   if(req.url==="/")res.writeHead(200,{"content-type":"text/html"}).end("<main>App</main>");
   else if(req.url==="/api/unlisted/data")res.writeHead(200,{"content-type":"application/json"}).end('{"ok":true}');
   else if(req.url==="/api/unlisted/save"&&req.method==="POST")res.writeHead(200,{"content-type":"text/plain"}).end("saved");
   else if(req.url==="/api/forbidden")res.writeHead(403,{"content-type":"application/json"}).end('{"error":"native denial"}');
   else res.writeHead(404).end();
 });
 let binding,page;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:5000,sessionTtlMs:5000,policyProfile,
     allowRequest:({url,method,mode})=>mode==="HUMAN"&&method==="GET"&&url.pathname==="/",
     attachHuman:async input=>{page=input.page;return {revoke:async()=>false,close:async()=>{}};}});
   await page.waitForLoadState("domcontentloaded");
   const results=await page.evaluate(async()=>{
     const out=[];
     for(const [method,path] of [["GET","/api/unlisted/data"],["POST","/api/unlisted/save"],["GET","/api/forbidden"]]){
       const response=await fetch(path,{method,headers:method==="POST"?{"content-type":"application/json"}:{},body:method==="POST"?"{}":undefined});
       out.push([response.status,await response.text()]);
     }
     return out;
   });
   return {results,seen:seen.filter(entry=>entry.includes("/api/"))};
 }finally{
   await binding?.dispose();
   await new Promise(resolve=>server.close(resolve));
 }
}

test("universal profile passes unregistered requests and returns the target's denial unchanged",{timeout:30000},async()=>{
 const {results,seen}=await relayProfile("universal");
 assert.deepEqual(results,[[200,'{"ok":true}'],[200,"saved"],[403,'{"error":"native denial"}']]);
 assert.deepEqual(seen,["GET /api/unlisted/data","POST /api/unlisted/save","GET /api/forbidden"]);
});

test("reviewed profile (adapter regression) still refuses unregistered requests before they reach the target",{timeout:30000},async()=>{
 const {results,seen}=await relayProfile("reviewed");
 assert.deepEqual(results.map(item=>item[0]),[403,403,403]);
 assert.deepEqual(results.map(item=>item[1]),["","",""]);
 assert.deepEqual(seen,[]);
});

test("an unknown policy profile is refused",async()=>{
 const {pin}=await createRelayCertificate();
 await assert.rejects(()=>openPlaywrightBinding({origin:"https://127.0.0.1:1",pin:"sha256//"+pin,account:"a",loginTtlMs:1000,sessionTtlMs:1000,
   policyProfile:"allow-all",allowRequest:()=>false,attachHuman:async()=>({})}),/configuration required/);
});

test("D2 universal binding disposal after Chromium SIGKILL is clean and idempotent",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const server=https.createServer({key,cert},(_req,res)=>res.end("fixture"));
 let binding,main;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   binding=await openPlaywrightBinding({origin:"https://127.0.0.1:"+server.address().port,pin:"sha256//"+pin,
     connectAddress:"127.0.0.1",generic:true,policyProfile:"universal",allowRequest:()=>false,
     loginTtlMs:15000,sessionTtlMs:15000,attachHuman:async()=>({revoke:async()=>false,close:async()=>{}})});
   const profiles=await readdir("/dev/shm");
   const processes=await Promise.all((await readdir("/proc")).filter(name=>/^\d+$/u.test(name)).map(async pid=>{
     try{
       const args=(await readFile("/proc/"+pid+"/cmdline","utf8")).split("\0");
       const profile=args.find(arg=>arg.startsWith("--user-data-dir=/dev/shm/isoc-playwright-"))?.split("=")[1];
       if(!profile||!profiles.includes(profile.split("/").at(-1))||args.some(arg=>arg.startsWith("--type=")))return null;
       const owner=await readFile(profile+"/"+ownerMarker,"utf8");
       if(owner.split(" ")[0]!==String(process.pid))return null;
       const option=prefix=>args.find(arg=>arg.startsWith(prefix))?.slice(prefix.length);
       return {pid:Number(pid),profile,start:await processStart(pid),relay:option("--proxy-server="),
         relayPin:option("--ignore-certificate-errors-spki-list=")};
     }catch{return null;}
   }));
   const ours=processes.filter(Boolean);
   assert.equal(ours.length,1);
   [main]=ours;
   assert.ok(main.start&&main.relay&&main.relayPin);
   assert.equal(await processStart(main.pid),main.start);
   process.kill(main.pid,"SIGKILL");
   await binding.dispose();
   await binding.dispose();
   assert.notEqual(await processStart(main.pid),main.start);
   const remaining=await readdir("/dev/shm");
   assert.ok(!remaining.includes(main.profile.split("/").at(-1)));
   for(const directory of remaining.filter(name=>name.startsWith("isoc-relay-"))){
     // Other fixture workers can stage certificates in parallel.
     const cert=await readFile("/dev/shm/"+directory+"/cert.pem").catch(error=>{
       if(error?.code!=="ENOENT")throw error;
       return null;
     });
     if(!cert)continue;
     let parsed;
     try{parsed=new X509Certificate(cert);}catch{continue;}
     const spki=parsed.publicKey.export({type:"spki",format:"der"});
     assert.notEqual(createHash("sha256").update(spki).digest("base64"),main.relayPin);
   }
   await assert.rejects(fetch(main.relay,{signal:AbortSignal.timeout(1000)}),error=>error?.cause?.code==="ECONNREFUSED");
 }finally{
   try{await binding?.dispose();}finally{await new Promise(resolve=>server.close(resolve));}
 }
});
