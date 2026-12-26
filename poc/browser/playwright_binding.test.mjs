import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {mkdtemp,readdir,readFile,rm} from "node:fs/promises";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";
import {ownerMarker,processStart} from "./browser_runtime_cleanup.mjs";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {createHash,X509Certificate} from "node:crypto";
import {browserRead} from "./read_catalog.mjs";
import {allowPlaywrightRequest} from "./playwright_policy.mjs";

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
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",native:true,loginTtlMs:5000,sessionTtlMs:5000,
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

test("G04 real Chromium Native API carrier refuses requests outside its API contract before and after AI hand-back",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const build="1d34e22e",digest=createHash("sha256").update(build).digest("hex");
 let loggedIn=false,identityAvailable=false,logins=0,mutations=0,pages=0,revoked=false;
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
   if(req.url==="/api/unreviewed-effect"){mutations++;return json({});}
   if(req.url==="/home"&&loggedIn){pages++;return res.writeHead(200,{"content-type":"text/html"}).end("<main>Home</main>");}
   return res.writeHead(403).end("{}");
 });
 let binding,page,human;
 const events=[];
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"fixture",native:true,loginTtlMs:15000,sessionTtlMs:15000,
     allowRequest:allowPlaywrightRequest,onDiagnostic:e=>events.push(e),
     attachHuman:async info=>{
       human=info;page=info.page;
       return {revoke:async()=>{revoked=true;return true;},close:async()=>{}};
     }});
   assert.equal(await page.evaluate(()=>fetch("/local/login/callback",{method:"POST"}).then(r=>r.status)),204);
   assert.equal(await human.ready(),false);
   assert.equal(await page.evaluate(()=>fetch("/api/unreviewed-effect",{method:"POST"}).then(r=>r.status)),403);
   identityAvailable=true;
   assert.equal(await human.ready(),true);
   assert.equal(await page.evaluate(()=>fetch("/api/unreviewed-effect",{method:"POST"}).then(r=>r.status)),403);
   assert.equal(await human.returnControl(),true);
   assert.equal(revoked,true);
   // The carrier has no Browser UI: after hand-back the AI side can only use the admitted API reads.
   assert.equal(Object.hasOwn(binding.ui,"navigate"),false);
   assert.equal(Object.hasOwn(binding.ui,"snapshot"),false);
   for(let i=0;i<2;i++){
     assert.equal(await page.evaluate(()=>fetch("/api/unreviewed-effect",{method:"POST"}).then(r=>r.status)),403);
   }
   assert.ok(events.some(e=>e.kind==="browser_request"&&e.mode==="AI"&&e.source==="policy"&&e.status===403));
   assert.deepEqual([logins,mutations,pages],[1,0,0]);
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
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",native:true,loginTtlMs:8000,sessionTtlMs:8000,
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
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",native:true,loginTtlMs:15000,sessionTtlMs:15000,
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

// A reload repeats the request the page came from. When that was a sent form, the reload would send what the person typed again.
test("B-08 a sign-in answer that failed after a form was sent is not reloaded: the form is sent once",{timeout:20000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 let posts=0,gets=0;
 const server=https.createServer({key,cert},(req,res)=>{
   req.resume();
   if(req.method==="POST"){posts++;return res.writeHead(522,{"content-type":"text/html"}).end("<main>Bad gateway</main>");}
   if(req.url==="/")gets++;
   return res.writeHead(req.url==="/"?200:404,{"content-type":"text/html"}).end('<form method="post" action="/signin"><input name="code" value="123"><button>Sign in</button></form>');
 });
 let binding,human;const events=[];
 try{
   await new Promise(r=>server.listen(0,"127.0.0.1",r));
   binding=await openPlaywrightBinding({origin:"https://127.0.0.1:"+server.address().port,pin:"sha256//"+pin,connectAddress:"127.0.0.1",generic:true,
     loginTtlMs:15000,sessionTtlMs:15000,loginRetryDelays:[50,50,50],allowRequest:()=>false,onDiagnostic:e=>events.push(e),
     attachHuman:async info=>{human=info;return {revoke:async()=>false,close:async()=>{}};}});
   await human.page.getByRole("button",{name:"Sign in"}).click();
   await human.page.getByText("Bad gateway").waitFor();
   await new Promise(r=>setTimeout(r,1500));
   assert.deepEqual({posts,gets},{posts:1,gets:1});
   assert.equal(events.filter(e=>e.kind==="login_render"&&e.reason==="login_retry").length,0);
   assert.equal(human.loadIssue(),true,"the person sees that the page did not load");
 }finally{
   await binding?.dispose();server.closeAllConnections();await new Promise(r=>server.close(r));
 }
});

// Rev18 Universal Browser Core: the relay adds no path/method rule and the target's own response (here a 403 with its own
// body) reaches the page unchanged. The Native API carrier is the contrast: it refuses requests outside its API contract.
async function relayBinding(options){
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
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,connectAddress:"127.0.0.1",loginTtlMs:5000,sessionTtlMs:5000,
     allowRequest:({url,method,mode})=>mode==="HUMAN"&&method==="GET"&&url.pathname==="/",
     attachHuman:async input=>{page=input.page;return {revoke:async()=>false,close:async()=>{}};},...options});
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

test("the Universal Browser passes unregistered requests and returns the target's denial unchanged",{timeout:30000},async()=>{
 const {results,seen}=await relayBinding({generic:true});
 assert.deepEqual(results,[[200,'{"ok":true}'],[200,"saved"],[403,'{"error":"native denial"}']]);
 assert.deepEqual(seen,["GET /api/unlisted/data","POST /api/unlisted/save","GET /api/forbidden"]);
});

test("the Native API carrier (adapter regression) still refuses unregistered requests before they reach the target",{timeout:30000},async()=>{
 const {results,seen}=await relayBinding({account:"synthetic",native:true});
 assert.deepEqual(results.map(item=>item[0]),[403,403,403]);
 assert.deepEqual(results.map(item=>item[1]),["","",""]);
 assert.deepEqual(seen,[]);
});

test("a binding that is neither the Universal Browser nor a Native API carrier is refused",async()=>{
 const {pin}=await createRelayCertificate();
 await assert.rejects(()=>openPlaywrightBinding({origin:"https://127.0.0.1:1",pin:"sha256//"+pin,account:"a",loginTtlMs:1000,sessionTtlMs:1000,
   allowRequest:()=>false,attachHuman:async()=>({})}),/configuration required/);
});

test("D2 universal binding disposal after Chromium SIGKILL is clean and idempotent",{timeout:30000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const server=https.createServer({key,cert},(_req,res)=>res.end("fixture"));
 let binding,main;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   binding=await openPlaywrightBinding({origin:"https://127.0.0.1:"+server.address().port,pin:"sha256//"+pin,
     connectAddress:"127.0.0.1",generic:true,allowRequest:()=>false,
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


test("G04 registered Browser and Native preview share one real Chromium sign-in",{timeout:45000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const build="1d34e22e",digest=createHash("sha256").update(build).digest("hex");
 const end=Math.floor(Date.now()/1000)*1000,start=end-60000;
 const identity={name:"fixture",user_id:"fixture-user",user_role:"tenant",cust_id:"tenant-fixture",org_id:"org-fixture"};
 const conditions={modifier:"or",conditions:[{modifier:"and",conditions:[
   {field:"event_type",type:"string",op:"==",value:["fixture-event"]}
 ]}]};
 const definition=minutes=>{
   const interval=minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}";
   return {input:{search:{indices:["aella-ser-*"],reference:"query-1",aggs:{},
     time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
     trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},
     actions:{},metadata:{name:"Fixture ATH",query_id:"query-1",interval:{type:"m",value:minutes},actions:{}}};
 };
 let fixtureMinutes=5;
 let logins=0,queries=0,foreign=false,mutations=0;
 const created=new Map(); let createPosts=0,readbackForeign=false;
 const server=https.createServer({key,cert},async(req,res)=>{
   const json=(data,status=200)=>res.writeHead(status,{"content-type":"application/json"}).end(JSON.stringify(data));
   const authenticated=/(?:^|;\s*)fixture_session=valid(?:;|$)/u.test(req.headers.cookie??"");
   if(req.url==="/"&&req.method==="GET")
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Registered DP fixture</main>");
   if(req.url==="/fixture-login"&&req.method==="POST"){
     logins++;
     return res.writeHead(204,{"set-cookie":"fixture_session=valid; Secure; HttpOnly; SameSite=Strict; Path=/"}).end();
   }
   if(req.url==="/auth/is_authenticated")return json({isAuthenticated:authenticated});
   if(req.url==="/auth/build_hash")return json({data:build});
   if(!authenticated)return json({},401);
   if(req.url==="/auth/getcurrentuser")return json({data:foreign?{...identity,user_id:"other-user"}:identity});
   for(const resource of ["queries","alert_watchers"]){
     const base="/api/"+resource;
     if(req.url===base+"?cust_id="+identity.cust_id&&req.method==="GET")
       return json({data:[...created.values()].filter(v=>v.resource===resource).map(v=>v.data)});
     if(req.url===base&&req.method==="POST"){
       createPosts++;
       if(req.headers["x-isoc-native-effect"]!==undefined)return json({},400);
       const chunks=[];for await(const chunk of req)chunks.push(chunk);
       const body=JSON.parse(Buffer.concat(chunks));
       const id=resource==="queries"?"created-query":"created-watcher";
       if(created.has(id))return json({},409);
       created.set(id,{resource,data:{...body,id,org_id:identity.org_id,...(resource==="queries"?{type:"query"}:{})}});
       return json({data:{id}},201);
     }
     if(req.url.startsWith(base+"/created-")&&req.method==="GET"){
       const row=created.get(req.url.slice(base.length+1));
       if(!row||row.resource!==resource)return json({},404);
       return json({data:readbackForeign?{...row.data,cust_id:"wrong-tenant"}:row.data});
     }
   }
   if(req.url==="/api/queries/query-1"&&req.method==="GET")
     return json({data:{id:"query-1",name:"Fixture query",type:"query",cust_id:identity.cust_id,org_id:identity.org_id,conditions}});
   if(req.url==="/api/alert_watchers/watcher-1"&&req.method==="GET")
     return json({data:{id:"watcher-1",name:"Fixture ATH",cust_id:identity.cust_id,org_id:identity.org_id,
       tenants:[identity.cust_id],tenant_grps:[],per_tenant:false,active:false,conf:JSON.stringify(definition(fixtureMinutes))}});
   if(req.url==="/api/alert_watchers/watcher-1"&&req.method==="PUT"){
     mutations++;
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     const expected={name:"Fixture ATH",conf:JSON.stringify(definition(9)),cust_id:identity.cust_id,
       tenants:[identity.cust_id],tenant_grps:[],per_tenant:false,active:false};
     if(req.headers["x-isoc-native-effect"]!==undefined||Buffer.concat(chunks).toString()!==JSON.stringify(expected))
       return json({},400);
     fixtureMinutes=9;
     return json({data:{id:"watcher-1"}});
   }
   if(req.url==="/api/queries/_test"&&req.method==="POST"){
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     let received;try{received=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
     const expected={type:"query",cust_id:identity.cust_id,data_source:["aella-ser-*"],
       time_range:{type:"absolute",from:start/1000,to:end/1000},conditions,limit:1};
     try{assert.deepEqual(received,expected);}catch{return json({},400);}
     queries++;
     return json({data:{total:3,results:[{_source:{tenantid:identity.cust_id,event_type:"fixture-event",timestamp:start,private:"discard"}}]}});
   }
   if(!["GET","HEAD"].includes(req.method))mutations++;
   return json({},404);
 });
 const directory=await mkdtemp("/dev/shm/isoc-native-read-fixture-"),previous=process.env.TMPDIR;
 process.env.TMPDIR=directory;
 let binding,human;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   binding=await openPlaywrightBinding({origin,pin:"sha256//"+pin,connectAddress:"127.0.0.1",
     generic:true,registeredSite:true,workerOwned:true,registeredNativeAccount:"fixture",
     // No end of the session: this test is about one sign-in serving both, and its own duration must not decide it.
     createRegisteredReads:createRegisteredNativeReads,loginTtlMs:30000,sessionTtlMs:null,
     attachHuman:async info=>{
       human=info;
       await info.page.waitForLoadState("domcontentloaded");
       return {revoke:async()=>true,close:async()=>{}};
     }});
   const saved={operation:"query.saved.test",parameters:{id:"query-1",start,end}};
   const ath={operation:"ath.query.preview",parameters:{id:"watcher-1",start,end}};
   assert.equal((await binding.executeRegisteredNativeRead("unavailable",saved)).status,"AUTH_REQUIRED");
   assert.equal(await human.page.evaluate(()=>fetch("/fixture-login",{method:"POST"}).then(r=>r.status)),204);
   assert.equal(await human.returnControl(human.page),true);
   const [page]=binding.listPages();
   assert.ok(page?.id);
   assert.equal(typeof page.ui.observe,"function");
   assert.equal((await page.ui.observe({view:"content"})).status,"OK");
   const tested=await binding.executeRegisteredNativeRead(page.id,saved);
   assert.deepEqual(tested,{status:"OK",data:{id:"query-1",window_start:start,window_end:end,
     reported_total:3,match_observed:true,completeness:"unverified"}});
   const preview=await binding.executeRegisteredNativeRead(page.id,ath);
   assert.deepEqual(preview,{status:"OK",data:{id:"watcher-1",window_start:start,window_end:end,
     reported_total:3,match_observed:true,completeness:"unverified",minimum_hits:2,threshold_met:true}});
   const parameters={id:"watcher-1",name:"Fixture ATH",query_id:"query-1",expected_minutes:5,interval_minutes:8,minimum_hits:2};
   const plan=await binding.executeRegisteredNativeRead(page.id,{operation:"internal.ath.schedule.plan",parameters});
   assert.equal(plan.status,"NATIVE_PLAN");
   assert.match(plan.data.query_revision,/^[a-f0-9]{64}$/);
   assert.match(plan.data.identity_binding,/^[a-f0-9]{64}$/);
   assert.equal(plan.data.build_revision,digest);
   assert.equal(plan.data.tenant_id,identity.cust_id);
   assert.equal(plan.data.organization_id,identity.org_id);
   assert.equal(plan.data.body.conf,JSON.stringify(definition(8)));
   assert.equal(plan.data.body_json,JSON.stringify(plan.data.body));
   const recover={operation:"internal.ath.schedule.reconcile",parameters:{...parameters,query_revision:plan.data.query_revision}};
   assert.equal((await binding.executeRegisteredNativeRead(page.id,recover)).status,"NOT_OBSERVED");
   // Simulate an already committed effect at the fixture server; no request
   // from this carrier may change it.
   fixtureMinutes=8;
   const witness=await binding.executeRegisteredNativeRead(page.id,recover);
   assert.equal(witness.status,"OK");
   assert.equal(witness.data.identity_binding,plan.data.identity_binding);
   assert.equal(witness.data.registry_revision,plan.data.registry_revision);
   assert.equal(witness.data.query_revision,plan.data.query_revision);
   assert.equal(witness.data.build_revision,plan.data.build_revision);
   assert.equal(witness.data.tenant_id,plan.data.tenant_id);
   assert.equal(witness.data.organization_id,plan.data.organization_id);
   assert.equal(witness.data.interval_minutes,8);
   assert.equal((await binding.executeRegisteredNativeRead(page.id,{operation:"ath.definition.schedule",parameters})).status,"UNVERIFIED_OPERATION");
   assert.equal((await binding.executeRegisteredNativeRead(page.id,{...ath,operation:"ath.run.manual"})).status,"UNVERIFIED_OPERATION");
   assert.deepEqual([logins,queries,mutations],[1,2,0]);
   // The private effect path is separate from native_read and uses only the
   // exact cached plan from this allocation. The fixture server checks the
   // original wire body, existing session cookie and absence of the marker.
   const next={...parameters,expected_minutes:8,interval_minutes:9};
   const planned=await binding.executeRegisteredNativeRead(page.id,{operation:"internal.ath.schedule.plan",parameters:next});
   assert.equal(planned.status,"NATIVE_PLAN");
   const effect={operation:"ath.definition.schedule",parameters:next,plan:planned.data};
   assert.deepEqual(await binding.executeRegisteredNativeEffect(page.id,{...effect,plan:{...planned.data,body_json:"{}"}}),
     {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"CONFLICT"}});
   const evaluate=human.page.evaluate.bind(human.page);
   human.page.evaluate=async(fn,input)=>{
     if(fn!==browserRead||!input?.nativeEffect)return evaluate(fn,input);
     const attempt=(body)=>evaluate(async({marker,body})=>{
       try{await fetch("/api/alert_watchers/watcher-1",{method:"PUT",headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":marker},body});return true;}
       catch{return false;}
     },{marker:input.nativeEffect,body});
     assert.equal(await attempt("{}"),false,"wrong body must not be sent");
     const result=await evaluate(fn,input);
     assert.equal(await attempt(planned.data.body_json),false,"duplicate exact request must not be sent");
     return result;
   };
   const executed=await binding.executeRegisteredNativeEffect(page.id,effect);
   assert.deepEqual(executed,{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"OK"}});
   assert.deepEqual((await binding.executeRegisteredNativeEffect(page.id,effect)).data,{admitted:false,evaluator_status:"CONFLICT"});
   const verified=await binding.executeRegisteredNativeRead(page.id,{operation:"internal.ath.schedule.reconcile",
     parameters:{...next,query_revision:planned.data.query_revision}});
   assert.equal(verified.status,"OK");
   assert.equal(verified.data.interval_minutes,9);
   human.page.evaluate=evaluate;
   for(const [operation,planOperation,reconcileOperation,parameters,id] of [
     ["query.saved.create","internal.query.create.plan","internal.query.create.reconcile",{name:"New query",event_type:"dns"},"created-query"],
     ["ath.definition.create","internal.ath.create.plan","internal.ath.create.reconcile",{name:"New ATH",query_id:"query-1",interval_minutes:5,minimum_hits:2},"created-watcher"]
   ]){
     const p=await binding.executeRegisteredNativeRead(page.id,{operation:planOperation,parameters});
     assert.equal(p.status,"NATIVE_PLAN");
     const effect={operation,parameters,plan:p.data};
     assert.equal((await binding.executeRegisteredNativeRead(page.id,{operation,parameters})).status,"UNVERIFIED_OPERATION");
     assert.deepEqual((await binding.executeRegisteredNativeEffect(page.id,{...effect,plan:{...p.data,body_json:"{}"}})).data,{admitted:false,evaluator_status:"CONFLICT"});
     const base=operation==="query.saved.create"?"/api/queries":"/api/alert_watchers";
     human.page.evaluate=async(fn,input)=>{
       if(fn!==browserRead||!input?.nativeEffect)return evaluate(fn,input);
       const attempt=(body)=>evaluate(async({marker,body,base})=>{
         try{await fetch(base,{method:"POST",headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":marker},body});return true;}
         catch{return false;}
       },{marker:input.nativeEffect,body,base});
       assert.equal(await attempt("{}"),false);
       const result=await evaluate(fn,input);
       assert.equal(await attempt(p.data.body_json),false);
       return result;
     };
     const result=await binding.executeRegisteredNativeEffect(page.id,effect);
     assert.deepEqual(result,{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"NATIVE_CREATION_RECEIPT",assigned_id:id}});
     assert.deepEqual((await binding.executeRegisteredNativeEffect(page.id,effect)).data,{admitted:false,evaluator_status:"CONFLICT"});
     human.page.evaluate=evaluate;
     const {body,body_json,...scope}=p.data;
     const reconciliation={operation:reconcileOperation,parameters:{...parameters,...scope,assigned_id:id}};
     readbackForeign=true;
     assert.equal((await binding.executeRegisteredNativeRead(page.id,reconciliation)).status,"NOT_OBSERVED");
     readbackForeign=false;
     const witness=await binding.executeRegisteredNativeRead(page.id,reconciliation);
     assert.deepEqual(witness,{status:"OK",data:{id,...scope}});
     assert.equal((await binding.executeRegisteredNativeRead(page.id,{...reconciliation,parameters:{...reconciliation.parameters,assigned_id:"unknown"}})).status,"NOT_OBSERVED");
   }
   assert.equal(createPosts,2);
   foreign=true;
   assert.equal((await binding.executeRegisteredNativeRead(page.id,recover)).status,"AUTH_REQUIRED");
   assert.equal((await binding.executeRegisteredNativeRead(page.id,ath)).status,"AUTH_REQUIRED");
   assert.deepEqual([logins,queries,mutations],[1,2,1]);
 }finally{
   try{await binding?.dispose();}finally{
     server.closeAllConnections();
     if(server.listening)await new Promise(resolve=>server.close(resolve));
     if(previous===undefined)delete process.env.TMPDIR;else process.env.TMPDIR=previous;
     await rm(directory,{recursive:true,force:true});
   }
 }
});
