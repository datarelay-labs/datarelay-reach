import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {readdir} from "node:fs/promises";
import http from "node:http";
import {monitorEventLoopDelay} from "node:perf_hooks";
import test from "node:test";
import {browserProcessTable,workerProfileName} from "../browser/browser_runtime_cleanup.mjs";
import {denseObservationHtml} from "../browser/observe_fixture_page.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {openWorkerBinding} from "./binding_proxy.mjs";
import {BrowserWorkerSupervisor} from "./supervisor.mjs";

const skip=process.env.WORKER_REAL_BROWSER!=="1"&&"Set WORKER_REAL_BROWSER=1 on a Chromium/loopback host";
const profileRoot="/dev/shm/";
const profiles=async()=>new Set((await readdir(profileRoot)).filter(name=>workerProfileName.test(name)));
const navigate=url=>({surface:"page",url});
const canary="protected-worker-fixture-credential";

async function fixture(t){
 const hostname="public-worker.test", registeredHost="registered-worker.test", deniedHost="denied-worker.test";
 const reached=Promise.withResolvers();
 let registered,denied,allowedRegistered=false;
 const server=http.createServer((request,response)=>{
   if(request.url==="/hang"){reached.resolve();return;}
   if(request.url==="/registered")return response.writeHead(302,{Location:registered}).end();
   if(request.url==="/denied")return response.writeHead(302,{Location:denied}).end();
   if(request.url==="/actions"){
     response.setHeader("Content-Type","text/html");
     return response.end("<h1>Actions</h1><button id=press onclick=\"document.getElementById('out').textContent='clicked'\">Press me</button><p id=out>idle</p><div style=height:3000px>tall</div>");
   }
   response.setHeader("Content-Type","text/html");
   if(request.url==="/protected")
     return response.end('<h1>Sign in</h1><form><input type="password" value="'+canary+'"><button>Continue</button></form>');
   response.end(denseObservationHtml({filler:200,natives:96})+'<input type="hidden" value="'+canary+'">');
 });
 server.listen(0,"127.0.0.1");
 await once(server,"listening");
 t.after(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
 const origin=host=>"http://"+host+":"+server.address().port;
 registered=origin(registeredHost);
 denied=origin(deniedHost);
 const {resolveDestination}=createDpTargetPolicy({allowCidrs:["127.0.0.1/32"],resolve:async host=>
   [host===hostname||host===registeredHost?"127.0.0.1":"169.254.169.254"]});
 const site={site_id:"fixture-site",origin:registered,alias:"Fixture",kind:"generic",generic:true};
 const registry={list:()=>allowedRegistered?[site]:[],select:(_member,id)=>id===site.site_id&&allowedRegistered?{status:"OK",site}:{status:"SITE_UNAVAILABLE"},changing:()=>false};
 const config={resolveDestination,registeredOrigin:origin=>allowedRegistered&&origin===registered?site.site_id:null,
   idleTtlMs:60000,sessionTtlMs:null,loginTtlMs:30000,timezoneId:"UTC",locale:"en-US"};
 return {url:origin(hostname),registered,config,registry,hung:reached.promise,register:()=>{allowedRegistered=true;}};
}

function worker(t,config){
 let child;
 const supervisor=new BrowserWorkerSupervisor({...config,spawnWorker:(...args)=>(child=spawn(...args))});
 t.after(()=>supervisor.close());
 return {supervisor,kill:()=>child.kill("SIGKILL")};
}
function shape(value){
 if(Array.isArray(value))return value.map(shape);
 if(value&&typeof value==="object")return Object.fromEntries(Object.entries(value).map(([key,element])=>[key,shape(element)]));
 return value===null?null:typeof value;
}
function observation(value){
 const opaque=new Set(["revision","ref","frame_ref","capture_ref","next_cursor","document_epoch"]);
 return JSON.parse(JSON.stringify(value,(key,item)=>{
   if(key==="snapshot_ms")return undefined;
   return opaque.has(key)&&typeof item==="string"?"opaque":item;
 }));
}
async function liveBrowserRows(dirs){
 const rows=await browserProcessTable();
 const sessions=new Set(rows.filter(row=>row.args.some(arg=>dirs.some(dir=>arg.startsWith("--user-data-dir="+profileRoot+dir+"/")))).map(row=>row.session));
 return rows.filter(row=>sessions.has(row.session));
}
async function assertReaped(before,owned){
 assert.deepEqual([...await profiles()].filter(name=>!before.has(name)),[]);
 const pids=new Map(owned.map(row=>[row.pid,row.start]));
 assert.deepEqual((await browserProcessTable()).filter(row=>pids.get(row.pid)===row.start),[]);
}

test("C52 real browser parity for Chromium navigation, safe projection and current Core decisions",{skip,timeout:90000},async t=>{
 const {config,url,register,registered}=await fixture(t);
 const before=await profiles();
 const harness=worker(t,config);
 const {openPlaywrightBinding}=await import("../browser/playwright_binding.mjs");
 const local=await openPlaywrightBinding({...config,publicContext:true,generic:true});
 t.after(()=>local.dispose());
 const remote=await openWorkerBinding({...config,member:"fixture-a"},harness.supervisor);
 t.after(()=>remote.dispose());
 const dirs=[...await profiles()].filter(name=>!before.has(name));
 assert.equal(dirs.length,1);
 const owned=await liveBrowserRows(dirs);
 assert.ok(owned.length>0,"the Chromium process tree is observable before teardown");
 assert.deepEqual(remote.browserSettings,local.browserSettings);
 const localNav=await local.ui.navigate(navigate(url));
 const remoteNav=await remote.navigate(navigate(url));
 assert.equal(localNav.status,"OK",JSON.stringify(localNav));
 assert.equal(remoteNav.status,"OK",JSON.stringify(remoteNav));
 assert.deepEqual(shape(remoteNav),shape(localNav));
 const [localView,remoteView]=await Promise.all([local.ui.observe({view:"compact"}),remote.observe({view:"compact"})]);
 assert.equal(localView.status,"OK",JSON.stringify(localView));
 assert.equal(remoteView.status,"OK",JSON.stringify(remoteView));
 assert.ok(remoteView.data.items.length>0);
 assert.deepEqual(shape(remoteView),shape(localView));
 assert.deepEqual(observation(remoteView),observation(localView));
 assert.ok(Buffer.byteLength(JSON.stringify(remoteView))>4096,"fixture exercises out-of-line observation");
 const protectedViews=[];
 for(const ui of [local.ui,remote.ui]){
   const protectedNav=await ui.navigate(navigate(url+"/protected"));
   assert.equal(protectedNav.status,"AUTH_REQUIRED",JSON.stringify(protectedNav));
   const view=await ui.observe({view:"compact"});
   protectedViews.push([protectedNav,view]);
   assert.ok(!JSON.stringify([protectedNav,view,remoteView]).includes(canary));
 }
 assert.deepEqual(shape(protectedViews[0]),shape(protectedViews[1]));
 register();
 for(const [target,expected] of [[url+"/denied","FORBIDDEN"],[registered,"AUTH_REQUIRED"],[url+"/registered","AUTH_REQUIRED"]]){
   const [inproc,ipc]=await Promise.all([local.ui.navigate(navigate(target)),remote.navigate(navigate(target))]);
   assert.equal(inproc.status,expected,JSON.stringify(inproc));
   assert.deepEqual(ipc,inproc);
 }
 await remote.dispose();
 await local.dispose();
 await assertReaped(before,owned);
});

test("A1-2c a worker page answers the same actions as an in-process page",{skip,timeout:90000},async t=>{
 const {config,url}=await fixture(t);
 const before=await profiles();
 const harness=worker(t,config);
 const {openPlaywrightBinding}=await import("../browser/playwright_binding.mjs");
 const local=await openPlaywrightBinding({...config,publicContext:true,generic:true});
 t.after(()=>local.dispose());
 const remote=await openWorkerBinding({...config,member:"fixture-a"},harness.supervisor);
 t.after(()=>remote.dispose());
 const owned=await liveBrowserRows([...await profiles()].filter(name=>!before.has(name)));
 const names=["navigate","observe","ready","act_ref","act_point","batch","scroll","inspect_ref","snapshot","dialog"];
 for(const name of names)assert.equal(typeof remote.ui[name],"function","the worker page offers "+name);
 const button=view=>view.data.items.find(item=>item.role==="button"&&item.name==="Press me");
 const run=async ui=>{
   const results={};
   results.navigate=await ui.navigate(navigate(url+"/actions"));
   results.observe=await ui.observe({view:"interactive"});
   const target=button(results.observe);
   assert.ok(target,"the button is observed: "+JSON.stringify(results.observe).slice(0,300));
   results.inspect=await ui.inspect_ref({revision:results.observe.data.revision,ref:target.ref});
   results.act=await ui.act_ref({kind:"click",revision:results.observe.data.revision,ref:target.ref});
   results.text=await ui.observe({view:"content"});
   results.scroll=await ui.scroll({pixels:400});
   results.snapshot=await ui.snapshot();
   results.dialog=await ui.dialog({action:"status"});
   results.invalid=await ui.scroll({pixels:0});
   results.batch=await ui.batch({steps:[{op:"observe",args:{view:"compact"}}]});
   return results;
 };
 const inproc=await run(local.ui),ipc=await run(remote.ui);
 for(const key of Object.keys(inproc)){
   assert.equal(ipc[key].status,inproc[key].status,key+": "+JSON.stringify(ipc[key]).slice(0,300));
   assert.deepEqual(shape(ipc[key]),shape(inproc[key]),key);
 }
 assert.match(JSON.stringify(inproc.text),/clicked/u,"in-proc act: "+JSON.stringify(inproc.act).slice(0,400));assert.match(JSON.stringify(ipc.text),/clicked/u,"the click reached the worker page: "+JSON.stringify(ipc.act).slice(0,400));
 assert.equal(ipc.invalid.status,"INVALID_INPUT");
 const staleRef=await remote.ui.act_ref({kind:"click",revision:"00000000-0000-0000-0000-000000000000",ref:"00000000-0000-0000-0000-000000000000"});
 assert.notEqual(staleRef.status,"OK");
 const unknown=await remote.ui.capture?.({kind:"viewport"});
 assert.ok(unknown===undefined||unknown.status!=="OK","a public worker page cannot capture");
 await remote.dispose();
 await local.dispose();
 await assertReaped(before,owned);
});

test("C52 Core p99 and SIGKILL mid-navigation with peer continuity",{skip,timeout:90000},async t=>{
 const {config,url,registry,hung}=await fixture(t);
 const before=await profiles();
 const a=worker(t,config),b=worker(t,config);
 // Loaded here, after the opt-in skip, because the MCP SDK is only installed with poc/mcp.
 const {createBrowserMcpServer}=await import("../mcp/browser_mcp_server.mjs");
 const {createBrowserWorkspace}=await import("../mcp/browser_workspace.mjs");
 const workspaces=[a,b].map(({supervisor},index)=>createBrowserWorkspace({
   owner:"fixture-grant-"+index,member:"fixture-member-"+index,resource:"https://fixture.test/mcp",registry,
   preparePublic:args=>openWorkerBinding({...config,...args,onClosed:args.onEnded},supervisor)
 }));
 t.after(()=>Promise.all(workspaces.map(workspace=>workspace.close())));
 const servers=workspaces.map(workspace=>createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false}));
 const call=async(index,name,args)=>JSON.parse((await servers[index].handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 const open=(index,path="")=>call(index,"browser_navigate",{url:url+path});
 for(const result of await Promise.all([open(0),open(1)]))assert.equal(result.status,"OK",JSON.stringify(result));
 const lag=monitorEventLoopDelay({resolution:5});
 lag.enable();
 try{
   for(let round=0;round<6;round++){
     for(const result of await Promise.all([open(0,"/?round="+round),open(1,"/?round="+round)]))
       assert.equal(result.status,"OK",JSON.stringify(result));
   }
 }finally{lag.disable();}
 const p99=lag.percentile(99)/1e6;
 t.diagnostic("Core event-loop delay p99 ms = "+p99.toFixed(2));
 assert.ok(lag.count>=10);
 assert.ok(p99<50,"Core p99 must stay below 50 ms");
 const owned=await liveBrowserRows([...await profiles()].filter(name=>!before.has(name)));
 assert.ok(new Set(owned.map(row=>row.session)).size>=2);
 const interrupted=open(0,"/hang");
 let timer;
 try{
   await Promise.race([hung, new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("fixture did not receive navigation")),15000);})]);
 }finally{clearTimeout(timer);}
 const peer=open(1,"/?peer");
 assert.equal(a.kill(),true);
 const loss=await interrupted;
 assert.equal(loss.status,"OUTCOME_UNKNOWN",JSON.stringify(loss));
 assert.equal(loss.data.outcome_facts.dispatched,"unknown");
 assert.equal((await peer).status,"OK");
 assert.equal((await open(1,"/?after")).status,"OK");
 assert.equal(await a.supervisor.close(),true);
 await Promise.all(workspaces.map(workspace=>workspace.close()));
 assert.equal(await b.supervisor.close(),true);
 await assertReaped(before,owned);
});
