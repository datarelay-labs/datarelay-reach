import {errorContract} from "./error_contract.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import express from "express";
import {EventEmitter} from "node:events";
import {IncomingMessage,ServerResponse} from "node:http";
import {PassThrough} from "node:stream";
import {mkdtemp,rm,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {serveSecretFixture} from "../rdp/fake_worker.mjs";
import {createRdpWorkerSupervisor} from "../rdp/rdp_worker_supervisor.mjs";
import {Kind} from "../worker-protocol/codec.mjs";
import {SECRET} from "../rdp/rdp_worker_protocol.mjs";
import {diagnosticLogger,startServiceLauncher} from "../cert-verify/launcher.mjs";
import {createDesktopTargets,parseDesktopRuntime} from "./desktop_targets.mjs";
import {createDesktopManager} from "./desktop_manager.mjs";
import {createDesktopLogin,desktopLoginPath} from "./desktop_login.mjs";
import {createDesktopTools} from "./desktop_tools.mjs";
import {createMemberChannel,hashInvitation} from "./member_channel.mjs";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";

const pin = "a".repeat(64);
const target = {alias:"Example", host:"192.0.2.10", port:3389, certificateSha256:pin, members:["one"]};
const config = {allowCidrs:["192.0.2.0/24"], targets:[target]};

test("desktop configuration is optional, closed and scoped to the roster", async () => {
  assert.equal(await createDesktopTargets(undefined, []), undefined);
  assert.equal(parseDesktopRuntime(undefined), undefined);
  const targets = await createDesktopTargets(config, ["one","two"]);
  const [row] = targets.forMember("one");
  assert.deepEqual(Object.keys(row), ["target_id","alias"]);
  assert.ok(Object.isFrozen(row));
  assert.equal(targets.resolve("one","example"), row);
  assert.equal(targets.resolve("two",row.target_id), null);
  for (const bad of [null, {}, {...config, allowCidrs:["bad"]}, {...config, targets:[target,target]},
    ...[{members:["missing"]},{host:"198.51.100.1"},{certificateSha256:"bad"},{host:"example.test"}]
      .map(patch => ({...config, targets:[{...target,...patch}]}))]) {
    await assert.rejects(createDesktopTargets(bad,["one"]), {message:"INVALID_RDP_CONFIG"});
  }
  for (const bad of [null, {}, {worker:"relative", workerSha256:pin, directory:"/run/example",capacity:1,memberCapacity:1}])
    assert.throws(() => parseDesktopRuntime(bad), {message:"INVALID_RDP_CONFIG"});
});

const origin = "https://reach.example.test";
const credentials = {username:"User-3mpYn7+",password:"Pass-Kp5vX8<&",domain:"Domain-Qw7k2J"};
const identity = id => ({id,codeHash:hashInvitation(id.repeat(20))});
const identities = ["one","two"].map(identity);

async function fixture(t,mode,rows=[target,{...target,alias:"Private",members:["two"]}],timerOptions={}) {
  const directory = await mkdtemp(join(tmpdir(),"desktop-"));
  let accept,spawns=0,contacts=0,submissions=0,now=1000;
  const output=[],journal=[];
  const diagnose=diagnosticLogger(line=>journal.push(JSON.parse(line)));
  const supervisor = createRdpWorkerSupervisor({
    directory,executable:process.execPath,buildSha256:pin,hashFile:async()=>pin,...timerOptions,
    createWorkerServer(listener) {
      accept=listener;
      const server=new EventEmitter();
      let socketPath;
      server.listen=(path,ready)=>{
        socketPath=path;
        void writeFile(path,"").then(()=>{
          server.listening=true;
          ready();
        },error=>server.emit("error",error));
      };
      server.close=done=>{void rm(socketPath).then(()=>done(),done);};
      return server;
    },
    spawnChild() {
      spawns++;
      const child=new EventEmitter(),node=new EventEmitter(),worker=new EventEmitter();
      node.destroy=()=>{node.destroyed=true;worker.emit("close");};
      node.write=(bytes,done)=>setImmediate(()=>{
        if(node.destroyed){done?.(Error("CLOSED"));return;}
        if(bytes[4]===SECRET) submissions++;
        else if(bytes[5]===Kind.REQUEST) contacts++;
        try {worker.emit("data",Buffer.from(bytes));done?.();}
        catch(error){output.push(String(error));done?.(error);node.emit("error",error);}
      });
      node.end=()=>queueMicrotask(()=>{node.emit("end");child.emit("close");});
      worker.end=()=>{};
      worker.write=bytes=>{
        output.push(bytes.toString("utf8"));
        setImmediate(()=>{if(!node.destroyed)node.emit("data",bytes);});
      };
      child.kill=()=>queueMicrotask(()=>child.emit("close"));
      queueMicrotask(()=>{
        accept(node);
        serveSecretFixture(worker,mode);

      });
      return child;
    }
  });
  const targets=await createDesktopTargets({...config,targets:rows},["one","two"]);
  const clock=()=>now,manager=createDesktopManager({targets,supervisor,clock,diagnose});
  const login=createDesktopLogin({origin,targets,manager,clock,diagnose});
  t.after(async()=>{await manager.closeAll();await rm(directory,{recursive:true,force:true});});
  return {targets,manager,login,output,journal,advance:ms=>{now+=ms;},
    counters:()=>({spawns,contacts,submissions})};
}

function setupRouter(t,desktopLogin) {
  const channel=createMemberChannel({origin,members:identities,dpPolicy:{validate:async()=>null},
    loginTtlMs:60000,maxSessions:2,desktopLogin});
  t.after(()=>channel.close());
  const app=express();
  if(channel.desktopLoginRouter) app.use(desktopLoginPath,channel.desktopLoginRouter);
  app.use("/native-login",channel.router);
  app.use((_req,res)=>res.sendStatus(404));
  function request(path,{cookie,form,raw,headers={}}={}) {
    const req=new IncomingMessage(new PassThrough());
    const body=form?Buffer.from(new URLSearchParams(form).toString()):raw;
    req.method=body?"POST":"GET";
    req.url=path;
    req.headers={...(cookie?{cookie}:{}),...(body?{origin,"content-type":"application/x-www-form-urlencoded",
      "content-length":body.length}:{}),...headers};
    if(body){req.push(body);req.push(null);}
    return new Promise(resolve=>{
      const res=new ServerResponse(req);
      res.end=body=>resolve({status:res.statusCode,headers:res.getHeaders(),body:body?.toString()??""});
      app.handle(req,res);
    });
  }
  async function signIn(member,next) {
    const result=await request("/native-login/member/session",{form:{member,code:member.repeat(20),...(next?{next}:{})}});
    assert.equal(result.status,303);
    if(next)assert.equal(result.headers.location,next);
    return [result.headers["set-cookie"]].flat()[0].split(";")[0];
  }
  return {request,signIn};
}

async function connectMcp(t,desktop,onAudit) {
  const workspace=createBrowserWorkspace({owner:"connection",member:"one",resource:origin+"/mcp",registry:{list:()=>[]}});
  const {server}=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false,desktop,onAudit});
  const [caller,receiver]=InMemoryTransport.createLinkedPair();
  const client=new Client({name:"fixture",version:"1"});
  await server.connect(receiver);
  await client.connect(caller);
  t.after(async()=>{await client.close();await server.close();});
  return {list:async()=>(await client.listTools()).tools,call:async(name,args)=>
    JSON.parse((await client.callTool({name,arguments:args})).content[0].text)};
}

for(const [mode,status] of [
  ["ok","ACTIVE"],["echo-marker","AUTH_FAILED"],["auth-failed","AUTH_FAILED"],["restricted","ACCOUNT_RESTRICTED"],
  ["limit","SESSION_LIMIT"],["server-disconnect","DISCONNECTED_BY_SERVER"],["cancelled","CANCELLED"],
  ["timeout","CONNECT_TIMEOUT"],["failed","CONNECT_FAILED"],["pin","CERTIFICATE_MISMATCH"],
  ["protocol","PROTOCOL_REJECTED"],["unimplemented","NOT_IMPLEMENTED"]
]){
  test("real desktop router and manager return "+status+" with "+mode,{timeout:5000},async t=>{
    const f=await fixture(t,mode),audit=[];
    const mcp=await connectMcp(t,createDesktopTools(f)("one"),event=>audit.push(event));
    const login=await mcp.call("desktop_login",{target:"Example"});
    assert.deepEqual(Object.keys(login),["status","login_url","expires_in_s","error"]);
    assert.equal(login.status,"AUTH_REQUIRED");
    assert.deepEqual(login.error,errorContract("AUTH_REQUIRED"));
    assert.equal(login.expires_in_s,600);
    const path=new URL(login.login_url).pathname;
    const {request,signIn}=setupRouter(t,f.login);
    const signedOut=await request(path);
    assert.match(signedOut.body,/Opening the sign-in/u);
    assert.match((await request(path+"?b=1")).body,/name="next"/u);
    const cookie=await signIn("one",path);
    const formPage=await request(path,{cookie});
    assert.match(formPage.body,/Example.*aaaaaaaaaaaa.*type="password"/u);
    const csrf=formPage.body.match(/name="csrf" value="([^"]+)"/u)[1];
    const raw=Buffer.from(new URLSearchParams({csrf,...credentials}).toString());
    const posted=await request(path,{cookie,raw,headers:{origin:"null","sec-fetch-site":"same-origin"}});
    assert.equal(posted.status,200);
    assert.match(posted.body,new RegExp("<h1>"+status+"</h1>","u"));
    assert.ok(raw.every(byte=>byte===0));
    for(const response of [formPage,posted]){
      assert.equal(response.headers["cache-control"],"no-store");
      assert.equal(response.headers["referrer-policy"],"no-referrer");
      assert.equal(response.headers["x-frame-options"],"DENY");
      assert.match(response.headers["content-security-policy"],/default-src 'none'/u);
    }
    const target=f.targets.resolve("one","Example");
    assert.equal(f.manager.state("one",target).last_result,status);
    if(status==="ACTIVE")assert.deepEqual(await mcp.call("desktop_login",{target:"Example"}),{status:"ACTIVE"});
    if(["AUTH_FAILED","ACCOUNT_RESTRICTED"].includes(status))
      assert.deepEqual(await mcp.call("desktop_login",{target:"Example"}),{status:"RETRY_LATER",retry_in_s:300,error:errorContract("RETRY_LATER")});
    const list=await mcp.call("desktop_list",{});
    assert.equal(list.desktops.length,1);
    assert.equal(list.desktops[0].alias,"Example");
    assert.equal(list.desktops[0].control,"none");
    assert.deepEqual(await mcp.call("desktop_login",{target:"Private"}),{status:"TARGET_UNAVAILABLE",error:errorContract("TARGET_UNAVAILABLE")});
    assert.deepEqual(await mcp.call("desktop_login",{target:"Example",password:credentials.password}),{status:"INVALID_INPUT",error:errorContract("INVALID_INPUT")});
    assert.ok(audit.some(event=>event.tool==="desktop_login"&&event.status==="AUTH_REQUIRED"));
    assert.ok(f.journal.some(event=>event.event==="desktop_login_result"&&event.code===status));
    const reused=await request(path,{cookie,form:{csrf,...credentials}});
    assert.equal(reused.status,400);
    const observable=JSON.stringify([signedOut,formPage,posted,reused,login,list,audit,f.journal,f.output,f.manager.state("one",target)]);
    for(const marker of ["User-3mpYn7","Pass-Kp5vX8","Domain-Qw7k2J"])assert.ok(!observable.includes(marker));
    assert.deepEqual(await mcp.call("desktop_close",{target:"Example"}),{status:"OK"});
    assert.equal(f.manager.state("one",target).state,"disconnected");
    assert.deepEqual(f.counters(),{spawns:1,contacts:1,submissions:1});
  });
}

test("token, CSRF, form and origin failures use the same generic response",async t=>{
  const f=await fixture(t,"ok");
  const {request,signIn}=setupRouter(t,f.login),cookie=await signIn("one"),other=await signIn("two");
  const path=new URL((await f.login.issue("one",f.targets.resolve("one","Example"))).login_url).pathname;
  const bogus=path.slice(0,-1)+(path.endsWith("A")?"B":"A");
  const generic=await request(bogus,{cookie});
  const same=response=>assert.deepEqual([response.status,response.body],[generic.status,generic.body]);
  same(await request(path,{cookie:other}));
  const valid=await request(path,{cookie});
  const csrf=valid.body.match(/name="csrf" value="([^"]+)"/u)[1];
  const form={csrf,...credentials};
  same(await request(path,{cookie,form,headers:{origin:"https://foreign.example.test"}}));
  same(await request(path,{cookie,form,headers:{origin:"null"}}));
  same(await request(path,{cookie,form,headers:{origin:"null","sec-fetch-site":"same-site"}}));
  same(await request(path,{cookie,form,headers:{"content-type":"application/json"}}));
  same(await request(path,{cookie,form:{...form,username:"x".repeat(4096)}}));
  same(await request(path,{cookie,raw:Buffer.from("csrf="+csrf+"&username=%ff")}));
  same(await request(path,{cookie,form:{...form,csrf:"A".repeat(43)}}));
  same(await request(path,{cookie:other,form}));
  f.advance(600000);
  same(await request(path,{cookie}));
  same(await request(path,{cookie,form}));
  assert.equal(f.counters().submissions,0);
});

test("lockout covers the rolling target and member windows and prevents worker contact",async t=>{
  const rows=Array.from({length:4},(_,i)=>({...target,alias:"Desktop "+i}));
  const f=await fixture(t,"auth-failed",rows);
  const [first,second,third,fourth]=f.targets.forMember("one");
  async function attempt(target){
    assert.equal((await f.manager.beginLogin("one",target)).status,"AUTH_REQUIRED");
    assert.equal((await f.manager.submitCredentials("one",target,credentials)).status,"AUTH_FAILED");
  }
  async function refused(target,retry_in_s){
    const counters=f.counters();
    const expected={status:"RETRY_LATER",retry_in_s};
    assert.deepEqual(await f.manager.beginLogin("one",target),expected);
    assert.deepEqual(await f.manager.submitCredentials("one",target,credentials),expected);
    assert.deepEqual(f.counters(),counters);
  }
  await attempt(first);
  f.advance(1);
  await refused(first,300);
  f.advance(299999);
  await attempt(first);
  await refused(first,600);
  await attempt(second);
  await attempt(third);
  f.advance(300000);
  await attempt(second);
  await attempt(third);
  await refused(fourth,3000);
  f.advance(3000000);
  assert.equal((await f.manager.beginLogin("one",fourth)).status,"AUTH_REQUIRED");
});

test("busy and shutdown share the single member-target lifecycle",async t=>{
  const f=await fixture(t,"hold");
  const target=f.targets.resolve("one","Example");
  const opening=f.manager.beginLogin("one",target);
  assert.equal((await f.manager.beginLogin("one",target)).status,"SESSION_BUSY");
  assert.equal((await opening).status,"AUTH_REQUIRED");
  const pending=f.manager.submitCredentials("one",target,credentials);
  assert.equal((await f.manager.beginLogin("one",target)).status,"SESSION_BUSY");
  await f.manager.closeAll();
  assert.equal((await pending).status,"CANCELLED");
  assert.equal(f.manager.state("one",target).state,"disconnected");
  assert.equal(f.counters().spawns,1);
});

test("supervisor idle and lifetime timers retire a desktop worker",async t=>{
  const scheduled=new Map();
  const timers={
    setTimeout(callback,delay){const id=Symbol();scheduled.set(id,{callback,delay});return id;},
    clearTimeout(id){scheduled.delete(id);}
  };
  const f=await fixture(t,"ok",[target],{timers,idleMs:100,lifetimeMs:200});
  const desktop=f.targets.resolve("one","Example");
  for(const [delay,reason] of [[100,"IDLE_EXPIRED"],[200,"LIFETIME_EXPIRED"]]){
    assert.equal((await f.manager.beginLogin("one",desktop)).status,"AUTH_REQUIRED");
    assert.equal((await f.manager.submitCredentials("one",desktop,credentials)).status,"ACTIVE");
    const timer=[...scheduled.values()].find(entry=>entry.delay===delay);
    assert.ok(timer);
    timer.callback();
    await Promise.resolve();
    assert.equal(f.manager.state("one",desktop).state,"disconnected");
    assert.ok(f.journal.some(event=>event.event==="desktop_state"&&event.reason===reason));
    assert.deepEqual(await f.manager.close("one",desktop),{status:"OK"});
  }
  assert.equal(scheduled.size,0);
});

test("off preserves the tool list and route absence, on adds flat desktop schemas",async t=>{
  const f=await fixture(t,"ok");
  const off=await connectMcp(t),on=await connectMcp(t,createDesktopTools(f)("one"));
  const before=await off.list(),after=await on.list();
  assert.deepEqual(after.filter(tool=>!tool.name.startsWith("desktop_")),before);
  const desktop=after.filter(tool=>tool.name.startsWith("desktop_"));
  assert.deepEqual(desktop.map(tool=>tool.name),["desktop_list","desktop_login","desktop_close"]);
  for(const tool of desktop){
    assert.equal(tool.inputSchema.additionalProperties,false);
    assert.ok(tool.annotations);
    assert.doesNotMatch(JSON.stringify(tool.inputSchema),/oneOf|allOf|credentials|password/u);
  }
  const path=desktopLoginPath+"/"+"A".repeat(43);
  assert.equal((await setupRouter(t).request(path)).status,404);
  assert.equal((await setupRouter(t,f.login).request(path)).status,200);
});

test("launcher validates both desktop sections and wires the member channel only when enabled",async t=>{
  const directory=await mkdtemp(join(tmpdir(),"desktop-config-"));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  const configPath=join(directory,"runtime.json"),membersPath=join(directory,"members.json");
  const base={version:1,mode:"central",runtime_metrics_interval_ms:0,resource:origin+"/mcp",redirects:[],port:9000,maxSessions:2};
  const roster={version:1,members:identities,dp:{},captureSurfaces:[]};
  const runtime={worker:"/opt/worker",workerSha256:pin,directory,capacity:2,memberCapacity:1};
  for(const [deployment,members,code] of [
    [{rdp:null},{},"INVALID_DEPLOYMENT_CONFIG"],
    [{rdp:{...runtime,capacity:0}},{rdp:config},"INVALID_DEPLOYMENT_CONFIG"],
    [{rdp:runtime},{},"INVALID_RDP_CONFIG"],
    [{},{rdp:config},"INVALID_RDP_CONFIG"],
    [{rdp:runtime},{rdp:{...config,targets:[{...target,members:["missing"]}]}},"INVALID_LAUNCHER_INPUT"]
  ]){
    await writeFile(configPath,JSON.stringify({...base,...deployment}));
    await writeFile(membersPath,JSON.stringify({...roster,...members}),{mode:0o600});
    await assert.rejects(startServiceLauncher({configPath,membersPath,preflight:()=>assert.fail("unexpected preflight")}),{code});
  }
  for(const enabled of [false,true]){
    await writeFile(configPath,JSON.stringify({...base,...(enabled?{rdp:runtime}:{})}));
    await writeFile(membersPath,JSON.stringify({...roster,...(enabled?{rdp:config}:{})}));
    const processHandle=new EventEmitter(),exits=[];
    processHandle.exit=code=>exits.push(code);
    const started=await startServiceLauncher({configPath,membersPath,processHandle,log:()=>{},
      preflight:()=>({prerequisites_ready:true}),
      openRuntime:(_config,{ownerChannel,desktopForMember})=>{
        assert.equal(typeof ownerChannel.desktopLoginRouter,enabled?"function":"undefined");
        assert.equal(typeof desktopForMember,enabled?"function":"undefined");
        return {close:()=>ownerChannel.close()};
      }});
    assert.equal(await started.shutdown.stop(),0);
    started.shutdown.dispose();
    assert.deepEqual(exits,[0]);
  }

});


test("desktop journal strips unapproved fields and refuses non-fixed reasons or results",()=>{
  const messages=[];
  const log=diagnosticLogger(line=>messages.push(JSON.parse(line)));
  const extras={member:"marker",alias:"marker",host:"marker",pin:"marker",password:"marker"};
  log({kind:"desktop_login_page",...extras});
  log({kind:"desktop_login_result",code:"ACTIVE",ms:1,...extras});
  log({kind:"desktop_state",state:"active",reason:"ACTIVE",...extras});
  log({kind:"desktop_login_result",code:"MARKER",ms:1});
  log({kind:"desktop_login_result",code:"ACTIVE",ms:-1});
  log({kind:"desktop_state",state:"active",reason:"MARKER"});
  assert.deepEqual(messages,[{event:"desktop_login_page"},{event:"desktop_login_result",code:"ACTIVE",ms:1},
    {event:"desktop_state",state:"active",reason:"ACTIVE"}]);
});


test("member logout invalidates desktop login links and retires only that member's workers", async t => {
  const f = await fixture(t, "ok");
  const router = setupRouter(t, f.login);
  const [target] = f.targets.forMember("one");
  const [peer] = f.targets.forMember("two");
  const login = await f.login.issue("one", target);
  assert.equal(login.status, "AUTH_REQUIRED");
  assert.equal((await f.login.issue("two", peer)).status, "AUTH_REQUIRED");
  const cookie = await router.signIn("one");
  const path = new URL(login.login_url).pathname;
  assert.equal((await router.request(path, {cookie})).status, 200);
  const logout = await router.request("/native-login/member/logout", {cookie, form: {}});
  assert.equal(logout.status, 303);
  assert.equal(f.manager.state("one", target).state, "disconnected");
  assert.equal(f.manager.state("two", peer).state, "auth_required");
  const replacementCookie = await router.signIn("one");
  assert.equal((await router.request(path, {cookie: replacementCookie})).status, 400);
});
