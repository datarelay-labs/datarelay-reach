import assert from "node:assert/strict";
import {mkdtemp,readFile,readdir,rm,stat} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import {Readable} from "node:stream";
import {createMemberChannel,hashInvitation} from "./member_channel.mjs";
import {createDpTargetPolicy} from "./dp_target.mjs";
import {createSiteRegistry,registeredSiteLimit} from "./site_registry.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";
import {createSessionStateStore} from "../browser/session_state.mjs";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";

const entry=(name,alias=name)=>({kind:"generic",origin:"https://"+name+".example",alias});
const pin="sha256//"+"A".repeat(43)+"=";
async function fixture(t){
 const directory=await mkdtemp(join(tmpdir(),"isoc-site-registry-"));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const dpPolicy=createDpTargetPolicy({resolve:async()=>["8.8.8.8"],probe:async()=>({authorized:true,hostnameOk:true,pin})});
 const members=new Map([["alice",{}],["bob",{}]]);
 const options={directory,dpPolicy,identity:member=>members.get(member)};
 return {registry:createSiteRegistry(options),options,directory};
}

test("batch registration appends, persists only record fields, and supports edit and delete",async t=>{
 const {registry,options,directory}=await fixture(t);
 const first=(await registry.add("alice",[entry("one")])).sites[0];
 const batch=await registry.add("alice",[entry("two"),{kind:"dp",origin:"dp.example",account:"member@example"}]);
 assert.equal(batch.status,"OK");
 const second=createSiteRegistry(options);
 assert.deepEqual(second.list("alice"),[first,...batch.sites]);
 const [name]=await readdir(directory),path=join(directory,name);
 assert.equal((await stat(path)).mode&0o777,0o600);
 const data=JSON.parse(await readFile(path,"utf8"));
 assert.deepEqual(Object.keys(data[2]).sort(),["account","alias","created","kind","origin","site_id","updated"]);
 assert.equal(data[2].origin,"https://dp.example");
 assert.equal((await second.change("alice",first.site_id,{alias:"Renamed",origin:"https://new.example"})).status,"OK");
 assert.equal(registry.select("alice","renamed").site.origin,"https://new.example");
 assert.equal((await registry.change("alice",first.site_id,null)).status,"OK");
 assert.deepEqual(second.list("alice"),batch.sites);
});

test("a site can be added by origin alone; kind follows the account and an explicit kind is still enforced",async t=>{
 const {registry}=await fixture(t);
 const docs=await registry.add("alice",[{origin:"https://docs.example"}]);
 assert.equal(docs.status,"OK");
 assert.equal(docs.sites[0].kind,"generic");
 assert.equal(docs.sites[0].alias,"docs.example");
 const dp=await registry.add("alice",[{origin:"https://dp.example",account:"member@example"}]);
 assert.equal(dp.status,"OK");
 assert.equal(dp.sites[0].kind,"dp");
 assert.equal(dp.sites[0].account,"member@example");
 for(const bad of [{},{origin:"https://x.example",kind:"dp"},{origin:"https://x.example",kind:"other"},{origin:"https://x.example",kind:"generic",account:"a"},
     {origin:"https://x.example",extra:true},{kind:"generic"}])
   assert.equal((await registry.add("alice",[bad])).status,"INVALID_INPUT",JSON.stringify(bad));
 assert.equal(registry.list("alice").length,2);
});

test("a refused site_add leaves a ready site, its sign-in state and its tools untouched",async t=>{
 const {registry}=await fixture(t);
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:"https://service.example/mcp",registry,capacity:2});
 t.after(()=>workspace.close());
 const [first]=(await registry.add("alice",[entry("one")])).sites;
 const binding={browserControlAvailable:()=>true,dispose:async()=>{},
   ui:{snapshot:()=>({status:"OK",data:{label:"one"}})}};
 const primary=workspace.addPrimary(first,Promise.resolve(binding),null,"ai");
 const {handlers}=createBrowserMcpServer(null,{workspace,primarySite:primary,browserUi:binding.ui,browserControlAvailable:binding.browserControlAvailable});
 const call=async(name,args={})=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 const before=await call("site_list"),authBefore=await call("auth_status");
 assert.equal(before.sites[0].auth_state,"ready");
 assert.equal(authBefore.action,"NONE");
 for(const args of [{},{origin:"http://insecure.example"},{origin:"https://x.example",kind:"dp"},{sites:[]},{sites:[{origin:"https://x.example"}],origin:"https://y.example"}])
   assert.equal((await call("site_add",args)).status,"INVALID_INPUT",JSON.stringify(args));
 assert.deepEqual(await call("site_list"),before);
 assert.deepEqual(await call("auth_status"),authBefore);
 assert.deepEqual(await call("browser_snapshot"),{status:"OK",data:{label:"one"}});
 assert.equal((await call("site_add",{origin:"https://two.example"})).status,"OK");
 assert.equal((await call("site_list")).sites.find(site=>site.alias==="one").auth_state,"ready");
 // With two registered sites a call must name its site; the first one is still signed in and answers.
 assert.equal((await call("browser_snapshot",{site_id:"one"})).data.label,"one");
});

function memberTools(t,registry,options={}){
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:"https://service.example/mcp",registry,...options});
 t.after(()=>workspace.close());
 const {handlers}=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>true});
 const call=async(name,args)=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 return {workspace,call};
}

test("origin-only tools reuse a member's DP registration at the registry limit without another pending slot",async t=>{
 const {registry}=await fixture(t);
 const origin="https://app.example";
 const [dp]=(await registry.add("alice",[{origin,account:"alice-account"}])).sites;
 const [other]=(await registry.add("bob",[{origin}])).sites;
 await registry.add("alice",Array.from({length:registeredSiteLimit-1},(_,i)=>entry("other-"+i)));
 const before=registry.list("alice");
 const {workspace,call}=memberTools(t,registry,{capacity:1});
 const first=await call("site_add",{origin:origin+"/"});
 assert.equal(first.status,"OK");
 assert.equal(first.site_id,dp.site_id);
 assert.equal(first.kind,"dp");
 const pending=workspace.list();
 assert.equal(pending.length,1);
 assert.equal(pending[0].phase,"pending");
 const again=await call("site_login",{origin});
 assert.equal(again.status,"OK");
 assert.equal(again.site_id,dp.site_id);
 assert.deepEqual(workspace.list(),pending);
 assert.equal((await call("site_add",{origin:"https://unknown.example"})).status,"LIMIT_EXCEEDED");
 assert.equal(await workspace.registered.close(dp.site_id,"closed_by_request"),true);
 const unrelated=before[1];
 let disposed=false;
 workspace.addPrimary(unrelated,Promise.resolve({dispose:async()=>{disposed=true;}}),null,"ai");
 const beforeForce=workspace.list();
 const forced=await call("site_login",{origin,force:true});
 assert.equal(forced.status,"LIMIT_EXCEEDED");
 assert.equal(forced.site_id,dp.site_id);
 assert.equal(disposed,false);
 assert.deepEqual(workspace.list(),beforeForce);
 assert.deepEqual(registry.list("alice"),before);
 const bob=memberTools(t,registry,{member:"bob"});
 assert.equal((await bob.call("site_login",{origin})).site_id,other.site_id);
 assert.deepEqual(registry.list("bob"),[other]);
});

test("explicit kind and account retain registration matching and policy",async t=>{
 const {registry}=await fixture(t);
 const origin="https://app.example",dpOrigin="https://dp.example";
 const [generic,dp]=(await registry.add("alice",[{origin},{origin:dpOrigin,account:"alice-account"}])).sites;
 const {call}=memberTools(t,registry,{capacity:4});
 const addedDp=await call("site_login",{origin,account:"alice-account"});
 assert.equal(addedDp.status,"OK");
 assert.equal(addedDp.kind,"dp");
 assert.notEqual(addedDp.site_id,generic.site_id);
 const addedGeneric=await call("site_add",{origin:dpOrigin,kind:"generic"});
 assert.equal(addedGeneric.status,"OK");
 assert.equal(addedGeneric.kind,"generic");
 assert.notEqual(addedGeneric.site_id,dp.site_id);
 assert.equal((await call("site_login",{origin,kind:"dp",account:"alice-account"})).site_id,addedDp.site_id);
 assert.equal((await call("site_add",{origin:dpOrigin,kind:"generic"})).site_id,addedGeneric.site_id);
 assert.equal((await call("site_add",{origin:"https://unknown.example"})).status,"OK");
 assert.deepEqual(registry.list("alice").slice(0,2),[generic,dp]);
 assert.equal(registry.list("alice").length,5);
});

test("duplicate origins prefer a working or saved sign-in, then the oldest registration",async t=>{
 const {options,directory}=await fixture(t);
 let clock=0;
 const registry=createSiteRegistry({...options,clock:()=>++clock});
 const origin="https://app.example";
 const [oldest,newer]=(await registry.add("alice",[{origin},{origin,account:"alice-account"}])).sites;
 const store=await createSessionStateStore({directory:join(directory,"sessions")});
 const {workspace,call}=memberTools(t,registry,{preparePublic:()=>{},sessionPersistence:{store}});
 assert.equal(workspace.publicContext.registeredOrigin(origin),oldest.site_id);
 assert.equal((await call("site_add",{origin})).site_id,oldest.site_id);
 assert.equal(await workspace.registered.close(oldest.site_id,"closed_by_request"),true);
 const key={member:"alice",siteId:newer.site_id,origin};
 await store.save({...key,state:{cookies:[],origins:[{origin,localStorage:[{name:"fixture",value:"saved"}]}]}});
 assert.equal(workspace.publicContext.registeredOrigin(origin),newer.site_id);
 assert.equal(workspace.registered.find({origin}).site_id,newer.site_id);
 assert.equal(workspace.registered.find({origin,alias:"different"}),null);
 assert.ok(await store.exists(key));
 await store.remove(key);
 const binding={dispose:async()=>{}};
 workspace.addPrimary(newer,Promise.resolve(binding),null,"ai");
 assert.equal(workspace.publicContext.registeredOrigin(origin),newer.site_id);
 assert.equal((await call("site_login",{origin})).site_id,newer.site_id);
 assert.equal(registry.select("alice","app.example").status,"AMBIGUOUS_SITE");
 assert.deepEqual(registry.list("alice"),[oldest,newer]);
});

test("unknown and other members cannot list, select, change or delete a member's sites",async t=>{
 const {registry}=await fixture(t);
 const [site]=(await registry.add("alice",[entry("one")])).sites;
 assert.deepEqual(registry.list("bob"),[]);
 assert.equal(registry.select("bob",site.site_id).status,"SITE_UNAVAILABLE");
 assert.equal(registry.select("bob","one").status,"SITE_UNAVAILABLE");
 assert.equal((await registry.change("bob",site.site_id,{alias:"Other"})).status,"SITE_UNAVAILABLE");
 assert.equal((await registry.change("bob",site.site_id,null)).status,"SITE_UNAVAILABLE");
 assert.equal((await registry.add("unknown",[entry("two")])).status,"INVALID_INPUT");
 assert.deepEqual(registry.list("alice"),[site]);
});

test("case-insensitive aliases resolve uniquely or return the exact ambiguity candidates",async t=>{
 const {registry}=await fixture(t);
 const {sites}=await registry.add("alice",[entry("one","Shared"),entry("two","shared"),entry("three","Unique")]);
 assert.deepEqual(registry.select("alice","SHARED"),{status:"AMBIGUOUS_SITE",candidates:sites.slice(0,2)});
 assert.deepEqual(registry.select("alice","unique").site,sites[2]);
 assert.deepEqual(registry.select("alice",sites[1].site_id).site,sites[1]);
});

test("the existing destination policy rejects unsafe add and edit without partial writes",async t=>{
 const {registry}=await fixture(t);
 const inputs=["http://wrong.example","https://user:pass@target.example","https://127.0.0.1","https://10.0.0.1","https://[::1]"];
 const [saved]=(await registry.add("alice",[entry("saved")])).sites;
 for(const kind of ["generic","dp"])for(const origin of inputs){
   const bad={kind,origin,...(kind==="dp"?{account:"example"}:{})};
   assert.equal((await registry.add("alice",[entry("valid"),bad])).status,"INVALID_INPUT",origin);
   assert.equal((await registry.change("alice",saved.site_id,{origin})).status,"INVALID_INPUT",origin);
 }
 assert.deepEqual(registry.list("alice"),[saved]);
});

test("MCP reuses ready sessions, evicts only the least recently used idle binding and keeps registrations",async t=>{
 const {registry}=await fixture(t);
 let now=0,signIns=0;
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:"https://service.example/mcp",registry,capacity:2,now:()=>++now});
 t.after(()=>workspace.close());
 const [first]=(await registry.add("alice",[entry("one")])).sites;
 const fake=label=>{
   const binding={browserControlAvailable:()=>true,closed:false,expired:false,
     dispose:async()=>{binding.closed=true;},ui:{snapshot:()=>binding.expired?{status:"AUTH_REQUIRED"}:{status:"OK",data:{label}}}};
   return binding;
 };
 const firstBinding=fake("one");
 const primary=workspace.addPrimary(first,Promise.resolve(firstBinding),null,"ai");
 const {handlers}=createBrowserMcpServer(null,{workspace,primarySite:primary,browserUi:firstBinding.ui,browserControlAvailable:firstBinding.browserControlAvailable});
 const call=async(name,args={})=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 assert.deepEqual(await call("browser_snapshot"),{status:"OK",data:{label:"one"}});
 const explicit=await call("browser_snapshot",{site_id:first.site_id});
 assert.equal(explicit.site_id,first.site_id);
 const added=await call("site_add",{sites:[entry("two"),entry("three"),entry("four")]});
 const {sites:[second,third,fourth]}=added;
 assert.equal(new URL(second.login_url).origin,"https://service.example");
 assert.equal((await call("site_list")).sites.filter(site=>site.active).length,1);
 const login=async site=>{
   const pending=await call("browser_snapshot",{site_id:site.alias});
   assert.equal(pending.status,"AUTH_REQUIRED");
   assert.equal(pending.site_id,site.site_id);
   // The answer carries the one stable link; following it (what the sign-in page does) activates the site and yields the request.
   assert.equal(pending.login_url,workspace.registered.loginLink(site.site_id));
   const binding=fake(site.alias),request=new URL((await workspace.registered.activate(site.site_id)).login_url).searchParams.get("request");
   const prepare=()=>{signIns++;return binding;};
   assert.equal(workspace.beginSite({connection:"grant",member:"bob",request,profile:{...site,generic:true},prepare}),null);
   const attempt=workspace.beginSite({connection:"grant",member:"alice",request,profile:{...site,generic:true},prepare});
   assert.equal(await attempt.verify(),true);
   return binding;
 };
 const secondBinding=await login(second);
 assert.equal((await call("browser_snapshot",{site_id:"ONE"})).data.label,"one");
 assert.equal((await call("browser_snapshot",{site_id:first.site_id})).data.label,"one");
 assert.equal(signIns,1);

 // In-flight work on both bindings prevents a new activation.
 const held=[];
 for(const site of [first,second])held.push(workspace.track(workspace.resolve(site.site_id,undefined,false),
   ()=>new Promise(resolve=>releases.push(resolve))));
 const releases=[];
 const refused=await call("browser_snapshot",{site_id:fourth.site_id});
 assert.equal(refused.status,"LIMIT_EXCEEDED");
 assert.deepEqual(refused.active_sites.map(site=>site.alias),["one","two"]);
 for(const release of releases)release();
 await Promise.all(held);
 await call("browser_snapshot",{site_id:"one"});
 const thirdBinding=await login(third);
 assert.equal(secondBinding.closed,true);
 assert.equal(firstBinding.closed,false);
 assert.equal((await call("site_close",{site_id:"three"})).status,"OK");
 assert.equal(thirdBinding.closed,true);
 assert.equal((await call("site_list")).sites.length,4);
 assert.equal((await call("site_list")).sites.find(site=>site.alias==="three").auth_state,"none");
 assert.equal((await call("site_update",{site_id:"one",alias:"Renamed"})).status,"OK");
 assert.equal((await call("browser_snapshot",{site_id:"Renamed"})).data.label,"one");
 assert.equal(firstBinding.closed,false);
 assert.equal((await call("site_update",{site_id:"Renamed",origin:"https://new.example"})).origin,"https://new.example");
 assert.equal(firstBinding.closed,true);
 assert.equal((await call("site_remove",{site_id:"Renamed"})).status,"OK");
 assert.equal((await call("site_list")).sites.some(site=>site.site_id===first.site_id),false);
});

test("expired binding reports AUTH_REQUIRED with a trusted link and resumes the same site after hand-back",async t=>{
 const {registry}=await fixture(t);
 const [site]=(await registry.add("alice",[entry("one")])).sites;
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:"https://service.example/mcp",registry});
 t.after(()=>workspace.close());
 let expired=true,verify;
 const binding={browserControlAvailable:()=>true,dispose:async()=>{},
   reauthenticate:async handBack=>{verify=handBack;return "https://service.example/native-login/00000000-0000-0000-0000-000000000000/";},
   ui:{snapshot:()=>({status:expired?"AUTH_REQUIRED":"OK"})}};
 const primary=workspace.addPrimary(site,Promise.resolve(binding),null,"ai");
 const {handlers}=createBrowserMcpServer(null,{workspace,primarySite:primary,browserUi:binding.ui,browserControlAvailable:binding.browserControlAvailable});
 const call=async name=>JSON.parse((await handlers.callTool({params:{name,arguments:{site_id:site.site_id}}},{})).content[0].text);
 const blocked=await call("browser_snapshot");
 assert.equal(blocked.status,"AUTH_REQUIRED");
 assert.equal(blocked.site_id,site.site_id);
 assert.match(blocked.login_url,/^https:\/\/service\.example\/native-login\//u);
 assert.equal((await call("auth_status")).auth_state,"expired");
 assert.equal(await verify(()=>{expired=false;return true;}),true);
 assert.equal((await call("browser_snapshot")).status,"OK");
});

test("registered capacity allows fifty inactive sites and rejects the fifty-first",async t=>{
 const {registry}=await fixture(t);
 assert.equal((await registry.add("alice",Array.from({length:50},(_,i)=>entry("site-"+i)))).status,"OK");
 assert.deepEqual(await registry.add("alice",[entry("too-many")]),{status:"LIMIT_EXCEEDED",limit:50});
 assert.equal(registry.list("alice").length,50);
 assert.equal((await registry.add("bob",[entry("independent")])).status,"OK");
});

test("a retired primary handle can be activated again using the connection's base slot",async t=>{
 const {registry}=await fixture(t);
 const [site]=(await registry.add("alice",[entry("one")])).sites;
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:"https://service.example/mcp",registry,
   capacity:1,reserve:()=>assert.fail("the base slot must not consume an additional slot")});
 t.after(()=>workspace.close());
 const initial=workspace.addPrimary(site,Promise.resolve({dispose:async()=>{}}),null,"ai");
 assert.equal(await workspace.registered.close(site.site_id),true);
 const pending=await workspace.registered.activate(site.site_id);
 assert.equal(pending.status,"OK");
 assert.equal(pending.auth_state,"login_required");
 const binding={browserControlAvailable:()=>true,dispose:async()=>{}};
 const request=new URL(pending.login_url).searchParams.get("request");
 const attempt=workspace.beginSite({connection:"grant",member:"alice",request,profile:{...site,generic:true},prepare:()=>binding});
 assert.equal(await attempt.verify(),true);
 assert.equal(workspace.closeBinding(initial),null);
 assert.equal(workspace.registered.status(site.site_id).auth_state,"ready");
});

test("Member Console resumes OAuth without selecting a registered site",async t=>{
 const {options,directory}=await fixture(t);
 const code="fixture-"+"x".repeat(40),origin="https://service.example";
 const channel=createMemberChannel({origin,members:[{id:"alice",codeHash:hashInvitation(code)}],dpPolicy:options.dpPolicy,
   registryDirectory:directory,genericEnabled:true,siteConsentEnabled:true,loginTtlMs:1000,maxSessions:10});
 t.after(()=>channel.close());
 const resume="r".repeat(43);
 const request=(url,fields,cookie)=>new Promise((resolve,reject)=>{
   const body=fields?new URLSearchParams(fields).toString():"";
   const req=Readable.from(body?[Buffer.from(body)]:[]);
   Object.assign(req,{url,method:fields?"POST":"GET",query:Object.fromEntries(new URL(url,origin).searchParams),
     headers:{origin,cookie,...(fields?{"content-type":"application/x-www-form-urlencoded","content-length":String(body.length)}:{})}});
   req.get=name=>req.headers[name];
   const headers={};
   const res={locals:{},
     set(){return this;},type(){return this;},status(code){this.code=code;return this;},
     append(name,value){headers[name]=value;return this;},
     send(html){resolve({status:this.code,html,headers});},
     redirect(status,location){resolve({status,location,headers});},sendStatus(status){resolve({status});}};
   channel.router(req,res,error=>reject(error??Error("Member route not found")));
 });
 const signed=await request("/member/session",{member:"alice",code,resume});
 assert.equal(signed.status,303);
 const cookie=signed.headers["Set-Cookie"].split(";")[0];
 const resumed=await request("/member/?resume="+resume,null,cookie);
 assert.equal(resumed.location,"/authorize?resume="+resume);
 const empty=await channel.admit(null,{member:"alice"});
 assert.equal(empty.connectionOnly,true);
 assert.equal(empty.owner,"alice");
 assert.equal(empty.origin,undefined);
 // Owner decision 2026-12-12: a member may hold concurrent connections; the gateway enforces the per-member cap.
 const second=await channel.admit(null,{member:"alice"});
 assert.equal(second.connectionOnly,true);
 assert.equal(second.owner,"alice");
 second.release();
 empty.release();
 const first=await request("/member/target",{genericOrigin:"https://first.example",resume},cookie);
 assert.equal(first.location,"/authorize?resume="+resume);
 const batch=await request("/member/batch",{origins:"https://second.example\nhttps://third.example",dp:"fourth.example fixture"},cookie);
 assert.equal(batch.status,303);
 const screen=await request("/member/",null,cookie);
 assert.match(screen.html,/Registered sites/u);
 for(const name of ["first","second","third","fourth"])assert.match(screen.html,new RegExp("https://"+name+"\\.example","u"));
 assert.match(screen.html,/id="pending-logins"/u);
 const admitted=await channel.admit(null,{member:"alice"});
 assert.equal(admitted.origin,undefined);
 assert.equal(admitted.connectionOnly,true);
 admitted.release();
});

test("a registered site keeps its saved target when its DNS answer rotates, and loses it when the pinned address is gone",async t=>{
 const directory=await mkdtemp(join(tmpdir(),"isoc-site-rotation-"));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 let answer=["8.8.8.8","8.8.4.4"],script=[];
 const dpPolicy=createDpTargetPolicy({resolve:async()=>[...(script.length?script.shift():answer)],probe:async()=>({authorized:true,hostnameOk:true,pin})});
 const code="fixture-"+"x".repeat(40);
 const channel=createMemberChannel({origin:"https://service.example",members:[{id:"alice",codeHash:hashInvitation(code)}],dpPolicy,
   registryDirectory:directory,genericEnabled:true,siteConsentEnabled:true,loginTtlMs:1000,maxSessions:10});
 t.after(()=>channel.close());
 const aliceIdentity={};
 const registry=createSiteRegistry({directory,dpPolicy,identity:member=>member==="alice"?aliceIdentity:undefined});
 const added=await registry.add("alice",[entry("app")]);
 assert.equal(added.status,"OK");
 const profile=await registry.prepare(added.sites[0]);
 assert.equal(profile.connectAddress,"8.8.8.8");
 assert.equal(await channel.matchSiteProfile("alice",profile),true);
 // The same addresses in another order are the same target.
 answer=["8.8.4.4","8.8.8.8"];
 assert.equal(await channel.matchSiteProfile("alice",profile),true);
 // An address that is no longer served is not.
 answer=["8.8.4.4","1.1.1.1"];
 assert.equal(await channel.matchSiteProfile("alice",profile),false);
 // A forbidden address that appears only in the second lookup is not.
 script=[["8.8.4.4","8.8.8.8"],["8.8.4.4","10.0.0.1","8.8.8.8"]];
 assert.equal(await channel.matchSiteProfile("alice",profile),false);
 // Another member never matches it.
 answer=["8.8.8.8","8.8.4.4"];
 assert.equal(await channel.matchSiteProfile("bob",profile),false);
});
