import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {test} from "node:test";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";

function fakeBinding(label){
 const revision=randomUUID(),ref=randomUUID(),id=randomUUID(),uri="isoc-artifact://capture/"+id;
 const metadata={id,uri,mime_type:"image/png",bytes:3};
 const binding={
   policyProfile:"universal",ready:true,closed:0,
   async dispose(){binding.closed++;},
   browserControlAvailable:()=>binding.ready,
   ui:{
     snapshot(...args){
       assert.deepEqual(args,[]);
       return {status:"OK",data:{label,revision,items:[{ref}]}};
     },
     inspect_ref(args){
       assert.deepEqual(Object.keys(args).sort(),["ref","revision"]);
       return {status:args.ref===ref&&args.revision===revision?"OK":"STALE_REFERENCE"};
     },
     act_ref:args=>({status:args.file_ids[0]===id?"OK":"ARTIFACT_UNAVAILABLE"}),
     capture:()=>({status:"OK",data:metadata}),
     artifact_list:()=>({status:"OK",data:{artifacts:[metadata]}})
   },
   readArtifact:async requested=>requested===id?
     {status:"OK",data:{metadata,bytes:Buffer.from(label)}}:{status:"ARTIFACT_UNAVAILABLE"}
 };
 return binding;
}
function fixture(t,options={}){
 const workspace=createBrowserWorkspace({owner:"connection",member:"member",resource:"https://service.test/mcp",...options});
 const primaryBinding=fakeBinding("one");
 const primary=workspace.addPrimary({origin:"https://one.test"},Promise.resolve(primaryBinding),null,"ai");
 t.after(()=>workspace.close());
 const primaryPage=()=>[...primary.pages.keys()][0];
 async function connect(){
   const {server}=createBrowserMcpServer(null,{
     workspace,primarySite:primary,policyProfile:"universal",
     browserUi:primaryBinding.ui,browserControlAvailable:primaryBinding.browserControlAvailable,
     readArtifact:primaryBinding.readArtifact
   });
   const client=new Client({name:"workspace-test",version:"1"});
   const [ct,st]=InMemoryTransport.createLinkedPair();
   await server.connect(st);
   await client.connect(ct);
   const stop=async()=>{await client.close();await server.close();};
   t.after(stop);
   const raw=(name,args={})=>client.callTool({name,arguments:args});
   return {client,stop,raw,call:async(name,args)=>{
     const result=await raw(name,args);
     return JSON.parse(result.content.find(item=>item.type==="text").text);
   }};
 }
 function approve(pending,binding,override={}){
   return workspace.beginSite({connection:"connection",member:"member",
     request:new URL(pending.url).searchParams.get("request"),profile:{origin:"https://two.test",pin:"fixture"},
     prepare:()=>binding,...override});
 }
 async function add(api,binding=fakeBinding("two")){
   const pending=await api.call("site_add");
   assert.equal(pending.status,"OK");
   assert.equal(await approve(pending,binding).verify(),true);
   const {sites}=await api.call("site_list");
   const site=sites.find(s=>s.site_id===pending.site_id);
   return {site_id:site.site_id,page_id:site.page_ids[0]};
 }
 return {workspace,primary,primaryBinding,primaryPage,connect,approve,add};
}

test("UB12 explicit routing, independent concurrent operations and stale handles",async t=>{
 const f=fixture(t);
 const other=fakeBinding("two");
 let release,start;
 const started=new Promise(resolve=>{start=resolve;});
 const delayed=new Promise(resolve=>{release=resolve;});
 other.ui.snapshot=()=>{start();return delayed;};
 const api=await f.connect();
 assert.deepEqual((await api.call("browser_snapshot")).data.label,"one");
 const second=await f.add(api,other);
 const first={site_id:f.primary.id,page_id:f.primaryPage()};
 assert.equal((await api.call("browser_snapshot")).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot",{...first,page_id:second.page_id})).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot",{...first,site_id:randomUUID()})).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("artifact_list",second)).status,"ROUTE_UNAVAILABLE");
 const inFlight=api.call("browser_snapshot",second);
 await started;
 const observed=await api.call("browser_snapshot",first);
 assert.equal(observed.data.label,"one");
 assert.equal(observed.site_id,first.site_id);
 assert.equal(observed.page_id,first.page_id);
 assert.equal((await api.call("browser_inspect_ref",{...second,revision:observed.data.revision,ref:observed.data.items[0].ref})).status,"STALE_REFERENCE");
 assert.equal((await api.call("site_close",{site_id:second.site_id})).status,"OK");
 assert.equal(other.closed,1);
 release({status:"OK",data:{label:"two"}});
 assert.equal((await inFlight).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot")).data.label,"one");
 const replacement=await f.add(api);
 assert.notEqual(replacement.site_id,second.site_id);
 assert.notEqual(replacement.page_id,second.page_id);
 assert.equal((await api.call("browser_snapshot",second)).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot",{...replacement,page_id:second.page_id})).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot",replacement)).data.label,"two");
});

test("UB12 connection-scoped tickets, pending and closing capacity, expiry and one-use verification",async t=>{
 let now=0;
 const f=fixture(t,{capacity:2,now:()=>now,requestTtlMs:1000});
 const api=await f.connect();
 assert.equal((await api.call("site_add",{origin:"https://ignored.test"})).status,"INVALID_INPUT");
 const expired=await api.call("site_add");
 assert.deepEqual(Object.keys(expired).sort(),["site_id","status","url"]);
 assert.equal(new URL(expired.url).origin,"https://service.test");
 assert.equal((await api.call("site_list")).sites[1].phase,"pending");
 assert.equal((await api.call("site_add")).status,"LIMIT_EXCEEDED");
 now=1000;
 assert.equal(f.approve(expired,fakeBinding("two")),null);
 await new Promise(resolve=>setImmediate(resolve));
 const pending=await api.call("site_add");
 const binding=fakeBinding("two");
 binding.ready=false;
 assert.equal(f.approve(pending,binding,{member:"different"}),null);
 assert.equal(f.approve(pending,binding,{connection:"different"}),null);
 const intent=f.approve(pending,binding);
 assert.equal(f.approve(pending,binding),null);
 assert.equal((await api.call("site_list")).sites[1].phase,"human_login");
 assert.equal(await intent.verify(),false);
 binding.ready=true;
 assert.equal(await intent.verify(),true);
 let finish,start;
 const disposing=new Promise(resolve=>{start=resolve;});
 binding.dispose=()=>{start();return new Promise(resolve=>{finish=resolve;});};
 const close=api.call("site_close",{site_id:pending.site_id});
 await disposing;
 assert.equal((await api.call("site_list")).sites[1].phase,"closing");
 assert.equal((await api.call("site_add")).status,"LIMIT_EXCEEDED");
 finish();
 assert.equal((await close).status,"OK");
 assert.equal((await api.call("site_add")).status,"OK");
});

test("UB12 legacy resource and tool compatibility, qualified artifact ownership and reconnect",async t=>{
 const f=fixture(t);
 const api=await f.connect();
 const {tools}=await api.client.listTools();
 assert.ok(tools.find(tool=>tool.name==="browser_snapshot").inputSchema.properties.page_id);
 assert.ok(tools.find(tool=>tool.name==="site_add"));
 const capture=await api.call("browser_capture",{kind:"viewport"});
 assert.equal(capture.site_id,undefined);
 assert.match(capture.data.uri,/^isoc-artifact:\/\/capture\/[^/]+$/u);
 assert.equal((await api.client.readResource({uri:capture.data.uri})).contents[0].blob,Buffer.from("one").toString("base64"));
 const second=await f.add(api);
 const a=await api.call("browser_capture",{site_id:f.primary.id,kind:"viewport"});
 const b=await api.call("browser_capture",{...second,kind:"viewport"});
 assert.equal(a.data.id,capture.data.id);
 assert.equal(b.data.site_id,second.site_id);
 assert.equal(b.data.page_id,second.page_id);
 assert.equal(b.data.uri,"isoc-artifact://capture/"+second.site_id+"/"+b.data.id);
 const foreign=b.data.uri.replace(second.site_id,f.primary.id);
 await assert.rejects(api.client.readResource({uri:foreign}),/Artifact unavailable/);
 await assert.rejects(api.client.readResource({uri:capture.data.uri}),/Artifact unavailable/);
 assert.equal((await api.call("artifact_fetch",{site_id:f.primary.id,id:b.data.id})).status,"ARTIFACT_UNAVAILABLE");
 assert.equal((await api.call("browser_act_ref",{site_id:f.primary.id,file_ids:[b.data.id]})).status,"ARTIFACT_UNAVAILABLE");
 const fetched=await api.raw("artifact_fetch",{site_id:second.site_id,id:b.data.id});
 assert.equal(fetched.content[0].resource.uri,b.data.uri);
 assert.equal(JSON.parse(fetched.content[1].text).site_id,second.site_id);
 const before=await api.call("site_list");
 await api.stop();
 const reconnected=await f.connect();
 assert.deepEqual(await reconnected.call("site_list"),before);
 assert.equal((await reconnected.client.readResource({uri:b.data.uri})).contents[0].uri,b.data.uri);
 assert.equal((await reconnected.call("logout",{site_id:f.primary.id})).status,"OK");
 assert.equal((await reconnected.call("browser_snapshot")).data.label,"two");
 assert.equal(f.primaryBinding.closed,1);
 await assert.rejects(reconnected.client.readResource({uri:a.data.uri}),/Artifact unavailable/);
});

test("UB12 revocation closes all sites and disposes late allocations",async t=>{
 const f=fixture(t);
 const api=await f.connect();
 const live=fakeBinding("two"),late=fakeBinding("end");
 await f.add(api,live);
 const pending=await api.call("site_add");
 let allocate,start;
 const allocating=new Promise(resolve=>{start=resolve;});
 const attempt=f.approve(pending,null,{prepare:({signal})=>new Promise(resolve=>{
   start(signal);
   allocate=resolve;
 })});
 const signal=await allocating;
 const revoke=f.workspace.close();
 assert.equal(signal.aborted,true);
 assert.equal((await api.call("browser_snapshot")).status,"ROUTE_UNAVAILABLE");
 allocate(late);
 assert.equal(await revoke,true);
 assert.equal(await attempt.verify(),false);
 assert.equal(live.closed,1);
 assert.equal(late.closed,1);
 assert.equal(f.primaryBinding.closed,1);
 assert.equal((await api.call("site_add")).status,"AUTH_REQUIRED");
});

test("UB12 page ambiguity and stale page replacement within one site",async t=>{
 const f=fixture(t),api=await f.connect(),site_id=f.primary.id;
 const otherPage=f.workspace.addPage(site_id,{snapshot:()=>({status:"OK",data:{label:"tab"}})});
 assert.equal((await api.call("browser_snapshot",{site_id})).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot",{site_id,page_id:otherPage})).data.label,"tab");
 assert.equal(f.workspace.removePage(site_id,otherPage),true);
 assert.equal((await api.call("browser_snapshot",{site_id,page_id:otherPage})).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot")).data.label,"one");
});

test("UB12 spontaneous site end quarantines failed cleanup and leaves its peer active",async t=>{
 const f=fixture(t,{capacity:2}),api=await f.connect();
 const pending=await api.call("site_add");
 let end;
 const binding=fakeBinding("two");
 binding.dispose=async()=>{throw Error("fixture cleanup failure");};
 const intent=f.approve(pending,null,{prepare:({onEnded})=>{end=onEnded;return binding;}});
 assert.equal(await intent.verify(),true);
 end();
 assert.equal((await api.call("site_close",{site_id:pending.site_id})).status,"OUTCOME_UNKNOWN");
 assert.equal((await api.call("site_list")).sites[1].phase,"closing");
 assert.equal((await api.call("site_add")).status,"LIMIT_EXCEEDED");
 assert.equal((await api.call("browser_snapshot")).data.label,"one");
});

test("UB12 native registry IDs replace the fallback and stale routes stay bound to the original page",async t=>{
 const workspace=createBrowserWorkspace({owner:"connection",member:"member",resource:"https://service.test/mcp"});
 t.after(()=>workspace.close());
 const binding=fakeBinding("native");
 const first={id:randomUUID(),ui:binding.ui};
 const second={id:randomUUID(),ui:fakeBinding("popup").ui};
 let pages=[first];
 binding.listPages=()=>pages;
 const ready=Promise.resolve(binding);
 const site=workspace.addPrimary({origin:"https://app.test"},ready,null,"ai");
 await ready;
 assert.deepEqual(workspace.list()[0].page_ids,[first.id]);
 const captured=workspace.resolve(site.id,undefined,true);
 assert.equal(captured.ui,first.ui);
 pages=[first,second];
 assert.deepEqual(workspace.list()[0].page_ids,[first.id,second.id]);
 assert.equal(workspace.resolve(site.id,undefined,true),null);
 assert.equal(workspace.resolve(site.id,second.id,true).ui,second.ui);
 pages=[second];
 assert.equal(workspace.live(captured),false);
 assert.equal(workspace.resolve(site.id,first.id,true),null);
 assert.equal(workspace.resolve(site.id,undefined,true).ui,second.ui);
});

test("UB12 trusted consent decline and restart are site-local and hand-back gates dispatch",async t=>{
 let reserved=0;
 const {workspace,primary}=fixture(t,{
  reserve:()=>{reserved++;return true;},release:()=>{reserved--;}
 });
 const requested=workspace.requestSite();
 const request=new URL(requested.url).searchParams.get("request");
 assert.equal(workspace.hasRequest("other",request),false);
 assert.equal(workspace.declineRequest("other",request),null);
 const pending=workspace.beginSite({connection:"connection",member:"member",request,
  profile:{origin:"https://two.test",authorities:[{origin:"https://idp.test",role:"signin"}]},
  prepare:({profile,restart,verify})=>{
   assert.equal(profile.authorities[0].role,"signin");
   siteRestart=restart;
   handBack=verify;
   binding.ready=false;
   return binding;
  }});
 const binding=fakeBinding("two");
 let siteRestart,handBack,finish;
 await pending.binding;
 assert.equal(workspace.hasRequest("member",request),false);
 const verifying=handBack(()=>new Promise(resolve=>{finish=()=>{binding.ready=true;resolve(true);};}));
 await Promise.resolve();
 assert.equal(workspace.list().find(site=>site.site_id===pending.site_id).phase,"verifying");
 assert.equal(workspace.resolve(pending.site_id,undefined,true),null);
 assert.ok(workspace.resolve(primary.id,undefined,true));
 finish();
 assert.equal(await verifying,true);
 assert.ok(workspace.resolve(pending.site_id,undefined,true));
 await workspace.closeSite(pending.site_id);

 const unready=workspace.requestSite();
 const next=workspace.beginSite({connection:"connection",member:"member",request:new URL(unready.url).searchParams.get("request"),
  profile:{origin:"https://two.test"},prepare:({restart})=>{siteRestart=restart;return fakeBinding("retry");}});
 await next.binding;
 const retry=await siteRestart();
 assert.equal(retry.status,"OK");
 assert.notEqual(retry.site_id,next.site_id);
 assert.equal(reserved,1);
 assert.equal(await workspace.declineRequest("member",new URL(retry.url).searchParams.get("request")),true);
 assert.equal(reserved,0);
 assert.ok(workspace.resolve(primary.id,undefined,true));
});
