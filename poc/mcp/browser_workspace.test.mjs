import {errorContract} from "./error_contract.mjs";
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {fileURLToPath} from "node:url";
import {randomUUID} from "node:crypto";
import {test} from "node:test";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {AjvJsonSchemaValidator} from "@modelcontextprotocol/sdk/validation/ajv";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";
import {openWorkerBinding} from "../worker-host/binding_proxy.mjs";
import {BrowserWorkerSupervisor} from "../worker-host/supervisor.mjs";

function fakeBinding(label){
 const revision=randomUUID(),ref=randomUUID(),id=randomUUID(),uri="isoc-artifact://capture/"+id;
 const metadata={id,uri,mime_type:"image/png",bytes:3};
 const tileId=randomUUID();
 const tiles=[metadata,{...metadata,id:tileId,uri:"isoc-artifact://capture/"+tileId}];
 const binding={
   ready:true,closed:0,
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
     capture:({kind})=>({status:"OK",data:kind==="full_page"?{tiles}:metadata}),
     artifact_list:()=>({status:"OK",data:{artifacts:[metadata]}})
   },
   readArtifact:async requested=>tiles.some(item=>item.id===requested)?
     {status:"OK",data:{metadata:tiles.find(item=>item.id===requested),bytes:Buffer.from(label)}}:{status:"ARTIFACT_UNAVAILABLE"}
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
     workspace,primarySite:primary,browserUi:primaryBinding.ui,browserControlAvailable:primaryBinding.browserControlAvailable,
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
 assert.match(tools.find(tool=>tool.name==="browser_capture").description,/render metadata.*ordered tiles/u);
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
 const multi=await api.call("browser_capture",{...second,kind:"full_page"});
 assert.equal(multi.status,"OK");
 assert.equal(multi.data.tiles.length,2);
 for(const tile of multi.data.tiles){
   assert.equal(tile.uri,"isoc-artifact://capture/"+second.site_id+"/"+tile.id);
   assert.equal(tile.page_id,second.page_id);
   assert.equal((await api.client.readResource({uri:tile.uri})).contents[0].blob,Buffer.from("two").toString("base64"));
 }
 const foreign=b.data.uri.replace(second.site_id,f.primary.id);
 await assert.rejects(api.client.readResource({uri:foreign}),/Artifact unavailable/);
 await assert.rejects(api.client.readResource({uri:capture.data.uri}),/Artifact unavailable/);
 assert.equal((await api.call("artifact_fetch",{site_id:f.primary.id,id:b.data.id})).status,"ARTIFACT_UNAVAILABLE");
 assert.equal((await api.call("browser_act_ref",{site_id:f.primary.id,file_ids:[b.data.id]})).status,"ARTIFACT_UNAVAILABLE");
 const fetched=await api.raw("artifact_fetch",{site_id:second.site_id,id:b.data.id});
 assert.equal(fetched.content[0].resource.uri,b.data.uri);
 assert.deepEqual(fetched.structuredContent,JSON.parse(fetched.content[1].text));
 assert.equal(fetched.structuredContent.site_id,second.site_id);
 assert.equal(fetched.structuredContent.resource_uri,b.data.uri);
 // The structured copy of the delivery contract is qualified exactly like the text copy: site, resource and next request.
 const ranged=await api.raw("artifact_fetch",{site_id:second.site_id,id:b.data.id,offset:0,limit:1024});
 const info=JSON.parse(ranged.content[1].text);
 assert.deepEqual(ranged.structuredContent,info);
 assert.equal(info.site_id,second.site_id);
 assert.equal(info.payload_complete,true);
 assert.equal(info.is_final_chunk,true);
 assert.equal(info.resource_uri,ranged.content[0].resource.uri);
 assert.equal(info.resource_uri.startsWith("isoc-artifact://capture/"+second.site_id+"/"),true);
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

test("UB12 trusted consent decline and cancellation are site-local and hand-back gates dispatch",async t=>{
 let reserved=0;
 const {workspace,primary}=fixture(t,{
  reserve:()=>{reserved++;return true;},release:()=>{reserved--;}
 });
 const requested=workspace.requestSite();
 const request=new URL(requested.url).searchParams.get("request");
 assert.equal(workspace.hasRequest("other",request),false);
 assert.equal(workspace.declineRequest("other",request),null);
 const pending=workspace.beginSite({connection:"connection",member:"member",request,
  profile:{origin:"https://two.test"},
  prepare:({profile,verify})=>{
   assert.equal(profile.origin,"https://two.test");
   handBack=verify;
   binding.ready=false;
   return binding;
  }});
 const binding=fakeBinding("two");
 let handBack,finish;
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
  profile:{origin:"https://two.test"},prepare:()=>fakeBinding("retry")});
 await next.binding;
 await next.cancel();
 const retry=workspace.requestSite();
 assert.equal(retry.status,"OK");
 assert.notEqual(retry.site_id,next.site_id);
 assert.equal(reserved,1);
 assert.equal(await workspace.declineRequest("member",new URL(retry.url).searchParams.get("request")),true);
 assert.equal(reserved,0);
 assert.ok(workspace.resolve(primary.id,undefined,true));
});

test("UB14 replacement adoption checks each profile, cancels pending sign-in, and rejects concurrent claims",async t=>{
 const f=fixture(t),old=await f.connect();
 const secondBinding=fakeBinding("two");
 let clearCount=0;
 secondBinding.clearClientState=()=>{clearCount++;return true;};
 const second=await f.add(old,secondBinding);
 const pending=await old.call("site_add");
 const login=fakeBinding("pending");
 const attempt=f.approve(pending,login);
 await attempt.binding;
 assert.equal(f.workspace.suspend(),true);
 assert.equal((await old.call("site_list")).status,"AUTH_REQUIRED");
 assert.equal(await attempt.verify(),false);
 assert.equal(await f.workspace.adopt({owner:"foreign",member:"other",matches:()=>assert.fail()}),false);

 let release,checking;
 const blocked=new Promise(resolve=>{release=resolve;});
 const started=new Promise(resolve=>{checking=resolve;});
 const adopting=f.workspace.adopt({owner:"replacement",member:"member",matches:async site=>{
   if(site.id!==second.site_id)return false;
   checking();
   return blocked;
 }});
 await started;
 assert.equal(await f.workspace.adopt({owner:"racing",member:"member",matches:()=>true}),false);
 release(true);
 assert.equal(await adopting,true);
 assert.equal(clearCount,1);
 assert.equal(login.closed,1);
 assert.equal(f.primaryBinding.closed,1);
 assert.equal(secondBinding.closed,0);
 assert.equal((await old.call("site_close",second)).status,"AUTH_REQUIRED");
 const next=await f.connect();
 assert.equal((await next.call("browser_snapshot",second)).data.label,"two");
 assert.equal((await next.call("auth_status",{site_id:f.primary.id})).state,"closed_revoked");
 const added=await next.call("site_add");
 assert.equal(f.approve(added,login),null);
 assert.ok(f.approve(added,login,{connection:"replacement"}));
});

test("UB14 a signed-out report gates one site and waits for fresh hand-back",async t=>{
 const f=fixture(t),api=await f.connect(),binding=fakeBinding("two");
 const second=await f.add(api,binding);
 let verify,release,started,attached=0;
 const inFlight=new Promise(resolve=>{started=resolve;});
 binding.ui.snapshot=()=>{started();return new Promise(resolve=>{release=resolve;});};
 binding.reauthenticate=async handBack=>{
   attached++;
   verify=handBack;
   binding.ready=false;
   return "https://service.test/native-login/"+randomUUID()+"/";
 };
 const pending=api.call("browser_snapshot",second);
 await inFlight;
 const auth=api.call("authenticate",{site_id:second.site_id,signed_out:true});
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal((await api.call("auth_status",{site_id:second.site_id})).state,"human_login");
 assert.equal(attached,0,"viewer waits for in-flight AI dispatch");
 assert.equal((await api.call("browser_snapshot",second)).status,"ROUTE_UNAVAILABLE");
 assert.equal((await api.call("browser_snapshot",{site_id:f.primary.id})).data.label,"one");
 release({status:"OK",data:{label:"late"}});
 assert.equal((await pending).status,"ROUTE_UNAVAILABLE");
 const requested=await auth;
 assert.equal(requested.state,"human_login");
 assert.equal(new URL(requested.login_url).origin,"https://service.test");
 assert.equal((await api.call("authenticate",{site_id:second.site_id,signed_out:true})).login_url,requested.login_url);
 assert.equal(attached,1);
 let finish,startVerification;
 const verifying=new Promise(resolve=>{startVerification=resolve;});
 const returned=verify(()=>{startVerification();return new Promise(resolve=>{finish=resolve;});});
 await verifying;
 const mid=await api.call("auth_status",{site_id:second.site_id});
 assert.equal(mid.state,"verifying");
 assert.equal(mid.login_url,undefined);
 binding.ready=true;
 finish(true);
 assert.equal(await returned,true);
 assert.equal((await api.call("auth_status",{site_id:second.site_id})).state,"ready");
 assert.equal(await verify(async()=>true),false);
});

test("UB14 idle reclamation preserves peers, exposes a bounded closed status and never recycles a handle",async t=>{
 let now=0;
 const f=fixture(t,{now:()=>now,closedTtlMs:100,capacity:2}),api=await f.connect();
 const pending=await api.call("site_add"),binding=fakeBinding("two");
 let end;
 const site=f.approve(pending,null,{prepare:options=>{end=options.onEnded;return binding;}});
 assert.equal(await site.verify(),true);
 end("idle");
 const closed=await api.call("auth_status",{site_id:pending.site_id});
 assert.equal(closed.state,"closed_idle");
 assert.deepEqual(closed.page_ids,[]);
 assert.equal(binding.closed,1);
 assert.equal(f.primaryBinding.closed,0);
 assert.equal((await api.call("browser_snapshot")).data.label,"one");
 now=50;
 assert.equal((await api.call("site_list")).sites.some(s=>s.site_id===pending.site_id&&s.state==="closed_idle"),true);
 const next=await f.add(api);
 assert.notEqual(next.site_id,pending.site_id);
 now=100;
 assert.equal((await api.call("auth_status",{site_id:pending.site_id})).status,"SITE_UNAVAILABLE");
 assert.equal((await api.call("site_list")).sites.some(s=>s.site_id===pending.site_id),false);
 assert.equal((await api.call("logout",{site_id:next.site_id})).status,"OK");
 assert.equal((await api.call("auth_status",{site_id:next.site_id})).state,"closed_logout");
});

test("a hidden external tab can be routed back to the approved site with its original handle",async t=>{
 const {primary,primaryBinding:binding,connect,primaryPage}=fixture(t);
 const id=primaryPage(),entry={id,ui:binding.ui};
 binding.ui.navigate=({url})=>{
   if(url!=="https://one.test/")return {status:"INVALID_INPUT"};
   binding.ready=true;
   return {status:"OK"};
 };
 binding.listPages=()=>binding.ready?[entry]:[];
 binding.recoverablePages=()=>binding.ready?[]:[entry];
 const api=await connect();
 for(const route of [{},{site_id:primary.id,page_id:id}]){
   binding.ready=false;
   const statusRoute=route.site_id?{site_id:primary.id}:{};
   const auth=await api.call("auth_status",statusRoute);
   assert.equal(auth.browser_control_available,false);
   assert.equal(auth.action,"NAVIGATE_TO_APPROVED_SITE");
   const {sites}=await api.call("site_list");
   assert.deepEqual(sites[0].page_ids,[]);
   assert.equal((await api.call("browser_snapshot",route)).status,"AUTH_REQUIRED");
   const navigate=url=>api.call("browser_navigate",{...route,surface:"page",url});
   assert.equal((await navigate("https://external.test/")).status,"INVALID_INPUT");
   assert.equal((await navigate("https://one.test/")).status,"OK");
   assert.deepEqual((await api.call("site_list")).sites[0].page_ids,[id]);
   assert.equal((await api.call("browser_snapshot",route)).status,"OK");
 }
});

test("browser_act_ref advertises and dispatches download for an observed image",async t=>{
 const f=fixture(t);
 const revision=randomUUID(),ref=randomUUID();
 f.primaryBinding.ui.observe=()=>({status:"OK",data:{revision,items:[{role:"img",ref}]}});
 f.primaryBinding.ui.act_ref=args=>{
   assert.deepEqual(args,{kind:"download",revision,ref});
   return {status:"OK",data:{source_kind:"image",complete:true}};
 };
 const api=await f.connect();
 const {tools}=await api.client.listTools();
 const action=tools.find(tool=>tool.name==="browser_act_ref");
 assert.ok(action.inputSchema.properties.kind.enum.includes("download"));
 const observed=await api.call("browser_observe",{view:"compact"});
 assert.equal(observed.data.items[0].role,"img");
 assert.equal((await api.call("browser_act_ref",{kind:"download",revision,ref})).status,"OK");
});

test("browser_act_point routes to the selected page with only point arguments",async t=>{
 const f=fixture(t);
 const point={revision:randomUUID(),x:33,y:44,kind:"click"};
 f.primaryBinding.ui.act_point=()=>assert.fail("Point routed to the primary page");
 const other=fakeBinding("two");
 let calls=0;
 other.ui.act_point=args=>{
   assert.deepEqual(args,point);
   calls++;
   return {status:"OK",data:{outcome:"DISPATCHED"}};
 };
 const api=await f.connect();
 const route=await f.add(api,other);
 const {tools}=await api.client.listTools();
 const {inputSchema}=tools.find(tool=>tool.name==="browser_act_point");
 assert.ok(inputSchema.properties.site_id);
 assert.ok(inputSchema.properties.page_id);
 assert.equal((await api.call("browser_act_point",{...point,...route})).status,"OK");
 assert.equal((await api.call("browser_act_point",{...point,site_id:route.site_id,page_id:f.primaryPage()})).status,"ROUTE_UNAVAILABLE");
 assert.equal(calls,1);
});

test("PC1 member workspace connects with zero registrations and allocates public context on demand",async t=>{
 const allocations=[];
 let reserve=0,stateCalls=0;
 const registry={list:()=>[],select:()=>({status:"SITE_UNAVAILABLE"}),changing:()=>false};
 const options={registry,resource:"https://service.test/mcp",capacity:1,
   sessionPersistence:{store:{
     save(){stateCalls++;},load(){stateCalls++;},remove(){stateCalls++;}
   }},
   reserve:()=>{reserve++;return false;},
   preparePublic:async({member,signal,onEnded,...rest})=>{
     assert.ok(!("restoreState" in rest));
     assert.ok(!("beforeIdleClose" in rest));
     assert.equal(signal.aborted,false);
     const binding=fakeBinding("public");
     assert.ok(["alice","bob"].includes(member));
     binding.browserSettings=member==="alice"?
       {timezone_id:"Asia/Seoul",locale:"ko-KR"}:{timezone_id:"Europe/London",locale:"en-GB"};
     binding.captureState=()=>{stateCalls++;};
     binding.ui.navigate=({url})=>({status:"OK",data:{http_status:200,origin:new URL(url).origin}});
     const id=randomUUID();
     binding.listPages=()=>[{id,ui:binding.ui}];
     allocations.push({binding,onEnded});
     return binding;
   }};
 async function connect(member){
   const workspace=createBrowserWorkspace({owner:member,member,...options});
   const {handlers,server}=createBrowserMcpServer(null,{
     workspace,browserControlAvailable:()=>false
   });
   t.after(async()=>{await server.close();await workspace.close();});
   const call=async(name,args={})=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
   return {workspace,call,handlers};
 }
 const a=await connect("alice"),b=await connect("bob");
 assert.deepEqual(await a.call("site_list"),{status:"OK",sites:[],public_context:{state:"idle",page_ids:[]},pages:[]});
 const idleTools=await a.handlers.listTools();
 for(const name of ["logout","artifact_fetch","artifact_view"])assert.ok(idleTools.some(tool=>tool.name===name),name);
 const navigate=idleTools.find(tool=>tool.name==="browser_navigate");
 assert.deepEqual(navigate.inputSchema.required,[]);
 assert.ok(navigate.inputSchema.properties.site_id);
 assert.ok(navigate.inputSchema.properties.url);
 const validate=new AjvJsonSchemaValidator().getValidator(navigate.inputSchema);
 for(const input of [{url:"https://one.test"},{site_id:"registered",surface:"page",path:"/dashboard"},
   {url:"https://one.test",site_id:"registered"}])assert.equal(validate(input).valid,true,JSON.stringify(input));
 for(const input of [{},{url:"file:///tmp/test"},{url:"https://user:secret@one.test"},
   {url:"/relative"},{url:"http://one.test",path:"/other"}])assert.equal(validate(input).valid,false,JSON.stringify(input));
 for(const url of ["ftp://one.test","https://name:secret@one.test","https://one.test:0","/relative"]){
   const result=await a.call("browser_navigate",{url});
   assert.deepEqual(result,{status:"INVALID_INPUT",error:errorContract("INVALID_INPUT")});
 }
 assert.equal((await a.call("browser_navigate",{url:"http://one.test",site_id:"unknown"})).status,"SITE_UNAVAILABLE");
 assert.equal(allocations.length,0);
 const [first,second]=await Promise.all([
   a.call("browser_navigate",{url:"http://one.test"}),a.call("browser_navigate",{url:"https://two.test"})
 ]);
 assert.equal(first.status,"OK");
 assert.deepEqual(await a.handlers.listTools(),idleTools);
 assert.equal(second.page_id,first.page_id);
 assert.deepEqual(first.facts,{http_status:200,origin:"http://one.test"});
 const refusal={status:"FORBIDDEN",data:{credential_isolation:"unavailable"}};
 allocations[0].binding.ui.snapshot=()=>refusal;
 const isolated=await a.call("browser_snapshot",{page_id:first.page_id});
 assert.deepEqual(isolated,{...refusal,error:errorContract(refusal.status,refusal.data),
   page_id:first.page_id,context_id:first.context_id,site_id:first.context_id});
 assert.equal(allocations.length,1);
 assert.deepEqual((await a.call("site_list")).pages,[{page_id:first.page_id,context_id:first.context_id}]);
 assert.equal((await b.call("browser_snapshot",{page_id:first.page_id})).status,"ROUTE_UNAVAILABLE");
 const other=await b.call("browser_navigate",{url:"http://one.test"});
 assert.notEqual(other.page_id,first.page_id);
 for(const [client,zone,language] of [[a,"Asia/Seoul","ko-KR"],[b,"Europe/London","en-GB"]]){
   const {public_context:{timezone_id,locale}}=await client.call("site_list");
   assert.deepEqual([timezone_id,locale],[zone,language]);
 }
 assert.equal(a.workspace.list().length,1);
 assert.equal(reserve,0);
 allocations[0].onEnded("idle");
 const recreated=await a.call("browser_navigate",{url:"https://one.test"});
 assert.equal(recreated.status,"OK");
 assert.notEqual(recreated.context_id,first.context_id);
 assert.equal(allocations[0].binding.closed,1);
 assert.equal(allocations[1].binding.closed,0);
 assert.equal(stateCalls,0);
 assert.deepEqual(await a.call("logout"),{status:"OK"});
 assert.deepEqual(await a.call("logout"),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
 assert.deepEqual(await a.handlers.listTools(),idleTools);
});

test("PC1 public contexts share the registered context capacity and disconnect independently",async t=>{
 const id=randomUUID(),origin="https://registered.test",record={site_id:id,origin,kind:"generic"};
 const registry={list:()=>[record],select:()=>({status:"OK",site:record}),changing:()=>false};
 let added=0,released=0,admitReservation=false;
 const registeredBinding=fakeBinding("registered"),publicBinding=fakeBinding("public");
 const workspace=createBrowserWorkspace({owner:"conn",member:"alice",registry,capacity:2,resource:"https://service.test/mcp",
   reserve:()=>{added++;return admitReservation;},release:()=>{released++;},preparePublic:async()=>publicBinding});
 t.after(()=>workspace.close());
 workspace.addPrimary(record,Promise.resolve(registeredBinding),null,"ai");
 assert.equal((await workspace.publicContext.open()).status,"LIMIT_EXCEEDED");
 assert.equal(added,1);
 admitReservation=true;
 assert.equal((await workspace.publicContext.open()).status,"OK");
 assert.equal(added,2);
 assert.equal(workspace.list().length,2);
 assert.equal(await workspace.publicContext.disconnect(),true);
 assert.equal(publicBinding.closed,1);
 assert.equal(registeredBinding.closed,0);
 assert.equal(released,1);
 assert.equal(workspace.list().length,1);
});

test("registered-site renderer timeout is reported when the timed-out site closes",async t=>{
 const record={site_id:randomUUID(),origin:"https://registered.test",kind:"generic"};
 const registry={list:()=>[record],select:()=>({status:"OK",site:record}),changing:()=>false};
 const workspace=createBrowserWorkspace({owner:"conn",member:"alice",registry,resource:"https://service.test/mcp"});
 const binding=fakeBinding("registered");
 binding.ui.snapshot=()=>new Promise(()=>{});
 const pending=await workspace.registered.activate(record.site_id);
 const site=workspace.beginSite({connection:"conn",member:"alice",
   request:new URL(pending.login_url).searchParams.get("request"),profile:record,prepare:()=>binding});
 assert.equal(await site.verify(),true);
 const [pageId]=workspace.authStatus(record.site_id).page_ids;
 const {server}=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false,browserOperationTimeoutMs:20});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"timeout-test",version:"1"});
 t.after(async()=>{await client.close();await server.close();await workspace.close();});
 await server.connect(st);
 await client.connect(ct);
 const result=await client.callTool({name:"browser_snapshot",arguments:{site_id:record.site_id}});
 assert.equal(result.isError,true);
 assert.deepEqual(JSON.parse(result.content[0].text),{status:"OPERATION_TIMEOUT",site_id:record.site_id,
   page_id:pageId,error:errorContract("OPERATION_TIMEOUT")});
 assert.equal(workspace.authStatus(record.site_id).state,"closed_error");
 assert.equal(binding.closed,1);
});

async function registeredDpRoute(t,binding,onAudit){
 const record={site_id:randomUUID(),origin:"https://registered.test",kind:"dp",generic:false,account:"fixture"};
 const registry={list:()=>[record],select:()=>({status:"OK",site:record}),changing:()=>false};
 const workspace=createBrowserWorkspace({owner:"conn",member:"alice",registry,resource:"https://service.test/mcp"});
 const {handlers,server}=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false,onAudit});
 t.after(async()=>{await server.close();await workspace.close();});
 const pending=await workspace.registered.activate(record.site_id);
 const site=workspace.beginSite({connection:"conn",member:"alice",
   request:new URL(pending.login_url).searchParams.get("request"),profile:record,prepare:()=>binding});
 assert.equal(await site.verify(),true);
 const call=async(name,args={})=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 const {sites:[ready]}=await call("site_list");
 assert.equal(ready.kind,"dp");
 assert.equal(ready.auth_state,"ready");
 assert.equal(ready.active,true);
 assert.equal(ready.page_ids.length,1);
 return {workspace,call,id:record.site_id,pageId:ready.page_ids[0]};
}

function dpBinding(){
 const binding=fakeBinding("registered DP");
 delete binding.browserControlAvailable;
 binding.proof={status:async()=>({authenticated:true,current_user_read:true})};
 return binding;
}

test("a universal registered DP routes the first implicit snapshot after hand-back",async t=>{
 const binding=dpBinding();
 const {workspace,call,id,pageId}=await registeredDpRoute(t,binding);
 const snapshot=await call("browser_snapshot");
 assert.equal(snapshot.status,"OK",JSON.stringify({snapshot,state:workspace.authStatus(id).state}));
 assert.equal(snapshot.data.label,"registered DP");
 assert.equal(snapshot.site_id,id);
 assert.equal(snapshot.page_id,pageId);
 assert.equal(binding.closed,0);
});

test("registered site server initialization failure is sanitized and audited",async t=>{
 const binding=dpBinding();
 binding.readArtifact="invalid trusted dependency";
 const audit=[];
 const {workspace,call,id}=await registeredDpRoute(t,binding,event=>audit.push(event));
 assert.deepEqual(await call("browser_snapshot"),{status:"ROUTE_UNAVAILABLE",site_id:id,error:errorContract("ROUTE_UNAVAILABLE")});
 assert.equal(workspace.authStatus(id).state,"closed_error");
 assert.equal(binding.closed,1);
 const [{request_id,timestamp,...diagnostic}]=audit;
 assert.equal(audit.length,1);
 assert.ok(request_id);
 assert.ok(timestamp);
 assert.deepEqual(diagnostic,{tool:null,operation:null,status:"SITE_SERVER_INIT_FAILED",site_id:id});
});

test("every listed tool carries its reviewed annotations",async t=>{
 const f=fixture(t);
 const api=await f.connect();
 const {tools}=await api.client.listTools();
 const {toolAnnotations}=await import("./tool_annotations.mjs");
 assert.ok(tools.length>10);
 for(const tool of tools){
  assert.notEqual(toolAnnotations[tool.name],undefined,tool.name+" is in the reviewed table");
  assert.deepEqual(tool.annotations,toolAnnotations[tool.name],tool.name+" is annotated from the reviewed table");
 }
});

test("C24 a routed action returns dispatch evidence after its popup disappears",async t=>{
 const {primary,primaryBinding,connect}=fixture(t);
 const api=await connect();
 const popup={id:randomUUID(),ui:{...primaryBinding.ui}};
 const opener={id:randomUUID(),ui:primaryBinding.ui};
 let pages=[opener,popup];
 primary.listPages=()=>pages;
 const receipt={id:randomUUID(),ui:primaryBinding.ui};
 popup.ui.act_ref=async()=>{
   pages=[opener,receipt];
   return {status:"OUTCOME_UNVERIFIED",data:{reason:"page_closed",effect:"unknown",
     page_ids:[receipt.id],outcome_facts:{dispatched:true,page_closed:true,loading:null}}};
 };
 const result=await api.call("browser_act_ref",{page_id:popup.id,kind:"click",revision:randomUUID(),ref:randomUUID()});
 assert.equal(result.status,"OUTCOME_UNVERIFIED");
 assert.equal(result.site_id,primary.id);
 assert.equal(result.page_id,popup.id);
 assert.equal(result.data.outcome_facts.dispatched,true);
 assert.deepEqual(result.data.page_ids,[receipt.id]);
 assert.equal((await api.call("browser_observe",{page_id:popup.id,view:"compact"})).status,"ROUTE_UNAVAILABLE");
});

test("C52 workspace preserves unknown-outcome dispatch evidence from a lost worker", {timeout:10000}, async t=>{
 let child;
 const dispatched=Promise.withResolvers();
 const worker=fileURLToPath(new URL("../worker-host/fake_worker.mjs",import.meta.url));
 const supervisor=new BrowserWorkerSupervisor({worker,sweep:async()=>[],
   spawnWorker:(...args)=>(child=spawn(...args)),onDiagnostic:dispatched.resolve});
 const workspace=createBrowserWorkspace({
   owner:"grant",member:"member",resource:"https://fixture.test/mcp",
   registry:{list:()=>[],select:()=>({status:"SITE_UNAVAILABLE"}),changing:()=>false},
   preparePublic:args=>openWorkerBinding({...args,onClosed:args.onEnded},supervisor)
 });
 t.after(()=>workspace.close());
 t.after(()=>supervisor.close());
 const {handlers}=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false});
 const open=async url=>JSON.parse((await handlers.callTool({
   params:{name:"browser_navigate",arguments:{url}}
 },{})).content[0].text);
 const task=open("https://fixture.test/hang");
 await dispatched.promise;
 child.kill("SIGKILL");
 const result=await task;
 assert.equal(result.status,"OUTCOME_UNKNOWN");
 assert.equal(result.data.outcome_facts.dispatched,"unknown");
 assert.ok(!JSON.stringify(result).includes("partial"));
});
