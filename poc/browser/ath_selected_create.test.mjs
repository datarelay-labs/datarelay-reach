import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import * as catalog from "./read_catalog.mjs";
import {selectedAthBody} from "./planned_body_permit.mjs";

const apac="https://poc-apac.stellarcyber.cloud",aio="https://aio.isoc.ooo";
const tenant="1".repeat(32),other="2".repeat(32),org="org-1",owner="admin";
const user={user_id:"u1",name:owner,user_role:"root",org_id:org};
const pin=createHash("sha256").update(JSON.stringify([user.user_id,user.name,user.user_role,org,null])).digest("hex");
const alert={type:"custom_reach_lab",fidelity:1,severity:1};
const parameters={name:"Reach lab 1",query_id:"query-1",interval_minutes:60,minimum_hits:2,selected_tenant_id:tenant,alert};
const op={id:"ath.definition.create",path:"/api/alert_watchers",method:"POST"};

function world(t,{build="1d34e22e",origin=aio}={}){
 const w={build,origin,user,posts:[],paths:[],ownerOrg:org,answerId:true,status:200,mutateSaved:x=>x,
  query:{id:"query-1",type:"query",cust_id:tenant,name:"Q",conditions:{modifier:"and",conditions:[]},
   in_use_ath:[{name:"Older playbook"}],in_use_chart:[],in_use_correlation:[],in_use_report:[]},
  rows:[{id:"Shared default playbook",name:"Shared default playbook",cust_id:"all-tenants",tenants:["all-tenants"]}]};
 const previous=globalThis.location;
 t.after(()=>{globalThis.location=previous;});
 globalThis.location={origin};
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  w.paths.push([options.method,url]);
  if(options.method==="POST"){
   w.posts.push({url,body:JSON.parse(options.body),headers:options.headers});
   if(w.keep)w.rows.push({...w.posts.at(-1).body,id:"new-1",cust_id:tenant});
   if(w.status!==200)return Response.json({error:"x"},{status:w.status});
   const b=w.posts.at(-1).body;
   const saved={...b,id:"new-1",_id:"a".repeat(24),org_id:org,recipients:[],custom_sec_events:[alert.type],query_ids:["query-1"],
    created_timestamp:1};
   w.rows.push(w.mutateSaved(saved));
   // Witnessed on AIO: the product lists the new playbook in its query at once.
   w.query={...w.query,in_use_ath:[...w.query.in_use_ath,{name:b.name}]};
   return Response.json({data:w.answerId?{id:"new-1"}:{ok:true}});
  }
  if(url==="/auth/build_hash")return Response.json({data:w.build});
  if(url==="/auth/is_authenticated")return Response.json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return Response.json({data:w.user});
  if(url==="/api/tenants?fields=cust_name,cust_id")
   return Response.json({data:[{cust_id:"",cust_name:"root_tenant"},{cust_id:tenant,cust_name:"Lab"},{cust_id:other,cust_name:"Other"}]});
  if(url==="/api/tenants/"+tenant)return Response.json({data:{cust_id:tenant,org_id:w.ownerOrg}});
  if(url==="/api/queries/query-1")return w.query?Response.json({data:w.query}):Response.json({},{status:404});
  if(url==="/api/alert_watchers")return Response.json({data:w.rows.filter(row=>row._id)});
  if(url==="/api/alert_watchers?cust_id="+tenant)return Response.json({data:w.rows});
  const row=w.rows.find(r=>url==="/api/alert_watchers/"+encodeURIComponent(r.id));
  return row?Response.json({data:row}):Response.json({},{status:404});
 });
 const run=extra=>catalog.browserRead({origin,op,field:"trusted_binding",expected:owner,denial:false,
  approvedBuilds:catalog.approvedBuilds,binding:pin,parameters,...extra});
 w.plan=(extra={})=>run({nativePlan:true,nativeCreationInspection:true,...extra});
 w.scope=(plan,mode,extra={})=>({mode,build_revision:plan.data.build_revision,tenant_id:plan.data.tenant_id,
  organization_id:plan.data.organization_id,...extra});
 w.create=(plan,extra={})=>run({nativeEffect:"marker",nativeAthQueryRevision:plan.data.query_revision,nativeCreation:w.scope(plan,"effect"),...extra});
 w.readback=(plan,id="new-1")=>run({nativeAthQueryRevision:plan.data.query_revision,nativeCreation:w.scope(plan,"reconcile",{assigned_id:id})});
 return w;
}

for(const [build,origin] of [["1d34e22e",aio],["72c8920",apac]])
test("a Root session creates one inactive ATH in the selected tenant on "+build,async t=>{
 const w=world(t,{build,origin});
 const plan=await w.plan();
 assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
 assert.deepEqual(w.posts,[]);
 const {body}=plan.data,conf=JSON.parse(body.conf);
 assert.equal(selectedAthBody(body,parameters,owner),true);
 // Core rebuilds the same body from the same recorded example.
 assert.deepEqual({owner,parameters,body},
  JSON.parse(readFileSync(new URL("../reach-core/crates/reach-core/tests/support/selected_ath_body.json",import.meta.url),"utf8")));
 assert.deepEqual([body.active,body.cust_id,body.tenants,body.tenant_grps,body.per_tenant,body.created_user],[false,tenant,[tenant],[],false,owner]);
 // The product UI refuses an ATH without an action.
 assert.deepEqual(Object.values(conf.actions).map(a=>a.event),
  [{name:alert.type,event_combine:false,event_fidelity:1,event_severity:1,event_source:"playbook"}]);
 assert.deepEqual(conf.condition,{always:{}});
 assert.equal(conf.metadata.query_id,"query-1");
 const created=await w.create(plan);
 assert.deepEqual(created,{status:"NATIVE_CREATION_RECEIPT",data:{id:"new-1"}});
 assert.equal(w.posts.length,1);
 assert.deepEqual(w.posts[0],{url:"/api/alert_watchers",body,headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":"marker"}});
 const {body:_,...scope}=plan.data;
 assert.deepEqual(await w.readback(plan),{status:"OK",data:{id:"new-1",...scope}});
 // The name is now taken, so the same plan input can never create a second one.
 assert.equal((await w.plan()).status,"CONFLICT");
 assert.equal((await w.create(plan)).status,"CONFLICT");
 assert.equal(w.posts.length,1);
});

test("a rule over traffic looks where the caller says, in every body that is built or permitted",async t=>{
 const w=world(t,{build:"72c8920",origin:apac}),own={...parameters,data_source:["aella-adr-*"]};
 const plan=await w.plan({parameters:own});
 assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
 assert.deepEqual(JSON.parse(plan.data.body.conf).input.search.indices,["aella-adr-*"]);
 assert.equal(selectedAthBody(plan.data.body,own,owner),true);
 assert.equal(selectedAthBody(plan.data.body,parameters,owner),false);
 for(const data_source of [[],null,"aella-adr-*",["*"],["aella-*"],["aella-adr-*","aella-adr-*"]]){
  assert.deepEqual(await w.plan({parameters:{...parameters,data_source}}),{status:"INVALID_INPUT"},JSON.stringify(data_source));
  assert.equal(selectedAthBody(plan.data.body,{...parameters,data_source},owner),false);
 }
 assert.deepEqual(w.posts,[]);
});

test("a name match without a logical ID is only an observation",async t=>{
 const w=world(t);w.answerId=false;
 const plan=await w.plan();
 // A concurrent session could have created this row.
 assert.deepEqual(await w.create(plan),{status:"OUTCOME_UNKNOWN",data:{observed_id:"new-1"}});
 assert.equal(w.posts.length,1);
 for(const change of [s=>({...s,created_user:"someone"}),s=>({...s,name:"Else"}),s=>({...s,cust_id:"all-tenants"})]){
  const x=world(t);x.answerId=false;x.mutateSaved=change;
  assert.equal((await x.create(await x.plan())).status,"OUTCOME_UNKNOWN");
  assert.equal(x.posts.length,1);
 }
});

test("a create the product refuses is told with its reason once there is still no ATH of that name",async t=>{
 for(const status of [400,409,422]){
  const w=world(t),plan=await w.plan();w.status=status;
  assert.deepEqual(await w.create(plan),{status:"UPSTREAM_REFUSED",data:{reason:"x"}});
  assert.equal(w.posts.length,1);
  // The same answer with the ATH there after all is no refusal.
  const other=world(t),again=await other.plan();other.status=status;other.keep=true;
  assert.equal((await other.create(again)).status,"OUTCOME_UNKNOWN");
 }
});

test("an unreadable create stays unknown and is sent once",async t=>{
 for(const status of [403,500]){
  const w=world(t),plan=await w.plan();w.status=status;
  assert.equal((await w.create(plan)).status,"OUTCOME_UNKNOWN");
  assert.equal(w.posts.length,1);
 }
});

test("readback refuses any difference from the planned inactive definition",async t=>{
 for(const change of [{active:true},{name:"x"},{cust_id:other},{tenants:[tenant,other]},{tenant_grps:["g"]},{per_tenant:true},
  {org_id:"other"},{custom_sec_events:[]},{query_ids:["query-2"]},{recipients:["a"]},{created_user:"other"},{description:""},{conf:"{}"}]){
  const w=world(t);w.mutateSaved=s=>({...s,...change});
  const plan=await w.plan();
  await w.create(plan);
  assert.equal((await w.readback(plan)).status,"NOT_OBSERVED",JSON.stringify(change));
 }
});

test("tenant, role, organization, query and name evidence come before any plan",async t=>{
 const refuse=async(change,status)=>{const w=world(t);change(w);assert.equal((await w.plan()).status,status);assert.deepEqual(w.posts,[]);};
 await refuse(w=>{w.ownerOrg="other";},"FORBIDDEN");
 await refuse(w=>{w.query={...w.query,cust_id:other};},"FORBIDDEN");
 await refuse(w=>{w.query=null;},"NOT_OBSERVED");
 await refuse(w=>{w.rows.push({id:"w",name:parameters.name,cust_id:"all-tenants"});},"CONFLICT");
 await refuse(w=>{w.rows.push({id:"w",name:"n",cust_id:other});},"FORBIDDEN");
 const shared=world(t);shared.query={...shared.query,cust_id:"all-tenants",org_id:org};
 assert.equal((await shared.plan()).status,"NATIVE_PLAN");
 const scoped={...user,user_role:"tenant",cust_id:tenant},w=world(t);w.user=scoped;
 const binding=createHash("sha256").update(JSON.stringify(["u1",owner,"tenant",org,tenant])).digest("hex");
 assert.equal((await w.plan({binding})).status,"FORBIDDEN");
 const drift=world(t),plan=await drift.plan();drift.query={...drift.query,name:"changed"};
 assert.equal((await drift.create(plan)).status,"REVISION_CHANGED");
 assert.deepEqual(drift.posts,[]);
 // Another user of the query is no change of the query. A changed condition after the creation is.
 const used=world(t),before=await used.plan();used.query={...used.query,in_use_chart:[{name:"C"}]};
 assert.equal((await used.create(before)).status,"NATIVE_CREATION_RECEIPT");
 assert.equal((await used.readback(before)).status,"OK");
 used.query={...used.query,conditions:{modifier:"or",conditions:[]}};
 assert.notEqual((await used.readback(before)).status,"OK");
});

test("input stays closed",async t=>{
 const w=world(t);
 for(const change of [{name:"a/b"},{name:" a"},{interval_minutes:10081},{interval_minutes:0},{minimum_hits:0},{selected_tenant_id:"all-tenants"},
  {selected_tenant_id:"root_tenant"},{alert:null},{alert:{...alert,type:"a-b"}},{alert:{...alert,severity:101}},{alert:{...alert,extra:1}},{active:true}])
  assert.equal((await w.plan({parameters:{...parameters,...change}})).status,"INVALID_INPUT",JSON.stringify(change));
 const {alert:_,...without}=parameters;
 assert.equal((await w.plan({parameters:without})).status,"INVALID_INPUT");
 // Without private creation evidence the selected form does not exist at all.
 assert.equal((await w.plan({nativeCreationInspection:false})).status,"INVALID_INPUT");
 assert.deepEqual(w.posts,[]);
});

test("PoC APAC admits this one effect and nothing next to it",async t=>{
 const w=world(t,{build:"72c8920",origin:apac}),plan=await w.plan();
 const actual=globalThis.fetch;
 const unavailable={message:"OPERATION_UNAVAILABLE_ON_BUILD"};
 for(const other of [{op:{...op,id:"ath.run.manual",path:"/api/alert_watchers/run_playbook"}},{op:{...op,id:"query.saved.create",path:"/api/queries"}},
  {op:{...op,id:"ath.definition.schedule",method:"PUT"}},{approvedBuilds:[catalog.approvedBuilds[0],{...catalog.approvedBuilds[1],scoped_ath_create:undefined}]}]){
  w.posts.length=0;
  const result=await w.plan(other).catch(error=>error);
  assert.ok(result.message===unavailable.message||result.status==="INVALID_INPUT",JSON.stringify(result));
  assert.deepEqual(w.posts,[]);
 }
 const {selected_tenant_id:_,alert:__,...plain}=parameters;
 await assert.rejects(w.plan({parameters:plain}),unavailable);
 // No marker, no POST. The final wire check does not depend on the evaluator.
 assert.equal((await w.create(plan,{nativeEffect:""})).status,"INVALID_INPUT");
 assert.deepEqual(w.posts,[]);
 assert.ok(w.paths.every(([method,url])=>method==="GET"&&!url.startsWith("/api/asset_events")));
 assert.equal(globalThis.fetch,actual);
});

// The whole carrier the Worker uses, not only its last step: every build check it makes on the way counts.
for(const [build,origin] of [["1d34e22e",aio],["72c8920",apac]])
test("the carrier plans, creates once and reads back on "+build,async t=>{
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const w=world(t,{build,origin}),wire=globalThis.fetch,main={};
 let handler=null,phase="VERIFYING";
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  if(options.method==="GET"||!handler)return wire(url,options);
  const headers=Object.fromEntries(Object.entries(options.headers).map(([k,v])=>[k.toLowerCase(),v]));
  let sent=null;
  await handler({request:()=>({method:()=>options.method,url:()=>origin+url,headers:()=>headers,frame:()=>main,
    postDataBuffer:()=>Buffer.from(options.body),allHeaders:async()=>({...headers})}),
   abort:async()=>{},fallback:async change=>{sent=change?.headers??headers;}});
  if(!sent)throw TypeError("Failed to fetch");
  return wire(url,{...options,headers:sent});
 });
 const page={url:()=>origin,mainFrame:()=>main,evaluate:(fn,input)=>fn(structuredClone(input)),
  route:async(_,run)=>{handler=run;},unroute:async()=>{handler=null;}};
 const carrier=createRegisteredNativeReads({origin,account:owner,phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 const plan=await carrier.execute(page,{operation:"internal.ath.create.plan",parameters});
 assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
 assert.deepEqual(w.posts,[]);
 const sha256=createHash("sha256").update(JSON.stringify(plan.data,(_,v)=>v&&typeof v==="object"&&!Array.isArray(v)?
  Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v)).digest("hex");
 const effect={operation:"ath.definition.create",parameters,plan:{sha256}};
 assert.deepEqual(await carrier.executeEffect(page,effect),
  {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"NATIVE_CREATION_RECEIPT",assigned_id:"new-1"}});
 assert.deepEqual(await carrier.executeEffect(page,effect),
  {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"CONFLICT"}},"told as never sent");
 assert.equal(w.posts.length,1);
 assert.ok(!Object.keys(w.posts[0].headers).some(k=>k.toLowerCase()==="x-isoc-native-effect"));
 const {body:_,body_json:__,...scope}=plan.data;
 const back=await carrier.execute(page,{operation:"internal.ath.create.reconcile",parameters:{...parameters,...scope,assigned_id:"new-1"}});
 assert.equal(back.status,"OK",JSON.stringify(back));
 // The neighbours stay closed on the read-only build, and nothing else was ever sent.
 if(build==="72c8920"){
  const {selected_tenant_id:_a,alert:_b,...plain}=parameters;
  for(const [operation,p] of [["internal.ath.create.plan",plain],["internal.query.create.plan",{name:"Q",event_type:"x"}]])
   assert.deepEqual(await carrier.execute(page,{operation,parameters:p}),{status:"OPERATION_UNAVAILABLE_ON_BUILD"},operation);
 }
 assert.equal(w.posts.length,1);
});

test("Node permits only the exact body it can rebuild",()=>{
 const base=JSON.parse(JSON.stringify(parameters));
 assert.equal(selectedAthBody({},base,owner),false);
 assert.equal(selectedAthBody({},{...base,alert:null},owner),false);
 assert.equal(selectedAthBody({},base,""),false);
});

test("the selected rule comes back through definition detail with its hit threshold",async t=>{
 const w=world(t),plan=await w.plan();
 assert.equal((await w.create(plan)).status,"NATIVE_CREATION_RECEIPT");
 const result=await catalog.browserRead({origin:aio,op:{id:"alert.watcher.detail",path:"/api/alert_watchers",method:"GET"},
  field:"trusted_binding",expected:owner,denial:false,approvedBuilds:catalog.approvedBuilds,binding:pin,
  strictAthInventory:true,nativeDefinitionRead:true,parameters:{id:w.rows.at(-1)._id,selected_tenant_id:tenant}});
 assert.equal(result.status,"OK",JSON.stringify(result));
 assert.deepEqual(result.data.definition.configuration_evidence.total_hits_gte,[parameters.minimum_hits],JSON.stringify(result.data.definition));
});
