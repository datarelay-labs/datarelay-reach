// The whole carrier against a fake DP: snapshot, plan, one request, readback. No real target.
import {test} from "node:test";
import {createHash} from "node:crypto";
import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";
import {changeInput,changeDigest,deriveChange,changeConditions,objectChangePage} from "./object_change.mjs";

const aio="https://aio.isoc.ooo",apac="https://poc-apac.stellarcyber.cloud";
const tenant="1".repeat(32),other="2".repeat(32),org="org-1",owner="admin";
const user={user_id:"u1",name:owner,user_role:"root",org_id:org};
const example=JSON.parse(readFileSync(new URL("../reach-core/crates/reach-core/tests/support/selected_ath_body.json",import.meta.url),"utf8"));
const conditions={modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["reach_none"],caseSensitive:false}]};
const athId="a".repeat(24),sharedId="b".repeat(24),mailId="c".repeat(24),caseId="d".repeat(24);
const scope={selected_tenant_id:tenant};
const ath=(action,more={})=>({...scope,object:"ath",action,id:athId,...more});
const query=(action,more={})=>({...scope,object:"query",action,id:"query-1",...more});
const alertIndex="aella-ser-2026.12.22-"+tenant,alertId="0a1b2c3d-0000-4000-8000-0123456789ab1766400000000-"+Buffer.from(alertIndex).toString("base64");
const alert=(action,more={})=>({...scope,object:"alert",action,id:alertId,index:alertIndex,...more});
const newType={...scope,object:"alert_type",action:"create",name:"Reach lab type",stage:"Exploration",tactic:"Discovery",technique:"Application Window Discovery",description:"lab"};
const dropType={...scope,object:"alert_type",action:"delete",id:"custom_old"};
const vectors=new Map();
const runRow="_id,active,conf,created_user,cust_id,custom_sec_events,data,description,disp_status,hiddenNameSort,id,is_using_built_in_detection,last_checked,last_triggered,"+
 "name,org_id,per_tenant,query_id,query_ids,query_name,recipients,tenant_grps,tenant_names,tenants";

async function world(t,{build="1d34e22e",origin=aio}={}){
 const saved=body=>({...body,recipients:[],custom_sec_events:Object.values(JSON.parse(body.conf).actions).filter(a=>a.event).map(a=>a.event.name),
  query_ids:[JSON.parse(body.conf).input.search.reference],org_id:org,last_modified_timestamp:Math.random()});
 const own={...saved({...example.body,cust_id:tenant,tenants:[tenant]}),_id:athId,id:"logical 1",created_user:owner};
 const mail=JSON.parse(own.conf);mail.actions.Mail={condition:{},email:{to:"x"}};
 const w={sent:[],status:200,answerId:true,user,ownerOrg:org,afterWrite:x=>x,runAfter:1,history:null,
  rows:[own,{...own,_id:sharedId,id:"shared-1",name:"Shared playbook",cust_id:"all-tenants",tenants:["all-tenants"]},
   {...own,_id:mailId,id:"mail-1",name:"Mail playbook",conf:JSON.stringify(mail)}],
  queries:["query-1","query-2"].map(id=>({id,type:"query",cust_id:tenant,name:"Q "+id,conditions,data:{description:"d"},
   metadata:{lookups:[],data_source:["aella-ser-*"],is_expensive:false,time_range:{type:"relative",period:"24h"},query:"{cached}"},
   in_use_ath:id==="query-1"?[{name:own.name}]:[],in_use_chart:[],in_use_correlation:[],in_use_report:[]})),
  types:{custom_old:{name:"custom_old",display_name:"Old type",cust_id:tenant,tenants:[tenant],tenant_grps:[],key_fields:[],
   xdr_event:{xdr_killchain_stage:"Exploration",tactic:{name:"Discovery",id:"TA0007"},technique:{name:"Application Window Discovery",id:"T1010"},scope:"",tags:["Custom"],description:""}}},usedBy:{delete:[],edit:[]},
  // `lag` reads still answer from before a write, as a search index does.
  alert:{tenantid:tenant,event_status:"New",event_tags:[{tag:"keep"},{tag:"old"}],comments:[{comment:"an analyst's note"}],event_score:61},stale:null,lag:0,refused:false,
  kase:{_id:caseId,cust_id:tenant,name:"Case 1",tags:["old","keep"],score:10,size:2}};
 w.types.custom_other={...w.types.custom_old,name:"custom_other"};
 const wire=(url,options)=>{
  const path=url.split("?")[0],scoped=url.endsWith("?cust_id="+tenant);
  if(url==="/api/asset_events"||path.startsWith("/api/getRecord/")){
   const old=w.stale&&w.lag-->0,source=old?w.stale:w.alert;w.reads=(w.reads??0)+1;
   if(options.method==="GET")return url==="/api/getRecord/"+alertIndex+"/"+alertId?Response.json({data:{found:true,_id:alertId,_index:"stellar-index-v1-ser-1",_source:source}}):Response.json({},{status:404});
   const must=JSON.parse(options.body).query.query.constant_score.filter.bool.must;
   assert.deepEqual(must,[{term:{"tenantid.keyword":tenant}},{term:{_index:alertIndex}},{ids:{values:[must[2].ids.values[0]]}}]);
   return Response.json({data:{timed_out:false,_shards:{failed:0},hits:{hits:must[2].ids.values[0]===alertId?[{_id:alertId,_index:alertIndex,_source:source}]:[]}}});
  }
  if(options.method==="GET"&&path==="/api/custom_security_event_name_check")
   return Response.json({data:{exists:Object.values(w.types).some(x=>x.display_name===decodeURIComponent(url.split("=")[1]))}});
  if(url==="/api/xdr/killchains")return Response.json({data:{mitre_version:"v8",xdr_version:"v1",killchain:{Exploration:{tactics:{Discovery:{id:"TA0007",techniques:{"Application Window Discovery":{id:"T1010"}}},
   "Recon":{id:"XTA1",scope:"XDR",techniques:{"Lab":{id:"XT1"}}}}},Propagation:{tactics:{}}}}});
  if(options.method==="GET"&&path.startsWith("/api/custom_security_events/delete_check/"))return Response.json({data:w.usedBy});
  if(options.method==="GET"&&path.startsWith("/api/custom_security_events/")){const d=w.types[path.split("/").at(-1)];return d?Response.json({data:d}):Response.json({},{status:404});}
  if(options.method!=="GET"){
   const body=options.body===undefined?null:JSON.parse(options.body);
   w.sent.push({method:options.method,url,body,headers:options.headers});
   if(w.applyFirst)w.applyFirst();
   if(w.status!==200)return Response.json(w.refusal??{error:"x"},{status:w.status});
   // The list of the reviewed AIO build sends the row with exactly these fields.
   if(path.startsWith("/api/alert_watchers/run_playbook/")&&(Object.keys(body).sort().join()!==runRow||body.hiddenNameSort!=="1"+body.name||
      JSON.stringify(body.tenant_names)!=='["Lab"]'||body.is_using_built_in_detection!==!body.custom_sec_events.every(n=>n.startsWith("custom_"))))
    return Response.json({message:"Validation Failed",errors:["row"]},{status:422});
   let reply={ok:true};
   if(path==="/api/events/update_batch"){
    if(w.refused)return Response.json({data:{errors:true,items:[{update:{status:429}}]}});
    w.stale=w.alert;const {action,data}=body,tags=w.alert.event_tags;
    w.alert=w.afterWrite({...w.alert,...(action==="Status"?{event_status:data.event_status}:
     {event_tags:data.option==="apply"?[{tag:data.event_tag},...tags]:tags.filter(t=>t.tag!==data.event_tag)}),user_action:{last_user:data.user}});
    return Response.json({data:{errors:false,items:[{update:{status:200}}]}});
   }
   const row=w.rows.find(r=>path==="/api/alert_watchers/"+encodeURIComponent(r.id)),q=w.queries.find(r=>path==="/api/queries/"+r.id);
   if(path==="/api/custom_security_events"){const d=w.afterWrite({...body,name:"custom_reach_lab_type"});w.types[d.name]=d;return Response.json({data:w.answerId?d:{}});}
   if(path.startsWith("/api/custom_security_events/")&&scoped){delete w.types[path.split("/").at(-1)];return Response.json({data:reply});}
   if(options.method==="DELETE"){if(row)w.rows=w.rows.filter(r=>r!==row);if(q)w.queries=w.queries.filter(r=>r!==q);}
   else if(path.startsWith("/api/alert_watchers/run_playbook/")){
    w.history={run_id:"run-"+w.sent.length,start_ts:(w.history?.start_ts??0)+w.runAfter};reply={status:200,...(w.answerId?{run_id:w.history.run_id}:{}),response:"Rule triggered successfully."};
   }else if(options.method==="POST"&&path==="/api/alert_watchers"){
    w.rows.push(w.afterWrite({...saved(body),id:"new-ath",_id:"e".repeat(24)}));reply=w.answerId?{id:"new-ath"}:reply;
   }else if(options.method==="POST"){
    w.queries.push(w.afterWrite({...body,id:"new-query",type:"query",metadata:{...body.metadata,query:"{cached}"}}));reply=w.answerId?{id:"new-query"}:reply;
   }else if(row){const next=w.afterWrite({...row,...body});w.rows=w.rows.map(r=>r===row?{...next,...saved(next)}:r);}
   else if(q)w.queries=w.queries.map(r=>r===q?w.afterWrite({...r,...body}):r);
   else if(path==="/api/cases/"+caseId)w.kase=w.afterWrite({...w.kase,...body,score:11});
   else return Response.json({},{status:404});
   return Response.json({data:reply});
  }
  if(url==="/auth/build_hash")return Response.json({data:build});
  if(url==="/auth/is_authenticated")return Response.json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return Response.json({data:w.user});
  if(url==="/api/tenants?fields=cust_name,cust_id")
   return Response.json({data:[{cust_id:"",cust_name:"root_tenant"},{cust_id:tenant,cust_name:"Lab"},{cust_id:other,cust_name:"Other"}]});
  if(url==="/api/tenants/"+tenant)return Response.json({data:{cust_id:tenant,org_id:w.ownerOrg}});
  if(path==="/api/watch_status"&&scoped)return Response.json({data:{run_history:w.rows.filter(r=>r._id===athId).map(r=>({track_rule_id:r.id,track_rule_name:r.name,cust_id:r.cust_id,
   last_manual:w.history&&{...w.history,track_rule_id:r.id,run_type:"manual"}}))}});
  if(path==="/api/alert_watchers"&&scoped)return Response.json({data:w.rows});
  if(path==="/api/queries"&&scoped)return Response.json({data:w.queries});
  if(path==="/api/cases/"+caseId)return Response.json({data:w.kase});
  const row=[...w.rows.map(r=>["/api/alert_watchers/"+encodeURIComponent(r.id),r]),...w.queries.map(r=>["/api/queries/"+r.id,r])].find(([p])=>p===url)?.[1];
  return row?Response.json({data:row}):Response.json({},{status:404});
 };
 const previous=globalThis.location,main={};
 t.after(()=>{globalThis.location=previous;});
 globalThis.location={origin};
 let handler=null,phase="VERIFYING";
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  if(options.method==="GET"||!handler)return wire(url,options);
  const headers=Object.fromEntries(Object.entries(options.headers).map(([k,v])=>[k.toLowerCase(),v]));
  let sent=null;
  await handler({request:()=>({method:()=>options.method,url:()=>origin+url,headers:()=>headers,frame:()=>main,
    postDataBuffer:()=>options.body===undefined?null:Buffer.from(options.body),allHeaders:async()=>({...headers})}),
   abort:async()=>{},fallback:async change=>{sent=change?.headers??headers;}});
  if(!sent)throw TypeError("Failed to fetch");
  return wire(url,{...options,headers:sent});
 });
 const page={url:()=>origin,mainFrame:()=>main,evaluate:(fn,input)=>fn(structuredClone(input)),
  route:async(_,run)=>{handler=run;},unroute:async()=>{handler=null;}};
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const carrier=createRegisteredNativeReads({origin,account:owner,phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 w.plan=parameters=>carrier.execute(page,{operation:"internal.object.change.plan",parameters});
 w.effect=(parameters,plan)=>carrier.executeEffect(page,{operation:"object.definition.change",parameters,plan:{sha256:changeDigest(plan.data)}});
 w.recovery=(parameters,plan,assigned_id)=>({selected_tenant_id:parameters.selected_tenant_id,change:parameters,run:plan.data.context.run,...(assigned_id?{assigned_id}:{}),
  scope:Object.fromEntries(["definition_revision","desired_revision","build_revision","tenant_id","organization_id","identity_binding","registry_revision"].map(k=>[k,plan.data[k]]))});
 w.readback=(...args)=>carrier.execute(page,{operation:"internal.object.change.reconcile",parameters:w.recovery(...args)});
 w.apply=async parameters=>{
  const plan=await w.plan(parameters);
  assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
  assert.deepEqual(w.sent,[]);
  const effect=await w.effect(parameters,plan);
  return {plan,effect,back:await w.readback(parameters,plan,effect.data?.assigned_id)};
 };
 return w;
}
const runReceipt=()=>made(changeDigest("run-1"));
const done={status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"OK"}};
const made=id=>({status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"NATIVE_CREATION_RECEIPT",assigned_id:id}});

const cases={
 "edit an ATH":[ath("edit",{set:{interval_minutes:15,minimum_hits:7,query_id:"query-2",alert:{type:"custom_other",fidelity:20,severity:30}}}),"PUT","/api/alert_watchers/logical%201?cust_id="+tenant],
 "enable an ATH":[ath("enable"),"PUT","/api/alert_watchers/logical%201?cust_id="+tenant],
 "clone an ATH":[ath("clone",{name:"Copy"}),"POST","/api/alert_watchers"],
 "clone a shared ATH into the tenant":[ath("clone",{id:sharedId,name:"Copy"}),"POST","/api/alert_watchers"],
 "delete an ATH":[ath("delete"),"DELETE","/api/alert_watchers/logical%201?cust_id="+tenant],
 "run an ATH":[ath("run"),"POST","/api/alert_watchers/run_playbook/logical%201"],
 "create a query":[{...scope,object:"query",action:"create",name:"New query",conditions},"POST","/api/queries"],
 "edit a query":[query("edit",{set:{name:"Q2",conditions:{...conditions,modifier:"or"}}}),"PUT","/api/queries/query-1"],
 "clone a query":[query("clone",{name:"Q copy"}),"POST","/api/queries"],
 "delete an unused query":[query("delete",{id:"query-2"}),"DELETE","/api/queries/query-2"],
 "tag a Case":[{...scope,object:"case",action:"tags",id:caseId,add:["new"],remove:["old"]},"PUT","/api/cases/"+caseId],
 "set an Alert status":[alert("status",{status:"Closed"}),"POST","/api/events/update_batch"],
 "tag an Alert":[alert("tag",{add:"a new tag"}),"POST","/api/events/update_batch"],
 "create an Alert type":[newType,"POST","/api/custom_security_events"],
 "delete an unused Alert type":[dropType,"DELETE","/api/custom_security_events/custom_old?cust_id="+tenant],
 "untag an Alert":[alert("tag",{remove:"old"}),"POST","/api/events/update_batch"],
};
for(const [label,[parameters,method,url]] of Object.entries(cases))
test("one exact request and a matching readback: "+label,async t=>{
 const w=await world(t),creates=["create","clone"].includes(parameters.action);
 const {plan,effect,back}=await w.apply(parameters);
 assert.deepEqual(effect,parameters.action==="run"?runReceipt():creates?made({ath:"new-ath",query:"new-query",alert_type:"custom_reach_lab_type"}[parameters.object]):done);
 assert.equal(back.status,"OK",JSON.stringify(back));
 assert.deepEqual(w.sent.map(s=>[s.method,s.url]),[[method,url]]);
 assert.deepEqual(w.sent[0].body,plan.data.body);
 assert.ok(!Object.keys(w.sent[0].headers).some(k=>k.toLowerCase()==="x-isoc-native-effect"));
 // The consumed plan can never send again.
 assert.deepEqual(await w.effect(parameters,plan),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"CONFLICT"}});
 assert.equal(w.sent.length,1);
 vectors.set(label,{parameters,data:plan.data});
});

test("disabling returns the ATH to the exact inactive state",async t=>{
 const w=await world(t);w.rows[0]={...w.rows[0],active:true};
 const {effect,back}=await w.apply(ath("disable"));
 assert.deepEqual([effect,back.status,w.rows[0].active],[done,"OK",false]);
});

test("an edit changes only what was asked",async t=>{
 const w=await world(t),before=JSON.parse(w.rows[0].conf);
 await w.apply(ath("edit",{set:{minimum_hits:9}}));
 const after=JSON.parse(w.rows[0].conf),action=Object.keys(before.actions)[0],form=JSON.parse(before.metadata.conditions);
 before.actions[action].condition.compare["ctx.payload.hits.total.value"].gte=9;form[Object.keys(form)[0]].input_value=9;
 before.metadata.conditions=JSON.stringify(form);
 assert.deepEqual(after,before);
 assert.ok(!Object.hasOwn(w.sent[0].body,"active"));
});

test("a clone is always inactive, even of an active ATH, and gets action IDs of its own",async t=>{
 const w=await world(t);w.rows[0]={...w.rows[0],active:true};
 await w.apply(ath("clone",{name:"Copy"}));
 const made=w.rows.at(-1),ids=o=>Object.keys(JSON.parse(o.conf).actions);
 assert.deepEqual([made.active,made.cust_id,made.tenants],[false,tenant,[tenant]]);
 assert.ok(!ids(made).some(id=>ids(w.rows[0]).includes(id)));
});

test("refusals come before any request",async t=>{
 const refuse=async(parameters,status,change=()=>{},reason=undefined)=>{const w=await world(t);change(w);
  assert.deepEqual(await w.plan(parameters),reason?{status,data:{reason}}:{status},JSON.stringify(parameters));assert.deepEqual(w.sent,[]);};
 const active=w=>{w.rows[0]={...w.rows[0],active:true};};
 await refuse(ath("edit",{set:{minimum_hits:9}}),"MUST_BE_INACTIVE",active);
 await refuse(ath("delete"),"MUST_BE_INACTIVE",active);
 await refuse(ath("disable"),"UNCHANGED");
 await refuse(ath("edit",{set:{minimum_hits:2}}),"UNCHANGED");
 for(const action of ["enable","run"])await refuse(ath(action,{id:mailId}),"DEFINITION_UNSUPPORTED");
 await refuse(ath("clone",{id:mailId,name:"Copy"}),"DEFINITION_UNSUPPORTED");
 for(const [action,more] of [["enable",{}],["delete",{}],["run",{}],["edit",{set:{minimum_hits:9}}]])await refuse(ath(action,{id:sharedId,...more}),"FORBIDDEN",()=>{},"shared_by_all_tenants_clone_it_to_change_a_copy");
 await refuse(ath("edit",{set:{minimum_hits:9}}),"FORBIDDEN",w=>{w.rows[0]={...w.rows[0],tenants:[tenant,other]};},"runs_for_more_than_this_tenant");
 await refuse(ath("clone",{name:"Shared playbook"}),"CONFLICT");
 await refuse(ath("edit",{set:{query_id:"missing"}}),"NOT_OBSERVED");
 // The type an ATH raises has to exist, for this tenant.
 const raises=type=>ath("edit",{set:{alert:{type,fidelity:20,severity:30}}});
 await refuse(raises("custom_missing"),"NOT_OBSERVED");
 await refuse(raises("custom_other"),"FORBIDDEN",w=>{w.types.custom_other={...w.types.custom_other,cust_id:"another-tenant"};},"alert_type_belongs_to_another_tenant");
 await refuse(ath("enable",{id:"f".repeat(24)}),"NOT_OBSERVED");
 await refuse(query("delete"),"IN_USE");
 await refuse(query("edit",{set:{name:"Q query-2"}}),"CONFLICT");
 await refuse(query("edit",{set:{name:"X"}}),"DEFINITION_UNSUPPORTED",w=>{w.queries[0].metadata.legacy=true;});
 await refuse({...scope,object:"case",action:"tags",id:caseId,remove:["absent"]},"NOT_OBSERVED");
 await refuse({...scope,object:"case",action:"tags",id:caseId,add:["keep"]},"UNCHANGED");
 await refuse({...scope,object:"case",action:"tags",id:caseId,add:["x"]},"FORBIDDEN",w=>{w.kase.cust_id=other;},"belongs_to_another_tenant");
 await refuse({...newType,name:"Old type"},"CONFLICT");
 await refuse({...newType,stage:"Propagation"},"NOT_OBSERVED");
 await refuse({...newType,technique:"constructor"},"NOT_OBSERVED");
 for(const list of ["delete","edit"])await refuse(dropType,"IN_USE",w=>{w.usedBy={delete:[],edit:[],[list]:[{name:"p"}]};});
 await refuse(dropType,"FORBIDDEN",w=>{w.types.custom_old.cust_id="all-tenants";},"shared_by_all_tenants");
 await refuse(dropType,"FORBIDDEN",w=>{w.types.custom_old.cust_id=other;},"belongs_to_another_tenant");
 await refuse(dropType,"DEFINITION_UNSUPPORTED",w=>{w.types.custom_old.built_in=true;});
 await refuse({...dropType,id:"custom_gone"},"NOT_OBSERVED");
 await refuse(alert("status",{status:"New"}),"UNCHANGED");
 await refuse(alert("tag",{add:"keep"}),"UNCHANGED");
 await refuse(alert("tag",{remove:"absent"}),"NOT_OBSERVED");
 await refuse(alert("status",{id:"gone",status:"Closed"}),"NOT_OBSERVED");
 await refuse(alert("status",{status:"Closed"}),"FORBIDDEN",w=>{w.alert.tenantid=other;});
 await refuse(alert("status",{status:"Closed"}),"DEFINITION_UNSUPPORTED",w=>{w.alert.event_tags=["plain"];});
 await refuse(ath("enable"),"FORBIDDEN",w=>{w.ownerOrg="other";});
 await refuse(ath("enable"),"FORBIDDEN",w=>{w.rows.push({...w.rows[0],_id:"9".repeat(24),id:"x",cust_id:other});});
});

test("another identity than the attached one is never planned for",async t=>{
 const w=await world(t);w.user={...user,user_id:"u2"};
 assert.equal((await w.plan(ath("enable"))).status,"AUTH_REQUIRED");
 assert.deepEqual(w.sent,[]);
});

test("a change of the object, or a run, after the plan stops the request",async t=>{
 for(const [parameters,drift] of [
  [ath("enable"),w=>{w.rows[0]={...w.rows[0],name:"Drifted"};}],
  [ath("edit",{set:{minimum_hits:9}}),w=>{w.rows[0]={...w.rows[0],active:true};}],
  [ath("enable"),w=>{w.queries[0].conditions={...conditions,modifier:"or"};}],
  [ath("edit",{set:{minimum_hits:9}}),w=>{w.queries[0].conditions={...conditions,modifier:"or"};}],
  [ath("run"),w=>{w.queries[0].conditions={...conditions,modifier:"or"};}],
  [ath("run"),w=>{w.history={run_id:"someone",start_ts:5};}],
  [query("edit",{set:{name:"X"}}),w=>{w.queries[0]={...w.queries[0],conditions:{...conditions,modifier:"or"}};}],
  [query("delete",{id:"query-2"}),w=>{w.queries[1]={...w.queries[1],in_use_report:[{name:"r"}]};}],
  [{...scope,object:"case",action:"tags",id:caseId,add:["x"]},w=>{w.kase={...w.kase,tags:["other"]};}],
  [alert("status",{status:"Closed"}),w=>{w.alert={...w.alert,event_status:"Ignored"};}],
  [dropType,w=>{w.usedBy={delete:[{name:"p"}],edit:[]};}],
  [alert("tag",{add:"x"}),w=>{w.alert={...w.alert,event_tags:[]};}]]){
  const w=await world(t),plan=await w.plan(parameters);drift(w);
  assert.deepEqual(await w.effect(parameters,plan),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"REVISION_CHANGED"}},JSON.stringify(parameters));
  assert.deepEqual(w.sent,[]);
 }
});

test("a refused or lost answer stays unknown and is sent once",async t=>{
 for(const parameters of [ath("enable"),ath("run"),ath("clone",{name:"Copy"}),query("edit",{set:{name:"X"}}),alert("status",{status:"Closed"})]){
  const w=await world(t),plan=await w.plan(parameters);w.status=500;
  assert.deepEqual(await w.effect(parameters,plan),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"OUTCOME_UNKNOWN"}});
  assert.equal(w.sent.length,1);
 }
});

test("a refusal is final only while the object is unchanged",async t=>{
 for(const parameters of [ath("edit",{set:{minimum_hits:9}}),ath("run"),ath("clone",{name:"Copy"}),query("edit",{set:{name:"X"}}),newType,alert("status",{status:"Closed"})]){
  const w=await world(t),plan=await w.plan(parameters);w.status=422;w.refusal={error:"name\u0000 "+"y".repeat(400)};
  const {data}=await w.effect(parameters,plan);
  assert.deepEqual([data.admitted,data.evaluator_status,data.reason],[true,"UPSTREAM_REFUSED","name  "+"y".repeat(294)],JSON.stringify(parameters));
  assert.equal(w.sent.length,1);
 }
 const p=ath("enable"),unknown={status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"OUTCOME_UNKNOWN"}};
 // It says no, but the object moved: nobody knows.
 const w=await world(t),plan=await w.plan(p);w.status=422;w.applyFirst=()=>{w.rows[0]={...w.rows[0],active:true};};
 assert.deepEqual(await w.effect(p,plan),unknown);
 for(const status of [401,403,409,429,500,503]){
  const x=await world(t),plan=await x.plan(p);x.status=status;
  assert.deepEqual(await x.effect(p,plan),unknown,String(status));
 }
});

test("a refusal keeps the product's details next to its message",async t=>{
 const w=await world(t),p=ath("run"),plan=await w.plan(p);
 w.status=422;w.refusal={message:"Validation Failed",errors:{field:["Missing data"]}};
 assert.equal((await w.effect(p,plan)).data.reason,'Validation Failed; {"field":["Missing data"]}');
});

test("a run says whether an action raises a built-in detection",async t=>{
 for(const [name,builtIn] of [["custom_lab",false],["brute_force",true]]){
  const w=await world(t),conf=JSON.parse(w.rows[0].conf);
  Object.values(conf.actions)[0].event.name=name;
  w.rows[0]={...w.rows[0],conf:JSON.stringify(conf),custom_sec_events:[name]};
  const {effect,back}=await w.apply(ath("run"));
  assert.deepEqual([effect,back.status,w.sent[0].body.is_using_built_in_detection],[runReceipt(),"OK",builtIn]);
 }
});

test("a readback that differs in anything is not a success",async t=>{
 for(const [parameters,change] of [
  [ath("enable"),x=>({...x,active:false})],[ath("edit",{set:{minimum_hits:9}}),x=>({...x,active:true})],
  [ath("clone",{name:"Copy"}),x=>({...x,active:true})],[ath("clone",{name:"Copy"}),x=>({...x,tenants:[tenant,other]})],
  [query("edit",{set:{name:"X"}}),x=>({...x,data:{description:"changed"}})],
  [{...scope,object:"case",action:"tags",id:caseId,add:["x"]},x=>({...x,tags:["x"]})]]){
  const w=await world(t);w.afterWrite=change;
  assert.equal((await w.apply(parameters)).back.status,"NOT_OBSERVED",JSON.stringify(parameters));
 }
});

test("an Alert request names one field, so a change by someone else to another field stays",async t=>{
 const w=await world(t),plan=await w.plan(alert("status",{status:"In Progress"}));
 const comments=[{comment:"added meanwhile"},...w.alert.comments];w.alert={...w.alert,comments,assignee:"someone"};
 assert.deepEqual(await w.effect(alert("status",{status:"In Progress"}),plan),done);
 assert.deepEqual(w.sent[0].body,{action:"Status",bulk:"selected-items",data:{user:owner,event_status:"In Progress"},events:[alertIndex+"/_doc/"+alertId]});
 assert.deepEqual([w.alert.event_status,w.alert.comments,w.alert.assignee,w.alert.event_tags.length],["In Progress",comments,"someone",2]);
});

test("a changed Alert that the search shows late is waited for and never sent again",async t=>{
 t.mock.timers.enable({apis:["setTimeout"]});
 const tick=setInterval(()=>t.mock.timers.tick(1000),1);
 try{
  for(const [lag,status] of [[3,"OK"],[100,"NOT_OBSERVED"]]){
   const w=await world(t);w.lag=lag;
   const {effect,back}=await w.apply(alert("tag",{add:"x"}));
   assert.deepEqual([effect,back.status,w.sent.length],[done,status,1]);
  }
  const w=await world(t);w.afterWrite=x=>({...x,event_status:"Ignored"});
  assert.equal((await w.apply(alert("status",{status:"Closed"}))).back.status,"NOT_OBSERVED");
 }finally{clearInterval(tick);}
});

test("a record refused inside an accepted Alert reply stays unknown",async t=>{
 const w=await world(t),p=alert("status",{status:"Closed"}),plan=await w.plan(p);w.refused=true;
 assert.deepEqual(await w.effect(p,plan),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:"OUTCOME_UNKNOWN"}});
 assert.deepEqual([w.sent.length,w.alert.event_status],[1,"New"]);
});

test("a new Alert type goes out as the product's own form sends it and is named by the reply only",async t=>{
 const w=await world(t),p={...newType,tactic:"Recon",technique:"Lab"};
 assert.equal((await w.apply(p)).back.status,"OK");
 assert.deepEqual(w.sent[0].body,{display_name:p.name,name:"",cust_id:tenant,tenants:[tenant],tenant_grps:[],key_fields:[],xdr_event:{xdr_killchain_stage:"Exploration",
  tactic:{name:"Recon",id:"XTA1"},technique:{name:"Lab",id:"XT1"},scope:"XDR",tags:["Custom"],framework_version:"v8",xdr_killchain_version:"v1",description:"lab"}});
 const x=await world(t);x.answerId=false;
 assert.equal((await x.effect(newType,await x.plan(newType))).data.evaluator_status,"OUTCOME_UNKNOWN");
 const y=await world(t);y.afterWrite=d=>({...d,cust_id:"all-tenants"});
 assert.equal((await y.apply(newType)).back.status,"NOT_OBSERVED");
});

test("PoC APAC would read the Alert through the route its own page uses, once its approval lists the change",async t=>{
 const w=await world(t,{build:"72c8920",origin:apac});
 const {approvedBuilds:builds}=await import("./read_catalog.mjs");
 const binding=createHash("sha256").update(JSON.stringify([user.user_id,user.name,user.user_role,user.org_id,null])).digest("hex");
 const look=(change,listed)=>objectChangePage({origin:apac,expected:owner,binding,change,effect:null,needs:{name:null,query_id:null,run:false},lookup:{id:change.id,assigned:false},
  approvedBuilds:[{...builds[0],origins:builds[0].origins??[]},{...builds[1],scoped_object_change:listed}]});
 const p=alert("status",{status:"Closed"});
 assert.deepEqual((await look(p,["alert.status"])).data.before,{cust_id:tenant,status:"New",tags:["keep","old"]});
 // A look only reads. What the build does not admit is said with it and cannot be sent.
 assert.equal((await look(p,["alert.status"])).data.context.build_admits_change,true);
 assert.equal((await look(p,["alert.tag"])).data.context.build_admits_change,false);
 await assert.rejects(objectChangePage({origin:apac,expected:owner,binding,change:p,needs:{name:null,query_id:null,run:false},lookup:{id:p.id,assigned:false},
  approvedBuilds:[{...builds[1],scoped_object_change:["alert.tag"]}],effect:{path:"/api/events/update_batch",method:"POST",body_json:"{}",marker:"m",scope:{}}}),
  /OPERATION_UNAVAILABLE_ON_BUILD/u);
 await assert.rejects(objectChangePage({origin:apac,expected:owner,binding,change:p,needs:{name:null,query_id:null,run:false},lookup:{id:p.id,assigned:false},
  approvedBuilds:[{...builds[1],effects:[],scoped_object_change:[]}],effect:null}),/OPERATION_UNAVAILABLE_ON_BUILD/u);
 await assert.rejects(objectChangePage({origin:apac,expected:owner,binding,change:p,needs:{name:null,query_id:null,run:false},lookup:{id:p.id,assigned:false},
  approvedBuilds:[{...builds[1],stage:"candidate",scoped_object_change:[]}],effect:null}),/OPERATION_UNAVAILABLE_ON_BUILD/u);
 w.alert={...w.alert,tenantid:other};
 assert.deepEqual(await look(p,["alert.status"]),{status:"FORBIDDEN"});
 assert.deepEqual(w.sent,[]);
});

test("a confirmed run names the run it saw, as the history read names it",async t=>{
 const w=await world(t);w.history={run_id:"old",start_ts:5};
 const {plan,back}=await w.apply(ath("run"));
 assert.deepEqual(back,{status:"OK",data:w.recovery(ath("run"),plan,changeDigest("run-1")),
  observed_run:{run_id_sha256:createHash("sha256").update(JSON.stringify(w.history.run_id)).digest("hex"),start_ts:6}});
 // No other change says anything about runs.
 const x=await world(t);
 assert.deepEqual(Object.keys((await x.apply(ath("enable"))).back),["status","data"]);
});

test("a concurrent manual run cannot satisfy a different or absent receipt",async t=>{
 const w=await world(t),p=ath("run"),plan=await w.plan(p);
 w.answerId=false;
 assert.deepEqual((await w.effect(p,plan)).data,{admitted:true,evaluator_status:"OUTCOME_UNKNOWN",observed_id:changeDigest("run-1")});
 assert.equal((await w.readback(p,plan,changeDigest("different"))).status,"NOT_OBSERVED");
 assert.equal(w.sent.length,1);
});

test("a run counts only when a later manual run is recorded",async t=>{
 t.mock.timers.enable({apis:["setTimeout"]});
 const w=await world(t);w.history={run_id:"old",start_ts:5};w.runAfter=0;
 const tick=setInterval(()=>t.mock.timers.tick(1000),1);
 try{
  const {effect,back}=await w.apply(ath("run"));
  assert.deepEqual([effect,back.status],[runReceipt(),"NOT_OBSERVED"]);
 }finally{clearInterval(tick);}
});

test("a new row cannot identify an accepted creation without a receipt",async t=>{
 for(const [parameters,id] of [[ath("clone",{name:"Copy"}),"new-ath"],[query("clone",{name:"Copy"}),"new-query"]]){
  const w=await world(t);w.answerId=false;
  // A name match cannot identify which session created it.
  const result=await w.apply(parameters);
  assert.deepEqual(result.effect.data,{admitted:true,evaluator_status:"OUTCOME_UNKNOWN",observed_id:id});
  const x=await world(t);x.answerId=false;x.afterWrite=row=>({...row,name:"Else"});
  const plan=await x.plan(parameters);
  assert.equal((await x.effect(parameters,plan)).data.evaluator_status,"OUTCOME_UNKNOWN");
  assert.equal(x.sent.length,1);
 }
});

test("PoC APAC admits the Case tag, Alert status and Alert tag changes and no other",async t=>{
 const listed=new Set(["case.tags","alert.status","alert.tag"]);
 for(const [label,[parameters,method,url]] of Object.entries(cases)){
  const w=await world(t,{build:"72c8920",origin:apac});
  if(!listed.has(parameters.object+"."+parameters.action)){
   // It can be planned, which reads and changes nothing, and says that it cannot be carried out here. Nothing is ever sent.
   const plan=await w.plan(parameters);
   assert.equal(plan.status,"NATIVE_PLAN",label);
   assert.equal(plan.data.context.build_admits_change,false,label);
   assert.deepEqual([plan.data.method,plan.data.path],[method,url],label);
   assert.deepEqual(await w.effect(parameters,plan),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"OPERATION_UNAVAILABLE_ON_BUILD"}},label);
   assert.deepEqual(w.sent,[]);
   continue;
  }
  const {plan,effect,back}=await w.apply(parameters);
  assert.deepEqual([effect,back.status],[done,"OK"],label);
  assert.deepEqual(w.sent.map(s=>[s.method,s.url,s.body]),[[method,url,plan.data.body]]);
 }
});

test("a new query looks where it is told to look, and an older one without its later fields can be copied",async t=>{
 const traffic=await world(t),p={...scope,object:"query",action:"create",name:"SSH from outside",conditions,data_source:["aella-adr-*"]};
 assert.equal((await traffic.apply(p)).back.status,"OK");
 assert.deepEqual(traffic.sent[0].body.metadata.data_source,["aella-adr-*"]);
 const same=await world(t);
 await same.apply({...p,data_source:undefined,name:"Alerts"}).catch(()=>{});
 for(const bad of [[],["aella-*"],["*"],["aella-adr-*","aella-adr-*"],["aella-adr-2026.12.28-x"],"aella-adr-*",["other-*"]])
  assert.equal(changeInput({...p,data_source:bad}),null,JSON.stringify(bad));
 // PoC APAC keeps queries without `is_expensive` and `time_range`. They are what the product writes for them.
 const old=await world(t);
 const row=old.queries[0];old.queries=[{...row,metadata:{lookups:[],data_source:["aella-adr-*"],query:"{cached}"}},...old.queries.slice(1)];
 const plan=await old.plan({...scope,object:"query",action:"clone",id:row.id,name:"Copy of it"});
 assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
 assert.deepEqual(plan.data.body.metadata,{lookups:[],data_source:["aella-adr-*"],is_expensive:false,time_range:{type:"relative",period:"24h"}});
});

test("inputs are closed",()=>{
 for(const bad of [{},{...ath("enable"),extra:1},ath("enable",{id:"logical 1"}),ath("edit",{set:{}}),ath("edit",{set:{active:true}}),ath("edit",{set:{name:"New"}}),ath("edit",{set:{interval_minutes:0}}),
  ath("edit",{set:{alert:{type:"a-b",fidelity:1,severity:1}}}),ath("clone",{name:" x"}),ath("create"),query("run"),query("enable"),{...ath("enable"),selected_tenant_id:"all-tenants"},
  {...scope,object:"case",action:"tags",id:caseId},{...scope,object:"case",action:"tags",id:caseId,add:["a"],remove:["a"]},{...scope,object:"case",action:"tags",id:caseId,add:[" a"]},
  {...scope,object:"case",action:"delete",id:caseId},
  {...newType,name:"a-b"},{...newType,name:"x".repeat(76)},{...newType,stage:""},{...newType,description:"x".repeat(251)},{...dropType,id:"brute_force"},{...dropType,action:"edit"},
  alert("status"),alert("status",{status:"Resolved"}),alert("tag"),alert("tag",{add:"x",remove:"y"}),alert("tag",{add:["x"]}),alert("tag",{add:""}),alert("delete"),
  alert("status",{status:"Closed",index:"aella-ser-fixture"}),alert("status",{status:"Closed",index:"aella-ser-2026.12.22-"+other}),alert("status",{status:"Closed",id:"a/b"}),
  alert("status",{status:"Closed",id:alertId.slice(0,-4)+"AAAA"}),query("edit",{set:{conditions:{modifier:"and",conditions:[]}}})])assert.equal(changeInput(bad),null,JSON.stringify(bad));
 const leaf=conditions.conditions[0];
 for(const bad of [leaf,{modifier:"not",conditions:[leaf]},{modifier:"and",conditions:[{...leaf,op:"exists"}]},{modifier:"and",conditions:[{...leaf,value:"x"}]},
  {modifier:"and",conditions:[{...leaf,type:"number"}]},{modifier:"and",conditions:Array(17).fill(leaf)}])assert.equal(changeConditions(bad),false,JSON.stringify(bad));
 assert.equal(changeConditions({modifier:"or",conditions:[leaf,{modifier:"and",conditions:[{...leaf,type:"number",op:">=",value:[3]}]}]}),true);
});

// Core derives the same requests from the same observations. Regenerate with REACH_WRITE_VECTORS=1.
test("the recorded plans are the ones Core checks",()=>{
 const file=new URL("../reach-core/crates/reach-core/tests/support/object_change_plans.json",import.meta.url);
 const now=JSON.parse(JSON.stringify({owner,plans:Object.fromEntries(vectors)}));
 assert.equal(vectors.size,Object.keys(cases).length);
 if(process.env.REACH_WRITE_VECTORS==="1")writeFileSync(file,JSON.stringify(now,null,1)+"\n");
 assert.deepEqual(now,JSON.parse(readFileSync(file,"utf8")));
 for(const {parameters,data} of Object.values(now.plans)){
  const {status,...derived}=deriveChange(parameters,data,owner);
  assert.equal(status,"OK");
  assert.deepEqual(JSON.parse(JSON.stringify(derived)),Object.fromEntries(Object.keys(derived).map(k=>[k,data[k]])));
 }
});

test("a query may ask whether a field is there, in the form the product keeps",async t=>{
 const leaf={field:"srcip_reputation",type:"string",op:"exists"},tree=(...conditions)=>({modifier:"and",conditions});
 for(const type of ["string","number","ip"])for(const op of ["exists","does not exist"])assert.equal(changeConditions(tree({...leaf,type,op})),true,type+" "+op);
 for(const bad of [{...leaf,type:"boolean"},{...leaf,value:[]},{...leaf,value:""},{...leaf,caseSensitive:false},{...leaf,field:"a b"},{...leaf,op:"Exists"},{type:"string",op:"exists"}])
  assert.equal(changeConditions(tree(bad)),false,JSON.stringify(bad));
 assert.equal(changeConditions(leaf),false);
 assert.equal(changeConditions(tree(...Array(17).fill(leaf))),false);
 // Beside a value, through the whole way: planned, sent once as written, and read back.
 const w=await world(t),wanted=tree(...conditions.conditions,leaf,{...leaf,field:"dstport",type:"number",op:"does not exist"});
 const {id:_,...made}=query("create",{name:"Presence",conditions:wanted});
 const result=await w.apply(made);
 assert.equal(w.sent.length,1);
 assert.deepEqual(w.sent[0].body.conditions,wanted);
 assert.notEqual(result?.status,"INVALID_INPUT");
});
