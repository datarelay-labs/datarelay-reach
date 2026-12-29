// What a tenant's detection rules are and what they would find, read through the whole carrier from a fake DP. No real target.
import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {lookupInput,lookupPageSize,lookupValid,previewSpan} from "./native_lookup.mjs";

const aio="https://aio.isoc.ooo",apac="https://poc-apac.stellarcyber.cloud",owner="admin",org="org-1";
// The one tenant of PoC APAC these two reads are approved for, as the approval list names it.
const approvals=JSON.parse(readFileSync(new URL("./build_approvals.json",import.meta.url),"utf8"));
const [tenant]=JSON.stringify(approvals).match(/[a-f0-9]{32}(?=")/gu).filter(id=>JSON.stringify(approvals).includes(`"query.preview":["${id}"]`));
const other="2".repeat(32),HOUR=3600000,now=Math.floor(Date.now()/HOUR)*HOUR;
const traffic={modifier:"and",conditions:[{field:"dstport",type:"number",op:"==",value:[22]},{modifier:"or",conditions:[{field:"srcip",type:"string",op:"exists"},{type:"query_string",value:"ssh"}]}]};
const athId="a".repeat(24),hookId="b".repeat(24),foreignId="c".repeat(24);

async function world(t,{build="72c8920",origin=apac,user={user_id:"u1",name:owner,user_role:"root",org_id:org}}={}){
 const q=(id,more={},metadata={})=>({id,type:"query",cust_id:tenant,org_id:org,name:"Q "+id,conditions:traffic,data:{description:"d"},in_use_ath:[],
  metadata:{lookups:[],data_source:["aella-adr-*"],...metadata},...more});
 const conf=(reference,indices,actions,gte=5)=>JSON.stringify({trigger:{schedule:{interval:"10m"},timezone:"Asia/Seoul"},condition:{compare:{"ctx.payload.hits.total.value":{gte}}},
  input:{search:{reference,indices,time_range:{range:{write_time:{gte:"{{ctx.trigger.scheduled_time}}||-10m",lte:"{{ctx.trigger.scheduled_time}}"}}}}},actions,
  metadata:{conditions:JSON.stringify({c1:{name:"TotalHits",condition_value_path:"hits.total.value",input_comparator:"gte",input_value:gte}})}});
 const run=(id,start,hits,alerts)=>({track_rule_id:id,track_rule_name:"SSH rule",run_id:id+start,config_hash:"c",run_type:"scheduled",schedule_ts:start,start_ts:start,end_ts:start+900,duration_ms:900,metrics:{hits,emitted_events:alerts},
  stages:{schedule:{summary:{status:"success"}},condition:{summary:{status:hits>=5?"success":"skipped"}},action:{summary:{status:"success",successful_actions:alerts,failed_actions:0}},post:{overall_state:"success"}}});
 const w={gets:[],tests:[],events:[],slow:()=>false,stray:null,change:null,user,
  queries:[q("traffic",{in_use_ath:[{name:"SSH rule"},{name:"theirs"}]}),q("alerts",{conditions:{modifier:"and",conditions:[{field:"xdr_event.name",type:"string",op:"exists"}]}},{data_source:["aella-ser-*"]}),
   q("old",{},{legacy:true}),q("bare",{},{data_source:[]}),q("open",{conditions:{modifier:"and",conditions:[]}}),q("shared",{cust_id:"all-tenants"}),q("theirs",{cust_id:other}),q("elsewhere",{org_id:"org-2"})],
  rows:[{_id:athId,id:"rule-1",name:"SSH rule",active:true,cust_id:tenant,org_id:org,tenants:[tenant],tenant_grps:[],recipients:[],custom_sec_events:["custom_ssh"],query_ids:["traffic"],per_tenant:false,
    conf:conf("traffic",["aella-adr-*"],{A:{condition:{compare:{"ctx.payload.hits.total.value":{gte:5}}},event:{name:"custom_ssh",event_severity:50,event_fidelity:60}}})},
   {_id:hookId,id:"rule-2",name:"hook",active:true,cust_id:"all-tenants",org_id:org,tenants:["all-tenants"],query_ids:["alerts","gone"],per_tenant:false,
    conf:conf("alerts",["aella-ser-*"],{H:{universal_webhook:{component_name:"receiver",run_for_each:true,json_body:"{\"interflow\":\"{{interflow_raw}}\"}"}}},1)},
   {_id:foreignId,id:"rule-3",name:"theirs",active:true,cust_id:other,org_id:org,tenants:[other],query_ids:["traffic"],conf:conf("traffic",["aella-adr-*"],{})}],
  history:[{track_rule_id:"rule-1",track_rule_name:"SSH rule",cust_id:tenant,org_id:org,history:[run("rule-1",now-2*HOUR,3,0),run("rule-1",now-HOUR,9,1)],last_manual:null}],
  types:[{name:"custom_ssh",display_name:"SSH from outside",cust_id:tenant,tenants:[tenant],org_id:org,xdr_event:{xdr_killchain_stage:"Exploration",tactic:{name:"Discovery"},technique:{name:"Scan"}}},
   {name:"custom_theirs",cust_id:other,tenants:[other],org_id:org},{name:"brute_force",built_in:true,cust_id:"all-tenants"}]};
 const previous=globalThis.location;
 t.after(()=>{globalThis.location=previous;});
 globalThis.location={origin};
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  const path=url.split("?")[0],scoped=url.endsWith("?cust_id="+tenant),data=value=>Response.json({data:value});
  if(options.method!=="GET"){
   // The one POST there is.
   assert.deepEqual([options.method,url],["POST","/api/queries/_test"]);
   const body=JSON.parse(options.body);w.tests.push(body);
   assert.deepEqual([body.time_range.type,body.type,body.limit],["absolute","query",1]);
   const from=Math.round(body.time_range.from*1000),to=Math.round(body.time_range.to*1000);
   if(w.slow(from,to))return Response.json({},{status:504});
   const hits=w.events.filter(at=>at>=from&&at<=to);
   if(w.change)w.change();
   return data({total:Math.min(hits.length,10000),results:hits.length?[{_id:"e",_index:"aella-adr-x",_source:{tenantid:body.cust_id,timestamp:hits.at(-1),...w.stray}}]:[]});
  }
  w.gets.push(url);
  if(url==="/auth/build_hash")return data(build);
  if(url==="/auth/is_authenticated")return Response.json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return data(w.user);
  if(url==="/api/tenants?fields=cust_name,cust_id")return data([{cust_id:tenant,cust_name:"Rick Test"},{cust_id:other,cust_name:"Other"}]);
  if(url==="/api/tenants/"+tenant||url==="/api/tenants/"+other)return data({cust_id:url.split("/").at(-1),org_id:org});
  if(path==="/api/queries")return data(w.queries.filter(x=>x.cust_id===new URLSearchParams(url.split("?")[1]).get("cust_id")||x.cust_id==="all-tenants"||x.id==="theirs"));
  if(path==="/api/custom_security_events")return data(w.types);
  if(path==="/api/alert_watchers")return w.noRules?Response.json({},{status:500}):data(w.rows);
  const rule=w.rows.find(x=>url==="/api/alert_watchers/"+x.id);
  if(rule)return data(rule);
  if(path==="/api/watch_status"&&scoped)return data({watch_status:[],run_history:w.history});
  const row=w.queries.find(x=>url==="/api/queries/"+x.id);
  return row?data(row):Response.json({},{status:404});
 });
 const main={},page={url:()=>origin,mainFrame:()=>main,evaluate:(fn,input)=>fn(structuredClone(input)),route:async()=>{},unroute:async()=>{}};
 let phase="VERIFYING";
 const {createRegisteredNativeReads}=await import("./registered_native_reads.mjs");
 const carrier=createRegisteredNativeReads({origin,account:owner,phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 w.carry=(operation,parameters)=>carrier.execute(page,{operation,parameters});
 w.look=(view,more={},id=tenant)=>carrier.execute(page,{operation:"internal.lookup",parameters:{selected_tenant_id:id,view,...more}});
 w.preview=(hours,more={})=>w.look("preview",{kind:"saved_query",id:"traffic",start:now-hours*HOUR,end:now,...more});
 return w;
}
const spread=(n,hours)=>Array.from({length:n},(_,i)=>now-hours*HOUR+Math.floor(i*hours*HOUR/n)).sort((a,b)=>a-b);

test("a day of a traffic query is counted on PoC APAC, once over the whole and once by its parts",async t=>{
 const w=await world(t);w.events=spread(777,24);
 const r=await w.preview(24),d=r.data;
 assert.equal(r.status,"OK",JSON.stringify(r));
 assert.deepEqual([d.reported_total,d.whole_window_count,d.completeness,d.match_observed,d.total_is_a_minimum],[777,777,"verified",true,false]);
 assert.deepEqual([d.data_source,d.segments.length>=24,d.segments[0].start,d.segments.at(-1).end],[["aella-adr-*"],true,now-24*HOUR,now]);
 // The query is sent as the product keeps it, not rebuilt.
 for(const body of w.tests){assert.equal(body.cust_id,tenant);assert.deepEqual(body.conditions,traffic);assert.deepEqual(body.data_source,["aella-adr-*"]);}
 assert.equal(d.requests,w.tests.length);
 // An event on the edge of two parts belongs to one of them.
 w.events=d.segments.map(s=>s.start);
 assert.equal((await w.preview(24)).data.reported_total,w.events.length);
});

test("seven days can be counted, and nothing at all is a count too",async t=>{
 const w=await world(t);w.events=spread(5000,168);
 assert.deepEqual((({reported_total,completeness})=>[reported_total,completeness])((await w.preview(168)).data),[5000,"verified"]);
 w.events=[];
 assert.deepEqual((({reported_total,match_observed,completeness})=>[reported_total,match_observed,completeness])((await w.preview(24)).data),[0,false,"verified"]);
});

test("where the product stops at ten thousand the parts are halved until each can be counted",async t=>{
 const w=await world(t);
 // 30,000 within one hour of the day, 100 over the rest.
 w.events=[...spread(100,24),...Array.from({length:30000},(_,i)=>now-5*HOUR+i*119)].sort((a,b)=>a-b);
 const d=(await w.preview(24)).data;
 assert.deepEqual([d.reported_total,d.whole_window_count,d.completeness,d.total_is_a_minimum],[30100,null,"counted_by_segments",false]);
});

test("what could not be counted is named and never counted as nothing",async t=>{
 const w=await world(t);w.events=spread(240,24);
 const bad=now-6*HOUR+1000;
 w.slow=(from,to)=>from<=bad&&to>=bad;
 const d=(await w.preview(24)).data;
 assert.equal(d.completeness,"partial");
 const prior=w.events;w.events=[];
 const partial=(await w.preview(24,{kind:"ath",id:athId})).data;
 assert.deepEqual([partial.threshold_met,partial.total_is_a_minimum,partial.reported_total],[null,true,0]);
 w.events=prior;
 assert.equal(d.whole_window_count,null);
 assert.ok(d.gaps.length>=1&&d.gaps.every(g=>g.start<=bad&&g.end>=bad&&g.reason==="the_product_answered_http_504"));
 assert.equal(d.reported_total,w.events.filter(at=>!d.gaps.some(g=>at>=g.start&&at<=g.end)).length);
});

test("a number that the two ways of counting do not share is said to differ",async t=>{
 const w=await world(t);w.events=spread(100,24);
 w.change=()=>{w.events=w.events.concat(now-10);};
 const d=(await w.preview(24)).data;
 assert.equal(d.completeness,"differs");
 assert.notEqual(d.whole_window_count,d.reported_total);
});

test("an event of another tenant or another time takes the whole answer back",async t=>{
 const w=await world(t);w.events=spread(100,24);
 w.stray={tenantid:other};
 assert.deepEqual(await w.preview(24),{status:"FORBIDDEN",data:{reason:"the_product_counted_another_tenant"}});
 w.stray={timestamp:now-90*HOUR};
 assert.deepEqual(await w.preview(24),{status:"UPSTREAM_ERROR",data:{reason:"the_product_counted_outside_the_window"}});
});

test("a query that changes while it is counted is not told as one",async t=>{
 const w=await world(t);w.events=spread(10,24);
 w.change=()=>{w.queries=w.queries.map(q=>q.id==="traffic"?{...q,metadata:{...q.metadata,data_source:["aella-ser-*"]}}:q);};
 assert.deepEqual(await w.preview(24),{status:"REVISION_CHANGED"});
});

test("preview and run history are approved for Rick Test alone on PoC APAC, and for every tenant on the AIO build",async t=>{
 const w=await world(t);
 assert.deepEqual(await w.look("preview",{kind:"saved_query",id:"theirs",start:now-HOUR,end:now},other),{status:"OPERATION_UNAVAILABLE_ON_BUILD",data:{reason:"not_approved_for_this_tenant"}});
 assert.deepEqual(w.tests,[]);
 // Reading the rules themselves is a read like any other. Only their history is not told.
 const d=(await w.look("ath",{id:foreignId},other)).data;
 assert.deepEqual([d.definition.name,d.history],["theirs",{state:"not_read",reason:"not_approved_for_this_tenant"}]);
 assert.ok(!w.gets.some(url=>url.startsWith("/api/watch_status")));
 const free=await world(t,{build:"1d34e22e",origin:aio});
 assert.equal((await free.look("preview",{kind:"saved_query",id:"theirs",start:now-HOUR,end:now},other)).data.completeness,"verified");
});

test("saved queries are listed with where they look, whose they are and whether they can be counted",async t=>{
 const w=await world(t),d=(await w.look("queries")).data;
 assert.deepEqual([d.total,d.offset,d.next_offset],[6,0,null]);
 assert.deepEqual(d.items.map(q=>[q.id,q.scope,q.previewable,q.not_previewable_reason??null]),[
  ["alerts","selected",true,null],["bare","selected",false,"query_names_no_data_source"],["old","selected",false,"query_was_saved_in_the_old_form"],
  ["open","selected",false,"query_has_no_conditions"],["shared","shared",true,null],["traffic","selected",true,null]]);
 // Who else uses it is a number: the name of another tenant's playbook is not told, in the list or in the detail.
 for(const row of [d.items.at(-1),(await w.look("query",{id:"traffic"})).data.query,(await w.look("ath",{id:athId})).data.queries[0],
   (await w.look("plan",{query_id:"traffic",alert_type:"custom_ssh"})).data.query])
  assert.deepEqual([row.used_by_ath,row.used_by_ath_not_shown],[["SSH rule"],1],JSON.stringify(row));
 assert.ok(!JSON.stringify(d).includes("theirs"));
 assert.deepEqual((await w.look("query",{id:"traffic"})).data.query.conditions,traffic);
 assert.deepEqual(await w.look("query",{id:"theirs"}),{status:"FORBIDDEN",data:{reason:"query_belongs_to_another_tenant"}});
 assert.deepEqual(await w.look("query",{id:"nothing"}),{status:"NOT_OBSERVED"});
 for(const [id,reason] of [["old","query_was_saved_in_the_old_form"],["open","query_has_no_conditions"],["bare","query_names_no_data_source"]])
  assert.deepEqual(await w.preview(24,{id}),{status:"DEFINITION_UNSUPPORTED",data:{reason}});
 w.queries=Array.from({length:lookupPageSize+5},(_,i)=>({...w.queries[0],id:"q"+i,name:"Q"+String(i).padStart(3,"0")}));
 const one=(await w.look("queries")).data,two=(await w.look("queries",{offset:one.next_offset})).data;
 assert.deepEqual([one.items.length,one.next_offset,two.items.length,two.next_offset],[lookupPageSize,lookupPageSize,5,null]);
 assert.equal(new Set([...one.items,...two.items].map(q=>q.id)).size,lookupPageSize+5);
});

test("an ATH is told with its query, its schedule, what it does and what its last runs found",async t=>{
 const w=await world(t),d=(await w.look("ath",{id:athId})).data,def=d.definition;
 assert.deepEqual([def.name,def.active,def.interval_minutes,def.minimum_hits,def.data_source,def.runs_over,def.time_basis],["SSH rule",true,10,5,["aella-adr-*"],"this_tenant","write_time"]);
 assert.deepEqual(def.actions,[{kind:"create_alert",minimum_hits:5,alert_type:"custom_ssh",severity:50,fidelity:60}]);
 assert.deepEqual([d.queries.length,d.queries[0].state,d.queries[0].name,d.queries[0].conditions],[1,"read","Q traffic",traffic]);
 assert.deepEqual([d.history.state,d.history.runs_recorded],["read",2]);
 assert.deepEqual(d.history.runs.map(r=>[r.started_at,r.matched_events,r.created_alerts]),[[now-HOUR,9,1],[now-2*HOUR,3,0]]);
 const hook=(await w.look("ath",{id:hookId})).data;
 assert.deepEqual(hook.definition.actions,[{kind:"webhook_connector",minimum_hits:null,connector:"receiver",once_for_each_hit:true,sends_whole_event:true}]);
 assert.deepEqual([hook.definition.runs_over,hook.definition.scope,hook.queries[1],hook.history],["all_tenants","shared",{id:"gone",state:"not_read",reason:"query_is_not_there"},{state:"no_runs_recorded"}]);
 assert.deepEqual(await w.look("ath",{id:foreignId}),{status:"FORBIDDEN",data:{reason:"playbook_belongs_to_another_tenant"}});
 assert.deepEqual(await w.look("ath",{id:"f".repeat(24)}),{status:"NOT_OBSERVED"});
 assert.deepEqual(w.tests,[]);
});

test("the revision an ATH is changed by, with its runs, is read on PoC APAC for the approved tenant alone",async t=>{
 const w=await world(t),read=(id,tenantId)=>w.carry("internal.ath.selected_lifecycle",{selected_tenant_id:tenantId,id,desired_active:false});
 // This older read takes a list with a row of somebody else in it for an answer of the wrong scope.
 w.rows=w.rows.slice(0,1);w.queries=w.queries.slice(0,2);
 const r=await read(athId,tenant);
 assert.equal(r.status,"OK",JSON.stringify(r));
 assert.deepEqual([r.data.definition.name,r.data.definition.active,r.data.change_required,r.data.history.runs.length],["SSH rule",true,true,2]);
 assert.deepEqual(await read(foreignId,other),{status:"OPERATION_UNAVAILABLE_ON_BUILD"});
 assert.deepEqual(w.tests,[]);
});

test("what an ATH would have found is counted where it looks and held against its own minimum",async t=>{
 const w=await world(t);w.events=spread(288,24);
 const d=(await w.preview(24,{kind:"ath",id:athId})).data;
 assert.deepEqual([d.query.id,d.minimum_hits,d.interval_minutes,d.threshold_met,d.average_per_interval,d.time_basis],["traffic",5,10,true,2,"event_time"]);
 w.events=spread(4,24);
 assert.equal((await w.preview(24,{kind:"ath",id:athId})).data.threshold_met,false);
});

test("an Alert Type of a plan is there, is the product's own, or is not there",async t=>{
 const w=await world(t),state=async alert_type=>(await w.look("plan",{query_id:"traffic",alert_type})).data.alert_type.state;
 assert.deepEqual([await state("custom_ssh"),await state("brute_force"),await state("custom_theirs"),await state("custom_none")],["available","built_in","not_found","not_found"]);
 const list=(await w.look("alert_types")).data;
 assert.deepEqual([list.items.map(x=>[x.name,x.scope,x.stage]),list.built_in_types],[[["custom_ssh","selected","Exploration"]],1]);
 assert.deepEqual(w.tests,[]);
});

test("a DP account of one tenant reads its own and no other",async t=>{
 const user={user_id:"u1",name:owner,user_role:"tenant",cust_id:tenant};
 const w=await world(t,{user});
 assert.equal((await w.look("queries")).status,"OK");
 assert.deepEqual(await w.look("queries",{},other),{status:"FORBIDDEN",data:{reason:"tenant_is_not_the_one_of_this_dp_account"}});
});

test("a login that ends on the way ends the answer",async t=>{
 const w=await world(t);w.events=spread(10,24);
 w.change=()=>{w.user={...w.user,user_id:"someone-else"};};
 assert.equal((await w.preview(24)).status,"AUTH_REQUIRED");
});

test("inputs are closed",()=>{
 const p={selected_tenant_id:tenant,view:"preview",kind:"saved_query",id:"q",start:now-HOUR,end:now};
 assert.ok(lookupInput(p,now));
 assert.ok(lookupInput({...p,start:now-previewSpan},now));
 for(const bad of [{...p,start:now-previewSpan-1},{...p,end:now+1},{...p,start:now},{...p,kind:"ath"},{...p,extra:1},{...p,selected_tenant_id:"all-tenants"},{...p,view:"delete"},
  {selected_tenant_id:tenant,view:"queries",offset:-1},{selected_tenant_id:tenant,view:"query"},{selected_tenant_id:tenant,view:"plan",query_id:"q",alert_type:"a-b"},null])
  assert.equal(lookupInput(bad,now),null,JSON.stringify(bad));
});

test("an answer whose numbers do not agree with each other is no answer",()=>{
 const p={selected_tenant_id:tenant,view:"preview",kind:"saved_query",id:"q",start:0,end:99};
 const d={...p,window_start:0,window_end:99,reported_total:3,match_observed:true,whole_window_count:3,completeness:"verified",segments:[{start:0,end:49,count:1},{start:50,end:99,count:2}]};
 delete d.start;delete d.end;
 assert.equal(lookupValid(p,d),true);
 for(const wrong of [{reported_total:4},{match_observed:false},{whole_window_count:2},{completeness:"differs"},{segments:[d.segments[0]]},{segments:[d.segments[0],{start:49,end:99,count:2}]},
  {segments:[d.segments[0],{start:51,end:99,count:2}]},{gaps:[{start:50,end:99,reason:"x"}]},{next_start:50},{selected_tenant_id:other}])
  assert.equal(lookupValid(p,{...d,...wrong}),false,JSON.stringify(wrong));
 assert.equal(lookupValid(p,{...d,segments:[d.segments[0]],reported_total:1,next_start:50,whole_window_count:null,completeness:"partial"}),true);
});

test("where the tenant's own playbooks cannot be read, who uses a query is a number and no name",async t=>{
 const w=await world(t);w.noRules=true;
 const {used_by_ath,used_by_ath_not_shown}=(await w.look("query",{id:"traffic"})).data.query;
 assert.deepEqual([used_by_ath,used_by_ath_not_shown],[null,2]);
});
