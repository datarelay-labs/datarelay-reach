// What a tenant's detection rules are and what they would find: its saved queries, Custom Alert Types and ATH playbooks, and
// how many events a saved query matches in a window. It only reads. The one POST in it is the product's own query test,
// which counts and changes nothing. Node checks what the page function answers, and Core checks it once more.

export const lookupOperation="internal.lookup";
export const lookupViews=Object.freeze(["queries","query","alert_types","ath","plan","preview"]);
export const lookupPageSize=100;
export const previewSpan=7*86400000;

const plain=v=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype;
const only=(v,required,optional=[])=>plain(v)&&required.every(k=>Object.hasOwn(v,k))&&Reflect.ownKeys(v).every(k=>required.includes(k)||optional.includes(k));
const identifier=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(v);
const storageId=v=>typeof v==="string"&&/^[a-f0-9]{24}$/u.test(v);
const tenantId=v=>identifier(v)&&!["all","all-tenants","all_tenants","root","root_tenant"].includes(v.toLowerCase());
const count=v=>Number.isSafeInteger(v)&&v>=0;

/** The parameters of one lookup, or null. `now` is only there for the end of a window. */
export function lookupInput(p,now=Date.now()){
 if(!plain(p)||!tenantId(p.selected_tenant_id)||!lookupViews.includes(p.view))return null;
 const base=["selected_tenant_id","view"],offset=p.offset===undefined||count(p.offset)&&p.offset<=100000;
 const valid={
  queries:()=>only(p,base,["offset"])&&offset,
  alert_types:()=>only(p,base,["offset"])&&offset,
  query:()=>only(p,[...base,"id"])&&identifier(p.id),
  ath:()=>only(p,[...base,"id"])&&storageId(p.id),
  plan:()=>only(p,[...base,"query_id","alert_type"])&&identifier(p.query_id)&&typeof p.alert_type==="string"&&/^[A-Za-z0-9_]{1,128}$/u.test(p.alert_type),
  preview:()=>only(p,[...base,"kind","id","start","end"])&&(p.kind==="saved_query"?identifier(p.id):p.kind==="ath"&&storageId(p.id))&&
   count(p.start)&&count(p.end)&&p.end>p.start&&p.end-p.start<=previewSpan&&p.end<=now
 }[p.view]();
 return valid?Object.freeze(structuredClone(p)):null;
}

/** Whether the answer of the page is one to this lookup, and whether its numbers agree with each other. */
export function lookupValid(p,d){
 if(!plain(d)||d.selected_tenant_id!==p.selected_tenant_id||d.view!==p.view||Buffer.byteLength(JSON.stringify(d))>1048576)return false;
 if(p.view==="queries"||p.view==="alert_types"){
  const at=p.offset??0,next=at+(d.items?.length??0);
  return Array.isArray(d.items)&&d.items.length<=lookupPageSize&&count(d.total)&&d.offset===at&&
   d.next_offset===(next<d.total?next:null)&&d.items.every(row=>["selected","shared"].includes(row.scope));
 }
 if(p.view==="query")return d.query?.id===p.id;
 if(p.view==="ath")return d.definition?.id===p.id&&Array.isArray(d.queries)&&plain(d.history);
 if(p.view==="plan")return d.query?.id===p.query_id&&d.alert_type?.name===p.alert_type;
 return previewValid(p,d);
}
function previewValid(p,d){
 const parts=d.segments;
 if(d.id!==p.id||d.kind!==p.kind||d.window_start!==p.start||d.window_end!==p.end||!count(d.reported_total)||d.match_observed!==(d.reported_total>0)||
    !Array.isArray(parts)||parts.length>400||!parts.every(s=>count(s.start)&&count(s.end)&&s.end>=s.start&&count(s.count)))return false;
 let at=p.start,sum=0;
 const gaps=[...(d.gaps??[])];
 // Segments and gaps lie side by side: nothing is counted twice, and what was not counted is named.
 for(const part of [...parts,...gaps].sort((a,b)=>a.start-b.start)){
  if(part.start!==at)return false;
  at=part.end+1;sum+=part.count??0;
 }
 const reached=d.next_start===undefined?p.end+1:d.next_start;
 if(at!==reached||sum!==d.reported_total)return false;
 const whole=d.whole_window_count,partial=d.next_start!==undefined||gaps.length>0;
 return d.completeness===(partial?"partial":whole===null?"counted_by_segments":whole===sum?"verified":"differs")&&
  (d.kind!=="ath"||(d.minimum_hits===null?d.threshold_met===null:d.threshold_met===(sum>=d.minimum_hits?true:partial||parts.some(s=>s.at_least)||d.completeness==="differs"?null:false)));
}

/* ---- Runs inside the signed-in page. Self-contained: Playwright serializes it without this module's scope. */
export async function lookupPage({origin,expected,binding,approvedBuilds,lookup,budget}){
 const began=performance.now(),left=()=>budget-(performance.now()-began);
 const deny=reason=>{throw new Error(reason);};
 const answer=(status,data)=>data===undefined?{status}:{status,data};
 const because=(status,reason,more={})=>({status,data:{reason,...more}});
 if(location.origin!==origin)return answer("AUTH_REQUIRED");
 const tenant=lookup.selected_tenant_id,view=lookup.view,TEST="/api/queries/_test";
 const request=async(path,{body=null,timeout=8000,max=262144}={})=>{
  if(body!==null&&(view!=="preview"||path!==TEST))throw new Error("Native write unavailable");
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),Math.max(1,Math.min(timeout,left())));
  try{
   const r=await fetch(path,{method:body===null?"GET":"POST",credentials:"same-origin",redirect:"error",cache:"no-store",signal:controller.signal,
    ...(body===null?{}:{headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})});
   if(![200,201].includes(r.status)){try{await r.body?.cancel();}catch{}return {status:r.status};}
   if(!r.headers.get("content-type")?.toLowerCase().includes("application/json"))return {status:r.status,body:null};
   const reader=r.body.getReader(),decoder=new TextDecoder("utf-8",{fatal:true});let length=0,received="";
   for(;;){const {done,value}=await reader.read();if(done)break;length+=value.length;
    if(length>max){await reader.cancel();return {status:r.status,large:true};}received+=decoder.decode(value,{stream:true});}
   return {status:r.status,body:JSON.parse(received+decoder.decode())};
  }catch(error){
   if(error?.name==="AbortError")return {status:0};
   throw error;
  }finally{clearTimeout(timer);}
 };
 const sha=async value=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value)))).map(b=>b.toString(16).padStart(2,"0")).join("");
 const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
 const digest=v=>sha(JSON.stringify(canonical(v)));
 const object=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
 const bytes=v=>new TextEncoder().encode(typeof v==="string"?v:JSON.stringify(v)).length;
 const whole=v=>Number.isSafeInteger(v)&&v>=0?v:null;
 // A text of the product for a person to read: one line, and not longer than one may be.
 const words=(v,max=256)=>typeof v==="string"&&v.trim()?v.replace(/[\x00-\x1f\x7f-\x9f]+/gu," ").trim().slice(0,max):null;
 const failed=r=>r.large?because("LIMIT_EXCEEDED","the_product_answered_with_more_than_is_read"):r.status===0?because("DEADLINE_REACHED","the_product_did_not_answer_in_time"):
  r.status===401?answer("AUTH_REQUIRED"):r.status===403?because("FORBIDDEN","the_product_refused_this_to_the_signed_in_account"):
  r.status===404?answer("NOT_OBSERVED"):because("UPSTREAM_ERROR",r.status===200?"the_product_answered_in_another_form":"the_product_answered_http_"+r.status);

 const build=await request("/auth/build_hash");
 if(build.status!==200||typeof build.body?.data!=="string"||!build.body.data)deny("Build unavailable");
 const revision=await sha(build.body.data);
 const approval=(Array.isArray(approvedBuilds)?approvedBuilds:[]).find(entry=>entry?.build_sha256===revision&&
  Array.isArray(entry.origins)&&(entry.origins.length===0||entry.origins.includes(origin)));
 if(!approval||approval.effects!=="all"&&!(Array.isArray(approval.effects)&&approval.effects.includes("read")))deny("Unsupported product build");
 // A read that was approved for named tenants holds for those alone.
 const approved=word=>{
  if(approval.effects==="all")return null;
  const entry=approval[word];
  if(!entry)return "not_approved_on_this_product_build";
  return entry.tenants===null||Array.isArray(entry.tenants)&&entry.tenants.includes(tenant)?null:"not_approved_for_this_tenant";
 };

 let organization=null,person=null;
 const signedIn=async()=>{
  const [signed,r]=await Promise.all([request("/auth/is_authenticated"),request("/auth/getcurrentuser")]),d=r.body?.data;
  if(signed.status!==200||signed.body?.isAuthenticated!==true||r.status!==200||!d||d.name!==expected)return false;
  if(await sha(JSON.stringify([d.user_id,d.name,d.user_role,d.org_id??null,d.cust_id??null]))!==binding)return false;
  person=d;return true;
 };
 if(!await signedIn())return answer("AUTH_REQUIRED");
 if(person.user_role==="tenant"){
  if(person.cust_id!==tenant)return because("FORBIDDEN","tenant_is_not_the_one_of_this_dp_account");
  organization=typeof person.org_id==="string"&&person.org_id.trim()?person.org_id:null;
 }else{
  if(person.user_role!=="root"||typeof person.org_id!=="string"||!person.org_id.trim())return because("FORBIDDEN","dp_account_cannot_choose_a_tenant");
  organization=person.org_id;
  const [roster,owner]=await Promise.all([request("/api/tenants?fields=cust_name,cust_id"),request("/api/tenants/"+encodeURIComponent(tenant))]);
  if(roster.status!==200||!Array.isArray(roster.body?.data))return failed(roster);
  if(!roster.body.data.some(row=>row?.cust_id===tenant))return answer("NOT_OBSERVED",{reason:"tenant_not_listed_for_this_dp_account"});
  if(owner.status!==200||owner.body?.data?.cust_id!==tenant)return failed(owner);
  if(owner.body.data.org_id!==organization)return because("FORBIDDEN","tenant_belongs_to_another_organization");
 }
 // One's own or shared with everybody. A row without its organization is only taken for the tenant's own.
 const scopeOf=row=>row?.cust_id===tenant&&(row.org_id===undefined||organization===null||row.org_id===organization)?"selected":
  row?.cust_id==="all-tenants"&&(organization===null||row.org_id===organization)?"shared":null;
 const done=async data=>await signedIn()?answer("OK",{selected_tenant_id:tenant,view,...data}):answer("AUTH_REQUIRED");

 // ---- Saved queries
 const strings=v=>Array.isArray(v)&&v.every(x=>typeof x==="string");
 const sourcesOf=q=>strings(q.metadata?.data_source)?q.metadata.data_source.filter(s=>/^[a-z0-9_*.,-]{1,256}$/iu.test(s)).slice(0,16):[];
 const conditionsFault=group=>{
  let leaves=0;
  const visit=(node,depth)=>{
   if(!object(node)||depth>8)return false;
   if(Object.hasOwn(node,"conditions"))return ["and","or"].includes(node.modifier)&&Array.isArray(node.conditions)&&node.conditions.length>0&&
    node.conditions.length<=256&&node.conditions.every(n=>visit(n,depth+1));
   return ++leaves<=1024&&typeof node.type==="string"&&node.type.length>0&&(typeof node.field==="string"&&node.field.length>0||node.type==="query_string");
  };
  if(!object(group)||!Array.isArray(group.conditions)||!group.conditions.length||JSON.stringify(group).includes('"conditions":[]'))return "query_has_no_conditions";
  return visit(group,0)&&Object.hasOwn(group,"conditions")&&bytes(group)<=65536?null:"conditions_in_an_unknown_form";
 };
 // Why a query cannot be counted from here, or null.
 const queryFault=q=>q.metadata?.legacy===true?"query_was_saved_in_the_old_form":q.metadata?.expressions!=null||q.expressions!=null?"query_uses_expressions":
  object(q.aggregations)&&Object.keys(q.aggregations).length||Array.isArray(q.aggregations)&&q.aggregations.length?"query_uses_aggregations":conditionsFault(q.conditions);
 // The product names every playbook that uses a query, of whatever tenant. Only those this tenant sees itself are named here, the
 // others are a number. `visible` is null where the tenant's own list could not be read.
 let visible=new Set();
 const usersOf=q=>(Array.isArray(q.in_use_ath)?q.in_use_ath:[]).map(u=>words(u?.name)??"");
 const seen=rows=>{visible=new Set(rows.filter(w=>object(w)&&scopeOf(w)).map(w=>words(w.name)).filter(Boolean));};
 const watch=async queries=>{
  if(!queries.some(q=>usersOf(q).length))return;
  const r=await request("/api/alert_watchers?cust_id="+encodeURIComponent(tenant),{max:16777216,timeout:20000}),rows=r.body?.data;
  if(r.status===200&&Array.isArray(rows))seen(rows);else visible=null;
 };
 const describe=q=>{
  const fault=queryFault(q)??(sourcesOf(q).length?null:"query_names_no_data_source"),users=usersOf(q),mine=users.filter(name=>visible?.has(name));
  return {id:q.id,name:words(q.name)??q.id,scope:scopeOf(q),data_source:sourcesOf(q),description:words(q.data?.description,512),
   previewable:fault===null,...(fault===null?{}:{not_previewable_reason:fault}),used_by_ath:visible===null&&users.length?null:mine.slice(0,16),
   ...(users.length>mine.length?{used_by_ath_not_shown:users.length-mine.length}:{})};
 };
 const queryOf=async id=>{
  const r=await request("/api/queries/"+encodeURIComponent(id)),q=r.body?.data;
  if(r.status!==200||!object(q)||q.id!==id||q.type!=="query")return {refusal:failed(r)};
  return scopeOf(q)?{q}:{refusal:because("FORBIDDEN","query_belongs_to_another_tenant")};
 };
 // What a query selects. Who uses it is written into it by the product and moves without it.
 const definitionOf=({in_use_ath,in_use_chart,in_use_correlation,in_use_report,...rest})=>rest;
 const detailed=async q=>({...describe(q),conditions:bytes(q.conditions??null)<=32768?q.conditions??null:null,
  conditions_too_long:bytes(q.conditions??null)>32768,definition_revision:await digest(definitionOf(q))});
 const page=(rows,at)=>({items:rows.slice(at,at+100),total:rows.length,offset:at,next_offset:at+100<rows.length?at+100:null});

 // ---- ATH playbooks
 const playbook=async id=>{
  const r=await request("/api/alert_watchers?cust_id="+encodeURIComponent(tenant),{max:16777216,timeout:20000}),rows=r.body?.data;
  if(r.status!==200||!Array.isArray(rows))return {refusal:failed(r)};
  seen(rows);
  const row=rows.find(w=>w?._id===id);
  if(!row||typeof row.id!=="string"||!row.id||row.id.length>128)return {refusal:answer("NOT_OBSERVED")};
  if(!scopeOf(row))return {refusal:because("FORBIDDEN","playbook_belongs_to_another_tenant")};
  let conf;
  try{conf=JSON.parse(row.conf);}catch{}
  if(!object(conf))return {refusal:because("DEFINITION_UNSUPPORTED","playbook_definition_in_an_unknown_form")};
  const nested=v=>{if(typeof v!=="string")return v;try{return JSON.parse(v);}catch{return null;}};
  const interval=/^([1-9]\d{0,8})([mhd])$/.exec(conf.trigger?.schedule?.interval??""),search=object(conf.input?.search)?conf.input.search:null;
  const minutes=interval?Number(interval[1])*{m:1,h:60,d:1440}[interval[2]]:null;
  const HITS="ctx.payload.hits.total.value",gte=c=>object(c?.compare?.[HITS])&&Object.keys(c.compare).length===1&&Object.keys(c.compare[HITS]).length===1?whole(c.compare[HITS].gte):null;
  const actions=object(conf.actions)?Object.values(conf.actions).filter(object):[];
  const thresholds=[gte(conf.condition),...actions.map(a=>gte(a.condition))].filter(n=>n!==null);
  const named=nested(conf.metadata?.conditions);
  const kinds={event:"create_alert",email:"email",webhook:"webhook",universal_webhook:"webhook_connector",slack:"slack",case:"case",disable_user:"disable_user",firewall:"firewall",script:"script"};
  const target=v=>v===null||v===undefined?[]:strings(v)?v:[];
  return {row,conf,search,minutes,minimum:thresholds.length&&thresholds.every(n=>n===thresholds[0])?thresholds[0]:null,definition:{
   id:row._id,logical_id:row.id,name:words(row.name)??row.id,active:row.active===true,scope:scopeOf(row),
   runs_over:target(row.tenants).includes("all-tenants")?"all_tenants":target(row.tenants).length===1&&row.tenants[0]===tenant?"this_tenant":"several_tenants",
   per_tenant:row.per_tenant===true,query_ids:target(row.query_ids).slice(0,16),data_source:strings(search?.indices)?search.indices.slice(0,16):[],
   interval_minutes:minutes,schedule:minutes===null?words(JSON.stringify(conf.trigger?.schedule??null),256):null,timezone:words(conf.trigger?.timezone,64),
   minimum_hits:thresholds.length&&thresholds.every(n=>n===thresholds[0])?thresholds[0]:null,
   conditions:(object(named)?Object.values(named):[]).filter(object).slice(0,16).map(c=>({name:words(c.name),value_path:words(c.condition_value_path),comparator:words(c.input_comparator,32),
    value:["number","string","boolean"].includes(typeof c.input_value)?c.input_value:null})),
   time_basis:object(search?.time_range?.range)?Object.keys(search.time_range.range)[0]??null:null,
   actions:actions.slice(0,32).map(a=>{
    const key=Object.keys(kinds).find(k=>Object.hasOwn(a,k)),v=key?a[key]:null;
    return {kind:key?kinds[key]:"unknown",minimum_hits:gte(a.condition),
     ...(key==="event"?{alert_type:words(v?.name),severity:whole(v?.event_severity),fidelity:whole(v?.event_fidelity)}:{}),
     ...(key==="universal_webhook"?{connector:words(v?.component_name),once_for_each_hit:v?.run_for_each===true,
      sends_whole_event:typeof v?.json_body==="string"&&v.json_body.includes("interflow_raw")}:{}),
     ...(key==="webhook"?{sends_whole_event:typeof v?.body==="string"&&/interflow_raw|toJson/u.test(v.body)}:{})};
   }),definition_revision:await digest({conf,active:row.active,name:row.name,tenants:row.tenants??null,query_ids:row.query_ids??null})}};
 };
 const runs=async w=>{
  const refused=approved("scoped_ath_history");
  if(refused)return {state:"not_read",reason:refused};
  const r=await request("/api/watch_status?cust_id="+encodeURIComponent(tenant),{max:16777216,timeout:20000}),d=r.body?.data;
  if(r.status!==200||!Array.isArray(d?.run_history))return {state:"not_read",reason:failed(r).data?.reason??"the_product_has_no_history"};
  const mine=d.run_history.filter(h=>h?.track_rule_id===w.row.id);
  if(!mine.length)return {state:"no_runs_recorded"};
  if(mine.length>1||mine[0].cust_id!==w.row.cust_id||mine[0].org_id!==undefined&&organization!==null&&mine[0].org_id!==organization)
   return {state:"not_read",reason:"history_does_not_match_this_playbook"};
  const h=mine[0],kept=[...(Array.isArray(h.history)?h.history:[]).map(run=>[run,"scheduled"]),...(object(h.last_manual)?[[h.last_manual,"manual"]]:[])]
   .filter(([run])=>object(run)&&run.track_rule_id===w.row.id&&whole(run.start_ts)!==null).sort(([a],[b])=>b.start_ts-a.start_ts);
  const stage=(run,name)=>words(run.stages?.[name]?.summary?.status,32);
  return {state:"read",runs_recorded:kept.length,runs:kept.slice(0,20).map(([run,kind])=>({kind,scheduled_at:whole(run.schedule_ts),started_at:run.start_ts,ended_at:whole(run.end_ts),
   duration_ms:whole(run.duration_ms)??whole(run.metrics?.duration_ms),result:words(run.stages?.post?.overall_state,32),
   ...(run.stages?.post?.skip_reason?{skip_reason:words(run.stages.post.skip_reason,64)}:{}),
   stages:Object.fromEntries(["schedule","check","input","condition","action"].map(name=>[name,stage(run,name)]).filter(([,v])=>v!==null)),
   matched_events:whole(run.metrics?.hits)??whole(run.stages?.input?.summary?.total_hits),created_alerts:whole(run.metrics?.emitted_events),
   actions_done:whole(run.stages?.action?.summary?.successful_actions),actions_failed:whole(run.stages?.action?.summary?.failed_actions)}))};
 };

 // ---- Custom Alert Types
 const alertTypes=async()=>{
  const r=await request("/api/custom_security_events?cust_id="+encodeURIComponent(tenant),{max:33554432,timeout:25000}),rows=r.body?.data;
  if(r.status!==200||!Array.isArray(rows))return {refusal:failed(r)};
  return {rows:rows.filter(t=>object(t)&&typeof t.name==="string"&&t.name)};
 };
 const typeScope=t=>scopeOf(t)??(strings(t.tenants)&&(organization===null||t.org_id===undefined||t.org_id===organization)?t.tenants.includes(tenant)?"selected":t.tenants.includes("all-tenants")?"shared":null:null);
 const typeOf=t=>({name:words(t.name,128),display_name:words(t.display_name??t.xdr_event?.display_name,128)??words(t.name,128),scope:typeScope(t),
  stage:words(t.xdr_event?.xdr_killchain_stage,128),tactic:words(t.xdr_event?.tactic?.name,128),technique:words(t.xdr_event?.technique?.name,128),
  description:words(t.xdr_event?.description,512)});

 if(view==="queries"){
  const r=await request("/api/queries?cust_id="+encodeURIComponent(tenant),{max:8388608,timeout:20000}),rows=r.body?.data;
  if(r.status!==200||!Array.isArray(rows))return failed(r);
  const mine=rows.filter(q=>object(q)&&q.type==="query"&&typeof q.id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(q.id)&&scopeOf(q));
  await watch(mine);
  return done(page(mine.map(describe).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:a.id<b.id?-1:1),lookup.offset??0));
 }
 if(view==="query"){
  const {q,refusal}=await queryOf(lookup.id);
  if(refusal)return refusal;
  await watch([q]);
  return done({query:await detailed(q)});
 }
 if(view==="alert_types"){
  const {rows,refusal}=await alertTypes();
  if(refusal)return refusal;
  const mine=rows.filter(t=>t.built_in!==true&&typeScope(t)).map(typeOf).sort((a,b)=>a.name<b.name?-1:1);
  return done({...page(mine,lookup.offset??0),built_in_types:rows.filter(t=>t.built_in===true).length});
 }
 if(view==="plan"){
  const [found,types]=await Promise.all([queryOf(lookup.query_id),alertTypes()]);
  if(found.refusal)return found.refusal;
  if(types.refusal)return types.refusal;
  await watch([found.q]);
  const same=types.rows.filter(t=>t.name===lookup.alert_type),type=same.find(t=>t.built_in!==true&&typeScope(t));
  return done({query:describe(found.q),alert_type:{name:lookup.alert_type,state:type?"available":same.some(t=>t.built_in===true)?"built_in":"not_found",
   ...(type?{display_name:typeOf(type).display_name,scope:typeScope(type)}:{})}});
 }
 if(view==="ath"){
  const w=await playbook(lookup.id);
  if(w.refusal)return w.refusal;
  const queries=[];
  for(const id of w.definition.query_ids){
   const {q,refusal}=await queryOf(id);
   if(refusal&&["AUTH_REQUIRED","DEADLINE_REACHED"].includes(refusal.status))return refusal;
   queries.push(refusal?{id,state:"not_read",reason:refusal.data?.reason??"query_is_not_there"}:{state:"read",...await detailed(q)});
  }
  return done({definition:w.definition,queries,history:await runs(w)});
 }

 // ---- How many events a query matches
 const refused=approved("scoped_query_preview");
 if(refused)return because("OPERATION_UNAVAILABLE_ON_BUILD",refused);
 let w=null,id=lookup.id;
 if(lookup.kind==="ath"){
  w=await playbook(id);
  if(w.refusal)return w.refusal;
  id=w.search?.reference;
  if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))return because("DEFINITION_UNSUPPORTED","playbook_does_not_name_one_saved_query");
  if(object(w.search.aggs)&&Object.keys(w.search.aggs).length)return because("DEFINITION_UNSUPPORTED","playbook_uses_calculations");
 }
 const first=await queryOf(id);
 if(first.refusal)return first.refusal;
 const fault=queryFault(first.q),data_source=w?w.definition.data_source:sourcesOf(first.q);
 if(fault)return because("DEFINITION_UNSUPPORTED",fault);
 if(!data_source.length)return because("DEFINITION_UNSUPPORTED","query_names_no_data_source");
 // The product stops counting at ten thousand unless it is told otherwise, and says that number then.
 const CEILING=10000,HOUR=3600000,{start,end}=lookup;
 let requests=0;
 const counted=async(from,to)=>{
  requests++;
  const r=await request(TEST,{timeout:25000,max:1048576,body:{limit:1,skip:0,sort:"timestamp",order:"desc",type:"query",cust_id:tenant,data_source,
   time_range:{type:"absolute",from:from/1000,to:to/1000},conditions:first.q.conditions}});
  const d=r.body?.data;
  if([0,408,500,502,503,504].includes(r.status))return {slow:true,why:r.status===0?"the_product_did_not_answer_in_time":"the_product_answered_http_"+r.status};
  if([400,422].includes(r.status))return {refusal:because("DEFINITION_UNSUPPORTED","the_product_refused_the_query")};
  if(r.status!==200)return {refusal:failed(r)};
  const total=whole(object(d?.total)?d.total.value:d?.total);
  if(total===null||!Array.isArray(d.results)||d.results.length>1||total>0&&!d.results.length)return {refusal:because("UPSTREAM_ERROR","the_product_answered_in_another_form")};
  const sample=d.results[0]?._source;
  // One event of another tenant, or of another time, and none of the numbers is worth telling.
  if(sample&&sample.tenantid!==tenant)return {refusal:because("FORBIDDEN","the_product_counted_another_tenant")};
  if(sample&&(!Number.isSafeInteger(sample.timestamp)||sample.timestamp<from||sample.timestamp>to))
   return {refusal:because("UPSTREAM_ERROR","the_product_counted_outside_the_window")};
  return {total,capped:total===CEILING||object(d.total)&&d.total.relation==="gte"};
 };
 let entire=await counted(start,end);
 if(entire.refusal)return entire.refusal;
 const parts=[],gaps=[],waiting=[],step=Math.max(HOUR,Math.ceil((end-start+1)/24));
 for(let at=start;at<=end;at+=step)waiting.push([at,Math.min(at+step-1,end)]);
 let stopped=null,refusal=null;
 if(waiting.length===1&&!entire.slow&&!entire.capped)parts.push({start,end,count:entire.total}),waiting.length=0;
 // Three at a time, as the pages of the product ask. A part that is too much to count is halved until it is not.
 const worker=async()=>{
  while(waiting.length&&!refusal){
   if(left()<6000||requests>=240){stopped??=true;return;}
   const [from,to]=waiting.shift(),c=await counted(from,to);
   if(c.refusal){refusal=c.refusal;return;}
   if(c.slow||c.capped){
    if(to-from>=120000&&left()>=6000){const middle=from+Math.floor((to-from)/2);waiting.unshift([from,middle],[middle+1,to]);continue;}
    if(c.slow){if(left()<6000){waiting.unshift([from,to]);stopped=true;return;}gaps.push({start:from,end:to,reason:c.why});continue;}
    parts.push({start:from,end:to,count:c.total,at_least:true});continue;
   }
   parts.push({start:from,end:to,count:c.total});
  }
 };
 await Promise.all([worker(),worker(),worker()]);
 if(refusal)return refusal;
 // What is told lies side by side from the start on. Parts beyond the first one that is missing are asked for again.
 const byStart=(a,b)=>a.start-b.start,next_start=waiting.length?Math.min(...waiting.map(([from])=>from)):undefined;
 const segments=parts.filter(s=>next_start===undefined||s.start<next_start).sort(byStart),missing=gaps.filter(g=>next_start===undefined||g.start<next_start).sort(byStart);
 if(!segments.length&&!missing.length)return because("DEADLINE_REACHED","nothing_was_counted_in_the_time_of_one_call");
 const sum=segments.reduce((n,s)=>n+s.count,0),floor=segments.some(s=>s.at_least);
 let independent=entire.slow||entire.capped?null:entire.total;
 // Events come in while they are counted. A count of the whole window that differs is asked for once more.
 if(next_start===undefined&&!missing.length&&independent!==null&&independent!==sum&&left()>8000){
  const again=await counted(start,end);
  if(again.refusal)return again.refusal;
  if(!again.slow&&!again.capped)independent=again.total;
 }
 const last=await queryOf(id);
 if(last.refusal)return last.refusal;
 if(await digest(definitionOf(last.q))!==await digest(definitionOf(first.q)))return answer("REVISION_CHANGED");
 const partial=next_start!==undefined||missing.length>0,met=w?.minimum==null?null:sum>=w.minimum?true:partial||floor||independent!==null&&independent!==sum?null:false;
 const spent=segments.reduce((n,s)=>n+s.end-s.start+1,0);
 return done({kind:lookup.kind,id:lookup.id,name:w?w.definition.name:words(first.q.name)??id,query:{id,name:words(first.q.name)??id,scope:scopeOf(first.q)},data_source,
  window_start:start,window_end:end,reported_total:sum,match_observed:sum>0,total_is_a_minimum:floor||partial,time_basis:"event_time",
  completeness:partial?"partial":independent===null?"counted_by_segments":independent===sum?"verified":"differs",whole_window_count:partial?null:independent,
  segments,...(missing.length?{gaps:missing}:{}),...(next_start===undefined?{}:{next_start}),requests,
  ...(w?{minimum_hits:w.minimum,interval_minutes:w.minutes,threshold_met:met,threshold_basis:"whole_window",
   average_per_interval:w.minutes&&spent?Math.round(sum/(spent/60000/w.minutes)*100)/100:null}:{})});
}
