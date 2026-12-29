// Changes to one existing or new object of the selected tenant. The page function only reads a bounded snapshot and
// sends one already planned request. Node derives that request here and Core derives it again before anything is sent.
import {createHash} from "node:crypto";
import {isDeepStrictEqual} from "node:util";

export const changePlan="internal.object.change.plan",changeReconcile="internal.object.change.reconcile",changeOperation="object.definition.change";
export const changeActions=Object.freeze({ath:Object.freeze(["edit","enable","disable","clone","delete","run"]),
 query:Object.freeze(["create","edit","clone","delete"]),case:Object.freeze(["tags"]),alert:Object.freeze(["status","tag"]),alert_type:Object.freeze(["create","delete"])});
export const alertStatuses=Object.freeze(["New","In Progress","Ignored","Closed"]);
const creating=p=>p.action==="clone"||p.action==="create";

const plain=v=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype;
const only=(v,required,optional=[])=>plain(v)&&required.every(k=>Object.hasOwn(v,k))&&Reflect.ownKeys(v).every(k=>required.includes(k)||optional.includes(k));
const hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/u.test(v);
const identifier=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(v);
const storageId=v=>typeof v==="string"&&/^[a-f0-9]{24}$/u.test(v);
const tenantId=v=>identifier(v)&&!["all","all-tenants","all_tenants","root","root_tenant"].includes(v.toLowerCase());
const name=v=>typeof v==="string"&&/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,127}$/u.test(v)&&v===v.trim();
const text=(v,max)=>typeof v==="string"&&Buffer.byteLength(v)<=max&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
const count=(v,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&v>=1&&v<=max;
// The dated index names its tenant, and a composite ID repeats its index.
const alertReference=(id,index,tenant)=>{
 if(typeof id!=="string"||typeof index!=="string"||index.length>132||!/^aella-ser-\d{4}\.\d{2}\.\d{2}-/u.test(index)||index.slice(21)!==tenant)return false;
 const prefix=/^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}[0-9]{13}-/u.exec(id);
 return prefix?id===prefix[0]+Buffer.from(index).toString("base64"):identifier(id);
};
const canonical=v=>Array.isArray(v)?v.map(canonical):plain(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
export const changeDigest=v=>createHash("sha256").update(JSON.stringify(canonical(v))).digest("hex");

// Operators the product's own query builder offers for a value list, and those that ask whether a field is there at all: the
// product keeps the latter as {field,type,op} alone (read back on PoC APAC, 2026-12-28). Range and watchlist tests are left
// out: how they store their value has not been witnessed.
const operators=Object.freeze({string:["==","!=","contains","does not contain","matches","does not match","starts with","ends with"],
 number:["==","!=",">",">=","<","<="],ip:["matches","does not match"],boolean:["==","!="]});
const presence=new Set(["exists","does not exist"]),present=new Set(["string","number","ip"]);
export function changeConditions(root){
 let leaves=0;
 const value=(type,v)=>type==="number"?Number.isSafeInteger(v):type==="boolean"?typeof v==="boolean":text(v,256)&&v.trim().length>0;
 const visit=(node,depth)=>{
  if(only(node,["modifier","conditions"]))return depth<3&&["and","or"].includes(node.modifier)&&Array.isArray(node.conditions)&&
   node.conditions.length>0&&node.conditions.length<=16&&node.conditions.every(n=>visit(n,depth+1));
  const field=()=>typeof node.field==="string"&&/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u.test(node.field);
  if(plain(node)&&presence.has(node.op))return depth>0&&++leaves<=16&&only(node,["field","type","op"])&&field()&&present.has(node.type);
  return depth>0&&++leaves<=16&&only(node,["field","type","op","value","caseSensitive"])&&field()&&Object.hasOwn(operators,node.type)&&operators[node.type].includes(node.op)&&
   typeof node.caseSensitive==="boolean"&&Array.isArray(node.value)&&node.value.length>0&&node.value.length<=16&&node.value.every(v=>value(node.type,v))&&
   new Set(node.value).size===node.value.length;
 };
 return visit(root,0);
}
// The indexes a query looks in, by the names the product has for them: Alerts, traffic, IDS and so on.
const sources=v=>v===undefined||Array.isArray(v)&&v.length>0&&v.length<=8&&v.every(s=>typeof s==="string"&&/^aella-[a-z0-9_]{2,32}-\*$/u.test(s))&&new Set(v).size===v.length;
const tagList=v=>Array.isArray(v)&&v.length>0&&v.length<=16&&v.every(t=>text(t,64)&&t.length>0&&t===t.trim())&&new Set(v).size===v.length;
export function changeInput(p){
 if(!plain(p)||!tenantId(p.selected_tenant_id)||!Object.hasOwn(changeActions,p.object)||!changeActions[p.object].includes(p.action))return null;
 const base=["selected_tenant_id","object","action"];
 let valid=false;
 if(p.object==="case")valid=only(p,[...base,"id"],["add","remove"])&&storageId(p.id)&&(p.add!==undefined||p.remove!==undefined)&&
  [p.add,p.remove].every(v=>v===undefined||tagList(v))&&!(p.add??[]).some(t=>(p.remove??[]).includes(t));
 else if(p.object==="alert")valid=alertReference(p.id,p.index,p.selected_tenant_id)&&(p.action==="status"?
  only(p,[...base,"id","index","status"])&&alertStatuses.includes(p.status):
  only(p,[...base,"id","index"],["add","remove"])&&(p.add===undefined)!==(p.remove===undefined)&&tagList([p.add??p.remove]));
 else if(p.object==="alert_type")valid=p.action==="delete"?only(p,[...base,"id"])&&typeof p.id==="string"&&/^custom_[A-Za-z0-9_-]{1,121}$/u.test(p.id):
  only(p,[...base,"name","stage","tactic","technique"],["description"])&&typeof p.name==="string"&&/^[A-Za-z0-9][A-Za-z0-9 ]{0,74}$/u.test(p.name)&&p.name===p.name.trim()&&
  [p.stage,p.tactic,p.technique].every(v=>text(v,128)&&v&&v===v.trim())&&(p.description===undefined||text(p.description,250));
 else if(p.action==="create")valid=only(p,[...base,"name","conditions"],["description","data_source"])&&name(p.name)&&changeConditions(p.conditions)&&sources(p.data_source)&&
  (p.description===undefined||text(p.description,512));
 else{
  const id=p.object==="ath"?storageId(p.id):identifier(p.id);
  if(p.action==="clone")valid=id&&only(p,[...base,"id","name"])&&name(p.name);
  else if(p.action==="edit"){
   const s=p.set;
   valid=id&&only(p,[...base,"id","set"])&&plain(s)&&Reflect.ownKeys(s).length>0&&(s.name===undefined||name(s.name))&&(p.object==="ath"?
    // The product refuses a new name for an existing ATH. Its own editor has no field for it.
    only(s,[],["interval_minutes","minimum_hits","query_id","alert"])&&(s.interval_minutes===undefined||count(s.interval_minutes,10080))&&
    (s.minimum_hits===undefined||count(s.minimum_hits))&&(s.query_id===undefined||identifier(s.query_id))&&
    (s.alert===undefined||only(s.alert,["type","fidelity","severity"])&&typeof s.alert.type==="string"&&/^[A-Za-z0-9_]{1,128}$/u.test(s.alert.type)&&
     count(s.alert.fidelity,100)&&count(s.alert.severity,100)):
    only(s,[],["name","description","conditions","data_source"])&&sources(s.data_source)&&(s.description===undefined||text(s.description,512))&&(s.conditions===undefined||changeConditions(s.conditions)))&&
    Object.values(s).every(v=>v!==undefined);
  }else valid=id&&only(p,[...base,"id"]);
 }
 return valid&&Buffer.byteLength(JSON.stringify(p))<=16384?Object.freeze(structuredClone(p)):null;
}

// ---- Derivation. Every refusal is a status, so an unsupported definition never turns into a guessed request.
class Refused extends Error{constructor(status,reason){super(status);this.status=status;this.reason=reason;}}
const refuse=(status,reason)=>{throw new Refused(status,reason);};
const single=v=>plain(v)&&Object.keys(v).length===1?Object.keys(v)[0]:refuse("DEFINITION_UNSUPPORTED");
const scheduled="{{ctx.trigger.scheduled_time}}",hitsPath="ctx.payload.hits.total.value";
// Only Create Alert actions. An ATH that mails, blocks or calls out is never enabled, copied or run from here.
function alertActions(conf){
 const actions=conf?.actions;
 if(!plain(actions)||!Object.keys(actions).length)refuse("DEFINITION_UNSUPPORTED");
 for(const action of Object.values(actions))
  if(!only(action,["condition","event"],["deduplication","transform","additionalExtractedFields"])||!plain(action.event)||
     typeof action.event.name!=="string"||action.event.event_source!=="playbook")refuse("DEFINITION_UNSUPPORTED");
 const m=conf.metadata;
 if(!plain(m)||m.correlation!==undefined||["firewall","slack"].some(k=>m[k]!==undefined&&m[k]!=="[]"))refuse("DEFINITION_UNSUPPORTED");
 return actions;
}
function editAth(before,set){
 const next=structuredClone(before),conf=next.conf;
 const actions=alertActions(conf);
 if(set.interval_minutes!==undefined){
  const range=conf.input?.search?.time_range?.range?.write_time,old=conf.trigger?.schedule?.interval;
  if(typeof old!=="string"||Object.keys(conf.trigger.schedule).length!==1||range?.gte!==scheduled+"||-"+old||range.lte!==scheduled)refuse("DEFINITION_UNSUPPORTED");
  conf.trigger.schedule.interval=set.interval_minutes+"m";range.gte=scheduled+"||-"+set.interval_minutes+"m";
  conf.metadata.interval={type:"m",value:set.interval_minutes};
 }
 if(set.minimum_hits!==undefined){
  const action=actions[single(actions)],condition=conf.metadata.conditions?.[single(conf.metadata.conditions)],compare=action.condition?.compare;
  if(!plain(compare)||single(compare)!==hitsPath||single(compare[hitsPath])!=="gte"||condition?.type!=="compare_value"||
     condition.condition_value_path!=="hits.total.value"||condition.input_comparator!=="gte")refuse("DEFINITION_UNSUPPORTED");
  compare[hitsPath].gte=set.minimum_hits;condition.input_value=set.minimum_hits;
 }
 if(set.query_id!==undefined){
  if(typeof conf.input?.search?.reference!=="string"||conf.metadata.query_id!==conf.input.search.reference)refuse("DEFINITION_UNSUPPORTED");
  conf.input.search.reference=set.query_id;conf.metadata.query_id=set.query_id;next.query_ids=[set.query_id];
 }
 if(set.alert!==undefined){
  const event=actions[single(actions)].event;
  event.name=set.alert.type;event.event_fidelity=set.alert.fidelity;event.event_severity=set.alert.severity;next.custom_sec_events=[set.alert.type];
 }
 return next;
}
const actionId=(source,key,label)=>"Reach"+createHash("sha256").update(JSON.stringify([source,key,label])).digest("hex").slice(0,20);
function cloneAth(before,p,account){
 const next=structuredClone(before),conf=next.conf,actions=alertActions(conf),names=conf.metadata.actions;
 if(!plain(names)||!isDeepStrictEqual(Object.keys(names).sort(),Object.keys(actions).sort()))refuse("DEFINITION_UNSUPPORTED");
 const renamed=k=>actionId(p.id,k,p.name);
 conf.actions=Object.fromEntries(Object.entries(actions).map(([k,v])=>[renamed(k),v]));
 conf.metadata.actions=Object.fromEntries(Object.entries(names).map(([k,v])=>[renamed(k),v]));
 conf.metadata.name=p.name;
 return {...next,name:p.name,active:false,cust_id:p.selected_tenant_id,tenants:[p.selected_tenant_id],tenant_grps:[],created_user:account};
}
// The product nests its condition form as JSON text inside the JSON text of `conf`.
const confText=conf=>JSON.stringify({...conf,metadata:{...conf.metadata,conditions:JSON.stringify(conf.metadata.conditions)}});
const queryBody=(q,tenant)=>({name:q.name,metadata:{lookups:q.lookups,data_source:q.data_source,is_expensive:q.is_expensive,time_range:q.time_range},
 conditions:q.conditions,cust_id:tenant,data:{description:q.description}});

/** The one request for this change and the exact state it must leave behind. */
export function deriveChange(p,snapshot,account){
 try{
  const {before,aux,context}=snapshot,tenant=p.selected_tenant_id,ath=p.object==="ath";
  const root=ath?"/api/alert_watchers":p.object==="query"?"/api/queries":p.object==="alert_type"?"/api/custom_security_events":"/api/cases";
  const own=before&&before.cust_id===tenant&&(!ath||isDeepStrictEqual(before.tenants,[tenant])&&!before.tenant_grps.length);
  if(p.action!=="create"&&!before)refuse("NOT_OBSERVED");
  // A shared definition can be copied into the tenant. Every other change needs the tenant's own object.
  if(before&&!own&&!(p.action==="clone"&&before.cust_id==="all-tenants"))refuse("FORBIDDEN",before.cust_id==="all-tenants"?
   changeActions[p.object].includes("clone")?"shared_by_all_tenants_clone_it_to_change_a_copy":"shared_by_all_tenants":
   before.cust_id===tenant?"runs_for_more_than_this_tenant":"belongs_to_another_tenant");
  const id=ath?aux?.logical_id:p.id,route=root+"/"+encodeURIComponent(id),scoped=route+"?cust_id="+encodeURIComponent(tenant);
  const revision=p.action==="create"?changeDigest({absent:p.name}):changeDigest(ath?{before,dependencies:context.dependencies}:before);
  let method="PUT",path=route,body=null,desired;
  if(p.object==="case"){
   if((p.remove??[]).some(t=>!before.tags.includes(t)))refuse("NOT_OBSERVED");
   const tags=[...before.tags.filter(t=>!(p.remove??[]).includes(t)),...(p.add??[]).filter(t=>!before.tags.includes(t))];
   if(isDeepStrictEqual(tags,before.tags))refuse("UNCHANGED");
   body={tags};desired={...before,tags};
  }else if(p.object==="alert"){
   // The product's own bulk request. It names one field, so a change someone else makes to another field stays.
   let action="Status",data={user:account,event_status:p.status};
   if(p.action==="status")desired={...before,status:p.status};
   else{
    const tag=p.add??p.remove,has=before.tags.includes(tag);
    if(p.add===undefined&&!has)refuse("NOT_OBSERVED");
    action="Event Tags";data={user:account,event_tag:tag,option:p.add===undefined?"delete":"apply"};
    desired={...before,tags:p.add===undefined?before.tags.filter(t=>t!==tag):has?before.tags:[...before.tags,tag].sort()};
   }
   if(isDeepStrictEqual(desired,before))refuse("UNCHANGED");
   method="POST";path="/api/events/update_batch";body={action,bulk:"selected-items",data,events:[p.index+"/_doc/"+p.id]};
  }else if(p.object==="alert_type"){
   if(p.action==="create"){
    const c=context.chain,tactic={name:p.tactic,id:c.tactic_id},technique={name:p.technique,id:c.technique_id},description=p.description??"";
    desired={display_name:p.name,cust_id:tenant,tenants:[tenant],tenant_grps:[],stage:p.stage,tactic,technique,description};
    method="POST";path=root;
    body={display_name:p.name,name:"",cust_id:tenant,tenants:[tenant],tenant_grps:[],xdr_event:{xdr_killchain_stage:p.stage,tactic,technique,scope:c.scope,tags:["Custom"],
     framework_version:c.framework_version,xdr_killchain_version:c.xdr_killchain_version,description},key_fields:[]};
   }else{
    // The product edits or deletes every playbook that uses a type it deletes.
    if(context.in_use)refuse("IN_USE");
    method="DELETE";path=scoped;desired={deleted:p.id};
   }
  }else if(p.object==="query"){
   if(p.action==="create"){
    method="POST";path=root;
    desired={name:p.name,cust_id:tenant,conditions:p.conditions,description:p.description??"",data_source:p.data_source??["aella-ser-*"],lookups:[],is_expensive:false,
     time_range:{type:"relative",period:"24h"}};
    body=queryBody(desired,tenant);
   }else if(p.action==="clone"){method="POST";path=root;desired={...before,name:p.name,cust_id:tenant};body=queryBody(desired,tenant);}
   else if(p.action==="edit"){
    desired={...before,...p.set};if(isDeepStrictEqual(desired,before))refuse("UNCHANGED");
    body=queryBody(desired,tenant);
   }else{
    // Keep a query that an ATH, chart, correlation or report still uses.
    if(context.in_use)refuse("IN_USE");
    method="DELETE";desired={deleted:p.id};
   }
  }else if(p.action==="edit"){
   if(before.active)refuse("MUST_BE_INACTIVE");
   path=scoped;desired=editAth(before,p.set);
   if(isDeepStrictEqual(desired,before))refuse("UNCHANGED");
   body={name:desired.name,description:before.description,cust_id:tenant,tenants:before.tenants,tenant_grps:[],per_tenant:before.per_tenant,conf:confText(desired.conf),last_modified_user:account};
  }else if(p.action==="enable"||p.action==="disable"){
   const active=p.action==="enable";
   if(active)alertActions(before.conf);
   if(before.active===active)refuse("UNCHANGED");
   path=scoped;desired={...before,active};
   body={active,conf:aux.conf,...(aux.last_modified_user===null?{}:{last_modified_user:aux.last_modified_user}),cust_id:tenant,name:before.name,per_tenant:before.per_tenant,tenant_grps:[],tenants:before.tenants};
  }else if(p.action==="clone"){
   method="POST";path=root;desired=cloneAth(before,p,account);
   body={active:false,name:desired.name,description:desired.description,cust_id:tenant,tenants:[tenant],tenant_grps:[],per_tenant:desired.per_tenant,created_user:account,conf:confText(desired.conf)};
  }else if(p.action==="delete"){
   if(before.active)refuse("MUST_BE_INACTIVE");
   method="DELETE";path=scoped;desired={deleted:p.id};
  }else{
   alertActions(before.conf);
   const query=before.conf.input?.search?.reference;
   if(typeof query!=="string"||context.query?.id!==query)refuse("DEFINITION_UNSUPPORTED");
   method="POST";path=root+"/run_playbook/"+encodeURIComponent(id);
   body={_id:p.id,id,name:before.name,description:before.description,cust_id:tenant,org_id:snapshot.organization_id,conf:aux.conf,active:before.active,created_user:before.created_user,
    ...(aux.last_modified_user===null?{}:{last_modified_user:aux.last_modified_user}),per_tenant:before.per_tenant,query_ids:before.query_ids,tenants:before.tenants,tenant_grps:[],
    recipients:before.recipients,custom_sec_events:before.custom_sec_events,data:JSON.parse(aux.conf),disp_status:before.active?"Active":"Inactive",last_checked:"",last_triggered:"",
    query_id:query,query_name:context.query.name,hiddenNameSort:"1"+before.name,tenant_names:[context.tenant_name],
    // Only the list of the AIO build has this one. PoC APAC 72c8920 does not, and no run is admitted there.
    is_using_built_in_detection:Object.values(before.conf.actions).some(a=>!a.event.name.startsWith("custom_"))};
   // A run changes no definition. What it must leave behind is a manual run that was not there before.
   desired={run_after:context.run};
  }
  return {status:"OK",method,path,body,definition_revision:revision,desired_revision:changeDigest(desired)};
 }catch(error){if(error instanceof Refused)return error.reason===undefined?{status:error.status}:{status:error.status,data:{reason:error.reason}};throw error;}
}
// What the page has to look up besides the object itself.
export const changeNeeds=p=>({name:p.object==="alert_type"?null:p.name??p.set?.name??null,query_id:p.set?.query_id??null,run:p.action==="run",
 alert_type:p.object==="ath"&&p.action==="edit"?p.set?.alert?.type??null:null});

const scopeKeys=["definition_revision","desired_revision","build_revision","tenant_id","organization_id","identity_binding","registry_revision"];
const validRun=v=>v===null||only(v,["run_id_sha256","start_ts"])&&hex(v.run_id_sha256)&&count(v.start_ts);
/** Core repeats the change it planned. Nothing here can name another object. */
export function changeRecovery(value){
 if(!only(value,["selected_tenant_id","change","scope","run"],["assigned_id"]))return null;
 const change=changeInput(value.change),s=value.scope,run=value.run;
 if(!change||!only(s,scopeKeys)||!["definition_revision","desired_revision","build_revision","identity_binding","registry_revision"].every(k=>hex(s[k]))||
    value.selected_tenant_id!==change.selected_tenant_id||s.tenant_id!==change.selected_tenant_id||!text(s.organization_id,256)||!s.organization_id||
    (change.action==="run"?!hex(value.assigned_id):creating(change)?!identifier(value.assigned_id)||value.assigned_id===change.id:Object.hasOwn(value,"assigned_id"))||
    (change.action==="run"?!validRun(run)||changeDigest({run_after:run})!==s.desired_revision:run!==null))return null;
 return {change,scope:s,run,assigned_id:value.assigned_id??null};
}
/** True only when the object now is exactly what the plan said, or is gone, or ran once more. */
export function changeWitnessed({change,scope,run,assigned_id},snapshot){
 if(change.action==="delete")return snapshot.before===null&&snapshot.context.absent===true&&changeDigest({deleted:change.id})===scope.desired_revision;
 if(snapshot.before===null)return false;
 if(change.action==="run"){
  const now=snapshot.context.run;
  return changeDigest({before:snapshot.before,dependencies:snapshot.context.dependencies})===scope.definition_revision&&now!==null&&now.run_id_sha256===assigned_id&&(run===null||now.start_ts>run.start_ts&&now.run_id_sha256!==run.run_id_sha256);
 }
 return changeDigest(snapshot.before)===scope.desired_revision;
}

/* ---- Runs inside the signed-in page. Self-contained: Playwright serializes it without this module's scope. */
export async function objectChangePage({origin,expected,binding,approvedBuilds,change,needs,lookup,effect}){
 const deny=reason=>{throw new Error(reason);};
 const answer=(status,data)=>data===undefined?{status}:{status,data};
 if(location.origin!==origin)return answer("AUTH_REQUIRED");
 const tenant=change.selected_tenant_id,ath=change.object==="ath",kase=change.object==="case",alert=change.object==="alert",type=change.object==="alert_type";
 const root=ath?"/api/alert_watchers":kase?"/api/cases":type?"/api/custom_security_events":"/api/queries";
 const request=async(path,{method="GET",body=null,marker=null,timeout=8000,max=262144}={})=>{
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),timeout);
  try{
   const headers={...(body===null?{}:{"Content-Type":"application/json"}),...(marker===null?{}:{"X-ISOC-Native-Effect":marker})};
   const r=await fetch(path,{method,credentials:"same-origin",redirect:"error",cache:"no-store",signal:controller.signal,
    ...(Object.keys(headers).length?{headers}:{}),...(body===null?{}:{body})});
   if(![200,201].includes(r.status)&&!(marker!==null&&[400,422].includes(r.status))){try{await r.body?.cancel();}catch{}return {status:r.status};}
   if(!r.headers.get("content-type")?.toLowerCase().includes("application/json"))return {status:r.status,body:null};
   const reader=r.body.getReader(),decoder=new TextDecoder("utf-8",{fatal:true});let length=0,received="";
   for(;;){const {done,value}=await reader.read();if(done)break;length+=value.length;
    if(length>max){await reader.cancel();throw new Error("Response too large");}received+=decoder.decode(value,{stream:true});}
   return {status:r.status,body:JSON.parse(received+decoder.decode())};
  }finally{clearTimeout(timer);}
 };
 const sha=async value=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value)))).map(b=>b.toString(16).padStart(2,"0")).join("");
 const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
 const digest=v=>sha(JSON.stringify(canonical(v)));
 const build=await request("/auth/build_hash");
 if(build.status!==200||typeof build.body?.data!=="string"||!build.body.data)deny("Build unavailable");
 const revision=await sha(build.body.data);
 const approval=(Array.isArray(approvedBuilds)?approvedBuilds:[]).find(entry=>entry?.build_sha256===revision&&
  Array.isArray(entry.origins)&&(entry.origins.length===0||entry.origins.includes(origin)));
 if(!approval)deny("Unsupported product build");
 // A plan and a look at what became of one only read, which every approved build allows. Sending needs the change to be
 // admitted. A candidate is there to be tried by the reads of its trial and plans nothing.
 const admitted=approval.effects==="all"||Array.isArray(approval.scoped_object_change)&&approval.scoped_object_change.includes(change.object+"."+change.action);
 if(!admitted&&(effect!==null||approval.stage==="candidate"||!(Array.isArray(approval.effects)&&approval.effects.includes("read"))))deny("OPERATION_UNAVAILABLE_ON_BUILD");
 let organization=null,tenantName=null;
 const identity=async()=>{
  const signed=await request("/auth/is_authenticated"),r=await request("/auth/getcurrentuser"),d=r.body?.data;
  if(signed.status!==200||signed.body?.isAuthenticated!==true||r.status!==200||!d||d.name!==expected)return "AUTH_REQUIRED";
  if(await sha(JSON.stringify([d.user_id,d.name,d.user_role,d.org_id??null,d.cust_id??null]))!==binding)return "AUTH_REQUIRED";
  // An explicit tenant selection is defined for a Root session with a real organization only.
  if(d.user_role!=="root"||typeof d.org_id!=="string"||!d.org_id.trim())return "FORBIDDEN";
  organization=d.org_id;
  const roster=await request("/api/tenants?fields=cust_name,cust_id"),rows=roster.body?.data;
  if(roster.status!==200||!Array.isArray(rows))return "UPSTREAM_ERROR";
  const listed=rows.find(row=>row?.cust_id===tenant);
  if(!listed)return "NOT_OBSERVED";
  tenantName=listed.cust_name;
  const owner=await request("/api/tenants/"+encodeURIComponent(tenant));
  if(owner.status!==200||owner.body?.data?.cust_id!==tenant)return "UPSTREAM_ERROR";
  return owner.body.data.org_id===organization?"OK":"FORBIDDEN";
 };
 const failed=r=>r.status===401?"AUTH_REQUIRED":r.status===403?"FORBIDDEN":"UPSTREAM_ERROR";
 const list=async()=>{
  const r=await request(root+"?cust_id="+encodeURIComponent(tenant),{max:8388608}),rows=r.body?.data;
  if(r.status!==200||!Array.isArray(rows))return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
  if(rows.length>10000)return {status:"LIMIT_EXCEEDED"};
  if(rows.some(row=>!row||typeof row.name!=="string"||typeof row.id!=="string"||![tenant,"all-tenants"].includes(row.cust_id)))return {status:"FORBIDDEN"};
  return {status:"OK",rows};
 };
 const own=row=>[tenant,"all-tenants"].includes(row.cust_id)&&(row.org_id===organization||row.org_id===undefined&&row.cust_id===tenant);
 const strings=v=>Array.isArray(v)&&v.every(x=>typeof x==="string");
 const queryView=q=>{
  const m=q.metadata,ok=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
  if(q.type!=="query"||typeof q.name!=="string"||!ok(q.conditions)||!ok(m)||m.legacy===true||m.expressions!=null||q.expressions!=null||q.aggregations!=null&&Object.keys(q.aggregations).length||
     !strings(m.data_source)||!Array.isArray(m.lookups)||m.is_expensive!==undefined&&typeof m.is_expensive!=="boolean"||m.time_range!==undefined&&!ok(m.time_range))return null;
  return {name:q.name,cust_id:q.cust_id,conditions:q.conditions,description:typeof q.data?.description==="string"?q.data.description:"",data_source:m.data_source,lookups:m.lookups,
   // The product leaves both out of older queries, and writes these when it saves one again.
   is_expensive:m.is_expensive??false,time_range:m.time_range??{type:"relative",period:"24h"}};
 };
 const athView=w=>{
  let conf;
  try{conf=JSON.parse(w.conf);if(typeof conf?.metadata?.conditions!=="string")return null;conf.metadata.conditions=JSON.parse(conf.metadata.conditions);}catch{return null;}
  if(typeof w.active!=="boolean"||typeof w.per_tenant!=="boolean"||w.default===true||![w.tenants,w.tenant_grps,w.query_ids??[],w.custom_sec_events??[],w.recipients??[]].every(strings)||
     typeof w.name!=="string"||typeof (w.description??"")!=="string"||typeof w.created_user!=="string")return null;
  return {name:w.name,description:w.description??"",cust_id:w.cust_id,tenants:w.tenants,tenant_grps:w.tenant_grps,per_tenant:w.per_tenant,active:w.active,created_user:w.created_user,
   query_ids:w.query_ids??[],custom_sec_events:w.custom_sec_events??[],recipients:w.recipients??[],conf};
 };
 const usage=q=>["in_use_ath","in_use_chart","in_use_correlation","in_use_report"].some(k=>Array.isArray(q[k])?q[k].length>0:q[k]!=null);
 const latestRun=async(logical,label)=>{
  const r=await request("/api/watch_status?cust_id="+encodeURIComponent(tenant),{max:1048576}),rows=r.body?.data?.run_history;
  if(r.status!==200||!Array.isArray(rows))return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
  const mine=rows.filter(row=>row?.track_rule_id===logical);
  if(mine.length>1)return {status:"UPSTREAM_ERROR"};
  const last=mine[0]?.last_manual;
  if(last==null)return {status:"OK",run:null};
  if(mine[0].cust_id!==tenant||mine[0].track_rule_name!==label||last.track_rule_id!==logical||last.run_type!=="manual"||typeof last.run_id!=="string"||!last.run_id||
     !Number.isSafeInteger(last.start_ts)||last.start_ts<1)return {status:"UPSTREAM_ERROR"};
  return {status:"OK",run:{run_id_sha256:await digest(last.run_id),start_ts:last.start_ts}};
 };
 // Only the two fields a change can name. Everything else on the record moves without this product.
 const alertView=s=>{
  const tags=s.event_tags??[],status=s.event_status??null;
  if(!Array.isArray(tags)||tags.some(t=>typeof t?.tag!=="string")||status!==null&&typeof status!=="string")return null;
  return {cust_id:s.tenantid,status,tags:[...new Set(tags.map(t=>t.tag))].sort()};
 };
 const alertRecord=async()=>{
  let source;
  if(approval.effects==="all"){
   const must=[{term:{"tenantid.keyword":tenant}},{term:{_index:change.index}},{ids:{values:[change.id]}}];
   const r=await request("/api/asset_events",{method:"POST",body:JSON.stringify({query:{size:1,timeout:"2s",track_total_hits:false,
    _source:["tenantid","event_status","event_tags"],query:{constant_score:{filter:{bool:{must}}}}}})}),d=r.body?.data,hits=d?.hits?.hits;
   if(r.status!==200||d?.timed_out!==false||d._shards?.failed!==0||!Array.isArray(hits)||hits.length>1)return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
   if(!hits.length)return {status:"NOT_OBSERVED"};
   if(hits[0]._id!==change.id||hits[0]._index!==change.index)return {status:"UPSTREAM_ERROR"};
   source=hits[0]._source;
  }else{
   // The reply names a backing index here, not the requested one.
   const r=await request("/api/getRecord/"+change.index+"/"+change.id),hit=r.body?.data;
   if(r.status===404)return {status:"NOT_OBSERVED"};
   if(r.status!==200||hit?.found!==true||hit._id!==change.id)return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
   source=hit._source;
  }
  if(source?.tenantid!==tenant)return {status:"FORBIDDEN"};
  const before=alertView(source);
  return before?{status:"OK",before}:{status:"DEFINITION_UNSUPPORTED"};
 };
 const word=(v,max=128)=>typeof v==="string"&&v.length<=max;
 const typeView=d=>{
  const e=d.xdr_event,pair=v=>word(v?.name)&&word(v.id)?{name:v.name,id:v.id}:null,tactic=pair(e?.tactic),technique=pair(e?.technique);
  if(d.built_in===true||!word(d.display_name)||typeof d.cust_id!=="string"||!strings(d.tenants)||!strings(d.tenant_grps??[])||!word(e?.xdr_killchain_stage)||!tactic||!technique||
     !word(e.description??"",1024))return null;
  return {display_name:d.display_name,cust_id:d.cust_id,tenants:d.tenants,tenant_grps:d.tenant_grps??[],stage:e.xdr_killchain_stage,tactic,technique,description:e.description??""};
 };
 // A new type needs a free name and a stage, tactic and technique that belong together. An existing one is read by its internal name.
 const alertType=async context=>{
  if(lookup===null){
   const taken=await request("/api/custom_security_event_name_check?display_name="+encodeURIComponent(change.name));
   if(taken.status!==200||typeof taken.body?.data!=="object"||taken.body.data===null)return {status:taken.status===200?"UPSTREAM_ERROR":failed(taken)};
   if(taken.body.data.exists)return {status:"CONFLICT"};
   const r=await request("/api/xdr/killchains",{max:1048576}),d=r.body?.data,at=(o,k)=>o&&typeof o==="object"&&Object.hasOwn(o,k)?o[k]:undefined;
   if(r.status!==200||!word(d?.mitre_version)||!word(d.xdr_version))return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
   const tactic=at(at(at(d.killchain,change.stage),"tactics"),change.tactic),technique=at(tactic?.techniques,change.technique);
   if(!technique)return {status:"NOT_OBSERVED"};
   if(!word(tactic.id)||!word(technique.id)||!word(tactic.scope??""))return {status:"UPSTREAM_ERROR"};
   context.chain={tactic_id:tactic.id,technique_id:technique.id,scope:tactic.scope??"",framework_version:d.mitre_version,xdr_killchain_version:d.xdr_version};
   return {status:"OK",before:null};
  }
  const path=root+"/"+encodeURIComponent(lookup.id),r=await request(path),d=r.body?.data;
  if(r.status===404||r.status===200&&d===null){context.absent=true;return {status:"OK",before:null};}
  if(r.status!==200||d?.name!==lookup.id)return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
  if(![tenant,"all-tenants"].includes(d.cust_id)||d.org_id!==undefined&&d.org_id!==organization)return {status:"FORBIDDEN",reason:"belongs_to_another_tenant"};
  const before=typeView(d);
  if(!before)return {status:"DEFINITION_UNSUPPORTED"};
  if(change.action==="delete"){
   const used=await request(root+"/delete_check/"+encodeURIComponent(lookup.id)),u=used.body?.data;
   if(used.status!==200||![u?.delete??[],u?.edit??[]].every(Array.isArray)||!u)return {status:used.status===200?"UPSTREAM_ERROR":failed(used)};
   context.in_use=[u.delete,u.edit].some(l=>l?.length>0);
  }
  return {status:"OK",before};
 };
 const observe=async()=>{
  const context={in_use:false,query:null,run:null,absent:false};
  let before=null,aux=null,rows=null;
  if(type){const r=await alertType(context);return r.status==="OK"?{status:"OK",before:r.before,aux,context,ids:[]}:r;}
  if(!kase&&!alert){const r=await list();if(r.status!=="OK")return r;rows=r.rows;}
  // A creation assigns the logical ID, an existing ATH is named by its storage ID.
  const row=rows&&lookup!==null?rows.find(r=>ath&&!lookup.assigned?r._id===lookup.id:r.id===lookup.id):null;
  if(needs.name!==null&&rows.some(r=>r!==row&&r.name===needs.name||r===row&&change.action==="clone"&&r.name===needs.name))return {status:"CONFLICT"};
  if(lookup!==null){
   if(alert){const r=await alertRecord();if(r.status!=="OK")return r;before=r.before;}
   else if(!kase&&!row)context.absent=true;
   else{
    const r=await request(root+"/"+encodeURIComponent(ath?row.id:lookup.id)),d=r.body?.data;
    if(r.status===404&&kase)return {status:"NOT_OBSERVED"};
    if(r.status!==200||!d)return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
    if(kase){
     if(d._id!==lookup.id)return {status:"UPSTREAM_ERROR"};
     if(d.cust_id!==tenant||d.org_id!==undefined&&d.org_id!==organization)return {status:"FORBIDDEN",reason:"belongs_to_another_tenant"};
     if(!strings(d.tags??[])||typeof d.name!=="string")return {status:"DEFINITION_UNSUPPORTED"};
     before={cust_id:d.cust_id,name:d.name,tags:d.tags??[]};
    }else{
     if(d.id!==row.id||d.name!==row.name)return {status:"UPSTREAM_ERROR"};
     if(!own(d))return {status:"FORBIDDEN",reason:"belongs_to_another_tenant"};
     before=ath?athView(d):queryView(d);
     if(before===null)return {status:"DEFINITION_UNSUPPORTED"};
     if(ath)aux={logical_id:d.id,conf:d.conf,last_modified_user:typeof d.last_modified_user==="string"?d.last_modified_user:null};
     else context.in_use=usage(d);
    }
   }
  }
  if(ath&&before){
   const reference=before.conf.input?.search?.reference;
   const ids=[...new Set([...before.query_ids,reference,needs.query_id].filter(id=>id!=null))].sort();
   context.dependencies=[];
   for(const id of ids){
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))return {status:"DEFINITION_UNSUPPORTED"};
    const r=await request("/api/queries/"+encodeURIComponent(id)),q=r.body?.data;
    if(r.status===404)return {status:"NOT_OBSERVED"};
    if(r.status!==200||q?.id!==id||q.type!=="query"||typeof q.name!=="string")return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
    if(!own(q))return {status:"FORBIDDEN",reason:"query_belongs_to_another_tenant"};
    context.dependencies.push({id,revision:await digest(q)});
    if(id===(needs.query_id??(needs.run?reference:null)))context.query={id,name:q.name};
   }
  }
  // An ATH may only raise a type that exists for this tenant. The one it raises already needs no second look.
  if(needs.alert_type!=null&&before!==null&&before.custom_sec_events[0]!==needs.alert_type){
   const r=await request("/api/custom_security_events/"+encodeURIComponent(needs.alert_type)),d=r.body?.data;
   if(r.status===404||r.status===200&&d===null)return {status:"NOT_OBSERVED"};
   if(r.status!==200||d?.name!==needs.alert_type)return {status:r.status===200?"UPSTREAM_ERROR":failed(r)};
   if(d.built_in!==true&&(![tenant,"all-tenants"].includes(d.cust_id)||d.org_id!==undefined&&d.org_id!==organization))return {status:"FORBIDDEN",reason:"alert_type_belongs_to_another_tenant"};
  }
  if(needs.run&&aux){const r=await latestRun(aux.logical_id,before.name);if(r.status!=="OK")return r;context.run=r.run;
   if(typeof tenantName!=="string"||!tenantName)return {status:"UPSTREAM_ERROR"};
   context.tenant_name=tenantName;}
  return {status:"OK",before,aux,context,ids:rows?rows.map(r=>r.id):[]};
 };
 const start=await identity();
 if(start!=="OK")return answer(start);
 let seen=await observe();
 if(seen.status!=="OK")return seen.reason?answer(seen.status,{reason:seen.reason}):answer(seen.status);
 if(effect===null){
  // A manual run is recorded, and a changed Alert becomes searchable, shortly after it is accepted.
  // Look again for a few seconds, never send again.
  const unsettled=async()=>needs.after!==undefined&&(seen.context.run===null||seen.context.run.run_id_sha256===needs.after?.run_id_sha256)||
   needs.desired!==undefined&&await digest(seen.before)!==needs.desired;
  for(let i=0;i<8&&await unsettled();i++){
   await new Promise(done=>setTimeout(done,1000));seen=await observe();if(seen.status!=="OK")return answer(seen.status);
  }
  const end=await identity();
  if(end!=="OK")return answer(end);
  return answer("OK",{before:seen.before,aux:seen.aux,context:{...seen.context,build_admits_change:admitted},build_revision:revision,tenant_id:tenant,organization_id:organization});
 }
 // The exact object of the plan, checked again immediately before the one request.
 const {scope}=effect;
 if(scope.build_revision!==revision||scope.organization_id!==organization||(change.action==="create"?seen.before!==null:
    seen.before===null||await digest(ath?{before:seen.before,dependencies:seen.context.dependencies}:seen.before)!==scope.definition_revision)||
    change.action==="run"&&await digest({run_after:seen.context.run})!==scope.desired_revision||
    change.action==="delete"&&seen.context.in_use)return answer("REVISION_CHANGED");
 const last=await identity();
 if(last!=="OK")return answer(last);
 try{
  const r=await request(effect.path,{method:effect.method,body:effect.body_json,marker:effect.marker,timeout:change.action==="run"?65000:8000});
  if([400,409,422].includes(r.status)&&r.body!==null){
   // The product refused this exact request. That is final only when the object is read again and nothing changed.
   const now=await observe(),kept=now.status==="OK"&&(change.action==="create"?now.before===null:now.before!==null&&await digest(ath?{before:now.before,dependencies:now.context.dependencies}:now.before)===scope.definition_revision)&&
    (change.action!=="run"||await digest({run_after:now.context.run})===scope.desired_revision);
   if(!kept||await identity()!=="OK")return answer("OUTCOME_UNKNOWN");
   const said=["message","error","errors","detail","details","data"].map(k=>r.body[k]).filter(v=>v!==undefined&&v!==null&&v!=="").map(v=>typeof v==="string"?v:JSON.stringify(v));
   return answer("UPSTREAM_REFUSED",{reason:[...new Set(said)].join("; ").replace(/[\x00-\x1f\x7f-\x9f]+/gu," ").slice(0,300)});
  }
  if(![200,201].includes(r.status))return answer("OUTCOME_UNKNOWN");
  // The bulk reply is 200 even when the one record in it was refused.
  if(change.action==="run"&&Number(r.body?.data?.status)>=400||alert&&r.body?.data?.errors)return answer("OUTCOME_UNKNOWN");
  if(await identity()!=="OK")return answer("OUTCOME_UNKNOWN");
  if(change.action==="run"){
   const id=r.body?.data?.run_id;
   if(typeof id==="string"&&id)return answer("NATIVE_CREATION_RECEIPT",{id:await digest(id)});
   const observed=await latestRun(seen.aux.logical_id,seen.before.name);
   return observed.run&&await identity()==="OK"?answer("OUTCOME_UNKNOWN",{observed_id:observed.run.run_id_sha256}):answer("OUTCOME_UNKNOWN");
  }
  if(!["create","clone"].includes(change.action))return answer("OK");
  const valid=id=>typeof id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(id);
  const id=type?r.body?.data?.name:r.body?.data?.id;
  if(type&&!valid(id))return answer("OUTCOME_UNKNOWN");
  if(!valid(id)){
   const now=await list();
   const matches=now.status==="OK"?now.rows.filter(row=>row.name===change.name&&row.cust_id===tenant&&own(row)&&valid(row.id)&&!seen.ids.includes(row.id)):[];
   return matches.length===1&&await identity()==="OK"?answer("OUTCOME_UNKNOWN",{observed_id:matches[0].id}):answer("OUTCOME_UNKNOWN");
  }
  return answer("NATIVE_CREATION_RECEIPT",{id});
 }catch{return answer("OUTCOME_UNKNOWN");}
}
