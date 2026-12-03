// Permit exactly one native write whose body depends on the native preflight.
// The browser first returns the body it would send (a plan). That plan is checked
// against the validated request fields, bound to a per-call marker in the relay,
// and the browser must then send the identical bytes once. A changed body, a second
// attempt or a page-originated copy has no permit and never leaves the relay.
import {randomUUID} from "node:crypto";

const identifier=/^[A-Za-z0-9_-]{1,128}$/u;
const maxWire=262144;
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
const text=(value,max=256)=>typeof value==="string"&&value.length>0&&Buffer.byteLength(value)<=max&&
 !/[\x00-\x1f\x7f-\x9f]/u.test(value);

export function createPlannedBodyPermit(gate,generation,{method,path,accept,tenantQuery=false}){
 return async(parameters,run)=>{
  const epoch=generation();
  if(epoch===null)return {status:"AUTH_REQUIRED"};
  const plan=await run(null,true);
  if(plan?.status!=="NATIVE_PLAN")return plan;
  const body=plan.data?.body;
  if(!plain(body)||!accept(body,parameters))return {status:"UPSTREAM_ERROR"};
  const wire=JSON.stringify(body);
  if(wire.length>maxWire)return {status:"UPSTREAM_ERROR"};
  // A tenant-scoped URL carries the session tenant the browser planned with; only a plain identifier can enter it.
  const tenant=plan.data?.tenant;
  if(tenantQuery&&(typeof tenant!=="string"||!identifier.test(tenant)))return {status:"UPSTREAM_ERROR"};
  if(generation()!==epoch)return {status:"AUTH_REQUIRED"};
  const nativeEffect=randomUUID();
  const revoke=gate.grant({method,path,...(tenantQuery?{search:"?cust_id="+tenant}:{}),body:wire,nativeEffect});
  try{return await run(nativeEffect,false);}
  finally{revoke();}
 };
}

const profileFields=new Set(["name","cust_id","receiver_ids","type","dev_conf","mt_sig_categories","mt_excl_mime",
 "mt_max_file_size","prefilter_disable"]);

// Sensor Profile create and clone share one native POST.
export function sensorProfileBody(body,parameters){
 const keys=Object.keys(body);
 if(!["name","cust_id","receiver_ids","type"].every(key=>keys.includes(key))||!keys.every(key=>profileFields.has(key)))return false;
 if(body.name!==parameters.name||!identifier.test(body.cust_id)||!text(body.type,256)&&body.type!=="")return false;
 const ids=body.receiver_ids;
 if(!Array.isArray(ids)||!ids.length||ids.length>200||!ids.every(id=>typeof id==="string"&&identifier.test(id))||
    new Set(ids).size!==ids.length)return false;
 if(Array.isArray(parameters.receiver_ids)&&(ids.length!==parameters.receiver_ids.length||
    !ids.every((id,index)=>id===parameters.receiver_ids[index])))return false;
 for(const field of ["dev_conf","mt_sig_categories","mt_excl_mime"])
  if(Object.hasOwn(body,field)&&(typeof body[field]!=="string"||body[field].length>65536))return false;
 if(Object.hasOwn(body,"mt_max_file_size")&&!Number.isFinite(body.mt_max_file_size))return false;
 if(Object.hasOwn(body,"prefilter_disable")&&typeof body.prefilter_disable!=="boolean")return false;
 return true;
}

// Log Filter rename keeps the stored rule content and only changes the name.
export function logFilterRenameBody(body,parameters){
 if(Object.keys(body).length!==3||!["cust_id","name","content"].every(key=>Object.hasOwn(body,key)))return false;
 return identifier.test(body.cust_id)&&typeof parameters.name==="string"&&body.name===parameters.name.trim()&&
  typeof body.content==="string"&&Buffer.byteLength(body.content)<=200000;
}

// Saved query creation: one event_type equality condition in the fixed native group layout.
export function savedQueryCreateBody(body,parameters){
 if(Object.keys(body).length!==3||!["name","cust_id","conditions"].every(key=>Object.hasOwn(body,key)))return false;
 if(!identifier.test(body.cust_id)||typeof parameters.name!=="string"||body.name!==parameters.name.trim())return false;
 const expected={modifier:"or",conditions:[{modifier:"and",conditions:[
  {field:"event_type",type:"string",op:"==",value:[parameters.event_type]}]}]};
 return JSON.stringify(body.conditions)===JSON.stringify(expected);
}

// Case creation from exact SER alert references, in the order requested.
export function caseCreateBody(body,parameters){
 if(Object.keys(body).length!==2||!Object.hasOwn(body,"cust_id")||!Object.hasOwn(body,"alerts"))return false;
 const alerts=parameters?.alerts;
 if(!identifier.test(body.cust_id)||!Array.isArray(alerts)||alerts.length<1||alerts.length>100||
    !Array.isArray(body.alerts)||body.alerts.length!==alerts.length)return false;
 return alerts.every((alert,index)=>{
  const sent=body.alerts[index];
  return plain(sent)&&Object.keys(sent).length===2&&sent._index===alert._index&&sent._id===alert._id;
 });
}

// Alert view filter rename (PUT) and clone (POST) resend the stored settings unchanged under a new name.
function viewFilterBody(body,parameters,clone){
 const allowed=new Set(["name","type","context","config","description",...(clone?["is_clone"]:[])]);
 const keys=Object.keys(body);
 if(!["name","type","context","config"].every(key=>keys.includes(key))||!keys.every(key=>allowed.has(key)))return false;
 if(clone&&body.is_clone!==true)return false;
 if(body.name!==parameters.name||!text(body.type,256)||!text(body.context,256)||!plain(body.config))return false;
 return !Object.hasOwn(body,"description")||typeof body.description==="string"&&body.description.length<=65536;
}
export const viewFilterRenameBody=(body,parameters)=>viewFilterBody(body,parameters,false);
export const viewFilterCloneBody=(body,parameters)=>viewFilterBody(body,parameters,true);

// Dashboard rename keeps every chart and layout and changes only the name and title.
export function dashboardRenameBody(body,parameters){
 if(Object.keys(body).length!==2||!Object.hasOwn(body,"name")||!Object.hasOwn(body,"data"))return false;
 return typeof parameters.name==="string"&&body.name===parameters.name.trim()&&plain(body.data)&&
  body.data.id===parameters.id&&body.data.title===body.name&&Array.isArray(body.data.charts);
}

// Sensor Profile assignment to one sensor.
export function sensorAssignmentBody(body,parameters){
 if(Object.keys(body).length!==2||!Object.hasOwn(body,"policy_grp")||!Array.isArray(body.entities)||body.entities.length!==1)
  return false;
 const [entity]=body.entities,{assignment,id}=parameters;
 if(!plain(entity)||Object.keys(entity).length!==3||!plain(entity.data)||Object.keys(entity.data).length!==3)return false;
 return body.policy_grp===assignment.policy_group&&entity.engid===id&&text(entity.name)&&
  identifier.test(entity.data.cust_id)&&entity.data.sifter_policy_id===assignment.profile_id&&
  entity.data.sifter_policy===assignment.policy_group;
}

// Detection Profile rename echoes the settings observed for that exact profile.
export function detectionProfileRenameBody(body,{id,name}){
 const keys=["_id","profile_id","name","settings"];
 return Object.keys(body).length===keys.length&&keys.every(key=>Object.hasOwn(body,key))&&
  body._id===id&&body.profile_id===id&&identifier.test(id)&&body.name===name.trim()&&plain(body.settings);
}

export function detectionPreferenceBody(body,{id,preference,mode}){
 const prefs=body.settings?.new_detection_preference;
 if(!text(body.name)||!detectionProfileRenameBody(body,{id,name:body.name})||!plain(prefs)||
    !["ml","3rd party","tier1","tier2","experimental"].includes(preference))return false;
 const selected=["ml","3rd party"].includes(preference)?prefs:prefs.rule;
 return plain(selected)&&Object.hasOwn(selected,preference)&&selected[preference]===mode&&
  ["on","silent","off"].includes(mode);
}

export function dhcpLeaseBody(body,{value}){
 const keys=["key","cust_id","val_num"];
 return Object.keys(body).length===keys.length&&keys.every(key=>Object.hasOwn(body,key))&&
  body.key==="dhcp_lease_period"&&typeof body.cust_id==="string"&&identifier.test(body.cust_id)&&
  Number.isFinite(value)&&body.val_num===value;
}

export function logSourceCreateBody(body,parameters){
 const fields=["ingestion_port","parser_port","parser_port_name","tls","udp"];
 const keys=["_id","cust_id","addresses",...fields];
 return Object.keys(body).length===keys.length&&keys.every(key=>Object.hasOwn(body,key))&&
  body._id===""&&typeof body.cust_id==="string"&&identifier.test(body.cust_id)&&
  fields.every(key=>body[key]===parameters[key])&&Array.isArray(body.addresses)&&
  body.addresses.length===parameters.addresses.length&&body.addresses.every((item,index)=>item===parameters.addresses[index]);
}

// Rebuild the inactive watcher definition. Arbitrary queries, actions and tenant fan-out have no permit.
export function inactiveAthBody(body,parameters,owner){
 const {name,query_id,interval_minutes,minimum_hits}=parameters;
 const {cust_id}=body;
 if(typeof cust_id!=="string"||!identifier.test(cust_id))return false;
 const interval=interval_minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}";
 const conf={
  input:{search:{indices:["aella-ser-*"],reference:query_id,aggs:{},
   time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
  trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:minimum_hits}}},
  actions:{},metadata:{name,query_id,interval:{type:"m",value:interval_minutes},actions:{}}
 };
 const expected={name,conf:JSON.stringify(conf),cust_id,tenants:[cust_id],tenant_grps:[],per_tenant:false,active:false,
  ...(owner===undefined?{}:{created_user:owner})};
 return JSON.stringify(body)===JSON.stringify(expected);
}
