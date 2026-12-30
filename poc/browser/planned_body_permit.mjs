// Permit exactly one native write whose body depends on the native preflight.
// The browser first returns the body it would send (a plan). That plan is checked
// against the validated request fields, bound to a per-call marker in the relay,
// and the browser must then send the identical bytes once. A changed body, a second
// attempt or a page-originated copy has no permit and never leaves the relay.
import {randomUUID} from "node:crypto";
import {isDeepStrictEqual} from "node:util";
import {readFileSync} from "node:fs";

const countryNames=JSON.parse(readFileSync(new URL("./custom_geo_countries.json",import.meta.url),"utf8")).countries;
const countryCodes=Object.freeze(Object.fromEntries(Object.entries(countryNames).map(([code,name])=>[name,code])));

const identifier=/^[A-Za-z0-9_-]{1,128}$/u;
const maxWire=262144;
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
const text=(value,max=256)=>typeof value==="string"&&value.length>0&&Buffer.byteLength(value)<=max&&
 !/[\x00-\x1f\x7f-\x9f]/u.test(value);

export function createPlannedBodyPermit(gate,generation,{method,path,accept,tenantQuery=false,singleEntry=false}){
 return async(parameters,run)=>{
  const epoch=generation();
  if(epoch===null)return {status:"AUTH_REQUIRED"};
  const plan=await run(null,true);
  if(plan?.status!=="NATIVE_PLAN")return plan;
  const body=plan.data?.body;
  if(!plain(body)||!accept(body,parameters,plan.data))return {status:"UPSTREAM_ERROR"};
  const wire=JSON.stringify(singleEntry?[body]:body);
  if(wire.length>maxWire)return {status:"UPSTREAM_ERROR"};
  // A tenant-scoped URL carries the session tenant the browser planned with; only a plain identifier can enter it.
  const tenant=plan.data?.tenant;
  if(tenantQuery&&(typeof tenant!=="string"||!identifier.test(tenant)))return {status:"UPSTREAM_ERROR"};
  if(generation()!==epoch)return {status:"AUTH_REQUIRED"};
  const nativeEffect=randomUUID();
  const revoke=gate.grant({method,path,...(tenantQuery?{search:"?cust_id="+tenant}:{}),body:wire,nativeEffect});
  try{return await run(nativeEffect,false,plan.data);}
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

// Log Filter creation: the saved content is the exact serialization of the requested source and rules.
export function logFilterCreateBody(body,parameters){
 if(Object.keys(body).length!==3||!["name","cust_id","content"].every(key=>Object.hasOwn(body,key)))return false;
 if(typeof parameters.name!=="string"||body.name!==parameters.name.trim()||typeof parameters.cust_id!=="string"||
    body.cust_id!==parameters.cust_id||!identifier.test(body.cust_id)||body.cust_id==="all-tenants"||
    typeof body.content!=="string"||Buffer.byteLength(body.content)>200000||!Array.isArray(parameters.rules))return false;
 const fields=new Set(),entries=[];
 for(const rule of parameters.rules){
  if(!plain(rule)||typeof rule.field!=="string"||rule.field==="__proto__"||fields.has(rule.field))return false;
  fields.add(rule.field);
  entries.push([rule.field,{type:rule.type,op:rule.op,value:["exists","does not exist"].includes(rule.op)?"":rule.value}]);
 }
 const source=parameters.source;
 if(source!==null&&(!plain(source)||typeof source.value!=="string"||typeof source.label!=="string"))return false;
 return body.content===JSON.stringify({dev_type:source?.value??"",dev_type_label:source?.label??"",rules:Object.fromEntries(entries)});
}

// Custom Application Group create/update: exactly the requested name (trimmed), tenant and application list.
export function trafficGroupBody(body,parameters){
 if(Object.keys(body).length!==3||!["name","cust_id","apps"].every(key=>Object.hasOwn(body,key)))return false;
 return typeof parameters.name==="string"&&body.name===parameters.name.trim()&&body.cust_id===parameters.cust_id&&
  identifier.test(body.cust_id)&&body.cust_id!=="all-tenants"&&Array.isArray(body.apps)&&Array.isArray(parameters.apps)&&
  isDeepStrictEqual(body.apps,parameters.apps);
}

// Custom Application create: the request fields as given, with the trimmed name.
export function trafficApplicationCreateBody(body,parameters){
 return typeof parameters.app_name==="string"&&identifier.test(body.cust_id)&&body.cust_id!=="all-tenants"&&
  isDeepStrictEqual(body,{...parameters,app_name:parameters.app_name.trim()});
}

// Custom Application update: tenant plus the requested criteria; an omitted source defaults to "any".
export function trafficApplicationUpdateBody(body,parameters){
 const criteria=parameters.criteria;
 return plain(criteria)&&identifier.test(body.cust_id)&&body.cust_id!=="all-tenants"&&body.cust_id===parameters.cust_id&&
  isDeepStrictEqual(body,{cust_id:parameters.cust_id,...criteria,src_ip:criteria.src_ip??"any"});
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

// Rebuild the actionless watcher definition. Active-state changes are private, explicit and pinned; creation remains inactive.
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
 const activation=parameters.expected_definition?.activation;
 if(activation!==undefined&&(owner!==undefined||typeof activation.expected_active!=="boolean"||
    typeof activation.desired_active!=="boolean"||parameters.expected_definition.name!==name||
    parameters.expected_definition.minimum_hits!==minimum_hits||parameters.expected_definition.query_id!==query_id||
    parameters.expected_minutes!==interval_minutes))return false;
 const expected={name,conf:JSON.stringify(conf),cust_id,tenants:[cust_id],tenant_grps:[],per_tenant:false,active:activation?.desired_active??false,
  ...(owner===undefined?{}:{created_user:owner})};
 return JSON.stringify(body)===JSON.stringify(expected);
}

export function privateIpRangesBody(body,{cidr},{before}){
 if(!Array.isArray(before)||before.some(value=>typeof value!=="string")||
    new Set(before).size!==before.length||Object.keys(body).length!==1||
    !Array.isArray(body.upsert)||body.upsert.length!==1)return false;
 const [entry]=body.upsert;
 if(!plain(entry)||Object.keys(entry).length!==2||typeof entry.cust_id!=="string"||
    !identifier.test(entry.cust_id)||!Array.isArray(entry.cidr))return false;
 const merged=[...new Set([...before,...cidr])];
 return merged.length>before.length&&entry.cidr.length===merged.length&&
  merged.every((value,index)=>value===entry.cidr[index]);
}

export function sensorIdsNetworkBody(body,parameters,{before}){
 if(!plain(before)||body.id!==parameters.id||typeof body.cust_id!=="string"||!identifier.test(body.cust_id)||
    typeof body.dev_conf!=="string"||typeof before.dev_conf!=="string"||
    !isDeepStrictEqual({...body,dev_conf:before.dev_conf},before))return false;
 let prior,after;
 try{prior=JSON.parse(before.dev_conf);after=JSON.parse(body.dev_conf);}catch{return false;}
 if(!plain(prior)||!plain(after)||!plain(prior.ipport_groups??{})||
    prior.tenable?.is_linking_key_configured||prior.tenable?.linking_key!==undefined)return false;
 const desired={...prior,ipport_groups:{...prior.ipport_groups}};
 const privateRanges=["192.168.0.0/16","10.0.0.0/8","172.16.0.0/12","169.254.0.0/16"];
 for(const [selection,field] of [["home","HOME_NET"],["external","EXTERNAL_NET"]]){
  const from=parameters.expected[selection],to=parameters.networks[selection];
  if(from.mode===to.mode&&from.cidrs.length===to.cidrs.length&&from.cidrs.every(range=>to.cidrs.includes(range)))continue;
  const negate=to.mode==="public"?"!":"",ranges=to.mode==="specific"?to.cidrs:privateRanges;
  desired.ipport_groups[field]=to.mode==="any"?"any":negate+"["+ranges.join(",").replaceAll("/","\\/")+"]";
 }
 return isDeepStrictEqual(after,desired);
}

export function adIntervalBody(body,{expected_minutes,interval_minutes},{before}){
 if(!plain(before)||body.type!=="ad"||body.is_collect!==true||body.is_respond!==false||
    typeof body.cust_id!=="string"||!identifier.test(body.cust_id)||typeof before.conf!=="string"||
    !isDeepStrictEqual({...body,conf:before.conf},before))return false;
 let conf;
 try{conf=JSON.parse(before.conf);}catch{return false;}
 if(!plain(conf)||![expected_minutes,String(expected_minutes)].includes(conf.interval))return false;
 return body.conf===JSON.stringify({...conf,interval:interval_minutes});
}

export function logSourceParserBody(body,{id,parser_port,parser_port_name}){
 const keys=["_id","cust_id","addresses","ingestion_port","tls","udp","parser_port","parser_port_name"];
 return Object.keys(body).length===keys.length&&keys.every(key=>Object.hasOwn(body,key))&&
  body._id===id&&typeof body.cust_id==="string"&&identifier.test(body.cust_id)&&
  Array.isArray(body.addresses)&&body.addresses.length>0&&body.addresses.every(address=>typeof address==="string"&&address)&&
  new Set(body.addresses).size===body.addresses.length&&[443,514,6514].includes(body.ingestion_port)&&
  typeof body.tls==="boolean"&&typeof body.udp==="boolean"&&body.parser_port===parser_port&&body.parser_port_name===parser_port_name;
}

const geoCode=name=>name===""?"":Object.hasOwn(countryCodes,name)?countryCodes[name]:undefined;
const geoEntry=body=>plain(body)&&Object.keys(body).length===1&&Array.isArray(body.upsert)&&body.upsert.length===1&&
 plain(body.upsert[0])&&typeof body.upsert[0].cust_id==="string"&&identifier.test(body.upsert[0].cust_id)?body.upsert[0]:null;

export function customGeoCreateBody(body,parameters,{before}){
 const entry=geoEntry(body);
 if(!entry||before!==null)return false;
 const code=geoCode(parameters.countryName??"");
 if(code===undefined||(Object.hasOwn(parameters,"countryCode")&&parameters.countryCode!==code))return false;
 return isDeepStrictEqual(entry,{countryName:"",countryCode:"",city:"",region:"",...parameters,countryCode:code,
  latitude:String(parameters.latitude),longitude:String(parameters.longitude),cust_id:entry.cust_id});
}

export function customGeoUpdateBody(body,parameters,{before}){
 const entry=geoEntry(body);
 if(!entry||!plain(before)||typeof before.ip!=="string"||before.cust_id!==entry.cust_id||
    Number(before.latitude)!==parameters.expected_latitude||Number(before.longitude)!==parameters.expected_longitude)return false;
 const expected={ip:before.ip,latitude:String(parameters.latitude),longitude:String(parameters.longitude)};
 for(const field of ["countryName","countryCode","city","region"]){
  if(!Object.hasOwn(before,field))continue;
  if(typeof before[field]!=="string")return false;
  expected[field]=before[field];
 }
 const labels=parameters.labels;
 if(labels!==undefined){
  Object.assign(expected,labels);
  if(Object.hasOwn(labels,"countryName")){
   const code=geoCode(labels.countryName);
   if(code===undefined)return false;
   expected.countryCode=code;
  }
 }
 expected.cust_id=entry.cust_id;
 return isDeepStrictEqual(entry,expected);
}

export function dnsTrackingBody(body,{domains},{before}){
 if(!Array.isArray(before)||before.some(value=>typeof value!=="string")||new Set(before).size!==before.length||
    Object.keys(body).length!==1||!Array.isArray(body.upsert)||body.upsert.length!==1)return false;
 const [entry]=body.upsert;
 if(!plain(entry)||Object.keys(entry).length!==2||typeof entry.cust_id!=="string"||!identifier.test(entry.cust_id)||
    !Array.isArray(entry.domains))return false;
 const merged=[...new Set([...before,...domains])];
 return merged.length>before.length&&isDeepStrictEqual(entry.domains,merged);
}

// Independent of the evaluator: the only Root-selected ATH body Node will permit.
export const selectedAthAlert=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype&&
 Reflect.ownKeys(value).length===3&&typeof value.type==="string"&&/^[A-Za-z0-9_]{1,128}$/u.test(value.type)&&
 [value.fidelity,value.severity].every(n=>Number.isSafeInteger(n)&&n>=1&&n<=100);
// Where the playbook looks. Without a word about it that is the Alerts, as before.
export const athDataSource=value=>value===undefined||Array.isArray(value)&&value.length>0&&value.length<=8&&new Set(value).size===value.length&&
 value.every(name=>typeof name==="string"&&/^aella-[a-z0-9_]{2,32}-\*$/u.test(name));
export function selectedAthBody(body,parameters,owner){
 const {name,query_id,interval_minutes,minimum_hits,selected_tenant_id,alert,data_source}=parameters;
 if(!athDataSource(data_source)||!identifier.test(selected_tenant_id)||!selectedAthAlert(alert)||typeof owner!=="string"||!owner)return false;
 const condition="ReachCondition00000000001",action="ReachAction00000000000001",label="TotalHits";
 const source="def list = ctx.payload.hits.hits; return [ 'filtered': list, 'filtered_total': list.length];";
 const interval=interval_minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}";
 const conf={
  metadata:{name,aggs:"[]",additionalExtractedFields:{},conditions:JSON.stringify({[condition]:{name:label,type:"compare_value",
   condition_list_key:null,condition_list_name:"",condition_list_path_root:"",condition_list_path_branch:"",
   condition_value_path:"hits.total.value",condition_transform:source,input_value:minimum_hits,input_list_type:"some",
   input_comparator:"gte",input_value_type:"long"}}),actions:{[action]:label},firewall:"[]",slack:"[]",
   interval:{type:"m",value:interval_minutes},query_id},
  trigger:{schedule:{interval},timezone:"UTC"},
  input:{search:{reference:query_id,time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}},
   indices:data_source??["aella-ser-*"],aggs:{}}},
  condition:{always:{}},
  actions:{[action]:{condition:{compare:{"ctx.payload.hits.total.value":{gte:minimum_hits}}},
   event:{name:alert.type,event_combine:false,event_fidelity:alert.fidelity,event_severity:alert.severity,event_source:"playbook"},
   deduplication:{deduplicate:true,default_config:true,time_window:"5m",add_to_incident:false,whitelist_fields:[]},
   transform:{script:{source}}}}
 };
 return JSON.stringify(body)===JSON.stringify({active:false,name,
  description:"Created by DataRelay Reach. Inactive until a person enables it.",cust_id:selected_tenant_id,
  tenants:[selected_tenant_id],tenant_grps:[],per_tenant:false,conf:JSON.stringify(conf),created_user:owner});
}
