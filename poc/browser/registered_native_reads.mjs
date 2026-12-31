// Optional native carrier in the existing registered browser. Public reads remain read-only.
import {rosterOperation,rosterInput,rosterAnswer} from "./tenant_roster.mjs";
import {createHash,randomUUID} from "node:crypto";
import {isDeepStrictEqual} from "node:util";
import {browserRead,buildDigest,createReadProof,countryCodes} from "./read_catalog.mjs";
import {approvedBuildsFor} from "./build_policy.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createPublicNativeDispatcher,nativeOperationRegistry} from "../mcp/public_native_operations.mjs";
import Ajv from "ajv";
import {composeReadEngines} from "../native-api/read_engines.mjs";
import {collectNativeEvents} from "../native-api/collector.mjs";
import {socReadRegistry,reportWindows,splitReportWindow,summarizeEventWindows,retainedTimeline,summarizeCasePages} from "../native-api/soc_reads.mjs";
import {athReadRegistry} from "../native-api/ath_reads.mjs";
import {inactiveAthBody,savedQueryCreateBody,selectedAthAlert,selectedAthBody} from "./planned_body_permit.mjs";
import {changeInput,changeNeeds,changeOperation,changePlan,changeReconcile,changeRecovery,changeWitnessed,deriveChange,objectChangePage} from "./object_change.mjs";
import {lookupInput,lookupOperation,lookupPage,lookupValid} from "./native_lookup.mjs";
import {compileCreationQuery,verifyCreationQuery,compileHistoricalQuery} from "../native-api/query_creation_profiles.mjs";

const {createAthReadEngine,createQueryReadEngine,createSocReadEngine}=composeReadEngines(Ajv);

const allowed=new Set(["query.saved.test","ath.query.preview"]);
const planOperation="internal.ath.schedule.plan",recoveryOperation="internal.ath.schedule.reconcile";
const manualPlanOperation="internal.ath.manual.plan",manualOperation="ath.run.manual";
const commentPlanOperation="internal.soc.case_comment.plan",commentOperation="case.comment.create",commentReconcile="internal.soc.case_comment.reconcile";
const trafficOperation="traffic.configuration.update",trafficInspect="internal.config.traffic.inspect",trafficPlan="internal.config.traffic.plan",trafficReconcile="internal.config.traffic.reconcile";
const enrichmentOperation="enrichment.list.update",enrichmentInspect="internal.config.enrichment.inspect",enrichmentPlan="internal.config.enrichment.plan",enrichmentReconcile="internal.config.enrichment.reconcile";
const detectionOperation="detection.profile.configuration.update",detectionInspect="internal.config.detection.inspect",detectionPlan="internal.config.detection.plan",detectionReconcile="internal.config.detection.reconcile";
const receiverOperation="receiver.configuration.update",receiverInspect="internal.config.receiver.inspect",receiverPlan="internal.config.receiver.plan",receiverReconcile="internal.config.receiver.reconcile";
const connectorOperation="connector.configuration.update",connectorInspect="internal.config.connector.inspect",connectorPlan="internal.config.connector.plan",connectorReconcile="internal.config.connector.reconcile";
const profileOperation="sensor.profile.configuration.update",profileInspect="internal.config.sensor_profile.inspect",profilePlan="internal.config.sensor_profile.plan",profileReconcile="internal.config.sensor_profile.reconcile";
const logSourceOperation="log_source.routing.update",logSourceInspect="internal.config.log_source.inspect",logSourcePlan="internal.config.log_source.plan",logSourceReconcile="internal.config.log_source.reconcile";
const sensorOperation="sensor.profile.assign",sensorPlan="internal.config.sensor_assignment.plan",sensorReconcile="internal.config.sensor_assignment.reconcile";
const watchlistOperation="watchlist.definition.update",watchlistInspect="internal.config.watchlist.inspect",watchlistPlan="internal.config.watchlist.plan",watchlistReconcile="internal.config.watchlist.reconcile";
const renameOperation="query.saved.rename",renamePlan="internal.query.rename.plan",renameReconcile="internal.query.rename.reconcile";
const creationOperations=Object.freeze({"internal.ath.create.plan":"ath.definition.create","internal.query.create.plan":"query.saved.create","internal.config.detection.create.plan":"detection.profile.create"});
const creationReconciliations=Object.freeze({"internal.ath.create.reconcile":"ath.definition.create","internal.query.create.reconcile":"query.saved.create","internal.config.detection.create.reconcile":"detection.profile.create"});
const creationPath=id=>id==="ath.definition.create"?"/api/alert_watchers":id==="query.saved.create"?"/api/queries":id==="detection.profile.create"?"/api/dms/profile":null;
function creationScope(id,scope,mode,assigned_id){
 return {mode,build_revision:scope.build_revision,tenant_id:scope.tenant_id,organization_id:scope.organization_id,
   ...(mode==="reconcile"?{assigned_id}:{})};
}
function detectionCreationScope(scope,mode,assigned_id){
 return {mode,...(mode==="plan"?{}:{build_revision:scope.build_revision,organization_id:scope.organization_id}),
   ...(mode==="reconcile"?{assigned_id}:{})};
}
function creationInput(id,value){
 if(id==="detection.profile.create")return plain(value)&&Reflect.ownKeys(value).length===1&&detectionName(value.name)?Object.freeze(structuredClone(value)):null;
 const ath=id==="ath.definition.create";
 if(!ath&&plain(value)&&Object.hasOwn(value,"expression"))
  return compileCreationQuery(value,buildDigest)?Object.freeze(structuredClone(value)):null;
 const clone=ath&&plain(value)&&Object.hasOwn(value,"clone_source");
 // A Root-selected tenant and its one Custom Alert action are admitted only together.
 const selected=ath&&!clone&&plain(value)&&(Object.hasOwn(value,"selected_tenant_id")||Object.hasOwn(value,"alert"));
 const keys=ath?["name","query_id","interval_minutes","minimum_hits",...(clone?["clone_source"]:selected?["selected_tenant_id","alert",...(Object.hasOwn(value,"data_source")?["data_source"]:[])]:[])]:["name","event_type"];
 if(!plain(value)||Reflect.ownKeys(value).length!==keys.length||!keys.every(k=>Object.hasOwn(value,k))||
    typeof value.name!=="string"||!value.name.trim()||value.name!==value.name.trim()||
    Buffer.byteLength(value.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value.name))return null;
 if(ath){
  if(!identifier(value.query_id)||![value.interval_minutes,value.minimum_hits].every(n=>Number.isSafeInteger(n)&&n>0))return null;
  if(selected&&(!receiverTenant(value.selected_tenant_id)||!selectedAthAlert(value.alert)||value.interval_minutes>10080||
     !/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,127}$/u.test(value.name)))return null;
  if(clone){
   const s=value.clone_source;
   if(!plain(s)||Reflect.ownKeys(s).length!==3||!["id","name","revision"].every(k=>Object.hasOwn(s,k))||
      !identifier(s.id)||!hex(s.revision)||typeof s.name!=="string"||!s.name.trim()||s.name!==s.name.trim()||
      Buffer.byteLength(s.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(s.name)||s.name===value.name)return null;
  }
 }else if(!/^[A-Za-z0-9_. -]+$/u.test(value.name)||typeof value.event_type!=="string"||
    !value.event_type.trim()||Buffer.byteLength(value.event_type)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value.event_type))return null;
 return Object.freeze(structuredClone(value));
}
const hex=value=>typeof value==="string"&&/^[a-f0-9]{64}$/u.test(value);
const identifier=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(value);
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
// Private, upstream-verified scope; never accepted from an MCP caller.
const nativeScope=value=>hex(value?.build_revision)&&identifier(value?.tenant_id)&&
 typeof value?.organization_id==="string"&&value.organization_id.length>0&&value.organization_id.length<=256&&
 !/[\x00-\x1f\x7f-\x9f]/u.test(value.organization_id);
// All inventory schema keys are fixed ASCII. Match Core's sorted JSON
// encoding; any representation disagreement fails closed.
const canonicalInventory=v=>Array.isArray(v)?v.map(canonicalInventory):plain(v)?
 Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonicalInventory(v[k])])):v;
const inventoryDigest=v=>createHash("sha256").update(JSON.stringify(canonicalInventory(v))).digest("hex");
function commentInput(p){
 const keys=["id","comment","selected_tenant_id","relation_revision","analysis_sha256","inventory_sha256"];
 return plain(p)&&Reflect.ownKeys(p).length===keys.length&&keys.every(k=>Object.hasOwn(p,k))&&
   identifier(p.id)&&identifier(p.selected_tenant_id)&&!["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())&&
   [p.relation_revision,p.analysis_sha256,p.inventory_sha256].every(hex)&&typeof p.comment==="string"&&
   Buffer.byteLength(p.comment)<=4000&&!/[\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(p.comment)&&
   p.comment.startsWith("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: "+p.analysis_sha256+"\n")?
   Object.freeze(structuredClone(p)):null;
}
const commentScope=(p,d,mode,assigned_id)=>({mode,tenant_id:p.selected_tenant_id,analysis_sha256:p.analysis_sha256,relation_revision:p.relation_revision,
 build_revision:d.build_revision,organization_id:d.organization_id,case_revision:d.case_revision,comments_revision:d.comments_revision,
 ...(mode==="reconcile"?{assigned_id}:{})});
const watchlistName=v=>typeof v==="string"&&v.length<=256&&v.trim()===v&&/^[A-Za-z0-9 _.()-]+$/.test(v);
const watchlistType=v=>["number","string","ip","date"].includes(v);
const watchlistValues=(type,v)=>Array.isArray(v)&&v.length>0&&v.length<=2000&&new Set(v).size===v.length&&
 Buffer.byteLength(JSON.stringify(v))<=8192&&v.every(x=>type==="number"?Number.isFinite(x)&&Math.abs(x)<=Number.MAX_SAFE_INTEGER:
  typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x));
const profileRef=v=>plain(v)&&Reflect.ownKeys(v).length===2&&identifier(v.profile_id)&&
 typeof v.policy_group==="string"&&v.policy_group.trim().length>0&&Buffer.byteLength(v.policy_group)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v.policy_group);
const sensorInput=p=>plain(p)&&Reflect.ownKeys(p).length===3&&identifier(p.id)&&profileRef(p.expected)&&profileRef(p.assignment)&&!isDeepStrictEqual(p.expected,p.assignment);
function sensorPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||![d.definition_revision,d.desired_revision,d.profile_revision].every(hex)||
   d.definition_revision===d.desired_revision||!plain(d.body)||!Array.isArray(d.body.entities)||d.body.entities.length!==1)return false;
 const hostname=d.body.entities[0]?.name;
 if(typeof hostname!=="string"||!hostname||Buffer.byteLength(hostname)>256||/[\x00-\x1f\x7f-\x9f]/u.test(hostname))return false;
 const base={id:p.id,hostname,tenant_id:d.tenant_id,organization_id:d.organization_id};
 return inventoryDigest({...base,...p.expected})===d.definition_revision&&inventoryDigest({...base,...p.assignment})===d.desired_revision&&
  isDeepStrictEqual(d.body,{policy_grp:p.assignment.policy_group,entities:[{engid:p.id,name:hostname,data:{cust_id:d.tenant_id,
   sifter_policy_id:p.assignment.profile_id,sifter_policy:p.assignment.policy_group}}]});
}
const routeName=v=>typeof v==="string"&&v.trim().length>0&&Buffer.byteLength(v)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
const parserPort=v=>Number.isInteger(v)&&v>=1&&v<=65535;
const sourceIp=v=>{
 if(typeof v!=="string"||!/^[0-9a-f.:]+$/i.test(v))return null;
 if(v.includes(":")){try{return new URL("http://["+v+"]/").hostname;}catch{return null;}}
 const a=v.split(".");return a.length===4&&a.every(x=>/^(0|[1-9][0-9]{0,2})$/.test(x)&&Number(x)<=255)?v:null;
};
const routeAddresses=v=>Array.isArray(v)&&v.length>=1&&v.length<=128&&v.every(routeName)&&new Set(v).size===v.length;
const profileKinds=Object.freeze({ids_networks:["sensor.ids.networks.update","networks"],buffering:["sensor.profile.buffering.update","sizes"],
 log_forwarder:["sensor.profile.log_forwarder.update","settings"],traffic_filter:["sensor.profile.traffic_filter.update","settings"],
 network_tuning:["sensor.profile.network_tuning.update","settings"],log_filters:["sensor.profile.log_filters.update","filter_ids"],
 forwarding:["sensor.profile.forwarding.update","settings"]});
const trafficKinds=["application","group"];
const trafficApps=v=>Array.isArray(v)&&v.length>0&&v.length<=256&&v.every(x=>typeof x==="string"&&/^[0-9]{1,20}$/.test(x))&&new Set(v).size===v.length;
function trafficCriteria(v){
 if(!plain(v)||!["http","https","tcp","udp","any"].includes(v.proto)||typeof v.is_src!=="boolean")return false;
 const attr=["http","https"].includes(v.proto),required=["proto","is_src","dst_ip","dst_port"],optional=["src_ip",...(attr?["attribute","operate","pattern"]:[])];
 const range=x=>x==="any"||typeof x==="string"&&/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/.test(x)&&x.split("/")[0].split(".").every(n=>Number(n)<=255);
 if(!required.every(k=>Object.hasOwn(v,k))||Reflect.ownKeys(v).some(k=>![...required,...optional].includes(k))||
  !range(v.dst_ip)||!range(v.src_ip??"any")||!(v.dst_port==="any"||typeof v.dst_port==="string"&&/^[1-9][0-9]{0,4}$/.test(v.dst_port)&&Number(v.dst_port)<=65535))return false;
 return attr?(v.proto==="http"?["server","uri"]:["common_name","server_name"]).includes(v.attribute)&&
  ["contains","begins_with","ends_with"].includes(v.operate)&&routeName(v.pattern)&&v.dst_ip==="any"&&v.dst_port==="any"&&(v.src_ip??"any")==="any"&&!v.is_src:
  v.dst_ip!=="any"||v.dst_port!=="any"||(v.src_ip??"any")!=="any";
}
function trafficInput(p){
 if(!plain(p)||!trafficKinds.includes(p.kind)||!identifier(p.id)||!receiverTenant(p.cust_id))return null;
 if(p.kind==="group"){
  return Reflect.ownKeys(p).length===6&&routeName(p.name)&&p.name.trim()===p.name&&trafficApps(p.apps)&&plain(p.expected)&&Reflect.ownKeys(p.expected).length===2&&
    routeName(p.expected.name)&&trafficApps(p.expected.apps)?Object.freeze(structuredClone(p)):null;
 }
 return Reflect.ownKeys(p).length===5&&trafficCriteria(p.expected)&&trafficCriteria(p.criteria)?Object.freeze(structuredClone(p)):null;
}
function trafficPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||d.tenant_id!==p.cust_id||
  ![d.definition_revision,d.desired_revision].every(hex)||d.definition_revision===d.desired_revision||!plain(d.before)||!plain(d.body))return false;
 const b=d.before,base={id:p.id,kind:p.kind,tenant_id:d.tenant_id,organization_id:d.organization_id,in_use:[]};
 let desired,body;
 if(p.kind==="group"){
  if(!isDeepStrictEqual(b,{...base,name:p.expected.name,apps:[...p.expected.apps].sort(),system:false}))return false;
  desired={...b,name:p.name,apps:[...p.apps].sort()};body={name:p.name,cust_id:p.cust_id,apps:p.apps};
 }else{
  const normalize=v=>({...v,src_ip:v.src_ip??"any"});
  if(!routeName(b.app_name)||!Number.isSafeInteger(b.app_id)||b.app_id<1||
    !isDeepStrictEqual(b,{...base,app_name:b.app_name,app_id:b.app_id,criteria:normalize(p.expected)}))return false;
  desired={...b,criteria:normalize(p.criteria)};body={cust_id:p.cust_id,...normalize(p.criteria)};
 }
 return inventoryDigest(b)===d.definition_revision&&inventoryDigest(desired)===d.desired_revision&&isDeepStrictEqual(body,d.body);
}
function trafficEvaluator(p,mode,scope={}){
 const {kind,...parameters}=p;
 return {op:{id:kind==="group"?"traffic.group.update":"traffic.application.update",path:kind==="group"?"/api/traffic_filter_tags":"/api/user_apps",method:"PUT"},
  parameters:mode==="inspect"?{id:p.id,cust_id:p.cust_id}:parameters,nativeTrafficConfig:{mode,...scope}};
}
const enrichmentIds=["private-ip-ranges","dns-tracking","custom-geo"];
const enrichmentField=id=>id==="private-ip-ranges"?"cidr":"domains";
function enrichmentValues(id,v,allowEmpty=false){
 const valid=id==="private-ip-ranges"?s=>typeof s==="string"&&/^\d{1,3}(?:\.\d{1,3}){3}\/(?:[0-9]|[12][0-9]|3[0-2])$/.test(s)&&
    s.split("/")[0].split(".").every(x=>String(Number(x))===x&&Number(x)<=255):
   s=>typeof s==="string"&&s.length>0&&s.replace(/\.$/,"").length<=253&&
    s.replace(/\.$/,"").split(".").every(x=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(x));
 return Array.isArray(v)&&(allowEmpty||v.length>0)&&v.length<=256&&v.every(valid)&&new Set(v).size===v.length&&Buffer.byteLength(JSON.stringify(v))<=10000;
}
const geoLabels=["countryName","countryCode","city","region"];
const geoLabel=v=>typeof v==="string"&&Buffer.byteLength(v)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
const geoCoord=(v,limit)=>typeof v==="number"&&Number.isFinite(v)&&Math.abs(v)<=limit;
const geoCode=n=>n===""?"":Object.hasOwn(countryCodes,n)?countryCodes[n]:undefined;
function geoInput(p){
 if(!plain(p)||p.id!=="custom-geo"||!sourceIp(p.ip)||!geoCoord(p.latitude,90)||!geoCoord(p.longitude,180))return false;
 const base=["id","kind","ip","latitude","longitude"];
 if(p.kind==="create"){
  const code=geoCode(p.countryName??"");
  return code!==undefined&&Reflect.ownKeys(p).every(k=>[...base,...geoLabels].includes(k))&&
   geoLabels.every(k=>!Object.hasOwn(p,k)||geoLabel(p[k]))&&(!Object.hasOwn(p,"countryCode")||p.countryCode===code);
 }
 if(p.kind!=="update"||!geoCoord(p.expected_latitude,90)||!geoCoord(p.expected_longitude,180)||
   !Reflect.ownKeys(p).every(k=>[...base,"expected_latitude","expected_longitude","labels","expected_labels"].includes(k)))return false;
 if(!Object.hasOwn(p,"labels")&&!Object.hasOwn(p,"expected_labels"))return true;
 const l=p.labels,e=p.expected_labels;
 return plain(l)&&plain(e)&&Object.keys(l).length>0&&Object.keys(l).length===Object.keys(e).length&&
  Object.keys(l).every(k=>["countryName","city","region"].includes(k)&&geoLabel(l[k])&&geoLabel(e[k]))&&
  (!Object.hasOwn(l,"countryName")||geoCode(l.countryName)!==undefined);
}
function geoPlanValid(p,d){
 const b=d.before,old=b.record;
 if(!isDeepStrictEqual(b,{id:p.id,ip:p.ip,tenant_id:d.tenant_id,organization_id:d.organization_id,record:old}))return false;
 let record;
 if(p.kind==="create"){
  if(old!==null)return false;
  record={ip:p.ip,latitude:String(p.latitude),longitude:String(p.longitude),countryName:p.countryName??"",countryCode:geoCode(p.countryName??""),city:p.city??"",region:p.region??""};
 }else{
  if(!plain(old)||sourceIp(old.ip)!==sourceIp(p.ip)||typeof old.latitude!=="string"||!old.latitude.trim()||typeof old.longitude!=="string"||!old.longitude.trim()||
   Number(old.latitude)!==p.expected_latitude||Number(old.longitude)!==p.expected_longitude||
   Reflect.ownKeys(old).some(k=>!["ip","latitude","longitude",...geoLabels].includes(k))||
   geoLabels.some(k=>Object.hasOwn(old,k)&&!geoLabel(old[k])))return false;
  const l=p.labels??{},e=p.expected_labels??{};
  if(Object.keys(l).some(k=>(old[k]??"")!==e[k])||
    (Object.hasOwn(l,"countryName")&&l.countryName===e.countryName&&(old.countryCode??"")!==geoCode(l.countryName)))return false;
  record={...old,latitude:String(p.latitude),longitude:String(p.longitude),...l};
  if(Object.hasOwn(l,"countryName"))record.countryCode=geoCode(l.countryName);
 }
 return inventoryDigest(b)===d.definition_revision&&inventoryDigest({...b,record})===d.desired_revision&&
   isDeepStrictEqual(d.body,{upsert:[{...record,cust_id:d.tenant_id}]});
}
function enrichmentInput(p){
 if(p?.id==="custom-geo")return geoInput(p)?Object.freeze(structuredClone(p)):null;
 return plain(p)&&Reflect.ownKeys(p).length===2&&enrichmentIds.includes(p.id)&&enrichmentValues(p.id,p.values)?Object.freeze(structuredClone(p)):null;
}
function enrichmentPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||![d.definition_revision,d.desired_revision].every(hex)||
    d.definition_revision===d.desired_revision||!plain(d.before)||!plain(d.body))return false;
 if(p.id==="custom-geo")return geoPlanValid(p,d);
 const b=d.before;
 if(!isDeepStrictEqual(b,{id:p.id,tenant_id:d.tenant_id,organization_id:d.organization_id,values:b.values})||
    !enrichmentValues(p.id,b.values,true))return false;
 const merged=[...new Set([...b.values,...p.values])];
 const projection=values=>({...b,values:[...values].sort()});
 return merged.length>b.values.length&&enrichmentValues(p.id,merged)&&inventoryDigest(projection(b.values))===d.definition_revision&&
   inventoryDigest(projection(merged))===d.desired_revision&&
   isDeepStrictEqual(d.body,{upsert:[{cust_id:d.tenant_id,[enrichmentField(p.id)]:merged}]});
}
function enrichmentEvaluator(p,mode,scope={}){
 if(p.id==="custom-geo"){
  const {id,kind,...parameters}=p;
  return {op:{id:mode==="inspect"||kind==="create"?"enrichment.custom_geo.create":"enrichment.custom_geo.coordinates.update",path:"/api/enrich/custom_geo",method:"PUT"},
   parameters:mode==="inspect"?{ip:p.ip}:parameters,nativeEnrichmentConfig:{mode,...scope},countryCodes};
 }
 const ip=p.id==="private-ip-ranges";
 return {op:{id:ip?"enrichment.private_ip.add":"enrichment.dns_tracking.add",path:ip?"/api/enrich/private_ip_ranges":"/api/enrich/dns_tracking",method:"PUT"},
  parameters:mode==="inspect"?{id:p.id}:{[enrichmentField(p.id)]:p.values},nativeEnrichmentConfig:{mode,...scope}};
}
const detectionName=v=>routeName(v)&&v.trim()===v&&/^[A-Za-z0-9_ -]+$/.test(v)&&v!=="Default Profile";
function detectionInput(p){
 if(!plain(p)||!identifier(p.id))return null;
 if(p.kind==="assign"){
  const rows=p.tenants;
  return Reflect.ownKeys(p).length===3&&Array.isArray(rows)&&rows.length>0&&rows.length<=256&&
   rows.every(v=>plain(v)&&Reflect.ownKeys(v).length===2&&identifier(v.tenant_id)&&identifier(v.expected_profile_id))&&
   new Set(rows.map(v=>v.tenant_id)).size===rows.length&&rows.some(v=>v.expected_profile_id!==p.id)?Object.freeze(structuredClone(p)):null;
 }
 return (p.kind==="rename"?Reflect.ownKeys(p).length===4&&detectionName(p.name)&&detectionName(p.expected)&&p.name!==p.expected:
  p.kind==="preference"&&Reflect.ownKeys(p).length===5&&["ml","3rd party","tier1","tier2","experimental"].includes(p.preference)&&
  [p.expected,p.mode].every(v=>["on","silent","off"].includes(v))&&p.expected!==p.mode)?Object.freeze(structuredClone(p)):null;
}
function detectionWitness(d){
 return plain(d)&&Reflect.ownKeys(d).length===5&&identifier(d.id)&&hex(d.build_revision)&&hex(d.definition_revision)&&routeName(d.organization_id)&&d.propagation==="NOT_VERIFIED";
}
function detectionPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==6||!routeName(d.organization_id)||![d.build_revision,d.definition_revision,d.desired_revision].every(hex)||
   d.definition_revision===d.desired_revision||!plain(d.before)||!plain(d.body))return false;
 const b=d.before;
 if(p.kind==="assign"){
  if(Reflect.ownKeys(b).length!==2||!plain(b.profile)||!isDeepStrictEqual(b.profile,{_id:p.id,org_id:d.organization_id,name:b.profile.name,settings:b.profile.settings})||
   !routeName(b.profile.name)||!plain(b.profile.settings)||!Array.isArray(b.assignments)||b.assignments.length>256||
   !b.assignments.every(v=>plain(v)&&Reflect.ownKeys(v).length===2&&identifier(v.tenant_id)&&identifier(v.profile_id))||
   b.assignments.some((v,i)=>i>0&&b.assignments[i-1].tenant_id>=v.tenant_id)||Buffer.byteLength(JSON.stringify(b))>12000)return false;
  const desired=structuredClone(b),changes=[];
  for(const t of p.tenants){const row=desired.assignments.find(v=>v.tenant_id===t.tenant_id);
   if(!row||row.profile_id!==t.expected_profile_id)return false;
   if(row.profile_id!==p.id){row.profile_id=p.id;changes.push(t.tenant_id);}
  }
  return changes.length>0&&inventoryDigest(b)===d.definition_revision&&inventoryDigest(desired)===d.desired_revision&&
   isDeepStrictEqual(d.body,{profile_id:p.id,tenants:changes});
 }
 if(!isDeepStrictEqual(b,{_id:p.id,org_id:d.organization_id,name:b.name,tenants:b.tenants,settings:b.settings})||
  !detectionName(b.name)||!Array.isArray(b.tenants)||b.tenants.length>256||!b.tenants.every(identifier)||
  new Set(b.tenants).size!==b.tenants.length||!isDeepStrictEqual([...b.tenants].sort(),b.tenants)||!plain(b.settings)||
  Buffer.byteLength(JSON.stringify(b))>12000)return false;
 const prefs=b.settings.new_detection_preference;
 if(!plain(prefs)||!plain(prefs.rule)||![prefs.ml,prefs["3rd party"],prefs.rule.tier1,prefs.rule.tier2,prefs.rule.experimental].every(v=>["on","silent","off"].includes(v)))return false;
 const desired=structuredClone(b);
 if(p.kind==="rename"){if(b.name!==p.expected)return false;desired.name=p.name;}
 else{if(b.tenants.length)return false;const q=desired.settings.new_detection_preference;
  const group=["ml","3rd party"].includes(p.preference)?q:q.rule;
  if(group[p.preference]!==p.expected)return false;group[p.preference]=p.mode;}
 return inventoryDigest(b)===d.definition_revision&&inventoryDigest(desired)===d.desired_revision&&
  isDeepStrictEqual(d.body,{_id:p.id,profile_id:p.id,name:desired.name,settings:desired.settings});
}
function detectionEvaluator(p,mode,scope={}){
 const {kind,...parameters}=p;
 if(kind==="assign")return {op:{id:"detection.profile.assign_tenants",path:"/api/dms/profile",method:"PUT"},
  parameters:mode==="inspect"?{profile_id:p.id}:{profile_id:p.id,tenants:p.tenants},nativeDetectionConfig:{mode,...scope}};
 return {op:{id:mode==="inspect"||kind==="rename"?"detection.profile.rename":"detection.preference.update",path:"/api/dms/profile_settings",method:"PUT"},
  parameters,nativeDetectionConfig:{mode,...scope}};
}
const receiverTenant=v=>identifier(v)&&!["all","all-tenants","all_tenants","root","root_tenant"].includes(v.toLowerCase());
const receiverAddress=v=>typeof v==="string"&&v.length<=253&&/^[A-Za-z0-9.:%_-]+$/.test(v);
const receiverEndpoint=v=>plain(v)&&Reflect.ownKeys(v).length===3&&["http","https"].includes(v.transport)&&
 (Object.hasOwn(v,"data_analyzer")?routeName(v.data_analyzer)&&v.data_analyzer.trim()===v.data_analyzer&&receiverAddress(v.analyzer_address):
 receiverAddress(v.host)&&parserPort(v.port));
function receiverInput(p){
 return plain(p)&&Reflect.ownKeys(p).length===4&&identifier(p.id)&&receiverTenant(p.selected_tenant_id)&&receiverEndpoint(p.expected)&&
  receiverEndpoint(p.endpoint)&&!isDeepStrictEqual(p.expected,p.endpoint)?Object.freeze(structuredClone(p)):null;
}
function receiverPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||d.tenant_id!==p.selected_tenant_id||
   ![d.definition_revision,d.desired_revision].every(hex)||d.definition_revision===d.desired_revision||!plain(d.before)||!plain(d.body))return false;
 const b=d.before;
 const {transport:oldTransport,...old}=p.expected,{transport:newTransport,...next}=p.endpoint;
 const common={id:p.id,tenant_id:d.tenant_id,organization_id:d.organization_id,name:b.name};
 if(!isDeepStrictEqual(b,{...common,...old,receiver_conf:b.receiver_conf})||!routeName(b.name)||!plain(b.receiver_conf)||
  b.receiver_conf.transport!==oldTransport||Buffer.byteLength(JSON.stringify(b))>8192)return false;
 const desired={...common,...next,receiver_conf:{...b.receiver_conf,transport:newTransport}};
 const dest=p.endpoint.data_analyzer?{dr_name:p.endpoint.data_analyzer}:{dr_name:"",ip:p.endpoint.host,port:p.endpoint.port};
 return inventoryDigest(b)===d.definition_revision&&inventoryDigest(desired)===d.desired_revision&&
  isDeepStrictEqual(d.body,{cust_id:d.tenant_id,type:"json",...dest,receiver_conf:JSON.stringify(desired.receiver_conf)});
}
function receiverEvaluator(p,mode,scope={}){
 return {op:{id:"receiver.endpoint.update",path:"/api/receivers",method:"PUT"},parameters:p,nativeReceiverConfig:{mode,...scope}};
}
function connectorInput(p){
 if(!plain(p)||Reflect.ownKeys(p).length!==4||!identifier(p.id))return null;
 const ids=v=>Array.isArray(v)&&v.length<=256&&v.every(identifier)&&new Set(v).size===v.length;
 return (p.kind==="ad_interval"?[p.expected_minutes,p.interval_minutes].every(v=>Number.isSafeInteger(v)&&v>0)&&p.expected_minutes!==p.interval_minutes:
   p.kind==="filters"&&ids(p.expected)&&ids(p.filter_ids)&&!isDeepStrictEqual(p.expected,p.filter_ids))?Object.freeze(structuredClone(p)):null;
}
function connectorPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==8||typeof d.active!=="boolean"||!nativeScope(d)||![d.definition_revision,d.desired_revision].every(hex)||
    d.definition_revision===d.desired_revision||!plain(d.before)||!plain(d.body))return false;
 const b=d.before,a=d.body;
 if(b.cust_id!==d.tenant_id||typeof b.conf!=="string"||typeof a.conf!=="string"||
    Buffer.byteLength(JSON.stringify(b))>12000||Buffer.byteLength(JSON.stringify(a))>12000)return false;
 try{
  const digest=v=>inventoryDigest({...v,conf:JSON.parse(v.conf),id:p.id,org_id:d.organization_id,active:d.active});
  const desired=p.kind==="ad_interval"?{...b,conf:JSON.stringify({...JSON.parse(b.conf),interval:p.interval_minutes})}:{...b,filter_list:p.filter_ids};
  return digest(b)===d.definition_revision&&digest(a)===d.desired_revision&&isDeepStrictEqual(a,desired);
 }catch{return false;}
}
function connectorEvaluator(p,mode,scope={}){
 const {kind,...parameters}=p;
 return {op:{id:mode==="inspect"||kind==="ad_interval"?"connector.ad.interval.update":"connector.filters.update",path:"/api/connectors",method:"PUT"},
  parameters,nativeConnectorConfig:{mode,...scope}};
}
function profileInput(p){
 if(!plain(p)||!Object.hasOwn(profileKinds,p.kind)||Reflect.ownKeys(p).length!==4||!identifier(p.id)||
   (p.kind==="log_filters"?![p.expected,p.filter_ids].every(v=>Array.isArray(v)&&v.length<=256&&v.every(identifier)&&new Set(v).size===v.length):
    !plain(p.expected)||!plain(p[profileKinds[p.kind][1]]))||Buffer.byteLength(JSON.stringify(p))>8192)return null;
 return Object.freeze(structuredClone(p));
}
function profileWitness(d){
 return plain(d)&&Reflect.ownKeys(d).length===6&&identifier(d.id)&&nativeScope(d)&&hex(d.definition_revision)&&d.propagation==="NOT_VERIFIED";
}
function profilePlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||![d.definition_revision,d.desired_revision].every(hex)||
   d.definition_revision===d.desired_revision||!plain(d.before)||!plain(d.body))return false;
 const b=d.before,a=d.body;
 if(b.id!==p.id||b.cust_id!==d.tenant_id||typeof b.dev_conf!=="string"||typeof a.dev_conf!=="string"||
   !isDeepStrictEqual({...a,dev_conf:b.dev_conf},b)||Buffer.byteLength(JSON.stringify(b))>12000||Buffer.byteLength(JSON.stringify(a))>12000)return false;
 try{
  const digest=v=>inventoryDigest({...v,dev_conf:JSON.parse(v.dev_conf),org_id:d.organization_id});
  // Rust independently reconstructs the exact allowed transformation; this
  // carrier binds the original/desired full profile and the exact wire bytes.
  return digest(b)===d.definition_revision&&digest(a)===d.desired_revision;
 }catch{return false;}
}
function profileEvaluator(p,mode,scope={}){
 const {kind,...parameters}=p;
 return {op:mode==="inspect"?{id:"sensor.ids.networks.read",path:"/api/sifter_policies",method:"GET"}:
  {id:profileKinds[kind][0],path:"/api/sifter_policies",method:"PUT"},parameters,
  nativeSensorConfig:{mode,...scope}};
}
function logSourceInput(p){
 if(!plain(p)||Reflect.ownKeys(p).length!==3||!identifier(p.id)||!hex(p.definition_revision)||!plain(p.change))return null;
 const c=p.change;
 return (c.kind==="parser"?Reflect.ownKeys(c).length===3&&parserPort(c.parser_port)&&routeName(c.parser_port_name):
  c.kind==="add_addresses"&&Reflect.ownKeys(c).length===2&&routeAddresses(c.addresses)&&c.addresses.every(sourceIp)&&
  new Set(c.addresses.map(sourceIp)).size===c.addresses.length)?Object.freeze(structuredClone(p)):null;
}
function logSourceWitness(d){
 return plain(d)&&Reflect.ownKeys(d).length===12&&identifier(d.id)&&[514,6514,443].includes(d.ingestion_port)&&
  typeof d.tls==="boolean"&&typeof d.udp==="boolean"&&parserPort(d.parser_port)&&routeName(d.parser_port_name)&&
  Number.isInteger(d.address_count)&&d.address_count>=1&&d.address_count<=128&&hex(d.definition_revision)&&nativeScope(d)&&d.propagation==="NOT_VERIFIED";
}
function logSourcePlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||!plain(d.before)||!Array.isArray(d.body)||d.body.length!==1||
    d.definition_revision!==p.definition_revision||!hex(d.desired_revision)||d.definition_revision===d.desired_revision)return false;
 const b=d.before,c=p.change;
 if(!isDeepStrictEqual(b,{_id:p.id,cust_id:d.tenant_id,org_id:d.organization_id,addresses:b.addresses,ingestion_port:b.ingestion_port,
   tls:b.tls,udp:b.udp,parser_port:b.parser_port,parser_port_name:b.parser_port_name})||!routeAddresses(b.addresses)||
   ![514,6514,443].includes(b.ingestion_port)||typeof b.tls!=="boolean"||typeof b.udp!=="boolean"||!parserPort(b.parser_port)||
   !routeName(b.parser_port_name)||inventoryDigest(b)!==d.definition_revision)return false;
 const desired={...b};
 if(c.kind==="parser"){desired.parser_port=c.parser_port;desired.parser_port_name=c.parser_port_name;}
 else{
  const old=b.addresses.map(sourceIp);
  if(old.some(x=>!x)||new Set(old).size!==old.length)return false;
  desired.addresses=[...b.addresses,...c.addresses.filter(x=>!old.includes(sourceIp(x)))];
 }
 const {org_id,...entry}=desired;
 return routeAddresses(desired.addresses)&&inventoryDigest(desired)===d.desired_revision&&isDeepStrictEqual(d.body,[entry]);
}
function watchlistInput(p){
 if(!plain(p)||Reflect.ownKeys(p).length!==5||!identifier(p.id)||!watchlistName(p.expected_name)||!watchlistType(p.type)||
   !hex(p.definition_revision)||!plain(p.change)||Reflect.ownKeys(p.change).length!==2)return null;
 const c=p.change;
 return (c.kind==="rename"?watchlistName(c.name)&&c.name!==p.expected_name:
  ["add","remove"].includes(c.kind)&&watchlistValues(p.type,c.values))?Object.freeze(structuredClone(p)):null;
}
function watchlistWitness(d){
 return plain(d)&&Reflect.ownKeys(d).length===8&&identifier(d.id)&&watchlistName(d.name)&&watchlistType(d.type)&&
  Number.isSafeInteger(d.value_count)&&d.value_count>=1&&d.value_count<=2000&&hex(d.definition_revision)&&nativeScope(d);
}
function watchlistPlanValid(p,d){
 if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||!plain(d.before)||!plain(d.body)||
    d.definition_revision!==p.definition_revision||!hex(d.desired_revision)||d.definition_revision===d.desired_revision)return false;
 const b=d.before,c=p.change;
 if(!isDeepStrictEqual(b,{id:p.id,name:p.expected_name,type:p.type,values:b.values,tenant_id:d.tenant_id,organization_id:d.organization_id})||
   !watchlistValues(p.type,b.values)||inventoryDigest(b)!==d.definition_revision)return false;
 const old=new Set(b.values),delta=new Set(c.values??[]);
 const desired={...b,name:c.kind==="rename"?c.name:b.name,values:c.kind==="add"?
   [...b.values,...c.values.filter(v=>!old.has(v))]:c.kind==="remove"?b.values.filter(v=>!delta.has(v)):b.values};
 return watchlistValues(p.type,desired.values)&&inventoryDigest(desired)===d.desired_revision&&
   isDeepStrictEqual(d.body,{name:desired.name,cust_id:d.tenant_id,type:p.type,values:desired.values});
}
function renameInput(p){
 const name=s=>typeof s==="string"&&/^[A-Za-z0-9_. -]{1,256}$/u.test(s)&&s.trim()===s&&s.length>0;
 return plain(p)&&Reflect.ownKeys(p).length===4&&identifier(p.id)&&name(p.expected)&&name(p.name)&&p.name!==p.expected&&hex(p.definition_revision)?Object.freeze(structuredClone(p)):null;
}
function manualInput(m){
 return plain(m)&&Reflect.ownKeys(m).length===3&&identifier(m.id)&&hex(m.definition_revision)&&typeof m.expected_name==="string"&&m.expected_name.trim()&&m.expected_name===m.expected_name.trim()&&Buffer.byteLength(m.expected_name)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(m.expected_name)?Object.freeze(structuredClone(m)):null;
}
// What the tools of the Core lead to. Everything else in this file is configuration automation that is put off: it is kept for
// its fixtures, and a deployed worker does not run it, whoever asks (`dormant` is never set there).
const servedOperations=new Set(["internal.work.tenant.verify",rosterOperation,"internal.ath.selected_inventory","internal.ath.selected_detail",
 "internal.ath.selected_lifecycle","internal.ath.create.plan","internal.ath.create.reconcile",lookupOperation,"internal.object.change.plan",
 "internal.object.change.reconcile","internal.soc.selected_cases","internal.soc.selected_case","internal.soc.selected_case_inventory",
 "internal.soc.selected_case_alerts","internal.soc.selected_alerts","internal.soc.selected_alert","internal.soc.selected_alert_sources","internal.soc.admission.verify",
 "internal.soc.case_comment.plan","internal.soc.case_comment.reconcile","query.saved.test","ath.query.preview",
 "internal.query.saved.test","internal.ath.query.preview","query.saved.definition","ath.definition.read"]);
const servedEffects=new Set(["case.comment.create","ath.definition.create","object.definition.change"]);
const failure=new Set(["AUTH_REQUIRED","UNSUPPORTED_BUILD","OPERATION_UNAVAILABLE_ON_BUILD","FORBIDDEN","CONFLICT","NOT_OBSERVED","REVISION_CHANGED","INVALID_INPUT","UPSTREAM_ERROR","DEFINITION_UNSUPPORTED","DEADLINE_REACHED"]);
const changeFailure=new Set([...failure,"LIMIT_EXCEEDED","UNCHANGED","IN_USE","MUST_BE_INACTIVE","DEFINITION_UNSUPPORTED"]);
function scheduleInput(value,recovery){
 const edit=plain(value)&&Object.hasOwn(value,"expected_definition");
 const keys=["id","name","query_id","interval_minutes","minimum_hits","expected_minutes",...(edit?["expected_definition"]:[]),...(recovery?["query_revision"]:[])];
 if(!plain(value)||Reflect.ownKeys(value).length!==keys.length||!keys.every(key=>Object.hasOwn(value,key))||
    !identifier(value.id)||!identifier(value.query_id)||typeof value.name!=="string"||!value.name.trim()||
    value.name!==value.name.trim()||Buffer.byteLength(value.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value.name)||
    ![value.interval_minutes,value.minimum_hits,value.expected_minutes].every(n=>Number.isSafeInteger(n)&&n>0)||
    recovery&&!hex(value.query_revision))return null;
 if(edit){
  const e=value.expected_definition;
  if(!plain(e)||Reflect.ownKeys(e).length!==3+Number(Object.hasOwn(e,"query_id"))+Number(Object.hasOwn(e,"destination_query_revision"))+Number(Object.hasOwn(e,"activation"))||!["name","minimum_hits","revision"].every(k=>Object.hasOwn(e,k))||
     (Object.hasOwn(e,"activation")&&(!plain(e.activation)||Reflect.ownKeys(e.activation).length!==3||
      !["expected_active","desired_active","query_revision"].every(k=>Object.hasOwn(e.activation,k))||
      typeof e.activation.expected_active!=="boolean"||typeof e.activation.desired_active!=="boolean"||!hex(e.activation.query_revision)||
      e.name!==value.name||e.minimum_hits!==value.minimum_hits||e.query_id!==value.query_id||
      Object.hasOwn(e,"destination_query_revision")||value.interval_minutes!==value.expected_minutes))||
     (Object.hasOwn(e,"query_id")&&!identifier(e.query_id))||
     (Object.hasOwn(e,"destination_query_revision")&&(!hex(e.destination_query_revision)||!identifier(e.query_id)||e.query_id===value.query_id))||
     typeof e.name!=="string"||!e.name.trim()||e.name!==e.name.trim()||Buffer.byteLength(e.name)>256||
     /[\x00-\x1f\x7f-\x9f]/u.test(e.name)||!Number.isSafeInteger(e.minimum_hits)||e.minimum_hits<1||!hex(e.revision))return null;
 }
 const {query_revision,...parameters}=value;
 return {parameters:Object.freeze(structuredClone(parameters)),query_revision};
}
function readFailure(value){return fail(failure.has(value?.status)?value.status:"UPSTREAM_ERROR");}
const fail=status=>({status});
const markerHeader="x-isoc-native-effect";
const scheduleOperation="ath.definition.schedule";

// Playwright serializes evaluator errors. Accept only the fixed first line.
export async function readBuildDigest(){
 const reply=await fetch("/auth/build_hash",{method:"GET",credentials:"same-origin",redirect:"error",cache:"no-store"});
 const value=reply.status===200?(await reply.json())?.data:null;
 if(typeof value!=="string"||!value||value.length>4096)return null;
 return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))))
  .map(byte=>byte.toString(16).padStart(2,"0")).join("");
}
/** Made in the page and held there by a handle nobody else has: the page's own scripts cannot reach it. */
export function openCallWindow(){
 return {answers:new Map(),round:0};
}
/** The end of a call that only read. Everything it took from its window is asked for again at once and has to hold still. */
export async function settleCallWindow({answers},tenant){
 const again=async path=>{
  const reply=await fetch(path,{method:"GET",credentials:"same-origin",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(8000)});
  if(reply.status!==200)return {status:reply.status};
  const text=await reply.text();
  if(text.length>262144)throw Error("Response too large");
  return {status:200,body:JSON.parse(text)};
 };
 const person=body=>{
  const d=body?.data;
  return JSON.stringify([d?.user_id,d?.name,d?.user_role,d?.org_id??null,d?.cust_id??null,d?.profile_info?.name??null,
   d?.profile_info?.template??null,d?.feature_flags?.enableTIP2??null]);
 };
 const listed=body=>Array.isArray(body?.data)&&body.data.some(row=>row?.cust_id===tenant);
 const paths=[...answers.keys()].filter(path=>!path.includes("#"));
 const [before,after]=await Promise.all([Promise.all(paths.map(path=>answers.get(path))),Promise.all(paths.map(again))]);
 let verdict="OK";
 for(const [i,path] of paths.entries()){
  const was=before[i].body,{status,body:is}=after[i];
  if(status===401)return "AUTH_REQUIRED";
  if(status===403){verdict="FORBIDDEN";continue;}
  if(status!==200){verdict=status===404?"NOT_OBSERVED":"UPSTREAM_ERROR";continue;}
  if(path==="/auth/is_authenticated"?is?.isAuthenticated!==was?.isAuthenticated:path==="/auth/getcurrentuser"&&person(is)!==person(was))
   return "AUTH_REQUIRED";
  if(path==="/auth/build_hash"&&is?.data!==was?.data)verdict="REVISION_CHANGED";
  if(path.startsWith("/api/tenants?")&&listed(was)&&!listed(is))verdict="NOT_OBSERVED";
  if(path.startsWith("/api/tenants/")&&(is?.data?.cust_id!==was?.data?.cust_id||is?.data?.org_id!==was?.data?.org_id))verdict="FORBIDDEN";
 }
 return verdict;
}
function buildDenial(error){
 if(typeof error?.message!=="string")return null;
 const match=/^(?:page\.evaluate: )?(?:Error: )?(Unsupported product build|OPERATION_UNAVAILABLE_ON_BUILD)(?:\n|$)/.exec(error.message);
 return match?.[1]==="Unsupported product build"?"UNSUPPORTED_BUILD":match?.[1]??null;
}

// Only a private, already validated plan may create this one-shot grant.
// Keep normal browser traffic on its original route. The marker is never
// forwarded to DP; the existing browser connection and native RBAC remain.
async function runExactEffect(page,{url,method="PUT",bodyJson,live,signal,run}){
 const marker=randomUUID(),pending=new Set();
 let armed=true,admitted=false,forwarded=false,failed=false,installed=false;
 async function handle(route){
  const request=route.request();
  const requestMethod=request.method(),target=request.url()===url;
  let headers;
  try{headers=request.headers();}catch{failed=true;await route.abort().catch(()=>{});return;}
  const marked=Object.hasOwn(headers,markerHeader);
  if(!marked){
   if(armed&&target&&requestMethod===method){await route.abort().catch(()=>{});return;}
   await route.fallback();return;
  }
  // Consume synchronously before any await. Never grant a second attempt.
  let exact=false;
  try{exact=armed&&!admitted&&!signal?.aborted&&live()&&target&&requestMethod===method&&
    headers[markerHeader]===marker&&request.frame()===page.mainFrame()&&(bodyJson===null?
     headers["content-type"]===undefined&&request.postDataBuffer()===null:
     headers["content-type"]==="application/json"&&request.postDataBuffer()?.equals(Buffer.from(bodyJson)));}catch{}
  if(!exact){await route.abort().catch(()=>{});return;}
  admitted=true;
  try{
   const all=await request.allHeaders();
   if(!armed||signal?.aborted||!live()||all[markerHeader]!==marker){
    failed=true;await route.abort().catch(()=>{});return;
   }
   delete all[markerHeader];
   await route.fallback({headers:all});
   forwarded=true;
  }catch{failed=true;await route.abort().catch(()=>{});}
 }
 const handler=route=>{
  const task=handle(route).catch(async()=>{failed=true;await route.abort().catch(()=>{});});
  pending.add(task);void task.finally(()=>pending.delete(task));
  return task;
 };
 let outcome,denial;
 try{
  await page.route("**/*",handler);installed=true;
  if(!live()||signal?.aborted)throw Error("Native effect unavailable");
  try{outcome=await run(marker);}catch(error){denial=buildDenial(error);if(!denial)failed=true;}
 }catch{failed=true;}
 finally{
  armed=false;
  if(installed){try{await page.unroute("**/*",handler);}catch{failed=true;}}
  await Promise.allSettled([...pending]);
 }
 if(failed||signal?.aborted||!live())return fail("OUTCOME_UNKNOWN");
 if(denial)return fail(admitted?"OUTCOME_UNKNOWN":denial);
 const status=outcome?.status;
 if(method==="POST"&&admitted&&forwarded&&status==="NATIVE_CREATION_RECEIPT"&&plain(outcome)&&
    Reflect.ownKeys(outcome).length===2&&plain(outcome.data)&&Reflect.ownKeys(outcome.data).length===1&&identifier(outcome.data.id))
   return {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:status,assigned_id:outcome.data.id}};
 if(method==="POST"&&admitted&&forwarded&&status==="NATIVE_MANUAL_ACK"&&plain(outcome)&&Reflect.ownKeys(outcome).length===2&&plain(outcome.data)&&Reflect.ownKeys(outcome.data).length===1&&Number.isInteger(outcome.data.response_code)&&outcome.data.response_code>=200&&outcome.data.response_code<=299)
   return {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:status,response_code:outcome.data.response_code}};
 // Answered only after the object was read again and found unchanged.
 if(admitted&&forwarded&&status==="UPSTREAM_REFUSED"&&plain(outcome.data)&&Reflect.ownKeys(outcome.data).length===1&&typeof outcome.data.reason==="string"&&outcome.data.reason.length<=300)
  return {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:status,reason:outcome.data.reason}};
 if(admitted&&forwarded&&status==="OUTCOME_UNKNOWN"&&identifier(outcome.data?.observed_id))
  return {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:true,evaluator_status:status,observed_id:outcome.data.observed_id}};
 const evaluator_status=["OK","FORBIDDEN","AUTH_REQUIRED","CONFLICT","REVISION_CHANGED","NOT_OBSERVED",
   "UNCHANGED","INVALID_INPUT","OUTCOME_UNKNOWN","UPSTREAM_ERROR"].includes(status)?status:"OUTCOME_UNKNOWN";
 // This describes local evaluator/route quiescence only, not a remote commit
 // or proof that no other browser/application effect occurred.
 return {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:admitted&&forwarded,evaluator_status}};
}

const fingerprint=v=>v?.authenticated===true&&v.identity_match===true&&v.current_user_read===true&&
 typeof v.binding==="string"&&/^[a-f0-9]{64}$/.test(v.binding)?v.binding:null;

// Account is from the Core's registered DP record, never a tool parameter.
// Pin the exact human hand-back page, upstream identity and client epoch.
// A failed optional proof leaves the Universal Browser usable, not native-ready.
export function createRegisteredNativeReads({origin,account,phase,epoch,isPage,
 makeProof=createReadProof,bindIdentity=bindNativeIdentity,makeDispatcher=createPublicNativeDispatcher,approvedPacketReceivers=[],onBuild=()=>{},dormant=true}){
 const approvedBuilds=approvedBuildsFor(origin);
 // Only trusted construction-time approvals, never arguments supplied by a native invocation.
 const receiverKeys=["id","ip","port","engine_id","vxlan1_id"];
 if(!Array.isArray(approvedPacketReceivers)||approvedPacketReceivers.some(v=>!plain(v)||Reflect.ownKeys(v).length!==5||
   !receiverKeys.every(k=>Object.hasOwn(v,k))||!identifier(v.id)||!identifier(v.engine_id)||!receiverAddress(v.ip)||
   !parserPort(v.port)||!Number.isSafeInteger(v.vxlan1_id)||v.vxlan1_id<1||v.vxlan1_id>16777215)||
   new Set(approvedPacketReceivers.map(v=>v.id)).size!==approvedPacketReceivers.length)throw Error("Invalid approved packet receivers");
 const packetReceivers=Object.freeze(approvedPacketReceivers.map(v=>Object.freeze({...v})));
 let current=null,busy=false,serial=0,diagnostic=null,reading=null,inventoried=null;
 function clear(){serial++;current=null;diagnostic=null;reading=null;inventoried=null;}
 // Which build the site runs, for the operator who approves it (REACH_OPERATIONS, "Product builds"). It decides nothing here.
 async function tellBuild(page){
  try{
   const build_sha256=await page.evaluate(readBuildDigest);
   if(typeof build_sha256!=="string"||!/^[a-f0-9]{64}$/u.test(build_sha256))return;
   const approval=approvedBuilds.find(entry=>entry.build_sha256===build_sha256);
   onBuild({build_sha256,standing:approval?.stage??"unapproved"});
  }catch{}
 }
 // Only describe an already denied request on this exact hand-back.
 function bindingFailure(page){
  return fail(diagnostic?.reason&&diagnostic.page===page&&
   diagnostic.live()&&phase()==="AI"?diagnostic.reason:"AUTH_REQUIRED");
 }
 function exactPage(page){
  try{return isPage(page)&&!page.isClosed?.()&&new URL(page.url()).origin===origin;}catch{return false;}
 }
 // What a call has already been told about who and where, one per call and per document. A page that replaced its document
 // begins a new one, which asks for everything itself.
 async function releaseWindow(request){
  const held=request?.window;
  if(!held)return;
  request.window=null;
  try{await (await held).dispose?.();}catch{/* A closed document already released its handles. */}
 }
 async function windowOf(page,request){
  if(typeof page.evaluateHandle!=="function")return null;
  const held=request.window;
  if(held&&!await held.then(handle=>handle.evaluate(()=>true)).catch(()=>false)){
   await releaseWindow(request);
   throw Error("document changed during native read");
  }
  return request.window??=page.evaluateHandle(openCallWindow);
 }
 async function settled(active,request,tenant){
  const handle=await request.window;
  if(!handle)return "OK";
  const verdict=await handle.evaluate(settleCallWindow,tenant);
  if(verdict==="AUTH_REQUIRED")await active.bound.status();
  return verdict;
 }
 async function attach(page){
  clear();
  const ticket=serial,generation=epoch();
  let reason=null;
  const live=()=>serial===ticket&&epoch()===generation&&exactPage(page);
  if(phase()!=="VERIFYING"||!live())return false;
  const fixedPage={
   url:()=>page.url(),
   evaluate:async(fn,args)=>{
    if(fn!==browserRead||!live()||!["VERIFYING","AI"].includes(phase()))throw Error("Native page unavailable");
    // Nobody waits for this read any more: it ends before its next request instead of running on.
    if(current?.live===live&&current.request?.signal?.aborted)throw Error("Native read ended");
    // The only write-shaped evaluator reachable through this carrier is
    // explicitly read-only plan OR reconciliation. Never send an effect.
    if(args?.op?.id==="ath.definition.schedule"&&
       (args.nativeEffect||Boolean(args.nativePlan)===Boolean(args.nativeAthReconcile)||phase()!=="AI"))
     throw Error("Native write unavailable");
    if(args?.op?.id===renameOperation&&(!["plan","reconcile"].includes(args.nativeQueryRename?.mode)||args.nativeEffect||phase()!=="AI"))throw Error("Native rename unavailable");
    if(args?.op?.id==="ath.run.manual"&&(args.nativeManualInspection!==true||args.nativePlan!==true||args.nativeEffect||phase()!=="AI"))throw Error("Native manual run unavailable");
    if(["ath.definition.create","query.saved.create"].includes(args?.op?.id)&&
       (args.nativeCreationInspection!==true||args.nativePlan!==true||args.nativeEffect||phase()!=="AI"))
     throw Error("Native creation unavailable");
    let result;
    const request=current?.live===live?current.request:null;
    const callWindow=request&&!args.nativeEffect?await windowOf(page,request):null;
    try{result=await page.evaluate(fn,{...args,...(callWindow?{callWindow}:{}),...(request?.requiresAllEffects?{requiresAllEffects:request.requiresAllEffects}:{}),
      ...(request?.scopedAlertRead?{scopedAlertRead:request.scopedAlertRead}:{}),...(request?.originalEvents?{originalEvents:true}:{})});}
    catch(error){
     // Playwright prefixes evaluator errors with the API name and Error type.
     const denial=buildDenial(error);
     if(denial){
      if(phase()==="VERIFYING"&&args.op.id==="user.current")reason=denial;
      if(request)request.denied??=denial;
     }
     throw error;
    }
    if(!live()||!["VERIFYING","AI"].includes(phase()))throw Error("Native page unavailable");
    return result;
   }
  };
  try{
   // Read-only inspection does not enable a native write method.
   const raw=makeProof(fixedPage,origin,{allowAthInspection:true,allowCreationInspection:true,strictAthInventory:true,strictSocInventory:true});
   const pin=fingerprint(await raw.identityBinding(account,null));
   if(!live()||phase()!=="VERIFYING")return false;
   if(!pin){diagnostic={page,live,reason:null};return false;}
   const bound=bindIdentity({...raw,identityBinding:async(expected,prior)=>{
    if(expected!==account||(prior!==null&&prior!==pin)||!live()||phase()!=="AI")
     return {authenticated:false};
    const v=await raw.identityBinding(account,pin);
    return prior===null&&v?.authenticated===true&&v.identity_match===true&&v.current_user_read===true?
     {...v,binding:pin}:v;
   }},account);
   // Reads that do not depend on each other, a few at a time and answered in their order. A group is waited for as a whole.
   const sideBySide=async(rows,read)=>{
    const answers=[];
    for(let i=0;i<rows.length;i+=8){
     const group=await Promise.allSettled(rows.slice(i,i+8).map(row=>read(row)));
     for(const [n,{reason,value}] of group.entries()){
      if(value===undefined)throw reason;
      answers.push([rows[i+n],value]);
     }
    }
    return answers;
   };
   const nextRound=async()=>{
    const held=current?.live===live?current.request?.window:null;
    if(held)await (await held).evaluate(own=>{own.round++;});
   };
   const athReads=createAthReadEngine(async(id,args)=>{
    if(id==="internal.ath.lifecycle"){
      const leaf=(operation,parameters)=>live()&&phase()==="AI"?athReads.execute(operation,parameters,athReadRegistry.revision):fail("AUTH_REQUIRED");
      const watcher=()=>leaf("ath.definition.read",{id:args.id});
      const first=await watcher();
      if(first.status!=="OK")return first;
      const w=first.data;
      if(w.definition_revision!==args.definition_revision||w.active!==args.expected_active)return fail("REVISION_CHANGED");
      const query=()=>leaf("query.saved.definition",{id:w.query_id});
      const q=await query();
      if(q.status!=="OK")return q;
      if(q.data.definition_revision!==args.query_revision)return fail("REVISION_CHANGED");
      const history={};
      for(const kind of ["manual","scheduled"]){
        const result=await leaf("ath.run.history",{id:args.id,kind});
        if(result.status==="NOT_OBSERVED")history[kind]={state:"not_observed"};
        else if(result.status!=="OK")return result;
        else history[kind]={state:"observed",run:result.data};
      }
      const afterQuery=await query();
      if(afterQuery.status!=="OK")return afterQuery;
      const after=await watcher();
      if(after.status!=="OK")return after;
      if(!isDeepStrictEqual(q.data,afterQuery.data)||!isDeepStrictEqual(w,after.data))return fail("REVISION_CHANGED");
      return {status:"OK",data:{definition:after.data,query:{id:q.data.id,definition_revision:q.data.definition_revision},
        ...history,snapshot:"non_atomic",attribution:"unverified",completeness:"unverified"}};
    }
    if(id==="internal.query.selected_review"){
      const leaf=(operation,parameters)=>live()&&phase()==="AI"?athReads.execute(operation,parameters,athReadRegistry.revision):fail("AUTH_REQUIRED");
      const scope={selected_tenant_id:args.selected_tenant_id};
      const query=()=>leaf("internal.query.selected_definition",{...scope,id:args.id});
      const inventory=()=>leaf("internal.ath.selected_inventory",scope);
      const first=await query();
      if(first.status!=="OK")return first;
      const watchers=await inventory();
      if(watchers.status!=="OK")return watchers;
      if(watchers.data.items.length>32)return fail("LIMIT_EXCEEDED");
      const ordered=rows=>[...rows].sort((a,b)=>a.id.localeCompare(b.id));
      const rows=ordered(watchers.data.items),references=[],other_observed=[],unresolved=[];
      const inspect=w=>leaf("internal.ath.selected_references",{...scope,id:w.id});
      const project=w=>Object.fromEntries(["id","logical_id","name","scope","active","organization_evidence"].map(k=>[k,w[k]]));
      for(const [row,r] of await sideBySide(rows,inspect)){
        if(r.status!=="OK"){
          if(!["NOT_OBSERVED","UPSTREAM_ERROR"].includes(r.status))return r;
          unresolved.push({...row,reason:r.status==="NOT_OBSERVED"?"not_observed":"upstream_error"});
          continue;
        }
        const w=r.data.definition;
        if(!isDeepStrictEqual(project(w),row))return fail("REVISION_CHANGED");
        (w.query_ids.includes(args.id)?references:other_observed).push(w);
      }
      // The second look at everything, with an inventory of its own.
      await nextRound();
      for(const [w,r] of await sideBySide([...references,...other_observed],inspect)){
        if(r.status!=="OK")return r.status==="NOT_OBSERVED"?fail("REVISION_CHANGED"):r;
        if(!isDeepStrictEqual(r.data.definition,w))return fail("REVISION_CHANGED");
      }
      const lastInventory=await inventory();
      if(lastInventory.status!=="OK")return lastInventory;
      if(!isDeepStrictEqual(rows,ordered(lastInventory.data.items)))return fail("REVISION_CHANGED");
      const last=await query();
      if(last.status!=="OK")return last.status==="NOT_OBSERVED"?fail("REVISION_CHANGED"):last;
      if(!isDeepStrictEqual(first.data,last.data))return fail("REVISION_CHANGED");
      const q=last.data;
      // A compatible profile is a condition-model observation, never a
      // qualification of the selected Root POST or shared-query execution.
      const reason=q.scope==="shared"?"shared_definition":q.execution_shape==="extended_definition"?"extended_definition":
        args.profile_revision&&q.build_revision===buildDigest&&compileHistoricalQuery(q.conditions,buildDigest,args.profile_revision)?
          "selected_wire_unverified":"profile_unqualified";
      return {status:"OK",data:{...scope,query:q,inventory_count:rows.length,references,other_observed,unresolved,
        preview:{state:"not_executed",reason,...(args.profile_revision?{profile_revision:args.profile_revision}:{})},
        snapshot:"non_atomic",completeness:"unverified",execution_authority:"unverified"}};
    }
    if(id==="internal.query.dependencies"){
      const leaf=(operation,parameters)=>athReads.execute(operation,parameters,athReadRegistry.revision);
      const query=()=>leaf("query.saved.definition",{id:args.id});
      const inventory=()=>leaf("alert.watcher.list",{});
      const before=await query();
      if(before.status!=="OK")return before;
      if(before.data.definition_revision!==args.query_revision)return fail("REVISION_CHANGED");
      const first=await inventory();
      if(first.status!=="OK")return first;
      if(first.data.items.length>32)return fail("LIMIT_EXCEEDED");
      const ordered=rows=>[...rows].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
      const rows=ordered(first.data.items),references=[],other_observed=[],unresolved=[];
      const definition=row=>live()&&phase()==="AI"?leaf("ath.definition.read",{id:row.id}):fail("AUTH_REQUIRED");
      for(const [row,detail] of await sideBySide(rows,definition)){
        if(detail.status!=="OK"){
          // A forbidden or expired identity never becomes a partial success.
          if(!["NOT_OBSERVED","DEFINITION_UNSUPPORTED","UPSTREAM_ERROR"].includes(detail.status))return detail;
          unresolved.push({...row,reason:detail.status==="UPSTREAM_ERROR"?"upstream_error":"not_observed"});
          continue;
        }
        const d=detail.data;
        if(d.name!==row.name||d.active!==row.active)return fail("REVISION_CHANGED");
        const evidence={...row,query_id:d.query_id,definition_revision:d.definition_revision};
        (d.query_id===args.id?references:other_observed).push(evidence);
      }
      // Re-read every recognized definition and inventory; no atomic snapshot is claimed.
      await nextRound();
      for(const [row,detail] of await sideBySide([...references,...other_observed],definition)){
        if(detail.status!=="OK")return detail.status==="NOT_OBSERVED"?fail("REVISION_CHANGED"):detail;
        if(detail.data.definition_revision!==row.definition_revision||detail.data.query_id!==row.query_id||detail.data.name!==row.name||detail.data.active!==row.active)return fail("REVISION_CHANGED");
      }
      const afterInventory=await inventory();
      if(afterInventory.status!=="OK")return afterInventory;
      if(!isDeepStrictEqual(rows,ordered(afterInventory.data.items)))return fail("REVISION_CHANGED");
      const after=await query();
      if(after.status!=="OK")return after;
      if(after.data.definition_revision!==args.query_revision)return fail("REVISION_CHANGED");
      return {status:"OK",data:{id:args.id,query_revision:args.query_revision,inventory_count:rows.length,references,other_observed,unresolved,completeness:"unverified"}};
    }
    if(["internal.query.saved.test","internal.ath.query.preview"].includes(id)){
      if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
      let compiled=null;
      if(Object.hasOwn(args,"profile_revision")){
        let queryId=args.id;
        if(id==="internal.ath.query.preview"){
          const w=await raw.inspectAthDefinition("ath.definition.read",account,pin,{id:args.id});
          if(w?.status!=="OK")return readFailure(w);
          if(w.data?.definition_revision!==args.definition_revision)return fail("REVISION_CHANGED");
          queryId=w.data.query_id;
        }
        const q=await raw.inspectAthDefinition("query.saved.definition",account,pin,{id:queryId});
        if(q?.status!=="OK")return readFailure(q);
        if(q.data?.definition_revision!==args.query_revision)return fail("REVISION_CHANGED");
        compiled=compileHistoricalQuery(q.data.conditions,buildDigest,args.profile_revision);
        if(!compiled)return fail("NOT_OBSERVED");
      }
      if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
      const value=await raw.inspectPinnedPreview(id,account,pin,args,compiled);
      if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
      return value;
    }
    if(id==="internal.query.selected_inventory")return bound.inspectInventoryCandidate("query.saved.list",args);
    if(id==="internal.query.selected_detail")return bound.inspectInventoryCandidate("query.saved.detail",args);
    if(id==="internal.ath.selected_inventory")return bound.inspectInventoryCandidate("alert.watcher.list",args);
    if(id==="internal.ath.selected_detail")return bound.inspectInventoryCandidate("alert.watcher.detail",args);
    if(!["query.saved.definition","ath.definition.read","internal.ath.selected_lifecycle","internal.query.selected_definition","internal.ath.selected_references"].includes(id))return bound.inspectInventoryCandidate(id,args);
    if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await raw.inspectAthDefinition(id,account,pin,args);
    if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    return value;
   });
   const socReads=createSocReadEngine(async(id,args)=>{
    if(id==="internal.soc.event_report"||id==="internal.soc.selected_report"){
      const selected=id==="internal.soc.selected_report";
      const selection=selected?{selected_tenant_id:args.selected_tenant_id}:{};
      const leaves=[];
      const readWindow=async input=>{
        if(!live()||phase()!=="AI")return fail("AUTH_REQUIRED");
        return socReads.execute(selected?"internal.soc.selected_collection":"internal.soc.event_collection",
          {...input,...selection},socReadRegistry.revision);
      };
      for(const input of reportWindows(args)){
        const result=await readWindow(input);
        if(result.status!=="OK")return result;
        leaves.push({input,data:result.data});
      }
      // A split adds one retained leaf and at most two bounded collection
      // calls. Never exceed four leaves / seven collections / 70 page reads.
      // The saturated parent is discarded, not double-counted. Refuse
      // disappearance or contradiction of previously observed keyed rows.
      while(selected&&leaves.length<4){
        const at=leaves.findIndex(w=>w.data.coverage==="partial"&&splitReportWindow(w.input)!==null);
        if(at<0)break;
        const parent=leaves[at],children=[];
        for(const input of splitReportWindow(parent.input)){
          const result=await readWindow(input);
          if(result.status!=="OK")return result;
          children.push({input,data:result.data});
        }
        const key=r=>JSON.stringify([r.alert.index,r.alert.id]);
        const observed=new Map();
        for(const {data} of children)for(const row of data.items){
          if(!row.alert)continue;
          const k=key(row);
          if(observed.has(k))return fail("REVISION_CHANGED");
          observed.set(k,row);
        }
        if(parent.data.items.some(row=>row.alert&&!isDeepStrictEqual(observed.get(key(row)),row)))
          return fail("REVISION_CHANGED");
        leaves.splice(at,1,...children);
      }
      const windows=leaves.map(w=>w.data);
      const summary=summarizeEventWindows(windows);
      if(summary===null)return fail("REVISION_CHANGED");
      return {status:"OK",data:{...args,windows,summary,coverage:summary.limited_windows?"partial":"unverified",
        snapshot:"non_atomic",completeness:"unverified",...(selected?{execution_authority:"unverified",timeline_basis:"retained_rows"}:{})}};
    }
    if(id==="internal.soc.event_collection"||id==="internal.soc.selected_collection"){
      const selected=id==="internal.soc.selected_collection";
      const {selected_tenant_id,...window}=args;
      const leaf=(operation,parameters)=>live()&&phase()==="AI"?socReads.execute(operation,parameters,socReadRegistry.revision):fail("AUTH_REQUIRED");
      const collected=await collectNativeEvents(window,(helper,parameters)=>helper==="native_search_events"?
        leaf(selected?"internal.soc.selected_events":"event.search",{...parameters,...(selected?{selected_tenant_id}:{})}):fail("UNVERIFIED_OPERATION"),
        {selectedTenant:selected?selected_tenant_id:null});
      if(collected.status!=="OK")return collected;
      // A malformed or failed leaf is not evidence for a partial investigation.
      // Only the intentional fixed pagination bound may return partial rows.
      if(collected.coverage==="partial"&&collected.reason!=="page_limit")return fail(collected.reason);
      const {items,pages,duplicates,unkeyed,coverage,reason}=collected;
      const timeline=selected?{status:"OK",data:retainedTimeline(window,items)}:await leaf("event.count_by_minute",window);
      if(timeline.status!=="OK")return timeline;
      return {status:"OK",data:{items,pages,duplicates,unkeyed,coverage,reason,collected:items.length,
        window_start:args.start,window_end:args.end,pagination:"unstable_snapshot",completeness:"unverified",timeline:timeline.data,
        ...(selected?{selected_tenant_id,execution_authority:"unverified",timeline_basis:"retained_rows"}:{})}};
    }
    if(id==="internal.soc.selected_case_inventory"){
      // A Case too large for the time of one call is read on by the next call for it. What was read stays here for a few
      // minutes and only counts while the Case still has the same Alerts.
      const call=current?.live===live?current.request:null,key=JSON.stringify([args.selected_tenant_id,args.id]);
      const begun=reading?.key===key&&Date.now()-reading.at<300000?reading.pages:[];
      reading=null;
      const pages=[...begun],next=()=>pages.length===0?args:
        {...args,offset:pages.at(-1).next_offset,expected_revision:pages[0].relation_revision};
      let request=next(),longest=0;
      for(;pages.length<50;){
        if(!live()||phase()!=="AI")return fail("AUTH_REQUIRED");
        // Stop while there is still time to answer, and not in the middle of a page.
        if(pages.length>begun.length&&call?.until!=null&&call.until-performance.now()<Math.max(8000,3*longest)){
          reading={key,pages,at:Date.now()};
          call.unfinished=true;
          return fail("LIMIT_EXCEEDED");
        }
        const began=performance.now();
        const result=await socReads.execute("internal.soc.selected_case_alerts",request,socReadRegistry.revision);
        longest=Math.max(longest,performance.now()-began);
        if(result.status==="REVISION_CHANGED"&&begun.length>0&&pages.length===begun.length){
          // The Case moved on since the call that began it: that part is void, and the reading starts anew.
          begun.length=pages.length=0;request=args;
          continue;
        }
        if(result.status!=="OK")return result;
        pages.push(result.data);
        if(result.data.next_offset===null){
          const data=summarizeCasePages(args,pages);
          if(!data)return fail("REVISION_CHANGED");
          inventoried={key,data,at:Date.now()};
          return {status:"OK",data};
        }
        request=next();
      }
      return fail("LIMIT_EXCEEDED");
    }
    if(id==="internal.soc.selected_alert_sources"){
      // Side by side, each through the complete single read with its own session, tenant and build checks. The group is
      // waited for as a whole, so nothing is still being read after a refusal.
      const group=await Promise.allSettled(args.alerts.map(ref=>live()&&phase()==="AI"?
        socReads.execute("internal.soc.selected_alert",{...ref,selected_tenant_id:args.selected_tenant_id,include_source:true},socReadRegistry.revision):
        fail("AUTH_REQUIRED")));
      const items=[];
      for(const {reason,value} of group){
        if(value===undefined)throw reason;
        if(value.status!=="OK")return value;
        items.push(value.data);
      }
      return {status:"OK",data:{selected_tenant_id:args.selected_tenant_id,items}};
    }
    if(id==="internal.soc.selected_case_alerts")return bound.inspectInventoryCandidate("case.detail",{...args,include_alerts:true});
    if(id==="internal.soc.selected_asset_context")return bound.inspectInventoryCandidate("asset.tags.read",args);
    if(id==="internal.soc.selected_cases"){
      const result=await bound.inspectInventoryCandidate("case.list",args);
      if(result?.status==="OK"&&result.data?.items?.some(row=>row?.cust_id!==args.selected_tenant_id))
        return fail("UPSTREAM_ERROR");
      return result;
    }
    if(id==="internal.soc.selected_alerts")return bound.inspectInventoryCandidate("alert.list",args);
    if(id==="internal.soc.selected_case"||id==="internal.soc.selected_events"||id==="internal.soc.selected_alert")
      return bound.inspectInventoryCandidate({"internal.soc.selected_case":"case.detail",
        "internal.soc.selected_events":"event.search","internal.soc.selected_alert":"alert.detail"}[id],args);
    if(!["internal.soc.investigation","internal.soc.selected_investigation"].includes(id)){
      const value=await bound.inspectInventoryCandidate(id,args);
      // The list endpoint's total is not independently tenant-scoped.
      if(id==="case.list"&&value?.status==="OK"){
        const items=value.data?.items;
        return {status:"OK",data:{items,observed_count:items?.length,completeness:"unverified"}};
      }
      return value;
    }
    const leaf=async(operation,parameters)=>{
      if(!live()||phase()!=="AI")return fail("AUTH_REQUIRED");
      return socReads.execute(operation,parameters,socReadRegistry.revision);
    };
    const selected=id==="internal.soc.selected_investigation";
    const scope=selected?{selected_tenant_id:args.selected_tenant_id}:{};
    const caseArgs={id:args.case_id,alert:args.alert,...scope};
    const alertArgs={...args.alert,...scope,...(selected&&args.include_source===true?{include_source:true}:{})};
    const window={start:args.start,end:args.end,...(Object.hasOwn(args,"min_score")?{min_score:args.min_score}:{}),...scope};
    const caseOp=selected?"internal.soc.selected_case":"case.detail";
    const alertOp=selected?"internal.soc.selected_alert":"alert.detail";
    const first=await leaf(caseOp,caseArgs);
    if(first.status!=="OK")return first;
    const alert=await leaf(alertOp,alertArgs);
    if(alert.status!=="OK")return alert;
    if(alert.data.timestamp<args.start||alert.data.timestamp>args.end)return fail("NOT_OBSERVED");
    const events=selected?await leaf("internal.soc.selected_collection",window):
      await leaf("event.search",{...window,limit:args.limit,offset:0});
    if(events.status!=="OK")return events;
    const timeline=selected?null:await leaf("event.count_by_minute",window);
    if(timeline&&timeline.status!=="OK")return timeline;
    const last=await leaf(caseOp,caseArgs);
    if(last.status!=="OK")return last;
    const lastAlert=await leaf(alertOp,alertArgs);
    if(lastAlert.status!=="OK")return lastAlert;
    if(!isDeepStrictEqual(first.data,last.data)||!isDeepStrictEqual(alert.data,lastAlert.data))return fail("REVISION_CHANGED");
    return {status:"OK",data:{case:last.data,alert:lastAlert.data,
      ...(selected?{...scope,collection:events.data,execution_authority:"unverified"}:{events:events.data,timeline:timeline.data}),
      relationship:"observed",snapshot:"non_atomic",completeness:"unverified"}};
   });
   current={page,live,dispatch:makeDispatcher(bound,{createQueryReadEngine}),athReads,socReads,raw,bound,pin,plan:null};
   // The Core says beside every answer whether a change is open here, and that depends on the build.
   await tellBuild(page);
   return true;
  }catch{
   if(live()&&phase()==="VERIFYING")diagnostic={page,live,reason};
   if(reason==="UNSUPPORTED_BUILD")await tellBuild(page);
   return false;
  }
 }
 async function execute(page,input,signal,until=null){
  if(!dormant&&!servedOperations.has(input?.operation))return fail("UNVERIFIED_OPERATION");
  // Core supplies provenance on the private worker envelope, never in tool parameters.
  const tagged=Object.hasOwn(input??{},"scoped_alert_read");
  const scopedAlertRead=tagged?input.scoped_alert_read:null;
  if(tagged&&!(
     (scopedAlertRead==="soc.alert.list"&&input.operation==="internal.soc.selected_alerts")||
     (scopedAlertRead==="soc.alert.detail"&&["internal.soc.selected_alert","internal.soc.selected_alert_sources"].includes(input.operation))||
     (["soc.case.inventory","soc.case.evidence"].includes(scopedAlertRead)&&input.operation==="internal.soc.selected_case_inventory")||
     (scopedAlertRead==="soc.case.evidence"&&input.operation==="internal.soc.selected_case_alerts"&&input.parameters?.include_source===true)
  ))return fail("INVALID_INPUT");
  if(!input||Object.getPrototypeOf(input)!==Object.prototype||Reflect.ownKeys(input).length!==(tagged?3:2)||
     !Object.hasOwn(input,"operation")||!Object.hasOwn(input,"parameters"))return fail("INVALID_INPUT");
  const creation=Object.hasOwn(creationOperations,input.operation)?creationOperations[input.operation]:null;
  const reconcile=Object.hasOwn(creationReconciliations,input.operation)?creationReconciliations[input.operation]:null;
  let reconciliation=null;
  if(reconcile){
   if(!plain(input.parameters))return fail("INVALID_INPUT");
   const {assigned_id,build_revision,tenant_id,organization_id,identity_binding,registry_revision,query_revision,...parameters}=input.parameters;
   const ath=reconcile==="ath.definition.create";
   const detection=reconcile==="detection.profile.create";
   const scope={build_revision,organization_id,identity_binding,registry_revision,...(detection?{}:{tenant_id}),...(ath?{query_revision}:{})};
   if(!creationInput(reconcile,parameters)||(detection?Object.hasOwn(input.parameters,"tenant_id")||!hex(build_revision)||!routeName(organization_id):!nativeScope(scope))||!hex(identity_binding)||!hex(registry_revision)||
      !identifier(assigned_id)||assigned_id===parameters.clone_source?.id||(ath?!hex(query_revision):Object.hasOwn(input.parameters,"query_revision")))return fail("INVALID_INPUT");
   reconciliation={parameters,scope,assigned_id};
  }
  const creationParameters=creation?creationInput(creation,input.parameters):null;
  if(creation&&!creationParameters)return fail("INVALID_INPUT");
  const sensor=input.operation===sensorPlan||input.operation===sensorReconcile;
  const sensorRecovery=input.operation===sensorReconcile;
  let sp=input.parameters,ss=null;
  if(sensorRecovery){
   if(!plain(sp))return fail("INVALID_INPUT");
   const {build_revision,tenant_id,organization_id,definition_revision,desired_revision,profile_revision,identity_binding,registry_revision,...parameters}=sp;
   ss={build_revision,tenant_id,organization_id,definition_revision,desired_revision,profile_revision,identity_binding,registry_revision};
   sp=parameters;
   if(!nativeScope(ss)||![definition_revision,desired_revision,profile_revision,identity_binding,registry_revision].every(hex))return fail("INVALID_INPUT");
  }
  if(sensor&&!sensorInput(sp))return fail("INVALID_INPUT");
  const traffic=[trafficInspect,trafficPlan,trafficReconcile].includes(input.operation),tp=input.parameters;
  if(traffic){
   if(input.operation===trafficPlan&&!trafficInput(tp))return fail("INVALID_INPUT");
   if(input.operation===trafficInspect&&(!plain(tp)||Reflect.ownKeys(tp).length!==3||!identifier(tp.id)||!trafficKinds.includes(tp.kind)||!receiverTenant(tp.cust_id)))return fail("INVALID_INPUT");
   if(input.operation===trafficReconcile){
    if(!plain(tp)||Reflect.ownKeys(tp).length!==9||![tp.identity_binding,tp.registry_revision].every(hex)||!trafficKinds.includes(tp.kind)||!receiverTenant(tp.tenant_id))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,kind,...projection}=tp;
    if(!profileWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const enrichment=[enrichmentInspect,enrichmentPlan,enrichmentReconcile].includes(input.operation),ep=input.parameters;
  if(enrichment){
   if(input.operation===enrichmentPlan&&!enrichmentInput(ep))return fail("INVALID_INPUT");
   if(input.operation===enrichmentInspect&&(!plain(ep)||!enrichmentIds.includes(ep.id)||
     (ep.id==="custom-geo"?Reflect.ownKeys(ep).length!==2||!sourceIp(ep.ip):Reflect.ownKeys(ep).length!==1)))return fail("INVALID_INPUT");
   if(input.operation===enrichmentReconcile){
    if(!plain(ep)||Reflect.ownKeys(ep).length!==(ep.id==="custom-geo"?9:8)||![ep.identity_binding,ep.registry_revision].every(hex)||!enrichmentIds.includes(ep.id)||
      (ep.id==="custom-geo"&&!sourceIp(ep.ip)))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,ip,...projection}=ep;
    if(!profileWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const detection=[detectionInspect,detectionPlan,detectionReconcile].includes(input.operation),dp=input.parameters;
  if(detection){
   if(input.operation===detectionPlan&&!detectionInput(dp))return fail("INVALID_INPUT");
   if(input.operation===detectionInspect&&(!plain(dp)||!identifier(dp.id)||!(Reflect.ownKeys(dp).length===1||Reflect.ownKeys(dp).length===2&&dp.kind==="assign")))return fail("INVALID_INPUT");
   if(input.operation===detectionReconcile){
    if(!plain(dp)||!(Reflect.ownKeys(dp).length===7||Reflect.ownKeys(dp).length===8&&dp.kind==="assign")||![dp.identity_binding,dp.registry_revision].every(hex))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,kind,...projection}=dp;
    if(!detectionWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const ingestion=input.operation==="internal.config.ingestion.observe",ip=input.parameters;
  if(ingestion){
   const keys=["tenant_id","organization_id","build_revision","sensor_id","profile_id","source","parser","event_type","start","end"];
   if(!plain(ip)||Reflect.ownKeys(ip).length!==keys.length||!keys.every(k=>Object.hasOwn(ip,k))||
      !nativeScope(ip)||!identifier(ip.sensor_id)||!identifier(ip.profile_id)||
      ![ip.source,ip.parser,ip.event_type].every(routeName)||
      !Number.isSafeInteger(ip.start)||!Number.isSafeInteger(ip.end)||ip.start<0||ip.end<=ip.start||
      ip.end-ip.start>3600000||ip.end>Date.now())return fail("INVALID_INPUT");
  }
  const receiver=[receiverInspect,receiverPlan,receiverReconcile].includes(input.operation),rp=input.parameters;
  if(receiver){
   if(input.operation===receiverPlan&&!receiverInput(rp))return fail("INVALID_INPUT");
   if(input.operation===receiverInspect&&(!plain(rp)||Reflect.ownKeys(rp).length!==2||!identifier(rp.id)||!receiverTenant(rp.selected_tenant_id)))return fail("INVALID_INPUT");
   if(input.operation===receiverReconcile){
    if(!plain(rp)||Reflect.ownKeys(rp).length!==8||![rp.identity_binding,rp.registry_revision].every(hex)||!receiverTenant(rp.tenant_id))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,...projection}=rp;
    if(!profileWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const connector=[connectorInspect,connectorPlan,connectorReconcile].includes(input.operation),cp=input.parameters;
  if(connector){
   if(input.operation===connectorPlan&&!connectorInput(cp))return fail("INVALID_INPUT");
   if(input.operation===connectorInspect&&(!plain(cp)||Reflect.ownKeys(cp).length!==1||!identifier(cp.id)))return fail("INVALID_INPUT");
   if(input.operation===connectorReconcile){
    if(!plain(cp)||Reflect.ownKeys(cp).length!==8||![cp.identity_binding,cp.registry_revision].every(hex))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,...projection}=cp;
    if(!profileWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const profile=[profileInspect,profilePlan,profileReconcile].includes(input.operation),pp=input.parameters;
  if(profile){
   if(input.operation===profilePlan&&!profileInput(pp))return fail("INVALID_INPUT");
   if(input.operation===profileInspect&&(!plain(pp)||Reflect.ownKeys(pp).length!==1||!identifier(pp.id)))return fail("INVALID_INPUT");
   if(input.operation===profileReconcile){
    if(!plain(pp)||Reflect.ownKeys(pp).length!==8||![pp.identity_binding,pp.registry_revision].every(hex))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,...projection}=pp;
    if(!profileWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const logSource=[logSourceInspect,logSourcePlan,logSourceReconcile].includes(input.operation),lp=input.parameters;
  if(logSource){
   if(input.operation===logSourcePlan&&!logSourceInput(lp))return fail("INVALID_INPUT");
   if(input.operation===logSourceInspect&&(!plain(lp)||Reflect.ownKeys(lp).length!==1||!identifier(lp.id)))return fail("INVALID_INPUT");
   if(input.operation===logSourceReconcile){
    if(!plain(lp)||Reflect.ownKeys(lp).length!==14||![lp.identity_binding,lp.registry_revision].every(hex))return fail("INVALID_INPUT");
    const {desired_revision,identity_binding,registry_revision,...projection}=lp;
    if(!logSourceWitness({...projection,definition_revision:desired_revision}))return fail("INVALID_INPUT");
   }
  }
  const watchlist=[watchlistInspect,watchlistPlan,watchlistReconcile].includes(input.operation);
  const wp=input.parameters;
  if(watchlist){
   if(input.operation===watchlistPlan&&!watchlistInput(wp))return fail("INVALID_INPUT");
   if(input.operation===watchlistInspect&&(!plain(wp)||Reflect.ownKeys(wp).length!==1||!identifier(wp.id)))return fail("INVALID_INPUT");
   if(input.operation===watchlistReconcile&&(!plain(wp)||Reflect.ownKeys(wp).length!==10||!identifier(wp.id)||
     !watchlistName(wp.name)||!watchlistType(wp.type)||!Number.isSafeInteger(wp.value_count)||wp.value_count<1||wp.value_count>2000||
     ![wp.desired_revision,wp.identity_binding,wp.registry_revision].every(hex)||!nativeScope(wp)))return fail("INVALID_INPUT");
  }
  // Object changes: Node derives the request from the observed object, Core derives it once more.
  const change=input.operation===changePlan?changeInput(input.parameters):null;
  const changed=input.operation===changeReconcile?changeRecovery(input.parameters):null;
  if([changePlan,changeReconcile].includes(input.operation)&&!change&&!changed)return fail("INVALID_INPUT");
  const lookup=input.operation===lookupOperation?lookupInput(input.parameters):null;
  if(input.operation===lookupOperation&&!lookup)return fail("INVALID_INPUT");
  const internal=input.operation===planOperation||input.operation===recoveryOperation;
  const admission=input.operation==="internal.soc.admission.verify";
  const workTenant=admission||input.operation==="internal.work.tenant.verify";
  // With a name, the check is for the tenant that has this name at the moment of the check.
  const called=!admission&&workTenant&&plain(input.parameters)&&Object.hasOwn(input.parameters,"tenant_name");
  if(called&&!rosterInput({view:"lookup",name:input.parameters.tenant_name}))return fail("INVALID_INPUT");
  if(workTenant&&(!plain(input.parameters)||Reflect.ownKeys(input.parameters).length!==(called?2:1)||
    !identifier(input.parameters.selected_tenant_id)||["all","all-tenants","all_tenants","root","root_tenant"].includes(input.parameters.selected_tenant_id.toLowerCase())))return fail("INVALID_INPUT");
  const roster=input.operation===rosterOperation?rosterInput(input.parameters):null;
  if(input.operation===rosterOperation&&!roster)return fail("INVALID_INPUT");
  const athRead=athReadRegistry.operation(input.operation,athReadRegistry.revision)!==undefined;
  const socRead=socReadRegistry.operation(input.operation,socReadRegistry.revision)!==undefined;
  const rename=input.operation===renamePlan||input.operation===renameReconcile;
  const renameRecovery=input.operation===renameReconcile;
  let renameParameters=null,renameScope=null;
  if(rename){
    if(!plain(input.parameters))return fail("INVALID_INPUT");
    if(renameRecovery){
      const {desired_revision,build_revision,tenant_id,organization_id,identity_binding,registry_revision,...parameters}=input.parameters;
      renameScope={desired_revision,build_revision,tenant_id,organization_id,identity_binding,registry_revision};
      renameParameters=renameInput(parameters);
      if(!nativeScope(renameScope)||![desired_revision,identity_binding,registry_revision].every(hex))return fail("INVALID_INPUT");
    }else renameParameters=renameInput(input.parameters);
    if(!renameParameters)return fail("INVALID_INPUT");
  }
  const commentPlan=input.operation===commentPlanOperation,commentRecovery=input.operation===commentReconcile;
  let commentParameters=commentPlan?commentInput(input.parameters):null,commentEvidence=null;
  if(commentRecovery){
    if(!plain(input.parameters))return fail("INVALID_INPUT");
    const {assigned_id,build_revision,organization_id,case_revision,comments_revision,identity_binding,registry_revision,...parameters}=input.parameters;
    commentEvidence={assigned_id,build_revision,organization_id,case_revision,comments_revision,identity_binding,registry_revision};
    commentParameters=commentInput(parameters);
    if(!commentParameters||assigned_id!==null&&!identifier(assigned_id)||![build_revision,case_revision,comments_revision,identity_binding,registry_revision].every(hex)||
       !nativeScope({...commentEvidence,tenant_id:commentParameters.selected_tenant_id}))return fail("INVALID_INPUT");
  }
  if(commentPlan&&!commentParameters)return fail("INVALID_INPUT");
  const manual=input.operation===manualPlanOperation;
  const m=input.parameters;
  if(manual&&!manualInput(m))return fail("INVALID_INPUT");
  if(!lookup&&!roster&&!change&&!changed&&!workTenant&&!creation&&!reconcile&&!internal&&!athRead&&!socRead&&!manual&&!rename&&!commentPlan&&!commentRecovery&&!watchlist&&!sensor&&!logSource&&!profile&&!connector&&!receiver&&!detection&&!enrichment&&!traffic&&!ingestion&&!allowed.has(input.operation))return fail("UNVERIFIED_OPERATION");
  const inspection=internal?scheduleInput(input.parameters,input.operation===recoveryOperation):null;
  if(internal&&!inspection)return fail("INVALID_INPUT");
  const active=current;
  if(!active||active.page!==page||!active.live()||phase()!=="AI")return bindingFailure(page);
  if(busy)return fail("BROWSER_BUSY");
  busy=true;
  // Outer plans and lifecycle inspections may start with ordinary GET leaves.
  // Preserve the build rejection even when a nested engine redacts exceptions.
  // The selected-tenant ATH has a build approval of its own. The evaluator checks that approval on every step, so the
  // sign-in checks around it must not ask for a build that admits all effects.
  const selectedAth=creation==="ath.definition.create"&&Object.hasOwn(creationParameters,"selected_tenant_id")||
    reconcile==="ath.definition.create"&&Object.hasOwn(reconciliation.parameters,"selected_tenant_id");
  // The analysis and its comment need a build that admits the comment, not one that admits every effect.
  const request=active.request=admission||commentPlan||commentRecovery?commentRequest():{denied:null,scopedAlertRead,requiresAllEffects:
    input.operation==="internal.ath.selected_lifecycle"?"ath.history":
    !(workTenant||roster||athRead||socRead||selectedAth||change||changed||lookup||input.operation===profileInspect)||
    input.operation==="internal.ath.lifecycle"};
  // What an analysis cites is read again only to see that the Alert is the same, so that read leaves the originals out.
  request.originalEvents=["internal.soc.selected_alert","internal.soc.selected_case_alerts"].includes(input.operation)&&input.parameters?.include_source===true;
  request.signal=signal;
  request.until=until;
  // The reads of a plan share the window of the call with the reads around them.
  const asks=async given=>page.evaluate(browserRead,{...given,callWindow:await windowOf(page,request)});
  if(change||input.operation===planOperation||creation||manual||commentPlan||rename&&!renameRecovery||input.operation===watchlistPlan||input.operation===sensorPlan||input.operation===logSourcePlan||input.operation===profilePlan||input.operation===connectorPlan||input.operation===receiverPlan||input.operation===detectionPlan||input.operation===enrichmentPlan||input.operation===trafficPlan)active.plan=null;
  try{
   let result;
   if(lookup){
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    // It ends by itself in time to say how far it came.
    const budget=Math.floor(Math.min(45000,until===null?45000:until-performance.now()-2500));
    if(budget<3000)return fail("DEADLINE_REACHED");
    const value=await page.evaluate(lookupPage,{origin,expected:account,binding:active.pin,approvedBuilds,lookup,budget});
    if(value?.status!=="OK"){
     const status=changeFailure.has(value?.status)?value.status:"UPSTREAM_ERROR",reason=value?.data?.reason;
     return typeof reason==="string"&&/^[a-z0-9_]{1,80}$/u.test(reason)?{status,data:{reason}}:fail(status);
    }
    if(!lookupValid(lookup,value.data))return fail("UPSTREAM_ERROR");
    result={status:"OK",data:value.data};
   }
   else if(change||changed){
    if(changed&&(changed.scope.identity_binding!==active.pin||changed.scope.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const p=change??changed.change,id=p.action==="run"?p.id:changed?.assigned_id??p.id;
    const value=await page.evaluate(objectChangePage,{origin,expected:account,binding:active.pin,approvedBuilds,change:p,effect:null,
      needs:change?changeNeeds(p):{name:null,query_id:null,run:p.action==="run",...(p.action==="run"?{after:changed.run}:{}),...(p.object==="alert"?{desired:changed.scope.desired_revision}:{})},
      lookup:id===undefined?null:{id,assigned:p.action!=="run"&&changed?.assigned_id!=null}});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    const refused=answer=>{
     const status=changeFailure.has(answer?.status)?answer.status:"UPSTREAM_ERROR",reason=answer?.data?.reason;
     return typeof reason==="string"&&/^[a-z0-9_]{1,80}$/u.test(reason)?{status,data:{reason}}:fail(status);
    };
    if(value?.status!=="OK")return refused(value);
    if(!nativeScope(d)||d.tenant_id!==p.selected_tenant_id||changed&&(d.build_revision!==changed.scope.build_revision||d.organization_id!==changed.scope.organization_id))
     return fail("REVISION_CHANGED");
    // The run is named beside the confirmed change, never inside it: a later manual run must not alter what was confirmed.
    if(changed)result=changeWitnessed(changed,d)?{status:"OK",data:structuredClone(input.parameters),...(p.action==="run"?{observed_run:d.context.run}:{})}:fail("NOT_OBSERVED");
    else{
     const derived=deriveChange(p,d,account);
     if(derived.status!=="OK")return refused(derived);
     const {status:_,...plan}=derived,{absent:__,...context}=d.context;
     const data={...plan,body_json:JSON.stringify(plan.body),before:d.before,aux:d.aux,context,build_revision:d.build_revision,tenant_id:d.tenant_id,
      organization_id:d.organization_id,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
     if(Buffer.byteLength(JSON.stringify({parameters:p,evidence:data}))>65536)return fail("LIMIT_EXCEEDED");
     result={status:"NATIVE_PLAN",data};
    }
   }
   else if(called){
    const {selected_tenant_id,tenant_name}=input.parameters,read=await active.bound.readTenantRoster();
    if(read.status!=="OK")result={status:read.status};
    else{
     const {match,tenants,role,source}=rosterAnswer({view:"lookup",name:tenant_name},read.data),[one]=tenants;
     result=match==="MATCHED"&&one.tenant_id===selected_tenant_id&&one.name===tenant_name?
      {status:"OK",data:{selected_tenant_id,role,source,authorization:"unverified"}}:
      {status:read.data.items.some(({cust_id})=>cust_id===selected_tenant_id)?"REVISION_CHANGED":"NOT_OBSERVED"};
    }
   }
   else if(workTenant)result=await active.bound.inspectTenantCandidate(input.parameters);
   else if(roster){
    const read=await active.bound.readTenantRoster();
    result=read.status==="OK"?{status:"OK",data:rosterAnswer(roster,read.data)}:{status:read.status};
   }
   else if(athRead)result=await active.athReads.execute(input.operation,input.parameters,athReadRegistry.revision);
   else if(socRead)result=await active.socReads.execute(input.operation,input.parameters,socReadRegistry.revision);
   else if(sensor){
    if(sensorRecovery&&(ss.identity_binding!==active.pin||ss.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const scope=sensorRecovery?Object.fromEntries(Object.entries(ss).filter(([k])=>!["identity_binding","registry_revision"].includes(k))):{};
    const value=await asks({origin,op:{id:sensorOperation,path:"/api/devices/_assign_policy_to_engine",method:"PUT"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters:sp,
      nativeSensorAssignment:{mode:sensorRecovery?"reconcile":"plan",...scope}});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(sensorRecovery){
     if(value?.status!=="OK")return readFailure(value);
     const expected={engid:sp.id,...sp.assignment,propagation:"NOT_VERIFIED",...scope};
     if(!isDeepStrictEqual(value.data,expected))return fail("UPSTREAM_ERROR");
     result={status:"OK",data:{...expected,identity_binding:active.pin,registry_revision:ss.registry_revision}};
    }else{
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!sensorPlanValid(sp,value.data))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...value.data,body_json:JSON.stringify(value.data.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }
   }
   else if(traffic){
    const recovery=input.operation===trafficReconcile,plan=input.operation===trafficPlan;
    if(recovery&&(tp.identity_binding!==active.pin||tp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      ...trafficEvaluator(plan?tp:{id:tp.id,kind:tp.kind,cust_id:recovery?tp.tenant_id:tp.cust_id},plan?"plan":"inspect")});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!trafficPlanValid(tp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     const {kind,...view}=d??{};
     if(!profileWitness(view)||kind!==tp.kind||d.id!==tp.id||d.tenant_id!==(recovery?tp.tenant_id:tp.cust_id))return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,tp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(receiver){
    const recovery=input.operation===receiverReconcile,plan=input.operation===receiverPlan;
    if(recovery&&(rp.identity_binding!==active.pin||rp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      ...receiverEvaluator(plan?rp:{id:rp.id,selected_tenant_id:recovery?rp.tenant_id:rp.selected_tenant_id},plan?"plan":"inspect")});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!receiverPlanValid(rp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     if(!profileWitness(d)||d.id!==rp.id||d.tenant_id!==(recovery?rp.tenant_id:rp.selected_tenant_id))return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,rp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(detection){
    const recovery=input.operation===detectionReconcile,plan=input.operation===detectionPlan;
    if(recovery&&(dp.identity_binding!==active.pin||dp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      ...detectionEvaluator(plan?dp:{id:dp.id,kind:dp.kind},plan?"plan":"inspect")});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!detectionPlanValid(dp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     if(!detectionWitness(d)||d.id!==dp.id)return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(dp.kind==="assign")witness.kind="assign";
      if(!isDeepStrictEqual(witness,dp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(enrichment){
    const recovery=input.operation===enrichmentReconcile,plan=input.operation===enrichmentPlan;
    if(recovery&&(ep.identity_binding!==active.pin||ep.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      ...enrichmentEvaluator(plan?ep:{id:ep.id,...(ep.id==="custom-geo"?{ip:ep.ip}:{})},plan?"plan":"inspect")});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!enrichmentPlanValid(ep,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     const {ip,...view}=d??{};
     if(!profileWitness(ep.id==="custom-geo"?view:d)||d.id!==ep.id||(ep.id==="custom-geo"&&ip!==ep.ip))return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,ep))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(ingestion){
    const {tenant_id,organization_id,build_revision,sensor_id,profile_id,source,parser,event_type,start,end}=ip;
    const scope={tenant_id,organization_id,build_revision};
    const leaf=async(id,path,method,parameters)=>{
     if(!active.live()||phase()!=="AI"||(await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
     const v=await asks({origin,op:{id,path,method},field:"trusted_binding",expected:account,
       denial:false,approvedBuilds,binding:active.pin,parameters,nativeIngestionScope:scope});
     if(!active.live()||phase()!=="AI"||(await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
     if(v?.status!=="OK")return readFailure(v);
     if(!plain(v.data)||Object.keys(scope).some(k=>v.data[k]!==scope[k]))return fail("FORBIDDEN");
     return v;
    };
    const assignment=()=>leaf("sensor.profile.assigned","/api/devices","GET",{id:sensor_id});
    const first=await assignment();
    if(first.status!=="OK")return first;
    if(first.data.engid!==sensor_id||!identifier(first.data.profile_id))return fail("UPSTREAM_ERROR");
    const verify=await leaf("ingestion.syslog.verify","/api/queries/_test","POST",{source,parser,event_type,start,end});
    if(verify.status!=="OK")return verify;
    const errors=await leaf("ingestion.syslog.errors","/api/queries/_test","POST",{source,parser,start,end});
    if(errors.status!=="OK")return errors;
    const last=await assignment();
    if(last.status!=="OK")return last;
    if(!isDeepStrictEqual(first.data,last.data))return fail("REVISION_CHANGED");
    const sample=(v,allowed)=>{
     const d=v.data;
     return Reflect.ownKeys(d).length===8&&d.window_start===start&&d.window_end===end&&
       Number.isSafeInteger(d.reported_total)&&d.reported_total>=0&&d.completeness==="unverified"&&
       (d.reported_total===0?d.sample==="not_observed":allowed.includes(d.sample))?
       {window_start:start,window_end:end,reported_total:d.reported_total,sample:d.sample,completeness:"unverified"}:null;
    };
    const normalized=sample(verify,["normalized_match","parser_error"]),parser_errors=sample(errors,["parser_error","empty_error_field"]);
    if(!normalized||!parser_errors)return fail("UPSTREAM_ERROR");
    result={status:"OK",data:{...scope,sensor_id,expected_profile_id:profile_id,observed_profile_id:first.data.profile_id,
      assignment:first.data.profile_id===profile_id?"SAVED_AND_ASSIGNED":"ASSIGNMENT_MISMATCH",
      normalized,parser_errors,propagation:"NOT_VERIFIED",causality:"unverified",effect:"none"}};
   }
   else if(connector){
    const recovery=input.operation===connectorReconcile,plan=input.operation===connectorPlan;
    if(recovery&&(cp.identity_binding!==active.pin||cp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      ...connectorEvaluator(plan?cp:{id:cp.id},plan?"plan":"inspect")});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!connectorPlanValid(cp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     if(!profileWitness(d)||d.id!==cp.id)return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,cp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(profile){
    const recovery=input.operation===profileReconcile,plan=input.operation===profilePlan;
    if(recovery&&(pp.identity_binding!==active.pin||pp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      ...profileEvaluator(plan?pp:{id:pp.id},plan?"plan":"inspect"),packetReceivers});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!profilePlanValid(pp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     if(!profileWitness(d)||d.id!==pp.id)return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,pp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(logSource){
    const recovery=input.operation===logSourceReconcile,plan=input.operation===logSourcePlan;
    if(recovery&&(lp.identity_binding!==active.pin||lp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,op:{id:"log_source.parser.update",path:"/api/logfwd_ingestion_ports",method:"PUT"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      parameters:plan?lp:{id:lp.id},nativeLogSourcePlan:{mode:plan?"plan":"inspect"}});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!logSourcePlanValid(lp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     if(!logSourceWitness(d)||d.id!==lp.id)return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,lp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(watchlist){
    const recovery=input.operation===watchlistReconcile,plan=input.operation===watchlistPlan;
    if(recovery&&(wp.identity_binding!==active.pin||wp.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,op:{id:"watchlist.rename",path:"/api/lookups",method:"PUT"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      parameters:plan?wp:{id:wp.id},nativeWatchlistPlan:{mode:plan?"plan":"inspect"}});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(plan){
     if(value?.status!=="NATIVE_PLAN")return readFailure(value);
     if(!watchlistPlanValid(wp,d))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else{
     if(value?.status!=="OK")return readFailure(value);
     if(!watchlistWitness(d)||d.id!==wp.id)return fail("UPSTREAM_ERROR");
     if(recovery){
      const {definition_revision,...projection}=d;
      const witness={...projection,desired_revision:definition_revision,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision};
      if(!isDeepStrictEqual(witness,wp))return fail("REVISION_CHANGED");
      result={status:"OK",data:witness};
     }else result={status:"OK",data:d};
    }
   }
   else if(commentRecovery){
    const p=commentParameters,d=commentEvidence;
    // Only the person who sent it can confirm it. Neither a later Reach nor a later product build makes it unconfirmable.
    if(d.identity_binding!==active.pin)return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,op:{id:commentOperation,path:"/api/cases",method:"POST"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters:{id:p.id,comment:p.comment},
      nativeCaseCommentPlan:commentScope(p,d,"reconcile",d.assigned_id)});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(value?.status!=="OK")return readFailure(value);
    const saved=value.data,expected={id:p.id,assigned_id:d.assigned_id,tenant_id:p.selected_tenant_id,
      organization_id:d.organization_id,analysis_sha256:p.analysis_sha256,other_comments_unchanged:saved?.other_comments_unchanged};
    if(!isDeepStrictEqual(saved,expected)||!identifier(saved.assigned_id)||typeof saved.other_comments_unchanged!=="boolean")return fail("UPSTREAM_ERROR");
    result={status:"OK",data:{...expected,identity_binding:active.pin}};
   }
   else if(commentPlan){
    // A fresh relation witness on the exact registered allocation is
    // independent of the raw evaluator's case and comment-list revisions.
    const p=commentParameters,scope={selected_tenant_id:p.selected_tenant_id,id:p.id};
    if((await active.bound.status()).authenticated!==true)return request.denied?fail(request.denied):fail("AUTH_REQUIRED");
    const value=await asks({origin,op:{id:"case.comment.create",path:"/api/cases",method:"POST"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
      parameters:{id:p.id,comment:p.comment},nativeCaseCommentPlan:{tenant_id:p.selected_tenant_id,analysis_sha256:p.analysis_sha256,relation_revision:p.relation_revision}});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(value?.status!=="NATIVE_PLAN")return readFailure(value);
    const d=value.data;
    if(!plain(d)||Reflect.ownKeys(d).length!==6||!nativeScope(d)||d.tenant_id!==p.selected_tenant_id||
       ![d.case_revision,d.comments_revision].every(hex)||!isDeepStrictEqual(d.body,{comment:p.comment}))return fail("UPSTREAM_ERROR");
    // Read last, so a Case that changed before or during the plan is refused. The Core reads the inventory itself right
    // before it asks for the plan, and the plan has just compared the Alerts of the Case with it: an inventory of the last
    // minute, by this same person on this same page, is not read a second time.
    const recent=inventoried?.key===JSON.stringify([scope.selected_tenant_id,scope.id])&&Date.now()-inventoried.at<60000&&
      inventoried.data.relation_revision===p.relation_revision?{status:"OK",data:inventoried.data}:null;
    const inventory=recent??await active.socReads.execute("internal.soc.selected_case_inventory",scope,socReadRegistry.revision);
    if(inventory?.status!=="OK")return request.denied?fail(request.denied):request.unfinished?fail("READING_UNFINISHED"):readFailure(inventory);
    if(inventory.data.relation_revision!==p.relation_revision||inventoryDigest(inventory)!==p.inventory_sha256)return fail("REVISION_CHANGED");
    // Only the exact fenced private effect may consume this plan.
    result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,
      registry_revision:nativeOperationRegistry.revision,relation_revision:p.relation_revision,
      analysis_sha256:p.analysis_sha256,inventory_sha256:p.inventory_sha256}};
   }
   else if(rename){
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(renameRecovery&&(renameScope.identity_binding!==active.pin||renameScope.registry_revision!==nativeOperationRegistry.revision))return fail("REVISION_CHANGED");
    const scope=renameRecovery?{mode:"reconcile",desired_revision:renameScope.desired_revision,build_revision:renameScope.build_revision,tenant_id:renameScope.tenant_id,organization_id:renameScope.organization_id}:{mode:"plan"};
    const value=await active.raw.inspectQueryRename(account,active.pin,renameParameters,scope);
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const d=value?.data;
    if(renameRecovery){
      if(value?.status!=="OK")return readFailure(value);
      const {identity_binding,registry_revision,...expected}=renameScope;
      if(!isDeepStrictEqual(d,{id:renameParameters.id,name:renameParameters.name,...expected}))return fail("UPSTREAM_ERROR");
      result={status:"OK",data:{...d,identity_binding,registry_revision}};
    }else{
      if(value?.status!=="NATIVE_PLAN")return readFailure(value);
      if(!plain(d)||Reflect.ownKeys(d).length!==6||!nativeScope(d)||d.definition_revision!==renameParameters.definition_revision||!hex(d.desired_revision)||d.desired_revision===d.definition_revision||!isDeepStrictEqual(d.body,{name:renameParameters.name}))return fail("UPSTREAM_ERROR");
      result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(d.body),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }
   }
   else if(manual){
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await active.raw.planAthManual(account,active.pin,structuredClone(m));
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(value?.status!=="NATIVE_PLAN")return readFailure(value);
    const d=value.data,b=d?.body;
    if(!plain(d)||Reflect.ownKeys(d).length!==7||!nativeScope(d)||!hex(d.query_revision)||d.definition_revision!==m.definition_revision||
       !(d.previous_start===null||Number.isSafeInteger(d.previous_start)&&d.previous_start>0)||!plain(b)||b.id!==m.id||b.name!==m.expected_name||b.active!==false||b.cust_id!==d.tenant_id||b.org_id!==d.organization_id||
       !identifier(b.query_id)||typeof b.query_name!=="string"||b.disp_status!=="Inactive"||b.last_checked!==""||b.last_triggered!==""||b.is_using_built_in_detection!==false||JSON.stringify(b).length>32768)return fail("UPSTREAM_ERROR");
    // Cache exact evidence; only the fenced private effect IPC can consume it after durable admission.
    result={status:"NATIVE_PLAN",data:{...d,body_json:JSON.stringify(b),identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
   }
   else if(reconcile){
    const {parameters,scope,assigned_id}=reconciliation;
    if(scope.identity_binding!==active.pin||scope.registry_revision!==nativeOperationRegistry.revision)
      return fail("REVISION_CHANGED");
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await asks({origin,op:{id:reconcile,path:creationPath(reconcile),method:"POST"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,
      ...(reconcile==="detection.profile.create"?{nativeDetectionCreate:detectionCreationScope(scope,"reconcile",assigned_id)}:
        {nativeAthQueryRevision:scope.query_revision??null,nativeCreation:creationScope(reconcile,scope,"reconcile",assigned_id),
         nativeCompiledQuery:compileCreationQuery(parameters,buildDigest)})});
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(value?.status!=="OK")return readFailure(value);
    const {identity_binding,registry_revision,...expectedScope}=scope;
    if(Object.hasOwn(parameters,"expression")){
     if(!plain(value.data))return fail("UPSTREAM_ERROR");
     const {conditions,...actualScope}=value.data;
     if(!isDeepStrictEqual(actualScope,{id:assigned_id,...expectedScope})||
        !verifyCreationQuery(parameters,buildDigest,conditions))return fail("NOT_OBSERVED");
    }else if(!isDeepStrictEqual(value.data,{id:assigned_id,...expectedScope}))return fail("UPSTREAM_ERROR");
    result={status:"OK",data:{id:assigned_id,...scope}};
   }
   else if(creation){
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const compiled=compileCreationQuery(creationParameters,buildDigest);
    const value=creation==="detection.profile.create"?await asks({origin,op:{id:creation,path:creationPath(creation),method:"POST"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters:creationParameters,nativeDetectionCreate:{mode:"plan"}}):
      await active.raw.planCreation(creation,account,active.pin,creationParameters,compiled);
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(value?.status!=="NATIVE_PLAN")return readFailure(value);
    const data=value.data,ath=creation==="ath.definition.create";
    if(creation==="detection.profile.create"){
     if(!plain(data)||Reflect.ownKeys(data).length!==3||!hex(data.build_revision)||!routeName(data.organization_id)||
        !isDeepStrictEqual(data.body,{name:creationParameters.name}))return fail("UPSTREAM_ERROR");
    }else if(!plain(data)||Reflect.ownKeys(data).length!==(ath?5:4)||!nativeScope(data)||!plain(data.body)||
       data.tenant_id!==data.body.cust_id||
       !(ath?hex(data.query_revision)&&(Object.hasOwn(creationParameters,"selected_tenant_id")?
          data.tenant_id===creationParameters.selected_tenant_id&&selectedAthBody(data.body,creationParameters,account):
          inactiveAthBody(data.body,creationParameters,account)):
        compiled?isDeepStrictEqual(data.body,{name:creationParameters.name,cust_id:data.tenant_id,conditions:compiled.conditions}):
        savedQueryCreateBody(data.body,creationParameters)))return fail("UPSTREAM_ERROR");
    // Exact private evidence is cached only for a subsequent fenced effect.
    result={status:"NATIVE_PLAN",data:{...data,body_json:JSON.stringify(data.body),
      identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
   }
   else if(!internal)result=await active.dispatch(input.operation,input.parameters);
   else{
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const {parameters,query_revision}=inspection;
    const recovery=input.operation===recoveryOperation;
    const value=recovery?
      await active.raw.inspectAthScheduleOutcome(account,active.pin,parameters,query_revision):
      await active.raw.planAthSchedule(account,active.pin,parameters);
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(recovery&&value?.status==="OK"){
     const data=value.data;
     if(!plain(data)||Reflect.ownKeys(data).length!==(parameters.expected_definition?9:8)+(parameters.expected_definition?.query_id?1:0)||!nativeScope(data)||data.id!==parameters.id||
        data.name!==parameters.name||data.active!==(parameters.expected_definition?.activation?.desired_active??false)||data.interval_minutes!==parameters.interval_minutes||
        data.query_revision!==query_revision||(parameters.expected_definition?.query_id?data.query_id!==parameters.query_id:Object.hasOwn(data,"query_id"))||
        (parameters.expected_definition?data.minimum_hits!==parameters.minimum_hits:Object.hasOwn(data,"minimum_hits")))return fail("UPSTREAM_ERROR");
     result={status:"OK",data:{...data,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else if(!recovery&&value?.status==="NATIVE_PLAN"){
     const data=value.data;
     if(!plain(data)||Reflect.ownKeys(data).length!==5||!nativeScope(data)||!plain(data.body)||
        data.tenant_id!==data.body.cust_id||!hex(data.query_revision)||
        (parameters.expected_definition?.destination_query_revision!==undefined&&parameters.expected_definition.destination_query_revision!==data.query_revision)||
        (parameters.expected_definition?.activation!==undefined&&parameters.expected_definition.activation.query_revision!==data.query_revision)||
        !inactiveAthBody(data.body,parameters))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...data,body_json:JSON.stringify(data.body),identity_binding:active.pin,
       registry_revision:nativeOperationRegistry.revision}};
    }else if(!recovery&&value?.status==="UNCHANGED"){
     const data=value.data;
     result=parameters.interval_minutes===parameters.expected_minutes&&data?.id===parameters.id&&
       data.name===parameters.name&&data.active===(parameters.expected_definition?.activation?.desired_active??false)&&data.interval_minutes===parameters.interval_minutes&&
       (!parameters.expected_definition||parameters.expected_definition.name===parameters.name&&parameters.expected_definition.minimum_hits===parameters.minimum_hits&&
        (parameters.expected_definition.query_id??parameters.query_id)===parameters.query_id&&
        (!parameters.expected_definition.activation||parameters.expected_definition.activation.expected_active===parameters.expected_definition.activation.desired_active))?
       {status:"UNCHANGED",data:{id:data.id,name:data.name,active:data.active,interval_minutes:data.interval_minutes}}:
       fail("UPSTREAM_ERROR");
    }else result=readFailure(value);
   }
   if(["OK","NATIVE_PLAN","UNCHANGED"].includes(result.status)){
    const verdict=await settled(active,request,input.parameters?.selected_tenant_id);
    if(verdict!=="OK")return fail(verdict);
   }
   if(current!==active||!active.live()||phase()!=="AI")return fail("AUTH_REQUIRED");
   if(request.denied)return fail(request.denied);
   if(request.unfinished)return fail("READING_UNFINISHED");
   if(input.operation===planOperation&&result.status==="NATIVE_PLAN"){
    // The original plan belongs to this page/epoch. A later planning call
    // supersedes it; recovery and public previews never create a grant.
    active.plan={operation:scheduleOperation,parameters:structuredClone(inspection.parameters),data:structuredClone(result.data)};
   }
   if(change&&result.status==="NATIVE_PLAN")active.plan={operation:changeOperation,parameters:structuredClone(change),data:structuredClone(result.data)};
   if(input.operation===trafficPlan&&result.status==="NATIVE_PLAN")active.plan={operation:trafficOperation,parameters:structuredClone(tp),data:structuredClone(result.data)};
   if(input.operation===enrichmentPlan&&result.status==="NATIVE_PLAN")active.plan={operation:enrichmentOperation,parameters:structuredClone(ep),data:structuredClone(result.data)};
   if(input.operation===detectionPlan&&result.status==="NATIVE_PLAN")active.plan={operation:detectionOperation,parameters:structuredClone(dp),data:structuredClone(result.data)};
   if(input.operation===receiverPlan&&result.status==="NATIVE_PLAN")active.plan={operation:receiverOperation,parameters:structuredClone(rp),data:structuredClone(result.data)};
   if(input.operation===connectorPlan&&result.status==="NATIVE_PLAN")active.plan={operation:connectorOperation,parameters:structuredClone(cp),data:structuredClone(result.data)};
   if(input.operation===profilePlan&&result.status==="NATIVE_PLAN")active.plan={operation:profileOperation,parameters:structuredClone(pp),data:structuredClone(result.data)};
   if(input.operation===logSourcePlan&&result.status==="NATIVE_PLAN")active.plan={operation:logSourceOperation,parameters:structuredClone(lp),data:structuredClone(result.data)};
   if(input.operation===sensorPlan&&result.status==="NATIVE_PLAN")active.plan={operation:sensorOperation,parameters:structuredClone(sp),data:structuredClone(result.data)};
   if(input.operation===watchlistPlan&&result.status==="NATIVE_PLAN")active.plan={operation:watchlistOperation,parameters:structuredClone(wp),data:structuredClone(result.data)};
   if(commentPlan&&result.status==="NATIVE_PLAN")active.plan={operation:commentOperation,parameters:structuredClone(commentParameters),data:structuredClone(result.data)};
   if(rename&&!renameRecovery&&result.status==="NATIVE_PLAN")active.plan={operation:renameOperation,parameters:structuredClone(renameParameters),data:structuredClone(result.data)};
   if(manual&&result.status==="NATIVE_PLAN")active.plan={operation:manualOperation,parameters:structuredClone(m),data:structuredClone(result.data)};
   if(creation&&result.status==="NATIVE_PLAN")
    active.plan={operation:creation,parameters:structuredClone(creationParameters),data:structuredClone(result.data)};
   return result;
  }catch(error){
   return fail(current===active&&active.live()&&phase()==="AI"?
    request.denied??buildDenial(error)??"UPSTREAM_ERROR":"UPSTREAM_ERROR");
  }finally{await releaseWindow(active.request);active.request=null;busy=false;}
 }
 // The Case inventory around a comment names the reviewed read it is, for a build that is approved for exact GETs only.
 const commentRequest=()=>({denied:null,requiresAllEffects:"case.comment",
  scopedAlertRead:"soc.case.inventory"});
 // Private Core IPC only; never reachable from execute()/native_read.
 async function executeEffect(page,input,signal){
  // Until the request itself is made nothing has been sent, and the caller is told so in the one form that counts as proof: a
  // refusal in any other words would leave its request open, and the object held by it, for good.
  const unsent=status=>({status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:status}});
  if(!dormant&&!servedEffects.has(input?.operation))return unsent("INVALID_INPUT");
  if(!plain(input)||Reflect.ownKeys(input).length!==3||!(input.operation===changeOperation||input.operation===scheduleOperation||input.operation===manualOperation||input.operation===renameOperation||input.operation===commentOperation||input.operation===watchlistOperation||input.operation===sensorOperation||input.operation===logSourceOperation||input.operation===profileOperation||input.operation===connectorOperation||input.operation===receiverOperation||input.operation===detectionOperation||input.operation===enrichmentOperation||input.operation===trafficOperation||creationPath(input.operation))||
     !Object.hasOwn(input,"parameters")||!Object.hasOwn(input,"plan"))return unsent("INVALID_INPUT");
  const creation=creationPath(input.operation);
  const manual=input.operation===manualOperation;
  const rename=input.operation===renameOperation;
  const comment=input.operation===commentOperation;
  const watchlist=input.operation===watchlistOperation;
  const sensor=input.operation===sensorOperation;
  const logSource=input.operation===logSourceOperation;
  const profile=input.operation===profileOperation;
  const connector=input.operation===connectorOperation;
  const receiver=input.operation===receiverOperation;
  const detection=input.operation===detectionOperation;
  const enrichment=input.operation===enrichmentOperation;
  const traffic=input.operation===trafficOperation;
  const change=input.operation===changeOperation;
  const parametersInput=change?changeInput(input.parameters):traffic?trafficInput(input.parameters):enrichment?enrichmentInput(input.parameters):detection?detectionInput(input.parameters):receiver?receiverInput(input.parameters):connector?connectorInput(input.parameters):profile?profileInput(input.parameters):logSource?logSourceInput(input.parameters):sensor?(sensorInput(input.parameters)?structuredClone(input.parameters):null):watchlist?watchlistInput(input.parameters):comment?commentInput(input.parameters):rename?renameInput(input.parameters):manual?manualInput(input.parameters):creation?creationInput(input.operation,input.parameters):scheduleInput(input.parameters,false)?.parameters;
  if(!parametersInput||!plain(input.plan))return unsent("INVALID_INPUT");
  const active=current;
  const live=()=>current===active&&active?.page===page&&active.live()&&phase()==="AI";
  if(signal?.aborted)return unsent("AUTH_REQUIRED");
  if(!live())return unsent(bindingFailure(page).status);
  if(busy)return unsent("BROWSER_BUSY");
  const planned=active.plan;
  if(!planned||planned.operation!==input.operation||!isDeepStrictEqual(planned.parameters,parametersInput)||
     // An ATH with an action does not fit the worker channel twice, so Core names
     // the exact cached plan by digest. Every other effect still repeats its plan.
     !(change||input.operation==="ath.definition.create"&&Object.hasOwn(parametersInput,"selected_tenant_id")?
       Reflect.ownKeys(input.plan).length===1&&input.plan.sha256===inventoryDigest(planned.data):
       isDeepStrictEqual(planned.data,input.plan)))return unsent("CONFLICT");
  active.plan=null;busy=true;
  if(comment)active.request=commentRequest();
  try{
   if((await active.bound.status()).authenticated!==true||!live()||signal?.aborted)return unsent("AUTH_REQUIRED");
   const data=planned.data,parameters=planned.parameters;
   if(change){
    // What the build does not admit was planned to be looked at. Nothing leaves, and the caller is told so.
    if(data.context?.build_admits_change!==true)return unsent("OPERATION_UNAVAILABLE_ON_BUILD");
    const {method,path,definition_revision,desired_revision,build_revision,tenant_id,organization_id}=data,body_json=data.body===null?null:data.body_json;
    return await runExactEffect(page,{url:origin+path,method,bodyJson:body_json,live,signal,
      run:marker=>page.evaluate(objectChangePage,{origin,expected:account,binding:active.pin,approvedBuilds,change:parameters,needs:changeNeeds(parameters),
        lookup:parameters.id===undefined?null:{id:parameters.id,assigned:false},
        effect:{marker,method,path,body_json,scope:{definition_revision,desired_revision,build_revision,tenant_id,organization_id}}})});
   }
   if(traffic){
    const {definition_revision,desired_revision,build_revision,tenant_id,organization_id}=data;
    const scope={definition_revision,desired_revision,build_revision,tenant_id,organization_id};
    const evaluator=trafficEvaluator(parameters,"effect",scope);
    return await runExactEffect(page,{url:origin+evaluator.op.path+"/"+encodeURIComponent(parameters.id)+"?cust_id="+encodeURIComponent(parameters.cust_id),bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,nativeEffect:marker,...evaluator})});
   }
   if(enrichment){
    const {definition_revision,desired_revision,build_revision,tenant_id,organization_id}=data;
    const scope={definition_revision,desired_revision,build_revision,tenant_id,organization_id};
    return await runExactEffect(page,{url:origin+enrichmentEvaluator(parameters,"effect",scope).op.path,bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,nativeEffect:marker,
        ...enrichmentEvaluator(parameters,"effect",scope)})});
   }
   if(detection){
    const {definition_revision,desired_revision,build_revision,organization_id}=data;
    return await runExactEffect(page,{url:origin+(parameters.kind==="assign"?"/api/dms/profile":"/api/dms/profile_settings"),bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,nativeEffect:marker,
        ...detectionEvaluator(parameters,"effect",{definition_revision,desired_revision,build_revision,organization_id})})});
   }
   if(receiver){
    const {definition_revision,desired_revision,build_revision,tenant_id,organization_id}=data;
    return await runExactEffect(page,{url:origin+"/api/receivers/"+encodeURIComponent(parameters.id),bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,nativeEffect:marker,
        ...receiverEvaluator(parameters,"effect",{definition_revision,desired_revision,build_revision,tenant_id,organization_id})})});
   }
   if(connector){
    const {definition_revision,desired_revision,build_revision,tenant_id,organization_id}=data;
    return await runExactEffect(page,{url:origin+"/api/connectors",bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,nativeEffect:marker,
        ...connectorEvaluator(parameters,"effect",{definition_revision,desired_revision,build_revision,tenant_id,organization_id})})});
   }
   if(profile){
    const {definition_revision,desired_revision,build_revision,tenant_id,organization_id}=data;
    return await runExactEffect(page,{url:origin+"/api/sifter_policies/"+encodeURIComponent(parameters.id),bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,nativeEffect:marker,
        ...profileEvaluator(parameters,"effect",{definition_revision,desired_revision,build_revision,tenant_id,organization_id}),packetReceivers})});
   }
   if(logSource){
    const {desired_revision,build_revision,tenant_id,organization_id}=data;
    return await runExactEffect(page,{url:origin+"/api/logfwd_ingestion_ports",bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,op:{id:"log_source.parser.update",path:"/api/logfwd_ingestion_ports",method:"PUT"},
        field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,nativeEffect:marker,
        nativeLogSourcePlan:{mode:"effect",desired_revision,build_revision,tenant_id,organization_id}})});
   }
   if(sensor){
    const {build_revision,tenant_id,organization_id,definition_revision,desired_revision,profile_revision}=data;
    return await runExactEffect(page,{url:origin+"/api/devices/_assign_policy_to_engine",bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,op:{id:sensorOperation,path:"/api/devices/_assign_policy_to_engine",method:"PUT"},
        field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,nativeEffect:marker,
        nativeSensorAssignment:{mode:"effect",build_revision,tenant_id,organization_id,definition_revision,desired_revision,profile_revision}})});
   }
   if(watchlist){
    const {desired_revision,build_revision,tenant_id,organization_id}=data;
    return await runExactEffect(page,{url:origin+"/api/lookups/"+encodeURIComponent(parameters.id),bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,op:{id:"watchlist.rename",path:"/api/lookups",method:"PUT"},
        field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,nativeEffect:marker,
        nativeWatchlistPlan:{mode:"effect",desired_revision,build_revision,tenant_id,organization_id}})});
   }
   if(comment){
    // The plan read every Alert of the Case. The send itself asks again, right before it, for the Case, the Alerts that
    // belong to it, its comments and whose it is (`nativeCaseCommentPlan`), and refuses when any of them moved. Reading
    // every Alert once more would only make the time between that look and the comment longer, by the size of the Case.
    return await runExactEffect(page,{
      url:origin+"/api/cases/"+encodeURIComponent(parameters.id)+"/comments",method:"POST",bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,op:{id:commentOperation,path:"/api/cases",method:"POST"},
        field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,
        parameters:{id:parameters.id,comment:parameters.comment},nativeEffect:marker,
        nativeCaseCommentPlan:commentScope(parameters,data,"effect")})
    });
   }
   if(rename){
    const {desired_revision,build_revision,tenant_id,organization_id}=data;
    return await runExactEffect(page,{
      url:origin+"/api/queries/"+encodeURIComponent(parameters.id),bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,op:{id:renameOperation,path:"/api/queries",method:"PUT"},
        field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,nativeEffect:marker,
        nativeQueryRename:{mode:"effect",desired_revision,build_revision,tenant_id,organization_id}})
    });
   }
   if(manual){
    const {definition_revision,query_revision,build_revision,tenant_id,organization_id,previous_start}=data;
    return await runExactEffect(page,{
      url:origin+"/api/alert_watchers/run_playbook/"+encodeURIComponent(parameters.id),method:"POST",bodyJson:data.body_json,live,signal,
      run:marker=>page.evaluate(browserRead,{origin,op:{id:manualOperation,path:"/api/alert_watchers/run_playbook",method:"POST"},
        field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,nativeEffect:marker,
        nativeManualEffect:{definition_revision,query_revision,build_revision,tenant_id,organization_id,previous_start}})
    });
   }
   if(creation)return await runExactEffect(page,{
    url:origin+creation,method:"POST",bodyJson:data.body_json,live,signal,
    run:marker=>page.evaluate(browserRead,{origin,op:{id:planned.operation,path:creation,method:"POST"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,
      nativeEffect:marker,...(planned.operation==="detection.profile.create"?{nativeDetectionCreate:detectionCreationScope(data,"effect")}:
      {nativeAthQueryRevision:data.query_revision??null,nativeCreation:creationScope(planned.operation,data,"effect"),nativeCompiledQuery:compileCreationQuery(parameters,buildDigest)})}),
   });
   return await runExactEffect(page,{
    url:origin+"/api/alert_watchers/"+encodeURIComponent(parameters.id),
    bodyJson:data.body_json,live,signal,
    run:marker=>page.evaluate(browserRead,{origin,op:{id:scheduleOperation,path:"/api/alert_watchers",method:"PUT"},
      field:"trusted_binding",expected:account,denial:false,approvedBuilds,binding:active.pin,parameters,
      nativeEffect:marker,nativeAthQueryRevision:data.query_revision,nativeAthEdit:Boolean(parameters.expected_definition)}),
   });
  }catch(error){return fail(live()&&!signal?.aborted?buildDenial(error)??"OUTCOME_UNKNOWN":"OUTCOME_UNKNOWN");}
  finally{await releaseWindow(active.request);active.request=null;busy=false;}
 }
 return Object.freeze({attach,execute,executeEffect,clear});
}
