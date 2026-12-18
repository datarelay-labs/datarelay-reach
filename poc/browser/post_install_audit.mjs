// Post-installation observation through existing scoped native reads.
// The gateway still runs individual actions; this project does not apply a
// customer configuration or infer validation from a configuration inventory.
import {isCustomGeoIp,isPrivateIpCidr} from "../mcp/bound_identity.mjs";
const unavailable=new Set(["INVALID_INPUT","FORBIDDEN","NOT_OBSERVED","UPSTREAM_ERROR","LIMIT_EXCEEDED","UNVERIFIED_OPERATION"]);
const counted=data=>({observed:data.items.length,completeness:data.completeness});
const projections=[
 ["cluster","system.cluster_health",data=>({connected:data.connected,disconnected:data.disconnected,completeness:data.completeness})],
 ["license","license.overview",data=>({platform_status:data.platform_status,edition:data.edition,purchased_sensors:data.purchased_sensors})],
 ["storage","storage.external.list",counted],
 ["receivers","receiver.list",counted],
 ["sensor_profiles","sensor.profile.list",counted],
 ["connectors","connector.list",counted],
 ["parser_ports","ingestion.port.list",counted],
 ["parsers","parser.list",counted],
 ["saved_queries","query.saved.list",counted],
 ["ath_definitions","alert.watcher.list",counted],
 ["alert_filters","alert.view_filter.list",counted],
 ["watchlists","watchlist.list",counted],
 ["traffic_applications","traffic.application.list",counted],
 ["traffic_groups","traffic.group.list",counted],
 ["enrichments","data.enrichment",data=>({items:data.items.map(({type,configuration_rows})=>({type,configuration_rows})),
   completeness:data.completeness})],
 ["recent_ingestion","event.recent",data=>({...counted(data),window_start:data.window_start,window_end:data.window_end})],
 ["detection_rules","detection.list",counted],
 ["custom_dashboards","dashboard.custom.list",counted],
 ["scheduled_reports","report.config.list",counted]
];
const notificationFlags=["license_expired","dp_disk_space_usage","license_expiring","exceeds_license_limit"];

const knownFailure=status=>unavailable.has(status)?status:"UPSTREAM_ERROR";
const plain=value=>value&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const id=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(value);
const timestamp=value=>Number.isSafeInteger(value)&&value>=0&&value<=Date.now();
const scalar=value=>typeof value==="string"&&!!value.trim()&&Buffer.byteLength(value)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
const attempt=async operation=>{
 try{return await operation();}catch{return {status:"UPSTREAM_ERROR"};}
};

async function inspectIdsAssignment(read,{sensor_id,profile_id}){
 const failure=result=>({status:result.status==="AUTH_REQUIRED"?result.status:knownFailure(result.status)});
 const assignment=async()=>{
   const result=await read("sensor.profile.assigned",{id:sensor_id});
   if(result.status!=="OK")return failure(result);
   if(result.data?.engid!==sensor_id||!id(result.data.profile_id))return {status:"UPSTREAM_ERROR"};
   return result.data.profile_id===profile_id?{status:"OK"}:{status:"ASSIGNMENT_MISMATCH"};
 };
 const before=await assignment();
 if(before.status!=="OK")return before;
 const profile=await read("sensor.ids.networks.read",{id:profile_id});
 if(profile.status!=="OK")return failure(profile);
 if(profile.data?.id!==profile_id||profile.data.propagation!=="NOT_VERIFIED"||!plain(profile.data.networks))
   return {status:"UPSTREAM_ERROR"};
 const after=await assignment();
 if(after.status!=="OK")return after;
 return {status:"SAVED_AND_ASSIGNED",sensor_id,profile_id,networks:profile.data.networks,propagation:"NOT_VERIFIED"};
}

export async function inspectPostInstall(proof,checks={}){
 if(!plain(checks)||Reflect.ownKeys(checks).some(key=>!["inventory","syslog","ath","alert","sensor_ids","private_ip","custom_geo",
   "notification_settings","receiver"].includes(key)))return {status:"INVALID_INPUT"};
 const {syslog,ath,alert,sensor_ids,private_ip,custom_geo,receiver,inventory=true,notification_settings=false}=checks;
 if(typeof inventory!=="boolean"||typeof notification_settings!=="boolean"||
    (!inventory&&!syslog&&!ath&&!alert&&!sensor_ids&&!private_ip&&!custom_geo&&!notification_settings&&!receiver)||
    (Object.hasOwn(checks,"syslog")&&(!exact(syslog,["source","parser","event_type","start","end"])||
      ![syslog.source,syslog.parser,syslog.event_type].every(scalar)||!timestamp(syslog.start)||!timestamp(syslog.end)||
      syslog.end<=syslog.start||syslog.end-syslog.start>3600000))||
    (Object.hasOwn(checks,"ath")&&(!exact(ath,["id","kind","since"])||!id(ath.id)||
      !["manual","scheduled"].includes(ath.kind)||!timestamp(ath.since)||ath.since===0))||
    (Object.hasOwn(checks,"alert")&&(!exact(alert,["id","index","start","end"])||!id(alert.id)||
      typeof alert.index!=="string"||!/^aella-ser-[a-z0-9_.-]{1,123}$/u.test(alert.index)||
      !timestamp(alert.start)||!timestamp(alert.end)||alert.end<=alert.start))||
    (Object.hasOwn(checks,"sensor_ids")&&(!exact(sensor_ids,["sensor_id","profile_id"])||
      !id(sensor_ids.sensor_id)||!id(sensor_ids.profile_id)))||
    (Object.hasOwn(checks,"private_ip")&&(!exact(private_ip,["cidr"])||!isPrivateIpCidr(private_ip.cidr)))||
    (Object.hasOwn(checks,"custom_geo")&&(!exact(custom_geo,["ip"])||!isCustomGeoIp(custom_geo.ip)))||
    (Object.hasOwn(checks,"receiver")&&(!exact(receiver,["id"])||!id(receiver.id))))
   return {status:"INVALID_INPUT"};
 if((await attempt(proof.status)).authenticated!==true)return {status:"AUTH_REQUIRED"};
 const version=await attempt(()=>proof.inspectSystemCandidate("system.version"));
 if(version.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
 const observations={version:version.status==="OK"?{status:"OBSERVED",software_version:version.data.software_version}:
   {status:knownFailure(version.status)}};
 let configurationReadback="NOT_RUN";
 if(inventory){
   for(const [key,operation,project] of projections){
     const result=await attempt(()=>proof.inspectInventoryCandidate(operation));
     if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
     observations[key]=result.status==="OK"?{status:"OBSERVED",...project(result.data)}:
       {status:knownFailure(result.status)};
   }
 }
 if(inventory||notification_settings){
   const result=await attempt(()=>proof.inspectInventoryCandidate("system.notification.settings"));
   const flags=result.data;
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   observations.notifications=result.status==="OK"&&typeof flags?.use_recipient==="boolean"&&
     notificationFlags.every(flag=>typeof flags[flag]==="boolean")?{status:"OBSERVED",system_recipients_enabled:flags.use_recipient,
       triggers:Object.fromEntries(notificationFlags.map(flag=>[flag,flags[flag]]))}:{status:knownFailure(result.status)};
 }
 if(inventory){
   configurationReadback=Object.entries(observations).some(([key,value])=>
     key!=="recent_ingestion"&&value.status==="OBSERVED")?"PARTIAL":"NOT_OBSERVED";
 }else if(observations.notifications?.status==="OBSERVED")configurationReadback="PARTIAL";
 let ingestion="NOT_RUN",detection="NOT_RUN";
 if(syslog){
   const result=await attempt(()=>proof.inspectInventoryCandidate("ingestion.syslog.verify",syslog));
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   if(result.status==="OK"){
     const {window_start,window_end,reported_total,sample,completeness}=result.data;
     ingestion=sample==="normalized_match"?"NORMALIZED_SAMPLE_OBSERVED":sample==="parser_error"?"PARSER_ERROR_OBSERVED":"NOT_OBSERVED";
     observations.parsing={status:ingestion,window_start,window_end,reported_total,completeness};
   }else{
     ingestion=knownFailure(result.status);
     observations.parsing={status:ingestion};
   }
 }
 if(ath){
   const {id,kind,since}=ath;
   const result=await attempt(()=>proof.inspectInventoryCandidate("ath.run.history",{id,kind}));
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   if(result.status==="OK"&&result.data.start_ts>=since){
     const {start_ts,end_ts,stages}=result.data;
     observations.ath_run={status:"HISTORY_OBSERVED",start_ts,end_ts,stages};
   }else observations.ath_run={status:result.status==="OK"?"NOT_OBSERVED":knownFailure(result.status)};
 }
 if(alert){
   const {id,index,start,end}=alert;
   const result=await attempt(()=>proof.inspectInventoryCandidate("alert.detail",{id,index}));
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   if(result.status==="OK"){
     const row=result.data;
     if(row?.id!==id||row.index!==index||!timestamp(row.timestamp))detection="UPSTREAM_ERROR";
     else detection=row.timestamp>=start&&row.timestamp<=end?"ALERT_OBSERVED":"NOT_OBSERVED";
     observations.detection={status:detection,window_start:start,window_end:end,
       ...(detection==="ALERT_OBSERVED"?{timestamp:row.timestamp}:{})};
   }else{
     detection=knownFailure(result.status);
     observations.detection={status:detection};
   }
 }
 if(sensor_ids){
   const result=await inspectIdsAssignment((operation,input)=>attempt(()=>proof.inspectInventoryCandidate(operation,input)),sensor_ids);
   if(result.status==="AUTH_REQUIRED")return result;
   observations.sensor_ids=result;
   if(result.status==="SAVED_AND_ASSIGNED")configurationReadback="PARTIAL";
 }
 if(private_ip){
   const {cidr}=private_ip;
   const result=await attempt(()=>proof.inspectInventoryCandidate("data.enrichment",{type:"private_ip_ranges",cidr}));
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   if(result.status==="OK"&&result.data?.cidr===cidr&&typeof result.data.range_saved==="boolean"){
     observations.private_ip={status:result.data.range_saved?"RANGE_SAVED":"RANGE_NOT_SAVED",cidr,event_effect:"NOT_VERIFIED"};
     if(result.data.range_saved)configurationReadback="PARTIAL";
   }else observations.private_ip={status:knownFailure(result.status)};
 }
 if(custom_geo){
   const {ip}=custom_geo;
   const result=await attempt(()=>proof.inspectInventoryCandidate("data.enrichment",{type:"custom_geo",ip}));
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   const override=result.data?.override;
   if(result.status==="OK"&&result.data?.ip===ip&&(override===null||plain(override))){
     observations.custom_geo={status:override?"OVERRIDE_SAVED":"OVERRIDE_NOT_SAVED",ip,override,event_effect:"NOT_VERIFIED"};
     if(override)configurationReadback="PARTIAL";
   }else observations.custom_geo={status:knownFailure(result.status)};
 }
 if(receiver){
   const result=await attempt(()=>proof.inspectInventoryCandidate("receiver.detail",{id:receiver.id}));
   if(result.status==="AUTH_REQUIRED")return result;
   const row=result.data;
   if(result.status==="OK"&&row?.id===receiver.id&&scalar(row.name)&&scalar(row.type)&&
      (!Object.hasOwn(row,"connection_status")||scalar(row.connection_status))){
     observations.receiver={status:"OBSERVED",id:receiver.id,name:row.name,type:row.type,
       ...(Object.hasOwn(row,"connection_status")?{connection_status:row.connection_status}:{}),telemetry:"NOT_VERIFIED"};
     configurationReadback="PARTIAL";
   }else observations.receiver={status:knownFailure(result.status)};
 }
 if((await attempt(proof.status)).authenticated!==true)return {status:"AUTH_REQUIRED"};
 return {status:"OK",data:{observations,verification:{configuration_readback:configurationReadback,ingestion,
   detection,notification_delivery:"NOT_RUN"}}};
}
