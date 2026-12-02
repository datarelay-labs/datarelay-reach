// Post-installation observation through existing scoped native reads.
// The gateway still runs individual actions; this project does not apply a
// customer configuration or infer validation from a configuration inventory.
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

const knownFailure=status=>unavailable.has(status)?status:"UPSTREAM_ERROR";
const plain=value=>value&&Object.getPrototypeOf(value)===Object.prototype;
const attempt=async operation=>{
 try{return await operation();}catch{return {status:"UPSTREAM_ERROR"};}
};

export async function inspectPostInstall(proof,checks={}){
 if(!plain(checks)||Reflect.ownKeys(checks).some(key=>!["syslog","ath"].includes(key)))return {status:"INVALID_INPUT"};
 const {syslog,ath}=checks;
 if((Object.hasOwn(checks,"syslog")&&!plain(syslog))||
    (Object.hasOwn(checks,"ath")&&(!plain(ath)||Reflect.ownKeys(ath).length!==3||
      !["id","kind","since"].every(key=>Object.hasOwn(ath,key))||!Number.isSafeInteger(ath.since)||ath.since<1||
      ath.since>Date.now())))return {status:"INVALID_INPUT"};
 if((await attempt(proof.status)).authenticated!==true)return {status:"AUTH_REQUIRED"};
 const version=await attempt(()=>proof.inspectSystemCandidate("system.version"));
 if(version.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
 const observations={version:version.status==="OK"?{status:"OBSERVED",software_version:version.data.software_version}:
   {status:knownFailure(version.status)}};
 for(const [key,operation,project] of projections){
   const result=await attempt(()=>proof.inspectInventoryCandidate(operation));
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   observations[key]=result.status==="OK"?{status:"OBSERVED",...project(result.data)}:
     {status:knownFailure(result.status)};
 }
 const flags=await attempt(()=>proof.inspectInventoryCandidate("system.notification.settings"));
 if(flags.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
 observations.notifications=flags.status==="OK"?{status:"OBSERVED",system_recipients_enabled:flags.data.use_recipient}:
   {status:knownFailure(flags.status)};
 const configurationReadback=Object.entries(observations).some(([key,value])=>
   key!=="recent_ingestion"&&value.status==="OBSERVED")?"PARTIAL":"NOT_OBSERVED";
 let ingestion="NOT_RUN";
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
 if((await attempt(proof.status)).authenticated!==true)return {status:"AUTH_REQUIRED"};
 return {status:"OK",data:{observations,verification:{configuration_readback:configurationReadback,ingestion,
   detection:"NOT_RUN",notification_delivery:"NOT_RUN"}}};
}
