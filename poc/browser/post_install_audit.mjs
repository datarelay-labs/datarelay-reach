// Post-installation observation through existing scoped native reads.
// The gateway still runs individual actions; this project does not apply a
// customer configuration or infer validation from a configuration inventory.
const unavailable=new Set(["FORBIDDEN","NOT_OBSERVED","UPSTREAM_ERROR","LIMIT_EXCEEDED","UNVERIFIED_OPERATION"]);
const counted=data=>({observed:data.items.length,completeness:data.completeness});
const projections=[
 ["cluster","system.cluster_health",data=>({connected:data.connected,disconnected:data.disconnected,completeness:data.completeness})],
 ["license","license.overview",data=>({platform_status:data.platform_status,edition:data.edition,purchased_sensors:data.purchased_sensors})],
 ["storage","storage.external.list",counted],
 ["receivers","receiver.list",counted],
 ["sensor_profiles","sensor.profile.list",counted],
 ["connectors","connector.list",counted],
 ["parser_ports","ingestion.port.list",counted],
 ["recent_ingestion","event.recent",data=>({...counted(data),window_start:data.window_start,window_end:data.window_end})],
 ["detection_rules","detection.list",counted],
 ["scheduled_reports","report.config.list",counted]
];

export async function inspectPostInstall(proof){
 if((await proof.status()).authenticated!==true)return {status:"AUTH_REQUIRED"};
 const version=await proof.inspectSystemCandidate("system.version");
 if(version.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
 const observations={version:version.status==="OK"?{status:"OBSERVED",software_version:version.data.software_version}:
   {status:unavailable.has(version.status)?version.status:"UPSTREAM_ERROR"}};
 for(const [key,operation,project] of projections){
   const result=await proof.inspectInventoryCandidate(operation);
   if(result.status==="AUTH_REQUIRED")return {status:"AUTH_REQUIRED"};
   observations[key]=result.status==="OK"?{status:"OBSERVED",...project(result.data)}:
     {status:unavailable.has(result.status)?result.status:"UPSTREAM_ERROR"};
 }
 const flags=await proof.inspectInventoryCandidate("system.notification.settings");
 if(flags.status==="AUTH_REQUIRED"||(await proof.status()).authenticated!==true)return {status:"AUTH_REQUIRED"};
 observations.notifications=flags.status==="OK"?{status:"OBSERVED",system_recipients_enabled:flags.data.use_recipient}:
   {status:unavailable.has(flags.status)?flags.status:"UPSTREAM_ERROR"};
 const configurationReadback=Object.values(observations).some(value=>value.status==="OBSERVED")?"PARTIAL":"NOT_OBSERVED";
 return {status:"OK",data:{observations,verification:{configuration_readback:configurationReadback,ingestion:"NOT_RUN",
   detection:"NOT_RUN",notification_delivery:"NOT_RUN"}}};
}
