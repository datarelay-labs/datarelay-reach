import {createNativeRegistry} from "../native-api/registry.mjs";
import {nativeHelperTools} from "./native_helper_tools.mjs";
// Explicit product promotions. The lab candidate list is never consulted by
// public discovery or dispatch.
const identifier={type:"string",pattern:"^[A-Za-z0-9_-]{1,128}$",maxLength:128};
const validIdentifier=new RegExp(identifier.pattern,"u");
const object=(properties,required=Object.keys(properties))=>({type:"object",properties,required,additionalProperties:false});
const string={type:"string"};
const caseName={type:"string",minLength:1,maxLength:200};
const queryName={type:"string",pattern:"^[A-Za-z0-9_. -]+$",minLength:1,maxLength:256};
const notificationFlags=["use_recipient","license_expired","dp_disk_space_usage","license_expiring","exceeds_license_limit"];
const coordinate={type:"integer",minimum:0};
const grid=object({x:coordinate,y:coordinate,w:{type:"integer",minimum:1},h:{type:"integer",minimum:1}});
const layoutEntry={oneOf:[
 object({id:identifier,col_start:coordinate,col_end:coordinate,row_start:coordinate,row_end:coordinate}),
 object({id:identifier,density_layouts:object({"12":grid,"16":grid,"24":grid})})
]};
const caseComment={type:"string",minLength:1,maxLength:4000};
const caseStatus={enum:["Escalated","New","In Progress","Resolved","Cancelled"]};
const caseResolution={enum:["","False Positive","Benign","True Positive"]};
const assetId={type:"string",pattern:"^[A-Za-z0-9:._-]{1,200}$",maxLength:200};
const assetTags={type:"array",maxItems:256,uniqueItems:true,items:{type:"string",minLength:1,maxLength:256}};
const validAssetId=value=>typeof value==="string"&&/^[A-Za-z0-9:._-]{1,200}$/u.test(value)&&![".",".."].includes(value);
const trafficName={type:"string",minLength:1,maxLength:256};
const trafficCriteriaProps={proto:{enum:["http","https","tcp","udp","any"]},is_src:{type:"boolean"},src_ip:string,dst_ip:string,dst_port:string,
 attribute:{enum:["server","uri","common_name","server_name"]},operate:{enum:["contains","begins_with","ends_with"]},
 pattern:{type:"string",minLength:1}};
const trafficCriteria=object(trafficCriteriaProps,["proto","is_src","dst_ip","dst_port"]);
const trafficGroupApps={type:"array",minItems:1,maxItems:3000,uniqueItems:true,items:{type:"string",pattern:"^[0-9]+$"}};
const watchlistName={type:"string",pattern:"^[A-Za-z0-9 _.()-]+$",minLength:1,maxLength:256};
const watchlistType={enum:["number","string","ip","date"]};
const watchlistValue={anyOf:[{type:"string",minLength:1,maxLength:256},{type:"number"}]};
const watchlistSummary={id:identifier,name:string,type:watchlistType,value_count:{type:"integer",minimum:0,maximum:2000}};
const profileName={type:"string",pattern:"^[A-Za-z0-9 _.():&-]+$",minLength:1,maxLength:256};
const logFilterName={type:"string",minLength:1,maxLength:50};
const viewName={type:"string",minLength:1,maxLength:256};
const policyGroup={type:"string",minLength:1,maxLength:256};
const profileRef=object({profile_id:identifier,policy_group:policyGroup});
const validProfileName=value=>typeof value==="string"&&value.trim()&&/^[A-Za-z0-9 _.():&-]+$/u.test(value)&&Buffer.byteLength(value)<=256;
const timestamp={type:"integer",minimum:0};
const licenseStates=["valid","expiring","expired","stopped"];
const idsNetwork=object({mode:{enum:["any","private","public","specific"]},cidrs:{type:"array",items:string}});
const idsNetworks=object({home:idsNetwork,external:idsNetwork});
const syslogValue={type:"string",minLength:1,maxLength:256};
const logSourceRouting={ingestion_port:{enum:[443,514,6514]},parser_port:{type:"integer",minimum:1,maximum:65535},
 parser_port_name:{type:"string",minLength:1},tls:{type:"boolean"},udp:{type:"boolean"}};
const detectionMode={enum:["on","silent","off"]};
const detectionPreference={enum:["ml","3rd party","tier1","tier2","experimental"]};
const ipv4Cidr={type:"string",pattern:"^([0-9]{1,3}\\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$"};
const enrichmentIp={type:"string",minLength:1};
const geoLatitude={type:"number",minimum:-90,maximum:90},geoLongitude={type:"number",minimum:-180,maximum:180};
const geoLabels=object({city:string,region:string,countryName:string},[]);
const geoOverride=object({latitude:{type:"number",minimum:-90,maximum:90},
 longitude:{type:"number",minimum:-180,maximum:180},countryName:string,countryCode:string,city:string,region:string});
const positiveInteger={type:"integer",minimum:1};
const athDefinition={name:viewName,query_id:identifier,interval_minutes:positiveInteger,minimum_hits:positiveInteger};
const queryWindow={id:identifier,start:timestamp,end:timestamp};
const queryTestResult={id:identifier,window_start:timestamp,window_end:timestamp,reported_total:timestamp,
 match_observed:{type:"boolean"},completeness:{const:"unverified"}};
const spec=(operation_id,summary,area,parameters,result,effect="read")=>({
 operation:{operation_id,summary,area,effect,risk_class:effect==="read"?"ordinary_read":"ordinary_write",
  native_auth_required:true,verification:"synthetic-test-pass",product_version:"7.0.0"},
 parameters,result_schema:object({status:{const:"OK"},data:result})
});

const nativeOperationDefinitions=[
 spec("system.version","Read the native software version","system",object({}),
  object({software_version:string})),
 spec("system.cluster_health","Summarize native connected and disconnected cluster resources","system",object({}),
  object({connected:timestamp,disconnected:timestamp,completeness:{const:"unverified"}})),
 spec("license.overview","Read native platform license status and capacity without activation data","system",object({}),
  object({platform_status:{enum:licenseStates},edition:{enum:["free_tier","qa","trial","production"]},
   expiration:{type:["integer","null"]},purchased_sensors:{type:["integer","null"]},
   add_on_status_counts:object(Object.fromEntries([...licenseStates,"unknown"].map(state=>[state,timestamp])))})),
 spec("receiver.detail","Read a receiver by exact ID in native scope","sensor",object({id:identifier}),
  object({id:identifier,name:string,type:string,connection_status:string},["id","name","type"])),
 spec("sensor.ids.networks.read","Read the saved HOME_NET and EXTERNAL_NET modes of one Sensor Profile","sensor",
  object({id:identifier}),object({id:identifier,networks:object({home:idsNetwork,external:idsNetwork}),
   propagation:{const:"NOT_VERIFIED"}})),
 spec("sensor.ids.networks.update","Change a tenant Sensor Profile HOME_NET and EXTERNAL_NET using their saved modes and lists","sensor",
  object({id:identifier,expected:idsNetworks,networks:idsNetworks}),
  object({id:identifier,networks:idsNetworks,propagation:{const:"NOT_VERIFIED"}}),"write"),
 spec("case.rename","Rename a Case using its current saved name","case",
  object({id:identifier,expected_name:caseName,name:caseName}),object({id:identifier,name:caseName}),"write"),
 spec("receiver.list","List the session tenant's receivers","sensor",object({}),
  object({items:{type:"array",items:object({id:string,name:string,type:string,connection_status:string},["id","name","type"])},completeness:{const:"unverified"}})),
 spec("sensor.profile.list","List the session tenant's Sensor Profiles","sensor",object({}),
  object({items:{type:"array",items:object({id:identifier,name:string,type:string,receiver_count:{type:"integer",minimum:0}})},completeness:{const:"unverified"}})),
 spec("sensor.profile.assigned","Read the Sensor Profile assigned to one sensor","sensor",object({id:identifier}),
  object({engid:identifier,profile_id:string,policy_group:string})),
 spec("sensor.profile.create","Create a Sensor Profile for existing receivers","sensor",
  object({name:profileName,receiver_ids:{type:"array",minItems:1,maxItems:200,items:identifier}}),
  object({id:identifier,name:string,receiver_ids:{type:"array",items:identifier}}),"write"),
 spec("sensor.profile.clone","Clone an existing Sensor Profile under a new name","sensor",
  object({source_id:identifier,name:profileName}),
  object({id:identifier,name:string,source_id:identifier,receiver_count:{type:"integer",minimum:1}}),"write"),
 spec("sensor.profile.assign","Assign a Sensor Profile to one sensor using its current assignment","sensor",
  object({id:identifier,expected:profileRef,assignment:profileRef}),
  object({engid:identifier,profile_id:string,policy_group:string,propagation:{const:"NOT_VERIFIED"}}),"write"),
 spec("watchlist.list","List the session tenant's Watchlists without their values","detection",object({}),
  object({items:{type:"array",items:object(watchlistSummary)},completeness:{const:"unverified"}})),
 spec("watchlist.detail","Read one Watchlist's name, type and value count","detection",object({id:identifier}),object(watchlistSummary)),
 spec("watchlist.create","Create a tenant Watchlist with an exact list of values","detection",
  object({name:watchlistName,type:watchlistType,values:{type:"array",minItems:1,maxItems:2000,items:watchlistValue}}),
  object(watchlistSummary),"write"),
 spec("watchlist.rename","Rename a Watchlist using its current name, keeping its values","detection",
  object({id:identifier,expected:watchlistName,name:watchlistName}),object(watchlistSummary),"write"),
 spec("asset.tags.read","Read the tags of one Asset in the session tenant","data",object({id:assetId}),
  object({id:assetId,tags:assetTags})),
 spec("asset.tags.update","Replace the tags of one Asset in the session tenant using its current tags","data",
  object({id:assetId,expected:assetTags,tags:assetTags}),object({id:assetId,tags:assetTags}),"write"),
 spec("watchlist.values.add","Add values to a Watchlist, keeping the stored values (stored values are never returned)","detection",
  object({id:identifier,type:watchlistType,values:{type:"array",minItems:1,maxItems:2000,uniqueItems:true,items:watchlistValue}}),
  object(watchlistSummary),"write"),
 spec("watchlist.values.remove","Remove listed values from a Watchlist, keeping the others (stored values are never returned)","detection",
  object({id:identifier,type:watchlistType,values:{type:"array",minItems:1,maxItems:2000,uniqueItems:true,items:watchlistValue}}),
  object(watchlistSummary),"write"),
 spec("case.comment.create","Add a comment to a Case as the signed-in user","case",
  object({id:identifier,comment:caseComment}),object({id:identifier,comment_id:identifier}),"write"),
 spec("case.comment.update","Edit a Case comment authored by the signed-in user using its current text","case",
  object({id:identifier,comment_id:identifier,expected_comment:caseComment,comment:caseComment}),
  object({id:identifier,comment_id:identifier}),"write"),
 spec("case.status.update","Change a Case status using its current status and resolution","case",
  object({id:identifier,expected_status:caseStatus,expected_resolution:caseResolution,status:caseStatus,resolution:caseResolution}),
  object({id:identifier,status:caseStatus,resolution:caseResolution,alert_update_requested:{const:false}}),"write"),
 spec("system.notification.settings","Read saved system notification flags","system",object({}),
  object(Object.fromEntries(notificationFlags.map(flag=>[flag,{type:"boolean"}])))),
 spec("system.dhcp_lease_period","Read the native DHCP lease period for the active tenant","system",object({}),
  object({val_num:{type:"number"}})),
 spec("system.dhcp_lease_period.update","Change an existing tenant DHCP lease period using its current native value","system",
  object({expected:{type:"number"},value:{type:"number"}}),object({val_num:{type:"number"}}),"write"),
 spec("ingestion.port.list","Read saved log ingestion ports and parser assignments in the active tenant","parser",
  object({}),object({items:{type:"array",items:object({ingestion_port:{enum:[443,514,6514]},
   parser_port:{type:"integer"},tls:{type:"boolean"},udp:{type:"boolean"}})},completeness:{const:"unverified"}})),
 spec("connector.ad.interval.update","Change the collection interval of an existing tenant Active Directory connector","data",
  object({id:identifier,expected_minutes:positiveInteger,interval_minutes:positiveInteger}),
  object({id:identifier,interval_minutes:positiveInteger,propagation:{const:"NOT_VERIFIED"}}),"write"),
 spec("log_source.parser.update","Change the saved parser for one tenant log source using the current parser assignment","parser",
  object({id:identifier,expected_port:logSourceRouting.parser_port,expected_name:logSourceRouting.parser_port_name,
   parser_port:logSourceRouting.parser_port,parser_port_name:logSourceRouting.parser_port_name}),
  object({id:identifier,parser_port:logSourceRouting.parser_port,parser_port_name:logSourceRouting.parser_port_name}),"write"),
 spec("log_source.create","Create a log source and assign a parser in the active tenant","parser",
  object({...logSourceRouting,addresses:{type:"array",minItems:1,uniqueItems:true,items:{type:"string",minLength:1}}}),
  object({id:identifier,...logSourceRouting,address_count:{type:"integer",minimum:1}}),"write"),
 spec("enrichment.private_ip.contains","Check if an exact IPv4 CIDR is saved in tenant Private IP Enrichment","data",
  object({cidr:ipv4Cidr}),object({cidr:ipv4Cidr,range_saved:{type:"boolean"}})),
 spec("enrichment.dns_tracking.add","Add domains to tenant DNS Tracking while keeping stored domains","data",
  object({domains:{type:"array",minItems:1,uniqueItems:true,items:{type:"string",minLength:1,maxLength:253}}}),
  object({domain_count:timestamp,added_count:timestamp}),"write"),
 spec("enrichment.private_ip.add","Add IPv4 CIDRs to tenant Private IP Enrichment while keeping stored ranges","data",
  object({cidr:{type:"array",minItems:1,uniqueItems:true,items:ipv4Cidr}}),
  object({range_count:timestamp,added_count:timestamp}),"write"),
 spec("enrichment.custom_geo.create","Create a Custom Geo override for one tenant IP that has no saved override","data",
  object({ip:enrichmentIp,latitude:geoLatitude,longitude:geoLongitude,countryName:string,countryCode:string,city:string,region:string},
   ["ip","latitude","longitude"]),
  object({ip:enrichmentIp,latitude:geoLatitude,longitude:geoLongitude}),"write"),
 spec("enrichment.custom_geo.coordinates.update","Change the saved coordinates and optional labels of one tenant Custom Geo override using its current values","data",
  object({ip:enrichmentIp,latitude:geoLatitude,longitude:geoLongitude,expected_latitude:geoLatitude,expected_longitude:geoLongitude,
   labels:geoLabels,expected_labels:geoLabels},["ip","latitude","longitude","expected_latitude","expected_longitude"]),
  object({ip:enrichmentIp,latitude:geoLatitude,longitude:geoLongitude,labels:geoLabels},["ip","latitude","longitude"]),"write"),
 spec("enrichment.custom_geo.lookup","Read the saved Custom Geo override for an exact tenant IP","data",
  object({ip:enrichmentIp}),object({ip:enrichmentIp,override:{oneOf:[geoOverride,{type:"null"}]}})),
 spec("ingestion.syslog.verify","Check for a normalized Syslog sample from a named source and parser","parser",
  object({source:syslogValue,parser:syslogValue,event_type:syslogValue,start:timestamp,end:timestamp}),
  object({window_start:timestamp,window_end:timestamp,reported_total:timestamp,completeness:{const:"unverified"},
   sample:{enum:["not_observed","parser_error","normalized_match"]}})),
 spec("parser.builtin.activate","Activate an installed built-in parser for one tenant","parser",
  object({id:identifier,cust_id:identifier,expected:{enum:["inactive","active"]}}),
  object({id:identifier,cust_id:identifier,mode:{enum:["legacy","modular"]},status:{const:"active"},
   propagation:{const:"NOT_VERIFIED"}}),"write"),
 spec("ath.definition.create","Create an inactive ATH definition using a saved tenant query and no actions","detection",
  object(athDefinition),object({id:identifier,name:viewName,active:{const:false}}),"write"),
 spec("ath.definition.schedule","Change the interval on an inactive, action-free ATH definition","detection",
  object({...athDefinition,id:identifier,expected_minutes:positiveInteger}),
  object({id:identifier,name:viewName,active:{const:false},interval_minutes:positiveInteger}),"write"),
 spec("ath.query.preview","Test a supported ATH query against tenant events and report the threshold result","detection",
  object(queryWindow),object({...queryTestResult,minimum_hits:positiveInteger,threshold_met:{type:"boolean"}})),
 spec("query.saved.test","Test a supported saved query against tenant events","detection",
  object(queryWindow),object(queryTestResult)),
 spec("query.saved.detail","Read a saved query's ID and name","detection",object({id:identifier}),
  object({id:identifier,name:string})),
 spec("query.saved.rename","Rename a saved query without changing its conditions","detection",
  object({id:identifier,expected:queryName,name:queryName}),object({id:identifier,name:queryName}),"write"),
 spec("log_filter.rename","Rename a Log Filter using its current name, keeping its rules",
  "data",object({id:identifier,expected_name:logFilterName,name:logFilterName}),object({id:identifier,name:logFilterName}),"write"),
 spec("log_filter.create","Create an unassigned Log Filter from up to 10 field rules in a tenant",
  "data",object({name:logFilterName,cust_id:identifier,
   source:{oneOf:[{type:"null"},object({value:{type:"string",minLength:1},label:{type:"string",minLength:1}})]},
   rules:{type:"array",minItems:1,maxItems:10,items:object({field:{type:"string",minLength:1},
    type:{enum:["string","number","ip","date","boolean"]},op:{type:"string"},value:{}})}}),
  object({id:identifier,name:logFilterName,cust_id:identifier,rule_count:{type:"integer",minimum:1},assigned:{const:false}}),"write"),
 spec("traffic.application.list","List the custom Applications of one tenant with identifiers, protocol and assignment state","data",
  object({cust_id:identifier}),object({items:{type:"array",items:object({id:identifier,cust_id:identifier,name:trafficName,
   assigned:{type:"boolean"},app_id:positiveInteger,proto:{enum:["http","https","tcp","udp","any"]}})},completeness:{const:"unverified"}})),
 spec("traffic.group.list","List the custom Application Groups of one tenant with identifiers and application counts","data",
  object({cust_id:identifier}),object({items:{type:"array",items:object({id:identifier,cust_id:identifier,name:trafficName,
   assigned:{type:["boolean","null"]},app_count:timestamp})},completeness:{const:"unverified"}})),
 spec("traffic.application.create","Create an unassigned custom Application from traffic criteria in a tenant","data",
  object({...trafficCriteriaProps,app_name:trafficName,cust_id:identifier},["app_name","cust_id","proto","is_src","dst_ip","dst_port"]),
  object({id:identifier,app_id:positiveInteger,app_name:trafficName,cust_id:identifier,proto:{enum:["http","https","tcp","udp","any"]},
   assigned:{const:false}}),"write"),
 spec("traffic.application.update","Change the criteria of an unassigned custom Application using its current criteria","data",
  object({id:identifier,cust_id:identifier,expected:trafficCriteria,criteria:trafficCriteria}),
  object({id:identifier,app_id:positiveInteger,app_name:trafficName,cust_id:identifier,proto:{enum:["http","https","tcp","udp","any"]},
   assigned:{const:false}}),"write"),
 spec("traffic.group.create","Create an unassigned custom Application Group from catalog application identifiers in a tenant","data",
  object({name:trafficName,cust_id:identifier,apps:trafficGroupApps}),
  object({id:identifier,name:trafficName,cust_id:identifier,app_count:positiveInteger,assigned:{const:false}}),"write"),
 spec("traffic.group.update","Change the name and applications of an unassigned custom Application Group using its current values","data",
  object({id:identifier,cust_id:identifier,expected:object({name:trafficName,apps:trafficGroupApps}),name:trafficName,apps:trafficGroupApps}),
  object({id:identifier,name:trafficName,cust_id:identifier,app_count:positiveInteger,assigned:{const:false}}),"write"),
 spec("auto_triage.rename","Rename an Auto Triage configuration using its current name, keeping its status and settings",
  "detection",object({id:identifier,cust_id:identifier,expected:string,name:{type:"string",minLength:1,maxLength:256}}),
  object({id:identifier,cust_id:identifier,name:string,disabled:{type:"boolean"}}),"write"),
 spec("query.saved.create","Create a saved query matching one event type","detection",
  object({name:queryName,event_type:{type:"string",minLength:1,maxLength:256}}),object({id:identifier,name:queryName}),"write"),
 spec("case.create","Create a Case from exact SER alert references in the session tenant","case",
  object({alerts:{type:"array",minItems:1,maxItems:100,items:object({_index:{type:"string",pattern:"^aella-ser-[a-z0-9_.-]+$",maxLength:256},_id:identifier})}}),
  object({id:identifier,alert_count:{type:"integer",minimum:1}}),"write"),
 spec("alert.view_filter.rename","Rename one of the signed-in user's alert view filters using its current name, keeping its settings","event",
  object({id:identifier,expected:viewName,name:viewName}),object({id:identifier,name:viewName,context:string}),"write"),
 spec("alert.view_filter.clone","Clone one of the signed-in user's alert view filters under a new name","event",
  object({id:identifier,name:viewName}),object({id:identifier,name:viewName,context:string}),"write"),
 spec("dashboard.custom.rename","Rename a tenant dashboard using its current name, keeping its charts and layout","dashboard",
  object({id:identifier,expected_name:{type:"string",minLength:1,maxLength:256},name:{type:"string",minLength:1,maxLength:256}}),
  object({id:identifier,name:string}),"write"),
 spec("detection.profile.rename","Rename a Detection Profile while preserving settings and tenant assignments","detection",
  object({id:identifier,expected:string,name:{type:"string",minLength:1,maxLength:256}}),
  object({id:identifier,name:string,tenant_count:{type:"integer",minimum:0}}),"write"),
 spec("detection.profile.create","Create an unassigned Detection Profile using native defaults","detection",
  object({name:{type:"string",minLength:1,maxLength:256,pattern:"^[A-Za-z0-9_ -]+$"}}),
  object({id:identifier,name:string,tenant_count:{const:0}}),"write"),
 spec("detection.preference.update","Change one new-detection preference on an unassigned Detection Profile","detection",
  object({id:identifier,preference:detectionPreference,expected:detectionMode,mode:detectionMode}),
  object({id:identifier,preference:detectionPreference,mode:detectionMode,tenant_count:{const:0}}),"write"),
 spec("chart.text.create","Create a plain-text chart for a dashboard in the active tenant","dashboard",
  object({title:{type:"string",minLength:1,maxLength:256},text:{type:"string",minLength:1,maxLength:262144}}),
  object({id:identifier,title:string}),"write"),
 spec("chart.counter.create","Create a tenant dashboard counter for events","dashboard",
  object({title:viewName,filter_by_event_status:{type:"boolean"}}),
  object({id:identifier,title:viewName,chart_type:{const:"counter"}}),"write"),
 spec("dashboard.counter.render","Read the rendered value of a saved counter on a tenant dashboard","dashboard",
  object({dashboard_id:identifier,chart_id:identifier,start:timestamp,end:timestamp,density:{enum:[12,16,24]}},
   ["dashboard_id","chart_id","start","end"]),
  object({dashboard_id:identifier,chart_id:identifier,value:timestamp,window_start:timestamp,window_end:timestamp})),
 spec("dashboard.custom.create","Create a tenant dashboard with a classic or v2 layout and saved charts","dashboard",
  object({name:string,layout:{enum:["classic","v2"]},chart:layoutEntry,charts:{type:"array",items:layoutEntry}},["name"]),
  object({id:identifier,name:string}),"write")
];
export const nativeOperationRegistry=createNativeRegistry(nativeOperationDefinitions,nativeHelperTools);
export const publicNativeOperations=nativeOperationRegistry.operations;

export function createPublicNativeDispatcher(proof,{createQueryReadEngine:localQueryEngine}={}){
 // The optional query engine loads only when this reviewed API slice is used.
 // Keep Browser-only consumers independent of the MCP schema compiler.
 let queryEngine;
 return async(id,parameters)=>{
  if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype)return {status:"INVALID_INPUT"};
  if(!nativeOperationRegistry.operation(id,nativeOperationRegistry.revision))return {status:"UNVERIFIED_OPERATION"};
  switch(id){
   case "system.version":
    if(Reflect.ownKeys(parameters).length)return {status:"INVALID_INPUT"};
    return proof.inspectSystemCandidate(id);
   case "receiver.detail":
   case "sensor.ids.networks.read":
   case "query.saved.detail":
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"id")||
       typeof parameters.id!=="string"||!validIdentifier.test(parameters.id))return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id,parameters);
   case "system.notification.settings":
   case "system.dhcp_lease_period":
   case "ingestion.port.list":
   case "system.cluster_health":
   case "license.overview":
    if(Reflect.ownKeys(parameters).length)return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id);
   case "system.dhcp_lease_period.update":{
    const result=await proof.updateDhcpLeaseCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "enrichment.private_ip.contains":
   case "enrichment.custom_geo.lookup":{
    const cidr=id==="enrichment.private_ip.contains",key=cidr?"cidr":"ip";
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,key))return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate("data.enrichment",{type:cidr?"private_ip_ranges":"custom_geo",[key]:parameters[key]});
   }
   case "sensor.ids.networks.update":{
    const result=await proof.updateSensorIdsNetworksCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "enrichment.custom_geo.create":
   case "enrichment.custom_geo.coordinates.update":{
    const result=id==="enrichment.custom_geo.create"?await proof.createCustomGeoOverrideCandidate(parameters):
     await proof.updateCustomGeoCoordinatesCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "enrichment.dns_tracking.add":{
    const result=await proof.addDnsTrackingDomainsCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "enrichment.private_ip.add":{
    const result=await proof.addPrivateIpRangesCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "connector.ad.interval.update":{
    const result=await proof.updateAdIntervalCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "log_source.parser.update":{
    const result=await proof.updateLogSourceParserCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "log_source.create":{
    const result=await proof.createLogSourceCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "query.saved.test":
   case "ath.query.preview":{
    try{
     queryEngine??=localQueryEngine?Promise.resolve(localQueryEngine((op,args)=>proof.inspectInventoryCandidate(op,args))):
      import("./native_read_engine.mjs").then(({createQueryReadEngine})=>
      createQueryReadEngine((op,args)=>proof.inspectInventoryCandidate(op,args)));
     const engine=await queryEngine;
     return engine.execute(id,parameters,engine.revision);
    }catch{return {status:"UPSTREAM_ERROR"};}
   }
   case "ingestion.syslog.verify":
    return proof.inspectInventoryCandidate(id,parameters);
   case "parser.builtin.activate":{
    const result=await proof.activateBuiltinParserCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "ath.definition.create":
   case "ath.definition.schedule":{
    const result=await(id==="ath.definition.create"?proof.createAthDefinitionCandidate(parameters):proof.updateAthScheduleCandidate(parameters));
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "query.saved.rename":{
    const result=await proof.renameSavedQueryCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "log_filter.rename":{
    const result=await proof.renameLogFilterCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "log_filter.create":{
    const result=await proof.createLogFilterCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "traffic.application.list":
   case "traffic.group.list":
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"cust_id")||typeof parameters.cust_id!=="string"||
       !validIdentifier.test(parameters.cust_id))return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id,parameters);
   case "traffic.application.create":
   case "traffic.application.update":
   case "traffic.group.create":
   case "traffic.group.update":{
    const result=await(id==="traffic.application.create"?proof.createTrafficApplicationCandidate(parameters):
     id==="traffic.application.update"?proof.updateTrafficApplicationCandidate(parameters):
     id==="traffic.group.create"?proof.createTrafficGroupCandidate(parameters):proof.updateTrafficGroupCandidate(parameters));
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "auto_triage.rename":{
    const result=await proof.renameAutoTriageCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "query.saved.create":{
    const result=await proof.createSavedQueryCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "case.create":{
    if(Reflect.ownKeys(parameters).length!==1||!Array.isArray(parameters.alerts)||parameters.alerts.length>100)return {status:"INVALID_INPUT"};
    const result=await proof.createCaseCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "alert.view_filter.rename":
   case "alert.view_filter.clone":{
    const result=await(id==="alert.view_filter.rename"?proof.renameViewFilterCandidate(parameters):proof.cloneViewFilterCandidate(parameters));
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "dashboard.custom.rename":{
    const result=await proof.renameDashboardCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "detection.profile.rename":{
    const result=await proof.renameDetectionProfileCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "detection.profile.create":{
    const result=await proof.createDetectionProfileCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "detection.preference.update":{
    const result=await proof.updateDetectionPreferenceCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "chart.text.create":{
    const result=await proof.createTextChartCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "chart.counter.create":{
    const result=await proof.createCounterChartCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "dashboard.counter.render":
    return proof.inspectInventoryCandidate(id,parameters);
   case "dashboard.custom.create":{
    const result=await proof.createDashboardCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "receiver.list":
   case "sensor.profile.list":
    if(Reflect.ownKeys(parameters).length)return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id);
   case "sensor.profile.assigned":
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"id")||typeof parameters.id!=="string"||
       !validIdentifier.test(parameters.id))return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id,parameters);
   case "sensor.profile.create":
   case "sensor.profile.clone":
   case "sensor.profile.assign":{
    if(id==="sensor.profile.create"&&(!validProfileName(parameters.name)||!Array.isArray(parameters.receiver_ids)))return {status:"INVALID_INPUT"};
    const result=await(id==="sensor.profile.create"?proof.createSensorProfileCandidate(parameters):
     id==="sensor.profile.clone"?proof.cloneSensorProfileCandidate(parameters):proof.assignSensorProfileCandidate(parameters));
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "watchlist.list":
    if(Reflect.ownKeys(parameters).length)return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id);
   case "watchlist.detail":
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"id")||typeof parameters.id!=="string"||
       !validIdentifier.test(parameters.id))return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id,parameters);
   case "asset.tags.read":
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"id")||!validAssetId(parameters.id))
     return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id,parameters);
   case "asset.tags.update":{
    const keys=["id","expected","tags"];
    if(Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>Object.hasOwn(parameters,key))||
       !validAssetId(parameters.id)||!Array.isArray(parameters.expected)||!Array.isArray(parameters.tags))
     return {status:"INVALID_INPUT"};
    const result=await proof.updateAssetTagsCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "watchlist.values.add":
   case "watchlist.values.remove":{
    const keys=["id","type","values"];
    if(Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>Object.hasOwn(parameters,key))||
       typeof parameters.id!=="string"||!validIdentifier.test(parameters.id))return {status:"INVALID_INPUT"};
    const result=await proof.updateWatchlistValuesCandidate({id:parameters.id,type:parameters.type,
     mode:id==="watchlist.values.add"?"add":"remove",values:parameters.values});
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "watchlist.create":
   case "watchlist.rename":{
    const result=await(id==="watchlist.create"?proof.createWatchlistCandidate(parameters):proof.renameWatchlistCandidate(parameters));
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "case.comment.create":{
    const {comment}=parameters;
    if(Reflect.ownKeys(parameters).length!==2||!Object.hasOwn(parameters,"id")||!Object.hasOwn(parameters,"comment")||
       typeof parameters.id!=="string"||!validIdentifier.test(parameters.id)||typeof comment!=="string"||!comment.trim()||
       comment.length>caseComment.maxLength||/[\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(comment))return {status:"INVALID_INPUT"};
    const result=await proof.createCaseCommentCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "case.comment.update":{
    const result=await proof.updateCaseCommentCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "case.status.update":{
    const keys=["id","expected_status","expected_resolution","status","resolution"];
    if(Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string")||
       !validIdentifier.test(parameters.id))return {status:"INVALID_INPUT"};
    const result=await proof.updateCaseStatusCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   case "case.rename":{
    if(Reflect.ownKeys(parameters).length!==3||!Object.hasOwn(parameters,"id")||
       typeof parameters.id!=="string"||!validIdentifier.test(parameters.id)||
       !["expected_name","name"].every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"&&
         parameters[key].trim().length>0&&parameters[key].length<=caseName.maxLength&&!/[\x00-\x1f\x7f]/u.test(parameters[key])))
     return {status:"INVALID_INPUT"};
    const result=await proof.renameCaseCandidate(parameters);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
   }
   default:return {status:"UNVERIFIED_OPERATION"};
  }
 };
}
