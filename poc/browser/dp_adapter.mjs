// Native API operations of the Stellar Cyber DP. This module drives API requests only; it has no Browser UI.
import {randomUUID} from "node:crypto";
import {inspectPostInstall} from "./post_install_audit.mjs";
import {createBuiltinParserPermit} from "./builtin_parser_permit.mjs";
import {createChartPermit,createDashboardPermit} from "./dashboard_create_permit.mjs";
import {createWatchlistPermits} from "./watchlist_permit.mjs";
import {adIntervalBody,caseCreateBody,customGeoCreateBody,customGeoUpdateBody,dnsTrackingBody,createPlannedBodyPermit,dashboardRenameBody,detectionPreferenceBody,detectionProfileRenameBody,dhcpLeaseBody,inactiveAthBody,logFilterRenameBody,logFilterCreateBody,trafficApplicationCreateBody,trafficApplicationUpdateBody,trafficGroupBody,logSourceCreateBody,logSourceParserBody,privateIpRangesBody,savedQueryCreateBody,sensorAssignmentBody,sensorIdsNetworkBody,sensorProfileBody,viewFilterCloneBody,viewFilterRenameBody} from "./planned_body_permit.mjs";
import {createPublicNativeDispatcher} from "../mcp/public_native_operations.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";

const unavailable=()=>({authenticated:false,binding_invalid:true});

export function createDpAdapter({account,effectGate,createProof,active,generation,binding,verifyAI,markActivity,wrapProof}){
  const authorizeRename=path=>async(parameters,run)=>{
    if(!active())return {status:"AUTH_REQUIRED"};
    const {id,name}=parameters;
    if(!/^[A-Za-z0-9_-]{1,128}$/u.test(id)||!name.trim()||name.trim().length>256||/[\x00-\x1f\x7f]/u.test(name))
      return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    const revoke=effectGate.grant({method:"PUT",path:path+"/"+id,body:JSON.stringify({name:name.trim()}),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const authorizeAutoTriageRename=async(parameters,run)=>{
    if(!active())return {status:"AUTH_REQUIRED"};
    const {id,cust_id,name}=parameters;
    const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(value);
    if(!token(id)||!token(cust_id)||cust_id==="all-tenants"||typeof name!=="string"||!name.trim()||
       name.trim().length>256||/[\x00-\x1f\x7f-\x9f]/u.test(name))return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    // Same normalized body the native read proof sends; the feature type is fixed by the reviewed contract.
    const body=JSON.stringify({tenant_id:cust_id,feature_type:"auto_triage_phishing_email",name:name.trim(),status:{}});
    const revoke=effectGate.grant({method:"PUT",path:"/api/auto_triage_management/"+id,body,nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  // Asset tags: the request alone fixes the body ({tag:[...]}), so the permit binds exactly that PUT for one call.
  const authorizeAssetTagsUpdate=async(parameters,run)=>{
    if(!active())return {status:"AUTH_REQUIRED"};
    const {id,expected,tags}=parameters;
    const valid=value=>Array.isArray(value)&&value.length<=256&&value.every(tag=>typeof tag==="string"&&tag.length>0&&tag.length<=256&&
      tag.trim()===tag&&!/[\x00-\x1f\x7f]/u.test(tag))&&new Set(value).size===value.length;
    if(typeof id!=="string"||!/^[A-Za-z0-9:._-]{1,200}$/u.test(id)||[".",".."].includes(id)||!valid(expected)||!valid(tags))
      return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    const revoke=effectGate.grant({method:"PUT",path:"/api/assets/update/"+encodeURIComponent(id),
      body:JSON.stringify({tag:tags}),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const caseStatuses=["Escalated","New","In Progress","Resolved","Cancelled"];
  const caseResolutions=["","False Positive","Benign","True Positive"];
  const authorizeCaseStatus=async(parameters,run)=>{
    if(!active())return {status:"AUTH_REQUIRED"};
    const {id,expected_status,expected_resolution,status,resolution}=parameters;
    if(!/^[A-Za-z0-9_-]{1,128}$/u.test(id)||![expected_status,status].every(value=>caseStatuses.includes(value))||
       ![expected_resolution,resolution].every(value=>caseResolutions.includes(value))||
       (status!=="Resolved"&&resolution!==""))return {status:"INVALID_INPUT"};
    if(status===expected_status&&resolution===expected_resolution)return run();
    // Same normalized body the native read proof sends; nothing else can use this permit.
    const body={status};
    if(status==="Resolved"||status==="Cancelled"){body.resolution=resolution;body.update_alerts=false;}
    else if(expected_resolution)body.resolution="";
    const nativeEffect=randomUUID();
    const revoke=effectGate.grant({method:"PUT",path:"/api/cases/"+id,body:JSON.stringify(body),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const authorizeCaseComment=update=>async(parameters,run)=>{
    if(!active())return {status:"AUTH_REQUIRED"};
    const {id,comment,comment_id}=parameters;
    const identifier=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(value);
    if(!identifier(id)||(update&&!identifier(comment_id))||typeof comment!=="string"||!comment.trim()||comment.length>4000||
       /[\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(comment))return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    const path="/api/cases/"+id+"/comments"+(update?"/"+comment_id:"");
    const revoke=effectGate.grant({method:update?"PUT":"POST",path,body:JSON.stringify({comment}),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const watchlistPermits=effectGate?createWatchlistPermits(effectGate,generation):null;
  const athSchedulePermit=(parameters,run)=>{
    const {id}=parameters;
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(id))return {status:"INVALID_INPUT"};
    return createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/alert_watchers/"+id,accept:(body,input)=>inactiveAthBody(body,input)})(parameters,run);
  };
  const sensorIdsNetworksPermit=(parameters,run)=>{
    const {id}=parameters;
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(id))return {status:"INVALID_INPUT"};
    return createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/sifter_policies/"+id,accept:sensorIdsNetworkBody})(parameters,run);
  };
  const sensorProfilePermit=effectGate?createPlannedBodyPermit(effectGate,generation,
    {method:"POST",path:"/api/sifter_policies",accept:sensorProfileBody}):null;
  const sensorAssignPermit=effectGate?createPlannedBodyPermit(effectGate,generation,
    {method:"PUT",path:"/api/devices/_assign_policy_to_engine",accept:sensorAssignmentBody}):null;
  const dashboardRenamePermit=effectGate?(parameters,run)=>{
    const id=parameters?.id;
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(id))return {status:"INVALID_INPUT"};
    return createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/custom_objects/dashboard/"+encodeURIComponent(id),accept:dashboardRenameBody,tenantQuery:true})(parameters,run);
  }:null;
  const viewFilterRenamePermit=effectGate?(parameters,run)=>{
    const id=parameters?.id;
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(id))return {status:"INVALID_INPUT"};
    return createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/view_configs/"+encodeURIComponent(id),accept:viewFilterRenameBody})(parameters,run);
  }:null;
  const viewFilterClonePermit=effectGate?createPlannedBodyPermit(effectGate,generation,
    {method:"POST",path:"/api/view_configs",accept:viewFilterCloneBody}):null;
  const caseCreatePermit=effectGate?createPlannedBodyPermit(effectGate,generation,
    {method:"POST",path:"/api/cases",accept:caseCreateBody}):null;
  const savedQueryCreatePermit=effectGate?createPlannedBodyPermit(effectGate,generation,
    {method:"POST",path:"/api/queries",accept:savedQueryCreateBody}):null;
  const logFilterRenamePermit=effectGate?(parameters,run)=>{
    const id=parameters?.id;
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(id))return {status:"INVALID_INPUT"};
    return createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/logfwd_filters/"+encodeURIComponent(id),accept:logFilterRenameBody})(parameters,run);
  }:null;
  const logFilterCreatePermit=effectGate?createPlannedBodyPermit(effectGate,generation,
    {method:"POST",path:"/api/logfwd_filters",accept:logFilterCreateBody}):null;
  const trafficPermit=(method,base,accept,scoped)=>(parameters,run)=>{
    const id=parameters?.id;
    if(scoped&&(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(id)))return {status:"INVALID_INPUT"};
    return createPlannedBodyPermit(effectGate,generation,
      {method,path:scoped?base+"/"+encodeURIComponent(id):base,accept,tenantQuery:scoped})(parameters,run);
  };
  const authorizeDetectionProfileCreate=async({name},run)=>{
    if(!active())return {status:"AUTH_REQUIRED"};
    if(typeof name!=="string"||!/^[A-Za-z0-9_ -]+$/u.test(name)||!name.trim()||name.length>256)
      return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    const revoke=effectGate.grant({method:"POST",path:"/api/dms/profile",body:JSON.stringify({name:name.trim()}),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const raw=createProof(effectGate?{
    allowCaseRename:true,authorizeCaseRename:authorizeRename("/api/cases"),
    allowCaseStatusUpdate:true,authorizeCaseStatus,
    allowCaseCommentCreate:true,authorizeCaseCommentCreate:authorizeCaseComment(false),
    allowCaseCommentUpdate:true,authorizeCaseCommentUpdate:authorizeCaseComment(true),
    allowSensorProfileCreate:true,authorizeSensorProfileCreate:sensorProfilePermit,
    allowSensorProfileClone:true,authorizeSensorProfileClone:sensorProfilePermit,
    allowSensorIdsNetworks:true,authorizeSensorIdsNetworks:sensorIdsNetworksPermit,
    allowSensorAssignment:true,authorizeSensorAssignment:sensorAssignPermit,
    allowWatchlistCreate:true,authorizeWatchlistCreate:watchlistPermits.create,
    allowWatchlistRename:true,authorizeWatchlistRename:watchlistPermits.rename,
    allowWatchlistValuesUpdate:true,authorizeWatchlistValuesUpdate:watchlistPermits.values,
    allowLogFilterRename:true,authorizeLogFilterRename:logFilterRenamePermit,
    allowLogFilterCreate:true,authorizeLogFilterCreate:logFilterCreatePermit,
    allowTrafficGroupCreate:true,authorizeTrafficGroupCreate:effectGate?trafficPermit("POST","/api/traffic_filter_tags",trafficGroupBody,false):null,
    allowTrafficGroupUpdate:true,authorizeTrafficGroupUpdate:effectGate?trafficPermit("PUT","/api/traffic_filter_tags",trafficGroupBody,true):null,
    allowTrafficApplicationCreate:true,authorizeTrafficApplicationCreate:effectGate?trafficPermit("POST","/api/user_apps",trafficApplicationCreateBody,false):null,
    allowTrafficApplicationUpdate:true,authorizeTrafficApplicationUpdate:effectGate?trafficPermit("PUT","/api/user_apps",trafficApplicationUpdateBody,true):null,
    allowLogSourceParserUpdate:true,authorizeLogSourceParserUpdate:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/logfwd_ingestion_ports",accept:logSourceParserBody,singleEntry:true}),
    allowLogSourceCreate:true,authorizeLogSourceCreate:createPlannedBodyPermit(effectGate,generation,
      {method:"POST",path:"/api/logfwd_ingestion_ports",accept:logSourceCreateBody}),
    allowAutoTriageRename:true,authorizeAutoTriageRename,
    allowDhcpUpdate:true,authorizeDhcpUpdate:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/system-config/dhcp_lease_period",accept:dhcpLeaseBody}),
    allowAdIntervalUpdate:true,authorizeAdIntervalUpdate:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/connectors",accept:adIntervalBody}),
    allowCustomGeoCreate:true,authorizeCustomGeoCreate:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/enrich/custom_geo",accept:customGeoCreateBody}),
    allowCustomGeoUpdate:true,authorizeCustomGeoUpdate:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/enrich/custom_geo",accept:customGeoUpdateBody}),
    allowAssetTagsUpdate:true,authorizeAssetTagsUpdate,
    allowDnsTrackingAdd:true,authorizeDnsTrackingAdd:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/enrich/dns_tracking",accept:dnsTrackingBody}),
    allowPrivateIpAdd:true,authorizePrivateIpAdd:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/enrich/private_ip_ranges",accept:privateIpRangesBody}),
    allowBuiltinParserActivate:true,authorizeBuiltinParserActivate:createBuiltinParserPermit(effectGate,generation),
    allowAthCreate:true,authorizeAthCreate:createPlannedBodyPermit(effectGate,generation,
      {method:"POST",path:"/api/alert_watchers",accept:(body,parameters)=>inactiveAthBody(body,parameters,account)}),
    allowAthSchedule:true,authorizeAthSchedule:athSchedulePermit,
    allowDetectionProfileCreate:true,authorizeDetectionProfileCreate,
    allowDetectionPreferenceUpdate:true,authorizeDetectionPreferenceUpdate:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/dms/profile_settings",accept:detectionPreferenceBody}),
    allowDetectionProfileRename:true,authorizeDetectionProfileRename:createPlannedBodyPermit(effectGate,generation,
      {method:"PUT",path:"/api/dms/profile_settings",accept:detectionProfileRenameBody}),
    allowDashboardRename:true,authorizeDashboardRename:dashboardRenamePermit,
    allowViewFilterRename:true,authorizeViewFilterRename:viewFilterRenamePermit,
    allowViewFilterClone:true,authorizeViewFilterClone:viewFilterClonePermit,
    allowCaseCreate:true,authorizeCaseCreate:caseCreatePermit,
    allowSavedQueryCreate:true,authorizeSavedQueryCreate:savedQueryCreatePermit,
    allowSavedQueryRename:true,authorizeSavedQueryRename:authorizeRename("/api/queries"),
    allowTextChartCreate:true,authorizeTextChartCreate:createChartPermit(effectGate,generation),
    allowCounterChartCreate:true,authorizeCounterChartCreate:createChartPermit(effectGate,generation,{counter:true}),
    allowDashboardCreate:true,authorizeDashboardCreate:createDashboardPermit(effectGate,generation)
  }:{});
  const bound=bindNativeIdentity({...raw,identityBinding:async(expected,previous)=>{
    const fingerprint=binding();
    if(fingerprint===null)return {authenticated:false};
    const value=await raw.identityBinding(expected,previous??fingerprint);
    return previous===null&&value.identity_match===true?{...value,binding:fingerprint}:value;
  }},account);
  const guarded=wrapProof(Object.fromEntries(Object.entries(bound).map(([operation,fn])=>[operation,
    operation==="status"?verifyAI:markActivity(async(...args)=>{
      if((await verifyAI()).authenticated!==true)return unavailable();
      const result=await fn(...args);
      return (await verifyAI()).authenticated===true?result:
        ["renameCaseCandidate","updateCaseStatusCandidate","createCaseCommentCandidate","updateCaseCommentCandidate","createWatchlistCandidate","renameWatchlistCandidate","createSensorProfileCandidate","cloneSensorProfileCandidate","assignSensorProfileCandidate","updateSensorIdsNetworksCandidate","renameSavedQueryCandidate","renameLogFilterCandidate","renameAutoTriageCandidate","createSavedQueryCandidate","createCaseCandidate","renameViewFilterCandidate","cloneViewFilterCandidate","renameDashboardCandidate","renameDetectionProfileCandidate","createDetectionProfileCandidate","updateDetectionPreferenceCandidate","activateBuiltinParserCandidate","createAthDefinitionCandidate","updateAthScheduleCandidate","updateDhcpLeaseCandidate","addPrivateIpRangesCandidate","addDnsTrackingDomainsCandidate","updateAssetTagsCandidate","updateWatchlistValuesCandidate","createLogFilterCandidate","createTrafficGroupCandidate","updateTrafficGroupCandidate","createTrafficApplicationCandidate","updateTrafficApplicationCandidate","createCustomGeoOverrideCandidate","updateCustomGeoCoordinatesCandidate","updateAdIntervalCandidate","createLogSourceCandidate","updateLogSourceParserCandidate","createTextChartCandidate","createCounterChartCandidate","createDashboardCandidate"].includes(operation)?{status:"OUTCOME_UNKNOWN"}:unavailable();
    })
  ])));
  async function readObject({kind,id,index,alert,counter}){
    if(kind==="dashboard"&&counter){
      const result=await guarded.inspectInventoryCandidate("dashboard.counter.render",{...counter,dashboard_id:id});
      if(result?.authenticated===false)return {status:"AUTH_REQUIRED"};
      return result.status==="OK"?{status:"OK",data:{id,counter:result.data}}:result;
    }
    const operation=kind==="dashboard"?"dashboard.custom.detail":kind+".detail";
    const result=await guarded.inspectInventoryCandidate(operation,kind==="alert"?{id,index}:{id,...(alert?{alert}:{})});
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
  }
  const objectKinds=["case","alert","dashboard"];
  const inspectObject=input=>{
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||typeof input.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(input.id)||
       !objectKinds.includes(input.kind))return {status:"INVALID_INPUT"};
    // A counter belongs to the dashboard named by `id`; it never carries a dashboard of its own.
    if(input.counter!==undefined&&(input.kind!=="dashboard"||input.counter===null||typeof input.counter!=="object"||
       Reflect.ownKeys(input.counter).some(key=>!["chart_id","start","end","density"].includes(key))))return {status:"INVALID_INPUT"};
    return readObject(input);
  };
  let auditing=false;
  async function readBrowserInventory(operation,input){
    const result=await guarded.inspectInventoryCandidate(operation,input);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
  }
  const executeNativeOperation=createPublicNativeDispatcher(guarded);
  function previewQuery(input){
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||Reflect.ownKeys(input).length!==4||
       !["kind","id","start","end"].every(key=>Object.hasOwn(input,key))||
       !["saved_query","ath"].includes(input.kind))return {status:"INVALID_INPUT"};
    const {kind,id,start,end}=input;
    return executeNativeOperation(kind==="ath"?"ath.query.preview":"query.saved.test",{id,start,end});
  }
  const ui={
    search_events:input=>readBrowserInventory("event.search",input),
    count_events:input=>readBrowserInventory("event.count_by_minute",input),
    inspect_object:input=>inspectObject(input),
    preview_query:previewQuery,post_install_audit:async checks=>{
      if(auditing)return {status:"BROWSER_BUSY"};
      auditing=true;
      try{return await inspectPostInstall(guarded,checks);}
      finally{auditing=false;}
    }
  };
  return {status:bound.status,proof:guarded,ui,
    executeNativeOperation};
}
