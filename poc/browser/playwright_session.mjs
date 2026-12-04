// Private composition point for a product-owned Playwright Page. The browser
// opener owns transport policy and the authenticated human input channel.
import {inspectPostInstall} from "./post_install_audit.mjs";
import {randomUUID} from "node:crypto";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {createBuiltinParserPermit} from "./builtin_parser_permit.mjs";
import {createChartPermit,createDashboardPermit} from "./dashboard_create_permit.mjs";
import {createWatchlistPermits} from "./watchlist_permit.mjs";
import {adIntervalBody,caseCreateBody,customGeoCreateBody,customGeoUpdateBody,dnsTrackingBody,createPlannedBodyPermit,dashboardRenameBody,detectionPreferenceBody,detectionProfileRenameBody,dhcpLeaseBody,inactiveAthBody,logFilterRenameBody,logFilterCreateBody,trafficApplicationCreateBody,trafficApplicationUpdateBody,trafficGroupBody,logSourceCreateBody,logSourceParserBody,privateIpRangesBody,savedQueryCreateBody,sensorAssignmentBody,sensorIdsNetworkBody,sensorProfileBody,viewFilterCloneBody,viewFilterRenameBody} from "./planned_body_permit.mjs";
import {dpBrowserSurfaces} from "./dp_browser_surfaces.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {browserRead,createReadProof} from "./read_catalog.mjs";
import {browserLogout,requestCurrentSessionLogout} from "./native_logout.mjs";
import {verifyNativeLogout} from "./logout_proof.mjs";
import {settings} from "./target_settings.mjs";
import {createPublicNativeDispatcher} from "../mcp/public_native_operations.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createNativeLifecycle} from "../cert-verify/native_lifecycle.mjs";

const unavailable=()=>({authenticated:false,binding_invalid:true});
const duration=value=>Number.isSafeInteger(value)&&value>0&&value<=2147483647;

export function bindPlaywrightSession({page,origin,account,revokeHuman,closeBrowser,loginTtlMs,sessionTtlMs,
  captureAllowed=()=>false,beforeLogout=()=>{},onClosed=()=>{},idleTtlMs=null,onHumanAuthentication=()=>{},onControlVerified=()=>{},requestFailures=()=>[],recoverInitialization=async()=>"SKIPPED",effectGate=null,reviewedScope=null,downloads=null,uploads=null,effects=null,product=dpBrowserSurfaces,policyProfile="reviewed"}){
  origin=settings(origin).origin;
  if(!page||!["url","evaluate","once","off"].every(key=>typeof page[key]==="function")||
     typeof account!=="string"||!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account)||
     ![revokeHuman,closeBrowser,captureAllowed,beforeLogout,onClosed,onHumanAuthentication,onControlVerified,requestFailures,recoverInitialization].every(fn=>typeof fn==="function")||
     !duration(loginTtlMs)||(sessionTtlMs===null?!duration(idleTtlMs):!duration(sessionTtlMs))||
     (idleTtlMs!==null&&!duration(idleTtlMs)))throw Error("Invalid trusted Playwright binding");

  let phase="HUMAN",timer,handBack,fingerprint=null,humanFingerprint=null,logoutResult,absoluteEnd=0;
  let reviewGeneration=randomUUID();
  let clientEpoch=0,initializationRecovery="SKIPPED";
  const lifecycle=createNativeLifecycle({onClosed,cleanup:async()=>{
    phase="CLOSED";
    clearTimeout(timer);
    page.off("close",browserClosed);
    page.off("crash",browserClosed);
    // A verified human sign-in can also be logged out when the member
    // cancels before hand-back. A late proof cannot publish a binding.
    try{
      if(fingerprint||humanFingerprint)await logoutOnce();
    }finally{
      await closeBrowser();
    }
  }});
  function endBrowserScope(){
    phase="CLOSED";
    reviewedScope?.close();
    downloads?.close();
    uploads?.close();
    effects?.close();
    artifacts.close();
    clearTimeout(timer);
  }
  function browserClosed(){
    endBrowserScope();
    void lifecycle.nativeClosed().catch(()=>{});
  }
  function deadline(ms){
    clearTimeout(timer);
    timer=setTimeout(browserClosed,ms);
    timer.unref?.();
  }
  // Inactivity limit (service mode): only real tool use counts. Background proof
  // polling (`status`) never extends a session. Optional absolute limits and
  // native/OAuth revocation still end the binding.
  function touch(){
    if(idleTtlMs===null||phase!=="AI")return;
    deadline(Math.max(1,Math.min(idleTtlMs,absoluteEnd-Date.now())));
  }
  const markActivity=fn=>async(...args)=>{
    const result=await fn(...args);
    if(result?.status==="OK"||result?.authenticated===true)touch();
    return result;
  };
  function fixedPage(allowed,functions){
    return {
      url:()=>page.url(),
      evaluate:(fn,args)=>{
        if(!allowed()||new URL(page.url()).origin!==origin||!functions.includes(fn))
          throw Error("Native Playwright proof unavailable");
        return page.evaluate(fn,args);
      }
    };
  }
  const nativePage=fixedPage(()=>["VERIFYING","AI"].includes(phase),[browserRead]);
  const authorizeRename=path=>async(parameters,run)=>{
    if(phase!=="AI")return {status:"AUTH_REQUIRED"};
    const {id,name}=parameters;
    if(!/^[A-Za-z0-9_-]{1,128}$/u.test(id)||!name.trim()||name.trim().length>256||/[\x00-\x1f\x7f]/u.test(name))
      return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    const revoke=effectGate.grant({method:"PUT",path:path+"/"+id,body:JSON.stringify({name:name.trim()}),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const authorizeAutoTriageRename=async(parameters,run)=>{
    if(phase!=="AI")return {status:"AUTH_REQUIRED"};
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
    if(phase!=="AI")return {status:"AUTH_REQUIRED"};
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
    if(phase!=="AI")return {status:"AUTH_REQUIRED"};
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
    if(phase!=="AI")return {status:"AUTH_REQUIRED"};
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
  const watchlistPermits=effectGate?createWatchlistPermits(effectGate,()=>phase==="AI"?clientEpoch:null):null;
  const generation=()=>phase==="AI"?clientEpoch:null;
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
    if(phase!=="AI")return {status:"AUTH_REQUIRED"};
    if(typeof name!=="string"||!/^[A-Za-z0-9_ -]+$/u.test(name)||!name.trim()||name.length>256)
      return {status:"INVALID_INPUT"};
    const nativeEffect=randomUUID();
    const revoke=effectGate.grant({method:"POST",path:"/api/dms/profile",body:JSON.stringify({name:name.trim()}),nativeEffect});
    try{return await run(nativeEffect);}
    finally{revoke();}
  };
  const raw=createReadProof(nativePage,origin,effectGate?{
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
    allowDashboardCreate:true,authorizeDashboardCreate:createDashboardPermit(effectGate,()=>phase==="AI"?clientEpoch:null)
  }:{});
  const humanProof=createReadProof(fixedPage(()=>phase==="HUMAN",[browserRead]),origin);
  const verifiedIdentity=result=>result.authenticated===true&&result.identity_match===true&&
    result.current_user_read===true&&typeof result.binding==="string"&&/^[a-f0-9]{64}$/.test(result.binding);
  async function humanReady(){
    if(phase!=="HUMAN")return false;
    try{
      const result=await humanProof.identityBinding(account);
      // Native authentication alone is not proof of the approved account.
      const verified=verifiedIdentity(result)&&(humanFingerprint===null||humanFingerprint===result.binding);
      if(phase==="HUMAN"&&typeof result?.authenticated==="boolean")try{onHumanAuthentication(result.authenticated,verified,verified?result.tenant_digest:null);}catch{}
      if(phase!=="HUMAN"||!verified)return false;
      humanFingerprint=result.binding;
      return true;
    }catch{
      // A failed proof cannot preserve the previously verified initialization authority.
      if(phase==="HUMAN")try{onHumanAuthentication(null,false,null);}catch{}
      return false;
    }
  }
  const bound=bindNativeIdentity({...raw,identityBinding:async(expected,previous)=>{
    if(fingerprint===null)return {authenticated:false};
    const value=await raw.identityBinding(expected,previous??fingerprint);
    return previous===null&&value.identity_match===true?{...value,binding:fingerprint}:value;
  }},account);
  const logoutPage=fixedPage(()=>phase==="CLOSED"&&(fingerprint!==null||humanFingerprint!==null),[browserRead,browserLogout]);
  const logoutProof=createReadProof(logoutPage,origin);
  const unknown=()=>({native_logout_verified:false,post_logout_read_denied:false});
  function logoutOnce(){
    logoutResult??=(async()=>{
      try{
        const identity=await logoutProof.identityBinding(account,fingerprint??humanFingerprint);
        if(identity.identity_match!==true||identity.current_user_read!==true)return unknown();
        beforeLogout();
        await requestCurrentSessionLogout(logoutPage,origin,logoutProof);
        return await verifyNativeLogout(logoutProof,{attempts:1});
      }catch{return unknown();}
    })();
    return logoutResult;
  }
  async function verifyAI(){
    if(phase!=="AI")return phase==="CLOSED"?unavailable():{authenticated:false};
    try{
      const value=await bound.status();
      if(phase==="AI"&&value.authenticated===true)return value;
    }catch{}
    if(phase==="AI")browserClosed();
    return unavailable();
  }
  const artifacts=createSessionArtifacts({origin,verify:verifyAI});
  const guarded=lifecycle.wrapProof(Object.fromEntries(Object.entries(bound).map(([operation,fn])=>[operation,
    operation==="status"?verifyAI:markActivity(async(...args)=>{
      if((await verifyAI()).authenticated!==true)return unavailable();
      const result=await fn(...args);
      return (await verifyAI()).authenticated===true?result:
        ["renameCaseCandidate","updateCaseStatusCandidate","createCaseCommentCandidate","updateCaseCommentCandidate","createWatchlistCandidate","renameWatchlistCandidate","createSensorProfileCandidate","cloneSensorProfileCandidate","assignSensorProfileCandidate","updateSensorIdsNetworksCandidate","renameSavedQueryCandidate","renameLogFilterCandidate","renameAutoTriageCandidate","createSavedQueryCandidate","createCaseCandidate","renameViewFilterCandidate","cloneViewFilterCandidate","renameDashboardCandidate","renameDetectionProfileCandidate","createDetectionProfileCandidate","updateDetectionPreferenceCandidate","activateBuiltinParserCandidate","createAthDefinitionCandidate","updateAthScheduleCandidate","updateDhcpLeaseCandidate","addPrivateIpRangesCandidate","addDnsTrackingDomainsCandidate","updateAssetTagsCandidate","updateWatchlistValuesCandidate","createLogFilterCandidate","createTrafficGroupCandidate","updateTrafficGroupCandidate","createTrafficApplicationCandidate","updateTrafficApplicationCandidate","createCustomGeoOverrideCandidate","updateCustomGeoCoordinatesCandidate","updateAdIntervalCandidate","createLogSourceCandidate","updateLogSourceParserCandidate","createTextChartCandidate","createCounterChartCandidate","createDashboardCandidate"].includes(operation)?{status:"OUTCOME_UNKNOWN"}:unavailable();
    })
  ])));
  async function readVisibleObject({kind,id,index},{alert,counter}){
    if(kind==="dashboard"&&counter){
      const result=await guarded.inspectInventoryCandidate("dashboard.counter.render",{...counter,dashboard_id:id});
      return result.status==="OK"?{status:"OK",data:{id,counter:result.data}}:result;
    }
    const operation=kind==="dashboard"?"dashboard.custom.detail":kind+".detail";
    return guarded.inspectInventoryCandidate(operation,kind==="alert"?{id,index}:{id,...(alert?{alert}:{})});
  }
  let auditing=false;
  async function readBrowserInventory(operation,input){
    const result=await guarded.inspectInventoryCandidate(operation,input);
    return result?.authenticated===false?{status:"AUTH_REQUIRED"}:result;
  }
  function previewQuery(input){
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||Reflect.ownKeys(input).length!==4||
       !["kind","id","start","end"].every(key=>Object.hasOwn(input,key))||
       !["saved_query","ath"].includes(input.kind))return {status:"INVALID_INPUT"};
    const {kind,id,start,end}=input;
    return readBrowserInventory(kind==="ath"?"ath.query.preview":"query.saved.test",{id,start,end});
  }
  async function downloadBrowserLink(url,frame,stillCurrent,shown,timeout){
    if(!downloads||!await stillCurrent()||(await verifyAI()).authenticated!==true)return {status:"FILE_TRANSFER_UNAVAILABLE"};
    const epoch=clientEpoch,permit=downloads.begin(url);
    if(!permit)return {status:"FILE_TRANSFER_UNAVAILABLE"};
    try{
      if(!await stillCurrent()||epoch!==clientEpoch)return {status:"STALE_REFERENCE"};
      // The request uses the live native browser context. Only the private
      // relay sees the file bytes; page code receives a status with no body.
      const status=await frame.evaluate(async({url,marker,timeout})=>{
        const response=await fetch(url,{method:"GET",credentials:"same-origin",cache:"no-store",redirect:"error",
          headers:{"x-isoc-native-effect":marker},signal:AbortSignal.timeout(timeout)});
        return response.status;
      },{url,marker:permit.marker,timeout});
      if(status!==204)return {status:"DOWNLOAD_FAILED"};
      if(epoch!==clientEpoch||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"AUTH_REQUIRED"};
      const result=permit.take();
      if(!result)return {status:"DOWNLOAD_FAILED"};
      try{return artifacts.storeDownload(result.bytes,result.contract,shown.surface);}
      finally{result.bytes.fill(0);}
    }catch{return {status:"DOWNLOAD_FAILED"};}
    finally{permit.close();}
  }
  async function requestBrowserUpload(target,stillCurrent){
    if(!uploads||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"FILE_TRANSFER_UNAVAILABLE"};
    const pending=uploads.request({...target,account:fingerprint});
    return pending?{status:"CONFIRMATION_REQUIRED",data:{confirmation_id:pending.id,filename:pending.filename,
      review_path:"/native-login/browser-review/",expires_at:pending.expires_at}}:{status:"FILE_TRANSFER_UNAVAILABLE"};
  }
  async function executeBrowserUpload(target,element,stillCurrent,timeout){
    if(!uploads||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"FILE_TRANSFER_UNAVAILABLE"};
    const epoch=clientEpoch,permit=uploads.begin({...target,account:fingerprint});
    if(!permit)return {status:"CONFIRMATION_REQUIRED"};
    // A native form submission can replace the execution context while the
    // MCP call is awaiting it. One deadline covers selection, dispatch,
    // response and redirect settling; never wait on the detached input.
    const until=performance.now()+timeout;
    let committed=false,loaded=false,expired=false,timer;
    const onNavigate=frame=>{if(frame===page.mainFrame()){committed=true;loaded=false;}};
    const onLoaded=()=>{if(committed)loaded=true;};
    page.on("framenavigated",onNavigate);
    page.on("domcontentloaded",onLoaded);
    const remaining=()=>Math.max(1,Math.ceil(until-performance.now()));
    const deadline=new Promise(resolve=>{timer=setTimeout(()=>{
      expired=true;
      permit.close();
      resolve({status:"OUTCOME_UNKNOWN"});
    },remaining());});
    const work=(async()=>{
      if(!permit.active()||!await stillCurrent()||expired||epoch!==clientEpoch)return {status:"STALE_REFERENCE"};
      await element.setInputFiles({name:permit.name,mimeType:permit.mimeType,buffer:permit.bytes},{timeout:remaining()});
      if(!permit.started()){
        if(!permit.active()||!await stillCurrent()||expired||epoch!==clientEpoch)return {status:"OUTCOME_UNKNOWN"};
        // Schedule the one native submission after the evaluation returns,
        // rather than holding an evaluation open across document replacement.
        await element.evaluate((node,expected)=>{
          const form=node.form;
          if(!node.isConnected||!form||location.href!==expected.document||form.action!==expected.action||
             node.name!==expected.field||form.method!=="post"||form.enctype!=="multipart/form-data"||
             !["","_self"].includes(form.target)||[...form.elements].some(control=>control!==node&&
               !(["submit","button"].includes(control.type)&&!control.name)))return false;
          setTimeout(()=>{if(node.isConnected&&node.form===form&&location.href===expected.document&&
            form.action===expected.action&&node.name===expected.field)form.requestSubmit();},0);
          return true;
        },{document:target.document,action:target.action,field:target.field});
      }
      while(!expired&&permit.active()&&performance.now()<until){
        const response=permit.response();
        if(response!==null&&(!(response>=300&&response<400)||committed&&loaded))break;
        await new Promise(resolve=>setTimeout(resolve,25));
      }
      if(expired||epoch!==clientEpoch||!permit.active())return {status:"OUTCOME_UNKNOWN"};
      const status=permit.response();
      if(status===null||status>=300&&status<400&&(!committed||!loaded))return {status:"OUTCOME_UNKNOWN"};
      if((await verifyAI()).authenticated!==true||expired||epoch!==clientEpoch)return {status:"OUTCOME_UNKNOWN"};
      if(status===401||status===403)return {status:"FORBIDDEN"};
      if(status<200||status>=400)return {status:"UPLOAD_FAILED"};
      return {status:"OK",data:{outcome:"SUBMITTED",http_status:status,verification:"REQUIRES_UI_READBACK"}};
    })().catch(()=>({status:"OUTCOME_UNKNOWN"}));
    try{
      const result=await Promise.race([work,deadline]);
      // A stuck browser operation must not remain eligible to send a later
      // request or leave staged files accessible. Close only this binding.
      if(expired)browserClosed();
      return result;
    }finally{
      clearTimeout(timer);
      permit.close();
      page.off("framenavigated",onNavigate);
      page.off("domcontentloaded",onLoaded);
      if(!expired&&!committed&&epoch===clientEpoch){
        // No old-document cleanup on a committed redirect. If the context is
        // stalled, revoke the binding instead of blocking the tool indefinitely.
        let cleanupTimer;
        try{
          const cleaned=await Promise.race([(async()=>{
            if(await stillCurrent())await element.setInputFiles([],{timeout:1000});
            return true;
          })().catch(()=>false),new Promise(resolve=>{cleanupTimer=setTimeout(()=>resolve(false),1000);})]);
          if(!cleaned)browserClosed();
        }finally{clearTimeout(cleanupTimer);}
      }
    }
  }
  async function requestBrowserEffect(target,stillCurrent){
    if(!effects||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"EFFECT_NOT_REVIEWED"};
    const pending=effects.request({...target,account:fingerprint});
    return pending?{status:"CONFIRMATION_REQUIRED",data:{confirmation_id:pending.id,summary:pending.summary,
      review_path:"/native-login/browser-review/",expires_at:pending.expires_at}}:{status:"EFFECT_NOT_REVIEWED"};
  }
  async function executeBrowserEffect(target,element,stillCurrent,timeout){
    if(!effects||(await verifyAI()).authenticated!==true||!await stillCurrent())return {status:"EFFECT_NOT_REVIEWED"};
    const epoch=clientEpoch,permit=effects.begin({...target,account:fingerprint});
    if(!permit)return {status:"CONFIRMATION_REQUIRED"};
    const until=performance.now()+timeout;
    try{
      if(!permit.active()||!await stillCurrent()||epoch!==clientEpoch)return {status:"STALE_REFERENCE"};
      await element.click({timeout:Math.max(1,Math.floor(until-performance.now()))});
      while(permit.active()&&permit.response()===null&&performance.now()<until)
        await new Promise(resolve=>setTimeout(resolve,50));
      const status=permit.response();
      if(epoch!==clientEpoch||(await verifyAI()).authenticated!==true||status===null)return {status:"OUTCOME_UNKNOWN"};
      if(status===401||status===403)return {status:"FORBIDDEN"};
      if(status<200||status>=400)return {status:"OUTCOME_UNKNOWN"};
      return {status:"OK",data:{outcome:"SUBMITTED",http_status:status,verification:"REQUIRES_UI_READBACK"}};
    }catch{return {status:"OUTCOME_UNKNOWN"};}
    finally{permit.close();}
  }
  const {clearClientState:clearBrowserOutput,...browser}=createBrowserNavigation(page,origin,verifyAI,
    {captureAllowed,artifacts,readVisibleObject,effectGate,requestFailures,initializationRecovery:()=>initializationRecovery,product,policyProfile,
     approvedPage:path=>reviewedScope?.document(path)===true,approvedFrame:reviewedScope?.frame??null,approvedFrameCapture:reviewedScope?.captureFrame??null,downloadBrowserLink:downloads?downloadBrowserLink:null,
     requestBrowserUpload:uploads?requestBrowserUpload:null,executeBrowserUpload:uploads?executeBrowserUpload:null,
     reviewedEffects:reviewedScope?.effectsFor??null,requestBrowserEffect:effects?requestBrowserEffect:null,executeBrowserEffect:effects?executeBrowserEffect:null});
  const ui=Object.freeze(Object.fromEntries(Object.entries({...browser,
    search_events:input=>readBrowserInventory("event.search",input),
    count_events:input=>readBrowserInventory("event.count_by_minute",input),
    preview_query:previewQuery,post_install_audit:async checks=>{
    if(auditing)return {status:"BROWSER_BUSY"};
    auditing=true;
    try{return await inspectPostInstall(guarded,checks);}
    finally{auditing=false;}
  }}).map(([name,fn])=>[name,markActivity(fn)])));
  function returnControl(){
    if(handBack)return handBack;
    if(phase!=="HUMAN")return Promise.resolve(false);
    handBack=(async()=>{
      try{
        if(await Promise.resolve().then(revokeHuman)!==true||phase!=="HUMAN")return false;
        phase="VERIFYING";
        const result=await raw.identityBinding(account);
        if(phase!=="VERIFYING"||!verifiedIdentity(result)||(humanFingerprint!==null&&humanFingerprint!==result.binding))return false;
        fingerprint=result.binding;
        humanFingerprint=null;
        initializationRecovery=await recoverInitialization();
        if(phase!=="VERIFYING")return false;
        if(initializationRecovery!=="SKIPPED"){
          // A refreshed document is not proof of authentication or data readiness.
          const fresh=await raw.identityBinding(account);
          if(phase!=="VERIFYING"||!verifiedIdentity(fresh)||fresh.binding!==fingerprint||
             fresh.tenant_digest!==result.tenant_digest)return false;
        }
        reviewedScope?.enableOrdinary(result.tenant_digest);
        onControlVerified();
        phase="AI";
        absoluteEnd=sessionTtlMs===null?Infinity:Date.now()+sessionTtlMs;
        deadline(Math.min(idleTtlMs??Infinity,sessionTtlMs??Infinity));
        return true;
      }catch{return false;}
      finally{if(phase!=="AI"&&phase!=="CLOSED")browserClosed();}
    })();
    return handBack;
  }
  function dispose(){
    endBrowserScope();
    return lifecycle.dispose();
  }
  page.once("close",browserClosed);
  page.once("crash",browserClosed);
  deadline(loginTtlMs);
  return Object.freeze({proof:guarded,ui,executeNativeOperation:createPublicNativeDispatcher(guarded),inspectVisibleCase:()=>ui.inspect_object({kind:"case"}),
    inspectVisibleAlert:()=>ui.inspect_object({kind:"alert"}),inspectVisibleDashboard:()=>ui.inspect_object({kind:"dashboard"}),
    inspectPostInstall:ui.post_install_audit,readArtifact:markActivity(artifacts.read),humanReady,
    // Trusted in-process authority only (exact confirmations, read scopes); never exposed as an MCP tool.
    reviewedEffect:async()=>effects&&(await verifyAI()).authenticated===true?effects.view():null,
    decideReviewedEffect:async(id,generation,decision,stillOwner)=>{
      if(!effects||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillOwner()||phase!=="AI"||generation!==reviewGeneration)return false;
      return effects.decide(id,decision);
    },
    reviewedUpload:async()=>uploads&&(await verifyAI()).authenticated===true?uploads.view():null,
    selectReviewedUpload:async(id,generation,name,bytes,stillOwner)=>{
      if(!uploads||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillOwner()||phase!=="AI"||generation!==reviewGeneration)return false;
      return uploads.select(id,name,bytes);
    },
    decideReviewedUpload:async(id,generation,decision,stillOwner)=>{
      if(!uploads||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillOwner()||phase!=="AI"||generation!==reviewGeneration)return false;
      return uploads.decide(id,decision);
    },
    reviewAvailable:()=>phase==="AI"&&!!reviewedScope?.choices().length,
    reviewedBrowserReads:async()=>reviewedScope&&(await verifyAI()).authenticated===true?
      {generation:reviewGeneration,choices:reviewedScope.choices(),active:reviewedScope.activeId()}:null,
    approveBrowserReads:async(id,generation,stillCurrent)=>{
      if(!reviewedScope||generation!==reviewGeneration||(await verifyAI()).authenticated!==true||
         !await stillCurrent()||phase!=="AI"||generation!==reviewGeneration)return false;
      if(id===null)reviewedScope.clear();
      else if(!reviewedScope.activate(id))return false;
      reviewGeneration=randomUUID();
      clearBrowserOutput();
      downloads?.clear();
      uploads?.clear();
      effects?.clear();
      artifacts.clear();
      return true;
    },
    clearClientState:()=>{
      if(phase!=="AI")return false;
      clientEpoch++;
      reviewGeneration=randomUUID();
      reviewedScope?.clear();
      effectGate?.clearGrants();
      clearBrowserOutput();
      downloads?.clear();
      uploads?.clear();
      effects?.clear();
      artifacts.clear();
      return true;
    },
    cancelHuman:()=>{
      if(phase!=="HUMAN")return Promise.resolve();
      endBrowserScope();
      return lifecycle.nativeClosed();
    },
    returnControl,dispose,logoutCurrent:async()=>{
    await dispose();
    return logoutResult??unknown();
  }});
}
