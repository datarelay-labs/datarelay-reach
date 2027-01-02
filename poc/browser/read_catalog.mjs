// Fixed read-only PoC catalog; no arbitrary URL, method, headers, or body.
import {readFileSync} from "node:fs";
import {approvedBuildsFor,buildApprovals,shippedBuilds} from "./build_policy.mjs";
import {settings} from "./target_settings.mjs";

const raw=JSON.parse(readFileSync(new URL("./operation_catalog.json",import.meta.url),"utf8"));
const countryOptions=JSON.parse(readFileSync(new URL("./custom_geo_countries.json",import.meta.url),"utf8")).countries;
export const countryCodes=Object.freeze(Object.fromEntries(Object.entries(countryOptions).map(([code,name])=>[name,code])));
const fixed=Object.freeze({"auth.status":"/auth/is_authenticated","user.current":"/auth/getcurrentuser"});
if(raw.status!=="poc-only"||! /^[a-f0-9]{64}$/.test(raw.build_sha256)||
   raw.operations.length!==2||new Set(raw.operations.map(x=>x.id)).size!==2||
   raw.operations.some(x=>!Object.hasOwn(fixed,x.id)||x.path!==fixed[x.id]||x.method!=="GET"||
      x.effect!=="read"||x.native_auth_required!==(x.id==="user.current")))
  throw new Error("Invalid PoC catalog");
/** What a release ships. What holds at one address in this process is `approvedBuildsFor`. */
export const approvedBuilds=buildApprovals(shippedBuilds);
/** The build whose stored query shapes were reviewed for this catalog. */
export const buildDigest=raw.build_sha256;
if(!approvedBuilds.some(entry=>entry.build_sha256===buildDigest))throw new Error("Invalid PoC catalog");

export function operation(id, input={}) {
  if(!Object.hasOwn(fixed,id)||!input||Object.getPrototypeOf(input)!==Object.prototype||
     Reflect.ownKeys(input).length!==0) throw new Error("Unsupported PoC operation or input");
  return {id,path:fixed[id],method:"GET",requiresAuth:id==="user.current"};
}

// Keep native browser session inside the dedicated human-controlled process.
// No response data or secret-bearing headers are returned from the browser.
export function createReadProof(carrier,target,{allowDhcpUpdate=false,authorizeDhcpUpdate=null,allowPrivateIpAdd=false,authorizePrivateIpAdd=null,allowDnsTrackingAdd=false,authorizeDnsTrackingAdd=null,allowCustomGeoCreate=false,authorizeCustomGeoCreate=null,allowCustomGeoUpdate=false,authorizeCustomGeoUpdate=null,allowNotificationFlagUpdate=false,allowNotificationRecipientsUpdate=false,allowReceiverCreate=false,allowLogSourceCreate=false,authorizeLogSourceCreate=null,allowLogSourceParserUpdate=false,authorizeLogSourceParserUpdate=null,allowLogSourceAddressesAdd=false,allowSavedQueryRename=false,authorizeSavedQueryRename=null,allowSavedQueryCreate=false,authorizeSavedQueryCreate=null,allowDashboardCreate=false,authorizeDashboardCreate=null,allowDashboardMove=false,allowDashboardRename=false,authorizeDashboardRename=null,allowTextChartCreate=false,authorizeTextChartCreate=null,allowViewFilterClone=false,authorizeViewFilterClone=null,allowViewFilterRename=false,authorizeViewFilterRename=null,allowAthCreate=false,authorizeAthCreate=null,allowAthSchedule=false,authorizeAthSchedule=null,allowAthInspection=false,allowCreationInspection=false,strictAthInventory=false,strictSocInventory=false,allowAthManualRun=false,allowSensorAssignment=false,authorizeSensorAssignment=null,allowSensorProfileCreate=false,authorizeSensorProfileCreate=null,allowSensorProfileClone=false,authorizeSensorProfileClone=null,allowWatchlistCreate=false,authorizeWatchlistCreate=null,allowWatchlistRename=false,authorizeWatchlistRename=null,allowWatchlistValuesUpdate=false,authorizeWatchlistValuesUpdate=null,allowConnectorActivate=false,approvedReportDestinations=[],allowSensorIdsNetworks=false,authorizeSensorIdsNetworks=null,allowLogFilterCreate=false,authorizeLogFilterCreate=null,allowLogFilterRename=false,authorizeLogFilterRename=null,allowClusterHealthRuleCreate=false,allowAutoTriageRename=false,authorizeAutoTriageRename=null,allowDetectionProfileCreate=false,authorizeDetectionProfileCreate=null,allowDetectionPreferenceUpdate=false,authorizeDetectionPreferenceUpdate=null,allowDetectionProfileRename=false,authorizeDetectionProfileRename=null,allowBuiltinParserActivate=false,authorizeBuiltinParserActivate=null,approvedParserDrafts=[],allowApprovedParserActivate=false,allowTrafficApplicationCreate=false,authorizeTrafficApplicationCreate=null,authorizeTrafficApplicationUpdate=null,authorizeTrafficGroupCreate=null,authorizeTrafficGroupUpdate=null,allowTrafficApplicationUpdate=false,allowTrafficGroupCreate=false,allowTrafficGroupUpdate=false,allowEmailRecipientCreate=false,allowAdConnectorTest=false,allowAdIntervalUpdate=false,authorizeAdIntervalUpdate=null,allowCaseRename=false,authorizeCaseRename=null,allowCaseStatusUpdate=false,authorizeCaseStatus=null,allowCaseCommentCreate=false,authorizeCaseCommentCreate=null,allowCaseCommentUpdate=false,authorizeCaseCommentUpdate=null,allowCaseCreate=false,authorizeCaseCreate=null,allowConnectorFiltersUpdate=false,allowReceiverEndpointUpdate=false,allowSensorBufferUpdate=false,allowSensorNetworkTuning=false,allowSensorTrafficFilter=false,approvedPacketReceivers=[],allowSensorLogForwarderUpdate=false,allowSensorLogFiltersUpdate=false,allowDetectionTenantAssignment=false,allowAlertSuppressionUpdate=false,allowCounterChartCreate=false,authorizeCounterChartCreate=null,allowLogSourceMetadataUpdate=false,allowAssetTagsUpdate=false,authorizeAssetTagsUpdate=null,allowTipFeedEnable=false,allowOrganizationAiSettings=false,allowSystemTimezoneUpdate=false,allowSystemRuleDescriptionUpdate=false,allowRecipientTimezoneUpdate=false}={}) {
  // Only who asked for one of the writes by its option (the acceptance tools, never a deployed worker) sends one unmarked.
  const writes=Object.entries(arguments[2]??{}).some(([option,on])=>on===true&&option.startsWith("allow")&&
    !["allowAthInspection","allowCreationInspection"].includes(option));
  const page=writes?{url:()=>carrier.url(),evaluate:(read,given)=>carrier.evaluate(read,{...given,unmarkedWrites:true})}:carrier;
  const origin=settings(target).origin;
  // A canonicalized alias must not acquire an exact-origin approval.
  const approvedBuilds=approvedBuildsFor(origin,target===origin);
  const reportDestinations=approvedReportDestinations.map(({cust_id,email})=>({cust_id,email}));
  const receiverBindings=["id","ip","port","engine_id","vxlan1_id"];
  if(!Array.isArray(approvedPacketReceivers)||approvedPacketReceivers.some(receiver=>!receiver||
      Object.getPrototypeOf(receiver)!==Object.prototype||Reflect.ownKeys(receiver).length!==receiverBindings.length||
      !receiverBindings.every(key=>Object.hasOwn(receiver,key))||
      ![receiver.id,receiver.engine_id].every(value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value))||
      typeof receiver.ip!=="string"||!receiver.ip||!Number.isSafeInteger(receiver.port)||receiver.port<1||receiver.port>65535||!Number.isSafeInteger(receiver.vxlan1_id)||
      receiver.vxlan1_id<1||receiver.vxlan1_id>16777215)||
     new Set(approvedPacketReceivers.map(receiver=>receiver.id)).size!==approvedPacketReceivers.length)
    throw new Error("Invalid approved packet receiver");
  const packetReceivers=approvedPacketReceivers.map(receiver=>({...receiver}));
  if(!Array.isArray(approvedParserDrafts)||approvedParserDrafts.some(entry=>!entry||
     Object.getPrototypeOf(entry)!==Object.prototype||Reflect.ownKeys(entry).length!==3||
     !["cust_id","parser_name","sha256"].every(key=>Object.hasOwn(entry,key)&&typeof entry[key]==="string")||
     !/^[A-Za-z0-9_-]{1,128}$/.test(entry.cust_id)||!entry.parser_name.trim()||! /^[a-f0-9]{64}$/.test(entry.sha256)))
    throw new Error("Invalid approved parser draft");
  const parserDraftApprovals=approvedParserDrafts.map(entry=>({...entry}));
  async function read(id, field=null, expected=null, denial=false) {
    const op=operation(id);
    if(new URL(page.url()).origin!==origin) throw new Error("Wrong browser origin");
    return page.evaluate(browserRead,{origin,op,field,expected,denial,approvedBuilds});
  }
  return Object.freeze({
    status:()=>read("auth.status"),
    compare: (field,expected)=>{
      if(!["name","email","user_id"].includes(field)||typeof expected!=="string"||!expected||expected.length>256)
        throw new Error("Exact UI account identifier required");
      return read("user.current",field,expected);
    },
    // Trusted process only; never expose the fingerprint as MCP output.
    identityBinding:async(expected,binding=null)=>{
      if(typeof expected!=="string"||!expected||expected.length>256||/[\s/\x00-\x1f\x7f]/u.test(expected)||
         (binding!==null&&!/^[a-f0-9]{64}$/.test(binding)))throw new Error("Invalid trusted identity binding");
      if(new URL(page.url()).origin!==origin)throw Object.assign(new Error("Wrong browser origin"),{proofReason:"proof_origin"});
      return page.evaluate(browserRead,{origin,op:operation("user.current"),field:"trusted_binding",expected,denial:false,approvedBuilds,binding});
    },
    compareVisibleIdentifier:(expected)=>{
      if(expected!==null && (typeof expected!=="string"||!expected||expected.length>256||/[\s/\x00-\x1f\x7f]/u.test(expected)))
        throw new Error("One exact UI username or email required");
      return read("user.current","name_or_email",expected);
    },
    verifyLoggedOutDenial:()=>read("user.current",null,null,true),
    // Candidate-only; trusted caller must supply the existing native identity
    // binding. These operations remain absent from the executable MCP catalog.
    inspectSystem:async(id,expected,binding)=>{
      const path=id==="system.version"?"/api/software/version":id==="system.info"?"/api/system_info":null;
      if(!path||typeof expected!=="string"||!expected||expected.length>256||/[\s/\x00-\x1f\x7f]/u.test(expected)||
        typeof binding!=="string"||! /^[a-f0-9]{64}$/.test(binding))throw Error("Fixed candidate and existing identity required");
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id,path,method:"GET"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding});
    },
    // Candidate only: resolve an explicit selection against the native user's roster.
    // Selection evidence is not authorization for another operation.
    // `{whole_roster:true}` asks for all of it, which serves to find a tenant by its name.
    inspectTenants:async(expected,binding,parameters=null)=>{
      if(typeof expected!=="string"||!expected||expected.length>256||/[\s/\x00-\x1f\x7f]/u.test(expected)||
        typeof binding!=="string"||! /^[a-f0-9]{64}$/.test(binding))throw Error("Existing identity required");
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"tenant.list",path:"/api/tenants?fields=cust_name,cust_id",method:"GET"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    },
    // Reviewed read contracts. Only bounded scalar search inputs; no arbitrary DSL or scope.
    ...(allowSystemTimezoneUpdate===true?{updateSystemTimezone:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"system.timezone.update",path:"/api/ui-settings",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowOrganizationAiSettings===true?{updateOrganizationAiSetting:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"organization.ai_setting.update",path:"/api/ui-settings",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowDhcpUpdate===true?{updateDhcpLease:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"system.dhcp_lease_period.update",path:"/api/system-config/dhcp_lease_period",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeDhcpUpdate?authorizeDhcpUpdate(parameters,run):run();
    }}:{}),
    ...(allowSavedQueryRename===true?{renameSavedQuery:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"query.saved.rename",path:"/api/queries",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeSavedQueryRename?authorizeSavedQueryRename(parameters,read):read();
    }}:{}),
    ...(allowSavedQueryCreate===true?{createSavedQuery:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"query.saved.create",path:"/api/queries",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeSavedQueryCreate?authorizeSavedQueryCreate(parameters,read):read();
    }}:{}),
    ...(allowDashboardCreate===true?{createDashboard:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=(nativeEffect=null,nativeCreateId=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"dashboard.custom.create",path:"/api/custom_objects/dashboard",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativeCreateId,nativePlan});
      return authorizeDashboardCreate?authorizeDashboardCreate(parameters,read):read();
    }}:{}),
    ...(allowDashboardRename===true?{renameDashboard:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"dashboard.custom.rename",path:"/api/custom_objects/dashboard",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeDashboardRename?authorizeDashboardRename(parameters,read):read();
    }}:{}),
    ...(allowDashboardMove===true?{moveDashboardChart:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"dashboard.custom.move_chart",path:"/api/custom_objects/dashboard",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowCounterChartCreate===true?{createCounterChart:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativeCreateId=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"chart.counter.create",path:"/api/custom_objects/chart",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativeCreateId,nativePlan});
      return authorizeCounterChartCreate?authorizeCounterChartCreate(parameters,run):run();
    }}:{}),
    ...(allowTextChartCreate===true?{createTextChart:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativeCreateId=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"chart.text.create",path:"/api/custom_objects/chart",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativeCreateId,nativePlan});
      return authorizeTextChartCreate?authorizeTextChartCreate(parameters,run):run();
    }}:{}),
    ...(allowViewFilterClone===true?{cloneViewFilter:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"alert.view_filter.clone",path:"/api/view_configs",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeViewFilterClone?authorizeViewFilterClone(parameters,read):read();
    }}:{}),
    ...(allowViewFilterRename===true?{renameViewFilter:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"alert.view_filter.rename",path:"/api/view_configs",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeViewFilterRename?authorizeViewFilterRename(parameters,read):read();
    }}:{}),
    ...(allowAthCreate===true?{createAthDefinition:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false,plan=null)=>page.evaluate(browserRead,
        {origin,op:{id:"ath.definition.create",path:"/api/alert_watchers",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan,
         nativeAthQueryRevision:plan?.query_revision??null});
      return authorizeAthCreate?authorizeAthCreate(parameters,run):run();
    }}:{}),
    ...(allowAthManualRun===true?{runAthManual:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"ath.run.manual",path:"/api/alert_watchers/run_playbook",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowAthSchedule===true?{updateAthSchedule:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false,plan=null)=>page.evaluate(browserRead,
        {origin,op:{id:"ath.definition.schedule",path:"/api/alert_watchers",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan,
         nativeAthQueryRevision:plan?.query_revision??null});
      return authorizeAthSchedule?authorizeAthSchedule(parameters,run):run();
    }}:{}),
    ...(allowAthInspection===true?{planAthManual:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"ath.run.manual",path:"/api/alert_watchers/run_playbook",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativePlan:true,nativeManualInspection:true});
    }}:{}),
    // Creation preflight is private and read-only, independent of legacy write opt-ins.
    ...(allowCreationInspection===true?{planCreation:async(id,expected,binding,parameters,nativeCompiledQuery=null)=>{
      const path=id==="ath.definition.create"?"/api/alert_watchers":id==="query.saved.create"?"/api/queries":null;
      if(!path||new URL(page.url()).origin!==origin)throw Error("Invalid creation preflight");
      return page.evaluate(browserRead,{origin,op:{id,path,method:"POST"},field:"trusted_binding",expected,
        denial:false,approvedBuilds,binding,parameters,nativePlan:true,nativeCreationInspection:true,nativeCompiledQuery});
    }}:{}),
    // A distinct read-only capability; it does not enable updateAthSchedule.
    ...(allowAthInspection===true||allowAthSchedule===true?{
    planAthSchedule:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"ath.definition.schedule",path:"/api/alert_watchers",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativePlan:true,
        nativeAthEdit:allowAthInspection===true&&Object.hasOwn(parameters,"expected_definition")});
    },
    // Trusted recovery only. No effect permit, no write and no public tool.
    inspectAthScheduleOutcome:async(expected,binding,parameters,queryRevision)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"ath.definition.schedule",path:"/api/alert_watchers",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,
        nativeAthQueryRevision:queryRevision,nativeAthReconcile:true,
        nativeAthEdit:allowAthInspection===true&&Object.hasOwn(parameters,"expected_definition")});
    }}:{}),
    ...(allowSensorAssignment===true?{assignSensorProfile:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"sensor.profile.assign",path:"/api/devices/_assign_policy_to_engine",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeSensorAssignment?authorizeSensorAssignment(parameters,read):read();
    }}:{}),
    ...(allowSensorProfileCreate===true?{createSensorProfile:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"sensor.profile.create",path:"/api/sifter_policies",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeSensorProfileCreate?authorizeSensorProfileCreate(parameters,read):read();
    }}:{}),
    ...(allowSensorProfileClone===true?{cloneSensorProfile:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"sensor.profile.clone",path:"/api/sifter_policies",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeSensorProfileClone?authorizeSensorProfileClone(parameters,read):read();
    }}:{}),
    ...(allowWatchlistCreate===true?{createWatchlist:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"watchlist.create",path:"/api/lookups",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeWatchlistCreate?authorizeWatchlistCreate(parameters,read):read();
    }}:{}),
    ...(allowWatchlistRename===true?{renameWatchlist:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"watchlist.rename",path:"/api/lookups",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeWatchlistRename?authorizeWatchlistRename(parameters,read):read();
    }}:{}),
    ...(allowWatchlistValuesUpdate===true?{updateWatchlistValues:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"watchlist.values.update",path:"/api/lookups",method:"PUT"},field:"trusted_binding",
         expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      if(!authorizeWatchlistValuesUpdate)return run();
      if(!Object.hasOwn(parameters??{},"mode"))return {status:"INVALID_INPUT"};
      return authorizeWatchlistValuesUpdate(parameters,run);
    }}:{}),
    ...(allowReceiverEndpointUpdate===true?{updateReceiverEndpoint:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"receiver.endpoint.update",path:"/api/receivers",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowReceiverCreate===true?{createReceiver:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"receiver.create",path:"/api/receivers",method:"POST"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowLogSourceCreate===true?{createLogSource:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"log_source.create",path:"/api/logfwd_ingestion_ports",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeLogSourceCreate?authorizeLogSourceCreate(parameters,run):run();
    }}:{}),
    ...(allowTipFeedEnable===true?{enableTipFeed:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"tip.feed.enable",path:"/api/tips/enable_feed",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowAssetTagsUpdate===true?{updateAssetTags:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"asset.tags.update",path:"/api/assets",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeAssetTagsUpdate?authorizeAssetTagsUpdate(parameters,run):run();
    }}:{}),
    ...(allowLogSourceMetadataUpdate===true?{updateLogSourceMetadata:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"enrichment.log_source_metadata.upsert",path:"/api/enrich/log_source_tags",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowLogSourceAddressesAdd===true?{addLogSourceAddresses:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"log_source.addresses.add",path:"/api/logfwd_ingestion_ports",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowLogSourceParserUpdate===true?{updateLogSourceParser:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"log_source.parser.update",path:"/api/logfwd_ingestion_ports",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeLogSourceParserUpdate?authorizeLogSourceParserUpdate(parameters,run):run();
    }}:{}),
    ...(allowRecipientTimezoneUpdate===true?{updateRecipientTimezone:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"recipient.email.timezone.update",path:"/api/alert_recipients",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowEmailRecipientCreate===true?{createEmailRecipient:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"recipient.email.create",path:"/api/alert_recipients",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(reportDestinations.length?{changeReportScheduleDay:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"report.schedule.change_day",path:"/api/report-configs",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,reportDestinations});
    }}:{}),
    ...(reportDestinations.length?{rescheduleReport:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"report.schedule.reschedule",path:"/api/report-configs",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,reportDestinations});
    }}:{}),
    ...(reportDestinations.length?{createReportSchedule:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"report.schedule.create",path:"/api/report-configs",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,reportDestinations});
    }}:{}),
    ...(allowSensorLogFiltersUpdate===true?{updateSensorLogFilters:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"sensor.profile.log_filters.update",path:"/api/sifter_policies",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowSensorBufferUpdate===true?{updateSensorBuffers:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"sensor.profile.buffering.update",path:"/api/sifter_policies",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(packetReceivers.length?{updateSensorForwarding:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"sensor.profile.forwarding.update",path:"/api/sifter_policies",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,packetReceivers});
    }}:{}),
    ...(allowSensorTrafficFilter===true?{updateSensorTrafficFilter:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"sensor.profile.traffic_filter.update",path:"/api/sifter_policies",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowSensorNetworkTuning===true?{updateSensorNetworkTuning:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"sensor.profile.network_tuning.update",path:"/api/sifter_policies",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowSensorLogForwarderUpdate===true?{updateSensorLogForwarder:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"sensor.profile.log_forwarder.update",path:"/api/sifter_policies",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowSensorIdsNetworks===true?{updateSensorIdsNetworks:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"sensor.ids.networks.update",path:"/api/sifter_policies",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeSensorIdsNetworks?authorizeSensorIdsNetworks(parameters,run):run();
    }}:{}),
    ...(allowAlertSuppressionUpdate===true?{updateAlertSuppression:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const path=parameters?.scope==="profile"?"/api/dms/profile_settings":"/api/dms/v2/detections/global-settings";
      return page.evaluate(browserRead,{origin,op:{id:"detection.alert_suppression.update",path,method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowDetectionTenantAssignment===true?{assignDetectionProfile:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"detection.profile.assign_tenants",path:"/api/dms/profile",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowDetectionProfileCreate===true?{createDetectionProfile:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null)=>page.evaluate(browserRead,
        {origin,op:{id:"detection.profile.create",path:"/api/dms/profile",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect});
      return authorizeDetectionProfileCreate?authorizeDetectionProfileCreate(parameters,run):run();
    }}:{}),
    ...(allowDetectionProfileRename===true?{renameDetectionProfile:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"detection.profile.rename",path:"/api/dms/profile_settings",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeDetectionProfileRename?authorizeDetectionProfileRename(parameters,run):run();
    }}:{}),
    ...(allowDetectionPreferenceUpdate===true?{updateDetectionPreference:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"detection.preference.update",path:"/api/dms/profile_settings",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeDetectionPreferenceUpdate?authorizeDetectionPreferenceUpdate(parameters,run):run();
    }}:{}),
    ...(allowTrafficGroupCreate===true?{createTrafficGroup:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"traffic.group.create",path:"/api/traffic_filter_tags",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeTrafficGroupCreate?authorizeTrafficGroupCreate(parameters,run):run();
    }}:{}),
    ...(allowTrafficGroupUpdate===true?{updateTrafficGroup:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"traffic.group.update",path:"/api/traffic_filter_tags",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeTrafficGroupUpdate?authorizeTrafficGroupUpdate(parameters,run):run();
    }}:{}),
    ...(allowTrafficApplicationUpdate===true?{updateTrafficApplication:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"traffic.application.update",path:"/api/user_apps",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeTrafficApplicationUpdate?authorizeTrafficApplicationUpdate(parameters,run):run();
    }}:{}),
    ...(allowTrafficApplicationCreate===true?{createTrafficApplication:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"traffic.application.create",path:"/api/user_apps",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeTrafficApplicationCreate?authorizeTrafficApplicationCreate(parameters,run):run();
    }}:{}),
    ...(parserDraftApprovals.length?{saveParserDraft:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"parser.modular.draft.create",path:"/api/connector-dl/api/v1/parsers",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,parserDraftApprovals});
    }}:{}),
    ...(parserDraftApprovals.length?{finalizeParserDraft:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"parser.modular.draft.finalize",path:"/api/connector-dl/api/v1/parsers",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,parserDraftApprovals});
    }}:{}),
    ...(allowApprovedParserActivate===true&&parserDraftApprovals.length?{activateApprovedParser:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"parser.modular.activate",path:"/api/connector-dl/api/v1/parsers",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,parserDraftApprovals});
    }}:{}),
    ...(allowBuiltinParserActivate===true?{activateBuiltinParser:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"parser.builtin.activate",path:"/api/connector-dl/api/v1/parsers",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeBuiltinParserActivate?authorizeBuiltinParserActivate(parameters,run):run();
    }}:{}),
    ...(allowAutoTriageRename===true?{renameAutoTriage:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"auto_triage.rename",path:"/api/auto_triage_management",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeAutoTriageRename?authorizeAutoTriageRename(parameters,read):read();
    }}:{}),
    ...(allowSystemRuleDescriptionUpdate===true?{updateSystemRuleDescription:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"system_action.rule.description.update",path:"/api/rules",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowClusterHealthRuleCreate===true?{createClusterHealthRule:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"system_action.cluster_health.create",path:"/api/rules",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowLogFilterRename===true?{renameLogFilter:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"log_filter.rename",path:"/api/logfwd_filters",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeLogFilterRename?authorizeLogFilterRename(parameters,read):read();
    }}:{}),
    ...(allowLogFilterCreate===true?{createLogFilter:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"log_filter.create",path:"/api/logfwd_filters",method:"POST"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeLogFilterCreate?authorizeLogFilterCreate(parameters,run):run();
    }}:{}),
    ...(allowAdConnectorTest===true?{testAdConnector:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"connector.ad.test",path:"/api/connectors/connection_test",method:"GET"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowCaseCreate===true?{createCase:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,{origin,op:{id:"case.create",path:"/api/cases",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeCaseCreate?authorizeCaseCreate(parameters,read):read();
    }}:{}),
    ...(allowCaseCommentUpdate===true?{updateCaseComment:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"case.comment.update",path:"/api/cases",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeCaseCommentUpdate?authorizeCaseCommentUpdate(parameters,run):run();
    }}:{}),
    ...(allowCaseCommentCreate===true?{createCaseComment:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"case.comment.create",path:"/api/cases",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeCaseCommentCreate?authorizeCaseCommentCreate(parameters,read):read();
    }}:{}),
    ...(allowCaseStatusUpdate===true?{updateCaseStatus:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"case.status.update",path:"/api/cases",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeCaseStatus?authorizeCaseStatus(parameters,read):read();
    }}:{}),
    ...(allowCaseRename===true?{renameCase:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const read=nativeEffect=>page.evaluate(browserRead,{origin,op:{id:"case.rename",path:"/api/cases",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,...(nativeEffect?{nativeEffect}:{})});
      return authorizeCaseRename?authorizeCaseRename(parameters,read):read();
    }}:{}),
    ...(allowAdIntervalUpdate===true?{updateAdInterval:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"connector.ad.interval.update",path:"/api/connectors",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeAdIntervalUpdate?authorizeAdIntervalUpdate(parameters,run):run();
    }}:{}),
    ...(allowConnectorFiltersUpdate===true?{updateConnectorFilters:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"connector.filters.update",path:"/api/connectors",method:"PUT"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowConnectorActivate===true?{activateConnector:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const path="/api/connectors/activate";
      return page.evaluate(browserRead,{origin,op:{id:"connector.activate",path,method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowNotificationFlagUpdate===true?{updateNotificationFlag:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"system.notification.flag.update",path:"/api/system-config/system_notification",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowNotificationRecipientsUpdate===true?{updateNotificationRecipients:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"system.notification.recipients.update",path:"/api/system-config/system_notification",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters});
    }}:{}),
    ...(allowPrivateIpAdd===true?{addPrivateIpRanges:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"enrichment.private_ip.add",path:"/api/enrich/private_ip_ranges",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizePrivateIpAdd?authorizePrivateIpAdd(parameters,run):run();
    }}:{}),
    ...(allowDnsTrackingAdd===true?{addDnsTrackingDomains:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"enrichment.dns_tracking.add",path:"/api/enrich/dns_tracking",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeEffect,nativePlan});
      return authorizeDnsTrackingAdd?authorizeDnsTrackingAdd(parameters,run):run();
    }}:{}),
    ...(allowCustomGeoCreate===true?{createCustomGeoOverride:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"enrichment.custom_geo.create",path:"/api/enrich/custom_geo",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,countryCodes,nativeEffect,nativePlan});
      return authorizeCustomGeoCreate?authorizeCustomGeoCreate(parameters,run):run();
    }}:{}),
    ...(allowCustomGeoUpdate===true?{updateCustomGeoCoordinates:async(expected,binding,parameters)=>{
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      const run=(nativeEffect=null,nativePlan=false)=>page.evaluate(browserRead,
        {origin,op:{id:"enrichment.custom_geo.coordinates.update",path:"/api/enrich/custom_geo",method:"PUT"},
         field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,countryCodes,nativeEffect,nativePlan});
      return authorizeCustomGeoUpdate?authorizeCustomGeoUpdate(parameters,run):run();
    }}:{}),
    inspectInventory:async(id,expected,binding,parameters=null)=>{
      const path=id==="traffic.application.list"?"/api/user_apps":id==="traffic.group.list"?"/api/traffic_filter_tags":["watchlist.list","watchlist.detail"].includes(id)?"/api/lookups":id==="case.detail"?"/api/cases":id==="tenant.rbac.inventory"?"/api/users":["query.saved.test","ath.query.preview","ingestion.syslog.verify","ingestion.syslog.errors"].includes(id)?"/api/queries/_test":id==="license.overview"?"/api/license":id==="tip.feed.status"?"/api/tips/feeds":id==="asset.tags.read"?"/api/assets":id==="ath.run.history"?"/api/watch_status":id==="dashboard.counter.render"?"/api/dashboard/chart-data":["dashboard.custom.detail","dashboard.custom.list"].includes(id)?"/api/custom_objects/dashboard":id==="connector.list"?"/api/connectors":["receiver.list","receiver.detail"].includes(id)?"/api/receivers":id==="parser.list"?"/api/cust_log/parsers":id==="ingestion.port.list"?"/api/logfwd_ingestion_ports":["query.saved.list","query.saved.detail"].includes(id)?"/api/queries":["alert.watcher.list","alert.watcher.detail"].includes(id)?"/api/alert_watchers":id==="ids.custom.exists"?"/api/custom-rules/exists":id==="case.list"?"/api/cases?limit=50&include_details=false":id==="report.config.list"?"/api/report-configs":id==="detection.list"?"/api/dms/v2/detections?limit=50":id==="alert.view_filter.list"?"/api/view_configs":id==="sensor.record"?"/api/get_sensor_record":id==="sensor.profile.assigned"?"/api/devices":["sensor.profile.list","sensor.ids.networks.read"].includes(id)?"/api/sifter_policies":id==="system.cluster_health"?"/api/cluster_resources":id==="storage.external.list"?"/api/external_storages":id==="system.dhcp_lease_period"?"/api/system-config/dhcp_lease_period":id==="system.notification.settings"?"/api/system-config/system_notification":id==="sensor.profile.defaults"?"/api/sensor-profiles/_default_policy_value":id==="sensor.profile.template.default"?"/api/sensor-profiles/_templates/default":id==="license.phishing_usage"?"/api/license/usage/tenants?license_type=phishing_email_users":id==="user.preferences"?"/api/user-settings":id==="alert.list"?"/api/queries/_test":["event.recent","event.search","event.count_by_minute","alert.detail"].includes(id)?"/api/asset_events":id==="data.enrichment"?"/api/enrich":null;
      if(!path||typeof expected!=="string"||!expected||expected.length>256||/[\s/\x00-\x1f\x7f]/u.test(expected)||
        typeof binding!=="string"||! /^[a-f0-9]{64}$/.test(binding))throw Error("Fixed candidate and existing identity required");
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id,path,method:["alert.list","event.recent","event.search","event.count_by_minute","alert.detail","query.saved.test","ath.query.preview","dashboard.counter.render","ingestion.syslog.verify","ingestion.syslog.errors"].includes(id)?"POST":"GET"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,strictAthInventory,strictSocInventory});
    },
    ...(strictAthInventory?{inspectQueryRename:async(expected,binding,parameters,nativeQueryRename)=>{
      if(new URL(page.url()).origin!==origin||!["plan","reconcile"].includes(nativeQueryRename?.mode))throw Error("Invalid rename inspection");
      return page.evaluate(browserRead,{origin,op:{id:"query.saved.rename",path:"/api/queries",method:"PUT"},field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativeQueryRename});
    }}:{}),
    ...(strictAthInventory?{inspectPinnedPreview:async(id,expected,binding,parameters,nativeHistoricalQuery=null)=>{
      if(!["internal.query.saved.test","internal.ath.query.preview"].includes(id)||new URL(page.url()).origin!==origin)throw Error("Invalid pinned preview");
      return page.evaluate(browserRead,{origin,op:{id:id==="internal.ath.query.preview"?"ath.query.preview":"query.saved.test",path:"/api/queries/_test",method:"POST"},
        field:"trusted_binding",expected,denial:false,approvedBuilds,binding,parameters,nativePinnedPreview:true,strictAthInventory:true,nativeHistoricalQuery});
    }}:{}),
    ...(strictAthInventory?{inspectAthDefinition:async(id,expected,binding,parameters)=>{
      const watcher=["ath.definition.read","internal.ath.selected_lifecycle","internal.ath.selected_references"].includes(id);
      if(!watcher&&!["query.saved.definition","internal.query.selected_definition"].includes(id))throw Error("Unknown native definition read");
      if(new URL(page.url()).origin!==origin)throw Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:watcher?"alert.watcher.detail":"query.saved.detail",
        path:watcher?"/api/alert_watchers":"/api/queries",method:"GET"},field:"trusted_binding",
        expected,denial:false,approvedBuilds,binding,parameters,strictAthInventory:true,nativeDefinitionRead:true});
    }}:{}),
    inspectPreferences:async (timezone,language)=>{
      if(typeof timezone!=="string"||!timezone||timezone.length>128||
         typeof language!=="string"||!/^[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})*$/.test(language))
        throw new Error("Exact UI preference values required");
      if(new URL(page.url()).origin!==origin) throw new Error("Wrong browser origin");
      return page.evaluate(browserRead,{origin,op:{id:"candidate.user.preferences",
        path:"/api/user-settings",method:"GET"},field:timezone,expected:language,
        denial:false,approvedBuilds});
    }
  });
}

// Serializable evaluator; synthetic tests pass only synthetic build evidence.
export async function browserRead({origin,op,field,expected,denial,approvedBuilds,scopedAlertRead=null,requiresAllEffects=false,binding=null,parameters=null,reportDestinations=[],countryCodes={},packetReceivers=[],parserDraftApprovals=[],nativeEffect=null,nativeCreateId=null,nativePlan=false,nativeAthQueryRevision=null,nativeAthReconcile=false,strictAthInventory=false,strictSocInventory=false,nativeDefinitionRead=false,nativeCreationInspection=false,nativeCreation=null,nativeCompiledQuery=null,nativeAthEdit=false,nativeManualInspection=false,nativeManualEffect=null,nativePinnedPreview=false,nativeHistoricalQuery=null,nativeQueryRename=null,nativeCaseCommentPlan=null,nativeWatchlistPlan=null,nativeSensorAssignment=null,nativeLogSourcePlan=null,nativeSensorConfig=null,nativeConnectorConfig=null,nativeReceiverConfig=null,nativeDetectionConfig=null,nativeEnrichmentConfig=null,nativeDetectionCreate=null,nativeTrafficConfig=null,nativeIngestionScope=null,callWindow=null,unmarkedWrites=false,originalEvents=false}) {
      // Every tenant of the account, for a name to be looked up in. The DP answers in one piece, which is bounded by its bytes.
      const rosterRows=20000,rosterBytes=4194304,wholeRoster=op?.id==="tenant.list"&&parameters!==null&&typeof parameters==="object"&&
        Object.getPrototypeOf(parameters)===Object.prototype&&Reflect.ownKeys(parameters).length===1&&parameters.whole_roster===true;
      // Exact observed UUID + timestamp + base64(index) SER identity. No generic ID relaxation.
      // The product also names an Alert by the index behind the dated one. That name tells no tenant: the record has to.
      const backingSer=index=>typeof index==="string"&&/^stellar-index-v1-ser-[A-Za-z0-9_-]{1,160}-\d{4}\.\d{2}\.\d{2}-\d{1,9}$/.test(index);
      const validSerReference=(id,index)=>{
        if(backingSer(index))return typeof id==="string"&&/^[A-Za-z0-9_=-]{1,230}$/.test(id);
        if(typeof id!=="string"||typeof index!=="string"||!/^aella-ser-[a-z0-9_.-]{1,123}$/.test(index))return false;
        const prefix=/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[0-9]{13}-/.exec(id);
        if(prefix)return id===prefix[0]+btoa(index);
        return /^[A-Za-z0-9_-]{1,128}$/.test(id);
      };
      const validPrivateIpCidr=value=>{
        if(typeof value!=="string"||!/^\d{1,3}(?:\.\d{1,3}){3}\/(?:[0-9]|[12][0-9]|3[0-2])$/u.test(value))return false;
        return value.split("/")[0].split(".").every(octet=>String(Number(octet))===octet&&Number(octet)<=255);
      };
      const path=["query.saved.test","ath.query.preview","ingestion.syslog.verify","ingestion.syslog.errors"].includes(op?.id)?"/api/queries/_test":op?.id==="auth.status"?"/auth/is_authenticated":
        op?.id==="user.current"?"/auth/getcurrentuser":op?.id==="tenant.rbac.inventory"?"/api/users":["organization.ai_setting.update","system.timezone.update"].includes(op?.id)?"/api/ui-settings":op?.id==="tip.feed.enable"?"/api/tips/enable_feed":op?.id==="license.overview"?"/api/license":op?.id==="tip.feed.status"?"/api/tips/feeds":["asset.tags.read","asset.tags.update"].includes(op?.id)?"/api/assets":op?.id==="ath.run.history"?"/api/watch_status":op?.id==="ath.run.manual"?"/api/alert_watchers/run_playbook":op?.id==="dashboard.counter.render"?"/api/dashboard/chart-data":
        ["watchlist.create","watchlist.rename","watchlist.values.update","watchlist.list","watchlist.detail"].includes(op?.id)?"/api/lookups":["sensor.profile.create","sensor.profile.clone","sensor.profile.buffering.update","sensor.profile.network_tuning.update","sensor.profile.traffic_filter.update","sensor.profile.forwarding.update","sensor.profile.log_forwarder.update","sensor.profile.log_filters.update","sensor.ids.networks.update","sensor.ids.networks.read"].includes(op?.id)?"/api/sifter_policies":["chart.text.create","chart.counter.create"].includes(op?.id)?"/api/custom_objects/chart":op?.id==="candidate.user.preferences"?"/api/user-settings":["dashboard.custom.create","dashboard.custom.detail","dashboard.custom.list","dashboard.custom.list","dashboard.custom.rename","dashboard.custom.move_chart"].includes(op?.id)?"/api/custom_objects/dashboard":
        op?.id==="system.version"?"/api/software/version":op?.id==="system.info"?"/api/system_info":
        op?.id==="enrichment.log_source_metadata.upsert"?"/api/enrich/log_source_tags":op?.id==="connector.ad.test"?"/api/connectors/connection_test":["recipient.email.create","recipient.email.timezone.update"].includes(op?.id)?"/api/alert_recipients":op?.id==="tenant.list"?"/api/tenants?fields=cust_name,cust_id":
        op?.id==="detection.alert_suppression.update"?(parameters?.scope==="profile"?"/api/dms/profile_settings":"/api/dms/v2/detections/global-settings"):
        ["detection.profile.create","detection.profile.assign_tenants"].includes(op?.id)?"/api/dms/profile":["detection.preference.update","detection.profile.rename"].includes(op?.id)?"/api/dms/profile_settings":op?.id==="auto_triage.rename"?"/api/auto_triage_management":["system_action.cluster_health.create","system_action.rule.description.update"].includes(op?.id)?"/api/rules":["traffic.group.create","traffic.group.update","traffic.group.list"].includes(op?.id)?"/api/traffic_filter_tags":["traffic.application.create","traffic.application.update","traffic.application.list"].includes(op?.id)?"/api/user_apps":["log_filter.create","log_filter.rename"].includes(op?.id)?"/api/logfwd_filters":["connector.list","connector.filters.update","connector.ad.interval.update"].includes(op?.id)?"/api/connectors":op?.id==="connector.activate"?"/api/connectors/activate":["receiver.list","receiver.detail","receiver.create","receiver.endpoint.update"].includes(op?.id)?"/api/receivers":["parser.builtin.activate","parser.modular.draft.create","parser.modular.draft.finalize","parser.modular.activate"].includes(op?.id)?"/api/connector-dl/api/v1/parsers":op?.id==="parser.list"?"/api/cust_log/parsers":["ingestion.port.list","log_source.create","log_source.parser.update","log_source.addresses.add"].includes(op?.id)?"/api/logfwd_ingestion_ports":["query.saved.list","query.saved.detail","query.saved.rename","query.saved.create"].includes(op?.id)?"/api/queries":["alert.watcher.list","alert.watcher.detail","ath.definition.create","ath.definition.schedule"].includes(op?.id)?"/api/alert_watchers":op?.id==="ids.custom.exists"?"/api/custom-rules/exists":
        op?.id==="case.detail"?"/api/cases":op?.id==="case.list"?"/api/cases?limit=50&include_details=false":["case.rename","case.status.update","case.comment.create","case.comment.update","case.create"].includes(op?.id)?"/api/cases":["report.config.list","report.schedule.create","report.schedule.reschedule","report.schedule.change_day"].includes(op?.id)?"/api/report-configs":op?.id==="detection.list"?"/api/dms/v2/detections?limit=50":["alert.view_filter.list","alert.view_filter.clone","alert.view_filter.rename"].includes(op?.id)?"/api/view_configs":op?.id==="sensor.record"?"/api/get_sensor_record":op?.id==="sensor.profile.assigned"?"/api/devices":op?.id==="sensor.profile.list"?"/api/sifter_policies":op?.id==="sensor.profile.assign"?"/api/devices/_assign_policy_to_engine":op?.id==="system.cluster_health"?"/api/cluster_resources":op?.id==="storage.external.list"?"/api/external_storages":op?.id==="system.dhcp_lease_period"?"/api/system-config/dhcp_lease_period":op?.id==="system.dhcp_lease_period.update"?"/api/system-config/dhcp_lease_period":["system.notification.settings","system.notification.flag.update","system.notification.recipients.update"].includes(op?.id)?"/api/system-config/system_notification":op?.id==="sensor.profile.defaults"?"/api/sensor-profiles/_default_policy_value":op?.id==="sensor.profile.template.default"?"/api/sensor-profiles/_templates/default":op?.id==="license.phishing_usage"?"/api/license/usage/tenants?license_type=phishing_email_users":op?.id==="user.preferences"?"/api/user-settings":op?.id==="alert.list"?"/api/queries/_test":["event.recent","event.search","event.count_by_minute","alert.detail"].includes(op?.id)?"/api/asset_events":op?.id==="data.enrichment"?"/api/enrich":op?.id==="enrichment.private_ip.add"?"/api/enrich/private_ip_ranges":op?.id==="enrichment.dns_tracking.add"?"/api/enrich/dns_tracking":["enrichment.custom_geo.create","enrichment.custom_geo.coordinates.update"].includes(op?.id)?"/api/enrich/custom_geo":null;
      if(!path||op.path!==path||op.method!==(["parser.modular.activate","parser.modular.draft.finalize","case.rename","case.status.update","case.comment.update","recipient.email.timezone.update","system_action.rule.description.update","organization.ai_setting.update","system.timezone.update","report.schedule.reschedule","report.schedule.change_day","tip.feed.enable","asset.tags.update","traffic.group.update","parser.builtin.activate","detection.alert_suppression.update","detection.profile.assign_tenants","detection.profile.rename","detection.preference.update","auto_triage.rename","sensor.ids.networks.update","sensor.profile.buffering.update","sensor.profile.network_tuning.update","sensor.profile.traffic_filter.update","sensor.profile.forwarding.update","sensor.profile.log_forwarder.update","sensor.profile.log_filters.update","system.dhcp_lease_period.update","query.saved.rename","dashboard.custom.move_chart","dashboard.custom.rename","alert.view_filter.rename","ath.definition.schedule","sensor.profile.assign","watchlist.rename","watchlist.values.update","log_source.parser.update","log_source.addresses.add","enrichment.log_source_metadata.upsert","system.notification.flag.update","system.notification.recipients.update","enrichment.private_ip.add","enrichment.dns_tracking.add","enrichment.custom_geo.create","enrichment.custom_geo.coordinates.update","connector.activate","connector.filters.update","connector.ad.interval.update","receiver.endpoint.update","log_filter.rename","traffic.application.update"].includes(op.id)?"PUT":["parser.modular.draft.create","ath.run.manual","recipient.email.create","detection.profile.create","alert.list","event.recent","event.search","event.count_by_minute","alert.detail","query.saved.test","ath.query.preview","ingestion.syslog.verify","ingestion.syslog.errors","report.schedule.create","log_filter.create","traffic.application.create","traffic.group.create","system_action.cluster_health.create","receiver.create","log_source.create","query.saved.create","case.comment.create","case.create","dashboard.custom.create","chart.text.create","chart.counter.create","dashboard.counter.render","alert.view_filter.clone","ath.definition.create","sensor.profile.create","sensor.profile.clone","watchlist.create"].includes(op.id)?"POST":"GET")||Reflect.ownKeys(op).some(k=>!["id","path","method","requiresAuth"].includes(k))) throw new Error("Unsupported PoC operation");
      // The registered carrier may inspect a Case comment without enabling
      // the legacy create path. This mode always returns before any POST.
      if(nativeCaseCommentPlan!==null){
        const m=nativeCaseCommentPlan,mode=m?.mode??"plan";
        const keys=["tenant_id","analysis_sha256","relation_revision",...(Object.hasOwn(m??{},"mode")?["mode"]:[]),
          ...(mode!=="plan"?["build_revision","organization_id","case_revision","comments_revision"]:[]),
          ...(mode==="reconcile"?["assigned_id"]:[])];
        const hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(op.id!=="case.comment.create"||!m||Object.getPrototypeOf(m)!==Object.prototype||
           !["plan","effect","reconcile"].includes(mode)||Reflect.ownKeys(m).length!==keys.length||
           !keys.every(k=>Object.hasOwn(m,k))||typeof m.tenant_id!=="string"||
           !/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||["all","all-tenants","all_tenants","root"].includes(m.tenant_id.toLowerCase())||
           !hex(m.analysis_sha256)||!hex(m.relation_revision)||(mode==="effect"?typeof nativeEffect!=="string"||!nativeEffect:nativeEffect!==null)||
           (mode!=="plan"&&(![m.build_revision,m.case_revision,m.comments_revision].every(hex)||
             typeof m.organization_id!=="string"||!m.organization_id||m.organization_id.length>256))||
           (mode==="reconcile"&&m.assigned_id!==null&&(typeof m.assigned_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.assigned_id)))||
           nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||
           nativeAthReconcile||nativeCreationInspection||nativeCreation!==null||nativeManualInspection||
           nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||nativeQueryRename!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeTrafficConfig!==null){
        const m=nativeTrafficConfig,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(!m||Object.getPrototypeOf(m)!==Object.prototype||!["inspect","plan","effect"].includes(m.mode)||
          !["traffic.application.update","traffic.group.update"].includes(op.id)||
          Reflect.ownKeys(m).length!==(m.mode==="effect"?6:1)||
          (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||![m.definition_revision,m.desired_revision,m.build_revision].every(hex)||
            typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
            !m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
          nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
          nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
          nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||
          nativeLogSourcePlan!==null||nativeSensorConfig!==null||nativeConnectorConfig!==null||nativeReceiverConfig!==null||
          nativeDetectionConfig!==null||nativeEnrichmentConfig!==null||nativeDetectionCreate!==null)return {status:"INVALID_INPUT"};
      }
      if(nativeDetectionCreate!==null){
        const m=nativeDetectionCreate,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(op.id!=="detection.profile.create"||!m||Object.getPrototypeOf(m)!==Object.prototype||
          !["plan","effect","reconcile"].includes(m.mode)||Reflect.ownKeys(m).length!==(m.mode==="plan"?1:m.mode==="effect"?3:4)||
          (m.mode==="effect"?typeof nativeEffect!=="string"||!nativeEffect:nativeEffect!==null)||
          (m.mode!=="plan"&&(!hex(m.build_revision)||typeof m.organization_id!=="string"||!m.organization_id||m.organization_id.length>256))||
          (m.mode==="reconcile"&&(typeof m.assigned_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.assigned_id)))||
          nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
          nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
          nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||
          nativeLogSourcePlan!==null||nativeSensorConfig!==null||nativeConnectorConfig!==null||nativeReceiverConfig!==null||
          nativeDetectionConfig!==null||nativeEnrichmentConfig!==null)return {status:"INVALID_INPUT"};
      }
      if(nativeEnrichmentConfig!==null){
        const m=nativeEnrichmentConfig,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(!m||Object.getPrototypeOf(m)!==Object.prototype||!["inspect","plan","effect"].includes(m.mode)||
          !["enrichment.private_ip.add","enrichment.dns_tracking.add","enrichment.custom_geo.create","enrichment.custom_geo.coordinates.update"].includes(op.id)||
          Reflect.ownKeys(m).length!==(m.mode==="effect"?6:1)||
          (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||![m.definition_revision,m.desired_revision,m.build_revision].every(hex)||
            typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
            !m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
          nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
          nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
          nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||
          nativeLogSourcePlan!==null||nativeSensorConfig!==null||nativeConnectorConfig!==null||nativeReceiverConfig!==null||nativeDetectionConfig!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeDetectionConfig!==null){
        const m=nativeDetectionConfig,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(!m||Object.getPrototypeOf(m)!==Object.prototype||!["inspect","plan","effect"].includes(m.mode)||
          !["detection.profile.rename","detection.preference.update","detection.profile.assign_tenants"].includes(op.id)||
          Reflect.ownKeys(m).length!==(m.mode==="effect"?5:1)||
          (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||![m.definition_revision,m.desired_revision,m.build_revision].every(hex)||
            typeof m.organization_id!=="string"||!m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
          nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
          nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
          nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||nativeLogSourcePlan!==null||nativeSensorConfig!==null||nativeConnectorConfig!==null||nativeReceiverConfig!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeReceiverConfig!==null){
        const m=nativeReceiverConfig,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(op.id!=="receiver.endpoint.update"||!m||Object.getPrototypeOf(m)!==Object.prototype||!["inspect","plan","effect"].includes(m.mode)||
           Reflect.ownKeys(m).length!==(m.mode==="effect"?6:1)||
           (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||![m.definition_revision,m.desired_revision,m.build_revision].every(hex)||
             typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
             !m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
           nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
           nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
           nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||nativeLogSourcePlan!==null||nativeSensorConfig!==null||nativeConnectorConfig!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeConnectorConfig!==null){
        const m=nativeConnectorConfig,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(!m||Object.getPrototypeOf(m)!==Object.prototype||!["inspect","plan","effect"].includes(m.mode)||
          (m.mode==="inspect"?op.id!=="connector.ad.interval.update":!["connector.ad.interval.update","connector.filters.update"].includes(op.id))||
          Reflect.ownKeys(m).length!==(m.mode==="effect"?6:1)||
          (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||![m.definition_revision,m.desired_revision,m.build_revision].every(hex)||
            typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
            !m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
          nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
          nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
          nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||nativeLogSourcePlan!==null||nativeSensorConfig!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeSensorConfig!==null){
        const m=nativeSensorConfig,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(!m||Object.getPrototypeOf(m)!==Object.prototype||!["inspect","plan","effect"].includes(m.mode)||
           (m.mode==="inspect"?op.id!=="sensor.ids.networks.read":!["sensor.ids.networks.update","sensor.profile.buffering.update","sensor.profile.log_forwarder.update","sensor.profile.log_filters.update","sensor.profile.traffic_filter.update","sensor.profile.network_tuning.update","sensor.profile.forwarding.update"].includes(op.id))||
           Reflect.ownKeys(m).length!==(m.mode==="effect"?6:1)||
           (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||![m.definition_revision,m.desired_revision,m.build_revision].every(hex)||
             typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||!m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
           nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
           nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
           nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null||nativeLogSourcePlan!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeLogSourcePlan!==null){
        const m=nativeLogSourcePlan,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(op.id!=="log_source.parser.update"||!m||Object.getPrototypeOf(m)!==Object.prototype||
           !["inspect","plan","effect"].includes(m.mode)||Reflect.ownKeys(m).length!==(m.mode==="effect"?5:1)||
           (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||!hex(m.desired_revision)||!hex(m.build_revision)||
             typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
             !m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
           nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
           nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
           nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null||nativeSensorAssignment!==null)
          return {status:"INVALID_INPUT"};
      }
      if(nativeSensorAssignment!==null){
        const m=nativeSensorAssignment,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(op.id!=="sensor.profile.assign"||!m||Object.getPrototypeOf(m)!==Object.prototype||
           !["plan","effect","reconcile"].includes(m.mode)||Reflect.ownKeys(m).length!==(m.mode==="plan"?1:7)||
           (m.mode==="effect"?typeof nativeEffect!=="string"||!nativeEffect:nativeEffect!==null)||
           (m.mode!=="plan"&&(![m.build_revision,m.definition_revision,m.desired_revision,m.profile_revision].every(hex)||
             typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
             !m.organization_id||m.organization_id.length>256))||
           nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
           nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
           nativeQueryRename!==null||nativeCaseCommentPlan!==null||nativeWatchlistPlan!==null)return {status:"INVALID_INPUT"};
      }
      if(nativeWatchlistPlan!==null){
        const m=nativeWatchlistPlan,hex=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
        if(op.id!=="watchlist.rename"||!m||Object.getPrototypeOf(m)!==Object.prototype||
           !["inspect","plan","effect"].includes(m.mode)||Reflect.ownKeys(m).length!==(m.mode==="effect"?5:1)||
           (m.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||!hex(m.desired_revision)||!hex(m.build_revision)||
             typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||
             !m.organization_id||m.organization_id.length>256):nativeEffect!==null)||
           nativePlan||nativeCreateId!==null||nativeAthQueryRevision!==null||nativeAthReconcile||nativeCreationInspection||
           nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
           nativeQueryRename!==null||nativeCaseCommentPlan!==null)return {status:"INVALID_INPUT"};
      }
      if(nativeQueryRename!==null){
        const m=nativeQueryRename;
        if(op.id!=="query.saved.rename"||!m||Object.getPrototypeOf(m)!==Object.prototype||!["plan","effect","reconcile"].includes(m.mode)||
           Reflect.ownKeys(m).length!==(m.mode==="plan"?1:5)||
           (m.mode==="effect"?typeof nativeEffect!=="string"||!nativeEffect:nativeEffect!==null)||
           nativePlan||nativeAthReconcile||nativeCreationInspection||nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null||nativePinnedPreview||nativeHistoricalQuery!==null||
           (m.mode!=="plan"&&(!["build_revision","desired_revision"].every(k=>typeof m[k]==="string"&&/^[a-f0-9]{64}$/.test(m[k]))||
             typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||!m.organization_id.length||m.organization_id.length>256)))return {status:"INVALID_INPUT"};
      }
      if(nativeHistoricalQuery!==null&&(!nativePinnedPreview||!nativeHistoricalQuery||Object.getPrototypeOf(nativeHistoricalQuery)!==Object.prototype||
        Reflect.ownKeys(nativeHistoricalQuery).length!==2||typeof nativeHistoricalQuery.revision!=="string"||!/^[a-f0-9]{64}$/.test(nativeHistoricalQuery.revision)||
        nativeHistoricalQuery.revision!==parameters?.profile_revision||!nativeHistoricalQuery.conditions||JSON.stringify(nativeHistoricalQuery.conditions).length>16384))return {status:"INVALID_INPUT"};
      if(typeof nativePinnedPreview!=="boolean"||nativePinnedPreview&&(!["query.saved.test","ath.query.preview"].includes(op.id)||nativeEffect!==null||nativePlan||nativeCreateId!==null||nativeAthReconcile||nativeCreationInspection||nativeCreation!==null||nativeManualInspection||nativeManualEffect!==null))return {status:"INVALID_INPUT"};
      if(typeof nativeManualInspection!=="boolean"||nativeManualInspection&&(op.id!=="ath.run.manual"||nativePlan!==true||nativeEffect!==null||nativeCreateId!==null||nativeCreation!==null||nativeAthReconcile||nativeCreationInspection))return {status:"INVALID_INPUT"};
      if(nativeManualEffect!==null){
        const m=nativeManualEffect;
        if(op.id!=="ath.run.manual"||nativeManualInspection||nativePlan||typeof nativeEffect!=="string"||!nativeEffect||nativeCreateId!==null||nativeCreation!==null||nativeAthReconcile||nativeCreationInspection||!m||Object.getPrototypeOf(m)!==Object.prototype||
           Reflect.ownKeys(m).length!==6||!["definition_revision","query_revision","build_revision","tenant_id","organization_id","previous_start"].every(k=>Object.hasOwn(m,k))||
           ![m.definition_revision,m.query_revision,m.build_revision].every(v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v))||
           typeof m.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(m.tenant_id)||typeof m.organization_id!=="string"||!m.organization_id||m.organization_id.length>256||
           !(m.previous_start===null||Number.isSafeInteger(m.previous_start)&&m.previous_start>0))return {status:"INVALID_INPUT"};
      }
      if(op.id==="ath.run.manual"&&(nativePlan&&!nativeManualInspection||nativeEffect!==null&&nativeManualEffect===null))return {status:"INVALID_INPUT"};
      // Recovery mode belongs only to the reviewed inactive ATH schedule contract.
      // Do not allow a caller to turn another evaluator branch into a recovery read.
      if(typeof nativeAthEdit!=="boolean"||nativeAthEdit&&(op.id!=="ath.definition.schedule"||
         !(nativePlan||nativeAthReconcile||nativeEffect))||typeof nativeAthReconcile!=="boolean"||
         nativeAthQueryRevision!==null&&(!["ath.definition.create","ath.definition.schedule"].includes(op.id)||
           typeof nativeAthQueryRevision!=="string"||!/^[a-f0-9]{64}$/.test(nativeAthQueryRevision))||
         nativeAthReconcile&&(op.id!=="ath.definition.schedule"||nativeAthQueryRevision===null||nativePlan||nativeEffect))
        return {status:"INVALID_INPUT"};
      if(typeof nativeCreationInspection!=="boolean"||
         nativeCreationInspection&&(!["ath.definition.create","query.saved.create"].includes(op.id)||
           nativePlan!==true||nativeEffect!==null||nativeCreateId!==null||nativeAthReconcile||nativeAthQueryRevision!==null))
        return {status:"INVALID_INPUT"};
      if(nativeCreation!==null){
        const c=nativeCreation,ath=op.id==="ath.definition.create";
        if(!c||Object.getPrototypeOf(c)!==Object.prototype||![ "ath.definition.create","query.saved.create" ].includes(op.id)||
           nativeCreationInspection||nativePlan||nativeCreateId!==null||nativeAthReconcile||
           (ath!==(nativeAthQueryRevision!==null))||
           !["effect","reconcile"].includes(c.mode)||Reflect.ownKeys(c).length!==(c.mode==="effect"?4:5)||
           !["mode","build_revision","tenant_id","organization_id"].every(k=>Object.hasOwn(c,k))||
           typeof c.build_revision!=="string"||!/^[a-f0-9]{64}$/.test(c.build_revision)||
           typeof c.tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(c.tenant_id)||
           typeof c.organization_id!=="string"||!c.organization_id||c.organization_id.length>256||
           (c.mode==="effect"?(typeof nativeEffect!=="string"||!nativeEffect||Object.hasOwn(c,"assigned_id")):
             (nativeEffect!==null||typeof c.assigned_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(c.assigned_id))))
          return {status:"INVALID_INPUT"};
      }
      // Compiled conditions are supplied only by the private, build-bound
      // Worker compiler; the public legacy operation still takes one event_type.
      if(nativeCompiledQuery!==null&&(
         op.id!=="query.saved.create"||!(nativeCreationInspection||nativeCreation)||
         Object.getPrototypeOf(nativeCompiledQuery)!==Object.prototype||
         Reflect.ownKeys(nativeCompiledQuery).length!==2||
         !/^[a-f0-9]{64}$/.test(nativeCompiledQuery.revision)||
         nativeCompiledQuery.revision!==parameters?.profile_revision||
         !nativeCompiledQuery.conditions||JSON.stringify(nativeCompiledQuery.conditions).length>16384))
        return {status:"INVALID_INPUT"};
      // Structured search inputs are checked again inside the native evaluator.
      // A plain scalar contract only; never accept caller-supplied query DSL.
      let caseWindow=null,caseOffset=0;
      let search=null,detailId=null,leaseUpdate=null,organizationSetting=null,queryRename=null,queryCreate=null,dashboardCreate=null,dashboardMove=null,dashboardRename=null,chartCreate=null,counterRender=null,viewClone=null,athCreate=null,sensorAssignment=null,sensorProfileCreate=null,watchlist=null,watchlistUpdate=null,receiverCreate=null,receiverEndpoint=null,assetTags=null,tipFeed=null,logSource=null,logSourceParser=null,logSourceMetadata=null,notificationUpdate=null,enrichmentAdd=null,customGeo=null,expectedGeo=null,connectorAction=null,connectorFilters=null,adInterval=null,caseRename=null,caseStatus=null,caseComment=null,caseCreate=null,alertRef=null,alertList=null,rbacTenant=null,reportSchedule=null,reportReschedule=null,reportDay=null,sensorIdsNetworks=null,sensorLogForwarder=null,sensorNetworkTuning=null,sensorTrafficFilter=null,sensorForwarding=null,sensorBuffers=null,sensorLogFilters=null,logFilter=null,logFilterRename=null,clusterHealthRule=null,systemRuleDescription=null,triageRename=null,detectionProfile=null,alertSuppression=null,savedQueryTest=null,athRunHistory=null,athManual=null,syslogVerification=null,builtinParserActivation=null,parserDraft=null,approvedParserActivation=null,trafficApplication=null,trafficApplicationUpdate=null,trafficGroup=null,trafficInventory=null,emailRecipient=null,recipientTimezone=null;
      const validRecipientZone=value=>{
        if(value===null)return true;
        if(typeof value!=="string"||!/^[A-Za-z][A-Za-z0-9_+\/-]*$/.test(value))return false;
        try{new Intl.DateTimeFormat("en",{timeZone:value});return true;}catch{return false;}
      };
      const idsRange=value=>{
        if(typeof value!=="string")return false;
        // The deployed editor accepts an IPv4 address with an optional prefix.
        const match=/^([0-9.]+)(?:\/(0|[1-9][0-9]?))?$/.exec(value);
        if(!match||match[0]!==value||Number(match[2]??32)>32)return false;
        const octets=match[1].split(".");
        return octets.length===4&&octets.every(octet=>/^(0|[1-9][0-9]{0,2})$/.test(octet)&&Number(octet)<=255);
      };
      const normalizeSourceIp=value=>{
        if(typeof value!=="string"||!/^[0-9a-f.:]+$/i.test(value))return null;
        if(value.includes(":")){
          try{return new URL("http://["+value+"]/").hostname;}catch{return null;}
        }
        return idsRange(value)?value:null;
      };
      if(["ingestion.syslog.verify","ingestion.syslog.errors"].includes(op.id)){
        const p=parameters,errors=op.id==="ingestion.syslog.errors";
        const keys=["source","parser","start","end",...(errors?[]:["event_type"])];
        const scalar=value=>typeof value==="string"&&!!value.trim()&&new TextEncoder().encode(value).length<=256&&
          !/[\x00-\x1f\x7f-\x9f]/u.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||![p.source,p.parser,...(errors?[]:[p.event_type])].every(scalar)||
           !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||
           p.end-p.start>3600000||p.end>Date.now())return {status:"INVALID_INPUT"};
        syslogVerification={...p,errors};
      }else if(["query.saved.test","ath.query.preview"].includes(op.id)){
        const p=parameters,keys=["id","start","end",...(nativePinnedPreview?["query_revision",...(op.id==="ath.query.preview"?["definition_revision"]:[]),...(nativeHistoricalQuery!==null?["profile_revision"]:[])]:[])];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||
           p.end-p.start>3600000||p.end>Date.now())return {status:"INVALID_INPUT"};
        if(nativePinnedPreview&&keys.filter(k=>k.endsWith("_revision")).some(k=>typeof p[k]!=="string"||!/^[a-f0-9]{64}$/.test(p[k])))return {status:"INVALID_INPUT"};
        savedQueryTest={...p};
      }else if(op.id==="ath.run.manual"){
        const p=parameters,keys=["id","expected_name",...((nativeManualInspection||nativeManualEffect)?["definition_revision"]:[])];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           typeof p.expected_name!=="string"||!p.expected_name.trim()||/[\x00-\x1f\x7f-\x9f]/u.test(p.expected_name))
          return {status:"INVALID_INPUT"};
        if((nativeManualInspection||nativeManualEffect)&&(typeof p.definition_revision!=="string"||!/^[a-f0-9]{64}$/.test(p.definition_revision)||new TextEncoder().encode(p.expected_name).length>256||p.expected_name!==p.expected_name.trim()))return {status:"INVALID_INPUT"};
        athManual={...p};
      }else if(op.id==="ath.run.history"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
           !["id","kind"].every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !["scheduled","manual"].includes(p.kind))return {status:"INVALID_INPUT"};
        athRunHistory={...p};
      }else if(["event.search","event.count_by_minute"].includes(op.id)){
        const p=parameters,list=op.id==="event.search";
        const selectedEvent=list&&strictSocInventory&&Object.hasOwn(p??{},"selected_tenant_id");
        const required=list?["start","end","limit","offset",...(selectedEvent?["selected_tenant_id"]:[])]:["start","end"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(k=>![...required,"min_score"].includes(k))||
           (selectedEvent&&(typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
             ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())))||
           !required.every(k=>Object.hasOwn(p,k))||
           !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||
           p.end-p.start>3600000||p.end>Date.now()||
           (list&&(!Number.isSafeInteger(p.limit)||p.limit<1||p.limit>50||
           !Number.isSafeInteger(p.offset)||p.offset<0||p.offset+p.limit>500))||
           (Object.hasOwn(p,"min_score")&&(!Number.isFinite(p.min_score)||p.min_score<0||p.min_score>100)))return {status:"INVALID_INPUT"};
        search={...p};
      }else if(["receiver.detail","query.saved.detail","alert.watcher.detail","dashboard.custom.detail","sensor.profile.assigned","case.detail","watchlist.detail"].includes(op.id)){
        const hasAlert=op.id==="case.detail"&&Object.hasOwn(parameters??{},"alert");
        const includeAlerts=op.id==="case.detail"&&strictSocInventory&&Object.hasOwn(parameters??{},"include_alerts");
        const selectedLifecycle=op.id==="alert.watcher.detail"&&strictAthInventory&&nativeDefinitionRead&&Object.hasOwn(parameters??{},"selected_tenant_id")&&Object.hasOwn(parameters,"desired_active");
        const selectedDetail=Object.hasOwn(parameters??{},"selected_tenant_id")&&
          (["query.saved.detail","alert.watcher.detail"].includes(op.id)&&strictAthInventory||op.id==="case.detail"&&strictSocInventory);
        const pinned=selectedLifecycle&&Object.hasOwn(parameters,"expected_revision");
        const alertPage=includeAlerts&&(Object.hasOwn(parameters,"offset")||Object.hasOwn(parameters,"expected_revision"));
        const sourcePage=includeAlerts&&Object.hasOwn(parameters,"include_source");
        if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
           Reflect.ownKeys(parameters).length!==(selectedLifecycle?(pinned?4:3):1+Number(hasAlert)+Number(selectedDetail)+Number(includeAlerts)+2*Number(alertPage)+Number(sourcePage))||!Object.hasOwn(parameters,"id")||
           (includeAlerts&&(!selectedDetail||hasAlert||parameters.include_alerts!==true))||
           (sourcePage&&(!alertPage||parameters.include_source!==true))||
           (alertPage&&(!Number.isSafeInteger(parameters.offset)||parameters.offset<(sourcePage?0:1)||parameters.offset>999||
             typeof parameters.expected_revision!=="string"||!/^[a-f0-9]{64}$/.test(parameters.expected_revision)))||
           (selectedLifecycle&&(typeof parameters.desired_active!=="boolean"||
             pinned&&(typeof parameters.expected_revision!=="string"||!/^[a-f0-9]{64}$/.test(parameters.expected_revision))))||
           (selectedDetail&&(typeof parameters.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(parameters.selected_tenant_id)||
             ["all","all-tenants","all_tenants","root","root_tenant"].includes(parameters.selected_tenant_id.toLowerCase()))))return {status:"INVALID_INPUT"};
        detailId=parameters.id;
        if(typeof detailId!=="string"||!(selectedDetail&&op.id==="alert.watcher.detail"?/^[a-f0-9]{24}$/:/^[A-Za-z0-9_-]{1,128}$/).test(detailId))return {status:"INVALID_INPUT"};
        if(hasAlert){
          const alert=parameters.alert;
          if(!alert||Object.getPrototypeOf(alert)!==Object.prototype||Reflect.ownKeys(alert).length!==2||
             !Object.hasOwn(alert,"id")||!Object.hasOwn(alert,"index")||!validSerReference(alert.id,alert.index))return {status:"INVALID_INPUT"};
          alertRef={id:alert.id,index:alert.index};
        }
      }else if(op.id==="enrichment.custom_geo.create"&&nativeEnrichmentConfig?.mode==="inspect"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||!normalizeSourceIp(p.ip))
          return {status:"INVALID_INPUT"};
        customGeo={ip:p.ip};
      }else if(["enrichment.custom_geo.create","enrichment.custom_geo.coordinates.update"].includes(op.id)){
        const p=parameters;
        const updating=op.id==="enrichment.custom_geo.coordinates.update";
        const coordinates=["ip","latitude","longitude"];
        const labelFields=["countryName","countryCode","city","region"];
        const fields=updating?[...coordinates,"expected_latitude","expected_longitude","labels","expected_labels"]:
          [...coordinates,...labelFields];
        const validLabel=value=>typeof value==="string"&&!/[\x00-\x1f\x7f]/u.test(value);
        const validLabels=labels=>labels&&Object.getPrototypeOf(labels)===Object.prototype&&
          Reflect.ownKeys(labels).length>0&&Reflect.ownKeys(labels).every(key=>["city","region","countryName"].includes(key)&&validLabel(labels[key]));
        const codeFor=name=>name===""?"":Object.hasOwn(countryCodes,name)?countryCodes[name]:undefined;
        const ip=value=>{
          if(typeof value!=="string")return false;
          if(/^[0-9a-f:.]+$/i.test(value)&&value.includes(":")){
            try{return new URL("http://["+value+"]/").hostname.length>0;}catch{return false;}
          }
          const parts=value.split(".");
          return parts.length===4&&parts.every(part=>/^\d{1,3}$/.test(part)&&String(Number(part))===part&&Number(part)<=255);
        };
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(key=>!fields.includes(key))||
           !fields.slice(0,3).every(key=>Object.hasOwn(p,key))||!ip(p.ip)||
           !Number.isFinite(p.latitude)||Math.abs(p.latitude)>90||!Number.isFinite(p.longitude)||Math.abs(p.longitude)>180||
           (updating?(!Number.isFinite(p.expected_latitude)||Math.abs(p.expected_latitude)>90||!Number.isFinite(p.expected_longitude)||Math.abs(p.expected_longitude)>180):
             labelFields.some(key=>Object.hasOwn(p,key)&&!validLabel(p[key]))))return {status:"INVALID_INPUT"};
        const {expected_latitude,expected_longitude,labels,expected_labels,...desired}=p;
        if(updating){
          if(Object.hasOwn(p,"labels")||Object.hasOwn(p,"expected_labels")){
            if(!validLabels(labels)||!validLabels(expected_labels)||Object.keys(labels).length!==Object.keys(expected_labels).length||
               !Object.keys(labels).every(key=>Object.hasOwn(expected_labels,key)))return {status:"INVALID_INPUT"};
          }
          const countryCode=labels&&Object.hasOwn(labels,"countryName")?codeFor(labels.countryName):undefined;
          if(labels&&Object.hasOwn(labels,"countryName")&&countryCode===undefined)return {status:"INVALID_INPUT"};
          expectedGeo={latitude:expected_latitude,longitude:expected_longitude,labels,expectedLabels:expected_labels,countryCode};
        }else{
          const code=codeFor(desired.countryName??"");
          if(code===undefined||(Object.hasOwn(desired,"countryCode")&&desired.countryCode!==code))return {status:"INVALID_INPUT"};
          desired.countryCode=code;
        }
        customGeo={countryName:"",countryCode:"",city:"",region:"",...desired,latitude:String(p.latitude),longitude:String(p.longitude)};
      }else if(op.id==="enrichment.log_source_metadata.upsert"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const fields=value=>exact(value,["label","tags"])&&typeof value.label==="string"&&value.label.trim().length>0&&
          value.label.length<=255&&!/[\x00-\x1f\x7f]/u.test(value.label)&&Array.isArray(value.tags)&&
          value.tags.length<=10&&[...value.tags].every(tag=>typeof tag==="string"&&tag.length>0&&!/[\s,\x00-\x1f\x7f]/u.test(tag))&&
          new Set(value.tags).size===value.tags.length;
        if(!exact(p,["ip","port","expected","metadata"])||(p.ip!==""&&!normalizeSourceIp(p.ip))||
           !Number.isInteger(p.port)||p.port<1||p.port>65535||!fields(p.metadata)||(p.expected!==null&&!fields(p.expected)))
          return {status:"INVALID_INPUT"};
        logSourceMetadata=p;
      }else if(nativeEnrichmentConfig?.mode==="inspect"&&["enrichment.private_ip.add","enrichment.dns_tracking.add"].includes(op.id)){
        const p=parameters,ip=op.id==="enrichment.private_ip.add";
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||p.id!==(ip?"private-ip-ranges":"dns-tracking"))
          return {status:"INVALID_INPUT"};
        enrichmentAdd={field:ip?"cidr":"domains",count:ip?"range_count":"domain_count",values:[]};
      }else if(op.id==="enrichment.dns_tracking.add"){
        const p=parameters;
        const validDomain=value=>typeof value==="string"&&value.length>0&&value.replace(/\.$/,"").length<=253&&
          value.replace(/\.$/,"").split(".").every(label=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||!Object.hasOwn(p,"domains")||
           !Array.isArray(p.domains)||!p.domains.length||new Set(p.domains).size!==p.domains.length||![...p.domains].every(validDomain))
          return {status:"INVALID_INPUT"};
        enrichmentAdd={field:"domains",count:"domain_count",values:[...p.domains]};
      }else if(op.id==="enrichment.private_ip.add"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||!Object.hasOwn(p,"cidr")||
           !Array.isArray(p.cidr)||!p.cidr.length||new Set(p.cidr).size!==p.cidr.length||![...p.cidr].every(validPrivateIpCidr))
          return {status:"INVALID_INPUT"};
        enrichmentAdd={field:"cidr",count:"range_count",values:[...p.cidr]};
      }else if(op.id==="system.notification.recipients.update"){
        const p=parameters;
        const valid=entries=>Array.isArray(entries)&&new Set(entries).size===entries.length&&
          [...entries].every(value=>typeof value==="string"&&/^[^\s,@\x00-\x1f\x7f-\x9f]+@[^\s,@\x00-\x1f\x7f-\x9f]+$/u.test(value));
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
           !["expected","recipients"].every(key=>Object.hasOwn(p,key))||!valid(p.expected)||!valid(p.recipients))
          return {status:"INVALID_INPUT"};
        notificationUpdate={expected:[...p.expected],recipients:[...p.recipients]};
      }else if(op.id==="system.notification.flag.update"){
        const p=parameters;
        const flags=["license_expired","dp_disk_space_usage","license_expiring","exceeds_license_limit","use_recipient"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==3||
           !["flag","expected","value"].every(key=>Object.hasOwn(p,key))||!flags.includes(p.flag)||
           typeof p.expected!=="boolean"||typeof p.value!=="boolean")return {status:"INVALID_INPUT"};
        notificationUpdate={...p};
      }else if(op.id==="parser.modular.activate"){
        const p=parameters,keys=["id","cust_id","parser_name","expected"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||
           ![p.id,p.cust_id].every(value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value))||
           ["all","all-tenants","root"].includes(p.cust_id)||typeof p.parser_name!=="string"||!p.parser_name.trim()||
           /[\x00-\x1f\x7f-\x9f]/u.test(p.parser_name)||!["inactive","active"].includes(p.expected))
          return {status:"INVALID_INPUT"};
        approvedParserActivation={...p};
      }else if(["parser.modular.draft.create","parser.modular.draft.finalize"].includes(op.id)){
        const p=parameters,finalize=op.id==="parser.modular.draft.finalize";
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const modules={routing:["in_http_v2","in_udp_v2","udp_tcp_v2"],parsing:["generic_parsing_v1"],
          normalization:["normalization_v1"],enrichment:["enrichment_v1"],output:["output_v1"]};
        if(!exact(p,["cust_id","parser_name","raw_log","config_json",...(finalize?["id"]:[])])||
           (finalize&&(typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)))||typeof p.cust_id!=="string"||
           !/^[A-Za-z0-9_-]{1,128}$/.test(p.cust_id)||["all","all-tenants","root"].includes(p.cust_id)||
           typeof p.parser_name!=="string"||!p.parser_name.trim()||p.parser_name!==p.parser_name.trim()||
           /[\x00-\x1f\x7f-\x9f]/u.test(p.parser_name)||typeof p.raw_log!=="string"||!p.raw_log.trim()||
           new TextEncoder().encode(p.raw_log).length>65536||!exact(p.config_json,["steps"])||
           !Array.isArray(p.config_json.steps)||!p.config_json.steps.length)return {status:"INVALID_INPUT"};
        const seen=new Set();
        for(const step of p.config_json.steps){
          if(!exact(step,["module_id","step_type","enabled","parameters"])||!Object.hasOwn(modules,step.step_type)||
             !modules[step.step_type].includes(step.module_id)||typeof step.enabled!=="boolean"||
             !step.parameters||Object.getPrototypeOf(step.parameters)!==Object.prototype||seen.has(step.step_type)||
             (["enrichment","output"].includes(step.step_type)&&Object.keys(step.parameters).length))
            return {status:"INVALID_INPUT"};
          if(step.step_type==="routing"&&(Object.keys(step.parameters).some(key=>!["protocol","port","cust_id"].includes(key))||
              (Object.hasOwn(step.parameters,"cust_id")&&step.parameters.cust_id!==p.cust_id)))
            return {status:"INVALID_INPUT"};
          seen.add(step.step_type);
        }
        if(!["routing","parsing"].every(type=>p.config_json.steps.some(step=>step.step_type===type&&step.enabled)))
          return {status:"INVALID_INPUT"};
        parserDraft=p;
      }else if(op.id==="parser.builtin.activate"){
        const p=parameters,keys=["id","cust_id","expected"];
        const validId=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!validId(p.id)||!validId(p.cust_id)||p.cust_id==="all-tenants"||
           !["inactive","active"].includes(p.expected))return {status:"INVALID_INPUT"};
        builtinParserActivation={...p};
      }else if(op.id==="log_source.addresses.add"){
        const p=parameters,keys=["id","expected","addresses"];
        const valid=list=>Array.isArray(list)&&list.length>0&&[...list].every(normalizeSourceIp)&&
          new Set(list.map(normalizeSourceIp)).size===list.length;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !valid(p.expected)||!valid(p.addresses))return {status:"INVALID_INPUT"};
        logSourceParser={id:p.id,expected:[...p.expected],additions:[...p.addresses]};
      }else if(op.id==="log_source.parser.update"&&nativeLogSourcePlan!==null){
        const p=parameters,c=p?.change;
        const name=v=>typeof v==="string"&&v.trim().length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id))
          return {status:"INVALID_INPUT"};
        if(nativeLogSourcePlan.mode==="inspect"){
          if(Reflect.ownKeys(p).length!==1)return {status:"INVALID_INPUT"};
        }else if(Reflect.ownKeys(p).length!==3||typeof p.definition_revision!=="string"||!/^[a-f0-9]{64}$/.test(p.definition_revision)||
           !c||Object.getPrototypeOf(c)!==Object.prototype||
           (c.kind==="parser"?(Reflect.ownKeys(c).length!==3||!Number.isInteger(c.parser_port)||c.parser_port<1||c.parser_port>65535||!name(c.parser_port_name)):
             (c.kind!=="add_addresses"||Reflect.ownKeys(c).length!==2||!Array.isArray(c.addresses)||c.addresses.length<1||c.addresses.length>128||
              c.addresses.some(a=>!normalizeSourceIp(a))||new Set(c.addresses.map(normalizeSourceIp)).size!==c.addresses.length)))
          return {status:"INVALID_INPUT"};
        logSourceParser={id:p.id};
      }else if(op.id==="log_source.parser.update"){
        const p=parameters;
        const validPort=value=>Number.isInteger(value)&&value>=1&&value<=65535;
        const validName=value=>typeof value==="string"&&value.trim()&&!/[\x00-\x1f\x7f]/u.test(value);
        const keys=["id","expected_port","expected_name","parser_port","parser_port_name"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !validPort(p.expected_port)||!validPort(p.parser_port)||!validName(p.expected_name)||!validName(p.parser_port_name))
          return {status:"INVALID_INPUT"};
        logSourceParser={...p};
      }else if(op.id==="log_source.create"){
        const p=parameters;
        const keys=["addresses","ingestion_port","parser_port","parser_port_name","tls","udp"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!Array.isArray(p.addresses)||!p.addresses.length||
           ![...p.addresses].every(value=>typeof value==="string"&&value.trim()&&!/[\s\x00-\x1f\x7f]/u.test(value))||
           new Set(p.addresses).size!==p.addresses.length||
           ![514,6514,443].includes(p.ingestion_port)||!Number.isInteger(p.parser_port)||p.parser_port<1||p.parser_port>65535||
           typeof p.parser_port_name!=="string"||!p.parser_port_name.trim()||/[\x00-\x1f\x7f]/u.test(p.parser_port_name)||
           typeof p.tls!=="boolean"||typeof p.udp!=="boolean"||
           (p.ingestion_port!==514&&!p.tls)||(p.ingestion_port!==443&&!p.udp))return {status:"INVALID_INPUT"};
        logSource={...p,addresses:[...p.addresses]};
      }else if(op.id==="detection.alert_suppression.update"){
        const p=parameters,profile=p?.scope==="profile";
        const keys=["scope","expected_hours","hours",...(profile?["profile_id"]:[])];
        const interval=value=>Number.isInteger(value)&&value>=0&&value<=24;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!["profile","organization"].includes(p.scope)||
           !interval(p.expected_hours)||!interval(p.hours)||(profile&&
             (typeof p.profile_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.profile_id))))return {status:"INVALID_INPUT"};
        alertSuppression={...p};
      }else if(op.id==="detection.profile.assign_tenants"&&nativeDetectionConfig?.mode==="inspect"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
          typeof p.profile_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.profile_id))return {status:"INVALID_INPUT"};
        detectionProfile={profile_id:p.profile_id};
      }else if(op.id==="detection.profile.assign_tenants"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const validId=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        if(!exact(p,["profile_id","tenants"])||!validId(p.profile_id)||!Array.isArray(p.tenants)||!p.tenants.length||
           ![...p.tenants].every(row=>exact(row,["tenant_id","expected_profile_id"])&&validId(row.tenant_id)&&
             validId(row.expected_profile_id))||new Set(p.tenants.map(row=>row.tenant_id)).size!==p.tenants.length)
          return {status:"INVALID_INPUT"};
        detectionProfile={profile_id:p.profile_id,tenants:p.tenants.map(row=>({...row}))};
      }else if(op.id==="detection.profile.rename"&&nativeDetectionConfig?.mode==="inspect"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
          typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id))return {status:"INVALID_INPUT"};
        detectionProfile={id:p.id};
      }else if(["detection.profile.create","detection.profile.rename","detection.preference.update"].includes(op.id)){
        const p=parameters,creating=op.id==="detection.profile.create";
        const renaming=op.id==="detection.profile.rename";
        const keys=creating?["name"]:renaming?["id","name","expected"]:["id","preference","expected","mode"];
        const profileName=value=>typeof value==="string"&&/^[A-Za-z0-9_ -]+$/.test(value)&&!!value.trim();
        const modes=["on","silent","off"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key)))return {status:"INVALID_INPUT"};
        if(creating||renaming){
          if(typeof p.name!=="string"||!profileName(p.name.trim()))return {status:"INVALID_INPUT"};
          if(renaming&&(typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
             !profileName(p.expected)||p.expected==="Default Profile"||p.name.trim()==="Default Profile"))
            return {status:"INVALID_INPUT"};
          detectionProfile=creating?{name:p.name.trim()}:{id:p.id,expected:p.expected,name:p.name.trim()};
        }else{
          if(typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
             !["ml","3rd party","tier1","tier2","experimental"].includes(p.preference)||
             !modes.includes(p.expected)||!modes.includes(p.mode))return {status:"INVALID_INPUT"};
          detectionProfile={...p};
        }
      }else if(op.id==="auto_triage.rename"){
        const p=parameters,keys=["id","cust_id","expected","name"];
        const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        const name=value=>typeof value==="string"&&value.trim().length>0&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!token(p.id)||!token(p.cust_id)||p.cust_id==="all-tenants"||
           !name(p.expected)||!name(p.name))return {status:"INVALID_INPUT"};
        triageRename={id:p.id,cust_id:p.cust_id,expected:p.expected,name:p.name.trim()};
      }else if(op.id==="system_action.rule.description.update"){
        const p=parameters,keys=["id","cust_id","expected","description"];
        const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        const description=value=>typeof value==="string"&&value.length<=1024&&
          !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!token(p.id)||!token(p.cust_id)||
           !description(p.expected)||!description(p.description))return {status:"INVALID_INPUT"};
        systemRuleDescription={...p};
      }else if(op.id==="system_action.cluster_health.create"){
        const p=parameters,keys=["name","description","enabled"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.name!=="string"||!p.name.trim()||p.name.length>100||
           /[\x00-\x1f\x7f]/u.test(p.name)||typeof p.description!=="string"||p.description.length>1024||
           /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u.test(p.description)||typeof p.enabled!=="boolean")
          return {status:"INVALID_INPUT"};
        clusterHealthRule={name:p.name.trim(),description:p.description,enabled:p.enabled};
      }else if(["traffic.application.list","traffic.group.list"].includes(op.id)){
        const p=parameters;
        if(p!==null&&(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
           !Object.hasOwn(p,"cust_id")||typeof p.cust_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.cust_id)||
           p.cust_id==="all-tenants"))return {status:"INVALID_INPUT"};
        trafficInventory={application:op.id==="traffic.application.list",requestedTenant:p?.cust_id??null};
      }else if(nativeTrafficConfig?.mode==="inspect"&&["traffic.group.update","traffic.application.update"].includes(op.id)){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
          ![p.id,p.cust_id].every(v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v))||
          ["all","all-tenants","all_tenants","root"].includes(p.cust_id.toLowerCase()))return {status:"INVALID_INPUT"};
        if(op.id==="traffic.group.update")trafficGroup={...p};else trafficApplicationUpdate={...p};
      }else if(["traffic.group.create","traffic.group.update"].includes(op.id)){
        const p=parameters,updating=op.id==="traffic.group.update";
        const keys=["name","cust_id","apps",...(updating?["id","expected"]:[])];
        const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        const validName=value=>typeof value==="string"&&!!value.trim()&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
        const validApps=values=>Array.isArray(values)&&values.length>0&&values.length<=3000&&
          [...values].every(value=>typeof value==="string"&&/^[0-9]+$/.test(value))&&new Set(values).size===values.length;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!token(p.cust_id)||p.cust_id==="all-tenants"||
           !validName(p.name)||!validApps(p.apps))return {status:"INVALID_INPUT"};
        if(updating&&(!token(p.id)||!p.expected||Object.getPrototypeOf(p.expected)!==Object.prototype||
           Reflect.ownKeys(p.expected).length!==2||!Object.hasOwn(p.expected,"name")||!Object.hasOwn(p.expected,"apps")||
           !validName(p.expected.name)||!validApps(p.expected.apps)))return {status:"INVALID_INPUT"};
        trafficGroup={...p,name:p.name.trim()};
      }else if(["traffic.application.create","traffic.application.update"].includes(op.id)){
        const p=parameters,updating=op.id==="traffic.application.update";
        const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        const text=value=>typeof value==="string"&&!!value.trim()&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
        const range=value=>value==="any"||idsRange(value);
        const port=value=>value==="any"||typeof value==="string"&&/^[1-9][0-9]{0,4}$/.test(value)&&Number(value)<=65535;
        const valid=(criteria,outer=[])=>{
          if(!criteria||Object.getPrototypeOf(criteria)!==Object.prototype)return false;
          const hasAttributes=criteria.proto==="http"||criteria.proto==="https";
          const attributes=criteria.proto==="http"?["server","uri"]:["common_name","server_name"];
          const required=["dst_ip","dst_port","is_src","proto",...outer];
          const allowed=[...required,"src_ip",...(hasAttributes?["attribute","operate","pattern"]:[])];
          if(!required.every(key=>Object.hasOwn(criteria,key))||Reflect.ownKeys(criteria).some(key=>!allowed.includes(key))||
             !["http","https","tcp","udp","any"].includes(criteria.proto)||typeof criteria.is_src!=="boolean"||
             !range(criteria.dst_ip)||!port(criteria.dst_port)||
             (Object.hasOwn(criteria,"src_ip")&&!range(criteria.src_ip)))return false;
          if(hasAttributes)return attributes.includes(criteria.attribute)&&["contains","begins_with","ends_with"].includes(criteria.operate)&&
             text(criteria.pattern)&&criteria.dst_ip==="any"&&criteria.dst_port==="any"&&(criteria.src_ip??"any")==="any"&&!criteria.is_src;
          return criteria.dst_ip!=="any"||criteria.dst_port!=="any"||(criteria.src_ip??"any")!=="any";
        };
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||!token(p.cust_id)||p.cust_id==="all-tenants")
          return {status:"INVALID_INPUT"};
        if(updating){
          const keys=["id","cust_id","expected","criteria"];
          if(Reflect.ownKeys(p).length!==keys.length||!keys.every(key=>Object.hasOwn(p,key))||
             !token(p.id)||!valid(p.expected)||!valid(p.criteria))return {status:"INVALID_INPUT"};
          trafficApplicationUpdate={...p,expected:{...p.expected,src_ip:p.expected.src_ip??"any"},
            criteria:{...p.criteria,src_ip:p.criteria.src_ip??"any"}};
        }else{
          if(!valid(p,["app_name","cust_id"])||!text(p.app_name))return {status:"INVALID_INPUT"};
          trafficApplication={...p,app_name:p.app_name.trim()};
        }
      }else if(op.id==="log_filter.rename"){
        const p=parameters,keys=["id","expected_name","name"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key)&&typeof p[key]==="string")||
           !/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||!p.expected_name.trim()||!p.name.trim()||
           p.name.trim().length>50||!/^(@|[^\p{P}\x00-\x1f\x7f])[\p{L}\p{N}\p{P}\p{Zs}\p{M}]*$/u.test(p.name.trim()))
          return {status:"INVALID_INPUT"};
        logFilterRename={...p,name:p.name.trim()};
      }else if(op.id==="log_filter.create"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const text=value=>typeof value==="string"&&value.trim()===value&&!!value&&!/[\x00-\x1f\x7f]/u.test(value);
        const types={
          string:["==","!=","contains","does not contain","exists","does not exist"],
          number:["==","!=","<","<=",">",">=","exists","does not exist"],
          ip:["matches","does not match","exists","does not exist"],
          date:["==","!=","contains","does not contain","exists","does not exist"],
          boolean:["==","!="]
        };
        const ip=value=>{
          if(!text(value))return false;
          const [address,prefix,extra]=value.split("/");
          if(extra!==undefined||prefix!==undefined&&!/^(0|[1-9][0-9]{0,2})$/.test(prefix))return false;
          if(address.includes(":")){
            if(!/^[0-9a-f:.]+$/i.test(address)||Number(prefix??128)>128)return false;
            try{return !!new URL("http://["+address+"]/").hostname;}catch{return false;}
          }
          return idsRange(value);
        };
        if(!exact(p,["name","cust_id","source","rules"])||typeof p.name!=="string"||
           (!p.name.trim()||p.name.trim().length>50||!/^(@|[^\p{P}\x00-\x1f\x7f])[\p{L}\p{N}\p{P}\p{Zs}\p{M}]*$/u.test(p.name.trim()))||typeof p.cust_id!=="string"||
           !/^[A-Za-z0-9_-]{1,128}$/.test(p.cust_id)||p.cust_id==="all-tenants"||
           (p.source!==null&&(!exact(p.source,["value","label"])||!text(p.source.value)||!text(p.source.label)))||
           !Array.isArray(p.rules)||p.rules.length<1||p.rules.length>10)return {status:"INVALID_INPUT"};
        const rules=new Map();
        for(const rule of p.rules){
          if(!exact(rule,["field","type","op","value"])||!text(rule.field)||
             rule.field==="__proto__"||rules.has(rule.field)||!Object.hasOwn(types,rule.type)||
             !types[rule.type].includes(rule.op))return {status:"INVALID_INPUT"};
          const exists=["exists","does not exist"].includes(rule.op);
          const values=Array.isArray(rule.value)?[...rule.value]:[rule.value];
          const valid=value=>rule.type==="number"?Number.isFinite(value):rule.type==="boolean"?typeof value==="boolean":
            rule.type==="ip"?ip(value):text(value);
          if(exists?rule.value!==null:!values.length||!values.every(valid)||
             rule.type==="boolean"&&Array.isArray(rule.value))return {status:"INVALID_INPUT"};
          rules.set(rule.field,{type:rule.type,op:rule.op,value:exists?"":rule.value});
        }
        logFilter={name:p.name.trim(),cust_id:p.cust_id,source:p.source,rules:Object.fromEntries(rules)};
      }else if(["sensor.ids.networks.update","sensor.ids.networks.read"].includes(op.id)){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const network=value=>exact(value,["mode","cidrs"])&&["any","private","public","specific"].includes(value.mode)&&
          Array.isArray(value.cidrs)&&(value.mode==="specific"?value.cidrs.length>0&&
            [...value.cidrs].every(idsRange)&&new Set(value.cidrs).size===value.cidrs.length:value.cidrs.length===0);
        const pair=value=>exact(value,["home","external"])&&network(value.home)&&network(value.external);
        const reading=op.id==="sensor.ids.networks.read";
        if(!exact(p,reading?["id"]:["id","expected","networks"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !reading&&(!pair(p.expected)||!pair(p.networks)))return {status:"INVALID_INPUT"};
        sensorIdsNetworks=p;
      }else if(op.id==="recipient.email.timezone.update"){
        const p=parameters,keys=["id","expected","timezone"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !validRecipientZone(p.expected)||!validRecipientZone(p.timezone))return {status:"INVALID_INPUT"};
        recipientTimezone={...p};
      }else if(op.id==="recipient.email.create"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||
           Reflect.ownKeys(p).some(key=>!["name","email","timezone"].includes(key))||
           !["name","email"].every(key=>Object.hasOwn(p,key))||
           typeof p.name!=="string"||!p.name.trim()||p.name.trim().length>50||!/^[A-Za-z0-9 _.-]+$/.test(p.name.trim())||
           typeof p.email!=="string"||!/^[^\s,@\x00-\x1f\x7f]+@[^\s,@\x00-\x1f\x7f]+$/u.test(p.email))
          return {status:"INVALID_INPUT"};
        const {timezone=null}=p;
        if(!validRecipientZone(timezone))return {status:"INVALID_INPUT"};
        emailRecipient={name:p.name.trim(),type:"email",param:p.email};
        if(Object.hasOwn(p,"timezone"))emailRecipient.timezone=timezone;
      }else if(op.id==="sensor.profile.log_filters.update"){
        const p=parameters,keys=["id","expected","filter_ids"];
        const validId=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        const validList=value=>Array.isArray(value)&&[...value].every(validId)&&new Set(value).size===value.length;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!validId(p.id)||!validList(p.expected)||!validList(p.filter_ids))
          return {status:"INVALID_INPUT"};
        sensorLogFilters={id:p.id,expected:[...p.expected],filter_ids:[...p.filter_ids]};
      }else if(op.id==="sensor.profile.buffering.update"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const buffers={
          log_forwarder:["log forwarder","log_forwarder_metadata_buffer","log_forwarder_metadata_size"],
          network_traffic:["network traffic","traffic_metadata_buffer","traffic_metadata_size"],
          sandbox:["sandbox","maltrace_metadata_buffer","maltrace_buffer_size"]
        };
        if(!exact(p,["id","expected","sizes"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !p.sizes||Object.getPrototypeOf(p.sizes)!==Object.prototype)return {status:"INVALID_INPUT"};
        const keys=Reflect.ownKeys(p.sizes);
        if(!keys.length||!exact(p.expected,keys)||!keys.every(key=>Object.hasOwn(buffers,key)))return {status:"INVALID_INPUT"};
        for(const key of keys){
          const before=p.expected[key],size=p.sizes[key];
          if(!exact(before,["enabled","size_mb"])||typeof before.enabled!=="boolean"||
             (before.size_mb!==null&&!Number.isSafeInteger(before.size_mb))||!Number.isSafeInteger(size)||size<1024||size>32768)
            return {status:"INVALID_INPUT"};
        }
        sensorBuffers={...p,buffers};
      }else if(op.id==="sensor.profile.forwarding.update"){
        const p=parameters,levels=[1024,2048,4096,8192,16384];
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const valid=value=>exact(value,["enabled","ingress_bytes","egress_bytes"])&&typeof value.enabled==="boolean"&&
          [value.ingress_bytes,value.egress_bytes].every(size=>size===null||Number.isSafeInteger(size));
        if(!exact(p,["id","expected","settings"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !valid(p.expected)||!valid(p.settings))return {status:"INVALID_INPUT"};
        const {enabled,ingress_bytes,egress_bytes}=p.settings;
        if((enabled||ingress_bytes!==p.expected.ingress_bytes)&&!levels.includes(ingress_bytes)||
           (enabled||egress_bytes!==p.expected.egress_bytes)&&
             (!Number.isSafeInteger(egress_bytes)||egress_bytes<64||egress_bytes>16384))return {status:"INVALID_INPUT"};
        sensorForwarding=p;
      }else if(op.id==="sensor.profile.traffic_filter.update"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const valid=value=>exact(value,["enabled","action","expressions"])&&typeof value.enabled==="boolean"&&
          ["accept","drop"].includes(value.action)&&Array.isArray(value.expressions)&&
          [...value.expressions].every(item=>typeof item==="string"&&item.length&&item===item.trim()&&!/[\x00-\x1f\x7f-\x9f]/u.test(item))&&
          new Set(value.expressions).size===value.expressions.length;
        if(!exact(p,["id","expected","settings"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !valid(p.expected)||!valid(p.settings)||p.settings.enabled!==Boolean(p.settings.expressions.length))
          return {status:"INVALID_INPUT"};
        sensorTrafficFilter=p;
      }else if(op.id==="sensor.profile.network_tuning.update"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        // Match the deployed Modular Sensor editor's keys, encodings and validators.
        const tuning={
          metadata_summarization:{native:"dpi",requires:["classify_enabled","metadata_enabled"],
            fields:{enabled:["metadata_summarization_enabled"]}},
          packet_deduplication:{native:"dedupe",fields:{enabled:["dedupe_enabled"],window_ms:["timewindow",1,1000]}},
          stream_slicing:{native:"stream_slicing",fields:{enabled:["stream_slicing_enabled"],
            max_size_bytes:["stream_slicing_max_size",2048,4294967295]}},
          handshake_failure:{native:"scan",fields:{enabled:["portscan_enabled"],time_seconds:["time",1,86400],
            threshold:["threshold",1,4294967296],report_interval_seconds:["report_interval",10,60],
            memory_limit_percent:["portscan_memory_limit",10,30]}},
          flood_detection:{native:"flood",fields:{enabled:["flood_enabled"],
            source_threshold:["flood_threshold_src",1,4294967295],destination_threshold:["flood_threshold_dst",1,4294967295],
            expire_time_seconds:["flood_expire_time",1,86400],report_interval_seconds:["flood_report_interval",1,86400],
            memory_limit_percent:["flood_memory_limit",2,10],tcp_syn_only:["flood_tcp_syn_only"]}}
        };
        if(!exact(p,["id","expected","settings"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !p.settings||Object.getPrototypeOf(p.settings)!==Object.prototype)return {status:"INVALID_INPUT"};
        const sections=Reflect.ownKeys(p.settings);
        if(!sections.length||!exact(p.expected,sections)||!sections.every(section=>Object.hasOwn(tuning,section)))
          return {status:"INVALID_INPUT"};
        for(const section of sections){
          const fields=tuning[section].fields,before=p.expected[section],next=p.settings[section];
          if(!exact(before,Object.keys(fields))||!exact(next,Object.keys(fields)))return {status:"INVALID_INPUT"};
          for(const [key,[,min,max]] of Object.entries(fields)){
            if(min===undefined){
              if(typeof before[key]!=="boolean"||typeof next[key]!=="boolean")return {status:"INVALID_INPUT"};
            }else if((before[key]!==null&&!Number.isSafeInteger(before[key]))||
              (next[key]===null?next.enabled:!Number.isSafeInteger(next[key])||next[key]<min||next[key]>max))
              return {status:"INVALID_INPUT"};
          }
        }
        sensorNetworkTuning={...p,tuning};
      }else if(op.id==="sensor.profile.log_forwarder.update"){
        const p=parameters;
        const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const integer=value=>Number.isSafeInteger(value)&&value>0;
        const base=["enabled","worker_count","batch_size"],switches=["compression_enabled","raw_log_capture"];
        const settings=value=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          base.every(key=>Object.hasOwn(value,key))&&Reflect.ownKeys(value).every(key=>[...base,...switches].includes(key))&&
          typeof value.enabled==="boolean"&&[value.worker_count,value.batch_size].every(number=>number===null||integer(number))&&
          switches.every(key=>!Object.hasOwn(value,key)||typeof value[key]==="boolean");
        if(!exact(p,["id","expected","settings"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !settings(p.expected)||!settings(p.settings)||
           !switches.every(key=>Object.hasOwn(p.expected,key)===Object.hasOwn(p.settings,key)))return {status:"INVALID_INPUT"};
        const {enabled,worker_count,batch_size}=p.settings;
        if((enabled&&(worker_count===null||batch_size===null))||worker_count>32||batch_size>1000)
          return {status:"INVALID_INPUT"};
        sensorLogForwarder=p;
      }else if(op.id==="report.schedule.change_day"){
        const p=parameters,keys=["id","frequency","expected_day","day"];
        const days=p?.frequency==="weekly"?["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"]:
          p?.frequency==="monthly"?["First Day","Middle of Month","Last Day"]:[];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !days.includes(p.expected_day)||!days.includes(p.day))return {status:"INVALID_INPUT"};
        reportDay={...p};
      }else if(op.id==="report.schedule.reschedule"){
        const p=parameters,keys=["id","expected_send_time","send_time"];
        const time=value=>Number.isFinite(value)&&value>=0&&value<=23.75&&value%0.25===0;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !time(p.expected_send_time)||!time(p.send_time))return {status:"INVALID_INPUT"};
        reportReschedule={...p};
      }else if(op.id==="report.schedule.create"){
        const p=parameters;
        const weekDays=["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"];
        const monthDays=["First Day","Middle of Month","Last Day"];
        const common=["name","dashboard_id","recipients","report_frequency","report_time_range",
          "send_time","utc_offset","page_orientation","send_csv","table_size"];
        const frequencyFields=p?.report_frequency==="weekly"?["week_day"]:p?.report_frequency==="monthly"?["month_day"]:[];
        const keys=[...common,...frequencyFields];
        const email=value=>typeof value==="string"&&/^[^\s,@\x00-\x1f\x7f]+@[^\s,@\x00-\x1f\x7f]+$/u.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.name!=="string"||!p.name.trim()||p.name.trim().length>100||
           /[\x00-\x1f\x7f~`!#$%^&*+=\[\]\\';,/{}()@|"<>:?]/u.test(p.name)||
           typeof p.dashboard_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.dashboard_id)||
           !Array.isArray(p.recipients)||!p.recipients.length||![...p.recipients].every(email)||
           new Set(p.recipients).size!==p.recipients.length||
           !["daily","weekly","monthly"].includes(p.report_frequency)||
           (p.report_frequency==="weekly"&&!weekDays.includes(p.week_day))||
           (p.report_frequency==="monthly"&&!monthDays.includes(p.month_day))||
           !["15m","30m","1h","5h","12h","24h","1w","1M","~1d","~1w","~1M"].includes(p.report_time_range)||
           !Number.isFinite(p.send_time)||p.send_time<0||p.send_time>23.75||p.send_time%0.25!==0||
           !Number.isInteger(p.utc_offset)||p.utc_offset< -720||p.utc_offset>840||
           !["l","p","e","d"].includes(p.page_orientation)||typeof p.send_csv!=="boolean"||
           !["25","50","100","500","1000","5000","10000","All Records"].includes(p.table_size))
          return {status:"INVALID_INPUT"};
        reportSchedule={...p,name:p.name.trim(),recipients:[...p.recipients]};
      }else if(op.id==="tenant.rbac.inventory"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
           !Object.hasOwn(p,"cust_id")||typeof p.cust_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.cust_id))
          return {status:"INVALID_INPUT"};
        rbacTenant=p.cust_id;
      }else if(op.id==="alert.list"){
        // The Alerts of one tenant in one window, newest first, as the product's own screens search them.
        const p=parameters,required=["selected_tenant_id","start","end","limit","offset"];
        if(!strictSocInventory||!p||Object.getPrototypeOf(p)!==Object.prototype||
           Reflect.ownKeys(p).some(k=>![...required,"min_score"].includes(k))||!required.every(k=>Object.hasOwn(p,k))||
           typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
           ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())||
           ![p.start,p.end,p.limit,p.offset].every(Number.isSafeInteger)||p.start<0||p.end<=p.start||
           p.end-p.start>31*86400000||p.end>Date.now()+60000||p.limit<1||p.limit>50||p.offset<0||p.offset+p.limit>10000||
           (Object.hasOwn(p,"min_score")&&(!Number.isFinite(p.min_score)||p.min_score<0||p.min_score>100)))return {status:"INVALID_INPUT"};
        const asked=(...more)=>({limit:p.limit,skip:p.offset,sort:"timestamp",order:"desc",type:"query",cust_id:p.selected_tenant_id,
          data_source:["aella-ser-*"],time_range:{type:"absolute",from:p.start/1000,to:p.end/1000},conditions:{modifier:"and",conditions:[
            {field:"tenantid",type:"string",op:"exists"},
            ...(Object.hasOwn(p,"min_score")?[{field:"event_score",type:"number",op:">=",value:[p.min_score]}]:[]),...more]}});
        // An Alert that a verdict hides is not on the product's screens, and not here. A build that does not take that one
        // condition is asked without it, and such an Alert is then marked.
        alertList={parameters:{...p},bodies:[asked({field:"verdict_hide",type:"boolean",op:"!=",value:[true]}),asked()]};
      }else if(op.id==="alert.detail"){
        const p=parameters,selectedAlert=strictSocInventory&&Object.hasOwn(p??{},"selected_tenant_id");
        const includeSource=selectedAlert&&Object.hasOwn(p,"include_source");
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==(selectedAlert?3+Number(includeSource):2)||
           (includeSource&&p.include_source!==true)||
           (selectedAlert&&(typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
             ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())))||
           !Object.hasOwn(p,"id")||!Object.hasOwn(p,"index")||!validSerReference(p.id,p.index))return {status:"INVALID_INPUT"};
        alertRef={id:p.id,index:p.index,...(includeSource?{include_source:true}:{})};
      }else if(op.id==="case.create"){
        const p=parameters;
        const validRef=row=>row&&Object.getPrototypeOf(row)===Object.prototype&&Reflect.ownKeys(row).length===2&&
          Object.hasOwn(row,"_id")&&Object.hasOwn(row,"_index")&&typeof row._id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(row._id)&&
          typeof row._index==="string"&&/^aella-ser-[a-z0-9_.-]+$/u.test(row._index);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||!Object.hasOwn(p,"alerts")||
           !Array.isArray(p.alerts)||!p.alerts.length||![...p.alerts].every(validRef))return {status:"INVALID_INPUT"};
        const keys=p.alerts.map(row=>row._index+"/"+row._id);
        if(new Set(keys).size!==keys.length)return {status:"INVALID_INPUT"};
        caseCreate=p.alerts.map(({_index,_id})=>({_index,_id}));
      }else if(["case.comment.create","case.comment.update"].includes(op.id)){
        const p=parameters,update=op.id==="case.comment.update";
        const fields=update?["id","comment_id","expected_comment","comment"]:["id","comment"];
        const id=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==fields.length||
           !fields.every(key=>Object.hasOwn(p,key)&&typeof p[key]==="string")||!id(p.id)||
           (update&&!id(p.comment_id))||!p.comment.trim()||/[\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(p.comment))
          return {status:"INVALID_INPUT"};
        caseComment={...p};
      }else if(op.id==="case.status.update"){
        const p=parameters,keys=["id","expected_status","expected_resolution","status","resolution"];
        const statuses=["Escalated","New","In Progress","Resolved","Cancelled"];
        const resolutions=["","False Positive","Benign","True Positive"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           ![p.expected_status,p.status].every(value=>statuses.includes(value))||
           ![p.expected_resolution,p.resolution].every(value=>resolutions.includes(value))||
           (p.status!=="Resolved"&&p.resolution!==""))return {status:"INVALID_INPUT"};
        caseStatus={...p};
      }else if(op.id==="case.rename"){
        const p=parameters,keys=["id","expected_name","name"];
        const safeName=value=>typeof value==="string"&&value.trim()&&!/[\x00-\x1f\x7f]/u.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !safeName(p.expected_name)||!safeName(p.name)||p.name.trim().length>200)return {status:"INVALID_INPUT"};
        caseRename={...p,name:p.name.trim()};
      }else if(op.id==="connector.ad.interval.update"&&nativeConnectorConfig?.mode==="inspect"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
          typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id))return {status:"INVALID_INPUT"};
        connectorFilters={id:p.id};
      }else if(op.id==="connector.ad.interval.update"){
        const p=parameters,keys=["id","expected_minutes","interval_minutes"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           ![p.expected_minutes,p.interval_minutes].every(value=>Number.isSafeInteger(value)&&value>0))
          return {status:"INVALID_INPUT"};
        adInterval={...p};
      }else if(op.id==="connector.filters.update"){
        const p=parameters,keys=["id","expected","filter_ids"];
        const validId=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        const filterIds=value=>Array.isArray(value)&&value.length<=1000&&[...value].every(validId)&&
          new Set(value).size===value.length;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!validId(p.id)||!filterIds(p.expected)||!filterIds(p.filter_ids))
          return {status:"INVALID_INPUT"};
        connectorFilters={id:p.id,expected:[...p.expected],filter_ids:[...p.filter_ids]};
      }else if(["connector.activate","connector.ad.test"].includes(op.id)){
        const p=parameters,testing=op.id==="connector.ad.test";
        const keys=testing?["id"]:["id","expected_active"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           (!testing&&typeof p.expected_active!=="boolean"))return {status:"INVALID_INPUT"};
        connectorAction={...p,testing};
      }else if(op.id==="tip.feed.status"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(key=>!["id","since"].includes(key))||
           !Object.hasOwn(p,"id")||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           (Object.hasOwn(p,"since")&&(!Number.isSafeInteger(p.since)||p.since<0||p.since>Date.now())))
          return {status:"INVALID_INPUT"};
        tipFeed={id:p.id,since:p.since,reading:true};
      }else if(op.id==="tip.feed.enable"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
           !["id","expected_enabled"].every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           typeof p.expected_enabled!=="boolean")return {status:"INVALID_INPUT"};
        tipFeed={id:p.id,expected_enabled:p.expected_enabled};
      }else if(["asset.tags.read","asset.tags.update"].includes(op.id)){
        const p=parameters,updating=op.id==="asset.tags.update";
        const selectedAsset=strictSocInventory&&!updating&&Object.hasOwn(p??{},"selected_tenant_id");
        const keys=updating?["id","expected","tags"]:selectedAsset?["id","selected_tenant_id"]:["id"];
        const validList=value=>Array.isArray(value)&&[...value].every(tag=>typeof tag==="string"&&tag.length>0&&
          tag.trim()===tag&&!/[\x00-\x1f\x7f]/u.test(tag))&&new Set(value).size===value.length;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9:._-]+$/.test(p.id)||
           [".",".."].includes(p.id)||(selectedAsset&&(p.id.length>200||
             typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
             ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())))||
           (updating&&(!validList(p.expected)||!validList(p.tags))))
          return {status:"INVALID_INPUT"};
        assetTags=updating?{id:p.id,expected:[...p.expected],tags:[...p.tags]}:{id:p.id,...(selectedAsset?{selected_tenant_id:p.selected_tenant_id}:{})};
      }else if(op.id==="receiver.endpoint.update"&&nativeReceiverConfig!==null){
        const p=parameters,plain=v=>v&&Object.getPrototypeOf(v)===Object.prototype;
        const address=v=>typeof v==="string"&&v.length<=253&&/^[A-Za-z0-9.:%_-]+$/.test(v);
        const endpoint=v=>plain(v)&&Reflect.ownKeys(v).length===3&&["http","https"].includes(v.transport)&&
          (Object.hasOwn(v,"data_analyzer")?typeof v.data_analyzer==="string"&&v.data_analyzer.trim()===v.data_analyzer&&v.data_analyzer.length>0&&v.data_analyzer.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v.data_analyzer)&&address(v.analyzer_address):
          address(v.host)&&Number.isInteger(v.port)&&v.port>=1&&v.port<=65535);
        if(!plain(p)||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
          typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
          ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())||
          (nativeReceiverConfig.mode==="inspect"?Reflect.ownKeys(p).length!==2:
          Reflect.ownKeys(p).length!==4||!endpoint(p.expected)||!endpoint(p.endpoint)))return {status:"INVALID_INPUT"};
        receiverEndpoint=p;
      }else if(op.id==="receiver.endpoint.update"){
        const plain=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
          Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
        const endpoint=value=>["http","https"].includes(value?.transport)&&
          (plain(value,["data_analyzer","transport"])?typeof value.data_analyzer==="string"&&
             value.data_analyzer.trim()===value.data_analyzer&&value.data_analyzer.length>0&&
             !/[\x00-\x1f\x7f]/u.test(value.data_analyzer):
           plain(value,["host","port","transport"])&&typeof value.host==="string"&&
             /^[A-Za-z0-9.:%_-]+$/.test(value.host)&&Number.isInteger(value.port)&&value.port>=1&&value.port<=65535);
        const p=parameters;
        if(!plain(p,["id","expected","endpoint"])||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !endpoint(p.expected)||!endpoint(p.endpoint))return {status:"INVALID_INPUT"};
        receiverEndpoint=p;
      }else if(op.id==="receiver.create"){
        const p=parameters,packet=p?.type==="packet",managed=p?.type==="json"&&Object.hasOwn(p,"data_analyzer");
        const keys=["name","type","transport",...(managed?["data_analyzer"]:["host","port"]),
          ...(packet?["engine_id","vxlan1_id"]:[])];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||
           typeof p.name!=="string"||!p.name.trim()||!/^[ -~]+$/.test(p.name)||
           (managed?(typeof p.data_analyzer!=="string"||!p.data_analyzer||
             p.data_analyzer.trim()!==p.data_analyzer||/[\x00-\x1f\x7f]/u.test(p.data_analyzer)):
             (typeof p.host!=="string"||!p.host||!/^[A-Za-z0-9.:%_-]+$/.test(p.host)||
              !Number.isInteger(p.port)||p.port<1||p.port>65535))||
           (packet?(p.transport!=="vxlan"||typeof p.engine_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.engine_id)||
             !Number.isInteger(p.vxlan1_id)||p.vxlan1_id<1||p.vxlan1_id>16777215):
             (p.type!=="json"||!["http","https"].includes(p.transport))))
          return {status:"INVALID_INPUT"};
        receiverCreate={...p};
      }else if(op.id==="watchlist.values.update"){
        const p=parameters;
        // Two reviewed shapes: a replace with the full expected list (private) and an add/remove of listed values.
        const delta=!!p&&Object.getPrototypeOf(p)===Object.prototype&&Object.hasOwn(p,"mode");
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==4||
           !(delta?["id","type","mode","values"]:["id","type","expected","values"]).every(key=>Object.hasOwn(p,key))||
           (delta&&!["add","remove"].includes(p.mode))||
           typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||!["number","string","ip","date"].includes(p.type))
          return {status:"INVALID_INPUT"};
        const valid=entries=>Array.isArray(entries)&&entries.length>0&&entries.length<=2000&&
          new Set(entries).size===entries.length&&[...entries].every(value=>p.type==="number"?Number.isFinite(value):typeof value==="string"&&value.length>0);
        if((!delta&&!valid(p.expected))||!valid(p.values))return {status:"INVALID_INPUT"};
        watchlistUpdate=delta?{id:p.id,type:p.type,delta:p.mode,values:[...p.values]}:
          {id:p.id,expectedValues:[...p.expected],values:[...p.values],type:p.type};
      }else if(op.id==="watchlist.rename"&&nativeWatchlistPlan!==null){
        const p=parameters,plain=x=>x&&Object.getPrototypeOf(x)===Object.prototype;
        const id=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
        const name=x=>typeof x==="string"&&x.length<=256&&x.trim()===x&&/^[A-Za-z0-9 _.()-]+$/.test(x);
        const types=["number","string","ip","date"];
        const values=(type,x)=>Array.isArray(x)&&x.length>0&&x.length<=2000&&new Set(x).size===x.length&&
          new TextEncoder().encode(JSON.stringify(x)).length<=8192&&x.every(v=>type==="number"?Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER:
            typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v));
        if(!plain(p)||!id(p.id))return {status:"INVALID_INPUT"};
        if(nativeWatchlistPlan.mode==="inspect"){
          if(Reflect.ownKeys(p).length!==1)return {status:"INVALID_INPUT"};
        }else{
          const c=p.change;
          if(Reflect.ownKeys(p).length!==5||!name(p.expected_name)||!types.includes(p.type)||
             typeof p.definition_revision!=="string"||!/^[a-f0-9]{64}$/.test(p.definition_revision)||
             !plain(c)||Reflect.ownKeys(c).length!==2||
             (c.kind==="rename"?(!name(c.name)||c.name===p.expected_name):
              (!["add","remove"].includes(c.kind)||!values(p.type,c.values))))return {status:"INVALID_INPUT"};
        }
        watchlistUpdate={id:p.id};
      }else if(op.id==="watchlist.rename"){
        const p=parameters;
        const name=value=>typeof value==="string"&&value.trim()&&/^[A-Za-z0-9 _.()-]+$/.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==3||
           !["id","expected","name"].every(key=>Object.hasOwn(p,key))||
           typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||!name(p.name)||!name(p.expected))
          return {status:"INVALID_INPUT"};
        watchlistUpdate={id:p.id,expected:p.expected,name:p.name};
      }else if(op.id==="watchlist.create"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==3||
           !["name","type","values"].every(k=>Object.hasOwn(p,k))||
           typeof p.name!=="string"||!p.name.trim()||!/^[A-Za-z0-9 _.()-]+$/.test(p.name)||
           !["number","string","ip","date"].includes(p.type)||!Array.isArray(p.values)||!p.values.length||p.values.length>2000)
          return {status:"INVALID_INPUT"};
        const values=[...p.values];
        if(new Set(values).size!==values.length||!values.every(value=>p.type==="number"?Number.isFinite(value):typeof value==="string"&&value.length>0))
          return {status:"INVALID_INPUT"};
        watchlist={name:p.name,type:p.type,values};
      }else if(op.id==="sensor.profile.clone"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
           !["source_id","name"].every(key=>Object.hasOwn(p,key))||
           typeof p.source_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.source_id)||
           typeof p.name!=="string"||!p.name.trim()||!/^[A-Za-z0-9 _.():&-]+$/.test(p.name)||
           new TextEncoder().encode(p.name).length>256)return {status:"INVALID_INPUT"};
        sensorProfileCreate={name:p.name,sourceId:p.source_id};
      }else if(op.id==="sensor.profile.create"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||!Object.hasOwn(p,"name")||
           !Object.hasOwn(p,"receiver_ids")||typeof p.name!=="string"||!/^[A-Za-z0-9 _.():&-]+$/.test(p.name)||
           !p.name.trim()||new TextEncoder().encode(p.name).length>256||!Array.isArray(p.receiver_ids)||p.receiver_ids.length===0)
          return {status:"INVALID_INPUT"};
        const ids=[...p.receiver_ids];
        if(ids.some(id=>typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))||new Set(ids).size!==ids.length)return {status:"INVALID_INPUT"};
        sensorProfileCreate={name:p.name,ids};
      }else if(op.id==="sensor.profile.assign"){
        const p=parameters;
        const id=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
        const profile=x=>x&&Object.getPrototypeOf(x)===Object.prototype&&Reflect.ownKeys(x).length===2&&
          Object.hasOwn(x,"profile_id")&&Object.hasOwn(x,"policy_group")&&id(x.profile_id)&&
          typeof x.policy_group==="string"&&x.policy_group.trim().length>0&&new TextEncoder().encode(x.policy_group).length<=256&&
          !/[\x00-\x1f\x7f-\x9f]/u.test(x.policy_group);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==3||
           !["id","expected","assignment"].every(k=>Object.hasOwn(p,k))||!id(p.id)||
           !profile(p.expected)||!profile(p.assignment))return {status:"INVALID_INPUT"};
        sensorAssignment={id:p.id,expected:{...p.expected},assignment:{...p.assignment}};
      }else if(["ath.definition.create","ath.definition.schedule"].includes(op.id)){
        const p=parameters,update=op.id==="ath.definition.schedule";
        const clone=!update&&p&&Object.hasOwn(p,"clone_source")&&(nativeCreationInspection||nativeCreation!==null);
        // A Root-selected creation is private-only and always carries its one Custom Alert action.
        const chosen=!update&&!clone&&p&&Object.hasOwn(p,"selected_tenant_id")&&(nativeCreationInspection||nativeCreation!==null);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==(update?(nativeAthEdit?7:6):chosen?6+Number(Object.hasOwn(p,"data_source")):clone?5:4)||
           !["name","query_id","interval_minutes","minimum_hits"].every(k=>Object.hasOwn(p,k))||
           typeof p.name!=="string"||!p.name.trim()||new TextEncoder().encode(p.name).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(p.name)||
           typeof p.query_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.query_id)||
           !Number.isSafeInteger(p.interval_minutes)||p.interval_minutes<1||
           !Number.isSafeInteger(p.minimum_hits)||p.minimum_hits<1)return {status:"INVALID_INPUT"};
        if(update&&(!Object.hasOwn(p,"id")||!Object.hasOwn(p,"expected_minutes")||typeof p.id!=="string"||
           !/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||!Number.isSafeInteger(p.expected_minutes)||p.expected_minutes<1))return {status:"INVALID_INPUT"};
        const baseline=nativeAthEdit?p.expected_definition:null;
        if(nativeAthEdit&&(!baseline||Object.getPrototypeOf(baseline)!==Object.prototype||
           Reflect.ownKeys(baseline).length!==3+Number(Object.hasOwn(baseline,"query_id"))+Number(Object.hasOwn(baseline,"destination_query_revision"))+Number(Object.hasOwn(baseline,"activation"))||!["name","minimum_hits","revision"].every(k=>Object.hasOwn(baseline,k))||
           (Object.hasOwn(baseline,"activation")&&(!baseline.activation||Object.getPrototypeOf(baseline.activation)!==Object.prototype||
             Reflect.ownKeys(baseline.activation).length!==3||!["expected_active","desired_active","query_revision"].every(k=>Object.hasOwn(baseline.activation,k))||
             typeof baseline.activation.expected_active!=="boolean"||typeof baseline.activation.desired_active!=="boolean"||
             typeof baseline.activation.query_revision!=="string"||!/^[a-f0-9]{64}$/.test(baseline.activation.query_revision)||
             baseline.name!==p.name||baseline.minimum_hits!==p.minimum_hits||baseline.query_id!==p.query_id||
             Object.hasOwn(baseline,"destination_query_revision")||p.expected_minutes!==p.interval_minutes))||
           (Object.hasOwn(baseline,"query_id")&&(typeof baseline.query_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(baseline.query_id)))||
           (Object.hasOwn(baseline,"destination_query_revision")&&(typeof baseline.destination_query_revision!=="string"||!/^[a-f0-9]{64}$/.test(baseline.destination_query_revision)||typeof baseline.query_id!=="string"||baseline.query_id===p.query_id))||
           typeof baseline.name!=="string"||!baseline.name.trim()||baseline.name!==baseline.name.trim()||
           new TextEncoder().encode(baseline.name).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(baseline.name)||
           !Number.isSafeInteger(baseline.minimum_hits)||baseline.minimum_hits<1||
           typeof baseline.revision!=="string"||!/^[a-f0-9]{64}$/.test(baseline.revision)))return {status:"INVALID_INPUT"};
        const alert=chosen?p.alert:null,score=v=>Number.isSafeInteger(v)&&v>=1&&v<=100;
        if(chosen&&(typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
           ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())||
           !/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,127}$/.test(p.name)||p.name!==p.name.trim()||p.interval_minutes>10080||
           !alert||Object.getPrototypeOf(alert)!==Object.prototype||Reflect.ownKeys(alert).length!==3||
           !["type","fidelity","severity"].every(k=>Object.hasOwn(alert,k))||
           typeof alert.type!=="string"||!/^[A-Za-z0-9_]{1,128}$/.test(alert.type)||!score(alert.fidelity)||!score(alert.severity)||
           Object.hasOwn(p,"data_source")&&(!Array.isArray(p.data_source)||!p.data_source.length||p.data_source.length>8||
             new Set(p.data_source).size!==p.data_source.length||!p.data_source.every(v=>typeof v==="string"&&/^aella-[a-z0-9_]{2,32}-\*$/.test(v)))))
          return {status:"INVALID_INPUT"};
        const source=clone?p.clone_source:null;
        if(clone&&(!source||Object.getPrototypeOf(source)!==Object.prototype||Reflect.ownKeys(source).length!==3||
           !["id","name","revision"].every(k=>Object.hasOwn(source,k))||typeof source.id!=="string"||
           !/^[A-Za-z0-9_-]{1,128}$/.test(source.id)||typeof source.revision!=="string"||!/^[a-f0-9]{64}$/.test(source.revision)||
           typeof source.name!=="string"||!source.name.trim()||source.name!==source.name.trim()||source.name===p.name.trim()||
           new TextEncoder().encode(source.name).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(source.name)))return {status:"INVALID_INPUT"};
        athCreate={name:p.name.trim(),queryId:p.query_id,minutes:p.interval_minutes,hits:p.minimum_hits,
          id:update?p.id:null,expectedMinutes:update?p.expected_minutes:null,baseline,source,
          selected:chosen?p.selected_tenant_id:null,alert:alert?{...alert}:null,indices:chosen&&p.data_source?[...p.data_source]:["aella-ser-*"]};
      }else if(["alert.view_filter.clone","alert.view_filter.rename"].includes(op.id)){
        const p=parameters,rename=op.id==="alert.view_filter.rename";
        const name=x=>typeof x==="string"&&x.trim().length>0&&new TextEncoder().encode(x).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==(rename?3:2)||!Object.hasOwn(p,"id")||
           !Object.hasOwn(p,"name")||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !name(p.name)||(rename&&(!Object.hasOwn(p,"expected")||!name(p.expected))))
          return {status:"INVALID_INPUT"};
        viewClone={id:p.id,name:p.name,rename,expected:rename?p.expected:null};
      }else if(op.id==="chart.counter.create"){
        const p=parameters,keys=["title","filter_by_event_status"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.title!=="string"||!p.title.trim()||
           new TextEncoder().encode(p.title).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(p.title)||
           typeof p.filter_by_event_status!=="boolean")return {status:"INVALID_INPUT"};
        chartCreate={title:p.title,filter_by_event_status:p.filter_by_event_status};
      }else if(op.id==="dashboard.counter.render"){
        const p=parameters,keys=["dashboard_id","chart_id","start","end"];
        const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(key=>![...keys,"density"].includes(key))||
           !keys.every(key=>Object.hasOwn(p,key))||!token(p.dashboard_id)||!token(p.chart_id)||
           !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||p.end>Date.now()||
           (Object.hasOwn(p,"density")&&![12,16,24].includes(p.density)))return {status:"INVALID_INPUT"};
        counterRender={...p};
      }else if(op.id==="chart.text.create"){
        const p=parameters;
        const plain=(v,max)=>typeof v==="string"&&v.trim().length>0&&new TextEncoder().encode(v).length<=max&&
          !/[<>&\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(v);
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
           !Object.hasOwn(p,"title")||!Object.hasOwn(p,"text")||!plain(p.title,256)||!plain(p.text,262144)||/[\r\n]/u.test(p.title))
          return {status:"INVALID_INPUT"};
        chartCreate={title:p.title,text:p.text};
      }else if(op.id==="dashboard.custom.move_chart"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype)return {status:"INVALID_INPUT"};
        const hasDensity=Object.hasOwn(p,"density"),density=hasDensity?p.density:null;
        if(hasDensity&&![12,16,24].includes(density))return {status:"INVALID_INPUT"};
        const keys=hasDensity?["x","y","w","h"]:["col_start","col_end","row_start","row_end"];
        const id=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
        const position=x=>x&&Object.getPrototypeOf(x)===Object.prototype&&Reflect.ownKeys(x).length===keys.length&&
          keys.every(k=>Object.hasOwn(x,k)&&Number.isSafeInteger(x[k])&&x[k]>=0)&&(hasDensity?
            x.w>0&&x.h>0&&x.x+x.w<=density:x.col_end>x.col_start&&x.row_end>x.row_start);
        if(Reflect.ownKeys(p).length!==(hasDensity?5:4)||
           !["id","chart_id","expected","placement"].every(k=>Object.hasOwn(p,k))||
           !id(p.id)||!id(p.chart_id)||!position(p.expected)||!position(p.placement))return {status:"INVALID_INPUT"};
        dashboardMove={id:p.id,chartId:p.chart_id,expected:{...p.expected},placement:{...p.placement},density};
      }else if(op.id==="dashboard.custom.rename"){
        const p=parameters,fields=["id","expected_name","name"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==fields.length||
           !fields.every(key=>Object.hasOwn(p,key)&&typeof p[key]==="string")||
           !/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||!p.expected_name.trim()||!p.name.trim()||
           !/^[\p{L}\p{N}_ .():&/\-]+$/u.test(p.name)||new TextEncoder().encode(p.name).length>256)
          return {status:"INVALID_INPUT"};
        dashboardRename={...p,name:p.name.trim()};
      }else if(op.id==="dashboard.custom.create"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(k=>!["name","chart","charts","layout"].includes(k))||!Object.hasOwn(p,"name")||
           typeof p.name!=="string"||!/^[\p{L}\p{N}_ .():&/\-]+$/u.test(p.name)||
           !p.name.trim()||new TextEncoder().encode(p.name).length>256)return {status:"INVALID_INPUT"};
        if(Object.hasOwn(p,"chart")&&Object.hasOwn(p,"charts"))return {status:"INVALID_INPUT"};
        const charts=Object.hasOwn(p,"charts")?p.charts:Object.hasOwn(p,"chart")?[p.chart]:[];
        if(!Array.isArray(charts))return {status:"INVALID_INPUT"};

        const layout=Object.hasOwn(p,"layout")?p.layout:"classic";
        if(layout!=="classic"&&layout!=="v2")return {status:"INVALID_INPUT"};
        const snapshots=[],seen=new Set();
        const positions=["col_start","col_end","row_start","row_end"],densities=["12","16","24"];
        for(const chart of charts){
          if(!chart||Object.getPrototypeOf(chart)!==Object.prototype||
             !Object.hasOwn(chart,"id")||typeof chart.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(chart.id)||seen.has(chart.id))return {status:"INVALID_INPUT"};
          if(layout==="classic"){
            if(Reflect.ownKeys(chart).length!==5||
               !positions.every(k=>Object.hasOwn(chart,k)&&Number.isSafeInteger(chart[k])&&chart[k]>=0)||
               chart.col_end<=chart.col_start||chart.row_end<=chart.row_start)return {status:"INVALID_INPUT"};
            snapshots.push(Object.freeze({id:chart.id,col_start:chart.col_start,col_end:chart.col_end,row_start:chart.row_start,row_end:chart.row_end}));
          }else{
            const grids=chart.density_layouts;
            if(Reflect.ownKeys(chart).length!==2||!Object.hasOwn(chart,"density_layouts")||!grids||
               Object.getPrototypeOf(grids)!==Object.prototype||Reflect.ownKeys(grids).length!==densities.length)return {status:"INVALID_INPUT"};
            const density_layouts={};
            for(const width of densities){
              const grid=Object.hasOwn(grids,width)?grids[width]:null;
              if(!grid||Object.getPrototypeOf(grid)!==Object.prototype||Reflect.ownKeys(grid).length!==4||
                 !["x","y","w","h"].every(k=>Object.hasOwn(grid,k)&&Number.isSafeInteger(grid[k]))||
                 grid.x<0||grid.y<0||grid.w<=0||grid.h<=0||grid.x+grid.w>Number(width))return {status:"INVALID_INPUT"};
              density_layouts[width]=Object.freeze({x:grid.x,y:grid.y,w:grid.w,h:grid.h});
            }
            snapshots.push(Object.freeze({id:chart.id,density_layouts:Object.freeze(density_layouts)}));
          }
          seen.add(chart.id);
        }
        dashboardCreate={name:p.name.trim(),charts:snapshots,layout};
      }else if(op.id==="query.saved.create"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||
           typeof p.name!=="string"||!/^[A-Za-z0-9_. -]{1,256}$/.test(p.name)||!p.name.trim())return {status:"INVALID_INPUT"};
        if(nativeCompiledQuery!==null){
          if(Reflect.ownKeys(p).length!==3||!["name","expression","profile_revision"].every(k=>Object.hasOwn(p,k))||
             p.name!==p.name.trim())return {status:"INVALID_INPUT"};
          queryCreate={name:p.name,conditions:nativeCompiledQuery.conditions};
        }else{
          if(Reflect.ownKeys(p).length!==2||!Object.hasOwn(p,"event_type")||
             typeof p.event_type!=="string"||!p.event_type.trim()||new TextEncoder().encode(p.event_type).length>256||
             /[\x00-\x1f\x7f-\x9f]/u.test(p.event_type))return {status:"INVALID_INPUT"};
          queryCreate={name:p.name.trim(),eventType:p.event_type};
        }
      }else if(op.id==="query.saved.rename"){
        const p=parameters;
        const name=x=>typeof x==="string"&&/^[A-Za-z0-9_. -]+$/.test(x)&&x.trim().length>0&&new TextEncoder().encode(x).length<=256;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==(nativeQueryRename?4:3)||
           !["id","expected","name",...(nativeQueryRename?["definition_revision"]:[])].every(k=>Object.hasOwn(p,k))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
           !name(p.expected)||!name(p.name))return {status:"INVALID_INPUT"};
        if(nativeQueryRename&&(p.expected!==p.expected.trim()||p.name!==p.name.trim()||p.name===p.expected||typeof p.definition_revision!=="string"||!/^[a-f0-9]{64}$/.test(p.definition_revision)))return {status:"INVALID_INPUT"};
        queryRename={id:p.id,expected:p.expected.trim(),name:p.name.trim(),...(nativeQueryRename?{definition_revision:p.definition_revision}:{})};
      }else if(op.id==="system.timezone.update"){
        const p=parameters,keys=["expected_offset_minutes","utc_offset_minutes"];
        const nativeLags=[720,660,600,570,540,480,420,360,300,240,210,180,120,60,0,
          -60,-120,-180,-210,-240,-270,-300,-330,-345,-360,-390,-420,-480,-525,-540,-570,-585,
          -600,-630,-660,-720,-765,-780,-840];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||typeof p.utc_offset_minutes!=="number"||
           !nativeLags.includes(-p.utc_offset_minutes)||(p.expected_offset_minutes!==null&&
             !Number.isSafeInteger(p.expected_offset_minutes)))return {status:"INVALID_INPUT"};
        organizationSetting={setting:"lag",expected:p.expected_offset_minutes===null?null:-p.expected_offset_minutes,
          value:p.utc_offset_minutes===0?0:-p.utc_offset_minutes};
      }else if(op.id==="organization.ai_setting.update"){
        const p=parameters,keys=["setting","expected","value"];
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
           !keys.every(key=>Object.hasOwn(p,key))||!["enable_ai_investigator","enable_autosoc"].includes(p.setting)||
           typeof p.expected!=="boolean"||typeof p.value!=="boolean")return {status:"INVALID_INPUT"};
        organizationSetting={...p};
      }else if(op.id==="system.dhcp_lease_period.update"){
        const p=parameters;
        if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
           !Object.hasOwn(p,"expected")||!Object.hasOwn(p,"value")||!Number.isFinite(p.expected)||!Number.isFinite(p.value))
          return {status:"INVALID_INPUT"};
        leaseUpdate={expected:p.expected,value:p.value};
      }else if((op.id==="tenant.list"||["query.saved.list","alert.watcher.list"].includes(op.id)&&strictAthInventory||op.id==="case.list"&&strictSocInventory)&&parameters!==null&&!wholeRoster){
        const allowed=op.id==="case.list"?["selected_tenant_id","from_created_at","to_created_at","offset"]:["selected_tenant_id"];
        if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).some(k=>!allowed.includes(k))||
           !Object.hasOwn(parameters,"selected_tenant_id")||typeof parameters.selected_tenant_id!=="string"||
           !/^[A-Za-z0-9_-]{1,128}$/.test(parameters.selected_tenant_id)||
           ["all","all-tenants","all_tenants","root","root_tenant"].includes(parameters.selected_tenant_id.toLowerCase()))
          return {status:"INVALID_INPUT"};
        if(op.id==="case.list"){
          const now=Date.now(),defaulted=!Object.hasOwn(parameters,"from_created_at");
          const from=defaulted?now-86400000:parameters.from_created_at,to=defaulted?now:parameters.to_created_at;
          caseOffset=Object.hasOwn(parameters,"offset")?parameters.offset:0;
          if((defaulted&&caseOffset!==0)||defaulted===Object.hasOwn(parameters,"to_created_at")||!Number.isSafeInteger(from)||!Number.isSafeInteger(to)||
             from<0||from>to||to-from>31*86400000||to>now+60000||
             !Number.isSafeInteger(caseOffset)||caseOffset<0||caseOffset>100000)return {status:"INVALID_INPUT"};
          caseWindow={from_created_at:from,to_created_at:to,defaulted};
        }
      }else if(op.id!=="data.enrichment"&&parameters!==null&&!wholeRoster)return {status:"INVALID_INPUT"};
      if(location.origin!==origin) throw new Error("Wrong browser origin");
      let restrictedBuild=false;
      // Keep the final wire check independent of catalog-supplied paths.
      const recordRef=(id,index,family)=>{
        if(typeof id!=="string"||!/^[A-Za-z0-9_=-]{1,230}$/.test(id)||typeof index!=="string")return false;
        if(family==="ser"&&backingSer(index))return typeof parameters?.selected_tenant_id==="string";
        const prefix="aella-"+family+"-";
        return index.startsWith(prefix)&&/^\d{4}\.\d{2}\.\d{2}-/.test(index.slice(prefix.length))&&
          index.slice(prefix.length+11)===parameters.selected_tenant_id;
      };
      // Where the original event of an Alert is. The dated name says whose it is. A backing index of the product names no
      // tenant: there the record itself has to say it, and nothing of a record that does not is handed on.
      const originalPlace=index=>{
        if(typeof index!=="string"||index.length>256)return null;
        const dated=/^aella-(syslog|adr|maltrace|wineventlog|ade)-/.exec(index);
        if(dated)return {family:dated[1],backing:false};
        const backing=/^stellar-index-v1-(syslog|adr|maltrace|wineventlog|ade)-[A-Za-z0-9_-]{1,160}-\d{4}\.\d{2}\.\d{2}-\d{1,9}$/.exec(index);
        return backing?{family:backing[1],backing:true}:null;
      };
      const originalRef=ref=>originalEvents&&["soc.case.evidence","soc.alert.detail"].includes(scopedAlertRead)&&parameters.include_source===true&&
        typeof ref.id==="string"&&/^[A-Za-z0-9_=-]{1,230}$/.test(ref.id)&&originalPlace(ref.index)?.family===ref.family&&
        (originalPlace(ref.index).backing||recordRef(ref.id,ref.index,ref.family));
      const fetch=(url,options,ref,expectedPath)=>{
        // Only a call that was planned and carries its mark changes anything, whichever branch below would send it. These
        // POSTs only search.
        if(options.method!=="GET"&&nativeEffect===null&&!unmarkedWrites&&
           !["/api/asset_events","/api/queries/_test","/api/dashboard/chart-data",...(alertList?[op.path]:[])].includes(url))
          throw Error("Native write unavailable");
        // The search for the Alert list is one of two bodies to this one path, whatever else is asked.
        if(alertList&&options.method!=="GET"){
          if(url!==op.path||options.method!=="POST"||!alertList.bodies.some(body=>options.body===JSON.stringify(body))||restrictedBuild&&!allowScopedAlert||
             Object.keys(options.headers??{}).join()!=="Content-Type"||location.origin!==origin||options.redirect!=="error"||options.credentials!=="same-origin")
            throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
          return globalThis.fetch(url,options);
        }
        if(restrictedBuild&&allowScopedAth){
          const tenant=parameters.selected_tenant_id,write=options.method==="POST";
          const allowed=write?nativeCreation?.mode==="effect"&&url==="/api/alert_watchers"&&
              typeof nativeEffect==="string"&&nativeEffect.length>0&&options.headers?.["X-ISOC-Native-Effect"]===nativeEffect:
            options.method==="GET"&&!("body" in options)&&!("headers" in options)&&
            (["/auth/is_authenticated","/auth/getcurrentuser","/auth/build_hash","/api/tenants?fields=cust_name,cust_id",
              "/api/tenants/"+tenant,"/api/queries/"+parameters.query_id,"/api/alert_watchers?cust_id="+tenant].includes(url)||
             nativeCreation?.mode==="reconcile"&&url==="/api/alert_watchers/"+nativeCreation.assigned_id);
          if(!allowed||location.origin!==origin||options.redirect!=="error"||options.credentials!=="same-origin")
            throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
          return globalThis.fetch(url,options);
        }
        if(restrictedBuild&&allowScopedComment){
          const tenant=nativeCaseCommentPlan.tenant_id,detail="/api/cases/"+parameters.id;
          const allowed=options.method==="POST"?nativeCaseCommentPlan.mode==="effect"&&url===detail+"/comments"&&
              typeof nativeEffect==="string"&&nativeEffect.length>0&&options.headers?.["X-ISOC-Native-Effect"]===nativeEffect:
            options.method==="GET"&&!("body" in options)&&!("headers" in options)&&
            ["/auth/is_authenticated","/auth/getcurrentuser","/auth/build_hash","/api/tenants?fields=cust_name,cust_id",
             "/api/tenants/"+tenant,detail,detail+"/alerts",detail+"/comments"].includes(url);
          if(!allowed||location.origin!==origin||options.redirect!=="error"||options.credentials!=="same-origin")
            throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
          return globalThis.fetch(url,options);
        }
        if(restrictedBuild&&options.method!=="GET")throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
        if(restrictedBuild&&(allowScopedAlert||ref||url.startsWith("/api/getRecord/"))){
          const tenant=parameters?.selected_tenant_id;
          const detail="/api/cases/"+parameters?.id;
          const allowed=ref?
            ((ref.family==="ser"||["syslog","adr","maltrace"].includes(ref.family)&&scopedAlertRead==="soc.case.evidence"&&parameters.include_source===true)&&
            recordRef(ref.id,ref.index,ref.family)||originalRef(ref))&&url==="/api/getRecord/"+ref.index+"/"+ref.id:
            ["/auth/is_authenticated","/auth/getcurrentuser","/auth/build_hash","/api/tenants?fields=cust_name,cust_id",
             "/api/tenants/"+tenant].includes(url)||op.id==="case.detail"&&(url===detail||url===detail+"/alerts");
          if(!allowScopedAlert||!allowed||url!==expectedPath||location.origin!==origin||
             "body" in options||"headers" in options||options.redirect!=="error"||options.credentials!=="same-origin")
            throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
        }
        return globalThis.fetch(url,options);
      };
      // Who is signed in, on which build, and whose tenant it is are asked for once in a call that only reads, however many
      // reads it is made of. In between, the product itself says with 401 and 403 what no longer holds, and the call asks for
      // all of it again before it answers (`settleCallWindow`). A read that carries an effect never takes an answer from here.
      const known=callWindow!==null&&nativeEffect===null?callWindow.answers:null;
      const standing=path=>["/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser","/api/tenants?fields=cust_name,cust_id"].includes(path)||
        /^\/api\/tenants\/[A-Za-z0-9%_-]+$/u.test(path)?path:
        // The definitions of the whole organization, read anew for the second look a review takes at them.
        path==="/api/alert_watchers"?path+"#"+callWindow.round:null;
      const read=async(path,max,body=null,probe=false,ref=null)=>{
        const key=known&&body===null&&ref===null?standing(path):null;
        if(key===null)return ask(path,max,body,probe,ref);
        // Those that ask at the same time wait for one answer.
        const held=known.get(key),answer=held?await held.catch(()=>null):null;
        if(answer?.status===200)return answer;
        const asked=ask(path,max,body,probe,ref);
        known.set(key,asked);
        // Only an answer that holds is kept.
        asked.then(answer=>answer.status===200,()=>false).then(holds=>{if(!holds&&known.get(key)===asked)known.delete(key);});
        return asked;
      };
      const ask=async(path,max,body=null,probe=false,ref=null)=>{
        const manualRun=athManual!==null&&body!==null&&
          path==="/api/alert_watchers/run_playbook/"+encodeURIComponent(athManual.id);
        const draftPreview=parserDraft!==null&&body!==null&&path==="/api/connector-dl/api/v1/parsers/dryrun";
        const draftWrite=parserDraft!==null&&body!==null&&path.startsWith("/api/connector-dl/api/v1/parsers?");
        const draftFinalize=parserDraft?.id!==undefined&&body!==null&&
          path.startsWith("/api/connector-dl/api/v1/parsers/"+encodeURIComponent(parserDraft.id)+"?");
        const customActivation=approvedParserActivation!==null&&body!==null&&
          path.startsWith("/api/connector-dl/api/v1/parsers/"+encodeURIComponent(approvedParserActivation.id)+"?");
        const parserBulk=builtinParserActivation!==null&&body!==null&&
          path.startsWith("/api/connector-dl/api/v1/parsers/bulk?");
        const createObject=draftWrite||body!==null&&((caseCreate!==null&&path==="/api/cases")||(caseComment!==null&&path==="/api/cases/"+encodeURIComponent(caseComment.id)+"/comments")||(emailRecipient!==null&&path==="/api/alert_recipients")||(op.id==="traffic.group.create"&&trafficGroup!==null&&path==="/api/traffic_filter_tags")||(trafficApplication!==null&&path==="/api/user_apps")||(op.id==="detection.profile.create"&&detectionProfile!==null&&path==="/api/dms/profile")||(clusterHealthRule!==null&&path==="/api/rules?cust_id=all-tenants")||(logFilter!==null&&path==="/api/logfwd_filters")||(reportSchedule!==null&&path==="/api/report-configs")||(queryCreate!==null&&path==="/api/queries")||(dashboardCreate!==null&&path==="/api/custom_objects/dashboard")||(chartCreate!==null&&path==="/api/custom_objects/chart")||(viewClone!==null&&!viewClone.rename&&path==="/api/view_configs")||(athCreate!==null&&athCreate.id===null&&path==="/api/alert_watchers")||(sensorProfileCreate!==null&&path==="/api/sifter_policies")||(watchlist!==null&&path==="/api/lookups")||(receiverCreate!==null&&path==="/api/receivers")||(logSource!==null&&path==="/api/logfwd_ingestion_ports"));
        if(body!==null&&path!=="/api/asset_events"&&!(alertList!==null&&path===op.path)&&!((savedQueryTest!==null||syslogVerification!==null)&&path==="/api/queries/_test")&&!createObject&&!parserBulk&&!manualRun&&!draftPreview&&!draftFinalize&&!customActivation&&
           !(counterRender!==null&&path==="/api/dashboard/chart-data"))throw Error("Unsupported request body");
        const controller=new AbortController();
        const timer=setTimeout(()=>controller.abort(),manualRun||draftPreview?65000:alertList&&body!==null?25000:8000);
        try {
          const r=await fetch(path,{method:body===null?"GET":parserBulk||draftFinalize||customActivation?"PUT":"POST",credentials:"same-origin",redirect:probe?"manual":"error",cache:"no-store",signal:controller.signal,...(body===null?{}:{headers:{"Content-Type":"application/json",...(nativeEffect&&((dashboardCreate!==null&&path==="/api/custom_objects/dashboard")||
            (chartCreate!==null&&path==="/api/custom_objects/chart")||
            (caseComment!==null&&caseComment.comment_id===undefined&&path==="/api/cases/"+encodeURIComponent(caseComment.id)+"/comments")||
            (watchlist!==null&&path==="/api/lookups")||
            (sensorProfileCreate!==null&&path==="/api/sifter_policies")||
            (op.id==="detection.profile.create"&&path==="/api/dms/profile")||parserBulk||
            (logSource!==null&&path==="/api/logfwd_ingestion_ports")||
            (op.id==="ath.definition.create"&&path==="/api/alert_watchers")||(manualRun&&nativeManualEffect!==null)||
            (logFilter!==null&&path==="/api/logfwd_filters")||
            (op.id==="traffic.group.create"&&trafficGroup!==null&&path==="/api/traffic_filter_tags")||
            (trafficApplication!==null&&path==="/api/user_apps")||
            (queryCreate!==null&&path==="/api/queries")||
            (caseCreate!==null&&path==="/api/cases")||
            (viewClone!==null&&!viewClone.rename&&path==="/api/view_configs"))?
            {"X-ISOC-Native-Effect":nativeEffect}:{})},body:JSON.stringify(body)})},ref,path).catch(error=>{if(probe)throw new Error("Native upstream unavailable");throw error;});
          if(createObject&&[400,409,422].includes(r.status)){
            // The product did not take the request. What it says about it goes to whoever sent it, shortened, once the object
            // was read again and is as it was.
            const text=(await r.text().catch(()=>"")).slice(0,65536);
            let said;
            try{
              const told=JSON.parse(text);
              said=["message","error","errors","detail","details","data"].map(k=>told?.[k]).filter(v=>v!==undefined&&v!==null&&v!=="");
            }catch{said=[];}
            return {status:r.status,refusal:[...new Set(said.map(v=>typeof v==="string"?v:JSON.stringify(v)))].join("; ")
              .replace(/[\x00-\x1f\x7f-\x9f]+/gu," ").slice(0,300)};
          }
          if(r.status!==200&&!((createObject||alertList!==null&&body!==null)&&r.status===201)){
            // Once a status is known, a broken response body cannot change that verdict.
            try{await r.body?.cancel();}catch(error){if(!probe)throw error;}
            return {status:r.status};
          }
          if(!r.headers.get("content-type")?.toLowerCase().includes("application/json")) throw new Error("Invalid response type");
          const reader=r.body.getReader();
          const decoder=new TextDecoder("utf-8",{fatal:true});
          let length=0,text="";
          try {
            for(;;){
              const {done,value}=await reader.read().catch(error=>{
                if(probe&&error?.name==="TypeError")throw new Error("Native upstream unavailable");
                throw error;
              });
              if(done) break;
              length+=value.length;
              if(length>max){await reader.cancel();throw new Error("Response too large");}
              text+=decoder.decode(value,{stream:true});
            }
            text+=decoder.decode();
            return {status:r.status,body:JSON.parse(text)};
          }finally{reader.releaseLock();}
        }catch(error){
          controller.abort();
          if(probe&&error?.name==="AbortError")throw new Error("Native upstream unavailable");
          throw error;
        }finally{clearTimeout(timer);}
      };
      const identityProbe=["auth.status","user.current"].includes(op.id);
      const build=await read("/auth/build_hash",65536,null,identityProbe);
      const value=build.body?.data;
      if(build.status>=500) throw new Error("Native upstream unavailable");
      if(build.status!==200||typeof value!=="string"||!value||value.length>4096) throw new Error("Build unavailable");
      const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))))
        .map(x=>x.toString(16).padStart(2,"0")).join("");
      // The approvals come from the trusted process, which takes them from its own data and never from a call.
      const approval=(Array.isArray(approvedBuilds)?approvedBuilds:[]).find(entry=>entry?.build_sha256===hash&&
        Array.isArray(entry.origins)&&(entry.origins.length===0||origin===location.origin&&entry.origins.includes(origin)));
      const unrestricted=approval?.effects==="all";
      const scoped=unrestricted?undefined:approval;
      const policy=scoped?.scoped_alert_get;
      const allowScopedAlert=strictSocInventory===true&&field==="trusted_binding"&&
        Object.hasOwn(parameters??{},"selected_tenant_id")&&policy?.paths?.length===2&&policy.paths[0]==="/api/cases/{caseId}/alerts"&&
        policy.paths[1]==="/api/getRecord/{index}/{id}"&&
        policy.operations.includes(scopedAlertRead)&&(
          (scopedAlertRead==="soc.alert.detail"&&op.id==="alert.detail"&&op.method==="POST")||
          (scopedAlertRead==="soc.alert.list"&&op.id==="alert.list"&&op.method==="POST"&&policy.search===op.path)||
          (["soc.case.inventory","soc.case.evidence"].includes(scopedAlertRead)&&op.id==="case.detail"&&
           op.method==="GET"&&parameters.include_alerts===true&&
           (scopedAlertRead==="soc.case.evidence"||parameters.include_source!==true)));
      const approvedReadBuild=Array.isArray(scoped?.effects)&&scoped.effects.includes("read");
      // One exact effect: create an inactive ATH with one Custom Alert action in the
      // selected tenant. The request shape is the one the product UI of this build sends.
      const athPolicy=scoped?.scoped_ath_create;
      const allowScopedAth=approvedReadBuild&&op.id==="ath.definition.create"&&op.method==="POST"&&op.path==="/api/alert_watchers"&&
        field==="trusted_binding"&&athPolicy?.path==="/api/alert_watchers"&&athPolicy.method==="POST"&&
        Object.hasOwn(parameters??{},"selected_tenant_id")&&Object.hasOwn(parameters,"alert")&&
        (nativeCreationInspection===true&&nativePlan===true&&!nativeEffect||nativeCreation!==null)&&!nativeManualInspection&&
        !nativeManualEffect&&!nativeCaseCommentPlan&&!nativeAthReconcile;
      // One exact effect: one comment that names an admitted analysis, on one Case of the
      // selected tenant. A comment without that evidence, or an edit of one, stays closed.
      const commentPolicy=scoped?.scoped_case_comment;
      const commentApproved=approvedReadBuild&&commentPolicy?.path==="/api/cases/{caseId}/comments"&&commentPolicy.method==="POST";
      const allowScopedComment=commentApproved&&op.id==="case.comment.create"&&op.method==="POST"&&op.path==="/api/cases"&&
        field==="trusted_binding"&&nativeCaseCommentPlan!==null&&/^[0-9a-f]{24}$/.test(parameters?.id)&&
        Object.keys(parameters).length===2&&Object.hasOwn(parameters,"comment")&&
        !nativePlan&&!nativeCreationInspection&&!nativeCreation&&!nativeManualInspection&&!nativeManualEffect&&!nativeAthReconcile;
      // What an ATH did in its last runs is read with GETs alone, for the tenants it is approved for.
      // The sign-in checks around it name no tenant and tell nothing of one.
      const history=scoped?.scoped_ath_history,historyOffered=approvedReadBuild&&history?.path==="/api/watch_status"&&history.method==="GET";
      const historyApproved=historyOffered&&typeof parameters?.selected_tenant_id==="string"&&(history.tenants===null||history.tenants.includes(parameters.selected_tenant_id));
      const readOnly=approvedReadBuild&&
        (!requiresAllEffects||requiresAllEffects==="case.comment"&&commentApproved||requiresAllEffects==="ath.history"&&(historyApproved||historyOffered&&!Object.hasOwn(parameters??{},"selected_tenant_id")))&&(op.method==="GET"||allowScopedAlert)&&op.id!=="connector.ad.test"&&
        (!Object.hasOwn(parameters??{},"desired_active")||historyApproved&&op.id==="alert.watcher.detail"&&nativeDefinitionRead)&&!nativePlan&&!nativeEffect&&!nativeCreationInspection&&
        !nativeManualInspection&&!nativeManualEffect&&!nativeCaseCommentPlan&&!nativeAthReconcile;
      if(!unrestricted&&!approvedReadBuild)throw new Error("Unsupported product build");
      if(approvedReadBuild&&!readOnly&&!allowScopedAth&&!allowScopedComment)throw new Error("OPERATION_UNAVAILABLE_ON_BUILD");
      restrictedBuild=readOnly||allowScopedAth||allowScopedComment;
      if(restrictedBuild&&allowScopedAlert&&op.id!=="alert.list"&&(op.id==="case.detail"?
        !/^[0-9a-f]{24}$/.test(parameters.id):!recordRef(parameters.id,parameters.index,"ser")))
        return {status:"INVALID_INPUT"};
      // The reads of one Alert or Case page begin with the session and the person side by side.
      const early=restrictedBuild&&allowScopedAlert?read("/auth/getcurrentuser",262144):null;
      early?.catch(()=>{});
      const auth=await read("/auth/is_authenticated",65536,null,identityProbe);
      if(auth.status>=500) throw new Error("Native upstream unavailable");
      if(auth.status!==200||typeof auth.body?.isAuthenticated!=="boolean") throw new Error("Invalid native auth state");
      const authenticated=auth.body.isAuthenticated;
      if(["system.version","system.info","tenant.list","tenant.rbac.inventory","organization.ai_setting.update","system.timezone.update","asset.tags.read","asset.tags.update","tip.feed.enable","tip.feed.status","recipient.email.create","recipient.email.timezone.update","log_filter.create","log_filter.rename","traffic.application.create","traffic.application.update","traffic.group.create","traffic.group.update","traffic.application.list","traffic.group.list","detection.profile.create","detection.profile.assign_tenants","detection.alert_suppression.update","detection.profile.rename","detection.preference.update","auto_triage.rename","system_action.cluster_health.create","system_action.rule.description.update","connector.list","connector.activate","connector.ad.test","connector.filters.update","connector.ad.interval.update","receiver.list","receiver.detail","receiver.create","receiver.endpoint.update","parser.list","parser.builtin.activate","parser.modular.draft.create","parser.modular.draft.finalize","parser.modular.activate","ingestion.port.list","ingestion.syslog.verify","ingestion.syslog.errors","log_source.create","log_source.parser.update","log_source.addresses.add","enrichment.log_source_metadata.upsert","query.saved.list","query.saved.detail","query.saved.test","ath.query.preview","query.saved.rename","query.saved.create","dashboard.custom.create","dashboard.custom.detail","dashboard.custom.list","dashboard.custom.list","dashboard.custom.rename","dashboard.custom.move_chart","chart.text.create","chart.counter.create","dashboard.counter.render","alert.watcher.list","alert.watcher.detail","ath.run.history","ath.run.manual","ath.definition.create","ath.definition.schedule","ids.custom.exists","case.list","case.detail","case.rename","case.status.update","case.comment.create","case.comment.update","case.create","report.config.list","report.schedule.create","report.schedule.reschedule","report.schedule.change_day","detection.list","alert.view_filter.list","alert.view_filter.clone","alert.view_filter.rename","sensor.record","sensor.profile.assigned","sensor.profile.list","sensor.profile.assign","sensor.profile.create","sensor.profile.clone","sensor.profile.buffering.update","sensor.profile.network_tuning.update","sensor.profile.traffic_filter.update","sensor.profile.forwarding.update","sensor.profile.log_forwarder.update","sensor.profile.log_filters.update","sensor.ids.networks.update","sensor.ids.networks.read","watchlist.create","watchlist.rename","watchlist.values.update","watchlist.list","watchlist.detail","system.cluster_health","storage.external.list","system.dhcp_lease_period","system.dhcp_lease_period.update","system.notification.settings","system.notification.flag.update","system.notification.recipients.update","sensor.profile.defaults","sensor.profile.template.default","license.phishing_usage","license.overview","user.preferences","alert.list","event.recent","event.search","event.count_by_minute","alert.detail","data.enrichment","enrichment.private_ip.add","enrichment.dns_tracking.add","enrichment.custom_geo.create","enrichment.custom_geo.coordinates.update"].includes(op.id)){
        if(denial||field!=="trusted_binding"||typeof expected!=="string"||!expected||expected.length>256||
           /[\s/\x00-\x1f\x7f]/u.test(expected)||typeof binding!=="string"||! /^[a-f0-9]{64}$/.test(binding))
          throw Error("Existing native identity required");
        if(!authenticated)return {status:"AUTH_REQUIRED"};
        let scopedTenant=null,scopedOrganization=null,nativeRole=null,nativeUserId=null,tipAvailable=false,nativeSuperAdmin=false,explicitOrganization=false;
        const sameIdentity=async(asked=null)=>{
          const r=await(asked??read("/auth/getcurrentuser",262144)),d=r.body?.data;
          if(r.status!==200||!d||d.name!==expected||typeof d.user_id!=="string"||!d.user_id||d.user_id.length>256||
             !["root","partner","tenant"].includes(d.user_role))return false;
          const scope=[d.org_id,d.cust_id];
          if(scope.some(v=>v!==undefined&&v!==null&&(typeof v!=="string"||v.length>256)))return false;
          const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
            new TextEncoder().encode(JSON.stringify([d.user_id,d.name,d.user_role,...scope.map(v=>v??null)])))))
            .map(x=>x.toString(16).padStart(2,"0")).join("");
          if(hash!==binding)return false;
          nativeRole=d.user_role;
          nativeSuperAdmin=d.user_role==="root"&&[d.profile_info?.name,d.profile_info?.template].includes("super_admin");
          tipAvailable=d.feature_flags?.enableTIP2===true;
          nativeUserId=d.user_id;
          explicitOrganization=typeof d.org_id==="string"&&d.org_id.trim().length>0;
          scopedOrganization=d.org_id||"default-organization";
          scopedTenant=d.user_role==="tenant"&&typeof d.cust_id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(d.cust_id)?d.cust_id:null;
          return true;
        };
        if(!await sameIdentity(early))return {status:"AUTH_REQUIRED"};
        if(nativeIngestionScope!==null){
          const scope=nativeIngestionScope;
          if(!["sensor.profile.assigned","ingestion.syslog.verify","ingestion.syslog.errors"].includes(op.id)||
             !scope||Object.getPrototypeOf(scope)!==Object.prototype||Reflect.ownKeys(scope).length!==3)
            return {status:"INVALID_INPUT"};
          if(!explicitOrganization||!scopedTenant||scope.tenant_id!==scopedTenant||scope.organization_id!==scopedOrganization)
            return {status:"FORBIDDEN"};
          if(scope.build_revision!==hash)return {status:"REVISION_CHANGED"};
        }
        // Invocation-local selection; never change the account-bound scope.
        const selectedQuery=strictAthInventory&&["query.saved.list","query.saved.detail"].includes(op.id)&&Object.hasOwn(parameters??{},"selected_tenant_id");
        const selectedCase=strictSocInventory&&["case.list","case.detail"].includes(op.id)&&Object.hasOwn(parameters??{},"selected_tenant_id");
        const selectedWatcher=strictAthInventory&&["alert.watcher.list","alert.watcher.detail"].includes(op.id)&&Object.hasOwn(parameters??{},"selected_tenant_id");
        const selectedEvent=strictSocInventory&&["event.search","alert.detail","alert.list"].includes(op.id)&&Object.hasOwn(parameters??{},"selected_tenant_id");
        const selected=selectedQuery||selectedCase||selectedWatcher||selectedEvent?parameters.selected_tenant_id:null;
        const parseRoster=r=>{
          if(r.status===401)return {status:"AUTH_REQUIRED"};
          if(r.status===403)return {status:"FORBIDDEN"};
          const d=r.body?.data;
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          // Whether one tenant is on it is asked of the whole roster, however many tenants the product has. Its size is
          // bounded by the bytes that are read of it.
          const rows=[],seen=new Set();let rootSeen=false;
          for(const row of d){
            // The empty root sentinel counts toward the input limit, never membership.
            if(row?.cust_name==="root_tenant"){
              if(row.cust_id!==""||Object.getPrototypeOf(row)!==Object.prototype||
                 Reflect.ownKeys(row).length!==2||!Object.hasOwn(row,"cust_id")||
                 !Object.hasOwn(row,"cust_name")||rootSeen)return {status:"UPSTREAM_ERROR"};
              rootSeen=true;
              continue;
            }
            if(!row||typeof row.cust_id!=="string"||! /^[A-Za-z0-9_-]{1,128}$/.test(row.cust_id)||
              typeof row.cust_name!=="string"||!row.cust_name||new TextEncoder().encode(row.cust_name).length>256||
              /[\x00-\x1f\x7f-\x9f]/u.test(row.cust_name)||seen.has(row.cust_id))return {status:"UPSTREAM_ERROR"};
            seen.add(row.cust_id);rows.push({cust_id:row.cust_id,cust_name:row.cust_name});
          }
          return {status:"OK",rows,seen};
        };
        // `asked` holds the answers to build, roster and owner when they were asked for together (`askRoster`); whoever asked
        // checks the person after all of them.
        const askRoster=tenant=>[read("/auth/build_hash",65536),read("/api/tenants?fields=cust_name,cust_id",rosterBytes),
          read("/api/tenants/"+encodeURIComponent(tenant),262144)];
        const selectedRoster=async(tenant=selected,verifyOwner=selectedCase||selectedEvent,asked=null)=>{
          if(restrictedBuild&&allowScopedAlert&&(await(asked?.[0]??read("/auth/build_hash",65536))).body?.data!==value)
            return {status:"UNSUPPORTED_BUILD"};
          const roster=parseRoster(await(asked?.[1]??read("/api/tenants?fields=cust_name,cust_id",rosterBytes)));
          if(!asked&&!await sameIdentity())return {status:"AUTH_REQUIRED"};
          if(roster.status!=="OK")return {status:roster.status};
          if(!roster.seen.has(tenant))return {status:"NOT_OBSERVED"};
          // Root roster membership is discovery, not proof of organization
          // ownership. The exact tenant detail GET is already witnessed.
          // Check before the SOC read and again before returning its result.
          if(verifyOwner){
            const owner=await(asked?.[2]??read("/api/tenants/"+encodeURIComponent(tenant),262144));
            if(!asked&&!await sameIdentity()||owner.status===401)return {status:"AUTH_REQUIRED"};
            if(owner.status===403)return {status:"FORBIDDEN"};
            if(owner.status===404)return {status:"NOT_OBSERVED"};
            if(owner.status!==200||owner.body?.data?.cust_id!==tenant)return {status:"UPSTREAM_ERROR"};
            if(owner.body.data.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
          }
          return {status:"OK"};
        };
        const projectSelectedQueries=async rows=>{
          if(!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
          if(rows.length>1000)return {status:"LIMIT_EXCEEDED"};
          const items=[],seen=new Set();
          let ownerVerified=false;
          for(const row of rows){
            if(!row||![selected,"all-tenants"].includes(row.cust_id))
              return {status:"FORBIDDEN"};
            if(row.org_id!==scopedOrganization){
              if(row.org_id!==undefined||row.cust_id!==selected)return {status:"FORBIDDEN"};
              if(!ownerVerified){
                const owner=await read("/api/tenants/"+encodeURIComponent(selected),262144);
                if(!await sameIdentity()||owner.status===401)return {status:"AUTH_REQUIRED"};
                if(owner.status===403)return {status:"FORBIDDEN"};
                if(owner.status===404)return {status:"NOT_OBSERVED"};
                if(owner.status!==200||owner.body?.data?.cust_id!==selected)return {status:"UPSTREAM_ERROR"};
                if(owner.body.data.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
                ownerVerified=true;
              }
            }
            if(row.type!=="query"||typeof row.id!=="string"||! /^[A-Za-z0-9_-]{1,128}$/.test(row.id)||
               seen.has(row.id)||typeof row.name!=="string"||!row.name.trim()||
               new TextEncoder().encode(row.name).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(row.name))
              return {status:"UPSTREAM_ERROR"};
            seen.add(row.id);
            items.push({id:row.id,name:row.name,scope:row.cust_id===selected?"selected":"shared"});
          }
          return {status:"OK",items};
        };
        const nativeConditions=(d,selectedDefinition=false)=>{
          const text=(v,max)=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=max&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          const only=(v,keys)=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype&&
            Object.keys(v).length===keys.length&&keys.every(key=>Object.hasOwn(v,key));
          if(d.metadata?.legacy===true||d.metadata?.expressions!=null||d.expressions!=null||
             ["aggregations","data"].some(k=>d[k]!=null&&!only(d[k],[])&&
               !(selectedDefinition&&k==="data"&&only(d[k],["description"])&&typeof d[k].description==="string"&&
                 new TextEncoder().encode(d[k].description).length<=4096))||
             (d.data_source!==undefined&&(!Array.isArray(d.data_source)||d.data_source.length!==1||d.data_source[0]!=="aella-ser-*")))
            return null;
          const group=d.conditions;
          const flat=selectedDefinition&&group?.modifier==="and";
          if(!only(group,["modifier","conditions"])||(!flat&&group.modifier!=="or")||!Array.isArray(group.conditions)||
             !group.conditions.length||group.conditions.length>(flat?1024:128))return null;
          let count=0;
          for(const branch of flat?[group]:group.conditions){
            if(!only(branch,["modifier","conditions"])||branch.modifier!=="and"||!Array.isArray(branch.conditions)||
               !branch.conditions.length||(count+=branch.conditions.length)>1024)return null;
            for(const leaf of branch.conditions){
              const extended=selectedDefinition&&Object.hasOwn(leaf??{},"caseSensitive");
              if(!only(leaf,["field","type","op","value",...(extended?["caseSensitive"]:[])])||
                 (extended&&typeof leaf.caseSensitive!=="boolean")||!text(leaf.field,256)||!text(leaf.type,64)||!text(leaf.op,64)||
                 !Array.isArray(leaf.value)||leaf.value.length>64||!leaf.value.every(v=>text(v,256)||typeof v==="boolean"||
                   typeof v==="number"&&Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER))
                return null;
            }
          }
          return group;
        };
        const definitionCanonical=value=>Array.isArray(value)?value.map(definitionCanonical):value&&typeof value==="object"?
          Object.fromEntries(Object.keys(value).sort().map(key=>[key,definitionCanonical(value[key])])):value;
        const definitionDigest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
          new TextEncoder().encode(JSON.stringify(definitionCanonical(value)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
        if(selected){
          // Root wire contract witnessed. Other roles retain existing strict paths.
          if(nativeRole!=="root"||!explicitOrganization)return {status:"FORBIDDEN"};
          const membership=await selectedRoster();
          if(membership.status!=="OK")return membership;
        }
        if(selectedWatcher){
          // Root-wide watcher list: project only explicit, narrowly understood
          // assignments. A storage ID is a discovery handle, never a URL segment.
          const logical=v=>typeof v==="string"&&/^[A-Za-z0-9][A-Za-z0-9 _-]{0,127}$/u.test(v)&&v===v.trim();
          const ident=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(v);
          const project=rows=>{
            if(!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
            const ids=new Set(),names=new Set(),items=[],matched=new Map();
            for(const row of rows){
              if(!row||!ident(row.cust_id)||typeof row._id!=="string"||!/^[a-f0-9]{24}$/.test(row._id)||
                 ids.has(row._id)||typeof row.id!=="string"||!row.id||names.has(row.id))
                return {status:"UPSTREAM_ERROR"};
              ids.add(row._id);names.add(row.id);
              if(![selected,"all-tenants"].includes(row.cust_id))continue;
              if(row.org_id!==undefined&&row.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
              // Do not infer group membership, multiple assignments or dynamic
              // per-tenant execution. Only the explicitly witnessed simple shapes.
              if(!Array.isArray(row.tenants)||!Array.isArray(row.tenant_grps)||typeof row.per_tenant!=="boolean")
                return {status:"UPSTREAM_ERROR"};
              if(row.tenant_grps.length||row.per_tenant||row.tenants.length!==1||
                 row.tenants[0]!==row.cust_id)continue;
              if(!logical(row.id)||typeof row.name!=="string"||!row.name.trim()||
                 new TextEncoder().encode(row.name).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(row.name)||
                 typeof row.active!=="boolean")return {status:"UPSTREAM_ERROR"};
              const item={id:row._id,logical_id:row.id,name:row.name,active:row.active,
                scope:row.cust_id===selected?"selected":"shared",organization_evidence:row.org_id===undefined?"not_returned":"matched"};
              items.push(item);matched.set(row._id,item);
            }
            // What one tenant has is limited, and not what all the others have beside it.
            return items.length>1000?{status:"LIMIT_EXCEEDED"}:{status:"OK",items,matched};
          };
          const check=async r=>{
            const after=await read("/auth/is_authenticated",65536);
            if(after.status!==200||after.body?.isAuthenticated!==true||!await sameIdentity()||r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            return {status:r.status===200?"OK":"UPSTREAM_ERROR"};
          };
          // Root inventory includes full definitions across tenants; the witnessed
          // POC APAC response exceeds the per-definition 256 KiB budget.
          // It grows with every other tenant of the organization, is read once per call and never leaves the page: its
          // bound is only there for the memory of the page. Unselected definitions and partial authority are never returned.
          let list;
          try{list=await read("/api/alert_watchers",16777216);}
          catch(error){if(error?.message==="Response too large")return {status:"LIMIT_EXCEEDED"};throw error;}
          const listed=await check(list);
          if(listed.status!=="OK")return listed;
          const projected=project(list.body?.data);
          if(projected.status!=="OK")return {status:projected.status};
          let items=projected.items;
          const lifecycle=detailId&&nativeDefinitionRead;
          let lifecycleData=null;
          if(detailId){
            const witness=projected.matched.get(detailId);
            if(!witness)return {status:"NOT_OBSERVED"};
            const detail=await read("/api/alert_watchers/"+encodeURIComponent(witness.logical_id),262144);
            const checked=await check(detail);
            if(checked.status!=="OK")return checked;
            const result=project([detail.body?.data]);
            if(result.status!=="OK")return {status:result.status};
            const item=result.matched.get(detailId);
            if(!item||JSON.stringify(item)!==JSON.stringify(witness))return {status:"REVISION_CHANGED"};
            items=[item];
            if(lifecycle){
              const row=detail.body.data;
              const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
                Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
              const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
                new TextEncoder().encode(JSON.stringify(canonical(value)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
              const definition_revision=await digest(row);
              if(Object.hasOwn(parameters,"expected_revision")&&parameters.expected_revision!==definition_revision)
                return {status:"REVISION_CHANGED"};
              const listedRow=list.body.data.find(r=>r._id===detailId);
              // Compare the configuration evidence where the list contains it;
              // exact full-detail revisions are compared again after query reads.
              for(const key of ["conf","query_ids","default","recipients","custom_sec_events"])
                if(Object.hasOwn(listedRow,key)&&JSON.stringify(canonical(listedRow[key]))!==JSON.stringify(canonical(row[key])))
                  return {status:"REVISION_CHANGED"};
              if(typeof row.conf!=="string"||!Array.isArray(row.query_ids)||!row.query_ids.every(ident)||
                 new Set(row.query_ids).size!==row.query_ids.length)return {status:"NOT_OBSERVED"};
              if(row.query_ids.length>16)return {status:"LIMIT_EXCEEDED"};
              let conf;
              try{conf=JSON.parse(row.conf);}catch{return {status:"NOT_OBSERVED"};}
              if(!conf||Object.getPrototypeOf(conf)!==Object.prototype)return {status:"NOT_OBSERVED"};
              const query_id=conf?.input?.search?.reference,interval_minutes=conf?.metadata?.interval?.value,
                minimum_hits=conf?.condition?.compare?.["ctx.payload.hits.total.value"]?.gte;
              const simple=row.default!==true&&["recipients","custom_sec_events"].every(k=>row[k]===undefined||Array.isArray(row[k])&&!row[k].length)&&
                ident(query_id)&&[interval_minutes,minimum_hits].every(v=>Number.isSafeInteger(v)&&v>0)&&
                row.query_ids.length===1&&row.query_ids[0]===query_id&&
                JSON.stringify(canonical(conf))===JSON.stringify(canonical(athDefinition(row.name,query_id,interval_minutes,minimum_hits)));
              // The actual DP default playbook has a top-level always condition
              // and separate action-local predicates. Preserve that distinction
              // as read-only structural evidence, never as a write template.
              const actionShape=()=>{
                const plain=v=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype;
                const exact=(v,keys)=>plain(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
                const interval=conf?.trigger?.schedule?.interval;
                if(typeof row.default!=="boolean"||!exact(conf.condition,["always"])||!exact(conf.condition.always,[])||
                  typeof interval!=="string"||!/^[1-9][0-9]{0,14}m$/.test(interval)||
                  !plain(conf.actions)||!plain(conf.metadata)||typeof conf.metadata.conditions!=="string"||
                  typeof conf.metadata.aggs!=="string")return null;
                let conditions,aggs;
                try{conditions=JSON.parse(conf.metadata.conditions);aggs=JSON.parse(conf.metadata.aggs);}catch{return null;}
                const actions=Object.values(conf.actions);
                if(!plain(conditions)||!Array.isArray(aggs)||actions.length<1||actions.length>64||
                  Object.keys(conditions).length>64||aggs.length>64||!actions.every(plain))return null;
                const thresholds=[];
                for(const action of actions){
                  const c=action.condition;
                  if(exact(c,["compare"])&&exact(c.compare,["ctx.payload.hits.total.value"])&&
                    exact(c.compare["ctx.payload.hits.total.value"],["gte"])){
                    const n=c.compare["ctx.payload.hits.total.value"].gte;
                    if(Number.isSafeInteger(n)&&n>0)thresholds.push(n);
                  }
                }
                return {layout:"action_local_conditions",default_definition:row.default,
                  interval_minutes:Number(interval.slice(0,-1)),calculation_count:aggs.length,
                  condition_count:Object.keys(conditions).length,action_count:actions.length,
                  email_action_count:actions.filter(a=>plain(a.email)).length,
                  action_condition_count:actions.filter(a=>plain(a.condition)).length,
                  total_hits_gte:thresholds.sort((a,b)=>a-b),semantics:"unverified"};
              };
              // Actual tenant-owned Custom Alert definitions differ from the
              // shared default: generated logical ID, reference-only search,
              // absent default flag, named condition, event + deduplication.
              // Project only the witnessed single-action contract; never
              // export scripts or infer permission to create/run the watcher.
              const customAlertShape=()=>{
                const plain=v=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype;
                const exact=(v,keys)=>plain(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
                const positive=v=>Number.isSafeInteger(v)&&v>0;
                const bounded=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
                const interval=conf?.trigger?.schedule?.interval,metadata=conf?.metadata,search=conf?.input?.search;
                if(item.scope!=="selected"||item.organization_evidence!=="matched"||
                   (row.default!==undefined&&row.default!==false)||!Array.isArray(row.recipients)||row.recipients.length||
                   !Array.isArray(row.custom_sec_events)||row.custom_sec_events.length!==1||
                   !/^custom_[a-z0-9_]{1,121}$/.test(row.custom_sec_events[0])||
                   !ident(query_id)||row.query_ids.length!==1||row.query_ids[0]!==query_id||
                   typeof interval!=="string"||!/^[1-9][0-9]{0,14}m$/.test(interval)||!bounded(conf.trigger.timezone)||
                   !exact(conf.condition,["always"])||!exact(conf.condition.always,[])||
                   !exact(search,["reference","time_range","indices","aggs"])||
                   !Array.isArray(search.indices)||search.indices.length<1||search.indices.length>8||
                   new Set(search.indices).size!==search.indices.length||!search.indices.every(v=>typeof v==="string"&&/^aella-[a-z0-9_]{2,32}-\*$/.test(v))||!exact(search.aggs,[])||
                   JSON.stringify(canonical(search.time_range))!==JSON.stringify(canonical({range:{write_time:{
                     gte:"{{ctx.trigger.scheduled_time}}||-"+interval,lte:"{{ctx.trigger.scheduled_time}}"}}}))||
                   !plain(metadata)||metadata.query_id!==query_id||metadata.interval?.type!=="m"||metadata.interval?.value!==Number(interval.slice(0,-1))||
                   !plain(conf.actions)||Object.keys(conf.actions).length!==1||!plain(metadata.actions)||
                   !exact(metadata.additionalExtractedFields,[])||metadata.firewall!=="[]"||metadata.slack!=="[]")return null;
                let conditions,aggs;
                try{conditions=JSON.parse(metadata.conditions);aggs=JSON.parse(metadata.aggs);}catch{return null;}
                if(!plain(conditions)||Object.keys(conditions).length!==1||!Array.isArray(aggs)||aggs.length)return null;
                const [actionId,action]=Object.entries(conf.actions)[0],predicate=Object.values(conditions)[0];
                if(!ident(actionId)||!exact(metadata.actions,[actionId])||!plain(predicate)||!bounded(predicate.name)||
                   metadata.actions[actionId]!==predicate.name||predicate.type!=="compare_value"||
                   predicate.condition_value_path!=="hits.total.value"||predicate.input_comparator!=="gte"||
                   !["number","long"].includes(predicate.input_value_type)||!positive(predicate.input_value)||
                   !exact(action,["condition","event","deduplication","transform"])||
                   !exact(action.condition,["compare"])||!exact(action.condition.compare,["ctx.payload.hits.total.value"])||
                   !exact(action.condition.compare["ctx.payload.hits.total.value"],["gte"])||
                   action.condition.compare["ctx.payload.hits.total.value"].gte!==predicate.input_value||
                   !plain(action.transform?.script)||typeof action.transform.script.source!=="string")return null;
                const e=action.event,d=action.deduplication;
                if(!exact(e,["name","event_combine","event_fidelity","event_severity","event_source"])||
                   e.name!==row.custom_sec_events[0]||e.event_source!=="playbook"||typeof e.event_combine!=="boolean"||
                   !positive(e.event_fidelity)||!positive(e.event_severity)||
                   !exact(d,["deduplicate","default_config","time_window","add_to_incident","whitelist_fields"])||
                   !["deduplicate","default_config","add_to_incident"].every(k=>typeof d[k]==="boolean")||
                   typeof d.time_window!=="string"||!/^[1-9][0-9]{0,14}m$/.test(d.time_window)||
                   !Array.isArray(d.whitelist_fields)||d.whitelist_fields.length!==0)return null;
                return {layout:"custom_alert_action_local",default_definition:row.default===false?false:"not_returned",
                  interval_minutes:Number(interval.slice(0,-1)),calculation_count:0,condition_count:1,action_count:1,
                  email_action_count:0,action_condition_count:1,total_hits_gte:[predicate.input_value],semantics:"unverified",
                  custom_alert:{event_name:e.name,event_source:e.event_source,event_combine:e.event_combine,
                    event_fidelity:e.event_fidelity,event_severity:e.event_severity,deduplicate:d.deduplicate,
                    default_config:d.default_config,time_window:d.time_window,add_to_incident:d.add_to_incident,
                    whitelist_field_count:0,condition_name:predicate.name,timezone:conf.trigger.timezone}};
              };
              // Actual shared POC APAC definitions carry webhook and
              // universal_webhook actions. Positive evidence only: no URL,
              // secret, body, script, execution authority or absence claim.
              const sharedWebhookShape=()=>{
                if(item.scope!=="shared"||!conf.actions||Object.getPrototypeOf(conf.actions)!==Object.prototype)return null;
                const actions=Object.values(conf.actions);
                if(actions.length<1||actions.length>64||actions.some(a=>!a||Object.getPrototypeOf(a)!==Object.prototype))return null;
                let webhook_action_count=0,universal_webhook_action_count=0;
                for(const a of actions){
                  const webhook=Object.hasOwn(a,"webhook"),universal=Object.hasOwn(a,"universal_webhook");
                  if(webhook&&universal)return null;
                  if(webhook){if(!a.webhook||Object.getPrototypeOf(a.webhook)!==Object.prototype)return null;webhook_action_count++;}
                  if(universal){if(!a.universal_webhook||Object.getPrototypeOf(a.universal_webhook)!==Object.prototype)return null;universal_webhook_action_count++;}
                }
                if(!webhook_action_count&&!universal_webhook_action_count)return null;
                return {layout:"shared_webhook_actions",action_count:actions.length,webhook_action_count,universal_webhook_action_count,semantics:"unverified"};
              };
              const configuration_evidence=simple?null:customAlertShape()??sharedWebhookShape()??actionShape();
              const definition={...item,definition_revision,
                definition_kind:simple?"single_query_threshold_actionless":"unrecognized",query_ids:[...row.query_ids],
                ...(simple?{interval_minutes,minimum_hits}:configuration_evidence?{configuration_evidence}:{})};
              // Dependency-only inspection needs no history or query execution.
              if(!Object.hasOwn(parameters,"desired_active")){
                const last=await read("/api/alert_watchers/"+encodeURIComponent(witness.logical_id),262144),lastCheck=await check(last);
                if(lastCheck.status!=="OK")return lastCheck.status==="NOT_OBSERVED"?{status:"REVISION_CHANGED"}:lastCheck;
                if(await digest(last.body?.data??null)!==definition_revision)return {status:"REVISION_CHANGED"};
                const membership=await selectedRoster();
                if(membership.status!=="OK")return membership;
                return {status:"OK",data:{selected_tenant_id:selected,definition,snapshot:"non_atomic",
                  completeness:"unverified",execution_authority:"unverified"}};
              }
              const queryInventory=async()=>{
                const result=await read("/api/queries?cust_id="+encodeURIComponent(selected),8388608);
                const verified=await check(result);
                if(verified.status!=="OK")return verified;
                const projection=await projectSelectedQueries(result.body?.data);
                return projection;
              };
              const first=await queryInventory();
              if(first.status!=="OK")return first;
              const queries=[];
              const readQuery=async(id,observed)=>{
                const result=await read("/api/queries/"+encodeURIComponent(id),262144),verified=await check(result);
                if(verified.status!=="OK")return verified;
                const q=result.body?.data;
                if(q?.id!==id)return {status:"UPSTREAM_ERROR"};
                const p=await projectSelectedQueries([q]);
                if(p.status!=="OK")return p;
                if(JSON.stringify(p.items[0])!==JSON.stringify(observed))return {status:"REVISION_CHANGED"};
                // The saved query may change while a watcher still embeds an
                // older condition tree. Compare only the witnessed explicit
                // single reference, not DSL/aggregation semantics or execution.
                let embedded_conditions;
                if(row.query_ids.length===1&&query_id===id){
                  const embedded=nativeConditions({conditions:conf?.input?.search?.query_builder?.conditions},true);
                  const saved=nativeConditions(q,true);
                  if(embedded&&saved){
                    const embedded_sha256=await digest(embedded),saved_sha256=await digest(saved);
                    embedded_conditions={embedded_sha256,saved_sha256,
                      comparison:embedded_sha256===saved_sha256?"exact_match":"different",
                      semantics:"unverified"};
                  }
                }
                return {status:"OK",data:{...p.items[0],definition_revision:await digest(q),state:"observed",
                  ...(embedded_conditions?{embedded_conditions}:{})}};
              };
              for(const id of row.query_ids){
                const observed=first.items.find(q=>q.id===id);
                if(!observed){queries.push({id,state:"not_observed"});continue;}
                const q=await readQuery(id,observed);
                if(q.status!=="OK")return q.status==="NOT_OBSERVED"?{status:"REVISION_CHANGED"}:q;
                queries.push(q.data);
              }
              // Observe the reviewed history route with the exact roster selection.
              // Root may receive shared records; never label them tenant-local.
              const historyResponse=await read("/api/watch_status?cust_id="+encodeURIComponent(selected),8388608);
              const historyCheck=await check(historyResponse);
              if(historyCheck.status!=="OK")return historyCheck;
              const historyRows=historyResponse.body?.data?.run_history;
              if(!Array.isArray(historyRows))return {status:"UPSTREAM_ERROR"};
              const matches=historyRows.filter(r=>r?.track_rule_id===witness.logical_id);
              if(matches.length>1)return {status:"UPSTREAM_ERROR"};
              const history={state:"not_observed",runs:[],attribution:"unverified",completeness:"unverified"};
              if(matches.length){
                const h=matches[0];
                // An organization the product leaves out proves nothing and refuses nothing, as on every other row.
                const elsewhere=v=>v.org_id!==undefined&&v.org_id!==scopedOrganization;
                if(h.cust_id!==row.cust_id||elsewhere(h)||h.track_rule_name!==row.name)
                  return {status:"FORBIDDEN"};
                // A newly initialized native watcher may omit the scheduled history array.
                // That is not a run receipt and never establishes completeness.
                const scheduled=h.history===undefined&&h.last_init?.successful===true?[]:h.history;
                if(!Array.isArray(scheduled))return {status:"UPSTREAM_ERROR"};
                // An ATH that ran for a long time has a long history. The latest runs are told, and how many are not.
                const recent=[...scheduled].sort((a,b)=>(b?.start_ts??0)-(a?.start_ts??0)).slice(0,32);
                const omitted={older:scheduled.length-recent.length,unrecognized:0};
                const runs=[...recent.map(run=>({run,kind:"scheduled"})),...(h.last_manual==null?[]:[{run:h.last_manual,kind:"manual"}])];
                const seen=new Set();
                const token=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
                for(const {run,kind} of runs){
                  if(!run||run.track_rule_id!==witness.logical_id||run.track_rule_name!==row.name||
                     elsewhere(run)||(run.cust_id!==undefined&&run.cust_id!==row.cust_id))
                    return {status:"FORBIDDEN"};
                  // One run in another form (still going, or of another version) says nothing about the others.
                  if(run.run_type!==kind||!token(run.run_id)||!token(run.config_hash)||seen.has(run.run_id)||
                     !Number.isSafeInteger(run.start_ts)||run.start_ts<1||!Number.isSafeInteger(run.end_ts)||run.end_ts<run.start_ts){
                    omitted.unrecognized++;continue;
                  }
                  seen.add(run.run_id);
                  const stages={},codes=["success","failure","partial","skipped"];
                  for(const stage of ["schedule","check","input","condition","action"]){
                    const code=run.stages?.[stage]?.summary?.status;
                    if(code!==undefined)stages[stage]=code;
                  }
                  if(!Object.keys(stages).length||!Object.values(stages).every(code=>codes.includes(code))){
                    omitted.unrecognized++;continue;
                  }
                  // Report bounded upstream counters, not inferred delivery or attribution.
                  const metricKeys=["hits","emitted_events","duration_ms"];
                  const metrics=run.metrics;
                  let outcome_evidence;
                  if(metrics!==undefined){
                    if(!metrics||typeof metrics!=="object"||Array.isArray(metrics)||
                       metricKeys.some(k=>Object.hasOwn(metrics,k)&&(!Number.isSafeInteger(metrics[k])||metrics[k]<0))){
                      omitted.unrecognized++;continue;
                    }
                    if(metricKeys.every(k=>Object.hasOwn(metrics,k))){
                      outcome_evidence=Object.fromEntries(metricKeys.map(k=>[k,metrics[k]]));
                      const post=run.stages?.post;
                      if(post?.overall_state==="skipped"&&post.execution_summary?.completion_status==="completed"&&
                         ["no_hits","check_failed"].includes(post.skip_reason)){
                        if(metrics.hits!==0||metrics.emitted_events!==0||
                           (post.skip_reason==="no_hits"&&(stages.input!=="success"||stages.condition!=="skipped"))||
                           (post.skip_reason==="check_failed"&&stages.check!=="failure")){
                          omitted.unrecognized++;continue;
                        }
                        outcome_evidence.terminal_skip=post.skip_reason;
                      }
                    }
                  }
                  history.runs.push({kind,run_id_sha256:await digest(run.run_id),config_token_sha256:await digest(run.config_hash),
                    start_ts:run.start_ts,end_ts:run.end_ts,scope_evidence:run.cust_id===undefined?"history_row_only":"matched",stages,
                    ...(outcome_evidence?{outcome_evidence}:{})});
                }
                history.state="observed";history.scope=item.scope;
                if(omitted.older||omitted.unrecognized)history.omitted=omitted;
              }
              // Revalidate every resolved dependency and membership, rather than
              // promote a partial read or infer execution from shared ownership.
              for(const q of queries){
                if(q.state!=="observed")continue;
                const after=await readQuery(q.id,first.items.find(v=>v.id===q.id));
                if(after.status!=="OK")return after.status==="NOT_OBSERVED"?{status:"REVISION_CHANGED"}:after;
                if(JSON.stringify(after.data)!==JSON.stringify(q))return {status:"REVISION_CHANGED"};
              }
              const after=await queryInventory();
              if(after.status!=="OK")return after;
              const referenceProjection=v=>v.items.filter(q=>row.query_ids.includes(q.id)).sort((a,b)=>a.id.localeCompare(b.id));
              if(JSON.stringify(referenceProjection(first))!==JSON.stringify(referenceProjection(after)))return {status:"REVISION_CHANGED"};
              const last=await read("/api/alert_watchers/"+encodeURIComponent(witness.logical_id),262144),lastCheck=await check(last);
              if(lastCheck.status!=="OK")return lastCheck.status==="NOT_OBSERVED"?{status:"REVISION_CHANGED"}:lastCheck;
              if(await digest(last.body?.data??null)!==definition_revision)return {status:"REVISION_CHANGED"};
              lifecycleData={selected_tenant_id:selected,definition,queries,history,desired_active:parameters.desired_active,
                change_required:item.active!==parameters.desired_active,wire_contract:"unverified",
                execution_authority:"unverified",snapshot:"non_atomic",completeness:"unverified"};
            }
          }
          const membership=await selectedRoster();
          if(membership.status!=="OK")return membership;
          if(lifecycle)return {status:"OK",data:lifecycleData};
          return {status:"OK",data:{selected_tenant_id:selected,items,coverage:"explicit_assignment_projection",
            completeness:"unverified",execution_authority:"unverified"}};
        }
        if(op.id==="tenant.list"&&parameters!==null&&!wholeRoster&&
           (nativeRole==="tenant"?scopedTenant!==parameters.selected_tenant_id:!explicitOrganization))
          return {status:"FORBIDDEN"};
        if(strictSocInventory&&["case.list","case.detail","alert.detail","event.search","event.count_by_minute"].includes(op.id)&&(!scopedTenant||scopedTenant==="all-tenants")&&!selectedCase&&!selectedEvent)
          return {status:"FORBIDDEN"};
        if(nativeCreation&&(nativeCreation.build_revision!==hash||nativeCreation.tenant_id!==(athCreate?.selected??scopedTenant)||
           nativeCreation.organization_id!==scopedOrganization))return {status:"REVISION_CHANGED"};
        if(customGeo){
          const tenant=scopedTenant,configMode=nativeEnrichmentConfig;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"?cust_id="+encodeURIComponent(tenant);
          const rows=result=>{
            const data=result.body?.data;
            return result.status===200&&Array.isArray(data)&&data.every(row=>row?.cust_id===tenant&&
              (row.org_id===undefined||row.org_id===scopedOrganization)&&(!configMode||row.org_id===scopedOrganization))?data:null;
          };
          const prior=await read(target,262144),existing=rows(prior);
          if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(!existing)return {status:"UPSTREAM_ERROR"};
          const sameIp=ip=>ip===customGeo.ip||(typeof ip==="string"&&ip.includes(":")&&customGeo.ip.includes(":")&&(()=>{
            try{return new URL("http://["+ip+"]/").hostname===new URL("http://["+customGeo.ip+"]/").hostname;}
            catch{return false;}
          })());
          const matching=existing.filter(row=>sameIp(row.ip));
          let geoScope,geoBefore,geoDigest,geoProject;
          if(configMode){
            if(!explicitOrganization)return {status:"FORBIDDEN"};
            const requested=parameters.ip;
            const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
            geoDigest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            const allowed=["ip","latitude","longitude","countryName","countryCode","city","region"];
            geoProject=list=>{
              if(!list)return null;
              const found=list.filter(row=>sameIp(row.ip));
              if(found.length>1)return null;
              let record=null;
              if(found.length){
                const x=found[0];
                if(Object.keys(x).some(k=>!allowed.includes(k)&&!["_id","cust_id","org_id"].includes(k))||
                  !["latitude","longitude"].every(k=>typeof x[k]==="string"&&x[k].trim()&&Number.isFinite(Number(x[k]))&&Math.abs(Number(x[k]))<=(k==="latitude"?90:180))||
                  allowed.slice(3).some(k=>Object.hasOwn(x,k)&&(typeof x[k]!=="string"||new TextEncoder().encode(x[k]).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(x[k]))))return null;
                record=Object.fromEntries(allowed.filter(k=>Object.hasOwn(x,k)).map(k=>[k,x[k]]));
              }
              return {id:"custom-geo",ip:requested,tenant_id:tenant,organization_id:scopedOrganization,record};
            };
            geoBefore=geoProject(existing);
            if(!geoBefore)return {status:"NOT_OBSERVED"};
            geoScope={tenant_id:tenant,organization_id:scopedOrganization,build_revision:hash,definition_revision:await geoDigest(geoBefore)};
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(configMode.mode==="inspect")return {status:"OK",data:{id:"custom-geo",ip:requested,...geoScope,propagation:"NOT_VERIFIED"}};
            if(configMode.mode==="effect"&&Object.keys(geoScope).some(k=>geoScope[k]!==configMode[k]))return {status:"REVISION_CHANGED"};
          }
          const data={ip:customGeo.ip,latitude:Number(customGeo.latitude),longitude:Number(customGeo.longitude)};
          if(expectedGeo){
            if(!matching.length)return {status:"NOT_OBSERVED"};
            if(matching.length!==1)return {status:"CONFLICT"};
            const stored=matching[0];
            const asCoordinate=value=>typeof value==="number"||typeof value==="string"&&value.trim()?Number(value):NaN;
            if(asCoordinate(stored.latitude)!==expectedGeo.latitude||asCoordinate(stored.longitude)!==expectedGeo.longitude)
              return {status:"CONFLICT"};
            const {labels,expectedLabels,countryCode}=expectedGeo;
            const changes=Object.entries(labels??{});
            if(changes.some(([key])=>(stored[key]??"")!==expectedLabels[key])||
               (countryCode!==undefined&&labels.countryName===expectedLabels.countryName&&(stored.countryCode??"")!==countryCode))
              return {status:"CONFLICT"};
            if(labels)data.labels=labels;
            if(data.latitude===expectedGeo.latitude&&data.longitude===expectedGeo.longitude&&
               changes.every(([key,value])=>value===expectedLabels[key]))return {status:"UNCHANGED",data};
            if(Object.keys(stored).some(key=>!Object.hasOwn(customGeo,key)&&!["_id","org_id","cust_id"].includes(key)))
              return {status:"OUTCOME_UNKNOWN"};
            customGeo.ip=stored.ip;
            for(const field of ["countryName","countryCode","city","region"]){
              if(!Object.hasOwn(stored,field)){delete customGeo[field];continue;}
              if(typeof stored[field]!=="string")return {status:"OUTCOME_UNKNOWN"};
              customGeo[field]=stored[field];
            }
            Object.assign(customGeo,labels);
            if(countryCode!==undefined)customGeo.countryCode=countryCode;
          }else if(matching.length)return {status:"CONFLICT"};
          const geoBody={upsert:[{...customGeo,cust_id:tenant}]};
          let desiredGeoRevision;
          if(configMode){
            if(new TextEncoder().encode(JSON.stringify(geoBody)).length>4096)return {status:"LIMIT_EXCEEDED"};
            desiredGeoRevision=await geoDigest({...geoBefore,record:customGeo});
            if(desiredGeoRevision===geoScope.definition_revision)return {status:"CONFLICT"};
            const latest=await read(target,262144);
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            const state=geoProject(rows(latest));
            if(!state||await geoDigest(state)!==geoScope.definition_revision)return {status:"REVISION_CHANGED"};
            if(configMode.mode==="plan")return {status:"NATIVE_PLAN",data:{body:geoBody,before:geoBefore,...geoScope,desired_revision:desiredGeoRevision}};
            if(configMode.desired_revision!==desiredGeoRevision)return {status:"REVISION_CHANGED"};
          }
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:geoBody,before:expectedGeo?matching[0]:null}};
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),
              headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify(geoBody)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const storedRows=rows(await read(target,262144));
            if(configMode){
              const state=geoProject(storedRows);
              if(!await sameIdentity()||!state||await geoDigest(state)!==desiredGeoRevision)return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data};
            }
            const verified=storedRows?.filter(row=>sameIp(row.ip));
            if(!await sameIdentity()||verified?.length!==1||
               Object.entries(customGeo).some(([field,value])=>field!=="ip"&&verified[0][field]!==value))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(op.id==="license.overview"){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const result=await read(path,1048576),license=result.body?.data;
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          if(result.status===404)return {status:"NOT_OBSERVED"};
          if(result.status!==200||!license||Object.getPrototypeOf(license)!==Object.prototype)
            return {status:"UPSTREAM_ERROR"};
          if(license.org_id!==undefined&&license.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
          const states=new Map([[1000,"valid"],[1001,"expiring"],[1002,"expired"],[1003,"stopped"]]);
          const state=value=>states.get(typeof value==="string"&&/^100[0-3]$/.test(value)?Number(value):value);
          const expires=value=>typeof value==="string"&&/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/u.test(value)&&
            Number.isSafeInteger(Date.parse(value))?Date.parse(value):null;
          const platform_status=state(license.expiration_state);
          if(!platform_status)return {status:"NOT_OBSERVED"};
          const edition=license.is_free_tier===true?"free_tier":license.is_qa_key===true?"qa":
            license.is_trial===true?"trial":"production";
          const sensors=license.sensor_license;
          if(sensors!=null&&(!Array.isArray(sensors)||!sensors.every(row=>Number.isSafeInteger(row?.count)&&row.count>=0)))
            return {status:"UPSTREAM_ERROR"};
          const purchased_sensors=sensors?.reduce((count,row)=>count+row.count,0)??null;
          if(purchased_sensors!==null&&!Number.isSafeInteger(purchased_sensors))return {status:"UPSTREAM_ERROR"};
          const addons=license.addon_licenses??[];
          if(!Array.isArray(addons))return {status:"UPSTREAM_ERROR"};
          const add_on_status_counts={valid:0,expiring:0,expired:0,stopped:0,unknown:0};
          for(const addOn of addons)add_on_status_counts[state(addOn?.expiration_state)??"unknown"]++;
          return {status:"OK",data:{platform_status,edition,expiration:expires(license.expiration),
            purchased_sensors,add_on_status_counts}};
        }
        if(tipFeed){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          if(!tipAvailable)return {status:"NOT_OBSERVED"};
          const {id,expected_enabled,since,reading}=tipFeed;
          const load=async()=>{
            const result=await read("/api/tips/feeds",1048576);
            if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
            if(result.status===403)return {status:"FORBIDDEN"};
            if(result.status===404||!tipAvailable)return {status:"NOT_OBSERVED"};
            if(result.status!==200||!Array.isArray(result.body?.data))return {status:"UPSTREAM_ERROR"};
            const matches=result.body.data.filter(item=>item?._id===id);
            if(matches.length!==1)return {status:matches.length?"CONFLICT":"NOT_OBSERVED"};
            const [row]=matches;
            if(row.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            if(typeof row.enabled!=="boolean"||!row.feed||Object.getPrototypeOf(row.feed)!==Object.prototype)
              return {status:"UPSTREAM_ERROR"};
            return {status:"OK",row};
          };
          const prior=await load();
          if(prior.status!=="OK")return {status:prior.status};
          const {row}=prior,connector=row.feed.connector;
          if(reading){
            const code=row.status?.status;
            const feed_status=["Running","Success"].includes(code)?"success":["Disabled","Unknown"].includes(code)?"disabled":
              typeof code==="string"&&code.length>0?"error":"unavailable";
            const text=row.status?.last_ingestion;
            const parsed=typeof text==="string"&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.test(text)?
              Date.parse(text):NaN;
            const last_ingestion=Number.isSafeInteger(parsed)&&parsed>0?parsed:null;
            const observation=since===undefined?{}:{since,ingestion_after_since:last_ingestion!==null&&last_ingestion>since?
              "OBSERVED":"NOT_OBSERVED"};
            return {status:"OK",data:{id,enabled:row.enabled,feed_status,last_ingestion,...observation}};
          }
          if(row.enabled!==expected_enabled)return {status:"CONFLICT"};
          const data={id,enabled:true,ingestion:"NOT_VERIFIED"};
          if(row.enabled)return {status:"UNCHANGED",data};
          if(row.reserved||connector?.username==="username")return {status:"FORBIDDEN"};
          // Native Feeds disables the toggle while a premium connector is still at its defaults.
          const unconfigured={
            Cybersixgill:c=>c.collection_url==="https://www.example.com/"&&c.username===""&&c.password==="",
            Anomali:c=>c.api_token===""&&c.username==="",
            RedSense:c=>c.api_key==="",
            SOCRadar:c=>c.api_endpoint==="https://example.com/",
            RecordedFuture:c=>c.api_key===""&&c.enable_ioc_filter===false,
            CrowdStrike:c=>c.client_id==="client_id"&&c.client_secret===""
          };
          if(connector&&Object.hasOwn(unconfigured,connector.type)&&unconfigured[connector.type](connector))
            return {status:"NOT_OBSERVED"};

          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},body:JSON.stringify({id,value:true})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=await load();
            if(saved.status!=="OK"||!saved.row.enabled||saved.row.display_type!==row.display_type||
               JSON.stringify(canonical(saved.row.feed))!==JSON.stringify(canonical(row.feed)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(assetTags){
          const {id,expected:baseline,tags}=assetTags;
          // Only the private read-only SOC context may select a Root tenant.
          // Keep legacy reads and every mutation account-bound.
          const rootSelected=tags===undefined&&strictSocInventory&&nativeRole==="root"&&assetTags.selected_tenant_id!==undefined;
          const tenant=rootSelected?assetTags.selected_tenant_id:scopedTenant;
          if(!tenant||assetTags.selected_tenant_id!==undefined&&assetTags.selected_tenant_id!==tenant)return {status:"FORBIDDEN"};
          if(rootSelected){
            if(!explicitOrganization)return {status:"FORBIDDEN"};
            const membership=await selectedRoster(tenant,true);
            if(membership.status!=="OK")return membership;
          }
          const url=path+"/"+encodeURIComponent(id);
          const load=async()=>{
            const result=await read(url,262144),asset=result.body?.data;
            if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
            if(result.status===403)return {status:"FORBIDDEN"};
            if(result.status===404)return {status:"NOT_OBSERVED"};
            if(result.status!==200||asset?.id!==id)return {status:"UPSTREAM_ERROR"};
            if(asset.tenantid!==tenant||(asset.org_id!==undefined&&asset.org_id!==scopedOrganization))
              return {status:"FORBIDDEN"};
            const values=asset.tag??[];
            if(!Array.isArray(values)||!values.every(tag=>typeof tag==="string")||new Set(values).size!==values.length)
              return {status:"UPSTREAM_ERROR"};
            return {status:"OK",tags:values};
          };
          const prior=await load();
          if(prior.status!=="OK")return {status:prior.status};
          if(tags===undefined){
            if(assetTags.selected_tenant_id!==undefined){
              if(prior.tags.length>100||prior.tags.some(t=>!t.trim()||new TextEncoder().encode(t).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(t)))
                return {status:"UPSTREAM_ERROR"};
              const after=await read("/auth/is_authenticated",65536);
              if(after.status!==200||after.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
              if(rootSelected){
                const membership=await selectedRoster(tenant,true);
                if(membership.status!=="OK")return membership;
              }
              return {status:"OK",data:{id,tags:prior.tags,selected_tenant_id:tenant,tenantid:tenant,
                execution_authority:"unverified",completeness:"unverified"}};
            }
            return {status:"OK",data:{id,tags:prior.tags}};
          }
          const matches=(left,right)=>{
            const set=new Set(left);
            return set.size===right.length&&right.every(tag=>set.has(tag));
          };
          if(!matches(prior.tags,baseline))return {status:"CONFLICT"};
          const data={id,tags};
          if(matches(prior.tags,tags))return {status:"UNCHANGED",data};
          try{
            const response=await fetch(path+"/update/"+encodeURIComponent(id),{method:"PUT",credentials:"same-origin",
              redirect:"error",cache:"no-store",signal:AbortSignal.timeout(8000),
              headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify({tag:tags})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=await load();
            if(saved.status!=="OK")return {status:"OUTCOME_UNKNOWN"};
            if(matches(saved.tags,tags))return {status:"OK",data};
            if(matches(saved.tags,baseline))return {status:"PENDING_READBACK",data:{id}};
            return {status:"OUTCOME_UNKNOWN"};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(logSourceMetadata){
          if(!scopedTenant)return {status:"FORBIDDEN"};
          const tenant=scopedTenant,{ip,port,expected:baseline,metadata}=logSourceMetadata;
          const flag="ff-release-log-source-enrichment";
          const feature=await read("/api/feature-flag?ff="+flag,65536);
          if(!await sameIdentity()||feature.status===401)return {status:"AUTH_REQUIRED"};
          if(feature.status===403)return {status:"FORBIDDEN"};
          if(feature.status!==200||feature.body?.flag!==flag||feature.body.value!==true)return {status:"NOT_OBSERVED"};

          const parse=result=>{
            const rows=result.body?.data;
            if(result.status!==200||!Array.isArray(rows))return null;
            const stored=new Map();
            for(const row of rows){
              if(row?.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization)||
                 !Number.isInteger(row.port)||typeof row.label!=="string"||!Array.isArray(row.tags)||
                 !row.tags.every(tag=>typeof tag==="string"))return null;
              const address=row.ip===""?"":normalizeSourceIp(row.ip);
              if(address===null)return null;
              const key=JSON.stringify([address,row.port]);
              if(stored.has(key))return null;
              stored.set(key,{ip:row.ip,label:row.label,tags:row.tags});
            }
            return stored;
          };
          const prior=await read(path,1048576);
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          const before=parse(prior);
          if(!before)return {status:"UPSTREAM_ERROR"};
          const address=ip===""?"":normalizeSourceIp(ip),key=JSON.stringify([address,port]);
          const same=(left,right)=>left?.label===right?.label&&Array.isArray(left?.tags)&&Array.isArray(right?.tags)&&
            left.tags.length===right.tags.length&&left.tags.every((tag,index)=>tag===right.tags[index]);
          const current=before.get(key);
          if(baseline===null?current!==undefined:!same(current,baseline))return {status:"CONFLICT"};
          if(baseline===null&&[...before.keys()].some(other=>{
            const [existingIp,existingPort]=JSON.parse(other);
            return existingPort===port&&(existingIp===""||address==="");
          }))return {status:"CONFLICT"};
          const data={ip,port,label:metadata.label,tag_count:metadata.tags.length,propagation:"NOT_VERIFIED"};
          if(same(current,metadata))return {status:"UNCHANGED",data};
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
              body:JSON.stringify({upsert:[{ip:current?.ip??ip,port,cust_id:tenant,...metadata}],delete:[]})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=parse(await read(path,1048576));
            if(!await sameIdentity()||!after||!same(after.get(key),metadata))return {status:"OUTCOME_UNKNOWN"};
            before.delete(key);
            if([...before].some(([other,row])=>!same(after.get(other),row)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(enrichmentAdd){
          const tenant=scopedTenant,{field,count,values}=enrichmentAdd;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"?cust_id="+encodeURIComponent(tenant);
          const configMode=nativeEnrichmentConfig;
          const extract=result=>{
            const rows=result.body?.data;
            if(result.status!==200||!Array.isArray(rows)||rows.length>1)return null;
            if(!rows.length)return [];
            const row=rows[0];
            if(row?.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization)||
               (configMode&&row.org_id!==scopedOrganization)||!Array.isArray(row[field])||row[field].some(value=>typeof value!=="string")||
               new Set(row[field]).size!==row[field].length)return null;
            return row[field];
          };
          const prior=await read(target,262144),before=extract(prior);
          if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(!before)return {status:"UPSTREAM_ERROR"};
          const merged=[...new Set([...before,...values])];
          const data={[count]:merged.length,added_count:merged.length-before.length};
          if(configMode){
            if(!explicitOrganization)return {status:"FORBIDDEN"};
            const id=field==="cidr"?"private-ip-ranges":"dns-tracking";
            const validDomain=v=>typeof v==="string"&&v.length>0&&v.replace(/\.$/,"").length<=253&&
              v.replace(/\.$/,"").split(".").every(label=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
            const validList=v=>v.length<=256&&v.every(field==="cidr"?validPrivateIpCidr:validDomain)&&new TextEncoder().encode(JSON.stringify(v)).length<=10000;
            if(!validList(before)||!validList(merged))return {status:"LIMIT_EXCEEDED"};
            const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
            const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            const projection=v=>({id,tenant_id:tenant,organization_id:scopedOrganization,values:[...v].sort()});
            const scope={tenant_id:tenant,organization_id:scopedOrganization,build_revision:hash,definition_revision:await digest(projection(before))};
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(configMode.mode==="inspect")return {status:"OK",data:{id,...scope,propagation:"NOT_VERIFIED"}};
            if(configMode.mode==="effect"&&Object.keys(scope).some(k=>scope[k]!==configMode[k]))return {status:"REVISION_CHANGED"};
            if(!data.added_count)return {status:"CONFLICT"};
            const desired_revision=await digest(projection(merged)),body={upsert:[{cust_id:tenant,[field]:merged}]};
            const latest=await read(target,262144),current=extract(latest);
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            if(!current||JSON.stringify(current)!==JSON.stringify(before))return {status:"REVISION_CHANGED"};
            if(configMode.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before:{id,tenant_id:tenant,organization_id:scopedOrganization,values:before},...scope,desired_revision}};
            if(configMode.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
            try{
              const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
                signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},body:JSON.stringify(body)});
              await response.body?.cancel();
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
              const saved=extract(await read(target,262144));
              if(!await sameIdentity()||!saved||await digest(projection(saved))!==desired_revision)return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          if(!data.added_count)return {status:"UNCHANGED",data};
          const body={upsert:[{cust_id:tenant,[field]:merged}]};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body,before}};
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),
              headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify(body)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=extract(await read(target,262144));
            if(!await sameIdentity()||!saved||saved.length!==merged.length)return {status:"OUTCOME_UNKNOWN"};
            const stored=new Set(saved);
            if(!merged.every(value=>stored.has(value)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(organizationSetting){
          if(!nativeSuperAdmin)return {status:"FORBIDDEN"};
          if(typeof document==="undefined"||document.querySelector('meta[name="saasEnabled"]')?.getAttribute("data-value")==="true")
            return {status:"NOT_OBSERVED"};
          // The SaaS UI-settings handler also recalculates session expiry. This route is local-only.
          const deployment=await read("/api/running_mode/deployment_mode",65536);
          if(!await sameIdentity()||deployment.status===401)return {status:"AUTH_REQUIRED"};
          if(!nativeSuperAdmin||deployment.status===403)return {status:"FORBIDDEN"};
          if(deployment.status!==200||!Object.hasOwn(deployment.body??{},"data"))return {status:"NOT_OBSERVED"};
          const readSettings=async()=>{
            const result=await read(path,4194304);
            if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
            if(!nativeSuperAdmin||result.status===403)return {status:"FORBIDDEN"};
            if(result.status!==200||typeof result.body?.data!=="string")return {status:"UPSTREAM_ERROR"};
            try{
              const bytes=Uint8Array.from(atob(result.body.data),value=>value.charCodeAt(0));
              const row=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
              if(!row||Object.getPrototypeOf(row)!==Object.prototype)return {status:"UPSTREAM_ERROR"};
              if(row.org_id!==undefined&&row.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
              return {status:"OK",row};
            }catch{return {status:"UPSTREAM_ERROR"};}
          };
          const prior=await readSettings();
          if(prior.status!=="OK")return {status:prior.status};
          const {setting,expected:baseline,value}=organizationSetting;
          const timezone=setting==="lag",current=timezone?prior.row.lag??null:prior.row[setting];
          if(timezone?(current!==null&&!Number.isSafeInteger(current)):typeof current!=="boolean")
            return {status:"NOT_OBSERVED"};
          if(current!==baseline)return {status:"CONFLICT"};
          const data={...(timezone?{utc_offset_minutes:value===0?0:-value}:{setting,value}),propagation:"NOT_VERIFIED"};
          if(baseline===value)return {status:"UNCHANGED",data};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
              body:JSON.stringify({settings:btoa(JSON.stringify({[setting]:value}))})});
            await response.body?.cancel();
            if(!await sameIdentity()||!nativeSuperAdmin)return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=await readSettings(),desired={...prior.row,[setting]:value};
            if(saved.status!=="OK"||JSON.stringify(canonical(saved.row))!==JSON.stringify(canonical(desired)))
              return {status:"OUTCOME_UNKNOWN"};
            if(timezone){
              const observed=await read(path+"/time-zone",65536);
              if(!await sameIdentity()||!nativeSuperAdmin||observed.status!==200||observed.body?.data?.lag!==value)
                return {status:"OUTCOME_UNKNOWN"};
            }
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(notificationUpdate){
          const tenant=nativeRole==="root"?"all-tenants":scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const key="system_notification",target=path+"?cust_id="+encodeURIComponent(tenant);
          const parse=result=>{
            const row=result.body?.data;
            if(result.status!==200||row?.key!==key||row.cust_id!==tenant||
               (row.org_id!==undefined&&row.org_id!==scopedOrganization)||typeof row.val_str!=="string")return null;
            try{return JSON.parse(row.val_str);}catch{return null;}
          };
          const prior=await read(target,262144),settings=parse(prior);
          if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status===404)return {status:"NOT_OBSERVED"};
          const {flag,expected:expectedValue,value,recipients}=notificationUpdate;
          let updated,data;
          if(recipients){
            const existing=settings?.recipient?.recipients;
            const isList=Array.isArray(existing);
            const current=isList?existing:typeof existing==="string"?
              existing.split(",").map(entry=>entry.trim()).filter(Boolean):null;
            if(!current||!current.every(entry=>typeof entry==="string"))return {status:"UPSTREAM_ERROR"};
            const equal=(left,right)=>left.length===right.length&&left.every((entry,index)=>entry===right[index]);
            if(!equal(current,expectedValue))return {status:"CONFLICT"};
            data={recipient_count:recipients.length};
            if(equal(current,recipients))return {status:"UNCHANGED",data};
            updated={...settings,recipient:{...settings.recipient,recipients:isList?recipients:recipients.join(",")}};
          }else{
            const section=flag==="use_recipient"?"recipient":"configuration";
            const current=settings?.[section]?.[flag];
            if(typeof current!=="boolean")return {status:"UPSTREAM_ERROR"};
            if(current!==expectedValue)return {status:"CONFLICT"};
            data={flag,value};
            if(value===expectedValue)return {status:"UNCHANGED",data};
            updated={...settings,[section]:{...settings[section],[flag]:value}};
          }
          const canonical=item=>{
            if(Array.isArray(item))return item.map(canonical);
            if(item&&typeof item==="object")return Object.fromEntries(Object.keys(item).sort().map(name=>[name,canonical(item[name])]));
            return item;
          };
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
              body:JSON.stringify({key,cust_id:tenant,val_str:JSON.stringify(updated)})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=parse(await read(target,262144));
            if(!await sameIdentity()||JSON.stringify(canonical(saved))!==JSON.stringify(canonical(updated)))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(alertSuppression){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {scope,profile_id,expected_hours,hours}=alertSuppression;
          const perProfile=scope==="profile";
          const flag="ff-release-profile-based-alert-timeout-suppression-v1";
          const feature=()=>read("/api/feature-flag?ff="+encodeURIComponent(flag),65536);
          const featureMode=result=>result.status===200&&result.body?.flag===flag&&typeof result.body.value==="boolean"?
            result.body.value:null;
          const enabled=await feature(),mode=featureMode(enabled);
          if(!await sameIdentity()||enabled.status===401)return {status:"AUTH_REQUIRED"};
          if(enabled.status===403)return {status:"FORBIDDEN"};
          if(mode===null||mode!==perProfile)return {status:"NOT_OBSERVED"};

          const inventory=perProfile?"/api/dms/profile":path;
          const findProfile=result=>{
            if(result.status!==200||!Array.isArray(result.body?.data))return null;
            const rows=result.body.data.filter(row=>row?._id===profile_id);
            if(rows.length!==1||rows[0].org_id!==scopedOrganization||typeof rows[0].name!=="string"||
               !Array.isArray(rows[0].tenants)||!rows[0].settings||
               Object.getPrototypeOf(rows[0].settings)!==Object.prototype)return null;
            return rows[0];
          };
          const findOrganization=result=>{
            const record=result.body?.data;
            return result.status===200&&record&&Object.getPrototypeOf(record)===Object.prototype&&
              (record.org_id===undefined||record.org_id===scopedOrganization)?record:null;
          };
          const readSettings=perProfile?findProfile:findOrganization;
          const prior=await read(inventory,262144),record=readSettings(prior);
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(!record)return {status:"NOT_OBSERVED"};
          const current=perProfile?record.settings.suppression_timeout??0:record.alert_suppression;
          if(!Number.isInteger(current)||current<0||current>24)return {status:"UPSTREAM_ERROR"};
          if(current!==expected_hours)return {status:"CONFLICT"};
          const data={scope,...(perProfile?{profile_id}:{}),hours,propagation:"NOT_VERIFIED"};
          if(current===hours)return {status:"UNCHANGED",data};
          const settings=perProfile?{...record.settings,suppression_timeout:hours}:null;
          const body=perProfile?{_id:profile_id,profile_id,name:record.name,settings}:{alert_suppression:hours};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=readSettings(await read(inventory,262144));
            if(featureMode(await feature())!==mode||!await sameIdentity()||!saved)return {status:"OUTCOME_UNKNOWN"};
            if(perProfile){
              if(saved.name!==record.name||
                 JSON.stringify([...saved.tenants].sort())!==JSON.stringify([...record.tenants].sort())||
                 JSON.stringify(canonical(saved.settings))!==JSON.stringify(canonical(settings)))return {status:"OUTCOME_UNKNOWN"};
            }else if(saved.alert_suppression!==hours)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(detectionProfile){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const inventory="/api/dms/profile";
          const before=await read(inventory,262144);
          if(!await sameIdentity()||before.status===401)return {status:"AUTH_REQUIRED"};
          if(before.status===403)return {status:"FORBIDDEN"};
          const rows=before.body?.data;
          if(before.status!==200||!Array.isArray(rows)||rows.some(row=>row?.org_id!==scopedOrganization))
            return {status:"UPSTREAM_ERROR"};
          if(op.id==="detection.profile.assign_tenants"){
            const {profile_id,tenants}=detectionProfile;
            const targetProfiles=rows.filter(row=>row._id===profile_id);
            if(targetProfiles.length!==1)return {status:targetProfiles.length?"CONFLICT":"NOT_OBSERVED"};

            if(nativeDetectionConfig){
              const m=nativeDetectionConfig;
              if(!explicitOrganization)return {status:"FORBIDDEN"};
              const validId=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
              const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
              const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
              const load=async()=>{
                const profiles=await read(inventory,262144),r=await read("/api/dms/tenants",1048576);
                if(!await sameIdentity()||profiles.status===401||r.status===401)return {status:"AUTH_REQUIRED"};
                if(profiles.status===403||r.status===403)return {status:"FORBIDDEN"};
                const ps=profiles.body?.data,ts=r.body?.data?.tenants;
                if(profiles.status!==200||r.status!==200||!Array.isArray(ps)||!Array.isArray(ts)||ts.length>256||
                  ps.some(x=>x?.org_id!==scopedOrganization||!validId(x._id))||new Set(ps.map(x=>x._id)).size!==ps.length||
                  ts.some(x=>x?.org_id!==scopedOrganization||!validId(x.tenant_id)||!validId(x.profile_id))||
                  new Set(ts.map(x=>x.tenant_id)).size!==ts.length)return {status:"NOT_OBSERVED"};
                const found=ps.filter(x=>x._id===profile_id);
                if(found.length!==1||typeof found[0].name!=="string"||!found[0].settings||Object.getPrototypeOf(found[0].settings)!==Object.prototype)
                  return {status:"NOT_OBSERVED"};
                const profile={_id:profile_id,name:found[0].name,org_id:scopedOrganization,settings:found[0].settings};
                const assignments=ts.map(x=>({tenant_id:x.tenant_id,profile_id:x.profile_id})).sort((a,b)=>a.tenant_id<b.tenant_id?-1:a.tenant_id>b.tenant_id?1:0);
                if(assignments.some(x=>!ps.some(p=>p._id===x.profile_id)))return {status:"NOT_OBSERVED"};
                const state={profile,assignments};
                if(new TextEncoder().encode(JSON.stringify(state)).length>12000)return {status:"LIMIT_EXCEEDED"};
                return {status:"OK",state,revision:await digest(state)};
              };
              const initial=await load();if(initial.status!=="OK")return {status:initial.status};
              const scope={organization_id:scopedOrganization,build_revision:hash,definition_revision:initial.revision};
              if(m.mode==="inspect")return {status:"OK",data:{id:profile_id,...scope,propagation:"NOT_VERIFIED"}};
              if(m.mode==="effect"&&Object.keys(scope).some(k=>scope[k]!==m[k]))return {status:"REVISION_CHANGED"};
              if(tenants.length>256)return {status:"LIMIT_EXCEEDED"};
              const next=structuredClone(initial.state),changes=[];
              for(const t of tenants){
                const row=next.assignments.find(x=>x.tenant_id===t.tenant_id);
                if(!row)return {status:"NOT_OBSERVED"};
                if(row.profile_id!==t.expected_profile_id)return {status:"CONFLICT"};
                if(row.profile_id!==profile_id){row.profile_id=profile_id;changes.push(t.tenant_id);}
              }
              if(!changes.length)return {status:"CONFLICT"};
              const desired_revision=await digest(next),body={profile_id,tenants:changes};
              const latest=await load();if(latest.status!=="OK")return {status:latest.status};
              if(latest.revision!==initial.revision)return {status:"REVISION_CHANGED"};
              if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before:initial.state,...scope,desired_revision}};
              if(m.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
              try{
                const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
                  signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},body:JSON.stringify(body)});
                await response.body?.cancel();
                if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
                const saved=await load();
                if(saved.status!=="OK"||saved.revision!==desired_revision)return {status:"OUTCOME_UNKNOWN"};
                return {status:"OK",data:{profile_id,tenant_count:tenants.length,changed_count:changes.length,propagation:"NOT_VERIFIED"}};
              }catch{return {status:"OUTCOME_UNKNOWN"};}
            }
            const byTenant=result=>{
              const list=result.body?.data?.tenants;
              if(result.status!==200||!Array.isArray(list))return null;
              const assignments=new Map();
              for(const row of list){
                if(typeof row?.tenant_id!=="string"||!row.tenant_id||typeof row.profile_id!=="string"||!row.profile_id||
                   (row.org_id!==undefined&&row.org_id!==scopedOrganization)||assignments.has(row.tenant_id))return null;
                assignments.set(row.tenant_id,row.profile_id);
              }
              return assignments;
            };
            const roster="/api/dms/tenants",prior=await read(roster,1048576);
            if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
            if(prior.status===403)return {status:"FORBIDDEN"};
            const baseline=byTenant(prior);
            if(!baseline)return {status:"UPSTREAM_ERROR"};
            const changes=[];
            for(const {tenant_id,expected_profile_id} of tenants){
              if(!baseline.has(tenant_id))return {status:"NOT_OBSERVED"};
              if(baseline.get(tenant_id)!==expected_profile_id)return {status:"CONFLICT"};
              if(expected_profile_id!==profile_id)changes.push(tenant_id);
            }
            const data={profile_id,tenant_count:tenants.length,changed_count:changes.length,propagation:"NOT_VERIFIED"};
            if(!changes.length)return {status:"UNCHANGED",data};
            try{
              const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
                signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
                body:JSON.stringify({profile_id,tenants:changes})});
              await response.body?.cancel();
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(response.status===403)return {status:"FORBIDDEN"};
              if(response.status===409)return {status:"CONFLICT"};
              if(response.status===422)return {status:"INVALID_INPUT"};
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
              const saved=byTenant(await read(roster,1048576));
              if(!await sameIdentity()||!saved)return {status:"OUTCOME_UNKNOWN"};
              for(const id of changes)baseline.set(id,profile_id);
              if([...baseline].some(([id,profile])=>saved.get(id)!==profile))return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          const readback=async id=>{
            const result=await read(inventory,262144);
            if(!await sameIdentity()||result.status!==200||!Array.isArray(result.body?.data))return null;
            const matches=result.body.data.filter(row=>row?._id===id);
            return matches.length===1&&matches[0].org_id===scopedOrganization?matches[0]:null;
          };
          const unassigned=profile=>Array.isArray(profile?.tenants)&&profile.tenants.length===0&&
            typeof profile.name==="string"&&profile.name!=="Default Profile";
          if(op.id==="detection.profile.create"){
            const {name}=detectionProfile;
            if(nativeDetectionCreate){
              const m=nativeDetectionCreate,validId=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
              if(!explicitOrganization||name==="Default Profile"||new TextEncoder().encode(name).length>256)return {status:"FORBIDDEN"};
              const scope={build_revision:hash,organization_id:scopedOrganization};
              if(m.mode!=="plan"&&Object.keys(scope).some(k=>scope[k]!==m[k]))return {status:"REVISION_CHANGED"};
              const auth=await read("/auth/is_authenticated",65536);
              if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
              if(rows.length>1000||rows.some(row=>!validId(row._id)||typeof row.name!=="string")||
                 new Set(rows.map(row=>row._id)).size!==rows.length)return {status:"NOT_OBSERVED"};
              if(m.mode==="reconcile"){
                const exact=rows.filter(row=>row._id===m.assigned_id&&row.name===name);
                if(exact.length!==1||!unassigned(exact[0])||rows.filter(row=>row.name===name).length!==1)return {status:"NOT_OBSERVED"};
                return {status:"OK",data:{id:m.assigned_id,...scope}};
              }
              if(rows.some(row=>row.name===name))return {status:"CONFLICT"};
              if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body:{name},...scope}};
              try{
                const response=await fetch(path,{method:"POST",credentials:"same-origin",redirect:"error",cache:"no-store",
                  signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},body:JSON.stringify({name})});
                if(![200,201].includes(response.status)){await response.body?.cancel();return {status:"OUTCOME_UNKNOWN"};}
                const receipt=await response.json(),id=receipt?.data?._id;
                if(!await sameIdentity()||!validId(id)||rows.some(row=>row._id===id))return {status:"OUTCOME_UNKNOWN"};
                return {status:"NATIVE_CREATION_RECEIPT",data:{id}};
              }catch{return {status:"OUTCOME_UNKNOWN"};}
            }
            if(rows.some(row=>row.name===name))return {status:"CONFLICT"};
            try{
              const created=await read(path,262144,{name}),id=created.body?.data?._id;
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(created.status===403)return {status:"FORBIDDEN"};
              if(created.status===409)return {status:"CONFLICT"};
              if(created.status===422)return {status:"INVALID_INPUT"};
              if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
                 rows.some(row=>row._id===id))return {status:"OUTCOME_UNKNOWN"};
              const saved=await readback(id);
              if(!unassigned(saved)||saved.name!==name)return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data:{id,name,tenant_count:0}};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          const {id,expected:baseline}=detectionProfile;
          const matching=rows.filter(row=>row._id===id);
          if(!matching.length)return {status:"NOT_OBSERVED"};
          if(matching.length!==1)return {status:"UPSTREAM_ERROR"};
          const [profile]=matching;
          const renaming=op.id==="detection.profile.rename";
          if(profile.name==="Default Profile"||!renaming&&!unassigned(profile))return {status:"FORBIDDEN"};
          if(typeof profile.name!=="string"||!Array.isArray(profile.tenants)||
             !profile.tenants.every(tenant=>typeof tenant==="string"))return {status:"UPSTREAM_ERROR"};
          const prefs=profile.settings?.new_detection_preference;
          const modes=["on","silent","off"];
          if(![prefs?.ml,prefs?.["3rd party"],prefs?.rule?.tier1,prefs?.rule?.tier2,prefs?.rule?.experimental].every(value=>modes.includes(value)))
            return {status:"UPSTREAM_ERROR"};
          const configMode=nativeDetectionConfig;
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(value)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          const projection=row=>({_id:row._id,name:row.name,org_id:row.org_id,tenants:[...row.tenants].sort(),settings:row.settings});
          let original,scope;
          if(configMode){
            if(!explicitOrganization||profile.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            if(profile.tenants.length>256||new Set(profile.tenants).size!==profile.tenants.length||
              !profile.tenants.every(x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x))||
              !profile.settings||Object.getPrototypeOf(profile.settings)!==Object.prototype)return {status:"NOT_OBSERVED"};
            original=projection(profile);
            if(new TextEncoder().encode(JSON.stringify(original)).length>12000)return {status:"LIMIT_EXCEEDED"};
            scope={organization_id:scopedOrganization,build_revision:hash,definition_revision:await digest(original)};
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(configMode.mode==="inspect")return {status:"OK",data:{id,...scope,propagation:"NOT_VERIFIED"}};
            if(configMode.mode==="effect"&&Object.keys(scope).some(k=>scope[k]!==configMode[k]))return {status:"REVISION_CHANGED"};
          }
          const {name=profile.name,preference,mode}=detectionProfile;
          const topLevel=preference==="ml"||preference==="3rd party";
          const previous=renaming?profile.name:topLevel?prefs[preference]:prefs.rule[preference];
          const next=renaming?name:mode;
          if(previous!==baseline||renaming&&rows.some(row=>row._id!==id&&row.name===name))return {status:"CONFLICT"};
          const data=renaming?{id,name,tenant_count:profile.tenants.length}:{id,preference,mode,tenant_count:0};
          if(previous===next)return {status:"UNCHANGED",data};
          const updated=renaming?prefs:topLevel?{...prefs,[preference]:mode}:{...prefs,rule:{...prefs.rule,[preference]:mode}};
          const settings={...profile.settings,new_detection_preference:updated};
          const payload={_id:id,profile_id:id,name,settings};
          if(configMode){
            const desired={...original,name,settings},desired_revision=await digest(desired);
            if(new TextEncoder().encode(JSON.stringify(payload)).length>12000)return {status:"LIMIT_EXCEEDED"};
            if(desired_revision===scope.definition_revision)return {status:"CONFLICT"};
            const latest=await read(inventory,262144);
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            const roster=latest.body?.data;
            if(latest.status!==200||!Array.isArray(roster)||roster.some(row=>row?.org_id!==scopedOrganization))return {status:"REVISION_CHANGED"};
            const found=roster.filter(row=>row._id===id);
            if(found.length!==1||!Array.isArray(found[0].tenants)||await digest(projection(found[0]))!==scope.definition_revision||
              (renaming&&roster.some(row=>row._id!==id&&row.name===name)))return {status:"REVISION_CHANGED"};
            if(configMode.mode==="plan")return {status:"NATIVE_PLAN",data:{body:payload,before:original,...scope,desired_revision}};
            if(configMode.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
          }
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:payload}};
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify(payload)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=await readback(id);
            if(saved?.name!==name||!Array.isArray(saved.tenants)||
               JSON.stringify([...saved.tenants].sort())!==JSON.stringify([...profile.tenants].sort())||
               JSON.stringify(canonical(saved.settings))!==JSON.stringify(canonical(settings)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(triageRename){
          const {id,cust_id,expected:baseline,name}=triageRename;
          if(nativeRole==="tenant"&&cust_id!==scopedTenant)return {status:"FORBIDDEN"};
          const listing=path+"?cust_id="+encodeURIComponent(cust_id);
          const before=await read(listing,262144);
          if(!await sameIdentity()||before.status===401)return {status:"AUTH_REQUIRED"};
          if(before.status===403)return {status:"FORBIDDEN"};
          if(before.status===404)return {status:"NOT_OBSERVED"};
          const select=result=>result.status===200&&Array.isArray(result.body?.data)?
            result.body.data.filter(row=>row?._id===id):null;
          const prior=select(before);
          if(!prior||prior.length>1)return {status:"UPSTREAM_ERROR"};
          if(!prior.length)return {status:"NOT_OBSERVED"};
          const [record]=prior;
          if(record.tenant_id!==cust_id||record.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
          if(record.feature_type!=="auto_triage_phishing_email"||typeof record.name!=="string"||
             typeof record.disabled!=="boolean")return {status:"UPSTREAM_ERROR"};
          if(record.name!==baseline)return {status:"CONFLICT"};
          const data={id,cust_id,name,disabled:record.disabled};
          if(record.name===name)return {status:"UNCHANGED",data};
          // Status is required in the request. The native update preserves
          // existing status and merges conf, so no status or conf values are echoed.
          const body={tenant_id:cust_id,feature_type:record.feature_type,name,status:{}};
          const detail=path+"/"+encodeURIComponent(id);
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const equal=(a,b)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));
          try{
            const response=await fetch(detail,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},body:JSON.stringify(body)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const found=select(await read(listing,262144)),saved=found?.[0];
            if(!await sameIdentity()||found?.length!==1||saved.tenant_id!==cust_id||
               saved.org_id!==record.org_id||saved.feature_type!==record.feature_type||saved.name!==name||
               saved.disabled!==record.disabled||!equal(saved.conf??{},record.conf??{})||
               !equal(saved.credentials,record.credentials))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(systemRuleDescription){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {id,cust_id,expected:baseline,description}=systemRuleDescription;
          const target=path+"/"+encodeURIComponent(id)+"?"+new URLSearchParams({cust_id});
          const load=async()=>{
            const result=await read(target,262144),row=result.body?.data;
            if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
            if(result.status===403)return {status:"FORBIDDEN"};
            if(result.status===404)return {status:"NOT_OBSERVED"};
            if(result.status!==200||row?.id!==id)return {status:"UPSTREAM_ERROR"};
            if(row.cust_id!==cust_id||(row.org_id!==undefined&&row.org_id!==scopedOrganization))
              return {status:"FORBIDDEN"};
            if(row.reserved||row.built_in)return {status:"FORBIDDEN"};
            if(typeof row.name!=="string"||typeof row.category!=="string"||typeof row.type!=="string"||
               typeof row.description!=="string"||typeof row.enabled!=="boolean"||!Array.isArray(row.actions))
              return {status:"UPSTREAM_ERROR"};
            return {status:"OK",row};
          };
          const prior=await load();
          if(prior.status!=="OK")return {status:prior.status};
          if(prior.row.description!==baseline)return {status:"CONFLICT"};
          const data={id,cust_id,description};
          if(description===baseline)return {status:"UNCHANGED",data};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
              body:JSON.stringify({id,description})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=await load();
            const preserved=["name","org_id","tenant_id","category","type","enabled","check","actions","purpose"];
            if(saved.status!=="OK"||saved.row.description!==description||preserved.some(key=>
               JSON.stringify(canonical(saved.row[key]))!==JSON.stringify(canonical(prior.row[key]))))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(clusterHealthRule){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const cust_id="all-tenants";
          const query="?cust_id="+cust_id;
          const previous=await read(path+query,262144);
          if(!await sameIdentity()||previous.status===401)return {status:"AUTH_REQUIRED"};
          if(previous.status===403)return {status:"FORBIDDEN"};
          if(previous.status!==200||!Array.isArray(previous.body?.data))return {status:"UPSTREAM_ERROR"};
          const {name,description,enabled}=clusterHealthRule;
          if(previous.body.data.some(rule=>rule?.name===name))return {status:"CONFLICT"};
          const category="Cluster Health",type="Cluster health is red";
          const body={name,description,enabled,category,type,cust_id,actions:[]};
          try{
            const created=await read(path+query,262144,body),id=created.body?.data?.id;
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
               previous.body.data.some(rule=>rule?.id===id))return {status:"OUTCOME_UNKNOWN"};
            const readback=await read(path+"/"+encodeURIComponent(id)+query,262144),saved=readback.body?.data;
            if(!await sameIdentity()||readback.status!==200||saved?.id!==id||saved.cust_id!==cust_id||
               (saved.org_id!==undefined&&saved.org_id!==scopedOrganization)||saved.name!==name||
               saved.description!==description||saved.enabled!==enabled||saved.category!==category||saved.type!==type||
               !Array.isArray(saved.actions)||saved.actions.length!==0)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name,enabled}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(trafficInventory){
          const {application,requestedTenant}=trafficInventory;
          if(nativeRole==="tenant"&&(!scopedTenant||(requestedTenant&&requestedTenant!==scopedTenant)))
            return {status:"FORBIDDEN"};
          const tenant=scopedTenant??requestedTenant;
          const result=await read(tenant?path+"?cust_id="+encodeURIComponent(tenant):path,262144);
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          if(result.status!==200||!Array.isArray(result.body?.data))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set(),token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
          const text=value=>typeof value==="string"&&!!value.trim()&&new TextEncoder().encode(value).length<=256&&
            !/[\x00-\x1f\x7f-\x9f]/u.test(value);
          for(const row of result.body.data){
            if(!row||typeof row.cust_id!=="string"||(!application&&typeof row.system!=="boolean"))return {status:"UPSTREAM_ERROR"};
            if((!application&&row.system)||["","all-tenants"].includes(row.cust_id))continue;
            if((tenant&&row.cust_id!==tenant)||row.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            const name=application?row.app_name:row.name;
            if(!token(row._id)||seen.has(row._id)||!token(row.cust_id)||!text(name)||
               ((application||row.in_use!==undefined)&&!Array.isArray(row.in_use))||
               (application?(!Number.isSafeInteger(row.app_id)||row.app_id<1||!["http","https","tcp","udp","any"].includes(row.proto)):
                 !Array.isArray(row.apps)))
              return {status:"UPSTREAM_ERROR"};
            seen.add(row._id);
            items.push({id:row._id,cust_id:row.cust_id,name,assigned:row.in_use===undefined?null:row.in_use.length>0,
              ...(application?{app_id:row.app_id,proto:row.proto}:{app_count:row.apps.length})});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(nativeTrafficConfig&&(trafficGroup||trafficApplicationUpdate)){
          if(nativeRole!=="root"||!explicitOrganization)return {status:"FORBIDDEN"};
          const m=nativeTrafficConfig,isGroup=!!trafficGroup,kind=isGroup?"group":"application";
          const p=trafficGroup??trafficApplicationUpdate,{id,cust_id}=p;
          if(["all","all-tenants","all_tenants","root"].includes(cust_id.toLowerCase()))return {status:"INVALID_INPUT"};
          const target=path+"/"+encodeURIComponent(id)+"?cust_id="+encodeURIComponent(cust_id);
          const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
          const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          const fields=["proto","is_src","src_ip","dst_ip","dst_port","attribute","operate","pattern"];
          const validName=v=>typeof v==="string"&&v.trim()&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          const appIds=v=>Array.isArray(v)&&v.length>0&&v.length<=256&&v.every(x=>typeof x==="string"&&/^[0-9]{1,20}$/.test(x))&&new Set(v).size===v.length;
          const project=row=>{
            if(row?._id!==id||row.cust_id!==cust_id||row.org_id!==scopedOrganization||
              !Array.isArray(row.in_use)||row.in_use.length)return null;
            const base={id,kind,tenant_id:cust_id,organization_id:scopedOrganization,in_use:[]};
            if(isGroup){
              if(row.system!==false||!validName(row.name)||!appIds(row.apps))return null;
              return {...base,name:row.name,apps:[...row.apps].sort(),system:false};
            }
            if(!validName(row.app_name)||!Number.isSafeInteger(row.app_id)||row.app_id<1)return null;
            const criteria=Object.fromEntries(fields.filter(k=>Object.hasOwn(row,k)).map(k=>[k,row[k]]));
            criteria.src_ip=row.src_ip??"any";
            return {...base,app_name:row.app_name,app_id:row.app_id,criteria};
          };
          const load=async()=>{
            const response=await read(target,262144);
            if(!await sameIdentity()||response.status===401)return {status:"AUTH_REQUIRED"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status!==200)return {status:"NOT_OBSERVED"};
            const row=project(response.body?.data);
            if(!row)return {status:"FORBIDDEN"};
            if(new TextEncoder().encode(JSON.stringify(row)).length>12000)return {status:"LIMIT_EXCEEDED"};
            return {status:"OK",row,revision:await digest(row)};
          };
          const initial=await load();if(initial.status!=="OK")return {status:initial.status};
          const scope={tenant_id:cust_id,organization_id:scopedOrganization,build_revision:hash,definition_revision:initial.revision};
          if(m.mode==="inspect")return {status:"OK",data:{id,kind,...scope,propagation:"NOT_VERIFIED"}};
          if(m.mode==="effect"&&Object.keys(scope).some(k=>scope[k]!==m[k]))return {status:"REVISION_CHANGED"};
          let desired,body;
          if(isGroup){
            if(!validName(p.name)||!appIds(p.apps)||!appIds(p.expected.apps)||
              p.expected.name!==initial.row.name||await digest([...p.expected.apps].sort())!==await digest(initial.row.apps))return {status:"CONFLICT"};
            const catalog=await read("/api/app_list?cust_id="+encodeURIComponent(cust_id),1048576);
            if(!await sameIdentity()||catalog.status===401)return {status:"AUTH_REQUIRED"};
            if(catalog.status!==200||!catalog.body?.data||Object.getPrototypeOf(catalog.body.data)!==Object.prototype||
              p.apps.some(x=>!Object.hasOwn(catalog.body.data,x)||!validName(catalog.body.data[x])))return {status:"NOT_OBSERVED"};
            desired={...initial.row,name:p.name,apps:[...p.apps].sort()};body={name:p.name,cust_id,apps:p.apps};
          }else{
            if(await digest(initial.row.criteria)!==await digest(p.expected))return {status:"CONFLICT"};
            desired={...initial.row,criteria:p.criteria};body={cust_id,...p.criteria};
          }
          const desired_revision=await digest(desired);
          if(desired_revision===scope.definition_revision)return {status:"CONFLICT"};
          const latest=await load();if(latest.status!=="OK")return {status:latest.status};
          if(latest.revision!==initial.revision)return {status:"REVISION_CHANGED"};
          if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before:initial.row,...scope,desired_revision}};
          if(m.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},body:JSON.stringify(body)});
            await response.body?.cancel();
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const saved=await load();
            if(saved.status!=="OK"||saved.revision!==desired_revision)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,kind,propagation:"NOT_VERIFIED"}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(trafficGroup){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {cust_id,name,apps,id,expected:baseline}=trafficGroup;
          const scope="?cust_id="+encodeURIComponent(cust_id);
          const sameApps=(left,right)=>{
            if(!Array.isArray(left)||left.length!==right.length)return false;
            const members=new Set(left);
            return members.size===right.length&&right.every(value=>members.has(value));
          };
          const sameGroup=(group,groupId)=>group?._id===groupId&&group.cust_id===cust_id&&
            group.org_id===scopedOrganization&&group.system===false;
          const unassigned=group=>Array.isArray(group.in_use)&&group.in_use.length===0;
          const detail=groupId=>path+"/"+encodeURIComponent(groupId)+scope;
          if(id){
            const prior=await read(detail(id),262144),group=prior.body?.data;
            if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
            if(prior.status===403)return {status:"FORBIDDEN"};
            if(prior.status===404)return {status:"NOT_OBSERVED"};
            if(prior.status!==200||!group)return {status:"UPSTREAM_ERROR"};
            if(!sameGroup(group,id)||!unassigned(group))return {status:"FORBIDDEN"};
            if(group.name!==baseline.name||!sameApps(group.apps,baseline.apps))return {status:"CONFLICT"};
            if(name===group.name&&sameApps(group.apps,apps))
              return {status:"UNCHANGED",data:{id,name,cust_id,app_count:apps.length,assigned:false}};
          }else{
            const tenants=await read("/api/tenants?fields=cust_name,cust_id",rosterBytes);
            if(!await sameIdentity()||tenants.status===401)return {status:"AUTH_REQUIRED"};
            if(tenants.status===403)return {status:"FORBIDDEN"};
            if(tenants.status!==200||!Array.isArray(tenants.body?.data))return {status:"UPSTREAM_ERROR"};
            if(tenants.body.data.filter(tenant=>tenant?.cust_id===cust_id).length!==1)return {status:"NOT_OBSERVED"};
          }
          const list=await read("/api/app_list"+scope,1048576),catalog=list.body?.data;
          if(!await sameIdentity()||list.status===401)return {status:"AUTH_REQUIRED"};
          if(list.status===403)return {status:"FORBIDDEN"};
          if(list.status!==200||!catalog||Object.getPrototypeOf(catalog)!==Object.prototype)return {status:"UPSTREAM_ERROR"};
          if(apps.some(app=>!Object.hasOwn(catalog,app)||typeof catalog[app]!=="string"||!catalog[app].trim()))
            return {status:"NOT_OBSERVED"};
          const payload={name,cust_id,apps};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:payload,tenant:cust_id}};
          try{
            let groupId=id;
            if(id){
              const response=await fetch(detail(id),{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
                signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
                body:JSON.stringify(payload)});
              await response.body?.cancel();
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(response.status===403)return {status:"FORBIDDEN"};
              if(response.status===409)return {status:"CONFLICT"};
              if(response.status===422)return {status:"INVALID_INPUT"};
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            }else{
              const response=await read(path,262144,payload);
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(response.status===403)return {status:"FORBIDDEN"};
              if(response.status===409)return {status:"CONFLICT"};
              if(response.status===422)return {status:"INVALID_INPUT"};
              groupId=response.body?.data?._id;
              if(![200,201].includes(response.status)||typeof groupId!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(groupId))
                return {status:"OUTCOME_UNKNOWN"};
            }
            const after=await read(detail(groupId),262144),saved=after.body?.data;
            if(!await sameIdentity()||after.status!==200||!sameGroup(saved,groupId)||!unassigned(saved)||
               saved.name!==name||!sameApps(saved.apps,apps))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id:groupId,name,cust_id,app_count:apps.length,assigned:false}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(trafficApplicationUpdate){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {id,cust_id,expected:baseline,criteria}=trafficApplicationUpdate;
          const target=path+"/"+encodeURIComponent(id)+"?cust_id="+encodeURIComponent(cust_id);
          const prior=await read(target,262144),app=prior.body?.data;
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status===404)return {status:"NOT_OBSERVED"};
          if(prior.status!==200||app?._id!==id||typeof app.app_name!=="string"||!app.app_name.trim()||
             !Number.isSafeInteger(app.app_id)||app.app_id<1||!Array.isArray(app.in_use))return {status:"UPSTREAM_ERROR"};
          if(app.cust_id!==cust_id||app.org_id!==scopedOrganization||app.in_use.length)
            return {status:"FORBIDDEN"};
          const fields=["proto","is_src","src_ip","dst_ip","dst_port","attribute","operate","pattern"];
          const matches=(actual,wanted)=>fields.every(key=>
            (key==="src_ip"?actual[key]??"any":actual[key])===wanted[key]);
          if(!matches(app,baseline))return {status:"CONFLICT"};
          const data={id,app_id:app.app_id,app_name:app.app_name,cust_id,proto:criteria.proto,assigned:false};
          if(matches(baseline,criteria))return {status:"UNCHANGED",data};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:{cust_id,...criteria},tenant:cust_id}};
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify({cust_id,...criteria})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const latest=await read(target,262144),saved=latest.body?.data;
            if(!await sameIdentity()||latest.status!==200||saved?._id!==id||saved.app_id!==app.app_id||
               saved.app_name!==app.app_name||saved.cust_id!==cust_id||saved.org_id!==app.org_id||
               !Array.isArray(saved.in_use)||saved.in_use.length||!matches(saved,criteria))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(trafficApplication){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {cust_id,app_name,proto}=trafficApplication;
          const scope="?cust_id="+encodeURIComponent(cust_id);
          const inventory=await read("/api/tenants?fields=cust_name,cust_id",rosterBytes);
          if(!await sameIdentity()||inventory.status===401)return {status:"AUTH_REQUIRED"};
          if(inventory.status===403)return {status:"FORBIDDEN"};
          if(inventory.status!==200||!Array.isArray(inventory.body?.data))return {status:"UPSTREAM_ERROR"};
          if(inventory.body.data.filter(tenant=>tenant?.cust_id===cust_id).length!==1)return {status:"NOT_OBSERVED"};
          const prior=await read(path+scope,262144),rows=prior.body?.data;
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
          if(rows.some(row=>row?.cust_id===cust_id&&row.app_name===app_name))return {status:"CONFLICT"};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:trafficApplication}};
          try{
            const created=await read(path,262144,trafficApplication),id=created.body?.data?._id;
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===409)return {status:"CONFLICT"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
               rows.some(row=>row?._id===id))return {status:"OUTCOME_UNKNOWN"};
            const result=await read(path+"/"+encodeURIComponent(id)+scope,262144),app=result.body?.data;
            if(!await sameIdentity()||result.status!==200||app?._id!==id||app.org_id!==scopedOrganization||
               !Number.isSafeInteger(app.app_id)||app.app_id<1||!Array.isArray(app.in_use)||app.in_use.length!==0||
               Object.entries(trafficApplication).some(([key,value])=>app[key]!==value))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,app_id:app.app_id,app_name,cust_id,proto,assigned:false}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(logFilterRename){
          const tenant=scopedTenant,{id,expected_name,name}=logFilterRename;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"/"+encodeURIComponent(id);
          const current=await read(target,262144),row=current.body?.data;
          if(!await sameIdentity()||current.status===401)return {status:"AUTH_REQUIRED"};
          if(current.status===403)return {status:"FORBIDDEN"};
          if(current.status===404)return {status:"NOT_OBSERVED"};
          if(current.status!==200||row?._id!==id||typeof row.content!=="string"||typeof row.name!=="string")
            return {status:"UPSTREAM_ERROR"};
          if(row.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          if(row.name!==expected_name)return {status:"CONFLICT"};
          const data={id,name};
          if(name===row.name)return {status:"UNCHANGED",data};
          const renameBody={cust_id:tenant,name,content:row.content};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:renameBody}};
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify(renameBody)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const latest=await read(target,262144),saved=latest.body?.data;
            const associations=v=>Object.entries(v??{}).sort(([a],[b])=>a.localeCompare(b))
              .map(([k,ids])=>[k,Array.isArray(ids)?[...ids].sort():ids]);
            if(!await sameIdentity()||latest.status!==200||saved?._id!==id||saved.name!==name||
               saved.cust_id!==tenant||saved.org_id!==row.org_id||saved.content!==row.content||
               JSON.stringify(associations(saved.in_use))!==JSON.stringify(associations(row.in_use)))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(logFilter){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {cust_id,name,source,rules}=logFilter;
          const tenantList=await read("/api/tenants?fields=cust_name,cust_id",rosterBytes);
          if(!await sameIdentity()||tenantList.status===401)return {status:"AUTH_REQUIRED"};
          if(tenantList.status===403)return {status:"FORBIDDEN"};
          if(tenantList.status!==200||!Array.isArray(tenantList.body?.data))return {status:"UPSTREAM_ERROR"};
          if(tenantList.body.data.filter(tenant=>tenant?.cust_id===cust_id).length!==1)return {status:"NOT_OBSERVED"};
          if(source){
            const list=await read("/api/log_filter_sources",262144);
            if(!await sameIdentity()||list.status===401)return {status:"AUTH_REQUIRED"};
            if(list.status===403)return {status:"FORBIDDEN"};
            if(list.status!==200||!Array.isArray(list.body?.data))return {status:"UPSTREAM_ERROR"};
            if(!list.body.data.some(row=>row?.value===source.value&&row.label===source.label))
              return {status:"NOT_OBSERVED"};
          }
          const content={dev_type:source?.value??"",dev_type_label:source?.label??"",rules};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:{name,cust_id,content:JSON.stringify(content)}}};
          try{
            const created=await read(path,262144,{name,cust_id,content:JSON.stringify(content)});
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            const id=created.body?.data?._id;
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))
              return {status:"OUTCOME_UNKNOWN"};
            const result=await read(path+"/"+encodeURIComponent(id),262144),saved=result.body?.data;
            if(!await sameIdentity()||result.status!==200||saved?._id!==id||saved.name!==name||
               saved.cust_id!==cust_id||(saved.org_id!==undefined&&saved.org_id!==scopedOrganization)||
               typeof saved.content!=="string")return {status:"OUTCOME_UNKNOWN"};
            const fields=JSON.parse(saved.content);
            if(!source&&fields?.dev_type_label===undefined)fields.dev_type_label="";
            const usage=typeof saved.in_use==="string"?JSON.parse(saved.in_use):saved.in_use??{};
            if(!usage||Object.getPrototypeOf(usage)!==Object.prototype||
               Object.values(usage).some(refs=>!Array.isArray(refs)||refs.length!==0)||
               JSON.stringify(canonical(fields))!==JSON.stringify(canonical(content)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name,cust_id,rule_count:Object.keys(rules).length,assigned:false}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(emailRecipient||recipientTimezone){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const listPath=path+"?cust_id="+encodeURIComponent(tenant);
          const scopedRows=result=>{
            const rows=result.body?.data;
            return result.status===200&&Array.isArray(rows)&&rows.every(row=>row?.cust_id===tenant&&
              row.org_id===scopedOrganization&&typeof row.name==="string")?rows:null;
          };
          const before=await read(listPath,1048576),existing=scopedRows(before);
          if(!await sameIdentity()||before.status===401)return {status:"AUTH_REQUIRED"};
          if(before.status===403)return {status:"FORBIDDEN"};
          if(!existing)return {status:"UPSTREAM_ERROR"};
          if(recipientTimezone){
            const {id,expected:baseline,timezone}=recipientTimezone;
            const matches=existing.filter(row=>row._id===id);
            if(matches.length!==1)return {status:matches.length?"CONFLICT":"NOT_OBSERVED"};
            const [row]=matches;
            if(row.type!=="email")return {status:"FORBIDDEN"};
            if(typeof row.param!=="string"||!/^[^\s,@\x00-\x1f\x7f]+@[^\s,@\x00-\x1f\x7f]+$/u.test(row.param))
              return {status:"UPSTREAM_ERROR"};
            if((row.timezone??null)!==baseline)return {status:"CONFLICT"};
            const data={id,timezone,delivery:"NOT_VERIFIED"};
            if(timezone===baseline)return {status:"UNCHANGED",data};
            try{
              const response=await fetch(path+"/"+encodeURIComponent(id),{method:"PUT",credentials:"same-origin",
                redirect:"error",cache:"no-store",signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
                body:JSON.stringify({cust_id:tenant,name:row.name,type:"email",param:row.param,timezone})});
              await response.body?.cancel();
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(response.status===403)return {status:"FORBIDDEN"};
              if(response.status===409)return {status:"CONFLICT"};
              if(response.status===422)return {status:"INVALID_INPUT"};
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
              const saved=scopedRows(await read(listPath,1048576))?.filter(value=>value._id===id);
              if(!await sameIdentity()||saved?.length!==1||saved[0].type!=="email"||saved[0].name!==row.name||
                 saved[0].param!==row.param||(saved[0].timezone??null)!==timezone)return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          if(existing.some(row=>row.name===emailRecipient.name))return {status:"CONFLICT"};
          try{
            const created=await read(path,262144,{...emailRecipient,cust_id:tenant}),id=created.body?.data?._id;
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===409)return {status:"CONFLICT"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))
              return {status:"OUTCOME_UNKNOWN"};
            const saved=scopedRows(await read(listPath,1048576))?.filter(row=>row.name===emailRecipient.name);
            if(!await sameIdentity()||saved?.length!==1||saved[0]._id!==id||saved[0].type!=="email"||
               saved[0].param!==emailRecipient.param||(saved[0].timezone??null)!==(emailRecipient.timezone??null))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name:emailRecipient.name,type:"email"}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(reportReschedule||reportDay){
          const tenant=scopedTenant,{id}=reportReschedule??reportDay;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"/"+encodeURIComponent(id);
          const prior=await read(target,262144),row=prior.body?.data;
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status===404)return {status:"NOT_OBSERVED"};
          if(prior.status!==200||row?._id!==id)return {status:"UPSTREAM_ERROR"};
          if(row.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          if(row.version==="v2"||row.tgrp_id||row.per_tenant||row.tenants?.length||row.tenant_grps?.length||
             (row.schedule_type!==undefined&&row.schedule_type!=="schedule")||
             !["daily","weekly","monthly"].includes(row.report_frequency)||row.object_list!=="REPORT"||
             typeof row.object_data_list!=="string"||!/^custom_[A-Za-z0-9_-]+$/.test(row.object_data_list))
            return {status:"NOT_OBSERVED"};
          const recipients=typeof row.receiver_email==="string"?row.receiver_email.split(",").map(value=>value.trim()):[];
          if(!recipients.length||!recipients.every(email=>email&&reportDestinations.some(
             destination=>destination.cust_id===tenant&&destination.email===email)))return {status:"FORBIDDEN"};
          const required=["name","object_data_list","object_list","object_template_name","asset_tag","query_id","receiver_email",
            "report_frequency","report_time_range","page_orientation","table_size","send_csv","send_time","utc_offset"];
          const optional=["report_custom_range","pdf_table_size","week_day","month_day","month_nth_day","month_nth_week",
            "month_nth_weekday","report_timezone","timezone","zoom_level","refactored","report_language","theme","color_palette"];
          if(required.some(key=>!Object.hasOwn(row,key)))return {status:"UPSTREAM_ERROR"};
          const field=reportDay?(reportDay.frequency==="weekly"?"week_day":"month_day"):"send_time";
          const expected=reportDay?reportDay.expected_day:reportReschedule.expected_send_time;
          const requested=reportDay?reportDay.day:reportReschedule.send_time;
          if(reportDay&&row.report_frequency!==reportDay.frequency)return {status:"CONFLICT"};
          if(row[field]!==expected)return {status:"CONFLICT"};
          const data={id,...(reportDay?{frequency:reportDay.frequency,day:requested}:{send_time:requested}),delivery:"NOT_VERIFIED"};
          if(requested===expected)return {status:"UNCHANGED",data};
          const fields=[...required,...optional];
          const body={...Object.fromEntries(fields.filter(key=>Object.hasOwn(row,key)).map(key=>[key,row[key]])),
            cust_id:tenant,[field]:requested,schedule_type:"schedule"};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const latest=await read(target,262144),saved=latest.body?.data;
            if(!await sameIdentity()||latest.status!==200||saved?._id!==id||saved.cust_id!==tenant||
               saved.org_id!==row.org_id||saved.version!==row.version||(saved.schedule_type!==undefined&&saved.schedule_type!=="schedule")||
               fields.some(key=>JSON.stringify(canonical(saved[key]))!==JSON.stringify(canonical(body[key]))))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(reportSchedule){
          const tenant=scopedTenant;
          const {dashboard_id,recipients,...form}=reportSchedule;
          if(!tenant||!recipients.every(email=>reportDestinations.some(
            destination=>destination.cust_id===tenant&&destination.email===email)))return {status:"FORBIDDEN"};

          const dashboardPath="/api/custom_objects/dashboard/"+encodeURIComponent(dashboard_id)+
            "?cust_id="+encodeURIComponent(tenant);
          const source=await read(dashboardPath,262144),dashboard=source.body?.data;
          if(!await sameIdentity()||source.status===401)return {status:"AUTH_REQUIRED"};
          if(source.status===403)return {status:"FORBIDDEN"};
          if(source.status===404)return {status:"NOT_OBSERVED"};
          if(source.status!==200||dashboard?.id!==dashboard_id||dashboard.object_type!=="dashboard"||
             typeof dashboard.name!=="string"||!dashboard.name.trim())return {status:"UPSTREAM_ERROR"};
          if(dashboard.cust_id!==tenant)return {status:"FORBIDDEN"};

          const body={...form,cust_id:tenant,object_list:"REPORT",object_data_list:"custom_"+dashboard_id,
            object_template_name:dashboard.name,receiver_email:recipients.join(","),asset_tag:"",query_id:null,
            schedule_type:"schedule"};
          try{
            const created=await read(path,262144,body),id=created.body?.data?._id;
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))
              return {status:"OUTCOME_UNKNOWN"};
            const after=await read(path+"/"+encodeURIComponent(id),262144),saved=after.body?.data;
            if(!await sameIdentity()||after.status!==200||saved?._id!==id||
               (saved.org_id!==undefined&&saved.org_id!==scopedOrganization))return {status:"OUTCOME_UNKNOWN"};
            const savedRecipients=typeof saved.receiver_email==="string"?saved.receiver_email.split(",").map(v=>v.trim()):[];
            const {receiver_email,schedule_type,...fields}=body;
            if((saved.schedule_type!==undefined&&saved.schedule_type!==schedule_type)||
               Object.entries(fields).some(([key,value])=>saved[key]!==value)||
               savedRecipients.length!==recipients.length||!recipients.every(email=>savedRecipients.includes(email)))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name:form.name,dashboard_id,report_frequency:form.report_frequency}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(rbacTenant){
          if(nativeRole==="tenant"&&rbacTenant!==scopedTenant)return {status:"FORBIDDEN"};
          const scope=await read("/api/tenants/"+encodeURIComponent(rbacTenant),262144);
          if(!await sameIdentity()||scope.status===401)return {status:"AUTH_REQUIRED"};
          if(scope.status===403)return {status:"FORBIDDEN"};
          if(scope.status===404)return {status:"NOT_OBSERVED"};
          if(scope.status!==200||scope.body?.data?.cust_id!==rbacTenant)return {status:"UPSTREAM_ERROR"};
          const scopeOrg=scope.body.data.org_id;
          if(scopeOrg!==undefined&&scopeOrg!==scopedOrganization)return {status:"FORBIDDEN"};
          const result=await read(path+"?cust_id="+encodeURIComponent(rbacTenant),1048576),rows=result.body?.data;
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          if(result.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
          const ident=value=>typeof value==="string"&&/^[A-Za-z0-9_.:-]{1,128}$/.test(value);
          const items=[],seen=new Set(),referenced=new Set();
          for(const row of rows){
            if(!row||!ident(row.user_id)||!ident(row.priv_profile_id)||seen.has(row.user_id))return {status:"UPSTREAM_ERROR"};
            if(row.cust_id!==rbacTenant||row.user_role!=="tenant"||
               (row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
            seen.add(row.user_id);
            referenced.add(row.priv_profile_id);
            items.push({user_id:row.user_id,profile_id:row.priv_profile_id});
          }
          const profiles=[];
          if(referenced.size){
            const names=await read("/api/privilege_profiles/_names",1048576);
            if(!await sameIdentity()||names.status===401)return {status:"AUTH_REQUIRED"};
            if(names.status===403)return {status:"FORBIDDEN"};
            if(names.status!==200||!Array.isArray(names.body?.data))return {status:"UPSTREAM_ERROR"};
            const matched=new Map();
            for(const row of names.body.data){
              if(!referenced.has(row?.profile_id))continue;
              if((row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
              if(typeof row.display_name!=="string"||!row.display_name.trim()||
                 /[\x00-\x1f\x7f-\x9f]/u.test(row.display_name)||matched.has(row.profile_id))return {status:"UPSTREAM_ERROR"};
              matched.set(row.profile_id,row.display_name);
            }
            for(const profile_id of referenced)profiles.push({profile_id,display_name:matched.get(profile_id)??null});
          }
          return {status:"OK",data:{cust_id:rbacTenant,items,profiles,completeness:"unverified"}};
        }
        const readCaseRelations=async(detail,row,tenant,asked=null)=>{
          const response=await(asked??read(detail+"/alerts",262144));
          if(!asked&&!await sameIdentity()||response.status===401)return {status:"AUTH_REQUIRED"};
          if(response.status===403)return {status:"FORBIDDEN"};
          if(response.status===404)return {status:"NOT_OBSERVED"};
          const rows=response.body?.data;
          if(response.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
          if(rows.length>1000)return {status:"LIMIT_EXCEEDED"};
          if(rows.length>row.size)return {status:"REVISION_CHANGED"};
          const refs=[],seen=new Set();
          for(const r of rows){
            if(![r?._id,r?._index].every(v=>typeof v==="string"&&v&&v.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v))||
               !/^(?:aella|stellar-index-v1)-ser-/.test(r._index))return {status:"UPSTREAM_ERROR"};
            if((r.tenantid!==undefined&&r.tenantid!==tenant)||(r.cust_id!==undefined&&r.cust_id!==tenant)||
               (r.org_id!==undefined&&r.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
            const key=r._index+"/"+r._id;
            if(seen.has(key))return {status:"UPSTREAM_ERROR"};
            seen.add(key);refs.push({id:r._id,index:r._index});
          }
          refs.sort((a,b)=>{const x=a.index+"/"+a.id,y=b.index+"/"+b.id;return x<y?-1:x>y?1:0;});
          return {status:"OK",refs};
        };
        // Why an Alert the Case names is not asked for, or null. The Case is of the tenant; the place of an Alert may not be.
        const unreadPlace=({id,index})=>{
          if(validSerReference(id,index)&&!(restrictedBuild&&allowScopedAlert&&!recordRef(id,index,"ser")))return null;
          return /^aella-ser-\d{4}\.\d{2}\.\d{2}-./.test(index)&&!recordRef("a",index,"ser")?"place_names_another_tenant":"place_in_an_unknown_form";
        };
        const caseRelationRevision=async(row,tenant,refs)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
          new TextEncoder().encode(JSON.stringify([binding,hash,tenant,row._id,row.org_id??null,row.status,row.severity,row.size,refs])))))
          .map(x=>x.toString(16).padStart(2,"0")).join("");
        // `event_score` is what the product's screens show, `score` what the detection gave the raw event.
        const sides={source:"srcip",destination:"dstip",host:"hostip"},factFields=["score","severity","event_score","fidelity","event_status",
          "event_name","xdr_event.display_name","verdict","srcport","dstport",...Object.values(sides).flatMap(key=>[key,key+"_host"])];
        if(op.id==="case.detail"){
          if(alertRef&&!scopedTenant&&!selectedCase)return {status:"FORBIDDEN"};
          const detail=path+"/"+encodeURIComponent(detailId);
          // A Case page needs both, and neither answer depends on the other.
          // The page before this one, in the same call, ended with both of them: that is where this one begins.
          const paged=selectedCase&&parameters.include_alerts===true,ended=paged&&callWindow?.ended?.detail===detail?callWindow.ended:null;
          if(paged&&callWindow)callWindow.ended=null;
          const relationsAhead=ended?.relations??(paged?read(detail+"/alerts",262144):null);
          relationsAhead?.catch(()=>{});
          const response=await(ended?.response??read(detail,262144)),row=response.body?.data;
          if(!await sameIdentity()||response.status===401)return {status:"AUTH_REQUIRED"};
          if(response.status===403)return {status:"FORBIDDEN"};
          if(response.status===404)return {status:"NOT_OBSERVED"};
          if(response.status!==200||row?._id!==detailId||typeof row.cust_id!=="string"||!row.cust_id)
            return {status:"UPSTREAM_ERROR"};
          if((nativeRole==="tenant"&&row.cust_id!==scopedTenant)||(selectedCase&&row.cust_id!==selected)||
             (row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          if(!["New","In Progress","Escalated","Resolved","Cancelled"].includes(row.status)||
             !["Low","Medium","High","Critical"].includes(row.severity)||!Number.isSafeInteger(row.size)||row.size<0)
            return {status:"UPSTREAM_ERROR"};
          const projected={id:detailId,cust_id:row.cust_id,status:row.status,severity:row.severity,alert_count:row.size};
          if(selectedCase&&parameters.include_alerts===true){
            // Use the existing reviewed relationship GET and scoped SER
            // lookup, not an inferred pagination or alternate endpoint.
            const first=await readCaseRelations(detail,row,selected,relationsAhead);
            if(first.status!=="OK")return first;
            const offset=parameters.offset??0;
            const relation_revision=await caseRelationRevision(row,selected,first.refs);
            if(parameters.expected_revision!==undefined&&relation_revision!==parameters.expected_revision)return {status:"REVISION_CHANGED"};
            if(offset>0&&offset>=first.refs.length)return {status:"NOT_OBSERVED"};
            // An Alert that is not where the Case says, or at a place that is not asked for, is no reason to hide the others, and
            // never counts as one that was read. A refusal of the product in the middle of the call still ends the call. Evidence
            // is whole or none.
            const associated_alerts=[],unread_alerts=[];
            const includeSource=parameters.include_source===true;
            // Each Alert is a read of its own, so a group is read side by side, as the product's own pages do. A group is
            // always waited for as a whole: nothing is still being read after a refusal.
            const wanted=first.refs.slice(offset,offset+(includeSource?4:20)),together=10;
            for(let i=0;i<wanted.length;i+=together){
              const refs=wanted.slice(i,i+together);
              const group=await Promise.allSettled(refs.map(ref=>{
                const reason=unreadPlace(ref);
                return reason?{status:"FORBIDDEN",unread:reason}:readScopedAlert({...ref,include_source:includeSource});
              }));
              for(const [at,{reason,value:verified}] of group.entries()){
                if(verified===undefined)throw reason;
                if(verified.status==="OK")associated_alerts.push(verified.data);
                else if(verified.unread&&!includeSource)unread_alerts.push({...refs[at],reason:verified.unread});
                else return {status:verified.status};
              }
            }
            // What closes the page (session, Case, relations, build, roster and owner) are independent readings of the same
            // moment. PoC APAC answers each in 120 to 400 ms, and one after another they took longer than the Alerts. They
            // are asked for together after the last Alert, judged in the same order as before, and the person is checked
            // after all of them.
            const closing=[read("/auth/is_authenticated",65536),read(detail,262144),read(detail+"/alerts",262144),
              ...askRoster(selected)];
            await Promise.allSettled(closing);
            const signed=await closing[0];
            if(signed.status!==200||signed.body?.isAuthenticated!==true)return {status:"AUTH_REQUIRED"};
            const after=await closing[1],last=after.body?.data;
            if(!await sameIdentity()||after.status===401)return {status:"AUTH_REQUIRED"};
            if(after.status===403)return {status:"FORBIDDEN"};
            if(after.status===404)return {status:"NOT_OBSERVED"};
            if(after.status!==200||!last)return {status:"UPSTREAM_ERROR"};
            if(["_id","cust_id","org_id","status","severity","size"].some(k=>last[k]!==row[k]))
              return {status:"REVISION_CHANGED"};
            const second=await readCaseRelations(detail,row,selected,closing[2]);
            if(second.status!=="OK")return second;
            if(JSON.stringify(first.refs)!==JSON.stringify(second.refs))return {status:"REVISION_CHANGED"};
            const membership=await selectedRoster(selected,true,closing.slice(3));
            if(membership.status!=="OK")return membership;
            if(callWindow)callWindow.ended={detail,response:closing[1],relations:closing[2]};
            return {status:"OK",data:{...projected,selected_tenant_id:selected,organization_evidence:row.org_id===undefined?"not_returned":"matched",
              execution_authority:"unverified",associated_alerts,observed_association_count:first.refs.length,
              association_coverage:associated_alerts.length===row.size?"count_matched":"partial",offset,relation_revision,
              ...(unread_alerts.length?{unread_alerts}:{}),next_offset:offset+wanted.length<first.refs.length?offset+wanted.length:null,
              snapshot:"non_atomic",completeness:"unverified"}};
          }
          if(alertRef){
            const related=await read(detail+"/alerts",262144);
            if(!await sameIdentity()||related.status===401)return {status:"AUTH_REQUIRED"};
            if(related.status===403)return {status:"FORBIDDEN"};
            if(related.status===404)return {status:"NOT_OBSERVED"};
            if(related.status!==200||!Array.isArray(related.body?.data))return {status:"UPSTREAM_ERROR"};
            if(selectedCase&&(row.size===0||related.body.data.length>1000))return {status:"NOT_OBSERVED"};
            const matches=related.body.data.filter(item=>item?._id===alertRef.id&&item._index===alertRef.index);
            if(matches.length!==1)return {status:matches.length===0?"NOT_OBSERVED":"UPSTREAM_ERROR"};
            const verified=await readScopedAlert(alertRef);
            if(verified.status!=="OK")return verified;
            projected.related_alert=alertRef;
          }
          if(selectedCase){
            const membership=await selectedRoster();
            if(membership.status!=="OK")return membership;
            return {status:"OK",data:{...projected,selected_tenant_id:selected,organization_evidence:row.org_id===undefined?"not_returned":"matched",
              execution_authority:"unverified"}};
          }
          return {status:"OK",data:projected};
        }
        if(alertRef)return readScopedAlert(alertRef);
        function factsOf(row){
          const words=v=>typeof v==="string"&&v.trim().length>0&&v.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          const count=v=>Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER,facts={};
          const put=(into,key,value,test)=>{if(test(value))into[key]=value;};
          put(facts,"name",row.xdr_event?.display_name,words);
          for(const [key,from] of [["event_name","event_name"],["status","event_status"],["verdict","verdict"]])put(facts,key,row[from],words);
          for(const key of ["event_score","score","severity","fidelity"])put(facts,key,row[key],count);
          for(const [side,key] of Object.entries(sides)){
            const at={};
            put(at,"ip",row[key],words);put(at,"host",row[key+"_host"],words);
            if(side!=="host")put(at,"port",row[side==="source"?"srcport":"dstport"],count);
            if(at.ip||at.host)facts[side]=at;
          }
          return facts;
        }
        async function readScopedAlert({id,index,include_source=false}){
          const selectedRead=selectedEvent||selectedCase;
          if(include_source&&!selectedEvent&&!(selectedCase&&parameters.include_alerts===true&&parameters.include_source===true))
            return {status:"INVALID_INPUT"};
          const tenant=selectedRead?selected:scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          let row,original_record,original_event;
          let nodes=0;
          const bounded=(v,depth=0)=>{
            if(++nodes>16384||depth>32)return false;
            if(v===null||typeof v==="string"||typeof v==="boolean")return true;
            if(typeof v==="number")return Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER;
            if(Array.isArray(v))return v.every(x=>bounded(x,depth+1));
            return v&&Object.getPrototypeOf(v)===Object.prototype&&Object.values(v).every(x=>bounded(x,depth+1));
          };
          const fits=v=>{
            nodes=0;
            return v&&Object.getPrototypeOf(v)===Object.prototype&&bounded(v)&&new TextEncoder().encode(JSON.stringify(v)).length<=131072;
          };
          const kinds={adr:"traffic",maltrace:"idps",syslog:"syslog",wineventlog:"windows_event",ade:"sensor"};
          const eventOf=(index,id,family,source,former)=>fits(source)?
            {state:"read",index,id,record_family:kinds[family],tenantid:tenant,...former,source}:{state:"not_read",reason:"larger_than_one_record_may_be",index,id};
          // Whether the record the product answered with lies where it was asked for. Its ID and tenant were compared before. Most
          // records name that place themselves. One that was copied or moved still has an old name: then the index the product
          // says it read has to be the one asked for, or one of the product behind that family, and the old name is told.
          const placeOf=(hit,id,index,family,backing)=>{
            const own=hit._source.stellar_index_id,from=hit._index;
            if(backing)return from===index&&recordRef(id,own,family)?{}:{reason:"the_product_answered_in_another_form"};
            const behind=typeof from==="string"?/^stellar-index-v1-([a-z]+)-/.exec(from)?.[1]:undefined,elsewhere={reason:"the_product_answered_from_another_place"};
            if(from!==index&&(behind!==undefined&&behind!==family||typeof from==="string"&&from.startsWith("aella-")))return elsewhere;
            if(own===index)return {};
            if(typeof own!=="string"||!/^[A-Za-z0-9._-]{1,256}$/.test(own))return {reason:"the_product_answered_in_another_form"};
            const place=originalPlace(from);
            return from===index||place?.backing&&place.family===family?{former:{read_from:from,former_index:own}}:elsewhere;
          };
          // The event an Alert was made from. What keeps it from being read is told by name and never refuses the Alert.
          const readOriginalEvent=async alert=>{
            const index=alert.orig_index,id=alert.orig_id,none=reason=>({state:"not_read",reason});
            if(index===undefined&&id===undefined)
              return none(Array.isArray(alert.correlation_info)&&alert.correlation_info.length?"alert_joins_several_events":"alert_names_no_original");
            if(typeof index!=="string"||typeof id!=="string"||!index||!id)return none("alert_names_half_of_the_place");
            const place=originalPlace(index),known=/^[A-Za-z0-9_=-]{1,230}$/.test(id);
            if(!known||index.length>256||/[\x00-\x1f\x7f-\x9f]/u.test(index))return none("place_in_an_unknown_form");
            const at=reason=>({state:"not_read",reason,index,id});
            if(!place)return at("index_family_not_supported");
            if(!place.backing&&!recordRef(id,index,place.family))return at("place_names_another_tenant");
            let answer;
            try{answer=await read("/api/getRecord/"+index+"/"+id,262144,null,false,{id,index,family:place.family});}
            catch(error){
              if(error?.message==="Response too large")return at("larger_than_one_record_may_be");
              if(error?.name==="AbortError")return at("the_product_did_not_answer_in_time");
              throw error;
            }
            if(answer.status===403)return at("the_product_refused_the_record");
            if(answer.status===404)return at("the_product_no_longer_has_the_record");
            const hit=answer.body?.data,source=hit?._source;
            if(answer.status===200&&hit?.found===false)return at("the_product_no_longer_has_the_record");
            if(answer.status!==200||hit?.found!==true||hit._id!==id||!source)return at("the_product_answered_in_another_form");
            if(source.tenantid!==tenant)return at("record_belongs_to_another_tenant");
            const {reason,former}=placeOf(hit,id,index,place.family,place.backing);
            return reason?at(reason):eventOf(index,id,place.family,source,former);
          };
          if(restrictedBuild){
            if(!allowScopedAlert||!selectedRead)throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
            const getRecord=async(id,index,family)=>{
              if(!recordRef(id,index,family))return {status:family==="ser"?"FORBIDDEN":"UPSTREAM_ERROR"};
              const result=await read("/api/getRecord/"+index+"/"+id,262144,null,false,{id,index,family});
              if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
              if(result.status===403)return {status:"FORBIDDEN",unreadable:"the_product_refused_the_record"};
              if(result.status===404)return {status:"NOT_OBSERVED",unreadable:"the_product_no_longer_has_the_record"};
              const hit=result.body?.data,source=hit?._source;
              // The response _index is a backing index, not the requested alias.
              if(result.status!==200||hit?.found!==true||hit._id!==id||backingSer(index)&&hit._index!==index)return {status:"UPSTREAM_ERROR"};
              if(source?.tenantid!==tenant)return {status:"FORBIDDEN"};
              if(family==="ser")return {status:"OK",source};
              // A record of the tenant whose place is not proven is not handed on, and is no reason to refuse the page.
              const {reason,former}=placeOf(hit,id,index,family,false);
              return reason?{status:"UPSTREAM_ERROR",unreadable:reason}:{status:"OK",source,former};
            };
            const alert=await getRecord(id,index,"ser");
            if(alert.status!=="OK")return {status:alert.status,...(selectedCase&&alert.status==="NOT_OBSERVED"?{unread:alert.unreadable}:{})};
            row=alert.source;
            if(!Number.isSafeInteger(row.timestamp)||row.timestamp<0)return {status:"UPSTREAM_ERROR"};
            // Only the original families proven on this build are looked up. An index
            // of another form is never requested and carries no original_record proof.
            const family=/^aella-(syslog|adr|maltrace)-/.exec(row.orig_index)?.[1];
            // One that names only half of its place cannot be looked up either: the Core tells it as `incomplete`.
            if(selectedCase&&include_source&&family&&typeof row.orig_id==="string"){
              const original=await getRecord(row.orig_id,row.orig_index,family);
              // An original the product no longer serves (retention, access) is missing evidence for one Alert, not a reason
              // to refuse the Alerts of the page: the Alert keeps its locator and carries no proof. An original that was
              // read and belongs elsewhere, or does not match, still refuses the page.
              if(original.status==="OK"){
                original_record={orig_index:row.orig_index,orig_id:row.orig_id,found:true,tenantid:tenant};
                if(originalEvents)original_event=eventOf(row.orig_index,row.orig_id,family,original.source,original.former);
              }else if(!original.unreadable)return {status:original.status};
              else if(originalEvents)original_event={state:"not_read",index:row.orig_index,id:row.orig_id,reason:original.unreadable};
            }
          }else{
            const query={size:1,timeout:"2s",track_total_hits:false,_source:include_source?true:["tenantid","timestamp",...factFields],
              query:{constant_score:{filter:{bool:{must:[
                {term:{"tenantid.keyword":tenant}},{term:{_index:index}},{ids:{values:[id]}}]}}}}};
            const result=await read("/api/asset_events",262144,{query}),data=result.body?.data,hits=data?.hits?.hits;
            if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
            if(result.status===403)return {status:"FORBIDDEN"};
            if(result.status===200&&data?.timed_out===true)return {status:"DEADLINE_REACHED"};
            if(result.status!==200||data?.timed_out!==false||data?._shards?.failed!==0||!Array.isArray(hits))
              return {status:"UPSTREAM_ERROR"};
            if(hits.length===0)return {status:"NOT_OBSERVED"};
            const hit=hits[0];
            row=hit?._source;
            if(hits.length!==1||hit?._id!==id||hit?._index!==index||!row||
               !Number.isSafeInteger(row.timestamp)||row.timestamp<0)return {status:"UPSTREAM_ERROR"};
            if(row.tenantid!==tenant)return {status:"FORBIDDEN"};
          }
          if(originalEvents&&include_source&&selectedRead&&!original_event)original_event=await readOriginalEvent(row);
          // A Case page asks for session, build, roster and owner once, after its last Alert and before it answers.
          if(selectedRead&&!(selectedCase&&parameters.include_alerts===true)){
            const after=await read("/auth/is_authenticated",65536);
            if(after.status!==200||after.body?.isAuthenticated!==true)return {status:"AUTH_REQUIRED"};
            // A nested Case page already checks exact ownership on entry
            // and exit. Do not add one owner GET per associated Alert.
            const membership=await selectedRoster(tenant,!selectedCase);
            if(membership.status!=="OK")return membership;
          }
          const projected={id,index,timestamp:row.timestamp,...(selectedRead?{selected_tenant_id:selected,tenantid:row.tenantid,execution_authority:"unverified"}:{})};
          for(const field of ["score","severity"]){
            if(!Object.hasOwn(row,field))continue;
            const n=row[field];
            if(!Number.isFinite(n)||Math.abs(n)>Number.MAX_SAFE_INTEGER)return {status:"UPSTREAM_ERROR"};
            projected[field]=n;
          }
          // What a person asks first about an Alert comes with the same read, without its whole record.
          if(selectedRead&&!include_source){const facts=factsOf(row);if(Object.keys(facts).length)projected.facts=facts;}
          if(include_source){
            if(!fits(row))return {status:"LIMIT_EXCEEDED"};
            if(original_record)projected.original_record=original_record;
            if(original_event)projected.original_event=original_event;
            projected.source=row;
            projected.source_fidelity="native_json";
          }
          return {status:"OK",data:projected};
        }
        if(caseCreate){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const reference=row=>row?._index+"/"+row?._id;
          const expectedRefs=new Set(caseCreate.map(reference));
          const matches=rows=>Array.isArray(rows)&&rows.length===expectedRefs.size&&
            new Set(rows.map(reference)).size===expectedRefs.size&&rows.every(row=>expectedRefs.has(reference(row)));
          // Native Alerts uses SER references for case creation. The existing
          // scoped SER search verifies every exact index/ID before the write.
          const groups=new Map();
          for(const {_index,_id} of caseCreate){
            if(!groups.has(_index))groups.set(_index,[]);
            groups.get(_index).push(_id);
          }
          const clauses=Array.from(groups,([index,values])=>({bool:{filter:[{term:{_index:index}},{ids:{values}}]}}));
          const query={size:caseCreate.length,timeout:"2s",track_total_hits:false,_source:["tenantid"],
            query:{constant_score:{filter:{bool:{must:[{term:{"tenantid.keyword":tenant}}],
              should:clauses,minimum_should_match:1}}}}};
          const found=await read("/api/asset_events",262144,{query}),data=found.body?.data;
          if(!await sameIdentity()||found.status===401)return {status:"AUTH_REQUIRED"};
          if(found.status===403)return {status:"FORBIDDEN"};
          if(found.status!==200||data?.timed_out!==false||data?._shards?.failed!==0||!Array.isArray(data?.hits?.hits))
            return {status:"UPSTREAM_ERROR"};
          if(data.hits.hits.some(row=>row?._source?.tenantid!==tenant))return {status:"FORBIDDEN"};
          if(!matches(data.hits.hits))return {status:"NOT_OBSERVED"};
          const validCase=(row,id)=>row?._id===id&&row.cust_id===tenant&&
            (row.org_id===undefined||row.org_id===scopedOrganization);
          try{
            const createBody={cust_id:tenant,alerts:caseCreate};
            if(nativePlan)return {status:"NATIVE_PLAN",data:{body:createBody}};
            const created=await read(path,262144,createBody);
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===409)return {status:"CONFLICT"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            const id=created.body?.data?._id;
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
               !validCase(created.body.data,id))return {status:"OUTCOME_UNKNOWN"};
            const detail=path+"/"+encodeURIComponent(id),saved=await read(detail,262144);
            const alerts=await read(detail+"/alerts",262144);
            if(!await sameIdentity()||saved.status!==200||!validCase(saved.body?.data,id)||
               alerts.status!==200||!matches(alerts.body?.data))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,alert_count:caseCreate.length}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(caseComment){
          const {id,comment,comment_id:existingId,expected_comment}=caseComment,author=nativeUserId;
          const rootComment=!!nativeCaseCommentPlan&&nativeRole==="root";
          // Only the private Artifact-bound candidate can select a Root
          // tenant. The legacy operation stays account-bound; no Partner
          // delegation or implicit all-tenant scope is introduced.
          const tenant=rootComment?nativeCaseCommentPlan.tenant_id:scopedTenant;
          const membership=async()=>rootComment?selectedRoster(tenant):{status:"OK"};
          // A Case may omit org_id on this DP build. In that specific
          // Root-selected case, require positive ownership evidence from
          // the existing exact tenant detail contract, not the roster alone.
          const ownership=async row=>{
            if(!nativeCaseCommentPlan)return {status:"OK"};
            if(row.org_id===scopedOrganization)return {status:"OK",proof:null};
            if(!rootComment||row.org_id!==undefined)return {status:"FORBIDDEN"};
            const response=await read("/api/tenants/"+encodeURIComponent(tenant),262144);
            if(!await sameIdentity()||response.status===401)return {status:"AUTH_REQUIRED"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===404)return {status:"NOT_OBSERVED"};
            if(response.status!==200||response.body?.data?.cust_id!==tenant)return {status:"UPSTREAM_ERROR"};
            if(response.body.data.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            return {status:"OK",proof:{cust_id:tenant,org_id:response.body.data.org_id}};
          };
          if(!tenant||(nativeCaseCommentPlan&&(!explicitOrganization||tenant!==nativeCaseCommentPlan.tenant_id)))
            return {status:"FORBIDDEN"};
          const initialMembership=await membership();
          if(initialMembership.status!=="OK")return initialMembership;
          const detail=path+"/"+encodeURIComponent(id);
          const sameCase=row=>row?._id===id&&row.cust_id===tenant&&
            (row.org_id===undefined||row.org_id===scopedOrganization);
          const before=await read(detail,262144);
          if(!await sameIdentity()||before.status===401)return {status:"AUTH_REQUIRED"};
          if(before.status===403)return {status:"FORBIDDEN"};
          if(before.status===404)return {status:"NOT_OBSERVED"};
          if(before.status!==200||before.body?.data?._id!==id)return {status:"UPSTREAM_ERROR"};
          if(!sameCase(before.body.data))return {status:"FORBIDDEN"};
          const owner=await ownership(before.body.data);
          if(owner.status!=="OK")return owner;
          const target=detail+"/comments";
          const existing=await read(target,262144);
          if(!await sameIdentity()||existing.status===401)return {status:"AUTH_REQUIRED"};
          if(existing.status===403)return {status:"FORBIDDEN"};
          if(existing.status!==200||!Array.isArray(existing.body?.data))return {status:"UPSTREAM_ERROR"};
          const ownedComment=row=>row?.case_id===id&&row.user===author;
          const sameComment=row=>ownedComment(row)&&row.comment===comment;
          if(nativeCaseCommentPlan!==null){
            const m=nativeCaseCommentPlan,mode=m.mode??"plan",marker="Artifact SHA-256: "+m.analysis_sha256;
            if(tenant!==m.tenant_id||!explicitOrganization)
              return {status:"FORBIDDEN"};
            // Whether a comment is there does not depend on the product build it was planned on, only on whose Case it is.
            if(mode!=="plan"&&(mode==="effect"&&m.build_revision!==hash||m.organization_id!==scopedOrganization))
              return {status:"REVISION_CHANGED"};
            if(new TextEncoder().encode(comment).length>4000||
               !comment.startsWith("DataRelay Reach | External AI assessment (not native AI verdict)\n"+marker+"\n"))
              return {status:"INVALID_INPUT"};
            const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
              Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
            const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
              new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            // Bind the fallback proof into the existing durable revision.
            // Keep the original revision format for explicit Case org_id.
            // The product computes the clock of a running metric on every read. Only
            // those two values are left out; its state, start, stop and name still count.
            const still=row=>row.metrics===null||typeof row.metrics!=="object"||Array.isArray(row.metrics)?row:
              {...row,metrics:Object.fromEntries(Object.entries(row.metrics).map(([key,metric])=>{
                if(metric===null||typeof metric!=="object"||Array.isArray(metric))return [key,metric];
                const {elapsed_ms:_,as_of:__,...rest}=metric;
                return [key,rest];
              }))};
            const caseDigest=row=>digest(owner.proof===null?still(row):{case:still(row),tenant_ownership:owner.proof});
            const confirmOwnership=async row=>{
              const check=await ownership(row);
              if(check.status!=="OK")return check;
              return JSON.stringify(check.proof)===JSON.stringify(owner.proof)?
                {status:"OK"}:{status:"REVISION_CHANGED"};
            };
            const order=rows=>[...rows].sort((a,b)=>a._id<b._id?-1:a._id>b._id?1:0);
            const rows=existing.body.data,seen=new Set();
            for(const row of rows){
              if(!row||typeof row._id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row._id)||
                 row.case_id!==id||typeof row.user!=="string"||!row.user||row.user.length>256||
                 typeof row.comment!=="string"||seen.has(row._id))return {status:"UPSTREAM_ERROR"};
              seen.add(row._id);
              if((row.comment.split("\n")[1]===marker||row.comment===comment)&&
                 !(mode==="reconcile"&&(m.assigned_id===null||row._id===m.assigned_id)&&sameComment(row)))return {status:"CONFLICT"};
            }
            const checkRelations=async row=>{
              if(!Number.isSafeInteger(row.size)||row.size<0)return {status:"UPSTREAM_ERROR"};
              const relation=await readCaseRelations(detail,row,tenant);
              if(relation.status!=="OK")return relation;
              return {status:await caseRelationRevision(row,tenant,relation.refs)===m.relation_revision?"OK":"REVISION_CHANGED"};
            };
            if(mode==="reconcile"){
              // Another session can submit identical text. Only the receipt identifies this comment.
              const found=rows.filter(sameComment);
              if(found.length>1)return {status:"CONFLICT"};
              if(found.length!==1||found[0]._id!==m.assigned_id)return {status:"NOT_OBSERVED"};
              // What other people did to the Case since does not undo the comment. It is reported and not judged.
              const others=await digest(order(rows.filter(row=>row!==found[0])));
              const finalMembership=await membership();
              if(finalMembership.status!=="OK")return finalMembership;
              if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
              return {status:"OK",data:{id,assigned_id:found[0]._id,tenant_id:tenant,organization_id:scopedOrganization,
                analysis_sha256:m.analysis_sha256,other_comments_unchanged:others===m.comments_revision}};
            }
            const initialRelation=await checkRelations(before.body.data);
            if(initialRelation.status!=="OK")return initialRelation;
            const case_revision=await caseDigest(before.body.data),comments_revision=await digest(order(rows));
            if(mode==="effect"&&(case_revision!==m.case_revision||comments_revision!==m.comments_revision))
              return {status:"REVISION_CHANGED"};
            const last=await read(detail,262144),lastComments=await read(target,262144);
            if(!await sameIdentity()||last.status===401||lastComments.status===401)return {status:"AUTH_REQUIRED"};
            if(last.status===403||lastComments.status===403)return {status:"FORBIDDEN"};
            if(last.status!==200||lastComments.status!==200||!sameCase(last.body?.data)||!Array.isArray(lastComments.body?.data))
              return {status:"REVISION_CHANGED"};
            if(await caseDigest(last.body.data)!==case_revision||await digest(order(lastComments.body.data))!==comments_revision)
              return {status:"REVISION_CHANGED"};
            const finalOwner=await confirmOwnership(last.body.data);
            if(finalOwner.status!=="OK")return finalOwner;
            const finalMembership=await membership();
            if(finalMembership.status!=="OK")return finalMembership;
            // Check the original relationship inside the final evaluator,
            // not just in the preceding Carrier inventory read.
            const finalRelation=await checkRelations(last.body.data);
            if(finalRelation.status!=="OK")return finalRelation;
            if(mode==="plan")return {status:"NATIVE_PLAN",data:{body:{comment},case_revision,comments_revision,
              tenant_id:tenant,organization_id:scopedOrganization,build_revision:hash}};
            try{
              const created=await read(target,262144,{comment}),item=created.body?.data;
              if(created.refusal!==undefined){
                // Refused, and the comments of the Case are the ones there were before: nothing was written.
                const now=await read(target,262144);
                return now.status===200&&Array.isArray(now.body?.data)&&await digest(order(now.body.data))===comments_revision&&await sameIdentity()?
                  {status:"UPSTREAM_REFUSED",data:{reason:created.refusal}}:{status:"OUTCOME_UNKNOWN"};
              }
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(![200,201].includes(created.status)||typeof item?._id!=="string"||
                 !/^[A-Za-z0-9_-]{1,128}$/.test(item._id)||seen.has(item._id)||!sameComment(item)){
                const later=await read(target,262144);
                const matches=later.status===200&&Array.isArray(later.body?.data)?later.body.data.filter(row=>row?.case_id===id&&sameComment(row)):[];
                const found=matches.length===1?matches[0]._id:null;
                if(typeof found==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(found)&&!seen.has(found)&&
                   (await membership()).status==="OK"&&await sameIdentity())return {status:"OUTCOME_UNKNOWN",data:{observed_id:found}};
                return {status:"OUTCOME_UNKNOWN"};
              }
              // Commit the assigned ID to the existing durable creation
              // receipt path, then perform separate independent readback.
              return {status:"NATIVE_CREATION_RECEIPT",data:{id:item._id}};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          if(existingId){
            const previous=existing.body.data.filter(row=>row?._id===existingId);
            if(!previous.length)return {status:"NOT_OBSERVED"};
            if(previous.length!==1)return {status:"CONFLICT"};
            if(!ownedComment(previous[0]))return {status:"FORBIDDEN"};
            if(previous[0].comment!==expected_comment)return {status:"CONFLICT"};
            if(expected_comment===comment)return {status:"UNCHANGED",data:{id,comment_id:existingId}};
          }
          try{
            let comment_id=existingId;
            if(existingId){
              const response=await fetch(target+"/"+encodeURIComponent(existingId),{method:"PUT",
                credentials:"same-origin",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(8000),
                headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
                body:JSON.stringify({comment})});
              await response.body?.cancel();
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(response.status===403)return {status:"FORBIDDEN"};
              if(response.status===409)return {status:"CONFLICT"};
              if(response.status===422)return {status:"INVALID_INPUT"};
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            }else{
              const created=await read(target,262144,{comment}),item=created.body?.data;
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(created.status===403)return {status:"FORBIDDEN"};
              if(created.status===409)return {status:"CONFLICT"};
              if(created.status===422)return {status:"INVALID_INPUT"};
              comment_id=item?._id;
              if(![200,201].includes(created.status)||typeof comment_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(comment_id)||
                 !sameComment(item)||existing.body.data.some(row=>row?._id===comment_id))return {status:"OUTCOME_UNKNOWN"};
            }
            const saved=await read(target,262144);
            const matches=Array.isArray(saved.body?.data)?saved.body.data.filter(row=>row?._id===comment_id):[];
            const verified=await read(detail,262144);
            if(!await sameIdentity()||saved.status!==200||matches.length!==1||!sameComment(matches[0])||
               verified.status!==200||!sameCase(verified.body?.data))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,comment_id}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(caseRename||caseStatus){
          const {id}=caseRename??caseStatus,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const detail=path+"/"+encodeURIComponent(id);
          const readback=await read(detail,262144),prior=readback.body?.data;
          if(!await sameIdentity()||readback.status===401)return {status:"AUTH_REQUIRED"};
          if(readback.status===403)return {status:"FORBIDDEN"};
          if(readback.status===404)return {status:"NOT_OBSERVED"};
          if(readback.status!==200||prior?._id!==id||typeof prior.name!=="string")return {status:"UPSTREAM_ERROR"};
          if(prior.cust_id!==tenant||(prior.org_id!==undefined&&prior.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          const preserved=["cust_id","org_id","ticket_id","severity","assignee","tags","size"];
          let data,body;
          if(caseStatus){
            const {expected_status,expected_resolution,status,resolution}=caseStatus;
            if(prior.status!==expected_status||(prior.resolution??"")!==expected_resolution)return {status:"CONFLICT"};
            data={id,status,resolution,alert_update_requested:false};
            if(status===expected_status&&resolution===expected_resolution)return {status:"UNCHANGED",data};
            body={status};
            if(status==="Resolved"||status==="Cancelled"){
              body.resolution=resolution;
              body.update_alerts=false;
            }else if(expected_resolution)body.resolution="";
            preserved.push("name");
          }else{
            const {expected_name,name}=caseRename;
            if(prior.name!==expected_name)return {status:"CONFLICT"};
            data={id,name};
            if(name===expected_name)return {status:"UNCHANGED",data};
            body={name};
            preserved.push("status","resolution");
          }
          try{
            const response=await fetch(detail,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",...((caseRename||caseStatus)&&nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},body:JSON.stringify(body)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const verified=await read(detail,262144),saved=verified.body?.data;
            if(!await sameIdentity()||verified.status!==200||saved?._id!==id||
               (caseStatus?saved.status!==data.status||(saved.resolution??"")!==data.resolution:saved.name!==data.name)||
               preserved.some(key=>JSON.stringify(saved[key])!==JSON.stringify(prior[key])))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(connectorAction||connectorFilters||adInterval){
          const {id,expected_active,testing}=connectorAction??connectorFilters??adInterval,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const detail="/api/connectors/"+encodeURIComponent(id);
          const before=await read(detail,262144),row=before.body?.data;
          if(!await sameIdentity()||before.status===401)return {status:"AUTH_REQUIRED"};
          if(before.status===403)return {status:"FORBIDDEN"};
          if(before.status===404)return {status:"NOT_OBSERVED"};
          const token=value=>typeof value==="string"&&value.trim()&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
          if(before.status!==200||row?._id!==id||!token(row.name)||!token(row.category)||
             typeof row.active!=="boolean")return {status:"UPSTREAM_ERROR"};
          if(row.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          const configMode=nativeConnectorConfig,inspectConfig=configMode?.mode==="inspect";
          if(configMode&&(row.org_id!==scopedOrganization||!scopedOrganization))return {status:"FORBIDDEN"};
          if(connectorFilters||adInterval){
            if(row.is_collect!==true||row.type==="webhook-ingest"||
               (adInterval&&(row.type!=="ad"||row.is_respond!==false)))return {status:"FORBIDDEN"};
            if(!token(row.type)||!token(row.run_on)||typeof row.is_respond!=="boolean")return {status:"UPSTREAM_ERROR"};
          }else if(testing){
            if(row.type!=="ad")return {status:"FORBIDDEN"};
            if(!token(row.run_on))return {status:"UPSTREAM_ERROR"};
          }else{
            if(row.is_collect!==true||row.is_respond!==false)return {status:"FORBIDDEN"};
            if(row.active!==expected_active)return {status:"CONFLICT"};
            if(row.active)return {status:"UNCHANGED",data:{id,active:true}};
          }
          // Both native routes resolve a stored name/category/tenant tuple.
          const query=new URLSearchParams({name:row.name,category:row.category,cust_id:tenant});
          const inventory=await read("/api/connectors?"+query,262144);
          if(!await sameIdentity()||inventory.status===401)return {status:"AUTH_REQUIRED"};
          if(inventory.status===403)return {status:"FORBIDDEN"};
          if(inventory.status!==200||!Array.isArray(inventory.body?.data))return {status:"UPSTREAM_ERROR"};
          const candidates=inventory.body.data.filter(item=>
            item?.name===row.name&&item.category===row.category&&item.cust_id===tenant);
          const matches=item=>item?._id===id&&item.name===row.name&&item.category===row.category&&
            item.cust_id===tenant&&item.org_id===row.org_id&&item.type===row.type&&
            item.run_on===row.run_on&&item.is_collect===row.is_collect&&item.is_respond===row.is_respond;
          if(candidates.length!==1||!matches(candidates[0])||candidates[0].active!==row.active)return {status:"CONFLICT"};
          if(connectorFilters||adInterval){
            const existingIds=value=>value==null?[]:Array.isArray(value)&&value.every(entry=>
              typeof entry?.id==="string")?value.map(entry=>entry.id):null;
            const sameIds=(left,right)=>left!==null&&left.length===right.length&&
              left.every((entry,index)=>entry===right[index]);
            const baseline=connectorFilters?.expected??existingIds(row.filter_list);
            const filter_ids=connectorFilters?.filter_ids??baseline;
            if(baseline===null||!sameIds(existingIds(row.filter_list),baseline))return {status:"CONFLICT"};
            const data=adInterval?{id,interval_minutes:adInterval.interval_minutes,propagation:"NOT_VERIFIED"}:
              {id,filter_ids,propagation:"NOT_VERIFIED"};
            if(!inspectConfig&&connectorFilters&&sameIds(filter_ids,baseline))return {status:"UNCHANGED",data};

            const catalog=await read(path+"/configurations",4194304);
            if(!await sameIdentity()||catalog.status===401)return {status:"AUTH_REQUIRED"};
            if(catalog.status===403)return {status:"FORBIDDEN"};
            const schemas=catalog.body?.data;
            const category=schemas&&Object.hasOwn(schemas,row.category)?schemas[row.category]:null;
            const schema=category&&Object.hasOwn(category,row.type)?category[row.type]:null;
            if(catalog.status!==200||!schema||Object.getPrototypeOf(schema)!==Object.prototype)
              return {status:"NOT_OBSERVED"};

            let conf;
            try{conf=typeof row.conf==="string"?JSON.parse(row.conf):null;}catch{return {status:"UPSTREAM_ERROR"};}
            if(!conf||Object.getPrototypeOf(conf)!==Object.prototype)return {status:"UPSTREAM_ERROR"};
            const flattenFields=fields=>{
              if(!Array.isArray(fields))throw Error("Invalid connector configuration schema");
              return fields.flatMap(field=>{
                if(!field||typeof field.field_name!=="string")throw Error("Invalid connector configuration field");
                return [field,...flattenFields(field.children??[])];
              });
            };
            let fields,activeFields;
            try{
              activeFields=[...flattenFields(schema.common_fields??[]),...flattenFields(schema.collect_fields??[])];
              const responseFields=flattenFields(schema.response_fields??[]);
              fields=[...activeFields,...responseFields];
              if(row.is_respond)activeFields=fields;
            }catch{return {status:"UPSTREAM_ERROR"};}
            // Mirror the native editor's toggle while leaving the redacted configuration intact.
            const advanced_setting=fields.some(field=>field.dependency==="advanced_setting"&&Object.hasOwn(conf,field.field_name));
            if(fields.some(field=>(field.type==="password"||field.encode)&&Object.hasOwn(conf,field.field_name)))
              return {status:"FORBIDDEN"};
            if(Object.keys(conf).some(key=>!activeFields.some(field=>field.field_name===key&&
               (field.dependency!=="parent_value"||conf[field.parent_field]===field.parent_value))))
              return {status:"CONFLICT"};

            const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
            const digest=async b=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical({...b,conf:JSON.parse(b.conf),id,org_id:scopedOrganization,active:row.active})))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            const original={cust_id:tenant,name:row.name,category:row.category,type:row.type,is_collect:row.is_collect,is_respond:row.is_respond,run_on:row.run_on,
              conf:row.conf,filter_list:baseline,advanced_setting};
            let configScope;
            if(configMode){
              if(new TextEncoder().encode(JSON.stringify(original)).length>12000||!Array.isArray(baseline)||
                baseline.length>256||new Set(baseline).size!==baseline.length||!baseline.every(x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x)))
                return {status:"LIMIT_EXCEEDED"};
              configScope={build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization,definition_revision:await digest(original)};
              const auth=await read("/auth/is_authenticated",65536);
              if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
              if(inspectConfig)return {status:"OK",data:{id,...configScope,propagation:"NOT_VERIFIED"}};
              if(configMode.mode==="effect"&&Object.keys(configScope).some(k=>configMode[k]!==configScope[k]))return {status:"REVISION_CHANGED"};
            }
            if(adInterval){
              if(!activeFields.some(field=>field.field_name==="interval"&&field.type==="number"&&
                 field.backend_validator==="positive_integer"&&!field.dependency))return {status:"NOT_OBSERVED"};
              const observed=typeof conf.interval==="string"&&/^[1-9][0-9]*$/.test(conf.interval)?Number(conf.interval):conf.interval;
              if(observed!==adInterval.expected_minutes)return {status:"CONFLICT"};
              if(observed===adInterval.interval_minutes)return {status:"UNCHANGED",data};
            }
            if(connectorFilters&&filter_ids.length){
              const available=await read("/api/logfwd_filters?"+new URLSearchParams({cust_id:tenant}),1048576);
              if(!await sameIdentity()||available.status===401)return {status:"AUTH_REQUIRED"};
              if(available.status===403)return {status:"FORBIDDEN"};
              const filters=available.body?.data;
              if(available.status!==200||!Array.isArray(filters))return {status:"UPSTREAM_ERROR"};
              for(const filterId of filter_ids){
                const found=filters.filter(filter=>filter?._id===filterId);
                if(found.length!==1)return {status:found.length?"CONFLICT":"NOT_OBSERVED"};
                const [filter]=found;
                if(![tenant,"all-tenants"].includes(filter.cust_id)||
                   (filter.org_id!==undefined&&filter.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
                try{
                  if(JSON.parse(filter.content)?.dev_type!=="")return {status:"INVALID_INPUT"};
                }catch{return {status:"UPSTREAM_ERROR"};}
              }
            }

            const latest=await read(detail,262144),current=latest.body?.data;
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            if(latest.status===403)return {status:"FORBIDDEN"};
            if(latest.status!==200||!matches(current)||current.active!==row.active||
               current.modified_at!==row.modified_at||current.conf!==row.conf||
               !sameIds(existingIds(current.filter_list),baseline))return {status:"CONFLICT"};
            const {name,category:connectorCategory,type,is_collect,is_respond,run_on}=current;
            const before={cust_id:tenant,name,category:connectorCategory,type,is_collect,is_respond,run_on,
              conf:current.conf,filter_list:filter_ids,advanced_setting};
            const body=adInterval?{...before,conf:JSON.stringify({...conf,interval:adInterval.interval_minutes})}:before;
            if(configMode){
              if(new TextEncoder().encode(JSON.stringify(body)).length>12000||filter_ids.length>256)return {status:"LIMIT_EXCEEDED"};
              const desired_revision=await digest(body);
              if(desired_revision===configScope.definition_revision)return {status:"CONFLICT"};
              if(configMode.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before:original,...configScope,desired_revision,active:row.active}};
              if(configMode.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
            }
            if(nativePlan&&adInterval)return {status:"NATIVE_PLAN",data:{body,before}};
            try{
              const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
                signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",
                  ...((adInterval||configMode)&&nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},body:JSON.stringify(body)});
              await response.body?.cancel();
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(response.status===403)return {status:"FORBIDDEN"};
              if(response.status===409)return {status:"CONFLICT"};
              if(response.status===422)return {status:"INVALID_INPUT"};
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
              const saved=await read(detail,262144),after=saved.body?.data;
              if(!await sameIdentity()||saved.status!==200||!matches(after)||after.active!==row.active||
                 !sameIds(existingIds(after.filter_list),filter_ids))return {status:"OUTCOME_UNKNOWN"};
              if(adInterval){
                const {interval,...rest}=JSON.parse(after.conf);
                const {interval:priorInterval,...prior}=conf;
                if(![adInterval.interval_minutes,String(adInterval.interval_minutes)].includes(interval)||
                   Object.keys(rest).length!==Object.keys(prior).length||Object.keys(prior).some(key=>
                     !Object.hasOwn(rest,key)||JSON.stringify(prior[key])!==JSON.stringify(rest[key])))
                  return {status:"OUTCOME_UNKNOWN"};
              }else if(after.conf!==row.conf)return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          if(testing){
            query.set("type",row.type);
            query.set("id",id);
            try{
              const result=await read(path+"?"+query,262144);
              if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
              if(result.status===403)return {status:"FORBIDDEN"};
              const code=result.body?.data?.status;
              if(result.status!==200||(code!==200&&(!Number.isInteger(code)||code<400||code>599)))
                return {status:"OUTCOME_UNKNOWN"};
              const after=await read(detail,262144);
              if(!await sameIdentity()||after.status!==200||!matches(after.body?.data))
                return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data:{id,connectivity:code===200?"PASSED":"FAILED",ingestion:"NOT_VERIFIED"}};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          try{
            const response=await fetch(path+"?"+query,{method:"PUT",credentials:"same-origin",
              redirect:"error",cache:"no-store",signal:AbortSignal.timeout(8000)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await read(detail,262144),saved=after.body?.data;
            if(!await sameIdentity()||after.status!==200||!matches(saved)||saved.active!==true)
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,active:true}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(parserDraft){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {cust_id,parser_name,raw_log,config_json,id:draftId}=parserDraft,org_id=scopedOrganization;
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const encoded=JSON.stringify(canonical(config_json));
          const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(encoded))))
            .map(byte=>byte.toString(16).padStart(2,"0")).join("");
          if(!parserDraftApprovals.some(entry=>entry.cust_id===cust_id&&entry.parser_name===parser_name&&entry.sha256===digest))
            return {status:"FORBIDDEN"};
          const scope=await read("/api/tenants/"+encodeURIComponent(cust_id),262144);
          if(!await sameIdentity()||scope.status===401)return {status:"AUTH_REQUIRED"};
          if(scope.status===403)return {status:"FORBIDDEN"};
          if(scope.status===404)return {status:"NOT_OBSERVED"};
          if(scope.status!==200||scope.body?.data?.cust_id!==cust_id||
             (scope.body.data.org_id!==undefined&&scope.body.data.org_id!==org_id))return {status:"FORBIDDEN"};
          const query="?"+new URLSearchParams({org_id,cust_id});
          const detail=draftId?path+"/"+encodeURIComponent(draftId)+query:null;
          let draftBaseline;
          if(detail){
            const candidate=await read(detail,262144),saved=candidate.body;
            if(!await sameIdentity()||candidate.status===401)return {status:"AUTH_REQUIRED"};
            if(candidate.status===403)return {status:"FORBIDDEN"};
            if(candidate.status===404)return {status:"NOT_OBSERVED"};
            if(candidate.status!==200||saved?.id!==draftId)return {status:"UPSTREAM_ERROR"};
            if(saved.org_id!==org_id||saved.cust_id!==cust_id)return {status:"FORBIDDEN"};
            if(saved.type!=="custom"||saved.mode!=="modular"||saved.status!=="draft"||
               saved.parser_name!==parser_name||JSON.stringify(canonical(saved.config_json))!==encoded)
              return {status:"CONFLICT"};
            draftBaseline=JSON.stringify(canonical(saved));
          }else{
            const prior=await read(path+query+"&"+new URLSearchParams({parser_name,mode:"modular",type:"custom",per_page:"100"}),262144);
            if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
            if(prior.status===403)return {status:"FORBIDDEN"};
            if(prior.status!==200||!Array.isArray(prior.body?.parsers)||!Number.isSafeInteger(prior.body.total)||
               prior.body.total<prior.body.parsers.length)return {status:"UPSTREAM_ERROR"};
            if(prior.body.parsers.some(item=>item?.parser_name===parser_name))return {status:"CONFLICT"};
            if(prior.body.total!==prior.body.parsers.length)return {status:"NOT_OBSERVED"};
          }
          let preview;
          try{preview=await read(path+"/dryrun",262144,{org_id,cust_id,mode:"modular",raw_log,config_json});}
          catch{return {status:"UPSTREAM_ERROR"};}
          if(!await sameIdentity()||preview.status===401)return {status:"AUTH_REQUIRED"};
          if(preview.status===403)return {status:"FORBIDDEN"};
          if([400,422].includes(preview.status))return {status:"VALIDATION_FAILED"};
          if(preview.status!==200||!Array.isArray(preview.body?.results))return {status:"UPSTREAM_ERROR"};
          const states=new Map();
          for(const row of preview.body.results){
            if(typeof row?.step_type!=="string"||states.has(row.step_type))return {status:"UPSTREAM_ERROR"};
            states.set(row.step_type,row.status);
          }
          if(preview.body.error!=null||[...states.values()].includes("failed")||states.get("parsing")!=="success")
            return {status:"VALIDATION_FAILED"};
          if(detail){
            const latest=await read(detail,262144);
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            if(latest.status===403)return {status:"FORBIDDEN"};
            if(latest.status!==200||JSON.stringify(canonical(latest.body))!==draftBaseline)return {status:"CONFLICT"};
          }
          const template={org_id,cust_id,parser_name,version:new Date().toISOString(),mode:"modular",type:"custom",status:detail?"inactive":"draft",config_json};
          try{
            const created=await read(detail??path+query,262144,template),id=created.body?.id;
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===409)return {status:"CONFLICT"};
            if([400,422].includes(created.status))return {status:"INVALID_INPUT"};
            if(![200,201].includes(created.status)||(draftId&&id!==draftId)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))
              return {status:"OUTCOME_UNKNOWN"};
            const result=await read(path+"/"+encodeURIComponent(id)+query,262144),saved=result.body;
            if(!await sameIdentity()||result.status!==200||saved?.id!==id||
               ["org_id","cust_id","parser_name","version","mode","type","status"].some(key=>saved[key]!==template[key])||
               JSON.stringify(canonical(saved.config_json))!==encoded)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,cust_id,parser_name,status:template.status,sample_validation:"SUCCESS",deployment:"NOT_RUN"}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(approvedParserActivation){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {id,cust_id,parser_name,expected:priorStatus}=approvedParserActivation,org_id=scopedOrganization;
          if(!parserDraftApprovals.some(entry=>entry.cust_id===cust_id&&entry.parser_name===parser_name))
            return {status:"FORBIDDEN"};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const query="?"+new URLSearchParams({org_id,cust_id}),detail=path+"/"+encodeURIComponent(id)+query;
          const response=await read(detail,262144),row=response.body;
          if(!await sameIdentity()||response.status===401)return {status:"AUTH_REQUIRED"};
          if(response.status===403)return {status:"FORBIDDEN"};
          if(response.status===404)return {status:"NOT_OBSERVED"};
          if(response.status!==200||row?.id!==id)return {status:"UPSTREAM_ERROR"};
          if(row.cust_id!==cust_id||row.org_id!==org_id||row.type!=="custom"||row.mode!=="modular")return {status:"FORBIDDEN"};
          if(row.parser_name!==parser_name||row.status!==priorStatus)return {status:"CONFLICT"};
          if(typeof row.version!=="string"||!row.version.trim()||!row.config_json||typeof row.config_json!=="object")
            return {status:"NOT_OBSERVED"};
          const encoded=JSON.stringify(canonical(row.config_json));
          const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(encoded))))
            .map(byte=>byte.toString(16).padStart(2,"0")).join("");
          if(!parserDraftApprovals.some(entry=>entry.cust_id===cust_id&&entry.parser_name===parser_name&&entry.sha256===digest))
            return {status:"FORBIDDEN"};
          const data={id,cust_id,parser_name,status:"active",propagation:"NOT_VERIFIED"};
          if(priorStatus==="active")return {status:"UNCHANGED",data};
          const next={org_id,cust_id,parser_name,version:row.version,type:"custom",mode:"modular",status:"active",config_json:row.config_json};
          try{
            const updated=await read(detail,262144,next);
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(updated.status===403)return {status:"FORBIDDEN"};
            if(updated.status===409)return {status:"CONFLICT"};
            if([400,422].includes(updated.status))return {status:"INVALID_INPUT"};
            if(updated.status!==200||updated.body?.id!==id)return {status:"OUTCOME_UNKNOWN"};
            const verified=await read(detail,262144),saved=verified.body;
            if(!await sameIdentity()||verified.status!==200||saved?.id!==id||
               ["org_id","cust_id","parser_name","version","status","type","mode"].some(key=>saved[key]!==next[key])||
               JSON.stringify(canonical(saved.config_json))!==encoded)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(builtinParserActivation){
          if(nativeRole!=="root")return {status:"FORBIDDEN"};
          const {id,cust_id,expected:baseline}=builtinParserActivation,org_id=scopedOrganization;
          const query="?"+new URLSearchParams({org_id,cust_id});
          const detail=path+"/"+encodeURIComponent(id)+query;
          const prior=await read(detail,262144),parser=prior.body;
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status===404)return {status:"NOT_OBSERVED"};
          if(prior.status!==200||!parser||typeof parser!=="object")return {status:"UPSTREAM_ERROR"};
          if(parser.org_id!==org_id||parser.cust_id!==cust_id||parser.type!=="built-in")return {status:"FORBIDDEN"};
          const token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
          const text=value=>typeof value==="string"&&!!value.trim()&&new TextEncoder().encode(value).length<=256&&
            !/[\x00-\x1f\x7f-\x9f]/u.test(value);
          const {mode,parser_name,version,parser_conf_id}=parser;
          const sameParser=value=>value?.org_id===org_id&&value.cust_id===cust_id&&value.type==="built-in"&&
            value.mode===mode&&value.parser_name===parser_name&&value.version===version&&
            (mode==="modular"?value.parser_conf_id===parser_conf_id:value.id===id&&value.port===parser.port);
          if(!["legacy","modular"].includes(mode)||!text(parser_name)||!text(version)||!token(parser.id)||
             (mode==="modular"?(!token(parser_conf_id)||parser.id!==id&&id!=="modular_builtin_"+parser_conf_id):
               parser.id!==id||!Number.isInteger(parser.port)||parser.port<1||parser.port>65535))
            return {status:"UPSTREAM_ERROR"};
          if(parser.status!==baseline)return {status:"CONFLICT"};
          const data=savedId=>({id:savedId,cust_id,mode,status:"active",propagation:"NOT_VERIFIED"});
          if(baseline==="active")return {status:"UNCHANGED",data:data(parser.id)};
          // The built-in operation uses the installed configuration. Do not send
          // config_json or any executable parser content returned by GET.
          const body=[{parser_id:id,data:{org_id,cust_id,type:"built-in",mode,parser_name,version,status:"active"}}];
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body}};
          try{
            const response=await read(path+"/bulk"+query,262144,body);
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if([400,422].includes(response.status))return {status:"INVALID_INPUT"};
            const result=response.body,summary=result?.summary;
            if(response.status!==200||result?.global_error!=null||summary?.total!==1||
               summary.success_count!==1||summary.failure_count!==0||!Array.isArray(result.results)||
               result.results.length!==1||result.results[0]?.status!=="success")return {status:"OUTCOME_UNKNOWN"};
            const after=await read(detail,262144),saved=after.body;
            if(!await sameIdentity()||after.status!==200||!sameParser(saved)||
               !token(saved.id)||saved.status!=="active"||
               (result.results[0].data?.id!==undefined&&result.results[0].data.id!==saved.id))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:data(saved.id)};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(logSourceParser&&nativeLogSourcePlan!==null){
          const p=parameters,m=nativeLogSourcePlan,tenant=scopedTenant,org=scopedOrganization;
          if(!tenant)return {status:"FORBIDDEN"};
          const scope={tenant_id:tenant,organization_id:org,build_revision:hash};
          if(m.mode==="effect"&&Object.keys(scope).some(k=>m[k]!==scope[k]))return {status:"REVISION_CHANGED"};
          const target=path+"?cust_id="+encodeURIComponent(tenant);
          const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
          const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          const scalar=v=>typeof v==="string"&&v.trim().length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          const validAddresses=a=>Array.isArray(a)&&a.length>0&&a.length<=128&&a.every(scalar)&&new Set(a).size===a.length;
          const load=async()=>{
            const result=await read(target,262144),auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
            if(result.status===403)return {status:"FORBIDDEN"};
            if(result.status!==200||!Array.isArray(result.body?.data))return {status:"UPSTREAM_ERROR"};
            const rows=result.body.data.filter(r=>r?._id===p.id);
            if(rows.length!==1)return {status:rows.length?"CONFLICT":"NOT_OBSERVED"};
            const d=rows[0];
            if(d.cust_id!==tenant||d.org_id!==org)return {status:"FORBIDDEN"};
            if(!validAddresses(d.addresses)||![514,6514,443].includes(d.ingestion_port)||typeof d.tls!=="boolean"||typeof d.udp!=="boolean"||
              !Number.isInteger(d.parser_port)||d.parser_port<1||d.parser_port>65535||!scalar(d.parser_port_name))return {status:"UPSTREAM_ERROR"};
            const before={_id:p.id,cust_id:tenant,org_id:org,addresses:d.addresses,ingestion_port:d.ingestion_port,tls:d.tls,udp:d.udp,
              parser_port:d.parser_port,parser_port_name:d.parser_port_name};
            return {status:"OK",before,definition_revision:await digest(before)};
          };
          const first=await load();if(first.status!=="OK")return {status:first.status};
          const {before,definition_revision}=first;
          const projection=(d,rev)=>({id:p.id,ingestion_port:d.ingestion_port,tls:d.tls,udp:d.udp,
            parser_port:d.parser_port,parser_port_name:d.parser_port_name,address_count:d.addresses.length,
            definition_revision:rev,...scope,propagation:"NOT_VERIFIED"});
          if(m.mode==="inspect")return {status:"OK",data:projection(before,definition_revision)};
          if(definition_revision!==p.definition_revision)return {status:"REVISION_CHANGED"};
          const c=p.change,desired={...before};
          if(c.kind==="parser"){
            desired.parser_port=c.parser_port;desired.parser_port_name=c.parser_port_name;
          }else{
            const old=before.addresses.map(normalizeSourceIp);
            if(old.some(a=>!a)||new Set(old).size!==old.length)return {status:"CONFLICT"};
            desired.addresses=[...before.addresses,...c.addresses.filter(a=>!old.includes(normalizeSourceIp(a)))];
            if(!validAddresses(desired.addresses))return {status:"INVALID_INPUT"};
          }
          const desired_revision=await digest(desired);
          if(desired_revision===definition_revision)return {status:"CONFLICT"};
          const {org_id,...entry}=desired,body=[entry];
          const latest=await load();
          if(latest.status!=="OK")return {status:latest.status};
          if(latest.definition_revision!==definition_revision)return {status:"REVISION_CHANGED"};
          if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before,definition_revision,desired_revision,...scope}};
          if(m.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},
              body:JSON.stringify(body)});
            await response.body?.cancel();
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await load();
            if(after.status!=="OK"||after.definition_revision!==desired_revision)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:projection(after.before,desired_revision)};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(logSourceParser){
          const tenant=scopedTenant,{id,expected_port,expected_name,additions,expected:baseline}=logSourceParser;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"?cust_id="+encodeURIComponent(tenant);
          const selection=result=>Array.isArray(result.body?.data)?result.body.data.filter(row=>row?._id===id):null;
          const prior=await read(target,262144),rows=selection(prior);
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status!==200||!rows||rows.length>1)return {status:"UPSTREAM_ERROR"};
          if(!rows.length)return {status:"NOT_OBSERVED"};
          const row=rows[0];
          if(row.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          const adding=additions!==undefined;
          const parser_port=adding?row.parser_port:logSourceParser.parser_port;
          const parser_port_name=adding?row.parser_port_name:logSourceParser.parser_port_name;
          if(!adding&&(row.parser_port!==expected_port||row.parser_port_name!==expected_name))return {status:"CONFLICT"};
          const {addresses,ingestion_port,tls,udp}=row;
          if(!Array.isArray(addresses)||!addresses.length||!addresses.every(address=>typeof address==="string"&&address)||
             new Set(addresses).size!==addresses.length||![514,6514,443].includes(ingestion_port)||
             typeof tls!=="boolean"||typeof udp!=="boolean")return {status:"UPSTREAM_ERROR"};
          let desired=addresses,data={id,parser_port,parser_port_name};
          if(adding){
            if(!Number.isInteger(parser_port)||parser_port<1||parser_port>65535||
               typeof parser_port_name!=="string"||!parser_port_name.trim())return {status:"UPSTREAM_ERROR"};
            const current=addresses.map(normalizeSourceIp);
            if(current.some(ip=>ip===null)||new Set(current).size!==current.length||
               baseline.length!==current.length||!baseline.every(ip=>current.includes(normalizeSourceIp(ip))))
              return {status:"CONFLICT"};
            desired=[...addresses,...additions.filter(ip=>!current.includes(normalizeSourceIp(ip)))];
            data={id,address_count:desired.length,added_count:desired.length-addresses.length};
            if(data.added_count===0)return {status:"UNCHANGED",data};
          }else if(parser_port===expected_port&&parser_port_name===expected_name)return {status:"UNCHANGED",data};
          const body={_id:id,cust_id:tenant,addresses:desired,ingestion_port,tls,udp,parser_port,parser_port_name};
          if(nativePlan&&!adding)return {status:"NATIVE_PLAN",data:{body}};
          try{
            const response=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),
              headers:{"Content-Type":"application/json",...(!adding&&nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify([body])});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const result=await read(target,262144),updated=selection(result),saved=updated?.[0];
            if(!await sameIdentity()||result.status!==200||updated?.length!==1||
               saved.cust_id!==tenant||saved.org_id!==row.org_id||saved.parser_port!==parser_port||saved.parser_port_name!==parser_port_name||
               saved.ingestion_port!==ingestion_port||saved.tls!==tls||saved.udp!==udp||
               !Array.isArray(saved.addresses)||saved.addresses.length!==desired.length)return {status:"OUTCOME_UNKNOWN"};
            const normalize=adding?normalizeSourceIp:value=>value;
            const stored=new Set(saved.addresses.map(normalize));
            if(!desired.every(address=>stored.has(normalize(address))))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(logSource){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const scopedPath=path+"?cust_id="+encodeURIComponent(tenant);
          const withinScope=row=>row?.cust_id===tenant&&(row.org_id===undefined||row.org_id===scopedOrganization);
          const matches=row=>{
            if(!withinScope(row)||row.ingestion_port!==logSource.ingestion_port||row.parser_port!==logSource.parser_port||
               row.parser_port_name!==logSource.parser_port_name||row.tls!==logSource.tls||row.udp!==logSource.udp||
               !Array.isArray(row.addresses)||row.addresses.length!==logSource.addresses.length)return false;
            const addresses=new Set(row.addresses);
            return logSource.addresses.every(value=>addresses.has(value));
          };
          const prior=await read(scopedPath,262144);
          if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status!==200||!Array.isArray(prior.body?.data))return {status:"UPSTREAM_ERROR"};
          if(!prior.body.data.every(withinScope))return {status:"FORBIDDEN"};
          if(prior.body.data.some(matches))return {status:"CONFLICT"};
          const body={_id:"",cust_id:tenant,...logSource};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body}};
          try{
            const result=await read(path,262144,body);
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(result.status===403)return {status:"FORBIDDEN"};
            if(result.status===409)return {status:"CONFLICT"};
            if(result.status===422)return {status:"INVALID_INPUT"};
            const id=result.body?.data?._id;
            if(![200,201].includes(result.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
               prior.body.data.some(row=>row?._id===id))return {status:"OUTCOME_UNKNOWN"};
            const after=await read(scopedPath,262144),rows=after.body?.data;
            if(!await sameIdentity()||after.status!==200||!Array.isArray(rows))return {status:"OUTCOME_UNKNOWN"};
            const exact=rows.filter(row=>row?._id===id);
            if(exact.length!==1||!matches(exact[0]))return {status:"OUTCOME_UNKNOWN"};
            const {addresses,...configuration}=logSource;
            return {status:"OK",data:{id,...configuration,address_count:addresses.length}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        const receiverConf=row=>{
          try{
            const conf=JSON.parse(row?.receiver_conf);
            return conf&&Object.getPrototypeOf(conf)===Object.prototype?conf:null;
          }catch{return null;}
        };
        const receiverEditsSupported=()=>typeof document!=="undefined"&&
          document.querySelector('meta[name="saasEnabled"]')?.getAttribute("data-value")!=="true";
        const lookupAnalyzer=async name=>{
          const result=await read("/api/data_refinery",1048576);
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          if(result.status===404)return {status:"NOT_OBSERVED"};
          if(result.status!==200||!Array.isArray(result.body?.data))return {status:"UPSTREAM_ERROR"};
          const matches=result.body.data.filter(row=>row?.dr_name===name);
          if(matches.length!==1)return {status:matches.length?"CONFLICT":"NOT_OBSERVED"};
          const [analyzer]=matches;
          if(analyzer.org_id!==undefined&&analyzer.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
          if(typeof analyzer.ip_address!=="string"||!analyzer.ip_address.trim())return {status:"UPSTREAM_ERROR"};
          return {status:"OK",address:analyzer.ip_address};
        };
        const receiverDestination=(row,endpoint,analyzerAddress=null)=>{
          if(!endpoint.data_analyzer)return !row.dr_name&&(row.ip??row.recv_ip)===endpoint.host&&row.port===endpoint.port;
          const address=row.ip??row.recv_ip;
          return row.dr_name===endpoint.data_analyzer&&(!analyzerAddress||!address||address===analyzerAddress);
        };
        if(receiverEndpoint){
          if(nativeRole!=="root"||!receiverEditsSupported())return {status:"FORBIDDEN"};
          const {id,expected:baseline,endpoint}=receiverEndpoint;
          const target=path+"/"+encodeURIComponent(id);
          const initial=await read(target,262144),row=initial.body?.data;
          if(!await sameIdentity()||initial.status===401)return {status:"AUTH_REQUIRED"};
          if(initial.status===403)return {status:"FORBIDDEN"};
          if(initial.status===404)return {status:"NOT_OBSERVED"};
          if(initial.status!==200||row?.id!==id||typeof row.name!=="string"||
             typeof row.cust_id!=="string")return {status:"UPSTREAM_ERROR"};
          if(row.type!=="json"||
             (row.org_id!==undefined&&row.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          const conf=receiverConf(row);
          if(!conf)return {status:"UPSTREAM_ERROR"};
          const configMode=nativeReceiverConfig;
          if(configMode){
            const tenant=parameters.selected_tenant_id;
            if(!explicitOrganization||row.org_id!==scopedOrganization||row.cust_id!==tenant)return {status:"FORBIDDEN"};
            const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
            const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            const address=v=>typeof v==="string"&&v.length<=253&&/^[A-Za-z0-9.:%_-]+$/.test(v);
            const analyzerName=v=>typeof v==="string"&&v.trim()===v&&v.length>0&&v.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
            const managed=async name=>{
              const result=await read("/api/data_refinery",1048576);
              if(!await sameIdentity()||result.status!==200||!Array.isArray(result.body?.data))return null;
              const rows=result.body.data.filter(x=>x?.dr_name===name);
              if(rows.length!==1||rows[0].org_id!==scopedOrganization||!address(rows[0].ip_address))return null;
              return rows[0].ip_address;
            };
            const project=async(entry,cfg)=>{
              const host=entry.ip??entry.recv_ip;
              if(entry.id!==id||entry.cust_id!==tenant||entry.org_id!==scopedOrganization||entry.type!=="json"||
                typeof entry.name!=="string"||!entry.name.trim()||!["http","https"].includes(cfg?.transport))return null;
              const common={id,tenant_id:tenant,organization_id:scopedOrganization,name:entry.name,receiver_conf:cfg};
              if(entry.dr_name){
                if(!analyzerName(entry.dr_name))return null;
                const analyzer_address=await managed(entry.dr_name);
                if(!analyzer_address||(host&&host!==analyzer_address))return null;
                return {...common,data_analyzer:entry.dr_name,analyzer_address};
              }
              if(!address(host)||!Number.isInteger(entry.port)||entry.port<1||entry.port>65535)return null;
              return {...common,host,port:entry.port};
            };
            const prior=await project(row,conf);
            if(!prior)return {status:"NOT_OBSERVED"};
            if(new TextEncoder().encode(JSON.stringify(prior)).length>8192)return {status:"LIMIT_EXCEEDED"};
            const definition_revision=await digest(prior),scope={definition_revision,build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization};
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(configMode.mode==="inspect")return {status:"OK",data:{id,...scope,propagation:"NOT_VERIFIED"}};
            if(configMode.mode==="effect"&&Object.keys(scope).some(k=>scope[k]!==configMode[k]))return {status:"REVISION_CHANGED"};
            const observed=prior.data_analyzer?{data_analyzer:prior.data_analyzer,analyzer_address:prior.analyzer_address,transport:conf.transport}:
              {host:prior.host,port:prior.port,transport:conf.transport};
            if(await digest(observed)!==await digest(baseline))return {status:"CONFLICT"};
            const desired={id,tenant_id:tenant,organization_id:scopedOrganization,name:prior.name,receiver_conf:{...conf,transport:endpoint.transport}};
            let destination;
            if(endpoint.data_analyzer){
              if(await managed(endpoint.data_analyzer)!==endpoint.analyzer_address)return {status:"REVISION_CHANGED"};
              desired.data_analyzer=endpoint.data_analyzer;desired.analyzer_address=endpoint.analyzer_address;
              destination={dr_name:endpoint.data_analyzer};
            }else{
              desired.host=endpoint.host;desired.port=endpoint.port;destination={dr_name:"",ip:endpoint.host,port:endpoint.port};
            }
            const desired_revision=await digest(desired);
            if(desired_revision===definition_revision)return {status:"CONFLICT"};
            const body={cust_id:tenant,type:"json",...destination,receiver_conf:JSON.stringify(desired.receiver_conf)};
            const latest=await read(target,262144),current=latest.body?.data;
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            if(latest.status!==200||await digest(await project(current??{},receiverConf(current)))!==definition_revision)return {status:"REVISION_CHANGED"};
            if(endpoint.data_analyzer&&await managed(endpoint.data_analyzer)!==endpoint.analyzer_address)return {status:"REVISION_CHANGED"};
            if(configMode.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before:prior,...scope,desired_revision}};
            if(configMode.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
            try{
              const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
                signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},body:JSON.stringify(body)});
              await response.body?.cancel();
              if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
              const verified=await read(target,262144),saved=verified.body?.data;
              if(!await sameIdentity()||verified.status!==200||await digest(await project(saved??{},receiverConf(saved)))!==desired_revision)return {status:"OUTCOME_UNKNOWN"};
              return {status:"OK",data:{id,endpoint,propagation:"NOT_VERIFIED"}};
            }catch{return {status:"OUTCOME_UNKNOWN"};}
          }
          const matchesEndpoint=(entry,config,values,address)=>
            receiverDestination(entry,values,address)&&config?.transport===values.transport;
          if(!matchesEndpoint(row,conf,baseline))return {status:"CONFLICT"};
          const data={id,endpoint,propagation:"NOT_VERIFIED"};
          let address=null;
          if(endpoint.data_analyzer){
            const analyzer=await lookupAnalyzer(endpoint.data_analyzer);
            if(analyzer.status!=="OK")return {status:analyzer.status};
            address=analyzer.address;
            const latest=await read(target,262144),current=latest.body?.data;
            if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
            if(latest.status===403)return {status:"FORBIDDEN"};
            if(latest.status!==200||current?.id!==id||current.cust_id!==row.cust_id||current.org_id!==row.org_id||
               current.type!==row.type||current.name!==row.name||current.receiver_conf!==row.receiver_conf||
               !matchesEndpoint(current,conf,baseline))return {status:"CONFLICT"};
          }
          if(matchesEndpoint(row,conf,endpoint,address))return {status:"UNCHANGED",data};
          const nextConf={...conf,transport:endpoint.transport};
          const destination=endpoint.data_analyzer?{dr_name:endpoint.data_analyzer}:
            {dr_name:"",ip:endpoint.host,port:endpoint.port};
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json"},
              body:JSON.stringify({cust_id:row.cust_id,type:"json",...destination,receiver_conf:JSON.stringify(nextConf)})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const verified=await read(target,262144),saved=verified.body?.data,savedConf=receiverConf(saved);
            if(!await sameIdentity()||verified.status!==200||saved?.id!==id||saved.name!==row.name||
               saved.cust_id!==row.cust_id||saved.org_id!==row.org_id||saved.type!=="json"||
               !matchesEndpoint(saved,savedConf,endpoint,address)||Object.keys(savedConf).length!==Object.keys(nextConf).length||
               Object.entries(nextConf).some(([key,value])=>JSON.stringify(savedConf[key])!==JSON.stringify(value)))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(receiverCreate){
          if(nativeRole!=="root"||!receiverEditsSupported())return {status:"FORBIDDEN"};
          const {name,type,host,port,transport,engine_id,vxlan1_id,data_analyzer}=receiverCreate;
          const configuration={transport};
          const body={name,type,...(data_analyzer?{dr_name:data_analyzer}:{ip:host,port,dr_name:""})};
          let address=null;
          if(data_analyzer){
            const analyzer=await lookupAnalyzer(data_analyzer);
            if(analyzer.status!=="OK")return {status:analyzer.status};
            address=analyzer.address;
          }
          if(type==="packet"){
            const sensors=await read("/api/devices",1048576);
            if(!await sameIdentity()||sensors.status===401)return {status:"AUTH_REQUIRED"};
            if(sensors.status===403)return {status:"FORBIDDEN"};
            if(sensors.status!==200||!Array.isArray(sensors.body?.data))return {status:"UPSTREAM_ERROR"};
            const targets=sensors.body.data.filter(sensor=>sensor?.engid===engine_id);
            if(targets.length!==1)return {status:targets.length?"CONFLICT":"NOT_OBSERVED"};
            const [sensor]=targets;
            // The release documentation supports legacy Security Sensors for VXLAN.
            if(sensor.feature!=="sds"||(sensor.org_id!==undefined&&sensor.org_id!==scopedOrganization))
              return {status:"FORBIDDEN"};
            const normalize=value=>{
              if(typeof value!=="string")return null;
              if(value.includes(":")){
                try{return new URL("http://["+value+"]/").hostname;}catch{return null;}
              }
              return value.toLowerCase().replace(/\.$/,"");
            };
            const destination=normalize(host);
            if(!destination||![sensor.hostname,sensor.ip_address].some(value=>normalize(value)===destination))
              return {status:"CONFLICT"};
            if(sensor.cust_id!==undefined){
              if(typeof sensor.cust_id!=="string")return {status:"UPSTREAM_ERROR"};
              body.cust_id=sensor.cust_id;
            }
            Object.assign(configuration,{local_file:false,engine_id,vxlan1_id});
          }
          body.receiver_conf=JSON.stringify(configuration);
          const prior=await read(path,262144);
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status!==200||!Array.isArray(prior.body?.data))return {status:"UPSTREAM_ERROR"};
          if(prior.body.data.some(row=>row?.name===name))return {status:"CONFLICT"};
          try{
            const created=await read(path,262144,body);
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===409)return {status:"CONFLICT"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            const id=created.body?.data?.id;
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
               prior.body.data.some(row=>row?.id===id))return {status:"OUTCOME_UNKNOWN"};
            const result=await read(path+"/"+encodeURIComponent(id),262144),saved=result.body?.data,savedConf=receiverConf(saved);
            if(!await sameIdentity()||result.status!==200||saved?.id!==id||saved.name!==name||saved.type!==type||
               !receiverDestination(saved,receiverCreate,address)||
               (body.cust_id!==undefined&&saved.cust_id!==body.cust_id)||
               (saved.org_id!==undefined&&saved.org_id!==scopedOrganization)||
               Object.entries(configuration).some(([key,value])=>savedConf?.[key]!==value))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,...receiverCreate}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(watchlistUpdate&&nativeWatchlistPlan!==null){
          const p=parameters,m=nativeWatchlistPlan,tenant=scopedTenant,org=scopedOrganization;
          if(!tenant)return {status:"FORBIDDEN"};
          const scope={tenant_id:tenant,organization_id:org,build_revision:hash};
          if(m.mode==="effect"&&Object.keys(scope).some(k=>m[k]!==scope[k]))return {status:"REVISION_CHANGED"};
          const url=path+"/"+encodeURIComponent(p.id);
          const name=x=>typeof x==="string"&&x.length<=256&&x.trim()===x&&/^[A-Za-z0-9 _.()-]+$/.test(x);
          const values=(type,x)=>Array.isArray(x)&&x.length>0&&x.length<=2000&&new Set(x).size===x.length&&
            new TextEncoder().encode(JSON.stringify(x)).length<=8192&&x.every(v=>type==="number"?Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER:
              typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v));
          const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
          const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          const load=async()=>{
            const r=await read(url,262144),d=r.body?.data,after=await read("/auth/is_authenticated",65536);
            if(after.status!==200||after.body?.isAuthenticated!==true||!await sameIdentity()||r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            if(r.status!==200||d?._id!==p.id)return {status:"UPSTREAM_ERROR"};
            if(d.cust_id!==tenant||d.org_id!==org)return {status:"FORBIDDEN"};
            if(!name(d.name)||!["number","string","ip","date"].includes(d.type)||!values(d.type,d.values))return {status:"UPSTREAM_ERROR"};
            const before={id:p.id,name:d.name,type:d.type,values:d.values,tenant_id:tenant,organization_id:org};
            return {status:"OK",before,definition_revision:await digest(before)};
          };
          const first=await load();if(first.status!=="OK")return {status:first.status};
          const before=first.before,definition_revision=first.definition_revision;
          if(m.mode==="inspect")return {status:"OK",data:{id:p.id,name:before.name,type:before.type,
            value_count:before.values.length,definition_revision,...scope}};
          if(definition_revision!==p.definition_revision)return {status:"REVISION_CHANGED"};
          if(before.name!==p.expected_name||before.type!==p.type)return {status:"CONFLICT"};
          const c=p.change,stored=new Set(before.values),listed=new Set(c.values??[]);
          const desired={...before,name:c.kind==="rename"?c.name:before.name,values:c.kind==="add"?
            [...before.values,...c.values.filter(v=>!stored.has(v))]:c.kind==="remove"?before.values.filter(v=>!listed.has(v)):before.values};
          if(!values(desired.type,desired.values))return {status:"INVALID_INPUT"};
          const desired_revision=await digest(desired);
          if(desired_revision===definition_revision)return {status:"CONFLICT"};
          const body={name:desired.name,cust_id:tenant,type:desired.type,values:desired.values};
          const latest=await load();
          if(latest.status!=="OK")return {status:latest.status};
          if(latest.definition_revision!==definition_revision)return {status:"REVISION_CHANGED"};
          if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before,definition_revision,desired_revision,...scope}};
          if(m.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
          try{
            const response=await fetch(url,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json","X-ISOC-Native-Effect":nativeEffect},
              body:JSON.stringify(body)});
            await response.body?.cancel();
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await load();
            if(after.status!=="OK"||after.definition_revision!==desired_revision)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id:p.id,name:desired.name,type:desired.type,value_count:desired.values.length,desired_revision,...scope}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(watchlistUpdate){
          const tenant=scopedTenant,{id,expected:priorName,expectedValues,delta}=watchlistUpdate;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"/"+encodeURIComponent(id);
          const prior=await read(target,262144),data=prior.body?.data;
          if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status===404)return {status:"NOT_OBSERVED"};
          if(prior.status===200&&data?._id===id&&typeof data.cust_id==="string"&&data.cust_id!==tenant)
            return {status:"FORBIDDEN"};
          if(prior.status!==200||data?._id!==id||data.cust_id!==tenant||
             !["number","string","ip","date"].includes(data.type)||!Array.isArray(data.values)||
             !data.values.length||data.values.length>2000||new Set(data.values).size!==data.values.length||
             !data.values.every(value=>data.type==="number"?Number.isFinite(value):typeof value==="string"&&value.length>0))
            return {status:"UPSTREAM_ERROR"};
          const sameValues=(first,second)=>{
            if(first.length!==second.length)return false;
            const stored=new Set(second);
            return first.every(value=>stored.has(value));
          };
          if(delta?data.type!==watchlistUpdate.type:expectedValues?(data.type!==watchlistUpdate.type||!sameValues(expectedValues,data.values)):data.name!==priorName)
            return {status:"CONFLICT"};
          const name=expectedValues||delta?data.name:watchlistUpdate.name;
          // An add keeps the stored order and appends the new values; a remove keeps the rest in stored order.
          const stored=new Set(data.values),listed=new Set(watchlistUpdate.values);
          const values=delta==="add"?[...data.values,...watchlistUpdate.values.filter(value=>!stored.has(value))]:
            delta==="remove"?data.values.filter(value=>!listed.has(value)):
            expectedValues?watchlistUpdate.values:data.values;
          if(delta&&(!values.length||values.length>2000))return {status:"INVALID_INPUT"};
          if(typeof name!=="string"||!name.trim()||!/^[A-Za-z0-9 _.()-]+$/.test(name))return {status:"OUTCOME_UNKNOWN"};
          const projection={id,name,type:data.type,value_count:values.length};
          if(data.name===name&&sameValues(data.values,values))return {status:"UNCHANGED",data:projection};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{tenant,type:data.type,values:[...data.values],name:data.name}};
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),headers:{"Content-Type":"application/json",
                ...(nativeEffect&&!expectedValues?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify({name,cust_id:tenant,type:data.type,values})});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const result=await read(target,262144),saved=result.body?.data;
            if(!await sameIdentity()||result.status!==200||saved?._id!==id||saved.cust_id!==tenant||
               saved.name!==name||saved.type!==data.type||!Array.isArray(saved.values)||
               !sameValues(values,saved.values))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:projection};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(watchlist){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{tenant}};
          try{
            const created=await read(path,262144,{...watchlist,cust_id:tenant});
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(created.status===422)return {status:"INVALID_INPUT"};
            const id=created.body?.data?._id;
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))
              return {status:"OUTCOME_UNKNOWN"};
            const result=await read(path+"/"+encodeURIComponent(id),262144),saved=result.body?.data;
            if(!await sameIdentity()||result.status!==200||saved?._id!==id||saved.cust_id!==tenant||
               saved.name!==watchlist.name||saved.type!==watchlist.type||!Array.isArray(saved.values)||
               saved.values.length!==watchlist.values.length)return {status:"OUTCOME_UNKNOWN"};
            const stored=new Set(saved.values);
            if(!watchlist.values.every(value=>stored.has(value)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name:watchlist.name,type:watchlist.type,value_count:watchlist.values.length}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(sensorIdsNetworks||sensorLogForwarder||sensorLogFilters||sensorNetworkTuning||sensorTrafficFilter||sensorForwarding||sensorBuffers){
          const input=sensorIdsNetworks??sensorLogForwarder??sensorLogFilters??sensorNetworkTuning??sensorTrafficFilter??sensorForwarding??sensorBuffers;
          const {id,expected:baseline,networks,settings:forwarding,filter_ids}=input,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const detail=path+"/"+encodeURIComponent(id);
          const target=detail+"?cust_id="+encodeURIComponent(tenant);
          const prior=await read(target,262144),profile=prior.body?.data;
          if(!await sameIdentity()||prior.status===401)return {status:"AUTH_REQUIRED"};
          if(prior.status===403||prior.status===200&&profile?.cust_id!==tenant)return {status:"FORBIDDEN"};
          if(prior.status===404)return {status:"NOT_OBSERVED"};
          if(nativeSensorConfig&&prior.status===200&&profile?.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
          if(prior.status!==200||profile?.id!==id||
             (profile.org_id!==undefined&&profile.org_id!==scopedOrganization)||
             typeof profile.dev_conf!=="string"||typeof profile.name!=="string"||typeof profile.type!=="string"||
             !Array.isArray(profile.receiver_ids)||!profile.receiver_ids.length)return {status:"UPSTREAM_ERROR"};
          let conf;
          try{conf=JSON.parse(profile.dev_conf);}catch{return {status:"UPSTREAM_ERROR"};}
          if(!conf||Object.getPrototypeOf(conf)!==Object.prototype)return {status:"UPSTREAM_ERROR"};
          // Mutating this document would drop the Tenable key masked by native GET.
          if(op.id!=="sensor.ids.networks.read"&&
             (conf.tenable?.is_linking_key_configured||conf.tenable?.linking_key!==undefined))return {status:"NOT_OBSERVED"};
          const fields=["mt_excl_mime","mt_sig_categories","mt_max_file_size","prefilter_disable"];
          const configMode=nativeSensorConfig;
          const configCanonical=v=>Array.isArray(v)?v.map(configCanonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,configCanonical(v[k])])):v;
          const configDigest=async b=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(configCanonical({...b,dev_conf:JSON.parse(b.dev_conf),org_id:scopedOrganization})))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          const configBody=(row,dev_conf)=>{const b={id:row.id,cust_id:tenant,name:row.name,type:row.type,receiver_ids:row.receiver_ids,dev_conf};for(const k of fields)if(Object.hasOwn(row,k))b[k]=row[k];return b;};
          let configBefore,configScope;
          if(configMode){
            if(profile.org_id!==scopedOrganization||!scopedOrganization)return {status:"FORBIDDEN"};
            if(conf.tenable?.is_linking_key_configured||conf.tenable?.linking_key!==undefined)return {status:"NOT_OBSERVED"};
            configBefore=configBody(profile,profile.dev_conf);
            if(new TextEncoder().encode(JSON.stringify(configBefore)).length>12000)return {status:"LIMIT_EXCEEDED"};
            configScope={build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization,definition_revision:await configDigest(configBefore)};
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(configMode.mode==="inspect")return {status:"OK",data:{id,...configScope,propagation:"NOT_VERIFIED"}};
            if(configMode.mode==="effect"&&Object.keys(configScope).some(k=>configMode[k]!==configScope[k]))return {status:"REVISION_CHANGED"};
          }
          let data,desired;
          if(sensorLogFilters){
            if(!["modular_sensor",""].includes(profile.type))return {status:"FORBIDDEN"};
            const sensor=conf.sensor??{},logForwarder=sensor.log_forwarder??{},current=logForwarder.filter_list??[];
            if(![sensor,logForwarder].every(value=>Object.getPrototypeOf(value)===Object.prototype)||
               !Array.isArray(current)||!current.every(value=>typeof value==="string"))return {status:"UPSTREAM_ERROR"};
            const matches=values=>current.length===values.length&&current.every((value,index)=>value===values[index]);
            if(!matches(baseline))return {status:"CONFLICT"};
            data={id,filter_ids,propagation:"NOT_VERIFIED"};
            if(matches(filter_ids))return {status:"UNCHANGED",data};
            if(filter_ids.length){
              if(profile.type==="modular_sensor"){
                const modules=conf.enabled_modules?.module_list;
                if(!Array.isArray(modules)||!modules.includes("log forwarder"))return {status:"CONFLICT"};
              }
              const available=await read("/api/logfwd_filters?"+new URLSearchParams({cust_id:tenant}),1048576);
              if(!await sameIdentity()||available.status===401)return {status:"AUTH_REQUIRED"};
              if(available.status===403)return {status:"FORBIDDEN"};
              if(available.status!==200||!Array.isArray(available.body?.data))return {status:"UPSTREAM_ERROR"};
              const byId=new Map(),selection=new Set(filter_ids);
              for(const filter of available.body.data){
                if(!selection.has(filter?._id))continue;
                if(byId.has(filter._id))return {status:"CONFLICT"};
                byId.set(filter._id,filter);
              }
              for(const filterId of filter_ids){
                const selected=byId.get(filterId);
                if(!selected)return {status:"NOT_OBSERVED"};
                if(![tenant,"all-tenants"].includes(selected.cust_id)||
                   (selected.org_id!==undefined&&selected.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
              }
              const latest=await read(target,262144),observed=latest.body?.data;
              if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
              if(latest.status===403)return {status:"FORBIDDEN"};
              if(latest.status!==200||observed?.id!==id||observed.cust_id!==tenant||observed.org_id!==profile.org_id||
                 observed.name!==profile.name||observed.type!==profile.type||observed.modified_at!==profile.modified_at||
                 observed.dev_conf!==profile.dev_conf||fields.some(key=>observed[key]!==profile[key])||
                 JSON.stringify(observed.receiver_ids)!==JSON.stringify(profile.receiver_ids))
                return {status:"CONFLICT"};
            }
            desired={...conf,sensor:{...sensor,log_forwarder:{...logForwarder,filter_list:filter_ids}}};
          }else if(sensorBuffers){
            if(profile.type!=="modular_sensor")return {status:"FORBIDDEN"};
            const modules=conf.enabled_modules?.module_list??[];
            const traffic=conf.network_traffic_setting??{},sensor=conf.sensor??{},buffers=sensor.metadata_buffer??{};
            if(!Array.isArray(modules)||!modules.every(module=>typeof module==="string")||
               ![traffic,sensor,buffers].every(value=>Object.getPrototypeOf(value)===Object.prototype)||
               (Object.hasOwn(traffic,"network_traffic_enabled")&&![0,1].includes(traffic.network_traffic_enabled)))
              return {status:"NOT_OBSERVED"};
            if(Object.hasOwn(traffic,"clean_buffer")&&![0,false].includes(traffic.clean_buffer))
              return {status:"CONFLICT"};
            const next={...buffers};
            let changed=false;
            for(const [key,size] of Object.entries(sensorBuffers.sizes)){
              const [module,native,sizeField]=sensorBuffers.buffers[key];
              if(!modules.includes(module)&&!(module==="network traffic"&&traffic.network_traffic_enabled===1))
                return {status:"CONFLICT"};
              const stored=buffers[native]??{};
              if(Object.getPrototypeOf(stored)!==Object.prototype||
                 (Object.hasOwn(stored,"metadata_buffer_enabled")&&![0,1].includes(stored.metadata_buffer_enabled))||
                 (stored[sizeField]!=null&&!Number.isSafeInteger(stored[sizeField])))return {status:"NOT_OBSERVED"};
              const enabled=stored.metadata_buffer_enabled===1,amount=stored[sizeField]??null;
              if(enabled!==baseline[key].enabled||amount!==baseline[key].size_mb)return {status:"CONFLICT"};
              if(enabled&&amount===size)continue;
              next[native]={...stored,metadata_buffer_enabled:1,[sizeField]:size};
              changed=true;
            }
            data={id,sizes:sensorBuffers.sizes,propagation:"NOT_VERIFIED"};
            if(!changed)return {status:"UNCHANGED",data};
            desired={...conf,sensor:{...sensor,metadata_buffer:next}};
          }else if(sensorForwarding){
            if(profile.type!=="modular_sensor")return {status:"FORBIDDEN"};
            const modules=conf.enabled_modules?.module_list??[],traffic=conf.network_traffic_setting?.network_traffic_enabled;
            if(!Array.isArray(modules)||!modules.every(module=>typeof module==="string")||
               (traffic!==undefined&&![0,1].includes(traffic)))return {status:"NOT_OBSERVED"};
            if(!modules.includes("network traffic")&&traffic!==1)return {status:"CONFLICT"};
            const vxlan=conf.vxlan??{},nic=conf.nic??{};
            if(![vxlan,nic].every(value=>Object.getPrototypeOf(value)===Object.prototype)||
               (Object.hasOwn(vxlan,"vxlan_enabled")&&![0,1].includes(vxlan.vxlan_enabled))||
               ![nic.max_rx_pktlen,nic.max_tx_pktlen].every(value=>value==null||Number.isSafeInteger(value)))
              return {status:"NOT_OBSERVED"};
            const current={enabled:vxlan.vxlan_enabled===1,ingress_bytes:nic.max_rx_pktlen??null,egress_bytes:nic.max_tx_pktlen??null};
            const equivalent=value=>Object.keys(current).every(field=>current[field]===value[field]);
            if(!equivalent(baseline))return {status:"CONFLICT"};
            data={id,settings:forwarding,propagation:"NOT_VERIFIED"};
            if(equivalent(forwarding))return {status:"UNCHANGED",data};
            if(forwarding.enabled){
              let approvedCount=0;
              for(const receiverId of profile.receiver_ids){
                if(typeof receiverId!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(receiverId))return {status:"NOT_OBSERVED"};
                const result=await read("/api/receivers/"+encodeURIComponent(receiverId),262144),receiver=result.body?.data;
                if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
                if(result.status===403)return {status:"FORBIDDEN"};
                if(result.status!==200||receiver?.id!==receiverId)return {status:"NOT_OBSERVED"};
                if(receiver.cust_id!==tenant||(receiver.org_id!==undefined&&receiver.org_id!==scopedOrganization)||
                   (configMode&&receiver.org_id!==scopedOrganization))
                  return {status:"FORBIDDEN"};
                if(receiver.type==="packet"){
                  const approved=packetReceivers.find(item=>item.id===receiverId),transport=receiverConf(receiver);
                  if(!approved||approved.ip!==receiver.ip||approved.port!==receiver.port||
                     transport?.transport!=="vxlan"||transport.engine_id!==approved.engine_id||transport.vxlan1_id!==approved.vxlan1_id)return {status:"FORBIDDEN"};
                  approvedCount++;
                }else if(receiver.type!=="json")return {status:"NOT_OBSERVED"};
              }
              if(!approvedCount)return {status:"NOT_OBSERVED"};
              const latest=await read(target,262144),observed=latest.body?.data;
              if(!await sameIdentity()||latest.status===401)return {status:"AUTH_REQUIRED"};
              if(latest.status===403)return {status:"FORBIDDEN"};
              if(latest.status!==200||observed?.id!==id||observed.cust_id!==tenant||observed.org_id!==profile.org_id||
                 observed.name!==profile.name||observed.type!==profile.type||observed.modified_at!==profile.modified_at||
                 observed.dev_conf!==profile.dev_conf||fields.some(key=>observed[key]!==profile[key])||
                 JSON.stringify(observed.receiver_ids)!==JSON.stringify(profile.receiver_ids))return {status:"CONFLICT"};
            }
            const nextNic={...nic};
            if(current.ingress_bytes!==forwarding.ingress_bytes)nextNic.max_rx_pktlen=forwarding.ingress_bytes;
            if(current.egress_bytes!==forwarding.egress_bytes)nextNic.max_tx_pktlen=forwarding.egress_bytes;
            desired={...conf,vxlan:{...vxlan,vxlan_enabled:Number(forwarding.enabled)},nic:nextNic};
          }else if(sensorTrafficFilter){
            if(!["modular_sensor",""].includes(profile.type))return {status:"FORBIDDEN"};
            const modules=conf.enabled_modules?.module_list??[],traffic=conf.network_traffic_setting?.network_traffic_enabled;
            if(!Array.isArray(modules)||!modules.every(module=>typeof module==="string")||
               (traffic!==undefined&&![0,1].includes(traffic)))return {status:"NOT_OBSERVED"};
            if(!modules.includes("network traffic")&&traffic!==1)return {status:"CONFLICT"};
            const filter=conf.pre_dpi??{};
            const flag=filter.traffic_filtering_enabled,action=filter.traffic_filtering_select??"accept",
              expressions=filter.traffic_filtering_expression??[];
            if(Object.getPrototypeOf(filter)!==Object.prototype||(flag!==undefined&&![0,1].includes(flag))||
               !["accept","drop"].includes(action)||!Array.isArray(expressions)||
               !expressions.every(expression=>typeof expression==="string"))return {status:"NOT_OBSERVED"};
            const current={enabled:flag===1,action,expressions};
            const same=value=>current.enabled===value.enabled&&current.action===value.action&&
              current.expressions.length===value.expressions.length&&current.expressions.every((expression,index)=>expression===value.expressions[index]);
            if(!same(baseline))return {status:"CONFLICT"};
            data={id,settings:forwarding,propagation:"NOT_VERIFIED"};
            if(same(forwarding))return {status:"UNCHANGED",data};
            desired={...conf,pre_dpi:{...filter,traffic_filtering_enabled:Number(forwarding.enabled),
              traffic_filtering_select:forwarding.action,traffic_filtering_expression:forwarding.expressions}};
          }else if(sensorNetworkTuning){
            if(profile.type!=="modular_sensor")return {status:"FORBIDDEN"};
            const modules=conf.enabled_modules?.module_list??[];
            const traffic=conf.network_traffic_setting?.network_traffic_enabled;
            if(!Array.isArray(modules)||!modules.every(module=>typeof module==="string")||
               (traffic!==undefined&&![0,1].includes(traffic)))return {status:"NOT_OBSERVED"};
            if(!modules.includes("network traffic")&&traffic!==1)return {status:"CONFLICT"};
            desired={...conf};
            let changed=false;
            for(const [section,next] of Object.entries(forwarding)){
              const {native,fields,requires=[]}=sensorNetworkTuning.tuning[section];
              const stored=conf[native]??{};
              if(Object.getPrototypeOf(stored)!==Object.prototype||
                 requires.some(key=>Object.hasOwn(stored,key)&&![0,1].includes(stored[key])))return {status:"NOT_OBSERVED"};
              if(requires.some(key=>stored[key]!==1))return {status:"CONFLICT"};
              const replacement={...stored};
              let sectionChanged=false;
              for(const [key,[field,min]] of Object.entries(fields)){
                const observed=stored[field];
                const flag=min===undefined;
                if(flag?(Object.hasOwn(stored,field)&&![0,1].includes(observed)):
                  (observed!=null&&!Number.isSafeInteger(observed)))return {status:"NOT_OBSERVED"};
                const current=flag?observed===1:observed??null;
                if(current!==baseline[section][key])return {status:"CONFLICT"};
                if(current===next[key])continue;
                if(next[key]===null)delete replacement[field];
                else replacement[field]=flag?Number(next[key]):next[key];
                sectionChanged=true;
              }
              if(sectionChanged){
                desired[native]=replacement;
                changed=true;
              }
            }
            data={id,settings:forwarding,propagation:"NOT_VERIFIED"};
            if(!changed)return {status:"UNCHANGED",data};
          }else if(forwarding){
            if(profile.type!=="modular_sensor")return {status:"FORBIDDEN"};
            const moduleConfig=conf.enabled_modules??{},modules=moduleConfig.module_list??[];
            const sensor=conf.sensor??{},logForwarder=sensor.log_forwarder??{};
            if(![moduleConfig,sensor,logForwarder].every(value=>Object.getPrototypeOf(value)===Object.prototype)||
               !Array.isArray(modules)||!modules.every(value=>typeof value==="string")||new Set(modules).size!==modules.length)
              return {status:"UPSTREAM_ERROR"};
            const key="log forwarder";
            const current={enabled:modules.includes(key),worker_count:logForwarder.worker_num??null,
              batch_size:logForwarder.batch_size??null};
            const switchFields=["compression_enabled","raw_log_capture"].filter(field=>Object.hasOwn(forwarding,field));
            for(const field of switchFields){
              if(Object.hasOwn(logForwarder,field)&&![0,1].includes(logForwarder[field]))return {status:"NOT_OBSERVED"};
              current[field]=logForwarder[field]===1;
            }
            const equals=value=>Object.keys(current).every(field=>current[field]===value[field]);
            if(!equals(baseline))return {status:"CONFLICT"};
            data={id,settings:forwarding,propagation:"NOT_VERIFIED"};
            if(equals(forwarding))return {status:"UNCHANGED",data};
            const next={...logForwarder};
            for(const [input,field] of [["worker_count","worker_num"],["batch_size","batch_size"]]){
              if(current[input]===forwarding[input])continue;
              if(forwarding[input]===null)delete next[field];
              else next[field]=forwarding[input];
            }
            for(const field of switchFields){
              if(current[field]!==forwarding[field])next[field]=forwarding[field]?1:0;
            }
            const moduleList=current.enabled===forwarding.enabled?modules:forwarding.enabled?
              [...modules,key]:modules.filter(value=>value!==key);
            desired={...conf,enabled_modules:{...moduleConfig,module_list:moduleList},sensor:{...sensor,log_forwarder:next}};
          }else{
            const groups=conf.ipport_groups??{};
            if(Object.getPrototypeOf(groups)!==Object.prototype)return {status:"UPSTREAM_ERROR"};

            // The deployed editor recognizes both current and legacy private presets.
            const legacy=["192.168.0.0/16","10.0.0.0/8","172.16.0.0/12"];
            const ranges=[...legacy,"169.254.0.0/16"];
            const sameSet=(left,right)=>left.length===right.length&&left.every(value=>right.includes(value));
            const isPreset=list=>sameSet(list,legacy)||sameSet(list,ranges);
            const decode=(raw,fallback)=>{
              if(raw===undefined)return {mode:fallback,cidrs:[]};
              if(typeof raw!=="string")return null;
              const literal=raw.trim().replace(/\\\//g,"/");
              if(literal==="any")return {mode:"any",cidrs:[]};
              const match=/^(!?)\[([^\[\]]+)\]$/.exec(literal);
              if(!match)return null;
              const cidrs=match[2].split(",").map(value=>value.trim());
              if(new Set(cidrs).size!==cidrs.length)return null;
              if(isPreset(cidrs))return {mode:match[1]?"public":"private",cidrs:[]};
              return match[1]||!cidrs.every(idsRange)?null:{mode:"specific",cidrs};
            };
            const equal=(left,right)=>left?.mode===right.mode&&sameSet(left.cidrs,right.cidrs);
            const current={home:decode(groups.HOME_NET,"private"),external:decode(groups.EXTERNAL_NET,"public")};
            if(!current.home||!current.external)return {status:"NOT_OBSERVED"};
            if(op.id==="sensor.ids.networks.read")return {status:"OK",data:{id,networks:current,propagation:"NOT_VERIFIED"}};
            if(!equal(current.home,baseline.home)||!equal(current.external,baseline.external))return {status:"CONFLICT"};
            // An exact preset list has no distinct Specific representation in the native editor.
            if(Object.values(networks).some(value=>value.mode==="specific"&&isPreset(value.cidrs)))return {status:"INVALID_INPUT"};
            data={id,networks,propagation:"NOT_VERIFIED"};
            if(equal(current.home,networks.home)&&equal(current.external,networks.external))return {status:"UNCHANGED",data};
            const encode=value=>value.mode==="any"?"any":
              (value.mode==="public"?"!":"")+"["+
                (value.mode==="specific"?value.cidrs:ranges).join(",").replaceAll("/","\\/")+"]";
            desired={...conf,ipport_groups:{...groups}};
            if(!equal(current.home,networks.home))desired.ipport_groups.HOME_NET=encode(networks.home);
            if(!equal(current.external,networks.external))desired.ipport_groups.EXTERNAL_NET=encode(networks.external);
          }
          const body={id,cust_id:tenant,name:profile.name,type:profile.type,receiver_ids:profile.receiver_ids,
            dev_conf:JSON.stringify(desired)};
          for(const key of fields)if(Object.hasOwn(profile,key))body[key]=profile[key];
          if(configMode){
            if(new TextEncoder().encode(JSON.stringify(body)).length>12000)return {status:"LIMIT_EXCEEDED"};
            const desired_revision=await configDigest(body);
            if(desired_revision===configScope.definition_revision)return {status:"CONFLICT"};
            const latest=await read(target,262144),row=latest.body?.data;
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(latest.status!==200||row?.id!==id||row.cust_id!==tenant||row.org_id!==scopedOrganization||
              typeof row.dev_conf!=="string"||await configDigest(configBody(row,row.dev_conf))!==configScope.definition_revision)return {status:"REVISION_CHANGED"};
            if(configMode.mode==="plan")return {status:"NATIVE_PLAN",data:{body,before:configBefore,...configScope,desired_revision}};
            if(configMode.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
          }
          if(nativePlan&&sensorIdsNetworks)return {status:"NATIVE_PLAN",data:{body,before:{...body,dev_conf:profile.dev_conf}}};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const equivalent=(left,right)=>JSON.stringify(canonical(left))===JSON.stringify(canonical(right));
          try{
            const response=await fetch(detail,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              signal:AbortSignal.timeout(8000),
              headers:{"Content-Type":"application/json",...((sensorIdsNetworks||configMode)&&nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              body:JSON.stringify(body)});
            await response.body?.cancel();
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===409)return {status:"CONFLICT"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const result=await read(target,262144),saved=result.body?.data;
            if(!await sameIdentity()||result.status!==200||saved?.id!==id||saved.cust_id!==tenant||
               saved.org_id!==profile.org_id||saved.name!==profile.name||saved.type!==profile.type||
               !equivalent(saved.receiver_ids,profile.receiver_ids)||
               fields.some(key=>!equivalent(saved[key],profile[key]))||
               !equivalent(JSON.parse(saved.dev_conf),desired))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(sensorProfileCreate){
          const {name,sourceId}=sensorProfileCreate,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const query="?cust_id="+encodeURIComponent(tenant);
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const configuration={type:""};
          let ids=sensorProfileCreate.ids;
          const jsonFields=["dev_conf","mt_sig_categories","mt_excl_mime"];
          if(sourceId){
            const source=await read(path+"/"+encodeURIComponent(sourceId)+query,262144),profile=source.body?.data;
            if(!await sameSession())return {status:"AUTH_REQUIRED"};
            if(source.status===403||source.status===200&&profile?.cust_id!==tenant)return {status:"FORBIDDEN"};
            if(source.status===404)return {status:"NOT_OBSERVED"};
            if(source.status!==200||profile?.id!==sourceId||typeof profile.type!=="string"||
               !Array.isArray(profile.receiver_ids)||!profile.receiver_ids.length||
               !profile.receiver_ids.every(id=>typeof id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(id))||
               new Set(profile.receiver_ids).size!==profile.receiver_ids.length)return {status:"UPSTREAM_ERROR"};
            ids=profile.receiver_ids;
            configuration.type=profile.type;
            for(const field of jsonFields){
              if(!Object.hasOwn(profile,field))continue;
              if(typeof profile[field]!=="string")return {status:"UPSTREAM_ERROR"};
              try{
                const value=JSON.parse(profile[field]);
                if(field==="dev_conf"&&(value?.tenable?.is_linking_key_configured||value?.tenable?.linking_key!==undefined))return {status:"NOT_OBSERVED"};
              }catch{return {status:"UPSTREAM_ERROR"};}
              configuration[field]=profile[field];
            }
            if(Object.hasOwn(profile,"mt_max_file_size")){
              if(!Number.isFinite(profile.mt_max_file_size))return {status:"UPSTREAM_ERROR"};
              configuration.mt_max_file_size=profile.mt_max_file_size;
            }
            if(Object.hasOwn(profile,"prefilter_disable")){
              if(typeof profile.prefilter_disable!=="boolean")return {status:"UPSTREAM_ERROR"};
              configuration.prefilter_disable=profile.prefilter_disable;
            }
          }
          const inventory=await read("/api/receivers"+query,262144);
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(inventory.status===403)return {status:"FORBIDDEN"};
          const receivers=inventory.body?.data;
          if(inventory.status!==200||!Array.isArray(receivers)||receivers.some(row=>row?.cust_id!==tenant))
            return {status:"UPSTREAM_ERROR"};
          const receiverCounts=new Map();
          for(const receiver of receivers)receiverCounts.set(receiver.id,(receiverCounts.get(receiver.id)??0)+1);
          if(ids.some(id=>receiverCounts.get(id)!==1))return {status:"NOT_OBSERVED"};
          const prior=await read(path+query,262144);
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(prior.status===403)return {status:"FORBIDDEN"};
          if(prior.status!==200||!Array.isArray(prior.body?.data)||prior.body.data.some(row=>row?.cust_id!==tenant))return {status:"UPSTREAM_ERROR"};
          if(prior.body.data.some(row=>row.name===name))return {status:"CONFLICT"};
          const body={name,cust_id:tenant,receiver_ids:ids,...configuration};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body}};
          try{
            const created=await read(path,262144,body);
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            const id=created.body?.data?.id;
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||
               id===sourceId||prior.body.data.some(row=>row.id===id))return {status:"OUTCOME_UNKNOWN"};
            const r=await read(path+"/"+encodeURIComponent(id)+query,262144),saved=r.body?.data;
            if(!await sameSession()||r.status!==200||saved?.id!==id||saved.cust_id!==tenant||saved.name!==name||
               !Array.isArray(saved.receiver_ids)||saved.receiver_ids.length!==ids.length)return {status:"OUTCOME_UNKNOWN"};
            const savedReceivers=new Set(saved.receiver_ids);
            if(savedReceivers.size!==ids.length||!ids.every(id=>savedReceivers.has(id)))return {status:"OUTCOME_UNKNOWN"};
            if(sourceId){
              const canonical=value=>{
                if(Array.isArray(value))return value.map(canonical);
                if(value&&typeof value==="object")return Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])]));
                return value;
              };
              for(const [field,value] of Object.entries(configuration)){
                if(jsonFields.includes(field)){
                  if(typeof saved[field]!=="string"||
                     JSON.stringify(canonical(JSON.parse(value)))!==JSON.stringify(canonical(JSON.parse(saved[field]))))
                    return {status:"OUTCOME_UNKNOWN"};
                }else if(saved[field]!==value)return {status:"OUTCOME_UNKNOWN"};
              }
              return {status:"OK",data:{id,name,source_id:sourceId,receiver_count:ids.length}};
            }
            return {status:"OK",data:{id,name,receiver_ids:ids}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(sensorAssignment){
          const {id,expected:baseline,assignment}=sensorAssignment,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const load=async()=>{
            const r=await read("/api/devices/"+encodeURIComponent(id),262144),device=r.body?.data;
            if(r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            if(r.status!==200||device?.engid!==id||device.cust_id!==tenant)return {status:"UPSTREAM_ERROR"};
            if(nativeSensorAssignment&&device.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            return {status:"OK",device};
          };
          const matches=(device,profile)=>device.sifter_policy_id===profile.profile_id&&device.sifter_policy===profile.policy_group;
          const before=await load();
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(before.status!=="OK")return {status:before.status};
          const m=nativeSensorAssignment;
          if(!m||m.mode!=="reconcile"){
            if(!matches(before.device,baseline))return {status:"CONFLICT"};
          }
          const data={engid:id,...assignment,propagation:"NOT_VERIFIED"};
          if(!m&&matches(before.device,assignment))return {status:"UNCHANGED",data};
          const profile=await read("/api/sifter_policies/"+encodeURIComponent(assignment.profile_id)+
            "?cust_id="+encodeURIComponent(tenant),262144);
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(profile.status===403)return {status:"FORBIDDEN"};
          if(profile.status===404)return {status:"NOT_OBSERVED"};
          const destination=profile.body?.data;
          if(profile.status!==200||destination?.id!==assignment.profile_id||destination.cust_id!==tenant||
             (destination.org_id!==undefined&&destination.org_id!==scopedOrganization))return {status:"UPSTREAM_ERROR"};
          const hostname=before.device.hostname;
          if(typeof hostname!=="string"||!hostname||new TextEncoder().encode(hostname).length>256||
             /[\x00-\x1f\x7f-\x9f]/u.test(hostname))return {status:"UPSTREAM_ERROR"};
          const body={policy_grp:assignment.policy_group,entities:[{engid:id,name:hostname,data:{
            cust_id:tenant,sifter_policy_id:assignment.profile_id,sifter_policy:assignment.policy_group
          }}]};
          if(m){
            if(destination.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
            const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            // Hash only stable assignment fields; live sensor heartbeat and
            // telemetry are not configuration revisions.
            const projection=(device,ref)=>({id,hostname:device.hostname,tenant_id:tenant,organization_id:scopedOrganization,...ref});
            const profile_revision=await digest(destination);
            const definition_revision=await digest(projection(before.device,baseline));
            const desired_revision=await digest(projection(before.device,assignment));
            const scope={build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization,definition_revision,desired_revision,profile_revision};
            if(m.mode!=="plan"&&Object.keys(scope).some(k=>m[k]!==scope[k]))return {status:"REVISION_CHANGED"};
            const latest=await load();
            const again=await read("/api/sifter_policies/"+encodeURIComponent(assignment.profile_id)+"?cust_id="+encodeURIComponent(tenant),262144);
            if(!await sameSession())return {status:"AUTH_REQUIRED"};
            if(latest.status!=="OK"||latest.device.hostname!==hostname||again.status!==200||await digest(again.body?.data)!==profile_revision)
              return {status:"REVISION_CHANGED"};
            if(m.mode==="reconcile"){
              if(!matches(before.device,assignment)||!matches(latest.device,assignment))return {status:"NOT_OBSERVED"};
              return {status:"OK",data:{...data,...scope}};
            }
            if(!matches(latest.device,baseline))return {status:"REVISION_CHANGED"};
            if(definition_revision===desired_revision)return {status:"CONFLICT"};
            if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body,...scope}};
          }
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body}};
          const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
          try{
            const r=await fetch(path,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              signal:controller.signal,body:JSON.stringify(body)});
            await r.body?.cancel();
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await load();
            if(!await sameSession()||after.status!=="OK"||!matches(after.device,assignment))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
          finally{clearTimeout(timer);}
        }
        function athDefinition(name,queryId,minutes,hits){
          const interval=minutes+"m";
          return {
            input:{search:{indices:["aella-ser-*"],reference:queryId,aggs:{},
              time_range:{range:{write_time:{gte:"{{ctx.trigger.scheduled_time}}||-"+interval,lte:"{{ctx.trigger.scheduled_time}}"}}}}},
            trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:hits}}},
            actions:{},metadata:{name,query_id:queryId,interval:{type:"m",value:minutes},actions:{}}
          };
        }
        if(athCreate?.selected){
          const {name,queryId,minutes,hits,selected:tenant,alert,indices}=athCreate,org=scopedOrganization;
          if(nativeRole!=="root"||!explicitOrganization)return {status:"FORBIDDEN"};
          const description="Created by DataRelay Reach. Inactive until a person enables it.";
          const confirmed=async()=>{
            const auth=await read("/auth/is_authenticated",65536);
            if(auth.status!==200||auth.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            return selectedRoster(tenant,true);
          };
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest(
            "SHA-256",new TextEncoder().encode(JSON.stringify(canonical(value))))))
            .map(byte=>byte.toString(16).padStart(2,"0")).join("");
          const query=async()=>{
            const r=await read("/api/queries/"+encodeURIComponent(queryId),262144),q=r.body?.data;
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            if(r.status!==200||q?.id!==queryId||q.type!=="query")return {status:"UPSTREAM_ERROR"};
            // Its own query or a shared definition, never another tenant's.
            if(![tenant,"all-tenants"].includes(q.cust_id)||(q.org_id!==undefined&&q.org_id!==org))return {status:"FORBIDDEN"};
            // The product lists every user of a query inside it, so creating this playbook changes that list. Only what
            // the query selects may not change between plan, creation and readback.
            const {in_use_ath,in_use_chart,in_use_correlation,in_use_report,...definition}=q;
            return {status:"OK",revision:await digest(definition)};
          };
          const start=await confirmed();
          if(start.status!=="OK")return start;
          const first=await query();
          if(first.status!=="OK")return first;
          if(nativeAthQueryRevision!==null&&nativeAthQueryRevision!==first.revision)return {status:"REVISION_CHANGED"};
          // Field for field what the reviewed product UI submits for a single
          // query, one total-hits condition and one Create Alert action.
          const interval=minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}",conditionId="ReachCondition00000000001",
            actionId="ReachAction00000000000001",label="TotalHits",
            script="def list = ctx.payload.hits.hits; return [ 'filtered': list, 'filtered_total': list.length];";
          const conf={
            metadata:{name,aggs:"[]",additionalExtractedFields:{},conditions:JSON.stringify({[conditionId]:{name:label,type:"compare_value",
              condition_list_key:null,condition_list_name:"",condition_list_path_root:"",condition_list_path_branch:"",
              condition_value_path:"hits.total.value",condition_transform:script,input_value:hits,input_list_type:"some",
              input_comparator:"gte",input_value_type:"long"}}),actions:{[actionId]:label},firewall:"[]",slack:"[]",
              interval:{type:"m",value:minutes},query_id:queryId},
            trigger:{schedule:{interval},timezone:"UTC"},
            input:{search:{reference:queryId,time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}},
              indices,aggs:{}}},
            condition:{always:{}},
            actions:{[actionId]:{condition:{compare:{"ctx.payload.hits.total.value":{gte:hits}}},
              event:{name:alert.type,event_combine:false,event_fidelity:alert.fidelity,event_severity:alert.severity,event_source:"playbook"},
              deduplication:{deduplicate:true,default_config:true,time_window:"5m",add_to_incident:false,whitelist_fields:[]},
              transform:{script:{source:script}}}}};
          const body={active:false,name,description,cust_id:tenant,tenants:[tenant],tenant_grps:[],per_tenant:false,
            conf:JSON.stringify(conf),created_user:expected};
          const matches=(saved,id)=>{
            const only=(list,value)=>Array.isArray(list)&&list.length===1&&list[0]===value;
            if(!saved||saved.id!==id||saved.name!==name||saved.description!==description||saved.cust_id!==tenant||saved.org_id!==org||
               saved.active!==false||saved.per_tenant!==false||saved.default===true||saved.created_user!==expected||
               !only(saved.tenants,tenant)||!Array.isArray(saved.tenant_grps)||saved.tenant_grps.length||
               !only(saved.query_ids,queryId)||!only(saved.custom_sec_events,alert.type)||
               (saved.recipients!==undefined&&(!Array.isArray(saved.recipients)||saved.recipients.length))||typeof saved.conf!=="string")return false;
            try{return JSON.stringify(canonical(JSON.parse(saved.conf)))===JSON.stringify(canonical(conf));}
            catch{return false;}
          };
          const inventory=async()=>{
            const r=await read(path+"?cust_id="+encodeURIComponent(tenant),8388608),rows=r.body?.data;
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
            if(rows.length>10000)return {status:"LIMIT_EXCEEDED"};
            if(rows.some(row=>!row||typeof row.name!=="string"||typeof row.id!=="string"||![tenant,"all-tenants"].includes(row.cust_id)))
              return {status:"FORBIDDEN"};
            return {status:"OK",rows};
          };
          if(nativeCreation?.mode==="reconcile"){
            const id=nativeCreation.assigned_id,after=await read(path+"/"+encodeURIComponent(id),262144);
            const end=await confirmed();
            if(end.status!=="OK")return end;
            const last=await query();
            if(after.status!==200||!matches(after.body?.data,id)||last.revision!==first.revision)return {status:"NOT_OBSERVED"};
            return {status:"OK",data:{id,query_revision:first.revision,build_revision:hash,tenant_id:tenant,organization_id:org}};
          }
          const before=await inventory();
          if(before.status!=="OK")return before;
          if(before.rows.some(row=>row.name===name))return {status:"CONFLICT"};
          const last=await query(),end=await confirmed();
          if(end.status!=="OK")return end;
          if(last.revision!==first.revision)return {status:"REVISION_CHANGED"};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body,query_revision:first.revision,
            build_revision:hash,tenant_id:tenant,organization_id:org}};
          if(nativeCreation?.mode!=="effect")return {status:"INVALID_INPUT"};
          try{
            const response=await read(path,262144,body);
            if(response.refusal!==undefined){
              // Refused, and there is still no ATH of this name: nothing was made.
              const now=await inventory();
              return now.status==="OK"&&!now.rows.some(row=>row.name===name)&&(await confirmed()).status==="OK"?
                {status:"UPSTREAM_REFUSED",data:{reason:response.refusal}}:{status:"OUTCOME_UNKNOWN"};
            }
            if(![200,201].includes(response.status))return {status:"OUTCOME_UNKNOWN"};
            const valid=id=>typeof id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(id);
            const id=response.body?.data?.id;
            if(!valid(id)){
              const now=await inventory();
              const observed=now.status==="OK"?now.rows.filter(row=>row.name===name&&row.cust_id===tenant&&row.created_user===expected&&valid(row.id)):[];
              if(observed.length===1&&(await confirmed()).status==="OK")return {status:"OUTCOME_UNKNOWN",data:{observed_id:observed[0].id}};
              return {status:"OUTCOME_UNKNOWN"};
            }
            if((await confirmed()).status!=="OK")return {status:"OUTCOME_UNKNOWN"};
            return {status:"NATIVE_CREATION_RECEIPT",data:{id}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(athCreate){
          const {name,queryId,minutes,hits,id:targetId,expectedMinutes,baseline,source}=athCreate,tenant=scopedTenant,org=scopedOrganization;
          if(!tenant)return {status:"FORBIDDEN"};
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const query=await read("/api/queries/"+encodeURIComponent(queryId),262144),q=query.body?.data;
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(query.status===403)return {status:"FORBIDDEN"};
          if(query.status===404)return {status:"NOT_OBSERVED"};
          if(query.status!==200||q?.id!==queryId||q.type!=="query"||q.cust_id!==tenant||
             (q.org_id!==undefined&&q.org_id!==org))return {status:"UPSTREAM_ERROR"};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const queryRevision=async(value)=>Array.from(new Uint8Array(await crypto.subtle.digest(
            "SHA-256",new TextEncoder().encode(JSON.stringify(canonical(value))))))
            .map(byte=>byte.toString(16).padStart(2,"0")).join("");
          const revision=await queryRevision(q);
          if((nativeAthQueryRevision!==null&&nativeAthQueryRevision!==revision)||
             (baseline?.destination_query_revision!==undefined&&baseline.destination_query_revision!==revision))
            return {status:"REVISION_CHANGED"};
          // A legacy dedicated relay permit must carry the original plan revision.
          if(nativeEffect&&nativeAthQueryRevision===null)return {status:"INVALID_INPUT"};
          const definition=minutes=>athDefinition(name,queryId,minutes,hits);
          const activation=baseline?.activation;
          if(activation&&activation.query_revision!==revision)return {status:"REVISION_CHANGED"};
          const desiredActive=activation?.desired_active??false,expectedActive=activation?.expected_active??false;
          const matches=(saved,id,conf,expectedName=name,active=false)=>{
            const expectedQuery=conf.metadata.query_id;
            if(saved?.id!==id||saved.name!==expectedName||saved.cust_id!==tenant||saved.active!==active||
               (saved.org_id!==undefined&&saved.org_id!==org)||typeof saved.conf!=="string"||
               !Array.isArray(saved.tenants)||saved.tenants.length!==1||saved.tenants[0]!==tenant||
               !Array.isArray(saved.tenant_grps)||saved.tenant_grps.length!==0||saved.per_tenant!==false)return false;
            // The same actionless envelope applies to ordinary schedule,
            // definition edits, clone sources, creation and recovery. A matching
            // conf alone is insufficient: top-level action/assignment drift
            // must never authorize a write or settle an ambiguous prior effect.
            if(saved.default===true||
               ["recipients","custom_sec_events"].some(k=>saved[k]!==undefined&&(!Array.isArray(saved[k])||saved[k].length))||
               (saved.query_ids!==undefined&&(!Array.isArray(saved.query_ids)||saved.query_ids.length!==1||saved.query_ids[0]!==expectedQuery))||
               ((baseline||source)&&saved.org_id!==org))return false;
            try{return JSON.stringify(canonical(JSON.parse(saved.conf)))===JSON.stringify(canonical(conf));}
            catch{return false;}
          };
          const currentQueryMatches=async()=>{
            const latest=await read("/api/queries/"+encodeURIComponent(queryId),262144);
            return await sameSession()&&latest.status===200&&await queryRevision(latest.body?.data)===revision;
          };
          if(nativeCreation?.mode==="reconcile"){
            const id=nativeCreation.assigned_id;
            if(source&&id===source.id)return {status:"NOT_OBSERVED"};
            const after=await read(path+"/"+encodeURIComponent(id),262144);
            if(!await sameSession()||after.status!==200||!matches(after.body?.data,id,definition(minutes))||
               (after.body.data.created_user!==undefined&&after.body.data.created_user!==expected)||
               !await currentQueryMatches())return {status:"NOT_OBSERVED"};
            return {status:"OK",data:{id,query_revision:revision,build_revision:hash,tenant_id:tenant,organization_id:org}};
          }
          if(targetId){
            const prior=await read(path+"/"+encodeURIComponent(targetId),262144);
            if(!await sameSession())return {status:"AUTH_REQUIRED"};
            if(prior.status===403)return {status:"FORBIDDEN"};
            if(prior.status===404)return {status:"NOT_OBSERVED"};
            if(nativeAthReconcile){
              // Only an exact desired-state witness can settle. A mismatch
              // does not prove that an earlier request had no effect.
              if(prior.status!==200||!matches(prior.body?.data,targetId,definition(minutes),name,desiredActive)||
                 !await currentQueryMatches())return {status:"NOT_OBSERVED"};
              return {status:"OK",data:{id:targetId,name,active:desiredActive,interval_minutes:minutes,query_revision:revision,
                build_revision:hash,tenant_id:tenant,organization_id:org,...(baseline?{minimum_hits:hits}:{}),...(baseline?.query_id?{query_id:queryId}:{})}};
            }
            const before=baseline?athDefinition(baseline.name,baseline.query_id??queryId,expectedMinutes,baseline.minimum_hits):definition(expectedMinutes);
            if(prior.status!==200||!matches(prior.body?.data,targetId,before,baseline?.name??name,expectedActive))return {status:"CONFLICT"};
            if(baseline&&await queryRevision(prior.body.data)!==baseline.revision)return {status:"REVISION_CHANGED"};
            if(minutes===expectedMinutes&&expectedActive===desiredActive&&(!baseline||baseline.name===name&&baseline.minimum_hits===hits&&(baseline.query_id??queryId)===queryId))
              return {status:"UNCHANGED",data:{id:targetId,name,active:desiredActive,interval_minutes:minutes}};
            if(baseline&&baseline.name!==name){
              const inventory=await read(path+"?cust_id="+encodeURIComponent(tenant),262144);
              if(!await sameSession())return {status:"AUTH_REQUIRED"};
              if(inventory.status===403)return {status:"FORBIDDEN"};
              const rows=inventory.body?.data;
              if(inventory.status!==200||!Array.isArray(rows)||rows.length>1000||rows.some(r=>!r||r.cust_id!==tenant||r.org_id!==org||
                 typeof r.name!=="string"||typeof r.id!=="string"))return {status:"NOT_OBSERVED"};
              if(rows.some(r=>r.id!==targetId&&r.name===name))return {status:"CONFLICT"};
            }
          }else{
            const prior=await read(path+"?cust_id="+encodeURIComponent(tenant),262144);
            if(!await sameSession())return {status:"AUTH_REQUIRED"};
            if(prior.status===403)return {status:"FORBIDDEN"};
            if(prior.status!==200||!Array.isArray(prior.body?.data))return {status:"UPSTREAM_ERROR"};
            if((nativeCreationInspection||nativeCreation?.mode==="effect")&&(prior.body.data.length>1000||prior.body.data.some(row=>
              !row||typeof row.name!=="string"||row.cust_id!==tenant||row.org_id!==org||
              !Array.isArray(row.tenants)||row.tenants.length!==1||row.tenants[0]!==tenant||
              !Array.isArray(row.tenant_grps)||row.tenant_grps.length!==0)))return {status:"NOT_OBSERVED"};
            if(prior.body.data.some(row=>row?.name===name))return {status:"CONFLICT"};
          }
          const conf=definition(minutes);
          const body={name,conf:JSON.stringify(conf),cust_id:tenant,tenants:[tenant],tenant_grps:[],per_tenant:false,active:desiredActive};
          const writeBody=targetId?body:{...body,created_user:expected};
          if(!await currentQueryMatches())return {status:"REVISION_CHANGED"};
          if(baseline){
            const latest=await read(path+"/"+encodeURIComponent(targetId),262144);
            if(!await sameSession()||latest.status!==200||await queryRevision(latest.body?.data)!==baseline.revision)
              return {status:"REVISION_CHANGED"};
          }
          if(source){
            const original=await read(path+"/"+encodeURIComponent(source.id),262144);
            if(!await sameSession())return {status:"AUTH_REQUIRED"};
            if(original.status===403)return {status:"FORBIDDEN"};
            if(original.status===404)return {status:"NOT_OBSERVED"};
            if(original.status!==200||!matches(original.body?.data,source.id,athDefinition(source.name,queryId,minutes,hits),source.name))
              return {status:"CONFLICT"};
            if(await queryRevision(original.body.data)!==source.revision)return {status:"REVISION_CHANGED"};
          }
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body:writeBody,query_revision:revision,
            ...(targetId||nativeCreationInspection?{build_revision:hash,tenant_id:tenant,organization_id:org}:{})}};
          try{
            let response,id;
            if(targetId){
              const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
              try{
                const r=await fetch(path+"/"+encodeURIComponent(targetId),{method:"PUT",credentials:"same-origin",
                  redirect:"error",cache:"no-store",
                  headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
                  signal:controller.signal,body:JSON.stringify(writeBody)});
                await r.body?.cancel();response={status:r.status};id=targetId;
              }finally{clearTimeout(timer);}
            }else{
              response=await read(path,262144,writeBody);
              id=response.body?.data?.id;
            }
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(![200,201].includes(response.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))return {status:"OUTCOME_UNKNOWN"};
            if(source&&id===source.id)return {status:"OUTCOME_UNKNOWN"};
            if(nativeCreation?.mode==="effect")return {status:"NATIVE_CREATION_RECEIPT",data:{id}};
            const after=await read(path+"/"+encodeURIComponent(id),262144);
            if(!await sameSession()||after.status!==200||!matches(after.body?.data,id,conf,name,desiredActive)||
               !await currentQueryMatches())return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name,active:desiredActive,...(targetId?{interval_minutes:minutes}:{})}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(viewClone){
          const owner=nativeUserId;
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const list=async()=>{
            const r=await read(path,262144),rows=r.body?.data;
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status!==200||!Array.isArray(rows)||rows.some(row=>row?.ownerId!==owner))return {status:"UPSTREAM_ERROR"};
            return {status:"OK",rows};
          };
          const before=await list();
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(before.status!=="OK")return {status:before.status};
          const matches=before.rows.filter(row=>row._id===viewClone.id);
          if(matches.length===0)return {status:"NOT_OBSERVED"};
          if(matches.length!==1||before.rows.some(row=>row.name===viewClone.name&&(!viewClone.rename||row._id!==viewClone.id)))return {status:"CONFLICT"};
          const source=matches[0],{type,context,config,description}=source;
          if(typeof type!=="string"||!type||typeof context!=="string"||!context||
             !config||Object.getPrototypeOf(config)!==Object.prototype||
             (description!==undefined&&typeof description!=="string"))return {status:"UPSTREAM_ERROR"};
          if(viewClone.rename&&source.name!==viewClone.expected)return {status:"CONFLICT"};
          if(viewClone.rename&&source.name===viewClone.name)return {status:"UNCHANGED",data:{id:source._id,name:source.name,context}};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          try{
            const body={name:viewClone.name,type,context,config,description};
            if(nativePlan)return {status:"NATIVE_PLAN",data:{body:viewClone.rename?body:{...body,is_clone:true}}};
            let r,id;
            if(viewClone.rename){
              const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
              try{
                const response=await fetch(path+"/"+encodeURIComponent(viewClone.id),{method:"PUT",credentials:"same-origin",
                  redirect:"error",cache:"no-store",headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},signal:controller.signal,body:JSON.stringify(body)});
                await response.body?.cancel();
                r={status:response.status};id=viewClone.id;
              }finally{clearTimeout(timer);}
            }else{
              r=await read(path,262144,{...body,is_clone:true});
              id=r.body?.data?._id;
            }
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(![200,201].includes(r.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||(!viewClone.rename&&before.rows.some(row=>row._id===id)))
              return {status:"OUTCOME_UNKNOWN"};
            const after=await list(),saved=after.rows?.filter(row=>row._id===id);
            if(!await sameSession()||after.status!=="OK"||saved?.length!==1||
               saved[0].name!==viewClone.name||saved[0].type!==type||saved[0].context!==context||saved[0].description!==description||
               JSON.stringify(canonical(saved[0].config))!==JSON.stringify(canonical(config)))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name:viewClone.name,context}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        const counterData=(title,filterByEventStatus)=>({chart_type:"counter",config:{
          index:"aella-ser-*",title,isSplit:false,isInline:false,value_field:"doc_count",
          ...(filterByEventStatus?{}:{disableFilters:["event_status"]})
        },aggs:[]});
        const equivalentChart=(left,right)=>{
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          return JSON.stringify(canonical(left))===JSON.stringify(canonical(right));
        };
        if(counterRender){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const {dashboard_id,chart_id,start,end,density}=counterRender,scope="?cust_id="+encodeURIComponent(tenant);
          const dash=await read("/api/custom_objects/dashboard/"+encodeURIComponent(dashboard_id)+scope,262144);
          if(!await sameIdentity()||dash.status===401)return {status:"AUTH_REQUIRED"};
          if(dash.status===403)return {status:"FORBIDDEN"};
          if(dash.status===404)return {status:"NOT_OBSERVED"};
          const dashboard=dash.body?.data;
          if(dash.status!==200||dashboard?.id!==dashboard_id||dashboard.object_type!=="dashboard"||
             dashboard.data?.id!==dashboard_id||!Array.isArray(dashboard.data.charts))return {status:"UPSTREAM_ERROR"};
          if(dashboard.cust_id!==tenant||(dashboard.org_id!==undefined&&dashboard.org_id!==scopedOrganization))
            return {status:"FORBIDDEN"};
          const widgets=dashboard.data.charts.filter(widget=>widget?.templateID===chart_id);
          if(!widgets.length)return {status:"NOT_OBSERVED"};
          if(widgets.length!==1)return {status:"UPSTREAM_ERROR"};
          const [widget]=widgets;
          if(widget.type!=="custom"||widget.chart_type!=="counter")return {status:"NOT_OBSERVED"};
          const v2=dashboard.data.version==="v2";
          if(v2!==(density!==undefined))return {status:"INVALID_INPUT"};
          const dimensions=v2?widget.density_layouts?.[density]:{
            x:widget.col_start,y:widget.row_start,w:widget.col_end-widget.col_start,h:widget.row_end-widget.row_start
          };
          if(!dimensions||!["x","y","w","h"].every(key=>Number.isSafeInteger(dimensions[key])&&dimensions[key]>=0)||
             dimensions.w<1||dimensions.h<1||(v2&&dimensions.x+dimensions.w>density))
            return {status:"UPSTREAM_ERROR"};

          const chart=await read("/api/custom_objects/chart/"+encodeURIComponent(chart_id)+scope,262144);
          if(!await sameIdentity()||chart.status===401)return {status:"AUTH_REQUIRED"};
          if(chart.status===403)return {status:"FORBIDDEN"};
          if(chart.status===404)return {status:"NOT_OBSERVED"};
          const object=chart.body?.data,config=object?.data?.config;
          if(chart.status!==200||object?.id!==chart_id||object.object_type!=="chart")return {status:"UPSTREAM_ERROR"};
          if(object.cust_id!==tenant||(object.org_id!==undefined&&object.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          const disabled=config?.disableFilters;
          const expected=counterData(config?.title,disabled===undefined);
          if(typeof config?.title!=="string"||!config.title.trim()||
             !equivalentChart(object.data,expected))return {status:"NOT_OBSERVED"};

          const {x,y,w,h}=dimensions;
          const rendered=await read(path,262144,{chart_id,dashboard_id,cust_id:tenant,chart_dashboard_type:"custom",
            dimensions:{x,y,w,h},filters:{timeObj:{type:"absolute",from:start,to:end}},output_params:{data:true}});
          if(!await sameIdentity()||rendered.status===401)return {status:"AUTH_REQUIRED"};
          if(rendered.status===403)return {status:"FORBIDDEN"};
          if(rendered.status===404||rendered.status===501)return {status:"NOT_OBSERVED"};
          const result=rendered.body,value=result?.data?.value;
          if(rendered.status!==200||result.error||result.tracking?.dashboard_id!==dashboard_id||
             result.tracking?.chart_id!==chart_id||!Number.isSafeInteger(value)||value<0)return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{dashboard_id,chart_id,value,window_start:start,window_end:end}};
        }
        if(chartCreate){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          const counter=op.id==="chart.counter.create";
          if(nativePlan)return {status:"NATIVE_PLAN",data:{tenant}};
          const idFormat=counter?/^counter_[a-f0-9]{32}$/u:/^[a-f0-9]{32}$/u;
          if(nativeCreateId!==null&&!idFormat.test(nativeCreateId))return {status:"INVALID_INPUT"};
          const id=nativeCreateId??((counter?"counter_":"")+crypto.randomUUID().replaceAll("-",""));
          const data=counter?counterData(chartCreate.title,chartCreate.filter_by_event_status):
            {chart_type:"text",config:{title:chartCreate.title,text:chartCreate.text}};
          const body={id,name:counter?chartCreate.title:"Text Chart",object_type:"chart",cust_id:tenant,data};
          try{
            const created=await read(path,1048576,body);
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(counter&&created.status===422)return {status:"INVALID_INPUT"};
            if(![200,201].includes(created.status)||created.body?.data?.id!==id)return {status:"OUTCOME_UNKNOWN"};
            const r=await read(path+"/"+id+"?cust_id="+encodeURIComponent(tenant),1048576),chart=r.body?.data;
            if(!await sameSession()||r.status!==200||chart?.id!==id||chart.cust_id!==tenant||chart.object_type!=="chart"||
               chart.name!==body.name||chart.data?.chart_type!==data.chart_type||
               (chart.org_id!==undefined&&chart.org_id!==scopedOrganization)||
               chart.data.config?.title!==chartCreate.title)return {status:"OUTCOME_UNKNOWN"};
            if(counter?!equivalentChart(chart.data,data):
               chart.data.config?.text!==chartCreate.text)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,title:chartCreate.title,...(counter?{chart_type:"counter"}:{})}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(dashboardMove||dashboardRename){
          const {id}=dashboardMove??dashboardRename,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const target=path+"/"+encodeURIComponent(id)+"?cust_id="+encodeURIComponent(tenant);
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const load=async()=>{
            const r=await read(target,262144),d=r.body?.data;
            if(r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            if(r.status!==200||d?.id!==id||d.object_type!=="dashboard"||d.cust_id!==tenant||
               typeof d.name!=="string"||!d.name.trim()||d.data?.id!==id||
               (dashboardMove&&(d.data.version==="v2")!==(dashboardMove.density!==null))||!Array.isArray(d.data.charts))return {status:"UPSTREAM_ERROR"};
            return {status:"OK",data:d};
          };
          const before=await load();
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(before.status!=="OK")return {status:before.status};
          const {name,data}=before.data;
          let updated,updatedName=name,result;
          if(dashboardRename){
            if(before.data.org_id!==undefined&&before.data.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            if(name!==dashboardRename.expected_name||data.title!==name)return {status:"CONFLICT"};
            updatedName=dashboardRename.name;
            result={id,name:updatedName};
            if(updatedName===name)return {status:"UNCHANGED",data:result};
            updated={...data,title:updatedName};
          }else{
            const {chartId,expected:baseline,placement,density}=dashboardMove;
            const matches=data.charts.filter(chart=>chart?.id===chartId&&chart.templateID===chartId&&chart.type==="custom");
            if(matches.length!==1)return {status:"CONFLICT"};
            const chart=matches[0],current=density===null?chart:chart.density_layouts?.[density];
            if(!Object.entries(baseline).every(([key,value])=>current?.[key]===value))return {status:"CONFLICT"};
            result={id,chart_id:chartId,placement,...(density===null?{}:{density})};
            if(Object.entries(placement).every(([key,value])=>current[key]===value))return {status:"UNCHANGED",data:result};
            const moved=density===null?{...chart,...placement}:{...chart,density_layouts:{
              ...chart.density_layouts,[density]:{...current,...placement}
            }};
            updated={...data,charts:data.charts.map(item=>item===chart?moved:item)};
          }
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const equivalent=(a,b)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));
          const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
          if(nativePlan&&dashboardRename)return {status:"NATIVE_PLAN",data:{body:{name:updatedName,data:updated},tenant}};
          try{
            const response=await fetch(target,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              headers:{"Content-Type":"application/json",...(nativeEffect&&dashboardRename?{"X-ISOC-Native-Effect":nativeEffect}:{})},signal:controller.signal,body:JSON.stringify({name:updatedName,data:updated})});
            await response.body?.cancel();
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(dashboardRename&&response.status===409)return {status:"CONFLICT"};
            if(dashboardRename&&response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await load();
            if(!await sameSession()||after.status!=="OK"||after.data.name!==updatedName||
               after.data.org_id!==before.data.org_id||!equivalent(after.data.data,updated)||
               !equivalent(after.data.acls,before.data.acls)||!equivalent(after.data.permissions,before.data.permissions))
              return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:result};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
          finally{clearTimeout(timer);}
        }
        if(dashboardCreate){
          const {name,charts:placements,layout}=dashboardCreate,tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const query="?cust_id="+encodeURIComponent(tenant);
          const existing=await read(path+query,262144);
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(existing.status===403)return {status:"FORBIDDEN"};
          const rows=existing.body?.data;
          if(existing.status!==200||!Array.isArray(rows)||rows.some(row=>row?.cust_id!==tenant||
             row.object_type!=="dashboard"||typeof row.name!=="string"))return {status:"UPSTREAM_ERROR"};
          if(rows.some(row=>row.name===name))return {status:"CONFLICT"};
          const charts=[];
          for(const chart of placements){
            const r=await read("/api/custom_objects/chart/"+encodeURIComponent(chart.id)+query,262144),v=r.body?.data;
            if(!await sameSession())return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            const types=[v?.chart_type,v?.data?.chart_type,v?.data?.config?.chart_type].filter(type=>type!==undefined);
            const chartType=types[0];
            if(r.status!==200||v?.id!==chart.id||v.object_type!=="chart"||v.cust_id!==tenant||
               typeof v.name!=="string"||!v.name||typeof chartType!=="string"||!chartType||
               types.some(type=>type!==chartType))return {status:"UPSTREAM_ERROR"};
            const {id:chartId,...position}=chart;
            charts.push({id:chartId,templateID:chartId,chart_title:chartType==="text"&&typeof v.data?.config?.title==="string"&&v.data.config.title?v.data.config.title:v.name,chart_type:chartType,type:"custom",...position});
          }
          if(nativePlan)return {status:"NATIVE_PLAN",data:{tenant,charts:charts.map(chart=>({
            id:chart.id,title:chart.chart_title,type:chart.chart_type
          }))}};
          if(nativeCreateId!==null&&!/^[a-f0-9]{32}$/u.test(nativeCreateId))return {status:"INVALID_INPUT"};
          const id=nativeCreateId??crypto.randomUUID().replaceAll("-","");
          const data={id,title:name,charts,...(layout==="v2"?{version:"v2"}:{}),cust_id:0,description:null,width:1164,height:800,padding:0,custom:charts.length>0,new:false};
          try{
            const created=await read(path,262144,{id,name,object_type:"dashboard",cust_id:tenant,data});
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            if(![200,201].includes(created.status)||created.body?.data?.id!==id)return {status:"OUTCOME_UNKNOWN"};
            const after=await read(path+"/"+id+query,262144),saved=after.body?.data;
            if(!await sameSession()||after.status!==200||saved?.id!==id||saved.object_type!=="dashboard"||
               saved.cust_id!==tenant||saved.name!==name||saved.data?.id!==id||saved.data.title!==name||
               (layout==="v2"&&saved.data.version!=="v2")||!Array.isArray(saved.data.charts)||saved.data.charts.length!==charts.length||
               charts.some((entry,index)=>!Object.entries(entry).every(([key,value])=>key==="density_layouts"?Object.entries(value).every(([width,grid])=>Object.entries(grid).every(([axis,coordinate])=>saved.data.charts[index]?.density_layouts?.[width]?.[axis]===coordinate)):saved.data.charts[index]?.[key]===value))||saved.data.width!==data.width||
               saved.data.height!==data.height||saved.data.padding!==data.padding)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(syslogVerification){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const {start,end,source,parser,event_type,errors}=syslogVerification;
          const expectedFields=[["msg_origin.source",source],["msg_origin.processor.type","log_forwarder"],
            ["msg_origin.processor.name",parser]];
          const leaves=expectedFields.map(([field,value])=>({field,type:"string",op:"==",value:[value]}));
          leaves.push(errors?{field:"parser_err_msg",type:"string",op:"exists"}:
            {field:"event_type",type:"string",op:"==",value:[event_type]});
          const conditions={modifier:"or",conditions:[{modifier:"and",conditions:leaves}]};
          const result=await read(path,262144,{type:"query",cust_id:tenant,data_source:["aella-syslog-*"],
            time_range:{type:"absolute",from:start/1000,to:end/1000},conditions,limit:1});
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          const data=result.body?.data;
          if(result.status!==200||!Number.isSafeInteger(data?.total)||data.total<0||
             !Array.isArray(data.results)||data.results.length!==Math.min(data.total,1))return {status:"UPSTREAM_ERROR"};
          const common={window_start:start,window_end:end,reported_total:data.total,completeness:"unverified",
            ...(nativeIngestionScope?{tenant_id:scopedTenant,organization_id:scopedOrganization,build_revision:hash}:{})};
          if(!data.results.length)return {status:"OK",data:{...common,sample:"not_observed"}};
          const sample=data.results[0]?._source;
          const origin=sample?.msg_origin;
          if(sample?.tenantid!==tenant||!Number.isSafeInteger(sample.timestamp)||sample.timestamp<start||sample.timestamp>end||
             origin?.source!==source||origin.processor?.type!=="log_forwarder"||origin.processor.name!==parser||
             (errors?typeof sample.parser_err_msg!=="string":sample.event_type!==event_type||
               (sample.parser_err_msg!=null&&typeof sample.parser_err_msg!=="string")))return {status:"UPSTREAM_ERROR"};
          const outcome=sample.parser_err_msg?.trim()?"parser_error":errors?"empty_error_field":"normalized_match";
          return {status:"OK",data:{...common,sample:outcome}};
        }
        const boundAthWatcher=async id=>{
          const result=await read("/api/alert_watchers/"+encodeURIComponent(id),262144),watcher=result.body?.data;
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          if(result.status===404)return {status:"NOT_OBSERVED"};
          if(result.status!==200||watcher?.id!==id||typeof watcher.name!=="string")return {status:"UPSTREAM_ERROR"};
          if(watcher.cust_id!==scopedTenant||watcher.org_id!==scopedOrganization||
             !Array.isArray(watcher.tenants)||watcher.tenants.length!==1||watcher.tenants[0]!==scopedTenant||
             !Array.isArray(watcher.tenant_grps)||watcher.tenant_grps.length!==0)
            return {status:"FORBIDDEN"};
          return {status:"OK",watcher};
        };
        const readAthHistory=async(id,kind,name,includeObservedStart=false)=>{
          const history=await read("/api/watch_status?cust_id="+encodeURIComponent(scopedTenant),1048576);
          if(!await sameIdentity()||history.status===401)return {status:"AUTH_REQUIRED"};
          if(history.status===403)return {status:"FORBIDDEN"};
          if(history.status!==200||!Array.isArray(history.body?.data?.run_history))return {status:"UPSTREAM_ERROR"};
          const matches=history.body.data.run_history.filter(row=>row?.track_rule_id===id);
          if(!matches.length)return {status:"NOT_OBSERVED"};
          if(matches.length!==1)return {status:"UPSTREAM_ERROR"};
          const [row]=matches;
          if(row.org_id!==scopedOrganization||row.track_rule_name!==name||row.cust_id!==scopedTenant)
            return {status:"FORBIDDEN"};
          const run=kind==="manual"?row.last_manual:row.history?.[0];
          if(!run)return {status:"NOT_OBSERVED"};
          if(run.track_rule_id!==id||run.org_id!==scopedOrganization||run.track_rule_name!==name||
             (run.cust_id!==undefined&&run.cust_id!==scopedTenant))
            return {status:"FORBIDDEN"};
          if(run.run_type!==kind)return {status:"UPSTREAM_ERROR"};
          const {start_ts,end_ts}=run;
          if(!Number.isSafeInteger(start_ts)||start_ts<1||!Number.isSafeInteger(end_ts)||end_ts<start_ts)
            return {status:"UPSTREAM_ERROR"};
          const stages={};
          for(const name of ["schedule","check","input","condition","action"]){
            const code=run.stages?.[name]?.summary?.status;
            if(code===undefined)continue;
            if(!["success","failure","partial","skipped"].includes(code))return {status:"UPSTREAM_ERROR"};
            stages[name]=code;
          }
          if(!Object.keys(stages).length)return {status:"NOT_OBSERVED",...(includeObservedStart?{start_ts}:{})};
          return {status:"OK",data:{id,kind,start_ts,end_ts,stages}};
        };
        if(athRunHistory){
          if(!scopedTenant)return {status:"FORBIDDEN"};
          const {id,kind}=athRunHistory;
          const prior=await boundAthWatcher(id);
          if(prior.status!=="OK")return {status:prior.status};
          return readAthHistory(id,kind,prior.watcher.name);
        }
        if(athManual){
          if(!scopedTenant)return {status:"FORBIDDEN"};
          const {id,expected_name:name}=athManual;
          const prior=await boundAthWatcher(id);
          if(prior.status!=="OK")return {status:prior.status};
          const {watcher}=prior;
          if(watcher.name!==name)return {status:"CONFLICT"};
          if(watcher.active!==false||watcher.default===true||watcher.per_tenant!==false||
             ["recipients","custom_sec_events"].some(key=>watcher[key]!==undefined&&
               (!Array.isArray(watcher[key])||watcher[key].length!==0)))return {status:"NOT_OBSERVED"};
          let definition;
          try{definition=JSON.parse(watcher.conf);}catch{return {status:"NOT_OBSERVED"};}
          const queryId=definition?.input?.search?.reference,minutes=definition?.metadata?.interval?.value,
            hits=definition?.condition?.compare?.["ctx.payload.hits.total.value"]?.gte;
          if(typeof queryId!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(queryId)||
             ![minutes,hits].every(value=>Number.isSafeInteger(value)&&value>0)||
             !Array.isArray(watcher.query_ids)||watcher.query_ids.length!==1||watcher.query_ids[0]!==queryId)
            return {status:"NOT_OBSERVED"};
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          if(JSON.stringify(canonical(definition))!==JSON.stringify(canonical(athDefinition(name,queryId,minutes,hits))))
            return {status:"NOT_OBSERVED"};
          const query=await read("/api/queries/"+encodeURIComponent(queryId),262144),q=query.body?.data;
          if(!await sameIdentity()||query.status===401)return {status:"AUTH_REQUIRED"};
          if(query.status===403)return {status:"FORBIDDEN"};
          if(query.status===404)return {status:"NOT_OBSERVED"};
          if(query.status!==200||q?.id!==queryId||q.type!=="query"||typeof q.name!=="string")return {status:"UPSTREAM_ERROR"};
          if(q.cust_id!==scopedTenant||(q.org_id!==undefined&&q.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          const before=await readAthHistory(id,"manual",name,true);
          if(!["OK","NOT_OBSERVED"].includes(before.status))return {status:before.status};
          const previousStart=before.data?.start_ts??before.start_ts;
          const latest=await boundAthWatcher(id);
          if(latest.status!=="OK")return {status:latest.status};
          if(JSON.stringify(latest.watcher)!==JSON.stringify(watcher))return {status:"CONFLICT"};
          const fields=["_id","id","name","description","cust_id","org_id","conf","active","default","in_default_state",
            "created_user","last_modified_user","per_tenant","query_ids","tenants","tenant_grps","recipients","custom_sec_events","version"];
          const nativeBody=Object.fromEntries(fields.filter(key=>Object.hasOwn(watcher,key)).map(key=>[key,watcher[key]]));
          const runBody={...nativeBody,data:definition,disp_status:"Inactive",last_checked:"",last_triggered:"",query_id:queryId,query_name:q.name,is_using_built_in_detection:false};
          if(nativeManualInspection||nativeManualEffect){
            const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            const definition_revision=await digest(watcher),query_revision=await digest(q);
            if(definition_revision!==athManual.definition_revision)return {status:"REVISION_CHANGED"};
            const latestQuery=await read("/api/queries/"+encodeURIComponent(queryId),262144);
            if(!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(latestQuery.status!==200||await digest(latestQuery.body?.data??null)!==query_revision)return {status:"REVISION_CHANGED"};
            const scope={definition_revision,query_revision,previous_start:previousStart??null,build_revision:hash,tenant_id:scopedTenant,organization_id:scopedOrganization};
            if(nativeManualInspection)return {status:"NATIVE_PLAN",data:{body:runBody,...scope}};
            if(Object.keys(scope).some(k=>scope[k]!==nativeManualEffect[k]))return {status:"REVISION_CHANGED"};
            const final=await boundAthWatcher(id);
            if(final.status!=="OK"||await digest(final.watcher)!==definition_revision)return {status:"REVISION_CHANGED"};
          }
          try{
            const response=await read(path+"/"+encodeURIComponent(id),262144,runBody);
            if(!await sameIdentity())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status===422)return {status:"INVALID_INPUT"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const code=response.body?.data?.status;
            if(Number.isInteger(code)&&code>=400&&code<=599)return {status:"EXECUTION_FAILED"};
            if(!Number.isInteger(code)||code<200||code>299)return {status:"OUTCOME_UNKNOWN"};
            if(nativeManualEffect)return {status:"NATIVE_MANUAL_ACK",data:{response_code:code}};
            const after=await readAthHistory(id,"manual",name);
            if(after.status==="NOT_OBSERVED"||(after.status==="OK"&&previousStart===after.data.start_ts))
              return {status:"PENDING_READBACK",data:{id}};
            if(after.status!=="OK"||(previousStart!==undefined&&after.data.start_ts<previousStart))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{...after.data,history:"ADVANCED"}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(savedQueryTest){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const {id,start,end}=savedQueryTest;
          const preview=op.id==="ath.query.preview";
          // An object that is there and has another form is not one that is not there. Only the second is NOT_OBSERVED.
          let queryId=id,minimum_hits=null,observedDefinition=null;
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          if(preview){
            const result=await boundAthWatcher(id);
            if(result.status!=="OK")return {status:result.status};
            observedDefinition=result.watcher.conf;
            let definition;
            try{definition=JSON.parse(observedDefinition);}catch{return {status:"DEFINITION_UNSUPPORTED"};}
            const search=definition?.input?.search,condition=definition?.condition?.compare?.["ctx.payload.hits.total.value"];
            const only=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
              Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
            if(!only(definition?.input,["search"])||!only(search,["indices","reference","aggs","time_range"])||
               !Array.isArray(search.indices)||search.indices.length!==1||search.indices[0]!=="aella-ser-*"||
               !only(search.aggs,[])||typeof search.reference!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(search.reference)||
               !only(definition.condition,["compare"])||!only(definition.condition.compare,["ctx.payload.hits.total.value"])||
               !only(condition,["gte"])||!Number.isSafeInteger(condition.gte)||condition.gte<1)
              return {status:"DEFINITION_UNSUPPORTED"};
            queryId=search.reference;
            minimum_hits=condition.gte;
            if(nativePinnedPreview){
              const w=result.watcher,minutes=definition?.metadata?.interval?.value;
              if(await digest(w)!==savedQueryTest.definition_revision)return {status:"REVISION_CHANGED"};
              if(w.per_tenant!==false||w.default===true||["recipients","custom_sec_events"].some(k=>w[k]!==undefined&&(!Array.isArray(w[k])||w[k].length))||
                 !Number.isSafeInteger(minutes)||minutes<1||(w.query_ids!==undefined&&(!Array.isArray(w.query_ids)||w.query_ids.length!==1||w.query_ids[0]!==queryId))||
                 JSON.stringify(canonical(definition))!==JSON.stringify(canonical(athDefinition(w.name,queryId,minutes,minimum_hits))))return {status:"DEFINITION_UNSUPPORTED"};
            }
          }
          const queryPath="/api/queries/"+encodeURIComponent(queryId);
          const saved=await read(queryPath,262144);
          if(!await sameIdentity()||saved.status===401)return {status:"AUTH_REQUIRED"};
          if(saved.status===403)return {status:"FORBIDDEN"};
          if(saved.status===404)return {status:"NOT_OBSERVED"};
          const query=saved.body?.data;
          if(saved.status!==200||query?.id!==queryId||query.type!=="query")return {status:"UPSTREAM_ERROR"};
          if(query.cust_id!==tenant||(query.org_id!==undefined&&query.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
          if(nativePinnedPreview&&await digest(query)!==savedQueryTest.query_revision)return {status:"REVISION_CHANGED"};
          if(query.metadata?.legacy===true||query.metadata?.expressions!=null||query.expressions!=null||
             (nativePinnedPreview&&(["aggregations","data"].some(k=>query[k]!=null&&(Object.getPrototypeOf(query[k])!==Object.prototype||Object.keys(query[k]).length!==0))||
               (query.data_source!==undefined&&(!Array.isArray(query.data_source)||query.data_source.length!==1||query.data_source[0]!=="aella-ser-*")))))
            return {status:"DEFINITION_UNSUPPORTED"};
          const group=query.conditions,branch=group?.conditions?.[0],leaf=branch?.conditions?.[0];
          const eventType=leaf?.value?.[0];
          // Only compile the EXACT saved condition form supported by query.saved.create.
          // Unknown properties may change the predicate; never silently drop them.
          const only=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
            Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
          let conditions;
          if(nativeHistoricalQuery!==null){
            if(JSON.stringify(canonical(group))!==JSON.stringify(canonical(nativeHistoricalQuery.conditions)))return {status:"REVISION_CHANGED"};
            if(!only(group,["modifier","conditions"])||group.modifier!=="or"||!Array.isArray(group.conditions)||group.conditions.length<1||group.conditions.length>128)return {status:"DEFINITION_UNSUPPORTED"};
            let count=0;
            for(const branch of group.conditions){
              if(!only(branch,["modifier","conditions"])||branch.modifier!=="and"||!Array.isArray(branch.conditions)||!branch.conditions.length||(count+=branch.conditions.length)>1024)return {status:"DEFINITION_UNSUPPORTED"};
              if(!branch.conditions.every(l=>only(l,["field","type","op","value"])&&Array.isArray(l.value)&&l.value.length===1&&
                ((l.field==="event_type"&&l.type==="string"&&l.op==="=="&&typeof l.value[0]==="string"&&!!l.value[0].trim()&&new TextEncoder().encode(l.value[0]).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(l.value[0]))||
                 (l.field==="score"&&l.type==="number"&&l.op===">="&&Number.isFinite(l.value[0])&&Math.abs(l.value[0])<=Number.MAX_SAFE_INTEGER))))return {status:"DEFINITION_UNSUPPORTED"};
            }
            conditions=group;
          }else{
          if(!only(group,["modifier","conditions"])||group.modifier!=="or"||!Array.isArray(group.conditions)||group.conditions.length!==1||
             !only(branch,["modifier","conditions"])||branch.modifier!=="and"||!Array.isArray(branch.conditions)||branch.conditions.length!==1||
             !only(leaf,["field","type","op","value"])||leaf.field!=="event_type"||leaf.type!=="string"||leaf.op!=="=="||
             !Array.isArray(leaf.value)||leaf.value.length!==1||typeof eventType!=="string"||!eventType.trim()||
             new TextEncoder().encode(eventType).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(eventType))
            return {status:"DEFINITION_UNSUPPORTED"};
          conditions={modifier:"or",conditions:[{modifier:"and",conditions:[
            {field:"event_type",type:"string",op:"==",value:[eventType]}
          ]}]};
          }
          const result=await read(path,262144,{type:"query",cust_id:tenant,data_source:["aella-ser-*"],
            time_range:{type:"absolute",from:start/1000,to:end/1000},conditions,limit:1});
          if(!await sameIdentity()||result.status===401)return {status:"AUTH_REQUIRED"};
          if(result.status===403)return {status:"FORBIDDEN"};
          const data=result.body?.data;
          if(result.status!==200||!Number.isSafeInteger(data?.total)||data.total<0||
             !Array.isArray(data.results)||data.results.length!==Math.min(data.total,1))return {status:"UPSTREAM_ERROR"};
          if(data.results.length){
            const sample=data.results[0]?._source;
            const matches=nativeHistoricalQuery===null?sample?.event_type===eventType:conditions.conditions.some(b=>b.conditions.every(l=>l.field==="event_type"?sample?.event_type===l.value[0]:Number.isFinite(sample?.score)&&sample.score>=l.value[0]));
            if(typeof sample?.tenantid==="string"&&sample.tenantid!==tenant)return {status:"FORBIDDEN"};
            if(sample?.tenantid!==tenant||!matches||!Number.isSafeInteger(sample.timestamp)||
               sample.timestamp<start||sample.timestamp>end)return {status:"UPSTREAM_ERROR"};
          }
          // Re-read the referenced query after execution, not just the watcher.
          // This is a readback witness, not a transactional snapshot: ABA is
          // still possible, so completeness remains "unverified".
          const latestQuery=await read(queryPath,262144),latestSaved=latestQuery.body?.data;
          if(!await sameIdentity()||latestQuery.status===401)return {status:"AUTH_REQUIRED"};
          if(latestQuery.status===403)return {status:"FORBIDDEN"};
          if(latestQuery.status===404)return {status:"NOT_OBSERVED"};
          if(latestQuery.status!==200||latestSaved?.id!==queryId||latestSaved.type!=="query")return {status:"UPSTREAM_ERROR"};
          if(latestSaved.cust_id!==tenant||(latestSaved.org_id!==undefined&&latestSaved.org_id!==scopedOrganization))
            return {status:"FORBIDDEN"};
          // Compare the entire saved query object, conservatively rejecting
          // any changed semantics, metadata, source, tenant or definition.
          if(JSON.stringify(canonical(latestSaved))!==JSON.stringify(canonical(query)))return {status:nativePinnedPreview?"REVISION_CHANGED":"NOT_OBSERVED"};
          if(preview){
            const latest=await boundAthWatcher(id);
            if(latest.status!=="OK")return {status:latest.status};
            if(nativePinnedPreview&&await digest(latest.watcher)!==savedQueryTest.definition_revision)return {status:"REVISION_CHANGED"};
            if(latest.watcher.conf!==observedDefinition)return {status:"NOT_OBSERVED"};
          }
          return {status:"OK",data:{id,window_start:start,window_end:end,reported_total:data.total,
            match_observed:data.results.length===1,completeness:"unverified",...(preview?{minimum_hits,
              threshold_met:data.total>=minimum_hits}:{}),...(nativePinnedPreview?{query_revision:savedQueryTest.query_revision,...(preview?{definition_revision:savedQueryTest.definition_revision,query_id:queryId}:{}),...(nativeHistoricalQuery!==null?{profile_revision:nativeHistoricalQuery.revision}:{})}:{})}};
        }
        if(queryCreate){
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const sameSession=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const conditions=queryCreate.conditions??{modifier:"or",conditions:[{modifier:"and",conditions:[
            {field:"event_type",type:"string",op:"==",value:[queryCreate.eventType]}
          ]}]};
          if(nativeCreation?.mode==="reconcile"){
            const id=nativeCreation.assigned_id;
            const after=await read(path+"/"+encodeURIComponent(id),262144),saved=after.body?.data;
            const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
              Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
            if(!await sameSession()||after.status!==200||saved?.id!==id||saved.type!=="query"||
               saved.cust_id!==tenant||saved.name!==queryCreate.name||
               (saved.org_id!==undefined&&saved.org_id!==scopedOrganization)||
               (nativeCompiledQuery===null&&JSON.stringify(canonical(saved.conditions))!==JSON.stringify(canonical(conditions))))
              return {status:"NOT_OBSERVED"};
            // Compound semantic comparison belongs to the version-bound Worker
            // compiler, not the page. Only the bounded private projection returns.
            if(nativeCompiledQuery!==null&&(!saved.conditions||JSON.stringify(saved.conditions).length>16384))
              return {status:"NOT_OBSERVED"};
            return {status:"OK",data:{id,build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization,
              ...(nativeCompiledQuery!==null?{conditions:saved.conditions}:{})}};
          }
          const existing=await read(path+"?cust_id="+encodeURIComponent(tenant),262144);
          if(!await sameSession())return {status:"AUTH_REQUIRED"};
          if(existing.status===403)return {status:"FORBIDDEN"};
          const rows=existing.body?.data;
          if(existing.status!==200||!Array.isArray(rows)||rows.some(row=>row?.cust_id!==tenant||row.type!=="query"||
             typeof row.name!=="string"))return {status:"UPSTREAM_ERROR"};
          if((nativeCreationInspection||nativeCreation?.mode==="effect")&&(rows.length>1000||rows.some(row=>row.org_id!==undefined&&row.org_id!==scopedOrganization)))
            return {status:"NOT_OBSERVED"};
          if(rows.some(row=>row.name===queryCreate.name))return {status:"CONFLICT"};
          try{
            const createBody={name:queryCreate.name,cust_id:tenant,conditions};
            if(nativePlan)return {status:"NATIVE_PLAN",data:{body:createBody,
              ...(nativeCreationInspection?{build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization}:{})}};
            const created=await read(path,262144,createBody);
            if(!await sameSession())return {status:"OUTCOME_UNKNOWN"};
            if(created.status===403)return {status:"FORBIDDEN"};
            const id=created.body?.data?.id;
            if(![200,201].includes(created.status)||typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))return {status:"OUTCOME_UNKNOWN"};
            if(nativeCreation?.mode==="effect")return {status:"NATIVE_CREATION_RECEIPT",data:{id}};
            const after=await read(path+"/"+encodeURIComponent(id),262144),saved=after.body?.data;
            const group=saved?.conditions,branch=group?.conditions?.[0],condition=branch?.conditions?.[0];
            if(!await sameSession()||after.status!==200||saved?.id!==id||saved.type!=="query"||
               saved.cust_id!==tenant||saved.name!==queryCreate.name||group?.modifier!=="or"||group.conditions?.length!==1||
               branch?.modifier!=="and"||branch.conditions?.length!==1||condition?.field!=="event_type"||
               condition.type!=="string"||condition.op!=="=="||!Array.isArray(condition.value)||
               condition.value.length!==1||condition.value[0]!==queryCreate.eventType)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{id,name:saved.name}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
        }
        if(queryRename){
          const tenant=scopedTenant;
          if((nativeRole==="tenant"||nativeQueryRename)&&!tenant)return {status:"FORBIDDEN"};
          const queryPath=path+"/"+encodeURIComponent(queryRename.id);
          const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
            Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
          const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
          const authenticatedBinding=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const load=async()=>{
            const r=await read(queryPath,262144),d=r.body?.data;
            if(r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            if(r.status!==200||d?.id!==queryRename.id||d.type!=="query"||typeof d.name!=="string"||
               (tenant&&d.cust_id!==tenant)||!d.conditions||typeof d.conditions!=="object")return {status:"UPSTREAM_ERROR"};
            if(nativeQueryRename&&(d.cust_id!==tenant||d.org_id!==scopedOrganization))return {status:"FORBIDDEN"};
            return {status:"OK",data:d};
          };
          const before=await load();
          if(!await authenticatedBinding())return {status:"AUTH_REQUIRED"};
          if(before.status!=="OK")return {status:before.status};
          const scope={build_revision:hash,tenant_id:tenant,organization_id:scopedOrganization};
          if(nativeQueryRename){
            const m=nativeQueryRename;
            if(m.mode!=="plan"&&Object.keys(scope).some(k=>scope[k]!==m[k]))return {status:"REVISION_CHANGED"};
            if(m.mode==="reconcile"){
              if(before.data.name!==queryRename.name||await digest(before.data)!==m.desired_revision)return {status:"NOT_OBSERVED"};
              return {status:"OK",data:{id:queryRename.id,name:queryRename.name,desired_revision:m.desired_revision,...scope}};
            }
            if(await digest(before.data)!==queryRename.definition_revision)return {status:"REVISION_CHANGED"};
            if(before.data.name!==queryRename.expected)return {status:"CONFLICT"};
            const desired_revision=await digest({...before.data,name:queryRename.name});
            if(m.mode==="plan")return {status:"NATIVE_PLAN",data:{body:{name:queryRename.name},definition_revision:queryRename.definition_revision,desired_revision,...scope}};
            if(m.desired_revision!==desired_revision)return {status:"REVISION_CHANGED"};
          }
          if(before.data.name!==queryRename.expected)return {status:"CONFLICT"};
          const result={id:queryRename.id,name:queryRename.name};
          if(before.data.name===queryRename.name)return {status:"UNCHANGED",data:result};
          const sameValue=(a,b)=>{
            if(a===b)return true;
            if(!a||!b||typeof a!=="object"||typeof b!=="object"||Array.isArray(a)!==Array.isArray(b))return false;
            const keys=Object.keys(a);
            return keys.length===Object.keys(b).length&&keys.every(key=>Object.hasOwn(b,key)&&sameValue(a[key],b[key]));
          };
          const sameDefinition=(a,b)=>a.cust_id===b.cust_id&&a.org_id===b.org_id&&
            ["conditions","aggregations","data","metadata","tenants","tenant_grps"].every(key=>sameValue(a[key],b[key]));
          const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
          try{
            const response=await fetch(queryPath,{method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              signal:controller.signal,body:JSON.stringify({name:queryRename.name})});
            await response.body?.cancel();
            if(!await authenticatedBinding())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await load();
            if(!await authenticatedBinding()||after.status!=="OK"||after.data.name!==queryRename.name||
               !sameDefinition(before.data,after.data))return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:result};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
          finally{clearTimeout(timer);}
        }
        if(leaseUpdate){
          // This update requires an existing setting in the bound user's tenant.
          if(!scopedTenant)return {status:"FORBIDDEN"};
          const tenant=scopedTenant,org=scopedOrganization;
          const scopedPath=path+"?cust_id="+encodeURIComponent(tenant);
          const readLease=async()=>{
            const r=await read(scopedPath,65536),d=r.body?.data;
            if(r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            if(r.status===404)return {status:"NOT_OBSERVED"};
            if(r.status!==200||d?.key!=="dhcp_lease_period"||d.cust_id!==tenant||
               (d.org_id!==undefined&&d.org_id!==org)||!Number.isFinite(d.val_num))return {status:"UPSTREAM_ERROR"};
            return {status:"OK",value:d.val_num};
          };
          const authenticatedBinding=async()=>{
            const r=await read("/auth/is_authenticated",65536);
            return r.status===200&&r.body?.isAuthenticated===true&&await sameIdentity();
          };
          const before=await readLease();
          if(!await authenticatedBinding())return {status:"AUTH_REQUIRED"};
          if(before.status!=="OK")return {status:before.status};
          if(before.value!==leaseUpdate.expected)return {status:"CONFLICT"};
          if(before.value===leaseUpdate.value)return {status:"UNCHANGED",data:{val_num:before.value}};
          const body={key:"dhcp_lease_period",cust_id:tenant,val_num:leaseUpdate.value};
          if(nativePlan)return {status:"NATIVE_PLAN",data:{body}};
          const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
          try{
            const response=await fetch(path,{
              method:"PUT",credentials:"same-origin",redirect:"error",cache:"no-store",
              headers:{"Content-Type":"application/json",...(nativeEffect?{"X-ISOC-Native-Effect":nativeEffect}:{})},
              signal:controller.signal,body:JSON.stringify(body)
            });
            await response.body?.cancel();
            if(!await authenticatedBinding())return {status:"OUTCOME_UNKNOWN"};
            if(response.status===403)return {status:"FORBIDDEN"};
            if(response.status!==200)return {status:"OUTCOME_UNKNOWN"};
            const after=await readLease();
            if(!await authenticatedBinding()||after.status!=="OK"||after.value!==leaseUpdate.value)return {status:"OUTCOME_UNKNOWN"};
            return {status:"OK",data:{val_num:after.value}};
          }catch{return {status:"OUTCOME_UNKNOWN"};}
          finally{clearTimeout(timer);}
        }
        if(op.id==="data.enrichment"){
          // Own-tenant only. No model-selected tenant, tenant group, wildcard,
          // root scope or user-supplied path. Reject any mixed-scope response.
          const types=["dns_tracking","private_ip_ranges","custom_geo"];
          const hasCidr=Object.hasOwn(parameters??{},"cidr"),hasIp=Object.hasOwn(parameters??{},"ip");
          if(parameters!==null&&(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
             hasCidr&&hasIp||Reflect.ownKeys(parameters).length!==1+Number(hasCidr)+Number(hasIp)||
             !Object.hasOwn(parameters,"type")||!types.includes(parameters.type)||
             (hasCidr&&(parameters.type!=="private_ip_ranges"||!validPrivateIpCidr(parameters.cidr)))||
             (hasIp&&(parameters.type!=="custom_geo"||!normalizeSourceIp(parameters.ip)))))return {status:"INVALID_INPUT"};
          const tenant=scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          const items=[];
          for(const type of parameters?[parameters.type]:types){
            const r=await read("/api/enrich/"+type+"?cust_id="+encodeURIComponent(tenant),262144);
            const after=await read("/auth/is_authenticated",65536);
            if(after.status!==200||after.body?.isAuthenticated!==true||!await sameIdentity()||scopedTenant!==tenant)return {status:"AUTH_REQUIRED"};
            if(r.status===401)return {status:"AUTH_REQUIRED"};
            if(r.status===403)return {status:"FORBIDDEN"};
            const rows=r.body?.data;
            if(r.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
            if(rows.length>100)return {status:"LIMIT_EXCEEDED"};
            if((hasCidr||hasIp)&&rows.some(row=>row?.cust_id!==tenant||(row.org_id!==undefined&&row.org_id!==scopedOrganization)))
              return {status:"FORBIDDEN"};
            if(hasCidr){
              const ranges=rows.length?rows[0].cidr:[];
              if(rows.length>1||!Array.isArray(ranges)||new Set(ranges).size!==ranges.length||
                 ranges.some(value=>typeof value!=="string"))return {status:"UPSTREAM_ERROR"};
              return {status:"OK",data:{cidr:parameters.cidr,range_saved:ranges.includes(parameters.cidr)}};
            }
            if(hasIp){
              const ip=parameters.ip,address=normalizeSourceIp(ip);
              const matches=rows.filter(row=>normalizeSourceIp(row.ip)===address);
              if(matches.length===0)return {status:"OK",data:{ip,override:null}};
              if(matches.length!==1)return {status:"UPSTREAM_ERROR"};
              const [point]=matches;
              const coordinate=value=>typeof value==="number"||typeof value==="string"&&value.trim()?Number(value):NaN;
              const latitude=coordinate(point.latitude),longitude=coordinate(point.longitude);
              if(!Number.isFinite(latitude)||Math.abs(latitude)>90||!Number.isFinite(longitude)||Math.abs(longitude)>180)
                return {status:"UPSTREAM_ERROR"};
              const labels={};
              for(const field of ["countryName","countryCode","city","region"]){
                const value=point[field]??"";
                if(typeof value!=="string"||new TextEncoder().encode(value).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(value))
                  return {status:"UPSTREAM_ERROR"};
                labels[field]=value;
              }
              return {status:"OK",data:{ip,override:{latitude,longitude,...labels}}};
            }
            if(rows.some(row=>!row||typeof row!=="object"||Array.isArray(row)||row.cust_id!==tenant))return {status:"UPSTREAM_ERROR"};
            items.push({type,configuration_rows:rows.length});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }

        if(alertList){
          const {start,end,limit,offset}=alertList.parameters;
          const before=await selectedRoster();
          if(before.status!=="OK")return before;
          let r=await read(op.path,4194304,alertList.bodies[0]);
          const filtered=![400,422,500].includes(r.status);
          if(!filtered)r=await read(op.path,4194304,alertList.bodies[1]);
          const d=r.body?.data;
          const after=await read("/auth/is_authenticated",65536);
          if(after.status!==200||after.body?.isAuthenticated!==true||!await sameIdentity()||r.status===401)return {status:"AUTH_REQUIRED"};
          if(r.status===403)return {status:"FORBIDDEN"};
          const membership=await selectedRoster();
          if(membership.status!=="OK")return membership;
          if([408,502,503,504].includes(r.status))return {status:"DEADLINE_REACHED"};
          const told=d?.total,hits=d?.results,value=typeof told==="object"&&told!==null?told.value:told;
          if(![200,201].includes(r.status)||!Array.isArray(hits)||!Number.isSafeInteger(value)||value<0)return {status:"UPSTREAM_ERROR"};
          // The product stops counting at ten thousand, and says that number then.
          const found={value,relation:value===10000||told?.relation==="gte"?"gte":"eq"};
          if(hits.length>limit)return {status:"LIMIT_EXCEEDED"};
          const text=v=>typeof v==="string"&&v.trim()&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          const items=[];
          let previous=end;
          for(const hit of hits){
            const row=hit?._source;
            if(!row||!Number.isSafeInteger(row.timestamp)||row.timestamp<start||row.timestamp>previous)return {status:"UPSTREAM_ERROR"};
            if(row.tenantid!==selected)return {status:"FORBIDDEN"};
            const minimum=alertList.parameters.min_score;
            if(minimum!==undefined&&(!Number.isFinite(row.event_score)||row.event_score<minimum))return {status:"UPSTREAM_ERROR"};
            previous=row.timestamp;
            const out={timestamp:row.timestamp,tenantid:row.tenantid};
            // A search answers with the name of the index behind; the Alert itself is addressed by the dated one it carries, if that
            // is one of this tenant. Otherwise the place it lies in is the one that opens it.
            const places=[row.stellar_index_id,hit._index].filter(name=>validSerReference(hit._id,name));
            const index=places.find(name=>!backingSer(name)&&recordRef("a",name,"ser"))??(places.includes(hit._index)?hit._index:places[0]);
            if(index)out.alert={id:hit._id,index};
            const name=row.xdr_event?.display_name;
            if(text(name))out.name=name;
            if(text(row.event_name))out.event_name=row.event_name;
            if(text(row.event_status))out.status=row.event_status;
            for(const [key,value] of [["event_score",row.event_score],["score",row.score],["severity",row.severity],["fidelity",row.fidelity]])
              if(Number.isFinite(value)&&Math.abs(value)<=Number.MAX_SAFE_INTEGER)out[key]=value;
            if(row.verdict_hide===true){
              if(filtered)return {status:"UPSTREAM_ERROR"};
              out.hidden_by_verdict=true;
            }
            items.push(out);
          }
          const next=offset+items.length;
          if(!items.length&&found.value>offset||next>found.value)return {status:"UPSTREAM_ERROR"};
          const more=next<found.value;
          return {status:"OK",data:{selected_tenant_id:selected,items,window:{start,end},offset,limit,total:found.value,
            total_is_exact:found.relation==="eq",has_more:more,...(more?{next_offset:next}:{}),order:"timestamp_desc",
            pagination:"unstable_snapshot",completeness:"unverified",execution_authority:"unverified"}};
        }
        // One fixed query template with bounded time, offset and optional score.
        // No caller-supplied DSL, arbitrary index, sort, script or aggregation.
        // A private root-selected ID has passed the same authenticated roster fence.
        const end=search?.end??Date.now(),start=search?.start??end-15*60*1000;
        const must=[{range:{timestamp:{gte:start,lte:end}}}];
        if(search&&Object.hasOwn(search,"min_score"))must.push({range:{score:{gte:search.min_score}}});
        const countByMinute=op.id==="event.count_by_minute";
        const eventSearch=op.id==="event.search";
        if(countByMinute||eventSearch){
          const tenant=selectedEvent?selected:scopedTenant;
          if(!tenant)return {status:"FORBIDDEN"};
          must.push({term:{"tenantid.keyword":tenant}});
        }
        const eventBody=countByMinute?{query:{size:0,timeout:"2s",track_total_hits:false,
          query:{constant_score:{filter:{bool:{must}}}},
          aggs:{events_by_minute:{date_histogram:{field:"timestamp",fixed_interval:"1m",min_doc_count:1}}}}}:
          ["event.recent","event.search"].includes(op.id)?{query:{size:search?.limit??50,
          ...(search?{from:search.offset}:{}),timeout:"2s",track_total_hits:false,
          _source:["timestamp","event_name","event_type","score","severity",...(eventSearch?["tenantid"]:[])],
          sort:[{timestamp:{order:"desc"}}],
          query:{constant_score:{filter:{bool:{must}}}}}}:null;
        const receiverRead=["receiver.list","receiver.detail"].includes(op.id);
        const tenantScopedRead=receiverRead||["query.saved.list","ingestion.port.list","system.dhcp_lease_period","system.notification.settings","dashboard.custom.detail","dashboard.custom.list","sensor.profile.list","watchlist.list"].includes(op.id);
        const strictInventory=strictAthInventory&&["query.saved.list","query.saved.detail","alert.watcher.list","alert.watcher.detail"].includes(op.id);
        if(nativeDefinitionRead&&(!strictInventory||!["query.saved.detail","alert.watcher.detail"].includes(op.id)||!detailId))
          return {status:"INVALID_INPUT"};
        if(strictInventory&&!scopedTenant&&!selectedQuery)return {status:"FORBIDDEN"};
        // Use the already reviewed list scoping and detail routes. Watcher
        // list may contain other scopes; verify every returned row rather
        // than assume a new query parameter is supported.
        const requestTenant=selectedQuery&&op.id==="query.saved.list"?selected:tenantScopedRead?scopedTenant:null;
        if(["system.dhcp_lease_period","ingestion.port.list"].includes(op.id)&&!requestTenant)return {status:"FORBIDDEN"};
        if(op.id==="watchlist.detail"&&nativeRole==="tenant"&&!scopedTenant)return {status:"FORBIDDEN"};
        if(tenantScopedRead&&nativeRole==="tenant"&&!requestTenant)return {status:"FORBIDDEN"};
        if(["query.saved.detail","storage.external.list","sensor.profile.assigned"].includes(op.id)&&nativeRole==="tenant"&&!scopedTenant)return {status:"FORBIDDEN"};
        const requestPath=detailId?path+"/"+encodeURIComponent(detailId):path;
        const scopedPath=caseWindow?requestPath+"&cust_id="+encodeURIComponent(selected)+
          "&FROM~created_at="+caseWindow.from_created_at+"&TO~created_at="+caseWindow.to_created_at+
          "&skip="+caseOffset+"&sort=created_at&order=desc":requestTenant?requestPath+"?cust_id="+encodeURIComponent(requestTenant):requestPath;
        // A selected detail must have been observed in the same scoped list;
        // never treat an arbitrary shared object ID as a selected resource.
        let selectedListing=null;
        if(selectedQuery&&detailId){
          const list=await read("/api/queries?cust_id="+encodeURIComponent(selected),262144);
          if(!await sameIdentity()||list.status===401)return {status:"AUTH_REQUIRED"};
          if(list.status===403)return {status:"FORBIDDEN"};
          if(list.status!==200||!Array.isArray(list.body?.data))return {status:"UPSTREAM_ERROR"};
          const projected=await projectSelectedQueries(list.body.data);
          if(projected.status!=="OK")return {status:projected.status};
          selectedListing=list.body.data.find(row=>row.id===detailId);
          if(!selectedListing)return {status:"NOT_OBSERVED"};
        }
        const r=await read(scopedPath,op.id==="tenant.list"?rosterBytes:262144,eventBody);
        // Recheck final auth and the same account after the candidate read.
        const after=await read("/auth/is_authenticated",65536);
        if(after.status!==200||after.body?.isAuthenticated!==true||!await sameIdentity())return {status:"AUTH_REQUIRED"};
        if(r.status===401)return {status:"AUTH_REQUIRED"};
        if(r.status===403)return {status:"FORBIDDEN"};
        const d=r.body?.data;
        if(selectedQuery){
          const membership=await selectedRoster();
          if(membership.status!=="OK")return membership;
          if(detailId&&r.status===404)return {status:"NOT_OBSERVED"};
          if(r.status!==200||(detailId?d?.id!==detailId:!Array.isArray(d)))return {status:"UPSTREAM_ERROR"};
          const projected=await projectSelectedQueries(detailId?[d]:d);
          if(projected.status!=="OK")return {status:projected.status};
          if(detailId&&(d.cust_id!==selectedListing.cust_id||d.org_id!==selectedListing.org_id||
             d.name!==selectedListing.name||d.type!==selectedListing.type))return {status:"REVISION_CHANGED"};
          if(nativeDefinitionRead){
            const conditions=nativeConditions(d,true);
            if(!detailId||!conditions)return {status:"NOT_OBSERVED"};
            for(const key of ["conditions","metadata","aggregations","data","data_source","expressions"])
              if(Object.hasOwn(selectedListing,key)&&JSON.stringify(definitionCanonical(selectedListing[key]))!==JSON.stringify(definitionCanonical(d[key])))
                return {status:"REVISION_CHANGED"};
            const definition_revision=await definitionDigest(d);
            // A condition projection is not a complete executable query.
            // Do not strip case sensitivity, cached DSL, lookup/time metadata
            // or otherwise turn a recognized structure into authority.
            const execution_shape=d.metadata==null&&conditions.modifier==="or"&&
              conditions.conditions.every(b=>b.conditions.every(l=>!Object.hasOwn(l,"caseSensitive")))?
              "bare_conditions":"extended_definition";
            // Pin the exact full detail and the selected listing on both sides.
            const last=await read(scopedPath,262144);
            if(last.status===401||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(last.status===403)return {status:"FORBIDDEN"};
            if(last.status===404)return {status:"REVISION_CHANGED"};
            if(last.status!==200)return {status:"UPSTREAM_ERROR"};
            const lastProjection=await projectSelectedQueries([last.body?.data]);
            if(lastProjection.status!=="OK")return {status:lastProjection.status};
            if(await definitionDigest(last.body.data)!==definition_revision)return {status:"REVISION_CHANGED"};
            const listedAgain=await read("/api/queries?cust_id="+encodeURIComponent(selected),262144);
            if(listedAgain.status===401||!await sameIdentity())return {status:"AUTH_REQUIRED"};
            if(listedAgain.status===403)return {status:"FORBIDDEN"};
            if(listedAgain.status!==200)return {status:"UPSTREAM_ERROR"};
            const listing=await projectSelectedQueries(listedAgain.body?.data);
            if(listing.status!=="OK")return {status:listing.status};
            if(JSON.stringify(listing.items.find(q=>q.id===detailId))!==JSON.stringify(projected.items[0]))return {status:"REVISION_CHANGED"};
            const lastListed=listedAgain.body.data.find(q=>q.id===detailId);
            for(const key of ["conditions","metadata","aggregations","data","data_source","expressions"])
              if(Object.hasOwn(lastListed,key)&&JSON.stringify(definitionCanonical(lastListed[key]))!==JSON.stringify(definitionCanonical(d[key])))
                return {status:"REVISION_CHANGED"};
            const finalMembership=await selectedRoster();
            if(finalMembership.status!=="OK")return finalMembership;
            return {status:"OK",data:{selected_tenant_id:selected,...projected.items[0],conditions,definition_revision,
              build_revision:hash,execution_shape,semantics:"unverified",execution_authority:"unverified"}};
          }
          return {status:"OK",data:{selected_tenant_id:selected,items:projected.items,completeness:"unverified",
            execution_authority:"unverified"}};
        }
        if(["watchlist.list","watchlist.detail"].includes(op.id)){
          if(detailId&&r.status===404)return {status:"NOT_OBSERVED"};
          if(r.status!==200||(detailId?d?._id!==detailId:!Array.isArray(d)))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set();
          for(const row of detailId?[d]:d){
            if(!row||typeof row.cust_id!=="string")return {status:"UPSTREAM_ERROR"};
            if(scopedTenant&&row.cust_id!==scopedTenant){
              if(!detailId&&(row.cust_id==="all-tenants"||row.cust_id===""))continue;
              return {status:"FORBIDDEN"};
            }
            if(row.org_id!==undefined&&row.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            if(typeof row._id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row._id)||seen.has(row._id)||
               typeof row.name!=="string"||!row.name.trim()||new TextEncoder().encode(row.name).length>256||
               /[\x00-\x1f\x7f-\x9f]/u.test(row.name)||!["number","string","ip","date"].includes(row.type)||
               !Array.isArray(row.values)||row.values.length>2000||
               !row.values.every(value=>row.type==="number"?Number.isFinite(value):typeof value==="string"))
              return {status:"UPSTREAM_ERROR"};
            seen.add(row._id);
            items.push({id:row._id,name:row.name,type:row.type,value_count:row.values.length});
          }
          return {status:"OK",data:detailId?items[0]:{items,completeness:"unverified"}};
        }
        if(op.id==="dashboard.custom.list"){
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set();
          for(const row of d){
            if(!row||row.object_type!=="dashboard"||typeof row.cust_id!=="string")return {status:"UPSTREAM_ERROR"};
            if(requestTenant&&row.cust_id!==requestTenant){
              if(row.cust_id==="all-tenants"||row.cust_id==="")continue;
              return {status:"FORBIDDEN"};
            }
            if(row.org_id!==undefined&&row.org_id!==scopedOrganization)return {status:"FORBIDDEN"};
            if(typeof row.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.id)||seen.has(row.id)||
               typeof row.name!=="string"||!row.name.trim()||new TextEncoder().encode(row.name).length>256||
               /[\x00-\x1f\x7f-\x9f]/u.test(row.name))return {status:"UPSTREAM_ERROR"};
            seen.add(row.id);
            items.push({id:row.id,name:row.name});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(op.id==="dashboard.custom.detail"){
          if(r.status===404)return {status:"NOT_OBSERVED"};
          const view=d?.data;
          if(r.status!==200||d?.id!==detailId||d.object_type!=="dashboard"||
             (requestTenant&&d.cust_id!==requestTenant)||typeof d.name!=="string"||!d.name.trim()||
             new TextEncoder().encode(d.name).length>256||/[\x00-\x1f\x7f-\x9f]/u.test(d.name)||
             view?.id!==detailId||!Array.isArray(view.charts))return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{id:detailId,name:d.name,chart_count:view.charts.length,layout:view.version==="v2"?"v2":"classic"}};
        }
        if(op.id==="tenant.list"){
          const roster=parseRoster(r);
          if(roster.status!=="OK")return {status:roster.status};
          const {rows,seen}=roster;
          // Every tenant this account sees now, for a name to be looked up in. An account of one tenant is told of its own only.
          if(wholeRoster){
            const items=nativeRole==="tenant"?rows.filter(row=>row.cust_id===scopedTenant):rows;
            return items.length>rosterRows?{status:"LIMIT_EXCEEDED"}:
              {status:"OK",data:{items,role:nativeRole,source:"native_roster",observed_at:Date.now(),completeness:"unverified"}};
          }
          if(parameters===null&&rows.length>100)return {status:"LIMIT_EXCEEDED"};
          // No observed pagination contract: do not assert a complete inventory.
          if(parameters!==null){
            if(!seen.has(parameters.selected_tenant_id))return {status:"NOT_OBSERVED"};
            return {status:"OK",data:{selected_tenant_id:parameters.selected_tenant_id,
              role:nativeRole,source:"native_roster",authorization:"unverified"}};
          }
          return {status:"OK",data:{items:rows,completeness:"unverified"}};
        }
        if(op.id==="ids.custom.exists"){
          if(r.status!==200||!d||typeof d!=="object"||Array.isArray(d)||typeof d.exists!=="boolean")return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{exists:d.exists}};
        }
        if(countByMinute){
          const buckets=d?.aggregations?.events_by_minute?.buckets,step=60000;
          const first=Math.floor(start/step)*step,last=Math.floor(end/step)*step;
          // The search did not finish in the time the product gives it: a shorter window may.
          if(r.status===200&&d?.timed_out===true)return {status:"DEADLINE_REACHED"};
          if(r.status!==200||d?.timed_out!==false||d?._shards?.failed!==0||!Array.isArray(buckets)||
             buckets.length>(last-first)/step+1)return {status:"UPSTREAM_ERROR"};
          const items=[];
          let previous=first-step;
          for(const row of buckets){
            if(!Number.isSafeInteger(row?.key)||row.key<=previous||row.key>last||row.key%step!==0||
               !Number.isSafeInteger(row.doc_count)||row.doc_count<1)return {status:"UPSTREAM_ERROR"};
            previous=row.key;
            items.push({minute_start:row.key,event_count:row.doc_count});
          }
          return {status:"OK",data:{items,window_start:start,window_end:end,completeness:"unverified"}};
        }
        if(["event.recent","event.search"].includes(op.id)){
          if(selectedEvent){
            const membership=await selectedRoster();
            if(membership.status!=="OK")return membership;
          }
          // The search did not finish in the time the product gives it: a shorter window may.
          if(r.status===200&&d?.timed_out===true)return {status:"DEADLINE_REACHED"};
          if(r.status!==200||d?.timed_out!==false||d?._shards?.failed!==0||!Array.isArray(d?.hits?.hits))return {status:"UPSTREAM_ERROR"};
          if(d.hits.hits.length>(search?.limit??50))return {status:"LIMIT_EXCEEDED"};
          const items=[],text=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          for(const hit of d.hits.hits){
            const row=hit?._source;
            if(!row||!Number.isSafeInteger(row.timestamp)||row.timestamp<start||row.timestamp>end)return {status:"UPSTREAM_ERROR"};
            if(eventSearch&&row.tenantid!==(selectedEvent?selected:scopedTenant))return {status:"FORBIDDEN"};
            if(search&&Object.hasOwn(search,"min_score")&&(!Number.isFinite(row.score)||row.score<search.min_score))return {status:"UPSTREAM_ERROR"};
            const out={timestamp:row.timestamp,...(selectedEvent?{tenantid:row.tenantid}:{})};
            if(eventSearch&&validSerReference(hit._id,hit._index))
              out.alert={id:hit._id,index:hit._index};
            for(const key of ["event_name","event_type","score","severity"]){
              if(!Object.hasOwn(row,key))continue;
              if((key==="event_name"||key==="event_type")?!text(row[key]):!Number.isFinite(row[key])||Math.abs(row[key])>Number.MAX_SAFE_INTEGER)return {status:"UPSTREAM_ERROR"};
              out[key]=row[key];
            }
            items.push(out);
          }
          return {status:"OK",data:{items,window_start:start,window_end:end,...(search?{offset:search.offset,limit:search.limit,pagination:"unstable_snapshot"}:{}),completeness:"unverified",
            ...(selectedEvent?{selected_tenant_id:selected,execution_authority:"unverified"}:{})}};
        }
        if(op.id==="user.preferences"){
          // Settings are returned at the root, not in a data envelope.
          const locale=r.body?.locale;
          const text=(v,max)=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=max&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          if(r.status!==200||!locale||!text(locale.timezone,128)||!text(locale.language,32)||
             typeof locale.use24HourTime!=="boolean"||![0,1].includes(locale.startOfWeek))return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{timezone:locale.timezone,language:locale.language,use24HourTime:locale.use24HourTime,startOfWeek:locale.startOfWeek}};
        }
        if(["query.saved.list","query.saved.detail","alert.watcher.list","alert.watcher.detail"].includes(op.id)){
          const watcher=["alert.watcher.list","alert.watcher.detail"].includes(op.id);
          const queryTenant=op.id==="query.saved.detail"?scopedTenant:requestTenant;
          if(detailId&&r.status===404)return {status:"NOT_OBSERVED"};
          if(r.status!==200||(detailId?d?.id!==detailId:!Array.isArray(d)))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set();
          const text=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          for(const row of detailId?[d]:d){
            if(strictInventory&&(row?.cust_id!==scopedTenant||
              (watcher?row?.org_id!==scopedOrganization:row?.org_id!==undefined&&row.org_id!==scopedOrganization)))
              return {status:"FORBIDDEN"};
            if(strictInventory&&watcher&&(!Array.isArray(row.tenants)||row.tenants.length!==1||
              row.tenants[0]!==scopedTenant||!Array.isArray(row.tenant_grps)||row.tenant_grps.length!==0))
              return {status:"FORBIDDEN"};
            if(!row||(watcher?typeof row.active!=="boolean":row.type!=="query")||!text(row.id)||!text(row.name)||seen.has(row.id)||
               (queryTenant&&row.cust_id!==queryTenant))return {status:"UPSTREAM_ERROR"};
            seen.add(row.id);items.push({id:row.id,name:row.name,...(watcher?{active:row.active}:{})});
          }
          if(nativeDefinitionRead){
            const text=(v,max)=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=max&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
            const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
              Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
            const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(canonical(v)))))).map(x=>x.toString(16).padStart(2,"0")).join("");
            if(!text(d.name,256))return {status:"UPSTREAM_ERROR"};
            if(watcher){
              if(d.per_tenant!==false||d.default===true||["recipients","custom_sec_events"].some(key=>d[key]!==undefined&&(!Array.isArray(d[key])||d[key].length))||
                 typeof d.conf!=="string")return {status:"DEFINITION_UNSUPPORTED"};
              let conf;
              try{conf=JSON.parse(d.conf);}catch{return {status:"DEFINITION_UNSUPPORTED"};}
              const query_id=conf?.input?.search?.reference,interval_minutes=conf?.metadata?.interval?.value,
                minimum_hits=conf?.condition?.compare?.["ctx.payload.hits.total.value"]?.gte;
              if(typeof query_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(query_id)||
                 ![interval_minutes,minimum_hits].every(v=>Number.isSafeInteger(v)&&v>0)||
                 (d.query_ids!==undefined&&(!Array.isArray(d.query_ids)||d.query_ids.length!==1||d.query_ids[0]!==query_id))||
                 JSON.stringify(canonical(conf))!==JSON.stringify(canonical(athDefinition(d.name,query_id,interval_minutes,minimum_hits))))
                return {status:"DEFINITION_UNSUPPORTED"};
              return {status:"OK",data:{...items[0],query_id,interval_minutes,minimum_hits,
                definition_revision:await digest(d),definition_kind:"single_query_threshold_actionless"}};
            }
            // Structure is evidence, not authority to execute.
            const group=nativeConditions(d);
            if(!group)return {status:"DEFINITION_UNSUPPORTED"};
            return {status:"OK",data:{...items[0],conditions:group,definition_revision:await digest(d),semantics:"unverified"}};
          }
          return {status:"OK",data:detailId?items[0]:{items,completeness:"unverified"}};
        }
        if(op.id==="alert.view_filter.list"){
          const rows=d;
          if(r.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
          const text=x=>typeof x==="string"&&x.length>0&&new TextEncoder().encode(x).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
          const seen=new Set(),items=[];
          for(const row of rows){
            if(!row||!text(row._id)||!text(row.name)||!text(row.context)||seen.has(row._id)||row.ownerId!==nativeUserId)return {status:"UPSTREAM_ERROR"};
            seen.add(row._id);items.push({_id:row._id,name:row.name,context:row.context});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(op.id==="ingestion.port.list"){
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set();
          for(const row of d){
            if(row?.cust_id!==requestTenant||(row?.org_id!==undefined&&row.org_id!==scopedOrganization))
              return {status:"FORBIDDEN"};
            if(typeof row?._id!=="string"||!row._id||seen.has(row._id)||![514,6514,443].includes(row.ingestion_port)||
               !Number.isSafeInteger(row.parser_port)||typeof row.tls!=="boolean"||typeof row.udp!=="boolean")
              return {status:"UPSTREAM_ERROR"};
            seen.add(row._id);
            items.push({ingestion_port:row.ingestion_port,parser_port:row.parser_port,tls:row.tls,udp:row.udp});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(receiverRead){
          if(r.status===404&&detailId)return {status:"NOT_OBSERVED"};
          if(r.status!==200||(detailId?d?.id!==detailId:!Array.isArray(d)))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set();
          const text=value=>typeof value==="string"&&value.length>0&&new TextEncoder().encode(value).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
          for(const row of detailId?[d]:d){
            if(!row||!text(row.id)||seen.has(row.id)||!text(row.name)||!text(row.type)||
               (requestTenant&&row.cust_id!==requestTenant))return {status:"UPSTREAM_ERROR"};
            seen.add(row.id);
            const item={id:row.id,name:row.name,type:row.type};
            if(Object.hasOwn(row,"connection_status")){
              if(!text(row.connection_status))return {status:"UPSTREAM_ERROR"};
              item.connection_status=row.connection_status;
            }
            items.push(item);
          }
          return {status:"OK",data:detailId?items[0]:{items,completeness:"unverified"}};
        }
        if(["system.dhcp_lease_period","system.notification.settings"].includes(op.id)){
          const notification=op.id==="system.notification.settings";
          const key=notification?"system_notification":"dhcp_lease_period";
          if(r.status===404)return {status:"NOT_OBSERVED"};
          if(r.status!==200||d?.key!==key||d.cust_id!==(requestTenant??"all-tenants")||
             (d.org_id!==undefined&&d.org_id!==scopedOrganization))return {status:"UPSTREAM_ERROR"};
          if(notification){
            let settings;
            try{if(typeof d.val_str==="string")settings=JSON.parse(d.val_str);}catch{return {status:"UPSTREAM_ERROR"};}
            const flags=settings?.configuration,enabled=settings?.recipient?.use_recipient;
            if(typeof enabled!=="boolean")return {status:"UPSTREAM_ERROR"};
            const out={use_recipient:enabled};
            for(const flag of ["license_expired","dp_disk_space_usage","license_expiring","exceeds_license_limit"]){
              if(typeof flags?.[flag]!=="boolean")return {status:"UPSTREAM_ERROR"};
              out[flag]=flags[flag];
            }
            return {status:"OK",data:out};
          }
          if(!Number.isFinite(d.val_num))return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{val_num:d.val_num}};
        }
        if(op.id==="storage.external.list"){
          const rows=d;
          if(r.status!==200||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
          const items=[];
          const text=value=>typeof value==="string"&&value.length>0&&new TextEncoder().encode(value).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
          for(const row of rows){
            if(!row||!text(row.name)||!["br","ie","cs"].includes(row.mode)||
               !["nfs","s3","scp","azure","oci","general_s3"].includes(row.type)||(scopedTenant&&row.cust_id!==scopedTenant))return {status:"UPSTREAM_ERROR"};
            const item={name:row.name,type:row.type,mode:row.mode};
            if(Object.hasOwn(row,"status")){
              if(!text(row.status))return {status:"UPSTREAM_ERROR"};
              item.status=row.status;
            }
            for(const key of ["disk_free_in_bytes","disk_used_in_bytes","disk_used_in_percent"]){
              if(!Object.hasOwn(row,key))continue;
              const value=row[key];
              if(!Number.isFinite(value)||value< -1||(key==="disk_used_in_percent"?value>100:!Number.isSafeInteger(value)))return {status:"UPSTREAM_ERROR"};
              item[key]=value;
            }
            items.push(item);
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(op.id==="system.cluster_health"){
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          const counts={connected:0,disconnected:0};
          const seen=new Set();
          for(const row of d){
            if(typeof row?._id!=="string"||!row._id||seen.has(row._id)||!["connected","disconnected"].includes(row.status))return {status:"UPSTREAM_ERROR"};
            seen.add(row._id);
            counts[row.status]++;
          }
          return {status:"OK",data:{...counts,completeness:"unverified"}};
        }
        if(op.id==="license.phishing_usage"){
          const total=d?.summary?.total_usage,enabled=d?.summary?.enabled_tenant_count;
          if(r.status!==200||d?.org_id!==scopedOrganization||d?.type!=="phishing_email_users"||
             !Number.isSafeInteger(total)||total<0||!Number.isSafeInteger(enabled)||enabled<0)return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{total_usage:total,enabled_tenant_count:enabled}};
        }
        if(op.id==="sensor.profile.template.default"){
          if(r.status===404||(r.status===200&&d===null))return {status:"NOT_OBSERVED"};
          const profile=d?.event_logs?.builtin_profile;
          const text=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          if(r.status!==200||![profile?.version,profile?.release,profile?.volume_level].every(text))return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{version:profile.version,release:profile.release,volume_level:profile.volume_level}};
        }
        if(op.id==="sensor.profile.list"){
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          const items=[],seen=new Set();
          const text=x=>typeof x==="string"&&new TextEncoder().encode(x).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
          for(const row of d){
            if(typeof row?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.id)||seen.has(row.id)||
               !text(row.name)||!row.name.trim()||!text(row.type)||!Array.isArray(row.receiver_ids)||
               (requestTenant&&row.cust_id!==requestTenant))return {status:"UPSTREAM_ERROR"};
            seen.add(row.id);items.push({id:row.id,name:row.name,type:row.type,receiver_count:row.receiver_ids.length});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(op.id==="sensor.profile.assigned"){
          if(r.status===404)return {status:"NOT_OBSERVED"};
          const token=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          if(r.status!==200||d?.engid!==detailId)return {status:"UPSTREAM_ERROR"};
          if((scopedTenant&&d.cust_id!==scopedTenant)||(d.org_id!==undefined&&d.org_id!==scopedOrganization)||
             (nativeIngestionScope&&d.org_id!==scopedOrganization))
            return {status:"FORBIDDEN"};
          if(!token(d.sifter_policy_id)||!token(d.sifter_policy))return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{engid:detailId,profile_id:d.sifter_policy_id,policy_group:d.sifter_policy,
            ...(nativeIngestionScope?{tenant_id:scopedTenant,organization_id:scopedOrganization,build_revision:hash}:{})}};
        }
        if(op.id==="sensor.profile.defaults"){
          const size=d?.mt_max_file_size;
          if(r.status!==200||!Number.isSafeInteger(size)||size<0)return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{mt_max_file_size:size}};
        }
        if(op.id==="sensor.record"){
          // Native service returns terms aggregation buckets, not an inventory
          // of all configured sensors. Do not expose nested top-hit payloads.
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          if(d.length>500)return {status:"LIMIT_EXCEEDED"};
          const items=[],seen=new Set();
          for(const row of d){
            if(!row||typeof row.key!=="string"||! /^[A-Za-z0-9_.:-]{1,128}$/.test(row.key)||seen.has(row.key)||
              !Number.isSafeInteger(row.doc_count)||row.doc_count<0)return {status:"UPSTREAM_ERROR"};
            seen.add(row.key);items.push({engid:row.key,observed_records:row.doc_count});
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(op.id==="detection.list"){
          if(r.status!==200||!Array.isArray(d?.detections)||!Number.isSafeInteger(d.total)||d.total<d.detections.length)return {status:"UPSTREAM_ERROR"};
          if(d.detections.length>50)return {status:"LIMIT_EXCEEDED"};
          const items=[],seen=new Set(),text=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          for(const row of d.detections){
            if(!row||typeof row.detection_id!=="string"||! /^[A-Za-z0-9_.:-]{1,128}$/.test(row.detection_id)||seen.has(row.detection_id)||
              !text(row.name)||!["Ready","Disabled","Error"].includes(row.status)||!["RULE","3rd party"].includes(row.type))return {status:"UPSTREAM_ERROR"};
            seen.add(row.detection_id);items.push({detection_id:row.detection_id,name:row.name,status:row.status,type:row.type});
          }
          return {status:"OK",data:{items,reported_total:d.total,completeness:"unverified"}};
        }
        if(["case.list","report.config.list"].includes(op.id)){
          const isCase=op.id==="case.list",rows=isCase?d?.cases:d,total=isCase?d?.total:r.body?.total;
          if(selectedCase){
            const membership=await selectedRoster();
            if(membership.status!=="OK")return membership;
          }
          if(r.status!==200||!Array.isArray(rows)||!Number.isSafeInteger(total)||total<rows.length)return {status:"UPSTREAM_ERROR"};
          // Nonempty filtered rows, total across pages and past-end behavior are unwitnessed.
          // An empty page cannot prove absence when the reported total is positive.
          if(selectedCase&&(rows.length>50||total<caseOffset+rows.length||(!rows.length&&total!==0)))
            return {status:"UPSTREAM_ERROR"};
          if(rows.length>(isCase?50:100))return {status:"LIMIT_EXCEEDED"};
          const text=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          const ident=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
          const items=[],seen=new Set();
          for(const row of rows){
            if(!row||typeof row!=="object"||Array.isArray(row)||!text(row.name))return {status:"UPSTREAM_ERROR"};
            if(isCase){
              // With cust_id on the request, even the root sentinel violates scope.
              if(selectedCase&&row.cust_id!==selected)return {status:"UPSTREAM_ERROR",reason:"tenant_mismatch"};
              if(strictSocInventory&&(row.cust_id!==(selectedCase?selected:scopedTenant)||(row.org_id!==undefined&&row.org_id!==scopedOrganization)))
                return {status:"FORBIDDEN"};
              if(!ident(row._id)||seen.has(row._id)||!["Escalated","New","In Progress","Resolved","Cancelled"].includes(row.status)||
                !["Low","Medium","High","Critical"].includes(row.severity)||!Number.isFinite(row.score)||
                Math.abs(row.score)>Number.MAX_SAFE_INTEGER||!Number.isSafeInteger(row.created_at)||row.created_at<0)return {status:"UPSTREAM_ERROR"};
              seen.add(row._id);
              if(caseWindow&&(row.created_at<caseWindow.from_created_at||row.created_at>(items.at(-1)?.created_at??caseWindow.to_created_at)))
                return {status:"UPSTREAM_ERROR"};
              // The number the product shows for a Case. One it does not give is said to be missing, never made up.
              const number=Number.isSafeInteger(row.ticket_id)&&row.ticket_id>=0?row.ticket_id:null;
              items.push({_id:row._id,...(selectedCase?{case_number:number}:{}),name:row.name,status:row.status,severity:row.severity,score:row.score,created_at:row.created_at,
                ...(selectedCase?{cust_id:row.cust_id,organization_evidence:row.org_id===undefined?"not_returned":"matched"}:{})});
            }else{
              const out={name:row.name};
              if(Object.hasOwn(row,"_id")){if(!ident(row._id)||seen.has(row._id))return {status:"UPSTREAM_ERROR"};seen.add(row._id);out._id=row._id;}
              for(const key of ["processing_status","version"]){
                if(!Object.hasOwn(row,key))continue;
                if(!text(row[key]))return {status:"UPSTREAM_ERROR"};
                out[key]=row[key];
              }
              items.push(out);
            }
          }
          if(selectedCase){
            const next=caseOffset+items.length,has_more=next<total;
            return {status:"OK",data:{selected_tenant_id:selected,items,observed_count:items.length,total,offset:caseOffset,
              has_more,...(has_more?{next_offset:next}:{}),window:caseWindow,coverage:"tenant_filtered_window",
              completeness:"unverified",pagination:"unstable_snapshot",snapshot:"non_atomic",execution_authority:"unverified"}};
          }
          // Total is the upstream-reported count, not proof of a full inventory.
          return {status:"OK",data:{items,reported_total:total,completeness:"unverified"}};
        }
        if(["connector.list","parser.list"].includes(op.id)){
          if(r.status!==200||!Array.isArray(d))return {status:"UPSTREAM_ERROR"};
          if(d.length>100)return {status:"LIMIT_EXCEEDED"};
          const items=[],seen=new Set(),text=v=>typeof v==="string"&&v.length>0&&new TextEncoder().encode(v).length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
          for(const row of d){
            if(!row||typeof row!=="object"||Array.isArray(row))return {status:"UPSTREAM_ERROR"};
            if(op.id==="parser.list"){
              if(!text(row.parser_name)||!Number.isSafeInteger(row.port)||row.port<1||row.port>65535)return {status:"UPSTREAM_ERROR"};
              items.push({parser_name:row.parser_name,port:row.port});
            }else{
              // The source model makes connector metadata optional. Require
              // a usable id/name in this candidate, reject invalid present fields.
              if(typeof row._id!=="string"||! /^[A-Za-z0-9_-]{1,128}$/.test(row._id)||!text(row.name)||seen.has(row._id))return {status:"UPSTREAM_ERROR"};
              const out={_id:row._id,name:row.name};seen.add(row._id);
              for(const key of ["category","type","is_collect","is_respond"]){
                if(!Object.hasOwn(row,key))continue;
                if((key==="category"||key==="type")?!text(row[key]):typeof row[key]!=="boolean")return {status:"UPSTREAM_ERROR"};
                out[key]=row[key];
              }
              items.push(out);
            }
          }
          return {status:"OK",data:{items,completeness:"unverified"}};
        }
        if(r.status!==200||!d||typeof d!=="object"||Array.isArray(d))return {status:"UPSTREAM_ERROR"};
        if(op.id==="system.version"){
          if(typeof d.software_version!=="string"||! /^[0-9][A-Za-z0-9._-]{0,95}$/.test(d.software_version))return {status:"UPSTREAM_ERROR"};
          return {status:"OK",data:{software_version:d.software_version}};
        }
        if(![0,1].includes(d.is_dark_site))return {status:"UPSTREAM_ERROR"};
        return {status:"OK",data:{is_dark_site:d.is_dark_site===1}};
      }
      if(op.id==="auth.status") return {authenticated};
      if(denial) {
        if(op.id!=="user.current") throw new Error("Unsupported denial proof");
        if(authenticated) throw new Error("Expected unauthenticated session");
        const r=await read(path,262144);
        return {denied:[401,403].includes(r.status)};
      }
      if(op.id==="candidate.user.preferences") {
        if(!authenticated) return {preferences_read:false,timezone_match:false,language_match:false};
        const r=await read(path,262144);
        const locale=r.body?.locale;
        const recognized=r.status===200&&typeof locale?.timezone==="string"&&typeof locale?.language==="string";
        return {preferences_read:recognized,timezone_match:recognized&&locale.timezone===field,
          language_match:recognized&&locale.language===expected};
      }
      if(!authenticated) return {authenticated:false,identity_match:false};
      const r=await read(path,262144,null,true);
      if(r.status>=500) throw new Error("Native upstream unavailable");
      const data=r.body?.data;
      const recognized=!!data&&typeof data==="object"&&["name","email","user_id"].some(k=>typeof data[k]==="string"&&data[k].length>0);
      if(field==="trusted_binding"){
        if(r.status!==200||!recognized)return {authenticated:true,current_user_read:false};
        // Require stable product account identifier and exact operator-selected name.
        if(data.name!==expected||typeof data.user_id!=="string"||!data.user_id||data.user_id.length>256||
           !["root","partner","tenant"].includes(data.user_role))return {authenticated:true,identity_match:false};
        const optionalScope=[data.org_id,data.cust_id];
        if(optionalScope.some(v=>v!==undefined&&v!==null&&(typeof v!=="string"||v.length>256)))
          return {authenticated:true,identity_match:false};
        const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
          new TextEncoder().encode(JSON.stringify([data.user_id,data.name,data.user_role,...optionalScope.map(v=>v??null)])))))
          .map(x=>x.toString(16).padStart(2,"0")).join("");
        // Trusted startup proof only. The browser relay receives no raw tenant value.
        const tenant=binding===null&&data.user_role==="tenant"&&typeof data.cust_id==="string"&&
          /^(?!all-tenants$)[A-Za-z0-9_-]{1,128}$/.test(data.cust_id)?data.cust_id:null;
        const tenantDigest=tenant===null?null:Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",
          new TextEncoder().encode(tenant)))).map(x=>x.toString(16).padStart(2,"0")).join("");
        return {authenticated:true,current_user_read:true,identity_match:binding===null||binding===fingerprint,
          ...(binding===null?{binding:fingerprint,...(tenantDigest?{tenant_digest:tenantDigest}:{})}:{})};
      }
      const identity_match=recognized&&typeof expected==="string"&&expected.length>0&&expected.length<=256&&
        (field==="name_or_email"?(data.name===expected||data.email===expected):
          ["name","email","user_id"].includes(field)&&data[field]===expected);
      return {authenticated:true,current_user_read:r.status===200&&recognized,identity_match};
}
