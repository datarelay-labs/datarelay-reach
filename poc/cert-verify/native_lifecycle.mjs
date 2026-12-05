// Trusted lifecycle wrapper. The native adapter owns the actual browser;
// this gate only suppresses proofs once cleanup starts and never stores data.
export function createNativeLifecycle({cleanup,onClosed=()=>{}}){
 if(typeof cleanup!=="function"||typeof onClosed!=="function")throw Error("Trusted native cleanup required");
 let closing=false,notified=false,disposal;
 function dispose(){
  if(!disposal){closing=true;disposal=Promise.resolve().then(cleanup);}
  return disposal;
 }
 function nativeClosed(reason){
  const result=dispose();
  if(!notified){notified=true;try{onClosed(reason);}catch{}}
  return result;
 }
 const denied=()=>({authenticated:false,binding_invalid:true});
 function wrapProof(proof){
  if(typeof proof?.status!=="function"||typeof proof?.compareVisibleIdentifier!=="function")throw Error("Trusted native proof required");
  const guard=(fn,deny=denied)=>async(...args)=>{
   if(closing)return deny();
   try{const result=await fn(...args);return closing?deny():result;}catch(e){if(closing)return deny();throw e;}
  };
  const writeGuard=fn=>async(...args)=>{
   if(closing)return {status:"AUTH_REQUIRED"};
   return guard(fn,()=>({status:"OUTCOME_UNKNOWN"}))(...args);
  };
  return Object.freeze({status:guard(proof.status),compareVisibleIdentifier:guard(proof.compareVisibleIdentifier),
    ...(typeof proof.inspectSystemCandidate==="function"?{inspectSystemCandidate:guard(proof.inspectSystemCandidate,()=>({status:"AUTH_REQUIRED"}))}:{}),
    ...(typeof proof.inspectTenantCandidate==="function"?{inspectTenantCandidate:guard(proof.inspectTenantCandidate,()=>({status:"AUTH_REQUIRED"}))}:{}),
    ...(typeof proof.inspectInventoryCandidate==="function"?{inspectInventoryCandidate:guard(proof.inspectInventoryCandidate,()=>({status:"AUTH_REQUIRED"}))}:{}),
    ...(typeof proof.updateDhcpLeaseCandidate==="function"?{updateDhcpLeaseCandidate:writeGuard(proof.updateDhcpLeaseCandidate)}:{}),
    ...(typeof proof.renameSavedQueryCandidate==="function"?{renameSavedQueryCandidate:writeGuard(proof.renameSavedQueryCandidate)}:{}),
    ...(typeof proof.createSavedQueryCandidate==="function"?{createSavedQueryCandidate:writeGuard(proof.createSavedQueryCandidate)}:{}),
    ...(typeof proof.renameDashboardCandidate==="function"?{renameDashboardCandidate:writeGuard(proof.renameDashboardCandidate)}:{}),
    ...(typeof proof.createDashboardCandidate==="function"?{createDashboardCandidate:writeGuard(proof.createDashboardCandidate)}:{}),
    ...(typeof proof.moveDashboardChartCandidate==="function"?{moveDashboardChartCandidate:writeGuard(proof.moveDashboardChartCandidate)}:{}),
    ...(typeof proof.renameViewFilterCandidate==="function"?{renameViewFilterCandidate:writeGuard(proof.renameViewFilterCandidate)}:{}),
    ...(typeof proof.cloneViewFilterCandidate==="function"?{cloneViewFilterCandidate:writeGuard(proof.cloneViewFilterCandidate)}:{}),
    ...(typeof proof.createCounterChartCandidate==="function"?{createCounterChartCandidate:writeGuard(proof.createCounterChartCandidate)}:{}),
    ...(typeof proof.createTextChartCandidate==="function"?{createTextChartCandidate:writeGuard(proof.createTextChartCandidate)}:{}),
    ...(typeof proof.createAthDefinitionCandidate==="function"?{createAthDefinitionCandidate:writeGuard(proof.createAthDefinitionCandidate)}:{}),
    ...(typeof proof.runAthManualCandidate==="function"?{runAthManualCandidate:writeGuard(proof.runAthManualCandidate)}:{}),
    ...(typeof proof.updateAthScheduleCandidate==="function"?{updateAthScheduleCandidate:writeGuard(proof.updateAthScheduleCandidate)}:{}),
    ...(typeof proof.updateAlertSuppressionCandidate==="function"?{updateAlertSuppressionCandidate:writeGuard(proof.updateAlertSuppressionCandidate)}:{}),
    ...(typeof proof.assignDetectionProfileCandidate==="function"?{assignDetectionProfileCandidate:writeGuard(proof.assignDetectionProfileCandidate)}:{}),
    ...(typeof proof.createDetectionProfileCandidate==="function"?{createDetectionProfileCandidate:writeGuard(proof.createDetectionProfileCandidate)}:{}),
    ...(typeof proof.renameDetectionProfileCandidate==="function"?{renameDetectionProfileCandidate:writeGuard(proof.renameDetectionProfileCandidate)}:{}),
    ...(typeof proof.updateDetectionPreferenceCandidate==="function"?{updateDetectionPreferenceCandidate:writeGuard(proof.updateDetectionPreferenceCandidate)}:{}),
    ...(typeof proof.renameAutoTriageCandidate==="function"?{renameAutoTriageCandidate:writeGuard(proof.renameAutoTriageCandidate)}:{}),
    ...(typeof proof.assignSensorProfileCandidate==="function"?{assignSensorProfileCandidate:writeGuard(proof.assignSensorProfileCandidate)}:{}),
    ...(typeof proof.updateWatchlistValuesCandidate==="function"?{updateWatchlistValuesCandidate:writeGuard(proof.updateWatchlistValuesCandidate)}:{}),
    ...(typeof proof.renameWatchlistCandidate==="function"?{renameWatchlistCandidate:writeGuard(proof.renameWatchlistCandidate)}:{}),
    ...(typeof proof.createWatchlistCandidate==="function"?{createWatchlistCandidate:writeGuard(proof.createWatchlistCandidate)}:{}),
    ...(typeof proof.updateCustomGeoCoordinatesCandidate==="function"?{updateCustomGeoCoordinatesCandidate:writeGuard(proof.updateCustomGeoCoordinatesCandidate)}:{}),
    ...(typeof proof.createCustomGeoOverrideCandidate==="function"?{createCustomGeoOverrideCandidate:writeGuard(proof.createCustomGeoOverrideCandidate)}:{}),
    ...(typeof proof.addDnsTrackingDomainsCandidate==="function"?{addDnsTrackingDomainsCandidate:writeGuard(proof.addDnsTrackingDomainsCandidate)}:{}),
    ...(typeof proof.addPrivateIpRangesCandidate==="function"?{addPrivateIpRangesCandidate:writeGuard(proof.addPrivateIpRangesCandidate)}:{}),
    ...(typeof proof.updateNotificationRecipientsCandidate==="function"?{updateNotificationRecipientsCandidate:writeGuard(proof.updateNotificationRecipientsCandidate)}:{}),
    ...(typeof proof.updateNotificationFlagCandidate==="function"?{updateNotificationFlagCandidate:writeGuard(proof.updateNotificationFlagCandidate)}:{}),
    ...(typeof proof.enableTipFeedCandidate==="function"?{enableTipFeedCandidate:writeGuard(proof.enableTipFeedCandidate)}:{}),
    ...(typeof proof.createCaseCandidate==="function"?{createCaseCandidate:writeGuard(proof.createCaseCandidate)}:{}),
    ...(typeof proof.updateCaseCommentCandidate==="function"?{updateCaseCommentCandidate:writeGuard(proof.updateCaseCommentCandidate)}:{}),
    ...(typeof proof.createCaseCommentCandidate==="function"?{createCaseCommentCandidate:writeGuard(proof.createCaseCommentCandidate)}:{}),
    ...(typeof proof.updateCaseStatusCandidate==="function"?{updateCaseStatusCandidate:writeGuard(proof.updateCaseStatusCandidate)}:{}),
    ...(typeof proof.renameCaseCandidate==="function"?{renameCaseCandidate:writeGuard(proof.renameCaseCandidate)}:{}),
    ...(typeof proof.updateAdIntervalCandidate==="function"?{updateAdIntervalCandidate:writeGuard(proof.updateAdIntervalCandidate)}:{}),
    ...(typeof proof.updateConnectorFiltersCandidate==="function"?{updateConnectorFiltersCandidate:writeGuard(proof.updateConnectorFiltersCandidate)}:{}),
    ...(typeof proof.testAdConnectorCandidate==="function"?{testAdConnectorCandidate:writeGuard(proof.testAdConnectorCandidate)}:{}),
    ...(typeof proof.activateConnectorCandidate==="function"?{activateConnectorCandidate:writeGuard(proof.activateConnectorCandidate)}:{}),
    ...(typeof proof.activateApprovedParserCandidate==="function"?{activateApprovedParserCandidate:writeGuard(proof.activateApprovedParserCandidate)}:{}),
    ...(typeof proof.finalizeParserDraftCandidate==="function"?{finalizeParserDraftCandidate:writeGuard(proof.finalizeParserDraftCandidate)}:{}),
    ...(typeof proof.activateBuiltinParserCandidate==="function"?{activateBuiltinParserCandidate:writeGuard(proof.activateBuiltinParserCandidate)}:{}),
    ...(typeof proof.saveParserDraftCandidate==="function"?{saveParserDraftCandidate:writeGuard(proof.saveParserDraftCandidate)}:{}),
    ...(typeof proof.updateRecipientTimezoneCandidate==="function"?{updateRecipientTimezoneCandidate:writeGuard(proof.updateRecipientTimezoneCandidate)}:{}),
    ...(typeof proof.createEmailRecipientCandidate==="function"?{createEmailRecipientCandidate:writeGuard(proof.createEmailRecipientCandidate)}:{}),
    ...(typeof proof.updateSystemRuleDescriptionCandidate==="function"?{updateSystemRuleDescriptionCandidate:writeGuard(proof.updateSystemRuleDescriptionCandidate)}:{}),
    ...(typeof proof.createClusterHealthRuleCandidate==="function"?{createClusterHealthRuleCandidate:writeGuard(proof.createClusterHealthRuleCandidate)}:{}),
    ...(typeof proof.updateSystemTimezoneCandidate==="function"?{updateSystemTimezoneCandidate:writeGuard(proof.updateSystemTimezoneCandidate)}:{}),
    ...(typeof proof.updateOrganizationAiSettingCandidate==="function"?{updateOrganizationAiSettingCandidate:writeGuard(proof.updateOrganizationAiSettingCandidate)}:{}),
    ...(typeof proof.changeReportScheduleDayCandidate==="function"?{changeReportScheduleDayCandidate:writeGuard(proof.changeReportScheduleDayCandidate)}:{}),
    ...(typeof proof.rescheduleReportCandidate==="function"?{rescheduleReportCandidate:writeGuard(proof.rescheduleReportCandidate)}:{}),
    ...(typeof proof.createReportScheduleCandidate==="function"?{createReportScheduleCandidate:writeGuard(proof.createReportScheduleCandidate)}:{}),
    ...(typeof proof.updateAssetTagsCandidate==="function"?{updateAssetTagsCandidate:writeGuard(proof.updateAssetTagsCandidate)}:{}),
    ...(typeof proof.updateLogSourceMetadataCandidate==="function"?{updateLogSourceMetadataCandidate:writeGuard(proof.updateLogSourceMetadataCandidate)}:{}),
    ...(typeof proof.updateLogSourceParserCandidate==="function"?{updateLogSourceParserCandidate:writeGuard(proof.updateLogSourceParserCandidate)}:{}),
    ...(typeof proof.addLogSourceAddressesCandidate==="function"?{addLogSourceAddressesCandidate:writeGuard(proof.addLogSourceAddressesCandidate)}:{}),
    ...(typeof proof.createLogSourceCandidate==="function"?{createLogSourceCandidate:writeGuard(proof.createLogSourceCandidate)}:{}),
    ...(typeof proof.updateReceiverEndpointCandidate==="function"?{updateReceiverEndpointCandidate:writeGuard(proof.updateReceiverEndpointCandidate)}:{}),
    ...(typeof proof.createReceiverCandidate==="function"?{createReceiverCandidate:writeGuard(proof.createReceiverCandidate)}:{}),
    ...(typeof proof.cloneSensorProfileCandidate==="function"?{cloneSensorProfileCandidate:writeGuard(proof.cloneSensorProfileCandidate)}:{}),
    ...(typeof proof.updateSensorLogFiltersCandidate==="function"?{updateSensorLogFiltersCandidate:writeGuard(proof.updateSensorLogFiltersCandidate)}:{}),
    ...(typeof proof.renameLogFilterCandidate==="function"?{renameLogFilterCandidate:writeGuard(proof.renameLogFilterCandidate)}:{}),
    ...(typeof proof.createLogFilterCandidate==="function"?{createLogFilterCandidate:writeGuard(proof.createLogFilterCandidate)}:{}),
    ...(typeof proof.updateSensorBuffersCandidate==="function"?{updateSensorBuffersCandidate:writeGuard(proof.updateSensorBuffersCandidate)}:{}),
    ...(typeof proof.updateSensorForwardingCandidate==="function"?{updateSensorForwardingCandidate:writeGuard(proof.updateSensorForwardingCandidate)}:{}),
    ...(typeof proof.updateSensorTrafficFilterCandidate==="function"?{updateSensorTrafficFilterCandidate:writeGuard(proof.updateSensorTrafficFilterCandidate)}:{}),
    ...(typeof proof.createTrafficGroupCandidate==="function"?{createTrafficGroupCandidate:writeGuard(proof.createTrafficGroupCandidate)}:{}),
    ...(typeof proof.updateTrafficGroupCandidate==="function"?{updateTrafficGroupCandidate:writeGuard(proof.updateTrafficGroupCandidate)}:{}),
    ...(typeof proof.updateTrafficApplicationCandidate==="function"?{updateTrafficApplicationCandidate:writeGuard(proof.updateTrafficApplicationCandidate)}:{}),
    ...(typeof proof.createTrafficApplicationCandidate==="function"?{createTrafficApplicationCandidate:writeGuard(proof.createTrafficApplicationCandidate)}:{}),
    ...(typeof proof.updateSensorIdsNetworksCandidate==="function"?{updateSensorIdsNetworksCandidate:writeGuard(proof.updateSensorIdsNetworksCandidate)}:{}),
    ...(typeof proof.updateSensorNetworkTuningCandidate==="function"?{updateSensorNetworkTuningCandidate:writeGuard(proof.updateSensorNetworkTuningCandidate)}:{}),
    ...(typeof proof.updateSensorLogForwarderCandidate==="function"?{updateSensorLogForwarderCandidate:writeGuard(proof.updateSensorLogForwarderCandidate)}:{}),
    ...(typeof proof.createSensorProfileCandidate==="function"?{createSensorProfileCandidate:writeGuard(proof.createSensorProfileCandidate)}:{}),
    ...(typeof proof.inspectRoleCandidate==="function"?{inspectRoleCandidate:guard(proof.inspectRoleCandidate,()=>({status:"AUTH_REQUIRED"}))}:{}),
    ...(typeof proof.inspectChartCandidate==="function"?{inspectChartCandidate:async(...args)=>{
      if(closing)return {status:"AUTH_REQUIRED"};
      const result=await guard(proof.inspectChartCandidate,()=>({status:["validate","change","deny","restore"].includes(args[0])?"OUTCOME_UNKNOWN":"AUTH_REQUIRED"}))(...args);
      return result;
    }}:{})});
 }
 return Object.freeze({dispose,nativeClosed,wrapProof,closing:()=>closing});
}
