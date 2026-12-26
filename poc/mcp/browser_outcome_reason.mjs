// Diagnostic vocabulary only. Page text and arbitrary result fields never reach the journal.
const readinessReasons=new Set(["target_mismatch","document_changed","busy_region",
 "witness_not_unique_or_missing","quiet_window_missing"]);
const staleReasons=new Set(["not_observed","superseded","expired","document_changed","scope_changed",
 "unknown_reference","frame_changed","element_gone","element_changed","link_changed","observation_changed",
 "download_source_changed","upload_target_changed","point_target_changed","viewport_changed","viewport_observation_required"]);

export function browserOutcomeReason(tool,status,reason){
 if(["BROWSER_UNAVAILABLE","OUTCOME_UNVERIFIED"].includes(status)&&reason==="page_closed")return reason;
 if(["BROWSER_UNAVAILABLE","OUTCOME_UNVERIFIED"].includes(status)&&reason==="page_unresponsive")return reason;
 if(["STILL_LOADING","OUTCOME_UNVERIFIED"].includes(status)&&reason==="page_busy")return reason;
 if(status==="OBSERVATION_FAILED"&&["projection_failed","snapshot_budget","read_timeout"].includes(reason))return reason;
 if(status==="OUTCOME_UNVERIFIED"&&reason==="result_unreadable")return reason;
 if(status==="OUTCOME_UNVERIFIED"&&reason==="credential_isolation_unavailable")return reason;
 if(["OUTCOME_UNVERIFIED","STILL_LOADING"].includes(status)&&reason==="document_loading")return reason;
 if(status==="STALE_REFERENCE"&&staleReasons.has(reason))return reason;
 if(tool==="browser_ready"&&["OK","SURFACE_NOT_OBSERVED","EFFECT_BLOCKED"].includes(status)&&
    readinessReasons.has(reason))return reason;
 return undefined;
}
