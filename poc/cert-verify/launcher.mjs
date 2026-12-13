import {createRuntimeMetrics} from "../mcp/runtime_metrics.mjs";
import {isDeepStrictEqual} from "node:util";
import {createDesktopTargets} from "../mcp/desktop_targets.mjs";
import {createDesktopManager,desktopReasons,desktopResults,desktopStates} from "../mcp/desktop_manager.mjs";
import {createDesktopLogin} from "../mcp/desktop_login.mjs";
import {createDesktopTools} from "../mcp/desktop_tools.mjs";
import {createRdpWorkerSupervisor} from "../rdp/rdp_worker_supervisor.mjs";
import {callPhases} from "../mcp/call_timing.mjs";
import {browserOutcomeReason} from "../mcp/browser_outcome_reason.mjs";
import {sanitizeRequestDiagnostic} from "../browser/request_diagnostics.mjs";
import {OPEN_FAILURE_CAUSES,OPEN_FAILURE_STAGES} from "../mcp/open_failure.mjs";
// Process entrypoint for the direct-Playwright Gateway. It joins the existing
// reviewed pieces and adds no new trust: operator configuration, an operator
// owner secret (0600 file, never a command-line argument or log field), the
// owner channel, the configured runtime, and graceful shutdown. A failed
// prerequisite, config or secret is a hard startup failure with a code only.
//
//   node poc/cert-verify/launcher.mjs --config deployment.json --target target.json --owner-secret-file /path/secret
import {execFileSync} from "node:child_process";
import {open,constants} from "node:fs/promises";
import {dirname,join} from "node:path";
import {pathToFileURL} from "node:url";
import {resolveMemberBrowserSettings,readDeploymentConfig,playwrightDeploymentPreflight,openConfiguredPlaywrightRuntime} from "./deployment_config.mjs";
import {createOwnerChannel} from "../mcp/owner_channel.mjs";
import {createMemberChannel} from "../mcp/member_channel.mjs";
import {createDpTargetPolicy,parseGenericTargets} from "../mcp/dp_target.mjs";
import {installGracefulShutdown} from "./graceful_shutdown.mjs";

const MAX_TARGET_BYTES=4096,MAX_SECRET_BYTES=257,MAX_ROSTER_BYTES=65536;
const targetKeys=["version","origin","pin","account","captureSurfaces"];
const noStateReasons=["ABSENT","EXPIRED","EMPTY","INVALID_FORMAT","NATIVE_EXPIRED","UPSTREAM_EXPIRED"];
const restoreReasons=["expired","apply_failed","load_failed","sign_in_form","not_ready","not_authenticated","identity_mismatch","user_read_failed",
  "identity_unbound","binding_mismatch","proof_error","proof_origin","proof_page_closed","proof_response_type","proof_auth_state","proof_upstream","proof_build","proof_navigated","proof_parse","not_human_phase","handback_refused","restore_error","revoke_refused","phase_changed","not_settled",
  "identity_unverified","identity_changed","recheck_unverified","recheck_changed","handback_error","handback_revoke_error","handback_identity_error",
  "handback_tabs_error","handback_activate_error"];
const closeErrorReasons=["binding_failed","cancelled","binding_unsupported","handback_refused","readiness_unknown","verify_error",
  "profile_unavailable","restore_not_ready","open_failed","adopt_not_ready","adopt_error","reauth_handback_failed","reauth_failed","viewer_unavailable"];
const sessionStateReasons=new Map([
  ["NO_STATE",noStateReasons],["RESTORE_FAILED",restoreReasons],["CLOSED_ERROR",closeErrorReasons],
  ["CLEANUP_INCOMPLETE",["CLEANUP_TIMEOUT"]],
  // C30: a restore whose browser never reached the site; the reason is the open-failure cause word.
  ["RESTORE_UNAVAILABLE",OPEN_FAILURE_CAUSES],
  ["CLOSED_EXPIRED",["UPSTREAM_EXPIRED","UPSTREAM_SIGNED_OUT"]],["CLOSED_CAPACITY",["EVICTED"]],
  ["LOGIN_REQUIRED",[...noStateReasons,"UPSTREAM_SIGNED_OUT",...restoreReasons,...closeErrorReasons,"LOGOUT","FORCE","LOAD_FAILED","RESTORE_FAILED","CLOSED_ERROR","request_ttl"]]
]);
function fail(code){const error=Error(code);error.code=code;return error;}

async function readBounded(path,maxBytes,{privateFile=false,uid=process.getuid?.(),privateCode="OWNER_SECRET_FILE_NOT_PRIVATE"}={}){
 if(typeof path!=="string"||!path||path.includes("\0"))throw fail("INVALID_LAUNCHER_INPUT");
 let file;
 try{
   file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   const stat=await file.stat();
   if(!stat.isFile()||stat.size>maxBytes)throw fail("INVALID_LAUNCHER_INPUT");
   if(privateFile&&((stat.mode&0o077)!==0||(uid!==undefined&&stat.uid!==uid)))throw fail(privateCode);
   const buffer=Buffer.alloc(maxBytes+1);
   let size=0;
   while(size<buffer.length){const {bytesRead}=await file.read(buffer,size,buffer.length-size,null);if(!bytesRead)break;size+=bytesRead;}
   if(size>maxBytes)throw fail("INVALID_LAUNCHER_INPUT");
   return new TextDecoder("utf-8",{fatal:true}).decode(buffer.subarray(0,size));
 }catch(error){
   throw error?.code===privateCode?error:fail("INVALID_LAUNCHER_INPUT");
 }finally{await file?.close();}
}

export async function readTarget(path){
 let raw;
 try{raw=JSON.parse(await readBounded(path,MAX_TARGET_BYTES));}catch{throw fail("INVALID_LAUNCHER_INPUT");}
 if(!raw||Object.getPrototypeOf(raw)!==Object.prototype||raw.version!==1||
    Object.keys(raw).some(key=>!targetKeys.includes(key))||!["origin","pin","account"].every(key=>typeof raw[key]==="string"))
   throw fail("INVALID_LAUNCHER_INPUT");
 const {version:_version,...target}=raw;
 return Object.freeze(target);
}

export async function readOwnerSecret(path,options){
 const text=(await readBounded(path,MAX_SECRET_BYTES,{privateFile:true,uid:options?.uid})).replace(/\r?\n$/u,"");
 if(text.length<32||text.length>256||/[\x00-\x1f\x7f]/u.test(text))throw fail("OWNER_SECRET_INVALID");
 return text;
}

const deepFreeze=value=>{if(value&&typeof value==="object"){for(const child of Object.values(value))deepFreeze(child);Object.freeze(value);}return value;};
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;

// Member roster for the central service: per-member invitation hashes plus the
// operator's DP destination policy. Never contains a plain invitation or secret.
export async function readRoster(path,options){
 let raw;
 try{raw=JSON.parse(await readBounded(path,MAX_ROSTER_BYTES,{privateFile:true,uid:options?.uid,privateCode:"ROSTER_FILE_NOT_PRIVATE"}));}
 catch(error){throw error?.code==="ROSTER_FILE_NOT_PRIVATE"?error:fail("INVALID_LAUNCHER_INPUT");}
 const dpKeys=["allowCidrs","allowHosts","approvedPins"];
 if(!plain(raw)||raw.version!==1||Object.keys(raw).some(key=>!["version","members","dp","captureSurfaces","reviewedBrowserReads","genericTargets","rdp"].includes(key))||
    !Array.isArray(raw.members)||!plain(raw.dp)||Object.keys(raw.dp).some(key=>!dpKeys.includes(key))||
    !Array.isArray(raw.captureSurfaces)||
    !raw.members.every(member=>plain(member)&&Object.keys(member).length===2&&typeof member.id==="string"&&typeof member.codeHash==="string"))
   throw fail("INVALID_LAUNCHER_INPUT");
 try{
  parseGenericTargets(raw.genericTargets);
  // An older roster may still carry the retired reviewed-read list. It is accepted and ignored.
  if(raw.reviewedBrowserReads!==undefined&&!Array.isArray(raw.reviewedBrowserReads))throw fail("INVALID_LAUNCHER_INPUT");
  const desktopTargets=await createDesktopTargets(raw.rdp,raw.members.map(member=>member.id));
  return deepFreeze(structuredClone({members:raw.members,dp:raw.dp,captureSurfaces:raw.captureSurfaces,
  ...(raw.genericTargets===undefined?{}:{genericTargets:raw.genericTargets}),...(desktopTargets?{rdp:raw.rdp}:{})}));}catch{throw fail("INVALID_LAUNCHER_INPUT");}
}

const safeNumber=value=>Number.isSafeInteger(value)?value:undefined;
const isolationCauses=["navigation_pending","scan_deadline","scan_unsettled","rescan_unsettled","outside_invalid","tree_unproven","scan_error"];
const isolationStages=["scan","rescan","dominance"];
const isolationMainStates=["loading","interactive","complete","unresponsive","unknown"];
// The asking MCP client as a short fixed-alphabet label; anything else is dropped.
const clientLabel=value=>typeof value==="string"&&/^[a-z0-9._-]{1,32}$/.test(value)?value:undefined;
const OAUTH_REFRESH_REASONS=["unknown_token","invalid_format","resource_mismatch","provider_closed","client_mismatch","grant_invalidated","replayed","replayed_after_restart",
 "ended_expired","ended_replay","ended_refresh_failed","ended_client_revoke","ended_terminal","ended_closed","ended_replaced","ended_other","ended_unknown",
 "ended_during_refresh","native_timeout","native_unavailable"];
const runtimeMetricFields=["wall_ms","scan_ms","event_loop_p50_ms","event_loop_p99_ms","event_loop_max_ms",
 "gc_count","gc_total_ms","gc_max_ms","node_rss_bytes","node_heap_used_bytes","node_external_bytes",
 "node_array_buffers_bytes","node_cpu_user_us","node_cpu_system_us","node_open_fds","tree_process_count",
 "tree_thread_count","tree_rss_bytes","tree_pss_bytes","tree_cpu_ticks","tree_descendant_open_fds"];
export function diagnosticLogger(write){
 return event=>{
   if(event?.kind==="runtime_metrics"){
     const record={event:"runtime_metrics"};
     for(const field of runtimeMetricFields)
       if(Number.isFinite(event[field])&&event[field]>=0)record[field]=event[field];
     if(event.truncated===true)record.truncated=true;
     write(JSON.stringify(record));
     return;
   }
   if(event?.kind==="desktop_login_page"){
     write(JSON.stringify({event:"desktop_login_page"}));
     return;
   }
   if(event?.kind==="desktop_login_result"){
     if(desktopResults.includes(event.code)&&Number.isSafeInteger(event.ms)&&event.ms>=0)
       write(JSON.stringify({event:"desktop_login_result",code:event.code,ms:event.ms}));
     return;
   }
   if(event?.kind==="desktop_state"){
     if(desktopStates.includes(event.state)&&desktopReasons.includes(event.reason))
       write(JSON.stringify({event:"desktop_state",state:event.state,reason:event.reason}));
     return;
   }
   if(event?.kind==="consent_rejected"){
     // Already bounded and sanitized by the consent page: rule name, status and non-secret facts only.
     write(JSON.stringify({event:"consent_rejected",reason:typeof event.reason==="string"?event.reason.slice(0,64):undefined,status:safeNumber(event.status),detail:event.detail&&typeof event.detail==="object"?event.detail:undefined}));
     return;
   }
   if(event?.kind==="native_approval"||event?.kind==="consent_flight"){
   // Stage or failure name from a fixed vocabulary; never an identifier, URL or user value.
   write(JSON.stringify({event:event.kind,reason:typeof event.reason==="string"?event.reason.slice(0,64):undefined,code:typeof event.code==="string"?event.code.slice(0,64):undefined}));
   return;
 }
  if(event?.kind==="oauth_refresh"){
   // Why a refresh was refused: a fixed reason and the kind of client. No token, client id, owner or URL is ever logged.
   if(OAUTH_REFRESH_REASONS.includes(event.reason))
    write(JSON.stringify({event:"oauth_refresh",reason:event.reason,
     client_kind:["registered","metadata_document"].includes(event.client_kind)?event.client_kind:undefined}));
   return;
  }
  if(event?.kind==="oauth_state"){
   // Whether the stored OAuth grants were brought back at start, or why not: a fixed outcome and a count.
   if(["RESTORED","ABSENT","REJECTED","LOAD_FAILED","SAVE_FAILED","CLEAR_FAILED"].includes(event.outcome))
    write(JSON.stringify({event:"oauth_state",outcome:event.outcome,grants:safeNumber(event.grants)>=0?event.grants:undefined}));
   return;
  }
  if(event?.kind==="fill_rich_mismatch"){
   const record={event:"fill_rich_mismatch"};
   for(const key of ["lines_read","lines_asked","blank_lines_read","blank_lines_asked","hidden_nodes","zero_width",
    "nbsp","text_content_length_delta","lines_length_delta","first_diff_line","child_blocks","br_count"])
    if(Number.isSafeInteger(event[key]))record[key]=event[key];
   for(const key of ["leading_blank","trailing_blank"])
    if(typeof event[key]==="boolean")record[key]=event[key];
   if(["missing","extra","spaces","case","other"].includes(event.first_diff_kind))record.first_diff_kind=event.first_diff_kind;
   write(JSON.stringify(record));
   return;
  }
  if(event?.kind==="isolation_denied"){
   // Why the sign-in-form check refused a read: fixed words for the cause and the stage and small counts, never page text.
   const record={event:"isolation_denied"};
   if(isolationCauses.includes(event.cause))record.cause=event.cause;
   if(isolationStages.includes(event.stage))record.stage=event.stage;
   if(isolationMainStates.includes(event.main))record.main=event.main;
   for(const key of ["rounds","attempts","frames","ms"])
    if(Number.isSafeInteger(event[key])&&event[key]>=0&&event[key]<=1_000_000)record[key]=event[key];
   write(JSON.stringify(record));
   return;
  }
  if(event?.kind==="settle_ceiling_pending"){
   const record={event:"settle_ceiling_pending"};
   for(const key of ["total","document","xhr","fetch","script","stylesheet","image","font","other","age_lt_1s","age_1_5s",
    "age_5_15s","same_origin","cross_origin","started_after_dispatch","started_before_dispatch","ceiling_ms","page_quiet_ms"])
    if(Number.isSafeInteger(event[key]))record[key]=event[key];
   write(JSON.stringify(record));
   return;
  }
  if(event?.kind==="browser_observation"){
   if(event.reason==="projection_failed")write(JSON.stringify({event:event.kind,reason:event.reason}));
   return;
  }
  if(event?.kind==="site_open_failed"){
   // A sign-in link that could not open a browser: the step and a cause word from a fixed vocabulary, never error text.
   if(OPEN_FAILURE_STAGES.includes(event.stage)&&OPEN_FAILURE_CAUSES.includes(event.cause))
    write(JSON.stringify({event:"site_open_failed",stage:event.stage,cause:event.cause}));
   return;
  }
  if(event?.kind==="session_state"){
   if((sessionStateReasons.has(event.outcome)||["SAVE_FAILED","LOAD_FAILED","DELETE_FAILED","SAVED_HANDBACK","SAVED_IDLE","SAVED_CLOSE","LOADED","RESTORED",
     "CLOSED_CAPACITY","CLOSED_IDLE","CLOSED_EXPIRED","CLOSED_REVOKED","CLOSED_LOGOUT","CLOSED_SHUTDOWN","CLOSED_DISCONNECTED","CLOSED_REQUEST_TTL","CLOSED_OTHER","CLOSED_BY_REQUEST"].includes(event.outcome))&&/^[a-f0-9-]{36}$/u.test(event.site_id))
     write(JSON.stringify({event:"session_state",outcome:event.outcome,site_id:event.site_id,
       reason:sessionStateReasons.get(event.outcome)?.includes(event.reason)?event.reason:undefined}));
   return;
  }
  if(event?.kind==="concurrent_site_sessions"){
   if(/^[a-f0-9-]{36}$/u.test(event.site_id)&&Number.isSafeInteger(event.count)&&event.count>1)
    write(JSON.stringify({event:event.kind,site_id:event.site_id,count:event.count}));
   return;
  }
  if(event?.kind==="session_state_shape"){
   // What a stored sign-in looks like when it is saved or loaded: a fixed phase and trigger and counts only. No cookie or storage name, value or domain is ever logged.
   if(["saved","loaded"].includes(event.phase)&&/^[a-f0-9-]{36}$/u.test(event.site_id)){
    const record={event:"session_state_shape",phase:event.phase,
     trigger:event.phase==="saved"&&["handback","idle","close"].includes(event.trigger)?event.trigger:undefined,site_id:event.site_id};
    for(const key of ["age_s","expired_cookies_dropped","cookies","session_only","persistent","http_only","secure","same_site_none","same_site_lax","same_site_strict","origins","local_storage_keys",
      // What the browser held that a restore does not carry (saved only): counts, no names or values.
      "session_storage_keys","indexeddb_databases","indexeddb_records"])
     if(Number.isSafeInteger(event[key])&&event[key]>=0)record[key]=event[key];
    if(Number.isSafeInteger(event.earliest_expiry_s))record.earliest_expiry_s=event.earliest_expiry_s;
    write(JSON.stringify(record));
   }
   return;
  }
  if(event?.kind==="viewer"){
   // Viewer lifecycle: a fixed reason and numeric counters only.
   const record={event:"viewer",reason:typeof event.reason==="string"?event.reason.slice(0,32):undefined};
   for(const key of ["frames","offered","bytes","drains","ms","width","height"])if(Number.isSafeInteger(event[key])&&event[key]>=0)record[key]=event[key];
   write(JSON.stringify(record));
   return;
  }
  if(event?.kind==="login_render"){
   if(["browser_started","document_committed","document_cancelled","document_failed","dom_content_loaded",
      "viewer_attached","viewer_cancelled","viewer_attach_failed","login_retry"].includes(event.reason)&&
      Number.isSafeInteger(event.ms)&&event.ms>=0)
    write(JSON.stringify({event:"login_render",reason:event.reason,ms:event.ms}));
   return;
  }
  if(event?.kind==="browser_request"){
   const record=sanitizeRequestDiagnostic(event);
   if(record)write(JSON.stringify(record));
   return;
  }
  if(event?.kind==="browser_relay"){
   const allowed=event.phase==="proxy"?["destination_denied","protocol_denied"]:
     ["request","upstream","response"].includes(event.phase)?["deadline","client_closed","connection_reset","tls_verification","tls_timeout","request_failed","dns_failed","connection_refused","unreachable","upstream_closed","blocked"]:[];
   if(allowed.includes(event.reason))
    write(JSON.stringify({event:"browser_relay",phase:event.phase,reason:event.reason,
     ms:Number.isSafeInteger(event.ms)&&event.ms>=0?event.ms:undefined}));
   return;
  }
  if(event?.kind==="mcp_transport"){
   const allowed=event.phase==="socket"?["capacity","connection_reset","protocol_error"]:
     ["authorize","body","allocation","rpc"].includes(event.phase)?["shutdown","response_incomplete"]:[];
   if(allowed.includes(event.reason))
    write(JSON.stringify({event:"mcp_transport",phase:event.phase,reason:event.reason,
     // Which kind of request the client abandoned and whether any answer had started: fixed values only.
     method:["GET","POST","DELETE"].includes(event.method)?event.method:undefined,
     headers_sent:typeof event.headers_sent==="boolean"?event.headers_sent:undefined,
     ms:Number.isSafeInteger(event.ms)&&event.ms>=0?event.ms:undefined}));
   return;
  }
  if(event?.kind==="mcp_session"){
   if(["initialized","superseded","closed"].includes(event.reason))write(JSON.stringify({event:"mcp_session",reason:event.reason,
     // Server time from the request arriving to this step, so a per-call cost can be told from the client's own.
     ms:Number.isSafeInteger(event.ms)&&event.ms>=0?event.ms:undefined}));
   return;
  }
  if(event?.kind==="mcp_tools"){
   // Tool names and short digests only, so a served tool list can be compared with the repository's.
   const tools=Array.isArray(event.tools)?event.tools.filter(tool=>/^[a-z][a-z_]{0,47}$/.test(tool?.name)&&/^[a-f0-9]{10}$/.test(tool?.digest)).slice(0,64):[];
   write(JSON.stringify({event:"mcp_tools",client:clientLabel(event.client),count:tools.length,
    digest:/^[a-f0-9]{16}$/.test(event.digest)?event.digest:undefined,tools:tools.map(tool=>tool.name+":"+tool.digest)}));
   return;
  }
  if(event?.kind==="mcp_call_timing"){
   if(/^[a-z][a-z_]{0,47}$/.test(event.tool)&&/^[A-Z][A-Z0-9_]{1,47}$/.test(event.status)&&
      /^[a-f0-9-]{36}$/.test(event.correlation_id)){
    const phase_ms=Object.fromEntries(callPhases.filter(phase=>Number.isSafeInteger(event.phase_ms?.[phase])&&event.phase_ms[phase]>=0)
      .map(phase=>[phase,event.phase_ms[phase]]));
    write(JSON.stringify({event:"mcp_call_timing",tool:event.tool,status:event.status,correlation_id:event.correlation_id,
     session_hash:/^[a-f0-9]{12}$/.test(event.session_hash)?event.session_hash:undefined,
     request_id_kind:["number","string"].includes(event.request_id_kind)?event.request_id_kind:undefined,
     protocol_version:/^20[0-9]{2}-[0-9]{2}-[0-9]{2}$/.test(event.protocol_version)?event.protocol_version:undefined,
     ms:Number.isSafeInteger(event.ms)&&event.ms>=0?event.ms:undefined,phase_ms}));
   }
   return;
  }
  if(event?.kind==="mcp_call"){
   // One tool outcome: a fixed client label, a tool name, a status code, a duration and an allowlisted reason.
   if(/^[a-z][a-z_]{0,47}$/.test(event.tool)&&/^[A-Z][A-Z0-9_]{1,47}$/.test(event.status))
    write(JSON.stringify({event:"mcp_call",client:clientLabel(event.client),tool:event.tool,status:event.status,
     reason:browserOutcomeReason(event.tool,event.status,event.reason),
     ms:Number.isSafeInteger(event.ms)&&event.ms>=0?event.ms:undefined}));
   return;
  }
  if(event?.kind==="native_policy"){
   if(event.reason==="denied"&&["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI","CLEANUP","CLOSED","UNKNOWN"].includes(event.mode)&&
      ["navigation","render","read","effect"].includes(event.category))
    write(JSON.stringify({event:"native_policy",reason:event.reason,mode:event.mode,category:event.category}));
   return;
  }
  if(event?.kind==="oauth_token_limit"){
   // Which allowance was spent, never whose: a fixed scope word and numbers.
   if(["connection","client","unauthenticated"].includes(event.scope))
    write(JSON.stringify({event:"oauth_token_limit",scope:event.scope,limit:safeNumber(event.limit),
     window_seconds:safeNumber(event.window_seconds),retry_after_seconds:safeNumber(event.retry_after_seconds)}));
   return;
  }
  if(event?.kind==="client_metadata"){
   // Discovery outcome name only; never the document, URL or resolved address.
   write(JSON.stringify({event:"client_metadata",reason:typeof event.reason==="string"?event.reason.slice(0,64):undefined}));
   return;
 }
   const record={event:"gateway",path:typeof event?.path==="string"?event.path.slice(0,64):undefined,
     method:typeof event?.method==="string"?event.method.slice(0,8):undefined,status:safeNumber(event?.status),
     code:typeof event?.code==="string"?event.code.slice(0,64):undefined,
     reason:typeof event?.reason==="string"?event.reason.slice(0,64):undefined,
     // Server time of this HTTP exchange, so token and session cost can be told from the client's own.
     ms:Number.isSafeInteger(event?.ms)&&event.ms>=0?event.ms:undefined};
   write(JSON.stringify(record));
 };
}

export async function startLauncher({configPath,targetPath,ownerSecretPath,loginTtlMs=10*60*1000,sessionTtlMs=30*60*1000,
  log=line=>process.stdout.write(line+"\n"),processHandle=process,uid,preflight=playwrightDeploymentPreflight,openRuntime=openConfiguredPlaywrightRuntime}={}){
 const config=await readDeploymentConfig(configPath);
 const [target,secret]=await Promise.all([readTarget(targetPath),readOwnerSecret(ownerSecretPath,{uid})]);
 const ready=await preflight(config);
 if(ready?.prerequisites_ready!==true)throw fail("PREREQUISITES_NOT_READY");
 let ownerChannel;
 try{ownerChannel=createOwnerChannel({origin:new URL(config.resource).origin,secret,target,loginTtlMs,sessionTtlMs});}
 catch{throw fail("INVALID_LAUNCHER_INPUT");}
 let runtime;
 try{runtime=await openRuntime(config,{ownerChannel,onDiagnostic:diagnosticLogger(log),
   browserSettingsForMember:member=>resolveMemberBrowserSettings(config,member)});}
 catch(error){ownerChannel.close();throw fail(typeof error?.code==="string"?error.code.slice(0,64):"RUNTIME_START_FAILED");}
 const shutdown=installGracefulShutdown(runtime,{process:processHandle,
   onResult:result=>log(JSON.stringify({event:"shutdown",signal:result.signal,exit_code:result.exit_code}))});
 log(JSON.stringify({event:"started",mode:config.mode,port:config.port,max_sessions:config.maxSessions}));
 return Object.freeze({runtime,shutdown});
}

export async function startServiceLauncher({configPath,membersPath,sourceRevision,stateDirectory=process.env.STATE_DIRECTORY||dirname(membersPath),loginTtlMs=10*60*1000,sessionTtlMs=null,idleTtlMs=null,
  log=line=>process.stdout.write(line+"\n"),processHandle=process,uid,preflight=playwrightDeploymentPreflight,openRuntime=openConfiguredPlaywrightRuntime}={}){
 const config=await readDeploymentConfig(configPath);
 if(config.mode!=="central")throw fail("SERVICE_MODE_REQUIRES_CENTRAL");
 if(config.maxSessions>10)throw fail("SERVICE_CAPACITY_EXCEEDS_TEN");
 const roster=await readRoster(membersPath,{uid});
 if(Boolean(config.rdp)!==Boolean(roster.rdp))throw fail("INVALID_RDP_CONFIG");
 const onDiagnostic=diagnosticLogger(log);
 let desktopLogin,desktopManager,desktopForMember;
 if(config.rdp){
   const targets=await createDesktopTargets(roster.rdp,roster.members.map(member=>member.id));
   const {worker:executable,workerSha256:buildSha256,...settings}=config.rdp;
   const supervisor=createRdpWorkerSupervisor({executable,buildSha256,...settings});
   await supervisor.initialize();
   desktopManager=createDesktopManager({targets,supervisor,diagnose:onDiagnostic});
   desktopLogin=createDesktopLogin({origin:new URL(config.resource).origin,targets,manager:desktopManager,diagnose:onDiagnostic});
   desktopForMember=createDesktopTools({targets,manager:desktopManager,login:desktopLogin});
 }
 const ready=await preflight(config);
 if(ready?.prerequisites_ready!==true)throw fail("PREREQUISITES_NOT_READY");
 let ownerChannel;
 try{
  const genericTargets=roster.genericTargets??[];
  const dpPolicy=createDpTargetPolicy({allowCidrs:roster.dp.allowCidrs??[],allowHosts:roster.dp.allowHosts??null,approvedPins:roster.dp.approvedPins??{},genericTargets});
  ownerChannel=createMemberChannel({origin:new URL(config.resource).origin,members:roster.members,dpPolicy,loginTtlMs,sessionTtlMs,idleTtlMs:config.siteIdleTtlMs??idleTtlMs,memberIdleTtlMs:config.memberIdleTtlMs,
   maxSessions:config.maxSessions,captureSurfaces:roster.captureSurfaces,desktopLogin,genericEnabled:true,siteConsentEnabled:true,registryDirectory:join(stateDirectory,"registered-sites")});
 }catch{throw fail("INVALID_LAUNCHER_INPUT");}
 let runtime,browserConfig=config;
 try{runtime=await openRuntime(config,{ownerChannel,onDiagnostic,...(desktopForMember?{desktopForMember}:{}),
   browserSettingsForMember:member=>resolveMemberBrowserSettings(browserConfig,member)});}
 catch(error){await Promise.allSettled([ownerChannel.close(),desktopManager?.closeAll()]);throw fail(typeof error?.code==="string"?error.code.slice(0,64):"RUNTIME_START_FAILED");}
 const metrics=createRuntimeMetrics({intervalMs:config.runtime_metrics_interval_ms,onSample:onDiagnostic});
 // SIGHUP re-reads browser settings and the roster file: members are added, re-keyed or removed without a restart.
 // A bad file is refused (code only) and the current roster stays in force.
 // The new roster is applied at once. Revocations of removed or re-keyed members run concurrently, each bounded by
 // its own cleanup limit, and never hold up another member or a later reload; a signal that arrives while a
 // reload is still reading the file is coalesced into one follow-up reload, never dropped.
 let reloading=false,reloadAgain=false,signalsStopped=false;
 const reloadFailed=error=>log(JSON.stringify({event:"roster_reload_failed",code:typeof error?.code==="string"?error.code.slice(0,64):"ROSTER_RELOAD_FAILED",...(error?.configKey?{key:error.configKey}:{})}));
 const onReload=async()=>{
  if(reloading){reloadAgain=true;return;}
  reloading=true;
  try{
   do{
    reloadAgain=false;
    try{
     // Browser settings reload on their own: a bad deployment file keeps the current settings and never blocks the roster.
     const [fresh,freshConfig]=await Promise.all([readRoster(membersPath,{uid}),
       readDeploymentConfig(configPath).catch(error=>{if(!signalsStopped)log(JSON.stringify({event:"browser_settings_reload_failed",
         code:typeof error?.code==="string"?error.code.slice(0,64):"INVALID_DEPLOYMENT_CONFIG",...(error?.configKey?{key:error.configKey}:{})}));return null;})]);
     if(signalsStopped)return;
     // Desktop definitions and their binary pin are startup settings.
     if(!isDeepStrictEqual(fresh.rdp,roster.rdp)||(freshConfig&&!isDeepStrictEqual(freshConfig.rdp,config.rdp))){
       reloadFailed(fail("RDP_CONFIG_RESTART_REQUIRED"));
       desktopLogin?.close();
       void desktopManager?.closeAll().catch(reloadFailed);
     }
     const {ended,...result}=ownerChannel.reload(fresh.members);
     for(const id of ended)desktopLogin?.clear(id);
     if(freshConfig)browserConfig=freshConfig;
     const members=ownerChannel.memberIds().length;
     void Promise.all(ended.map(id=>Promise.all([runtime.revokeMember?.(id),desktopLogin?.revokeMember(id)]).then(([count])=>count??0)))
      .then(counts=>log(JSON.stringify({event:"roster_reloaded",members,...result,revoked:counts.reduce((sum,count)=>sum+count,0)})),reloadFailed);
    }catch(error){if(!signalsStopped)reloadFailed(error);}
   }while(reloadAgain&&!signalsStopped);
  }finally{reloading=false;}
 };
 const onOccupancy=()=>log(JSON.stringify({event:"occupancy",...occupancy(runtime)}));
 const stopSignals=()=>{
  signalsStopped=true;
  metrics.stop();
  processHandle.removeListener("SIGHUP",onReload);
  processHandle.removeListener("SIGUSR2",onOccupancy);
 };
 processHandle.on("SIGHUP",onReload);
 processHandle.on("SIGUSR2",onOccupancy);
 const installed=installGracefulShutdown({close:async()=>{
   stopSignals();
   desktopLogin?.close();
   const results=await Promise.allSettled([desktopManager?.closeAll(),runtime.close()]);
   const failure=results.find(result=>result.status==="rejected");
   if(failure)throw failure.reason;
 }},{process:processHandle,
   onResult:result=>{stopSignals();log(JSON.stringify({event:"shutdown",signal:result.signal,exit_code:result.exit_code,...(result.reason?{reason:result.reason,cleanup:cleanupCounts(runtime)}:{})}));}});
 const shutdown=Object.freeze({...installed,dispose:(...args)=>{stopSignals();return installed.dispose(...args);}});
 log(JSON.stringify({event:"started",mode:config.mode,port:config.port,max_sessions:config.maxSessions,
  ...(typeof sourceRevision==="string"&&/^[a-f0-9]{40}$/u.test(sourceRevision)?{source_revision:sourceRevision}:{})}));
 metrics.start();
 return Object.freeze({runtime:Object.freeze({...runtime,close(...args){
   metrics.stop();
   return runtime.close(...args);
 }}),shutdown});
}

function occupancy(runtime){
 try{
  const health=runtime.health(),cleanup=health?.cleanup,transport=cleanup?.transport;
  const counts={native_reservations:cleanup?.native_reservations,
   pending_native_preparation:cleanup?.pending_native_preparation,active_transports:transport?.active_transports,
   pending_allocations:transport?.pending_allocations,disposing:transport?.disposing,quarantined:transport?.quarantined,
   open_sockets:transport?.open_sockets};
  if(health.state==="RUNNING"&&Object.values(counts).every(value=>Number.isSafeInteger(value)&&value>=0))
   return {available:true,...counts};
 }catch{}
 return {available:false};
}

function checkoutRevision(){
 try{
  return execFileSync("git",["rev-parse","--verify","HEAD"],{cwd:new URL("../../",import.meta.url),
   encoding:"utf8",timeout:2000,stdio:["ignore","pipe","ignore"]}).trim();
 }catch{return undefined;}
}

// Aggregate, non-identifying cleanup counters for a shutdown that did not finish.
function cleanupCounts(runtime){
 try{
  const health=runtime?.health?.(),cleanup=health?.cleanup,count=value=>Number.isSafeInteger(value)?value:undefined;
  return {transport_complete:cleanup?.transport?.complete===true,native_reservations:count(cleanup?.native_reservations),
   pending_native_preparation:count(cleanup?.pending_native_preparation),
   controller_cleanup:["NOT_RUN","PENDING","ACKNOWLEDGED","INCOMPLETE","FAILED"].includes(health?.controller_cleanup)?health.controller_cleanup:undefined};
 }catch{return undefined;}
}

function parseArguments(argv){
 const names={"--config":"configPath","--target":"targetPath","--owner-secret-file":"ownerSecretPath","--members-file":"membersPath"},values={};
 for(let index=0;index<argv.length;index+=2){
   const key=names[argv[index]];
   if(!key||Object.hasOwn(values,key)||typeof argv[index+1]!=="string"||!argv[index+1])throw fail("INVALID_LAUNCHER_INPUT");
   values[key]=argv[index+1];
 }
 const keys=Object.keys(values).sort().join();
 if(keys!=="configPath,membersPath"&&keys!=="configPath,ownerSecretPath,targetPath")throw fail("INVALID_LAUNCHER_INPUT");
 return values;
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{const values=parseArguments(process.argv.slice(2));await (values.membersPath?startServiceLauncher({...values,sourceRevision:checkoutRevision()}):startLauncher(values));}
 catch(error){
   process.stderr.write(JSON.stringify({event:"startup_failed",code:typeof error?.code==="string"?error.code.slice(0,64):"STARTUP_FAILED",...(error?.configKey?{key:error.configKey}:{})})+"\n");
   process.exit(1);
 }
}
