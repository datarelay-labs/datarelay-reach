// Bounded, per-binding relay evidence. Only fixed public route labels or
// ephemeral keyed aliases leave the relay. No URL, query, body or identity.
import {randomBytes} from "node:crypto";
import {createRequestPathLabel,isRequestPathLabel} from "./request_path_label.mjs";
import {classifyRequest} from "./effect_gate.mjs";

const modes=new Set(["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI","CLEANUP","CLOSED","UNKNOWN"]);
const methods=new Set(["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","OTHER"]);
const destinations=new Set(["document","iframe","frame","empty","script","style","font","image","audio","video","track","manifest","other"]);
const categories=new Set(["navigation","render","read","effect"]);
const reasons=new Map([["policy",new Set(["denied"])],["upstream",new Set(["http"])],
 ["relay",new Set(["attachment","redirect","download","transport","file_too_large","file_quota","deadline","connection_reset","tls_verification","dns_failed","connection_refused","unreachable","upstream_closed","blocked"])]]);
// What kind of answer an upstream refusal was, told from its content type alone: one fixed word, nothing it contained.
const replies=new Set(["json","html","text","empty","other"]);
export const replyKind=contentType=>{
 if(typeof contentType!=="string"||contentType==="")return "empty";
 const type=contentType.split(";",1)[0].trim().toLowerCase();
 return /(^|[/+])json$/u.test(type)?"json":type==="text/html"||type==="application/xhtml+xml"?"html":type.startsWith("text/")?"text":"other";
};
const hex=value=>typeof value==="string"&&/^[a-f0-9]{24}$/u.test(value);
const status=value=>Number.isInteger(value)&&value>=100&&value<=599;

// Keep the validated copy private so forwarders cannot reintroduce unvalidated route text.
const recorded=new WeakMap();
export function sanitizeRequestDiagnostic(event,{validPath=isRequestPathLabel,validShape=()=>false}={}){
 const validated=recorded.get(event);
 if(validated)return {...validated};
 if(!hex(event?.binding)||!modes.has(event.mode)||!methods.has(event.method)||!destinations.has(event.destination)||
    !categories.has(event.category)||!validPath(event.path)||!reasons.get(event.source)?.has(event.reason)||
    !status(event.status)||!Number.isSafeInteger(event.ms)||event.ms<0||
    (event.upstream_status!==undefined&&!status(event.upstream_status))||
    (event.shape!==undefined&&!validShape(event.shape)))return null;
 return {event:"browser_request",binding:event.binding,mode:event.mode,method:event.method,path:event.path,
  category:event.category,destination:event.destination,source:event.source,reason:event.reason,status:event.status,ms:event.ms,
  ...(event.upstream_status===undefined?{}:{upstream_status:event.upstream_status}),
  ...(event.shape===undefined?{}:{shape:event.shape}),
  ...(replies.has(event.reply)?{reply:event.reply}:{})};
}

export function createRequestDiagnostics(emit,{successLimit=64,errorLimit=128,onFailure=null,onLoginResourceError=null,labelPath=createRequestPathLabel(),routeShape=()=>null,validPath=isRequestPathLabel,validShape=()=>false}={}){
 const binding=randomBytes(12).toString("hex"),seen=new Set();
 // Reserve a separate fixed budget for each phase: pre-login resources cannot
 // exhaust the evidence for authenticated initialization or hand-back.
 const counts=new Map();
 return ({request,mode,source,reason,status:code,upstream_status,reply,ms})=>{
  if(typeof emit!=="function"&&typeof onFailure!=="function")return;
  try{
   const label=labelPath(request.url.pathname);
   const shape=routeShape(request.url.pathname);
   const event={kind:"browser_request",binding,mode:modes.has(mode)?mode:"UNKNOWN",
    method:methods.has(request.method)?request.method:"OTHER",path:label,
    category:classifyRequest(request),destination:destinations.has(request.fetchDest)?request.fetchDest:"other",
    source,reason,status:code,ms:Math.max(0,Math.round(ms)),upstream_status,
    ...(shape===null?{}:{shape}),...(replies.has(reply)?{reply}:{})};
   const validated=sanitizeRequestDiagnostic(event,{validPath,validShape});
   if(!validated)return;
   // Not subject to journal deduplication: a repeated login-resource 5xx must stay visible to recovery.
   if(event.mode==="HUMAN"&&source==="upstream"&&code>=500&&["document","script"].includes(event.destination))
     try{onLoginResourceError?.();}catch{}
   const failed=source!=="upstream"||code>=400;
   // Readiness receives a bounded, private stream of actual failures, independent
   // of the journal's deduplication or exhausted logging quota.
   // The record names which request failed in the same words the journal uses (method, destination, the keyed route alias or fixed
   // public route, and a route shape where the site has a vocabulary for one), never a URL, query or identity: the alias
   // is the one the relay's own journal line carries, so the two can be matched.
   if(code>=400)try{
     onFailure?.({mode:event.mode,source:event.source,status:code,category:event.category,method:event.method,
       destination:event.destination,path:event.path,ms:event.ms,...(shape===null?{}:{shape}),...(replies.has(reply)?{reply}:{})});
   }catch{}
   if(typeof emit!=="function")return;
   const phase=counts.get(event.mode)??{successes:0,errors:0};
   if(failed?phase.errors>=errorLimit:phase.successes>=successLimit)return;
   const signature=JSON.stringify([event.mode,event.method,event.path,event.category,event.destination,source,reason,code,upstream_status,replies.has(reply)?reply:null]);
   if(seen.has(signature))return;
   seen.add(signature);
   if(failed)phase.errors++;else phase.successes++;
   counts.set(event.mode,phase);
   recorded.set(event,validated);
   emit(event);
  }catch{}
 };
}
