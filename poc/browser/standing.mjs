// Four things that a caller takes for one: whether the command left, whether the page went anywhere, whether there is a screen, and whether
// its data is there. Each is said for itself, from what the call established and nothing else, with the one step that makes sense next.
const notSent=new Set(["BROWSER_BUSY","INVALID_INPUT","TARGET_NOT_FOUND","TARGET_AMBIGUOUS","STALE_REFERENCE","ELEMENT_NOT_ACTIONABLE","DIALOG_PENDING","HUMAN_CONTROL"]);
const undecided=new Set(["OUTCOME_UNVERIFIED","STILL_LOADING","SURFACE_NOT_OBSERVED","DEADLINE_REACHED"]);
const busyReasons=new Set(["page_busy","page_unresponsive","read_timeout"]);
const looks=new Set(["observe","ready"]);

export function standing(op,{status,data}){
 // Where the sign-in check could not finish the answer keeps its exact words.
 if(data?.reason==="credential_isolation_unavailable")return null;
 // The page stands somewhere, and it is not where it was asked to be: that is an answer, and nothing to wait for.
 const elsewhere=status==="SURFACE_NOT_OBSERVED"&&(typeof data?.url_after==="string"||data?.reason==="target_mismatch");
 const facts=data?.outcome_facts,acts=!looks.has(op),state=op==="ready"?data?.state:undefined;
 const moved=typeof facts?.url_before==="string"&&typeof facts?.url_after==="string"?facts.url_before!==facts.url_after:facts?.address_changed===true||data?.redirected===true?true:null;
 const fresh=typeof facts?.document_changed==="boolean"?facts.document_changed:data?.document_changed===true?true:null;
 const loading=facts?.loading===true||data?.reason==="document_loading"||status==="STILL_LOADING"&&!busyReasons.has(data?.reason);
 const told=undecided.has(status)||acts&&facts&&(loading||moved||fresh)||state!==undefined&&state!=="READY";
 if(!told)return null;
 const command=!acts?null:data?.effect==="none"||notSent.has(status)?"not_sent":facts?.dispatched===true||status==="OK"||elsewhere?"sent":"unknown";
 const pending=Array.isArray(data?.pending)?data.pending:null,level=data?.reached_level;
 const screen=busyReasons.has(data?.reason)?"busy":state==="READY"||["rendering","app_data","task_semantic"].includes(level)?"ready":
  loading||pending?.length||status==="SURFACE_NOT_OBSERVED"&&!elsewhere?"loading":facts?.loading===false?"ready":"unknown";
 const content=["app_data","task_semantic"].includes(level)?"settled":pending?.some(item=>["document","app_requests","loading_indicators"].includes(item))||loading?"loading":"unknown";
 const wait="wait with browser_ready for a word of what you expect";
 const next=command==="unknown"?"look at the page with browser_observe before you do it again: it may have been done":
  elsewhere?"this is not the page that was asked for: observe it and see where it is":
  command==="not_sent"?null:screen==="busy"?wait+": the page's own script holds it":
  screen==="loading"||content==="loading"?wait+(command==="sent"?"; do not repeat the command":"")+". What is empty now may still fill":
  command==="sent"&&(moved||fresh)?"observe the new page: references to the page before do not hold":
  command==="sent"&&status!=="OK"?"look at the page with browser_observe: the command was sent":null;
 return {...(command?{command}:{}),...(acts?{address:moved===null?"unknown":moved?"changed":"same",document:fresh===null?"unknown":fresh?"new":"same"}:{}),
  screen,data:content,...(next?{next}:{})};
}
/** The answer with its standing, where there is something to say. */
export function withStanding(op,result){
 const progress=result&&typeof result==="object"?standing(op,result):null;
 return progress?{...result,data:{...result.data,progress}}:result;
}
