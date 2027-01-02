// Private SOC read descriptors. Existing reviewed native routes only.
import {isDeepStrictEqual} from "node:util";
import {createNativeRegistry} from "./registry.mjs";
const obj=(properties,required=Object.keys(properties))=>({type:"object",properties,required,additionalProperties:false});
const id={type:"string",pattern:"^[A-Za-z0-9_-]{1,128}$"};
// The dated name of a tenant, or the index of the product behind it. That one names no tenant: the record read from it has to.
const index={type:"string",pattern:"^(?:aella-ser-[a-z0-9_.-]{1,123}|stellar-index-v1-ser-[A-Za-z0-9_-]{1,160}-[0-9]{4}\\.[0-9]{2}\\.[0-9]{2}-[0-9]{1,9})$"};
const backingSer=index=>typeof index==="string"&&/^stellar-index-v1-ser-[A-Za-z0-9_-]{1,160}-\d{4}\.\d{2}\.\d{2}-\d{1,9}$/.test(index);
const serId={type:"string",maxLength:230,pattern:"^(?:[A-Za-z0-9_=-]{1,230}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[0-9]{13}-[A-Za-z0-9+/]{1,180}={0,2})$"};
export const validSerReference=(id,index)=>{
  if(backingSer(index))return typeof id==="string"&&/^[A-Za-z0-9_=-]{1,230}$/.test(id);
  if(typeof id!=="string"||typeof index!=="string"||!/^aella-ser-[a-z0-9_.-]{1,123}$/.test(index))return false;
  const prefix=/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[0-9]{13}-/.exec(id);
  if(prefix)return id===prefix[0]+btoa(index);
  return /^[A-Za-z0-9_-]{1,128}$/.test(id);
};
const ref=obj({id:serId,index});
const assetId={type:"string",pattern:"^[A-Za-z0-9:._-]{1,200}$"};
const assetContext=obj({id:assetId,tags:{type:"array",maxItems:100,items:{type:"string",minLength:1,maxLength:256}},selected_tenant_id:id,tenantid:id,execution_authority:{const:"unverified"},completeness:{const:"unverified"}});
const time={type:"integer",minimum:0,maximum:Number.MAX_SAFE_INTEGER};
const number={type:"number",minimum:-Number.MAX_SAFE_INTEGER,maximum:Number.MAX_SAFE_INTEGER};
const name={type:"string",minLength:1,maxLength:256};
const state={enum:["New","In Progress","Escalated","Resolved","Cancelled"]};
const severity={enum:["Low","Medium","High","Critical"]};
const unknown={const:"unverified"};
const window={start:time,end:time,min_score:{type:"number",minimum:0,maximum:100}};
const page={...window,limit:{type:"integer",minimum:1,maximum:50},offset:{type:"integer",minimum:0,maximum:499}};
const windowOutput={window_start:time,window_end:time,completeness:unknown};
const event=obj({timestamp:time,event_name:name,event_type:name,score:number,severity:number,alert:ref},["timestamp"]);
const caseRow=obj({_id:id,name,status:state,severity,score:number,created_at:time});
const caseDetail=obj({id,cust_id:id,status:state,severity,alert_count:time,related_alert:ref},["id","cust_id","status","severity","alert_count"]);
const selectedOrganization={enum:["matched","not_returned"]};
const selectedCaseRow=obj({...caseRow.properties,case_number:{type:["integer","null"],minimum:0,maximum:Number.MAX_SAFE_INTEGER},cust_id:id,organization_evidence:selectedOrganization});
const selectedCaseDetail=obj({id,cust_id:id,status:state,severity,alert_count:time,
 selected_tenant_id:id,organization_evidence:selectedOrganization,execution_authority:unknown,related_alert:ref},
 ["id","cust_id","status","severity","alert_count","selected_tenant_id","organization_evidence","execution_authority"]);
const caseOffset={...time,maximum:100000};
const caseBounds={from_created_at:time,to_created_at:time};
export function validCasePageInput(a){
 const from=Object.hasOwn(a,"from_created_at"),to=Object.hasOwn(a,"to_created_at");
 return from===to&&(from||!Object.hasOwn(a,"offset")||a.offset===0)&&(!from||(Number.isSafeInteger(a.from_created_at)&&Number.isSafeInteger(a.to_created_at)&&
   a.from_created_at>=0&&a.from_created_at<=a.to_created_at&&a.to_created_at-a.from_created_at<=31*86400000&&
   a.to_created_at<=Date.now()+60000))&&(!Object.hasOwn(a,"offset")||(Number.isSafeInteger(a.offset)&&a.offset>=0&&a.offset<=100000));
}
export function validCasePage(a,d){
 const w=d.window,n=d.items?.length,next=d.offset+n,more=next<d.total;
 return w&&Object.getPrototypeOf(w)===Object.prototype&&Reflect.ownKeys(w).length===3&&
   Object.hasOwn(w,"from_created_at")&&Object.hasOwn(w,"to_created_at")&&validCasePageInput(w)&&
   (a.from_created_at===undefined?d.offset===0&&w.defaulted===true&&w.to_created_at-w.from_created_at===86400000:
    w.defaulted===false&&w.from_created_at===a.from_created_at&&w.to_created_at===a.to_created_at)&&
   Array.isArray(d.items)&&d.items.every((row,i)=>Number.isSafeInteger(row?.created_at)&&
     row.created_at>=w.from_created_at&&row.created_at<=(i?d.items[i-1].created_at:w.to_created_at))&&
   d.offset===(a.offset??0)&&Number.isSafeInteger(d.total)&&d.total>=next&&(n>0||d.total===0)&&
   d.has_more===more&&(more?d.next_offset===next:!Object.hasOwn(d,"next_offset"))&&
   d.coverage==="tenant_filtered_window"&&d.completeness==="unverified"&&
   d.pagination==="unstable_snapshot"&&d.snapshot==="non_atomic";
}
const caseListFields={selected_tenant_id:id,items:{type:"array",maxItems:50,items:selectedCaseRow},
 observed_count:{...time,maximum:50},total:time,offset:caseOffset,window:obj({...caseBounds,defaulted:{type:"boolean"}}),
 has_more:{type:"boolean"},coverage:{const:"tenant_filtered_window"},completeness:unknown,
 pagination:{const:"unstable_snapshot"},snapshot:{const:"non_atomic"},execution_authority:unknown};
const selectedCaseList=obj({...caseListFields,next_offset:time},Object.keys(caseListFields));
// One page of a tenant's Alerts, newest first.
export const alertSpan=31*86400000;
const alertRow=obj({timestamp:time,tenantid:id,alert:ref,name,event_name:name,status:name,event_score:number,score:number,severity:number,fidelity:number,hidden_by_verdict:{const:true}},["timestamp","tenantid"]);
const alertListInput=obj({selected_tenant_id:id,start:time,end:time,limit:page.limit,offset:{type:"integer",minimum:0,maximum:9999},min_score:window.min_score},
 ["selected_tenant_id","start","end","limit","offset"]);
const alertListFields={selected_tenant_id:id,items:{type:"array",maxItems:50,items:alertRow},window:obj({start:time,end:time}),
 offset:alertListInput.properties.offset,limit:page.limit,total:time,total_is_exact:{type:"boolean"},has_more:{type:"boolean"},order:{const:"timestamp_desc"},
 pagination:{const:"unstable_snapshot"},completeness:unknown,execution_authority:unknown};
const alertList=obj({...alertListFields,next_offset:time},Object.keys(alertListFields));
// What a person sees of an Alert at one look. `event_score` is the score the product's screens show; `score` is the one the
// detection gave the raw event. They can differ, so neither is ever given under the other's name.
const party=obj({ip:name,host:name,port:number},[]);
const alertFacts=obj({name,event_name:name,status:name,verdict:name,event_score:number,score:number,severity:number,fidelity:number,
 source:party,destination:party,host:party},[]);
const alertDetail=obj({id:serId,index,timestamp:time,score:number,severity:number},["id","index","timestamp"]);
// Explicit private, bounded relationship snapshot. Count agreement is not
// proof of atomic or exhaustive upstream pagination.
const relationRevision={type:"string",pattern:"^[a-f0-9]{64}$"};
const caseAlertsInput=obj({selected_tenant_id:id,id,offset:{...time,maximum:999},expected_revision:relationRevision,include_source:{const:true}},["selected_tenant_id","id"]);
const eventPage=obj({...windowOutput,items:{type:"array",maxItems:50,items:event},offset:page.offset,limit:page.limit,pagination:{const:"unstable_snapshot"}});
const selectedEvent=obj({...event.properties,tenantid:id},["timestamp","tenantid"]);
const selectedEventPage=obj({...eventPage.properties,items:{type:"array",maxItems:50,items:selectedEvent},selected_tenant_id:id,execution_authority:unknown});
const selectedAlertDetail=obj({...alertDetail.properties,facts:alertFacts,selected_tenant_id:id,tenantid:id,execution_authority:unknown,
 source:{type:"object"},source_fidelity:{const:"native_json"}},
 ["id","index","timestamp","selected_tenant_id","tenantid","execution_authority"]);
// The event an Alert was made from: its body as the product has it, or by name what kept it from being read.
const originalPlace={index:{type:"string",minLength:1,maxLength:256},id:{type:"string",pattern:"^[A-Za-z0-9_=-]{1,230}$"}};
export const originalReasons=Object.freeze(["alert_names_no_original","alert_joins_several_events","alert_names_half_of_the_place","place_in_an_unknown_form",
 "index_family_not_supported","place_names_another_tenant","the_product_refused_the_record","the_product_no_longer_has_the_record",
 "the_product_did_not_answer_in_time","the_product_answered_in_another_form","the_product_answered_from_another_place","record_belongs_to_another_tenant","larger_than_one_record_may_be"]);
const originalEvent={oneOf:[
 obj({state:{const:"read"},...originalPlace,record_family:{enum:["traffic","idps","syslog","windows_event","sensor"]},tenantid:id,source:{type:"object"},
  read_from:{type:"string",pattern:"^[A-Za-z0-9._-]{1,256}$"},former_index:{type:"string",pattern:"^[A-Za-z0-9._-]{1,256}$"}},
  ["state","index","id","record_family","tenantid","source"]),
 obj({state:{const:"not_read"},reason:{enum:originalReasons},...originalPlace},["state","reason"])]};
const alertWithOriginal=obj({...selectedAlertDetail.properties,original_event:originalEvent},selectedAlertDetail.required);
const caseAlert=obj({...alertWithOriginal.properties,original_record:obj({
 orig_id:{type:"string",pattern:"^[A-Za-z0-9_=-]{1,230}$"},
 orig_index:{type:"string",pattern:"^aella-(syslog|adr|maltrace)-[0-9]{4}\\.[0-9]{2}\\.[0-9]{2}-[A-Za-z0-9_-]{1,128}$"},
 found:{const:true},tenantid:id})},selectedAlertDetail.required);
// An Alert the Case names and that could not be read, with what kept it. It never counts as one that was read.
export const unreadReasons=Object.freeze(["place_in_an_unknown_form","place_names_another_tenant","the_product_no_longer_has_the_record"]);
const place={type:"string",minLength:1,maxLength:256};
const selectedCaseAlerts=obj({...selectedCaseDetail.properties,
 associated_alerts:{type:"array",maxItems:20,items:caseAlert},
 unread_alerts:{type:"array",minItems:1,maxItems:20,items:obj({id:place,index:place,reason:{enum:unreadReasons}})},
 observed_association_count:{...time,maximum:1000},
 association_coverage:{enum:["count_matched","partial"]},offset:{...time,maximum:999},relation_revision:relationRevision,next_offset:{type:["integer","null"],minimum:1,maximum:999},
 snapshot:{const:"non_atomic"},completeness:unknown},
 [...selectedCaseDetail.required,"associated_alerts","observed_association_count","association_coverage","offset","relation_revision","next_offset","snapshot","completeness"]);
const selectedCaseInventory=obj({selected_tenant_id:id,id,relation_revision:relationRevision,
 pages:{type:"array",minItems:1,maxItems:50,items:selectedCaseAlerts},
 verified_alert_count:{...time,maximum:1000},reported_alert_count:time,observed_association_count:{...time,maximum:1000},
 unread_alert_count:{...time,minimum:1,maximum:1000},
 association_coverage:{enum:["count_matched","partial"]},snapshot:{const:"non_atomic"},completeness:unknown,execution_authority:unknown},
 ["selected_tenant_id","id","relation_revision","pages","verified_alert_count","reported_alert_count","observed_association_count","association_coverage","snapshot","completeness","execution_authority"]);
const timeline=obj({...windowOutput,items:{type:"array",maxItems:61,items:obj({minute_start:time,event_count:{...time,minimum:1}})}});
const investigation=obj({case:caseDetail,alert:alertDetail,events:eventPage,timeline,relationship:{const:"observed"},snapshot:{const:"non_atomic"},completeness:unknown});
const collection=obj({...windowOutput,items:{type:"array",maxItems:500,items:event},
 collected:{...time,maximum:500},pages:{type:"integer",minimum:1,maximum:10},
 duplicates:{...time,maximum:499},unkeyed:{...time,maximum:500},
 coverage:{enum:["partial","unverified"]},reason:{enum:["page_limit","coverage_unproven"]},
 pagination:{const:"unstable_snapshot"},timeline});

// The selected path counts retained rows, not an upstream aggregate whose
// tenant membership cannot independently be established.
const selectedCollection=obj({...collection.properties,items:{type:"array",maxItems:500,items:selectedEvent},
 selected_tenant_id:id,execution_authority:unknown,timeline_basis:{const:"retained_rows"}});

const selectedInvestigation=obj({selected_tenant_id:id,case:selectedCaseDetail,alert:selectedAlertDetail,collection:selectedCollection,
 relationship:{const:"observed"},snapshot:{const:"non_atomic"},completeness:unknown,execution_authority:unknown});

// Report boundaries are half-open and minute-aligned. Each leaf uses the
// existing inclusive native time filter, with no overlapping millisecond.
const reportArgs=obj({start:time,end_exclusive:time,min_score:window.min_score},["start","end_exclusive"]);
const reportCount={...time,maximum:2000};
const reportSummary=obj({rows_received:reportCount,rows_retained:reportCount,duplicates:reportCount,
 unkeyed:reportCount,pages:{...time,maximum:40},limited_windows:{...time,maximum:4},
 scored:reportCount,untyped:reportCount,other_typed:reportCount,
 event_types:{type:"array",maxItems:10,items:obj({event_type:name,count:{...reportCount,minimum:1}})},
 observed_histogram_sum:{type:"string",pattern:"^(0|[1-9][0-9]{0,18})$"}});
const reportData=obj({start:time,end_exclusive:time,min_score:window.min_score,
 windows:{type:"array",minItems:1,maxItems:4,items:collection},summary:reportSummary,
 coverage:{enum:["partial","unverified"]},snapshot:{const:"non_atomic"},completeness:unknown},
 ["start","end_exclusive","windows","summary","coverage","snapshot","completeness"]);
const selectedReportArgs=obj({...reportArgs.properties,selected_tenant_id:id},[...reportArgs.required,"selected_tenant_id"]);
const selectedReportData=obj({...reportData.properties,windows:{type:"array",minItems:1,maxItems:4,items:selectedCollection},
 selected_tenant_id:id,execution_authority:unknown,timeline_basis:{const:"retained_rows"}},[...reportData.required,"selected_tenant_id","execution_authority","timeline_basis"]);
const casePageInput={
 ...obj({selected_tenant_id:id,...caseBounds,offset:caseOffset},["selected_tenant_id"]),
 dependencies:{from_created_at:["to_created_at"],to_created_at:["from_created_at"]},
 anyOf:[{properties:{offset:{const:0}}},{required:["from_created_at","to_created_at"]}]
};
const spec=(operation_id,summary,parameters,data)=>({operation:{operation_id,summary,area:"soc",effect:"read",risk_class:"ordinary_read",native_auth_required:true},parameters,result_schema:obj({status:{const:"OK"},data})});
export const socReadRegistry=createNativeRegistry([
 spec("internal.soc.selected_cases","Read a selected tenant case page in a bounded creation window. For each next page, copy from_created_at and to_created_at from the first response's window and send both with offset = next_offset. A nonzero offset requires both bounds. Completeness is always unverified (pagination=unstable_snapshot, snapshot=non_atomic). has_more=false means only that the offset reached the upstream-reported total at read time. Upstream does not guarantee order within equal created_at values. De-duplicate by _id. Neither a repeat nor the last page proves that no Case is missing. To sample a real tenant, read at least two pages in a fixed window. Build a reference ID set from disjoint sub-windows covering it, each with reported total <= 50 in one page. Check duplicates and diff ID sets for omissions. This sample gives no guarantee.",casePageInput,selectedCaseList),
 spec("internal.soc.selected_case","Read exact selected tenant case summary",obj({selected_tenant_id:id,id,alert:ref},["selected_tenant_id","id"]),selectedCaseDetail),
 spec("internal.soc.selected_case_inventory","Collect all bounded observed case association pages with one pinned relation revision",obj({selected_tenant_id:id,id}),selectedCaseInventory),
 spec("internal.soc.selected_case_alerts","Collect bounded verified associated alerts from an exact selected case",caseAlertsInput,selectedCaseAlerts),
 spec("internal.soc.selected_events","Read bounded events using explicit roster selection and row scope",obj({...page,selected_tenant_id:id},["start","end","limit","offset","selected_tenant_id"]),selectedEventPage),
 spec("internal.soc.selected_alerts","List the Alerts of an explicit selected tenant in a bounded window, newest first",alertListInput,alertList),
 spec("internal.soc.selected_alert","Read exact SER reference in an explicit selected tenant, optionally including its bounded native JSON source",obj({id:serId,index,selected_tenant_id:id,include_source:{const:true}},["id","index","selected_tenant_id"]),alertWithOriginal),
 // The sources an analysis cites are read again before anything is written about them. Six exact references per read.
 spec("internal.soc.selected_alert_sources","Read a few exact SER references with their bounded native JSON source in an explicit selected tenant",
   obj({selected_tenant_id:id,alerts:{type:"array",minItems:1,maxItems:6,items:ref}}),
   obj({selected_tenant_id:id,items:{type:"array",minItems:1,maxItems:6,items:selectedAlertDetail}})),
 spec("internal.soc.selected_asset_context","Read exact asset tags within verified tenant scope, without claiming an event relationship",obj({id:assetId,selected_tenant_id:id}),assetContext),
 spec("internal.soc.selected_collection","Collect bounded selected event pages and derive a retained-row timeline",obj({...window,selected_tenant_id:id},["start","end","selected_tenant_id"]),selectedCollection),
 spec("internal.soc.selected_investigation","Investigate an observed selected case-alert relationship with bounded event evidence",
   obj({selected_tenant_id:id,case_id:id,alert:ref,...window,include_source:{const:true}},["selected_tenant_id","case_id","alert","start","end"]),selectedInvestigation),
 spec("internal.soc.selected_report","Report disjoint selected historical windows from retained row evidence",selectedReportArgs,selectedReportData),
 spec("case.list","List observed cases in the bound tenant",obj({}),obj({items:{type:"array",maxItems:50,items:caseRow},observed_count:{...time,maximum:50},completeness:unknown})),
 spec("case.detail","Read one bound-tenant case and optional verified alert relation",obj({id,alert:ref},["id"]),caseDetail),
 spec("alert.detail","Read an exact bound-tenant SER reference",ref,alertDetail),
 spec("event.search","Read a bounded native event page",obj(page,["start","end","limit","offset"]),eventPage),
 spec("event.count_by_minute","Read bounded native event counts",obj(window,["start","end"]),timeline),
 spec("internal.soc.event_collection","Collect bounded tenant event pages and independent minute counts",obj(window,["start","end"]),collection),
 spec("internal.soc.event_report","Collect disjoint historical windows with observed event-type statistics",reportArgs,reportData),
 spec("internal.soc.investigation","Collect a witnessed case-alert relation and bounded tenant event context",obj({case_id:id,alert:ref,...window,limit:page.limit},["case_id","alert","start","end","limit"]),investigation)
],[]);
const sameRef=(a,b)=>a?.id===b?.id&&a?.index===b?.index;
const safeText=x=>typeof x==="string"&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
const validWindow=a=>a.end>a.start&&a.end-a.start<=3600000&&a.end<=Date.now();
const validReport=a=>a.start%60000===0&&a.end_exclusive%60000===0&&a.end_exclusive>a.start&&
 a.end_exclusive-a.start<=14400000&&a.end_exclusive<=Date.now();
export function reportWindows(a){
 const result=[];
 for(let start=a.start;start<a.end_exclusive;){
  const end=Math.min(start+3600000,a.end_exclusive)-1;
  result.push({start,end,...(Object.hasOwn(a,"min_score")?{min_score:a.min_score}:{})});
  start=end+1;
 }
 return result;
}
// A saturated selected window may be replaced by its two exact half-open
// children. Keep the original four-leaf/2000-row result budget, even when
// the requested time range is short. Legacy tenant-bound reports are unchanged.
export function splitReportWindow(a){
 const span=a.end-a.start+1;
 if(span<4)return null; // native inclusive filters require start < end
 const mid=a.start+Math.floor(span/2);
 return [{...a,end:mid-1},{...a,start:mid}];
}
function selectedReportWindows(a,windows){
 if(windows.length<1||windows.length>4)return null;
 let i=0;
 const leaves=[];
 const visit=w=>{
  const row=windows[i];
  if(!row||row.window_start!==w.start||row.window_end>w.end)return false;
  if(row.window_end===w.end){leaves.push(w);i++;return true;}
  const children=splitReportWindow(w);
  return children!==null&&visit(children[0])&&visit(children[1]);
 };
 return reportWindows(a).every(visit)&&i===windows.length?leaves:null;
}
// Called only on validated leaf outputs. Retain the underlying evidence so the
// independent Core validator can recompute statistics, not trust a summary.
export function retainedTimeline(a,items){
 const buckets=new Map();
 for(const row of items){
  const key=Math.floor(row.timestamp/60000)*60000;
  buckets.set(key,(buckets.get(key)??0)+1);
 }
 return {items:[...buckets].sort((a,b)=>a[0]-b[0]).map(([minute_start,event_count])=>({minute_start,event_count})),
  window_start:a.start,window_end:a.end,completeness:"unverified"};
}
export function summarizeEventWindows(windows){
 const seen=new Set(),types=new Map();
 let rows_received=0,rows_retained=0,duplicates=0,unkeyed=0,pages=0,limited_windows=0,scored=0,untyped=0,histogram=0n;
 for(const w of windows){
  rows_received+=w.collected+w.duplicates;rows_retained+=w.collected;duplicates+=w.duplicates;
  unkeyed+=w.unkeyed;pages+=w.pages;limited_windows+=Number(w.coverage==="partial");
  for(const row of w.items){
   if(row.alert){const key=row.alert.index+"/"+row.alert.id;if(seen.has(key))return null;seen.add(key);}
   if(Object.hasOwn(row,"score"))scored++;
   if(Object.hasOwn(row,"event_type"))types.set(row.event_type,(types.get(row.event_type)??0)+1);
   else untyped++;
  }
  for(const b of w.timeline.items)histogram+=BigInt(b.event_count);
 }
 const sorted=[...types].sort((a,b)=>b[1]-a[1]||Buffer.compare(Buffer.from(a[0]),Buffer.from(b[0])));
 const event_types=sorted.slice(0,10).map(([event_type,count])=>({event_type,count}));
 const other_typed=sorted.slice(10).reduce((n,[,count])=>n+count,0);
 return {rows_received,rows_retained,duplicates,unkeyed,pages,limited_windows,scored,untyped,other_typed,event_types,observed_histogram_sum:String(histogram)};
}
const exactWindow=(a,d)=>d.window_start===a.start&&d.window_end===a.end;
const detail=(a,d)=>d.id===a.id&&(a.alert?sameRef(d.related_alert,a.alert)&&validSerReference(a.alert.id,a.alert.index)&&d.alert_count>0:!Object.hasOwn(d,"related_alert"));
const alert=(a,d)=>sameRef(a,d)&&validSerReference(d.id,d.index);
const eventRows=(a,rows)=>{
 const refs=new Set();let previous=a.end;
 return rows.every(row=>{
  if(row.timestamp<a.start||row.timestamp>previous||
     (a.min_score!==undefined&&(!(row.score>=a.min_score)))||
     ["event_name","event_type"].some(k=>Object.hasOwn(row,k)&&!safeText(row[k])))return false;
  previous=row.timestamp;
  if(row.alert){if(!validSerReference(row.alert.id,row.alert.index))return false;const key=row.alert.index+"/"+row.alert.id;if(refs.has(key))return false;refs.add(key);}
  return true;
 });
};
const events=(a,d)=>exactWindow(a,d)&&d.offset===a.offset&&d.limit===a.limit&&d.items.length<=a.limit&&eventRows(a,d.items);
const counts=(a,d)=>{
 let prev=Math.floor(a.start/60000)*60000-60000;
 return exactWindow(a,d)&&d.items.every(row=>{
  if(row.minute_start<=prev||row.minute_start%60000!==0||row.minute_start>Math.floor(a.end/60000)*60000)return false;
  prev=row.minute_start;return true;
 });
};
const collectedEvents=(a,d)=>{
 const received=d.collected+d.duplicates;
 return exactWindow(a,d)&&d.collected===d.items.length&&d.unkeyed===d.items.filter(row=>!row.alert).length&&
  (d.duplicates===0||d.collected>d.unkeyed)&&eventRows(a,d.items)&&counts(a,d.timeline)&&
  (d.coverage==="partial"?d.reason==="page_limit"&&d.pages===10&&received===500:
    d.reason==="coverage_unproven"&&received>=(d.pages-1)*50&&received<d.pages*50);
};
const selectedCollectionValid=(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&collectedEvents(a,d)&&
 d.items.every(r=>r.tenantid===a.selected_tenant_id)&&isDeepStrictEqual(d.timeline,retainedTimeline(a,d.items));
const selectedCaseValid=(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&d.cust_id===a.selected_tenant_id&&detail(a,d);
/** The words and numbers of `alertFacts`, each optional and nothing else. */
export function validAlertFacts(f){
 const plain=v=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype;
 const words=v=>typeof v==="string"&&v.length>0&&v.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
 const count=v=>Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER;
 const side=v=>plain(v)&&Object.entries(v).every(([k,x])=>k==="port"?count(x):["ip","host"].includes(k)&&words(x));
 return plain(f)&&Object.entries(f).every(([k,v])=>["name","event_name","status","verdict"].includes(k)?words(v):
  ["event_score","score","severity","fidelity"].includes(k)?count(v):["source","destination","host"].includes(k)&&side(v));
}
function sourceValid(a,d){
 if(Object.hasOwn(d,"facts")&&(a.include_source===true||!validAlertFacts(d.facts)))return false;
 if(a.include_source!==true)return !Object.hasOwn(d,"source")&&!Object.hasOwn(d,"source_fidelity");
 const s=d.source;
 if(!s||Object.getPrototypeOf(s)!==Object.prototype||d.source_fidelity!=="native_json"||
  s.tenantid!==d.tenantid||s.timestamp!==d.timestamp||
  ["score","severity"].some(k=>Object.hasOwn(s,k)!==Object.hasOwn(d,k)||s[k]!==d[k]))return false;
 let nodes=0;
 const bounded=(v,depth=0)=>{
  if(++nodes>16384||depth>32)return false;
  if(v===null||typeof v==="string"||typeof v==="boolean")return true;
  if(typeof v==="number")return Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER;
  if(Array.isArray(v))return v.every(x=>bounded(x,depth+1));
  return v&&Object.getPrototypeOf(v)===Object.prototype&&Object.values(v).every(x=>bounded(x,depth+1));
 };
 return bounded(s)&&Buffer.byteLength(JSON.stringify(s))<=131072;
}
const originalEventValid=(a,d)=>{
 if(!Object.hasOwn(d,"original_event"))return true;
 const e=d.original_event,s=d.source;
 if(a.include_source!==true||!s)return false;
 // A place is only ever the one the Alert itself names, and a body is only ever of the tenant that was asked for.
 if(Object.hasOwn(e,"index")!==Object.hasOwn(e,"id")||Object.hasOwn(e,"index")&&(e.index!==s.orig_index||e.id!==s.orig_id))return false;
 // A record that has an old name for its place says which, and from where of the product it came instead.
 const family=/^aella-([a-z]+)-/.exec(e.index)?.[1],renamed=family!==undefined&&e.state==="read"&&e.source.stellar_index_id!==e.index;
 if(renamed?typeof e.former_index!=="string"||e.former_index!==e.source.stellar_index_id||
   e.read_from!==e.index&&!new RegExp("^stellar-index-v1-"+family+"-[A-Za-z0-9_-]{1,160}-\\d{4}\\.\\d{2}\\.\\d{2}-\\d{1,9}$").test(e.read_from):
   Object.hasOwn(e,"former_index")||Object.hasOwn(e,"read_from"))return false;
 return e.state!=="read"||e.source.tenantid===a.selected_tenant_id&&e.tenantid===a.selected_tenant_id&&
  Buffer.byteLength(JSON.stringify(e.source))<=131072;
};
const selectedAlertValid=(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&d.tenantid===a.selected_tenant_id&&alert(a,d)&&sourceValid(a,d)&&originalEventValid(a,d);
export function selectedCaseAlertsValid(a,d){
 const exact=(value,required,optional=[])=>value&&typeof value==="object"&&!Array.isArray(value)&&
   required.every(k=>Object.hasOwn(value,k))&&Object.keys(value).every(k=>required.includes(k)||optional.includes(k));
 const unread=d?.unread_alerts??[],named=(d?.associated_alerts?.length??0)+unread.length;
 if(!exact(d,["id","cust_id","status","severity","alert_count","selected_tenant_id","organization_evidence","execution_authority",
     "associated_alerts","observed_association_count","association_coverage","offset","relation_revision","next_offset","snapshot","completeness"],a.include_source===true?[]:["unread_alerts"])||
    !["matched","not_returned"].includes(d.organization_evidence)||d.execution_authority!=="unverified"||
    !state.enum.includes(d.status)||!severity.enum.includes(d.severity)||!Number.isSafeInteger(d.alert_count)||d.alert_count<0||
    !selectedCaseValid(a,d)||d.snapshot!=="non_atomic"||d.completeness!=="unverified"||
    !Array.isArray(d.associated_alerts)||!Number.isSafeInteger(d.observed_association_count)||
    d.observed_association_count<0||d.observed_association_count>1000||
    d.observed_association_count>d.alert_count||d.offset!==(a.offset??0)||
    (d.offset>0&&d.offset>=d.observed_association_count)||
    typeof d.relation_revision!=="string"||!/^[a-f0-9]{64}$/.test(d.relation_revision)||
    (a.expected_revision!==undefined&&d.relation_revision!==a.expected_revision)||
    Object.hasOwn(d,"unread_alerts")&&(!Array.isArray(d.unread_alerts)||!d.unread_alerts.length)||
    named!==Math.min(a.include_source===true?4:20,d.observed_association_count-d.offset)||
    d.next_offset!==(d.offset+named<d.observed_association_count?d.offset+named:null)||
    d.association_coverage!==(d.alert_count===d.associated_alerts.length?"count_matched":"partial"))return false;
 if(!unread.every((r,i)=>exact(r,["id","index","reason"])&&[r.id,r.index].every(v=>typeof v==="string"&&v&&v.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(v))&&
    unreadReasons.includes(r.reason)&&(i===0||unread[i-1].index+"/"+unread[i-1].id<r.index+"/"+r.id)&&
    !d.associated_alerts.some(a=>a?.id===r.id&&a?.index===r.index)))return false;
 let prior="";
 return d.associated_alerts.every(r=>{
  if(!exact(r,["id","index","timestamp","selected_tenant_id","tenantid","execution_authority"],["score","severity",...(a.include_source===true?["source","source_fidelity","original_record","original_event"]:["facts"])])||
     Object.hasOwn(r,"facts")&&!validAlertFacts(r.facts)||
     !validSerReference(r.id,r.index)||!Number.isSafeInteger(r.timestamp)||r.timestamp<0||
     r.execution_authority!=="unverified"||["score","severity"].some(k=>Object.hasOwn(r,k)&&
       (!Number.isFinite(r[k])||Math.abs(r[k])>Number.MAX_SAFE_INTEGER)))return false;
  if(Object.hasOwn(r,"original_record")){
   const proof=r.original_record,tenant=a.selected_tenant_id;
   if(!exact(proof,["orig_id","orig_index","found","tenantid"],[])||proof.found!==true||proof.tenantid!==tenant||
      proof.orig_id!==r.source?.orig_id||proof.orig_index!==r.source?.orig_index||
      ![r.id,proof.orig_id].every(v=>typeof v==="string"&&/^[A-Za-z0-9_=-]{1,230}$/.test(v))||
      !backingSer(r.index)&&/^aella-ser-\d{4}\.\d{2}\.\d{2}-([a-z0-9_-]+)$/.exec(r.index)?.[1]!==tenant||
      /^aella-(?:syslog|adr|maltrace)-\d{4}\.\d{2}\.\d{2}-([A-Za-z0-9_-]+)$/.exec(proof.orig_index)?.[1]!==tenant)return false;
  }
  const key=r.index+"/"+r.id;
  if(key<=prior||!selectedAlertValid({id:r.id,index:r.index,selected_tenant_id:a.selected_tenant_id,...(a.include_source===true?{include_source:true}:{})},r))return false;
  prior=key;return true;
 });
}
// Retain every underlying page for independent Core validation. A stable
// observed list is not proof of complete upstream source pagination.
export function summarizeCasePages(args,pages){
 if(!Array.isArray(pages)||pages.length<1||pages.length>50)return null;
 const first=pages[0];
 let offset=0,count=0,unread=0,prior="";
 for(let i=0;i<pages.length;i++){
  const page=pages[i];
  if(!selectedCaseAlertsValid({...args,...(i?{offset,expected_revision:first.relation_revision}:{})},page)||
     ["id","cust_id","selected_tenant_id","organization_evidence","status","severity","alert_count","observed_association_count","relation_revision"].some(k=>page[k]!==first[k]))return null;
  for(const r of page.associated_alerts){
   const key=r.index+"/"+r.id;
   if(key<=prior)return null;
   prior=key;count++;
  }
  unread+=page.unread_alerts?.length??0;
  if(i===pages.length-1){
   if(page.next_offset!==null||count+unread!==first.observed_association_count)return null;
  }else{
   if(page.next_offset===null)return null;
   offset=page.next_offset;
  }
 }
 return {...args,relation_revision:first.relation_revision,pages,verified_alert_count:count,
   reported_alert_count:first.alert_count,observed_association_count:first.observed_association_count,
   ...(unread?{unread_alert_count:unread}:{}),
   association_coverage:count===first.alert_count?"count_matched":"partial",snapshot:"non_atomic",
   completeness:"unverified",execution_authority:"unverified"};
}
const rule=(checkResult,checkInput=()=>true)=>Object.freeze({checkInput,checkResult});
const validSelection=a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase());
function reportValid(a,d,selected){
 const expected=selected?selectedReportWindows(a,d.windows):reportWindows(a);
 if(!expected||d.start!==a.start||d.end_exclusive!==a.end_exclusive||d.min_score!==a.min_score||
    expected.length!==d.windows.length||!d.windows.every((w,i)=>selected?
      selectedCollectionValid({...expected[i],selected_tenant_id:a.selected_tenant_id},w):collectedEvents(expected[i],w)))return false;
 const summary=summarizeEventWindows(d.windows);
 return summary!==null&&isDeepStrictEqual(summary,d.summary)&&d.coverage===(summary.limited_windows?"partial":"unverified");
}
export const socReadHandlers=Object.freeze({
 "internal.soc.selected_cases":rule((a,d)=>validCasePage(a,d)&&d.selected_tenant_id===a.selected_tenant_id&&d.observed_count===d.items.length&&
   new Set(d.items.map(r=>r._id)).size===d.items.length&&d.items.every(r=>r.cust_id===a.selected_tenant_id&&safeText(r.name)),a=>validSelection(a)&&validCasePageInput(a)),
 "internal.soc.selected_case":rule(selectedCaseValid,a=>validSelection(a)&&(!a.alert||validSerReference(a.alert.id,a.alert.index))),
 "internal.soc.selected_case_inventory":rule((a,d)=>isDeepStrictEqual(summarizeCasePages(a,d.pages),d),validSelection),
 "internal.soc.selected_case_alerts":rule(selectedCaseAlertsValid,a=>validSelection(a)&&
    Object.hasOwn(a,"offset")===Object.hasOwn(a,"expected_revision")&&
    (a.include_source===true?Object.hasOwn(a,"offset"):a.offset===undefined||a.offset>=1)),
 "internal.soc.selected_events":rule((a,d)=>d.selected_tenant_id===a.selected_tenant_id&&events(a,d)&&d.items.every(r=>r.tenantid===a.selected_tenant_id),
   a=>validSelection(a)&&validWindow(a)&&a.offset+a.limit<=500),
 "internal.soc.selected_alerts":rule((a,d)=>{
   let previous=a.end;
   const next=d.offset+d.items.length,more=next<d.total,seen=new Set();
   return d.selected_tenant_id===a.selected_tenant_id&&d.window.start===a.start&&d.window.end===a.end&&d.offset===a.offset&&d.limit===a.limit&&
     d.items.length<=a.limit&&next<=Math.max(d.total,d.offset)&&d.has_more===more&&(more?d.items.length>0&&d.next_offset===next:!Object.hasOwn(d,"next_offset"))&&
     d.items.every(row=>{
       const ordered=row.timestamp>=a.start&&row.timestamp<=previous,key=row.alert&&row.alert.index+"/"+row.alert.id;
       previous=row.timestamp;
       if(key&&seen.has(key))return false;
       if(key)seen.add(key);
       return ordered&&row.tenantid===a.selected_tenant_id&&(!row.alert||validSerReference(row.alert.id,row.alert.index))&&
         (a.min_score===undefined||row.event_score>=a.min_score);
     });
  },a=>validSelection(a)&&a.end>a.start&&a.end-a.start<=alertSpan&&a.end<=Date.now()+60000&&a.offset+a.limit<=10000),
 "internal.soc.selected_alert":rule(selectedAlertValid,a=>validSelection(a)&&validSerReference(a.id,a.index)),
 "internal.soc.selected_alert_sources":rule((a,d)=>d.selected_tenant_id===a.selected_tenant_id&&d.items.length===a.alerts.length&&
   d.items.every((row,i)=>selectedAlertValid({...a.alerts[i],selected_tenant_id:a.selected_tenant_id,include_source:true},row)),
   a=>validSelection(a)&&a.alerts.every(r=>validSerReference(r.id,r.index))&&new Set(a.alerts.map(r=>r.index+"/"+r.id)).size===a.alerts.length),
 "internal.soc.selected_asset_context":rule((a,d)=>d.id===a.id&&d.selected_tenant_id===a.selected_tenant_id&&
   d.tenantid===a.selected_tenant_id&&new Set(d.tags).size===d.tags.length&&d.tags.every(t=>t.trim()&&safeText(t)),
   a=>validSelection(a)&&![".",".."].includes(a.id)),
 "case.list":rule((_a,d)=>d.observed_count===d.items.length&&new Set(d.items.map(r=>r._id)).size===d.items.length&&d.items.every(r=>safeText(r.name))),
 "case.detail":rule(detail,a=>!a.alert||validSerReference(a.alert.id,a.alert.index)),
 "alert.detail":rule(alert,a=>validSerReference(a.id,a.index)),
 "event.search":rule(events,a=>validWindow(a)&&a.offset+a.limit<=500),
 "event.count_by_minute":rule(counts,validWindow),
 "internal.soc.event_collection":rule(collectedEvents,validWindow),
 "internal.soc.selected_collection":rule(selectedCollectionValid,a=>validSelection(a)&&validWindow(a)),
 "internal.soc.selected_investigation":rule((a,d)=>d.selected_tenant_id===a.selected_tenant_id&&
   selectedCaseValid({selected_tenant_id:a.selected_tenant_id,id:a.case_id,alert:a.alert},d.case)&&
   selectedAlertValid({...a.alert,selected_tenant_id:a.selected_tenant_id,...(a.include_source===true?{include_source:true}:{})},d.alert)&&
   d.alert.timestamp>=a.start&&d.alert.timestamp<=a.end&&selectedCollectionValid(a,d.collection),
   a=>validSelection(a)&&validWindow(a)&&validSerReference(a.alert.id,a.alert.index)),
 "internal.soc.selected_report":rule((a,d)=>d.selected_tenant_id===a.selected_tenant_id&&reportValid(a,d,true),
   a=>validSelection(a)&&validReport(a)),
 "internal.soc.event_report":rule((a,d)=>reportValid(a,d,false),validReport),
 "internal.soc.investigation":rule((a,d)=>detail({id:a.case_id,alert:a.alert},d.case)&&alert(a.alert,d.alert)&&
   d.alert.timestamp>=a.start&&d.alert.timestamp<=a.end&&events({...a,offset:0},d.events)&&counts(a,d.timeline),a=>validWindow(a)&&validSerReference(a.alert.id,a.alert.index))
});
