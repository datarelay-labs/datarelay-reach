// Private SOC read descriptors. Existing reviewed native routes only.
import {createNativeRegistry} from "./registry.mjs";
const obj=(properties,required=Object.keys(properties))=>({type:"object",properties,required,additionalProperties:false});
const id={type:"string",pattern:"^[A-Za-z0-9_-]{1,128}$"};
const index={type:"string",pattern:"^aella-ser-[a-z0-9_.-]{1,123}$"};
const ref=obj({id,index});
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
const alertDetail=obj({id,index,timestamp:time,score:number,severity:number},["id","index","timestamp"]);
const eventPage=obj({...windowOutput,items:{type:"array",maxItems:50,items:event},offset:page.offset,limit:page.limit,pagination:{const:"unstable_snapshot"}});
const timeline=obj({...windowOutput,items:{type:"array",maxItems:61,items:obj({minute_start:time,event_count:{...time,minimum:1}})}});
const investigation=obj({case:caseDetail,alert:alertDetail,events:eventPage,timeline,relationship:{const:"observed"},snapshot:{const:"non_atomic"},completeness:unknown});
const collection=obj({...windowOutput,items:{type:"array",maxItems:500,items:event},
 collected:{...time,maximum:500},pages:{type:"integer",minimum:1,maximum:10},
 duplicates:{...time,maximum:499},unkeyed:{...time,maximum:500},
 coverage:{enum:["partial","unverified"]},reason:{enum:["page_limit","coverage_unproven"]},
 pagination:{const:"unstable_snapshot"},timeline});

const spec=(operation_id,summary,parameters,data)=>({operation:{operation_id,summary,area:"soc",effect:"read",risk_class:"ordinary_read",native_auth_required:true},parameters,result_schema:obj({status:{const:"OK"},data})});
export const socReadRegistry=createNativeRegistry([
 spec("case.list","List observed cases in the bound tenant",obj({}),obj({items:{type:"array",maxItems:50,items:caseRow},observed_count:{...time,maximum:50},completeness:unknown})),
 spec("case.detail","Read one bound-tenant case and optional verified alert relation",obj({id,alert:ref},["id"]),caseDetail),
 spec("alert.detail","Read an exact bound-tenant SER reference",ref,alertDetail),
 spec("event.search","Read a bounded native event page",obj(page,["start","end","limit","offset"]),eventPage),
 spec("event.count_by_minute","Read bounded native event counts",obj(window,["start","end"]),timeline),
 spec("internal.soc.event_collection","Collect bounded tenant event pages and independent minute counts",obj(window,["start","end"]),collection),
 spec("internal.soc.investigation","Collect a witnessed case-alert relation and bounded tenant event context",obj({case_id:id,alert:ref,...window,limit:page.limit},["case_id","alert","start","end","limit"]),investigation)
],[]);
const sameRef=(a,b)=>a?.id===b?.id&&a?.index===b?.index;
const safeText=x=>typeof x==="string"&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
const validWindow=a=>a.end>a.start&&a.end-a.start<=3600000&&a.end<=Date.now();
const exactWindow=(a,d)=>d.window_start===a.start&&d.window_end===a.end;
const detail=(a,d)=>d.id===a.id&&(a.alert?sameRef(d.related_alert,a.alert)&&d.alert_count>0:!Object.hasOwn(d,"related_alert"));
const alert=(a,d)=>sameRef(a,d);
const eventRows=(a,rows)=>{
 const refs=new Set();let previous=a.end;
 return rows.every(row=>{
  if(row.timestamp<a.start||row.timestamp>previous||
     (a.min_score!==undefined&&(!(row.score>=a.min_score)))||
     ["event_name","event_type"].some(k=>Object.hasOwn(row,k)&&!safeText(row[k])))return false;
  previous=row.timestamp;
  if(row.alert){const key=row.alert.index+"/"+row.alert.id;if(refs.has(key))return false;refs.add(key);}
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
const rule=(checkResult,checkInput=()=>true)=>Object.freeze({checkInput,checkResult});
export const socReadHandlers=Object.freeze({
 "case.list":rule((_a,d)=>d.observed_count===d.items.length&&new Set(d.items.map(r=>r._id)).size===d.items.length&&d.items.every(r=>safeText(r.name))),
 "case.detail":rule(detail),
 "alert.detail":rule(alert),
 "event.search":rule(events,a=>validWindow(a)&&a.offset+a.limit<=500),
 "event.count_by_minute":rule(counts,validWindow),
 "internal.soc.event_collection":rule((a,d)=>{
   const received=d.collected+d.duplicates;
   return exactWindow(a,d)&&d.collected===d.items.length&&d.unkeyed===d.items.filter(row=>!row.alert).length&&
    (d.duplicates===0||d.collected>d.unkeyed)&&eventRows(a,d.items)&&counts(a,d.timeline)&&
    (d.coverage==="partial"?d.reason==="page_limit"&&d.pages===10&&received===500:
      d.reason==="coverage_unproven"&&received>=(d.pages-1)*50&&received<d.pages*50);
 },validWindow),
 "internal.soc.investigation":rule((a,d)=>detail({id:a.case_id,alert:a.alert},d.case)&&alert(a.alert,d.alert)&&
   d.alert.timestamp>=a.start&&d.alert.timestamp<=a.end&&events({...a,offset:0},d.events)&&counts(a,d.timeline),validWindow)
});
