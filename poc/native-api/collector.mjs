import {isDeepStrictEqual} from "node:util";
// Bounded read collection over a trusted, already-authorized page adapter.
// A terminal page is not a completeness witness without a stable snapshot.
const plain=v=>v!==null&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype;
const integer=(v,min,max)=>Number.isSafeInteger(v)&&v>=min&&v<=max;
const cursor=v=>integer(v,0,Number.MAX_SAFE_INTEGER)||typeof v==='string'&&v.length>0&&v.length<=4096;
const fixed=status=>({status});
const recoverable=new Set(['UPSTREAM_TIMEOUT','UPSTREAM_ERROR','LIMIT_EXCEEDED','OPERATION_TIMEOUT','DEADLINE_REACHED']);
const denied=new Set(['AUTH_REQUIRED','FORBIDDEN','ACCOUNT_RESTRICTED','ROLE_MISMATCH','TENANT_UNCONFIRMED','HUMAN_CONTROL','CONTROL_NOT_READY','SESSION_GONE','SESSION_REQUIRED','EFFECT_BLOCKED','READ_DENIED_OR_UNAVAILABLE','REVISION_CHANGED','CANCELLED']);

export async function collectPages({initial,limit,maxPages,maxItems,key,fetchPage,signal}){
 if(!cursor(initial)||!integer(limit,1,1000)||!integer(maxPages,1,1000)||!integer(maxItems,1,100000)||typeof key!=='function'||typeof fetchPage!=='function')return fixed('INVALID_INPUT');
 let next=initial,pages=0,total=null,stamp=null,stable=true,consistent=true,duplicates=0,unkeyed=0;
 const seen=new Set(),visited=new Set(),items=[];
 const result=(coverage,reason)=>({status:'OK',coverage,reason,items,collected:items.length,pages,total:consistent?total:null,duplicates,unkeyed});
 while(next!==null){
  if(signal?.aborted)return fixed('CANCELLED');
  if(pages>=maxPages)return result('partial','page_limit');
  if(items.length>=maxItems)return result('partial','item_limit');
  if(visited.has(next))return result('partial','cursor_loop');
  visited.add(next);
  const size=Math.min(limit,maxItems-items.length);
  let page;
  try{page=await fetchPage(next,size,signal);}catch{page=fixed('UPSTREAM_ERROR');}
  if(signal?.aborted)return fixed('CANCELLED');
  if(!plain(page)||typeof page.status!=='string')return fixed('UPSTREAM_ERROR');
  if(page.status!=='OK'){
   if(denied.has(page.status))return fixed(page.status);
   if(!recoverable.has(page.status))return fixed('UPSTREAM_ERROR');
   return pages?result('partial',page.status):fixed(page.status);
  }
  if(!Array.isArray(page.items)||page.items.length>size||(page.next!==null&&!cursor(page.next))||
     (page.total!==null&&!integer(page.total,0,Number.MAX_SAFE_INTEGER))||
     (page.snapshot!==null&&(typeof page.snapshot!=='string'||page.snapshot.length<1||page.snapshot.length>4096)))return fixed('UPSTREAM_ERROR');
  if(pages===0){total=page.total;stamp=page.snapshot;}
  else {if(page.total!==total)consistent=false;if(page.snapshot!==stamp)stable=false;}
  if(page.snapshot===null)stable=false;
  pages++;
  for(const row of page.items){
   let id;
   try{id=key(row);}catch{return fixed('UPSTREAM_ERROR');}
   if(id===null||id===undefined){unkeyed++;items.push(row);continue;}
   if(typeof id!=='string'||!id||id.length>4096)return fixed('UPSTREAM_ERROR');
   if(seen.has(id)){duplicates++;continue;}
   seen.add(id);items.push(row);
  }
  next=page.next;
 }
 const complete=stable&&consistent&&total!==null&&total===items.length&&duplicates===0&&unkeyed===0;
 return result(complete?'complete':'unverified',complete?'stable_total':'coverage_unproven');
}

// Internal adapter for the existing native_search_events helper only. No new
// route, arbitrary query or expanded live query limit. Explicit selection is
// supplied only by the private registered adapter, never the public helper.
export async function collectNativeEvents(input,invoke,{signal,now=Date.now(),selectedTenant=null}={}){
 if(selectedTenant!==null&&(typeof selectedTenant!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(selectedTenant)||
    ['all','all-tenants','all_tenants','root'].includes(selectedTenant.toLowerCase())))return fixed('INVALID_INPUT');
 if(!plain(input)||Reflect.ownKeys(input).some(k=>!['start','end','min_score'].includes(k))||
    !integer(input.start,0,Number.MAX_SAFE_INTEGER)||!integer(input.end,1,Number.MAX_SAFE_INTEGER)||
    input.end<=input.start||input.end-input.start>3600000||input.end>now||typeof invoke!=='function'||
    (Object.hasOwn(input,'min_score')&&(!Number.isFinite(input.min_score)||input.min_score<0||input.min_score>100)))return fixed('INVALID_INPUT');
 const {start,end}=input;
 const filter=Object.freeze({start,end,...(Object.hasOwn(input,'min_score')?{min_score:input.min_score}:{})});
 const key=row=>row.alert?JSON.stringify([row.alert.index,row.alert.id]):null;
 // Offsets are not a snapshot. Refuse observed movement or contradictory
 // metadata for an exact reference; unkeyed rows cannot be deduplicated.
 let previous=end;
 const observed=new Map();
 const validRow=row=>plain(row)&&Object.keys(row).every(k=>['timestamp','alert','event_name','event_type','score','severity',...(selectedTenant!==null?['tenantid']:[])].includes(k))&&
  (selectedTenant===null||row.tenantid===selectedTenant)&&
  integer(row.timestamp,start,end)&&(!Object.hasOwn(filter,'min_score')||Number.isFinite(row.score)&&row.score>=filter.min_score)&&
  ['event_name','event_type'].every(k=>!Object.hasOwn(row,k)||typeof row[k]==='string'&&row[k].length>0&&Buffer.byteLength(row[k])<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(row[k]))&&
  ['score','severity'].every(k=>!Object.hasOwn(row,k)||Number.isFinite(row[k])&&Math.abs(row[k])<=Number.MAX_SAFE_INTEGER)&&
  (!Object.hasOwn(row,'alert')||plain(row.alert)&&Object.keys(row.alert).length===2&&typeof row.alert.id==='string'&&/^[A-Za-z0-9_-]{1,128}$/u.test(row.alert.id)&&typeof row.alert.index==='string'&&/^aella-ser-[a-z0-9_.-]{1,123}$/u.test(row.alert.index));
 return collectPages({initial:0,limit:50,maxPages:10,maxItems:500,key,signal,fetchPage:async(offset,limit)=>{
  if(!integer(offset,0,499)||offset+limit>500)return fixed('LIMIT_EXCEEDED');
  const response=await invoke('native_search_events',{...filter,offset,limit});
  if(response?.status!=='OK')return fixed(response?.status);
  const d=response.data;
  if(selectedTenant!==null&&(d?.selected_tenant_id!==selectedTenant||d.execution_authority!=='unverified'||
    (Array.isArray(d.items)&&d.items.some(row=>row?.tenantid!==selectedTenant))))return fixed('FORBIDDEN');
  if(!plain(d)||d.window_start!==start||d.window_end!==end||d.offset!==offset||d.limit!==limit||d.pagination!=='unstable_snapshot'||d.completeness!=='unverified'||!Array.isArray(d.items)||d.items.length>limit||!d.items.every(validRow))return fixed('UPSTREAM_ERROR');
  for(const row of d.items){
   if(row.timestamp>previous)return fixed('REVISION_CHANGED');
   previous=row.timestamp;
   const id=key(row);
   if(id!==null){
    if(observed.has(id)&&!isDeepStrictEqual(observed.get(id),row))return fixed('REVISION_CHANGED');
    observed.set(id,structuredClone(row));
   }
  }
  return {status:'OK',items:structuredClone(d.items),next:d.items.length===limit?offset+limit:null,total:null,snapshot:null};
 }});
}
