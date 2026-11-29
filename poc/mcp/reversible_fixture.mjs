// P04/P05 orchestration fixture. No DP endpoint, network, credentials or live adapter.
// Only a disposable, caller-designated synthetic chart may be changed.
import {isDeepStrictEqual} from "node:util";
const clone=v=>structuredClone(v);
function comparable(v){
 const x=clone(v);
 // Product audit timestamps/actors can legitimately change; no other exemptions.
 delete x.modified_at;delete x.modified_by;
 return x;
}
function valid(v,target){
 return v&&typeof v==="object"&&!Array.isArray(v)&&v.id===target.id&&
 v.cust_id===target.cust_id&&v.object_type==="chart"&&
 typeof v.name==="string"&&v.name===target.name;
}
export async function exerciseSyntheticRename({admin,reader,target,nextName}){
 const report={baseline:"NOT_RUN",admin_change:"NOT_RUN",reader_denial:"NOT_RUN",
   unchanged_after_denial:"NOT_RUN",restore:"NOT_RUN",unexpected_change:false};
 if(!target||target.fixture!==true||typeof target.id!=="string"||!target.id||
    typeof target.cust_id!=="string"||!target.cust_id||
    typeof target.name!=="string"||!target.name.startsWith("MCP-Test-")||
    typeof nextName!=="string"||!nextName.startsWith("MCP-Test-")||nextName===target.name)
   throw Error("Designated synthetic test chart required");
 const initial=await admin.read();
 if(initial.status!==200||!valid(initial.data,target))return report;
 const original=clone(initial.data);
 const first=await reader.read();
 // This fixture requires identical readback shape. Role-specific permission
 // projections must be explicitly understood before any live adapter is enabled.
 const same=(a,b)=>isDeepStrictEqual(comparable(a),comparable(b));
 if(first.status!==200||!same(first.data,original))return report;
 report.baseline="PASS";
 const changed={...original,name:nextName};
 let attempted=false;
 try{
   attempted=true;
   const result=await admin.rename(nextName);
   const after=await admin.read();
   if(after.status!==200||!same(after.data,changed)){
     report.admin_change="FAIL";
     report.unexpected_change=true;
     return report;
   }
   if(result.status!==200){report.admin_change="OUTCOME_UNKNOWN";return report;}
   report.admin_change="PASS";
   const visible=await reader.read();
   if(visible.status!==200||!same(visible.data,changed)){report.reader_denial="NOT_RUN";return report;}
   const rejected=await reader.rename(target.name);
   const readerState=await reader.status();
   report.reader_denial=rejected.status===403&&readerState.authenticated===true?"PASS":
     rejected.status===401||readerState.authenticated!==true?"AUTH_REQUIRED":"FAIL";
   const check=await admin.read();
   report.unchanged_after_denial=check.status===200&&same(check.data,changed)?"PASS":"FAIL";
   if(report.unchanged_after_denial==="FAIL")report.unexpected_change=true;
 }catch{report.error="OUTCOME_UNKNOWN";}
 finally{
   if(attempted){
     try{
       const current=await admin.read();
       if(current.status!==200){report.restore="OUTCOME_UNKNOWN";}
       else if(same(current.data,original)){report.restore="ALREADY_ORIGINAL";}
       else if(same(current.data,changed)){
         // Restore only the exact state we produced; never overwrite unknown changes.
         const restored=await admin.rename(target.name);
         const observed=await admin.read();
         report.restore=restored.status===200&&observed.status===200&&same(observed.data,original)?"PASS":"OUTCOME_UNKNOWN";
       }else{report.restore="CONFLICT";report.unexpected_change=true;}
     }catch{report.restore="OUTCOME_UNKNOWN";}
   }
 }
 return report;
}
