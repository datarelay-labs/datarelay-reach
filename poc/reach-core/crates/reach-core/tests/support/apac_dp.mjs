// Shared by the synthetic HTTPS server and the serialized browser evaluator tests.
// What PoC APAC answered for Cases of the tenant salesdemo on 2027-01-02: the Alerts of a Case are named by the index behind the
// dated one (#985), which names no tenant, or by an old name of something else (#11519), which the product itself refuses.
export const backingSer="stellar-index-v1-ser-58f769ef14574c80b6190ba9315327e9-6483248fc6c606c10cc6706f-2026.12.31-000105";
export const alertPlaces=Object.freeze({
 4:[["y674r3UB4x7Qn9gWWBKB1798855270eb6f0b",backingSer],["_7BoyHEBTV773U23mGna1798855270eb6f0b",backingSer],["1c7fd84d-b0a9-4f99-9af9-df59b93005391753884617446-YWVsbGEtc2VyLTIwMjUuMDcuMzAtZm9yZWlnbg==1798855202eb6f0b",backingSer]],
 5:[["a-read",backingSer],["b-gone",backingSer],["d-old","aella-ser-2024.09.16-59125044"],["e-old","aella-ser-1604016141258-"]],
 6:[["a-read",backingSer],["foreign-record",backingSer]],
 7:[["a-read",backingSer],["elsewhere",backingSer]],
 8:[["a-read",backingSer],["c-refused",backingSer]]
});
export function apacReply(method,path,json){
 if(method!=="GET")return json({},404);
 const tenants=["tenant-a","tenant-b"];
 if(path==="/api/tenants?fields=cust_name,cust_id")
  return json({data:tenants.map(cust_id=>({cust_id,cust_name:"Lab "+cust_id}))});
 for(const tenant of tenants){
  if(path==="/api/tenants/"+tenant)return json({data:{cust_id:tenant,org_id:"org-fixture"}});
  const index="aella-ser-2026.12.22-"+tenant,orig_index="aella-syslog-2026.12.22-"+tenant;
  const cases=tenant==="tenant-a"?{a:1,c:0,d:21,e:2,f:2,1:2,2:2,3:2}:{b:1};
  if(tenant==="tenant-a")for(const [key,places] of Object.entries(alertPlaces)){
   const id=key.repeat(24),detail="/api/cases/"+id;
   if(path===detail)return json({data:{_id:id,cust_id:tenant,size:places.length,status:"New",severity:"Critical"}});
   if(path===detail+"/alerts")return json({data:places.map(([_id,_index])=>({_id,_index}))});
  }
  if(tenant==="tenant-a"&&path.startsWith("/api/getRecord/"+backingSer+"/")){
   const _id=path.split("/").at(-1);
   if(_id==="b-gone")return json({},404);
   if(_id==="c-refused")return json({message:"security_exception"},403);
   return json({data:{_id,_index:_id==="elsewhere"?backingSer.replace("000105","000104"):backingSer,found:true,
    _source:{tenantid:_id==="foreign-record"?"tenant-b":tenant,timestamp:1500,score:100,event_score:100,event_name:"ransomware",
     stellar_index_id:"aella-ser-1604016141258-",orig_id:"raw_demo=",orig_index}}});
  }
  if(tenant==="tenant-a"&&path==="/api/getRecord/"+orig_index+"/raw_demo=")return json({data:{
   _index:"stellar-index-v1-syslog-58f769ef14574c80b6190ba9315327e9-6483248fc6c606c10cc6706f-2026.12.21-000157",_id:"raw_demo=",found:true,_source:{tenantid:tenant,stellar_index_id:"aella-syslog-1604880116927-"}}});
  for(const [key,size] of Object.entries(cases)){
   const id=key.repeat(24),detail="/api/cases/"+id;
   const fault={e:"wrong-id",f:"missing-found",1:"foreign-source",2:"wrong-suffix",3:"duplicate"}[key];
   const refs=Array.from({length:size},(_,i)=>({
    _id:i===1&&fault==="duplicate"?key+"-00":key+"-"+String(i).padStart(2,"0"),
    _index:i===1&&fault==="wrong-suffix"?index+"-foreign":index
   }));
   if(path===detail)return json({data:{_id:id,cust_id:tenant,org_id:"org-fixture",size,status:"New",severity:"Low"}});
   if(path===detail+"/alerts")return json({data:refs});
   if(path===detail+"/evidence")return json({data:[]});
   for(const [i,ref] of refs.entries()){
    const orig_id="raw_"+ref._id+"=";
    if(path==="/api/getRecord/"+index+"/"+ref._id)return json({data:{
     _index:"stellar-index-v1-ser-backing",_id:i&&fault==="wrong-id"?"other":ref._id,
     ...(i&&fault==="missing-found"?{}:{found:true}),
     _source:{tenantid:i&&fault==="foreign-source"?"tenant-b":tenant,timestamp:1500,orig_id,orig_index}
    }});
    if(path==="/api/getRecord/"+orig_index+"/"+orig_id)return json({data:{
     _index:"stellar-index-v1-syslog-backing",_id:orig_id,found:true,
     _source:{tenantid:tenant,stellar_index_id:orig_index}
    }});
   }
  }
 }
 return json({},404);
}
