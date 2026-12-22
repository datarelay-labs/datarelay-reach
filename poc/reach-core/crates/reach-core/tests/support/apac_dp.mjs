// Shared by the synthetic HTTPS server and the serialized browser evaluator tests.
export function apacReply(method,path,json){
 if(method!=="GET")return json({},404);
 const tenants=["tenant-a","tenant-b"];
 if(path==="/api/tenants?fields=cust_name,cust_id")
  return json({data:tenants.map(cust_id=>({cust_id,cust_name:"Lab "+cust_id}))});
 for(const tenant of tenants){
  if(path==="/api/tenants/"+tenant)return json({data:{cust_id:tenant,org_id:"org-fixture"}});
  const index="aella-ser-2026.12.22-"+tenant,orig_index="aella-syslog-2026.12.22-"+tenant;
  const cases=tenant==="tenant-a"?{a:1,c:0,d:21,e:2,f:2,1:2,2:2,3:2}:{b:1};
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
