import assert from "node:assert/strict";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";

export const tenant="tenant-a",now=Date.now(),start=now-3600000,end=now-1000;
export const SEARCH="/api/queries/_test";
export const row=(id,timestamp,extra={})=>({_id:id,_index:"stellar-index-v1-ser-000103",_source:{timestamp,tenantid:tenant,stellar_index_id:"aella-ser-2026.12.28-"+tenant,
 event_name:"login_failure",event_score:70,score:41,event_status:"New",severity:60,fidelity:80,xdr_event:{display_name:"Login Failure: Anomaly"},...extra}});
export async function open(t,build,origin){
 const previous=globalThis.location,state={posts:[],total:3,hits:[row("c",end-1),row("b",end-2),row("a",end-3)],status:200};
 globalThis.location={origin};
 t.after(()=>{globalThis.location=previous;});
 t.mock.method(globalThis,"fetch",async(path,options)=>{
  if(options.method==="POST"){
   state.posts.push([path,JSON.parse(options.body),options.headers]);
   assert.equal(path,SEARCH,"nothing but the search table's own call");
   const status=typeof state.status==="function"?state.status(JSON.parse(options.body)):state.status;
   if(![200,201].includes(status))return new Response("no",{status});
   return Response.json({data:{total:state.total,results:state.hits}},{status});
  }
  const body={"/auth/build_hash":{data:build},"/auth/is_authenticated":{isAuthenticated:true},
   "/auth/getcurrentuser":{data:{name:"fixture",user_id:"u1",user_role:"root",org_id:"org-a"}},
   "/api/tenants?fields=cust_name,cust_id":{data:[{cust_id:tenant,cust_name:"Lab"}]},
   ["/api/tenants/"+tenant]:{data:{cust_id:tenant,org_id:"org-a"}}}[path];
  assert.ok(body,"only what is expected is asked: "+path);
  return Response.json(body);
 });
 let phase="VERIFYING";
 const page={url:()=>origin,evaluate:(fn,input)=>fn(structuredClone(input))};
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 state.list=(more={},tag="soc.alert.list")=>carrier.execute(page,{operation:"internal.soc.selected_alerts",
  parameters:{selected_tenant_id:tenant,start,end,limit:3,offset:0,...more},...(tag?{scoped_alert_read:tag}:{})});
 return state;
}
