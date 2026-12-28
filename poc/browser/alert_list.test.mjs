import {test} from "node:test";
import assert from "node:assert/strict";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";

// UAT 2026-12-28, item 12: the Alerts of one tenant, newest first, by the very search the product's own screens send
// (POST /aella-es/aella-ser-*/_search in the bundles of both approved builds, 2026-12-22).
const tenant="tenant-a",now=Date.now(),start=now-3600000,end=now-1000;
const SEARCH="/aella-es/aella-ser-*/_search?ignore_unavailable=true";
const row=(id,timestamp,extra={})=>({_id:id,_index:"stellar-index-v1-ser-000103",_source:{timestamp,tenantid:tenant,stellar_index_id:"aella-ser-2026.12.28-"+tenant,
 event_name:"login_failure",event_score:70,event_status:"New",severity:60,fidelity:80,xdr_event:{display_name:"Login Failure: Anomaly"},...extra}});
async function open(t,build,origin){
 const previous=globalThis.location,state={posts:[],total:{value:3,relation:"eq"},hits:[row("c",end-1),row("b",end-2),row("a",end-3)],status:200};
 globalThis.location={origin};
 t.after(()=>{globalThis.location=previous;});
 t.mock.method(globalThis,"fetch",async(path,options)=>{
  if(options.method==="POST"){
   state.posts.push([path,JSON.parse(options.body),options.headers]);
   if(state.status!==200)return new Response("no",{status:state.status});
   return Response.json({took:3,timed_out:false,_shards:{total:1,failed:0},hits:{total:state.total,hits:state.hits}});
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
for(const [name,build,origin] of [["AIO","1d34e22e","https://aio.isoc.ooo"],["PoC APAC","72c8920","https://poc-apac.stellarcyber.cloud"]])
test("the Alerts of a tenant come newest first, with their number and a way to each: "+name,async t=>{
 const dp=await open(t,build,origin),found=await dp.list({min_score:50});
 assert.equal(found.status,"OK",JSON.stringify(found));
 assert.equal(dp.posts.length,1);
 const [path,body,headers]=dp.posts[0];
 assert.equal(path,SEARCH);
 assert.deepEqual(headers,{"Content-Type":"application/json"});
 assert.deepEqual(body.query.constant_score.filter.bool,{must:[{range:{timestamp:{gte:start,lte:end}}},{term:{"tenantid.keyword":tenant}},{range:{event_score:{gte:50}}}],
  must_not:[{term:{verdict_hide:true}}]});
 assert.deepEqual([body.size,body.from,body.sort],[3,0,[{timestamp:{order:"desc"}}]]);
 assert.deepEqual(found.data.items[0],{timestamp:end-1,tenantid:tenant,alert:{id:"c",index:"aella-ser-2026.12.28-tenant-a"},name:"Login Failure: Anomaly",
  event_name:"login_failure",status:"New",score:70,severity:60,fidelity:80});
 assert.deepEqual([found.data.total,found.data.total_is_exact,found.data.has_more,found.data.order],[3,true,false,"timestamp_desc"]);
 // More than one page.
 dp.total={value:7,relation:"eq"};
 const first=await dp.list();
 assert.deepEqual([first.data.has_more,first.data.next_offset],[true,3]);
 // None is none, not a failure.
 dp.total={value:0,relation:"eq"};dp.hits=[];
 const none=await dp.list();
 assert.equal(none.status,"OK");
 assert.deepEqual([none.data.total,none.data.items,none.data.has_more],[0,[],false]);
});
test("a wrong tenant, order, number or build is refused, never passed on",async t=>{
 const dp=await open(t,"72c8920","https://poc-apac.stellarcyber.cloud");
 const good=dp.hits;
 for(const [hits,status] of [[[row("a",end-3),row("b",end-2),row("c",end-1)],"UPSTREAM_ERROR"],[[row("a",end-1,{tenantid:"tenant-b"})],"FORBIDDEN"],
   [[row("a",start-1)],"UPSTREAM_ERROR"],[[row("a",end-1),row("a",end-2)],"UPSTREAM_ERROR"]]){
  dp.hits=hits;dp.total={value:hits.length,relation:"eq"};
  assert.equal((await dp.list()).status,status);
 }
 dp.hits=good;dp.total={value:1,relation:"eq"};
 assert.equal((await dp.list()).status,"UPSTREAM_ERROR");
 dp.total={value:3,relation:"eq"};
 for(const more of [{start:end},{start:end-32*86400000},{limit:51},{offset:9999},{selected_tenant_id:"all"},{index:"*"}])
  assert.equal((await dp.list(more)).status,"INVALID_INPUT",JSON.stringify(more));
 const sent=dp.posts.length;
 // On a build approved for named reads the search is let through for this operation only.
 assert.notEqual((await dp.list({},null)).status,"OK");
 assert.equal((await dp.list({},"soc.alert.detail")).status,"INVALID_INPUT");
 assert.equal(dp.posts.length,sent);
 dp.status=403;assert.equal((await dp.list()).status,"FORBIDDEN");
 dp.status=404;assert.equal((await dp.list()).status,"UPSTREAM_ERROR");
});
test("a row whose Alert cannot be addressed is still listed, without a way to it",async t=>{
 const dp=await open(t,"1d34e22e","https://aio.isoc.ooo");
 dp.hits=[row("a",end-1,{stellar_index_id:"stellar-index-v1-ser-7",event_status:undefined})];dp.total={value:1,relation:"eq"};
 const found=await dp.list();
 assert.equal(found.status,"OK",JSON.stringify(found));
 assert.ok(!Object.hasOwn(found.data.items[0],"alert"));
});
