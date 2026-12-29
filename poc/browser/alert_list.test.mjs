import {test} from "node:test";
import assert from "node:assert/strict";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";

// UAT 2026-12-28, item 12: the Alerts of one tenant, newest first, by the call behind the product's own search table. The
// search index itself (POST /aella-es/aella-ser-*/_search) answers 403 on PoC APAC (2026-12-28), so nothing is asked there.
const tenant="tenant-a",now=Date.now(),start=now-3600000,end=now-1000;
const SEARCH="/api/queries/_test";
const row=(id,timestamp,extra={})=>({_id:id,_index:"stellar-index-v1-ser-000103",_source:{timestamp,tenantid:tenant,stellar_index_id:"aella-ser-2026.12.28-"+tenant,
 event_name:"login_failure",event_score:70,event_status:"New",severity:60,fidelity:80,xdr_event:{display_name:"Login Failure: Anomaly"},...extra}});
async function open(t,build,origin){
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
for(const [name,build,origin] of [["AIO","1d34e22e","https://aio.isoc.ooo"],["PoC APAC","72c8920","https://poc-apac.stellarcyber.cloud"]])
test("the Alerts of a tenant come newest first, with their number and a way to each: "+name,async t=>{
 const dp=await open(t,build,origin),found=await dp.list({min_score:50});
 assert.equal(found.status,"OK",JSON.stringify(found));
 assert.equal(dp.posts.length,1);
 const [path,body,headers]=dp.posts[0];
 assert.equal(path,SEARCH);
 assert.deepEqual(headers,{"Content-Type":"application/json"});
 assert.deepEqual(body,{limit:3,skip:0,sort:"timestamp",order:"desc",type:"query",cust_id:tenant,data_source:["aella-ser-*"],
  time_range:{type:"absolute",from:start/1000,to:end/1000},conditions:{modifier:"and",conditions:[{field:"tenantid",type:"string",op:"exists"},
   {field:"event_score",type:"number",op:">=",value:[50]},{field:"verdict_hide",type:"boolean",op:"!=",value:[true]}]}});
 assert.deepEqual(found.data.items[0],{timestamp:end-1,tenantid:tenant,alert:{id:"c",index:"aella-ser-2026.12.28-tenant-a"},name:"Login Failure: Anomaly",
  event_name:"login_failure",status:"New",score:70,severity:60,fidelity:80});
 assert.deepEqual([found.data.total,found.data.total_is_exact,found.data.has_more,found.data.order],[3,true,false,"timestamp_desc"]);
 // More than one page.
 dp.total=7;
 const first=await dp.list();
 assert.deepEqual([first.data.has_more,first.data.next_offset],[true,3]);
 // None is none, not a failure.
 dp.total=0;dp.hits=[];
 const none=await dp.list();
 assert.equal(none.status,"OK");
 assert.deepEqual([none.data.total,none.data.items,none.data.has_more],[0,[],false]);
});
test("a minimum score requires a returned score at or above it",async t=>{
 const dp=await open(t,"72c8920","https://poc-apac.stellarcyber.cloud");
 for(const event_score of [49,undefined,null]){
  dp.hits=[row("a",end-3,{event_score})];
  assert.equal((await dp.list({min_score:50})).status,"UPSTREAM_ERROR");
 }
 dp.hits=[row("a",end-3,{event_score:50})];
 assert.equal((await dp.list({min_score:50})).status,"OK");
});

test("a wrong tenant, order, number or build is refused, never passed on",async t=>{
 const dp=await open(t,"72c8920","https://poc-apac.stellarcyber.cloud");
 const good=dp.hits;
 for(const [hits,status] of [[[row("a",end-3),row("b",end-2),row("c",end-1)],"UPSTREAM_ERROR"],[[row("a",end-1,{tenantid:"tenant-b"})],"FORBIDDEN"],
   [[row("a",start-1)],"UPSTREAM_ERROR"],[[row("a",end-1),row("a",end-2)],"UPSTREAM_ERROR"]]){
  dp.hits=hits;dp.total=hits.length;
  assert.equal((await dp.list()).status,status);
 }
 dp.hits=good;dp.total=1;
 assert.equal((await dp.list()).status,"UPSTREAM_ERROR");
 dp.total=3;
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
 dp.hits=[row("a",end-1,{stellar_index_id:"stellar-index-v1-ser-7",event_status:undefined})];dp.total=1;
 const found=await dp.list();
 assert.equal(found.status,"OK",JSON.stringify(found));
 assert.ok(!Object.hasOwn(found.data.items[0],"alert"));
});
test("a DP that answers 201, or knows no hidden Alerts, still lists them and says which are hidden",async t=>{
 const dp=await open(t,"72c8920","https://poc-apac.stellarcyber.cloud");
 dp.status=201;
 assert.equal((await dp.list()).status,"OK");
 // The condition that leaves out what a verdict hid is refused: the same question without it, and the rows say it.
 dp.posts.length=0;
 dp.status=body=>body.conditions.conditions.some(c=>c.field==="verdict_hide")?400:200;
 dp.hits=[row("c",end-1,{verdict_hide:true}),row("b",end-2),row("a",end-3)];
 const found=await dp.list();
 assert.equal(found.status,"OK",JSON.stringify(found));
 assert.equal(dp.posts.length,2);
 assert.deepEqual(found.data.items.map(item=>item.hidden_by_verdict),[true,undefined,undefined]);
 // Refused both times is a refusal, and a gateway that gave up is no answer of none.
 dp.status=400;assert.notEqual((await dp.list()).status,"OK");
 dp.status=504;assert.equal((await dp.list()).status,"DEADLINE_REACHED");
});
test("a number the DP stopped counting at is not passed on as exact",async t=>{
 const dp=await open(t,"72c8920","https://poc-apac.stellarcyber.cloud");
 dp.total=10000;
 const found=await dp.list();
 assert.deepEqual([found.status,found.data.total,found.data.total_is_exact],["OK",10000,false]);
});
