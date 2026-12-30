import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import * as catalog from "./read_catalog.mjs";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";

const apac="https://poc-apac.stellarcyber.cloud",aio="https://aio.isoc.ooo";
const tenant="1".repeat(32),id="a".repeat(24),org="org-1",owner="admin",artifact="b".repeat(64);
const user={user_id:"u1",name:owner,user_role:"root",org_id:org};
const target="/api/cases/"+id+"/comments",index="aella-ser-2026.12.23-"+tenant;
const comment="DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: "+artifact+"\nTest";
const unavailable={status:"OPERATION_UNAVAILABLE_ON_BUILD"};
const sorted=v=>Array.isArray(v)?v.map(sorted):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted(v[k])])):v;
const digest=v=>createHash("sha256").update(JSON.stringify(sorted(v))).digest("hex");

// The two products answer the same way here; only the build and the origin differ.
async function world(t,{build="72c8920",origin=apac,change=x=>x,alerts=1,pace=0,hold=0,wait=0,broken=null}={}){
 const names=Array.from({length:alerts},(_,i)=>"alert"+(i+1));
 const w={open:0,most:0,flying:0,turns:0,hold,held:[],late:0,done:false,posts:[],paths:[],comments:[{_id:"old1",case_id:id,user:"someone",comment:"An analyst's note"}]};
 const previous=globalThis.location;
 t.after(()=>{globalThis.location=previous;});
 globalThis.location={origin};
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  w.paths.push([options.method,url]);
  // AIO looks an Alert up by a search. PoC APAC reads the record itself and never gets here.
  if(url==="/api/asset_events"&&build==="1d34e22e"){
   const _id=JSON.parse(options.body).query.query.constant_score.filter.bool.must[2].ids.values[0];
   w.open++;w.most=Math.max(w.most,w.open);
   if(w.flying++===0)w.turns++;
   await new Promise(resolve=>setTimeout(resolve,wait));
   w.flying--;w.open--;
   return Response.json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{_id,_index:index,_source:{tenantid:tenant,timestamp:1000}}]}}});
  }
  if(options.method==="POST"){
   await w.routed?.(url,options);
   w.posts.push({url,body:JSON.parse(options.body)});
   const row={_id:"new1",case_id:id,user:user.user_id,...w.posts.at(-1).body};
   if(!w.refuse||w.refuse.written)w.comments.push(row);
   if(w.refuse)return Response.json(w.refuse.body,{status:w.refuse.status});
   return Response.json({data:row},{status:201});
  }
  const bodies={"/auth/build_hash":{data:build},"/auth/is_authenticated":{isAuthenticated:true},"/auth/getcurrentuser":{data:user},
   "/api/tenants?fields=cust_name,cust_id":{data:[{cust_id:tenant,cust_name:"Lab"}]},["/api/tenants/"+tenant]:{data:{cust_id:tenant,org_id:org}},
   ["/api/cases/"+id]:{data:{_id:id,cust_id:tenant,status:"New",severity:"Low",size:alerts,
    // As PoC APAC returned it on 2026-12-23: a running metric counts on with every read.
    metrics:{m1:{name:"Time to Acknowledge",version:1,state:"in_progress",started_at:1000,stopped_at:null,elapsed_ms:w.paths.length,as_of:1000+w.paths.length,...w.metric}}}},
   ["/api/cases/"+id+"/alerts"]:{data:names.map(_id=>({_id,_index:index}))},[target]:{data:w.comments},
   ...Object.fromEntries(names.map(_id=>["/api/getRecord/"+index+"/"+_id,{data:{_id,_index:"backing",found:_id!==broken,_source:{tenantid:tenant,timestamp:1000}}}]))};
  assert.ok(Object.hasOwn(bodies,url),url);
  if(w.done)w.late++;
  // A turn is one time the page had nothing under way and asked again.
  if(w.flying++===0)w.turns++;
  await new Promise(resolve=>setTimeout(resolve,wait));
  w.flying--;
  if(url.startsWith("/api/getRecord/")){
   w.open++;w.most=Math.max(w.most,w.open);
   // With `hold` the first records wait for the others of their group, however slowly the machine brings them.
   if(w.open>=w.hold)w.held.splice(0).forEach(go=>go());
   else await Promise.race([new Promise(go=>w.held.push(go)),new Promise(go=>setTimeout(go,500))]);
   await new Promise(resolve=>setTimeout(resolve,pace));
   w.open--;
  }
  return Response.json(w.change?.(url)??bodies[url],{status:w.status?.(url)??200});
 });
 // Playwright's part: one routed request with the headers and the body the page sent.
 let handler=null,phase="VERIFYING";
 const page={url:()=>origin,mainFrame:()=>page,
  // An object the page holds for its caller, passed by reference as Playwright does.
  evaluateHandle:async fn=>{const own=fn();w.handles=(w.handles??0)+1;return {own,evaluate:async(run,given)=>run(own,given),dispose:async()=>{w.handles--;}};},
  evaluate:(fn,{callWindow,...args})=>fn({...structuredClone(change(args)),...(callWindow?{callWindow:callWindow.own}:{})}),
  route:async(_,h)=>{handler=h;},unroute:async()=>{handler=null;}};
 w.routed=async(url,options)=>{
  let sent=false;
  const headers=Object.fromEntries(Object.entries(options.headers).map(([k,v])=>[k.toLowerCase(),v]));
  await handler({request:()=>({method:()=>options.method,url:()=>origin+url,headers:()=>headers,allHeaders:async()=>({...headers}),
   frame:()=>page,postDataBuffer:()=>Buffer.from(options.body)}),abort:async()=>{},fallback:async()=>{sent=true;}});
  assert.ok(sent,"the route let the request pass");
 };
 const carrier=createRegisteredNativeReads({origin,account:owner,phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 assert.equal(await carrier.attach(page),true);
 phase="AI";
 w.read=(operation,parameters,scoped,signal,until)=>carrier.execute(page,{operation,parameters,...(scoped&&origin===apac?{scoped_alert_read:scoped}:{})},signal,until);
 w.effect=(parameters,plan)=>carrier.executeEffect(page,{operation:"case.comment.create",parameters,plan});
 w.parameters=async()=>{
  const inventory=await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory");
  assert.equal(inventory.status,"OK",JSON.stringify(inventory));
  return {id,comment,selected_tenant_id:tenant,relation_revision:inventory.data.relation_revision,analysis_sha256:artifact,inventory_sha256:digest(inventory)};
 };
 w.readback=(p,plan,assigned_id)=>{
  const {build_revision,organization_id,case_revision,comments_revision,identity_binding,registry_revision}=plan;
  return w.read("internal.soc.case_comment.reconcile",{...p,assigned_id,build_revision,organization_id,case_revision,comments_revision,identity_binding,registry_revision});
 };
 return w;
}

for(const [build,origin] of [["1d34e22e",aio],["72c8920",apac]])
test("one comment is planned, sent once and read back on "+build,async t=>{
 const w=await world(t,{build,origin});
 assert.equal((await w.read("internal.soc.admission.verify",{selected_tenant_id:tenant})).status,"OK");
 const p=await w.parameters(),plan=await w.read("internal.soc.case_comment.plan",p);
 assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
 assert.deepEqual(plan.data.body,{comment});
 assert.deepEqual(w.posts,[]);
 assert.deepEqual(await w.effect(p,plan.data),{status:"NATIVE_EFFECT_QUIESCED",
  data:{admitted:true,evaluator_status:"NATIVE_CREATION_RECEIPT",assigned_id:"new1"}});
 assert.deepEqual(w.posts,[{url:target,body:{comment}}]);
 const saved=await w.readback(p,plan.data,"new1");
 assert.equal(saved.status,"OK",JSON.stringify(saved));
 assert.equal(saved.data.assigned_id,"new1");
 // The same analysis is never written twice, and the plan is spent.
 assert.equal((await w.read("internal.soc.case_comment.plan",p)).status,"CONFLICT");
 assert.deepEqual(await w.effect(p,plan.data),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"CONFLICT"}});
 assert.equal(w.posts.length,1);
 if(origin===apac)assert.ok(w.paths.every(([method,url])=>method==="GET"||url===target));
});

test("PoC APAC needs its own approval for the comment",async t=>{
 const withdrawn=args=>args.approvedBuilds?{...args,approvedBuilds:args.approvedBuilds.map(({scoped_case_comment:_,...b})=>b)}:args;
 const w=await world(t,{change:withdrawn}),p=await w.parameters();
 assert.deepEqual(await w.read("internal.soc.admission.verify",{selected_tenant_id:tenant}),unavailable);
 assert.deepEqual(await w.read("internal.soc.case_comment.plan",p),unavailable);
 assert.deepEqual(w.posts,[]);
});

test("PoC APAC admits the comment and nothing next to it",async t=>{
 await world(t);
 const binding=createHash("sha256").update(JSON.stringify([user.user_id,owner,"root",org,null])).digest("hex");
 const run=extra=>catalog.browserRead({origin:apac,op:{id:"case.comment.create",path:"/api/cases",method:"POST"},field:"trusted_binding",
  expected:owner,denial:false,approvedBuilds:catalog.approvedBuilds,binding,parameters:{id,comment},...extra});
 const plan={tenant_id:tenant,analysis_sha256:artifact,relation_revision:"c".repeat(64)},paths=globalThis.fetch.mock.calls;
 const refused=async extra=>{
  const before=paths.length;
  const answer=await run(extra).catch(error=>error);
  assert.ok([unavailable.status,"Unsupported PoC operation"].includes(answer.message)||answer.status==="INVALID_INPUT",String(answer.message)+JSON.stringify([extra,answer]));
  assert.ok(paths.slice(before).every(c=>c.arguments[0]==="/auth/build_hash"));
 };
 // The older unbound form, an edit of a comment, another Case write and another path.
 await refused({});
 await refused({op:{id:"case.comment.update",path:"/api/cases",method:"PUT"},parameters:{id,comment,comment_id:"old1",expected_comment:"x"},nativeCaseCommentPlan:plan});
 await refused({op:{id:"case.status.update",path:"/api/cases",method:"PUT"},parameters:{id,status:"New",expected:"New"},nativeCaseCommentPlan:plan});
 await refused({op:{id:"case.comment.create",path:"/api/queries",method:"POST"},nativeCaseCommentPlan:plan});
 // A relation that is not the Case's own never becomes a plan.
 assert.equal((await run({nativeCaseCommentPlan:plan})).status,"REVISION_CHANGED");
 assert.ok(paths.every(c=>c.arguments[1].method==="GET"));
});

test("on a build that admits everything, a comment nobody planned is still not sent",async t=>{
 const w=await world(t,{build:"1d34e22e",origin:aio});
 const run=extra=>catalog.browserRead({origin:aio,op:{id:"case.comment.create",path:"/api/cases",method:"POST"},field:"trusted_binding",expected:owner,denial:false,
  approvedBuilds:catalog.approvedBuilds,binding:createHash("sha256").update(JSON.stringify([user.user_id,owner,"root",org,null])).digest("hex"),parameters:{id,comment},...extra});
 const answer=await run().catch(error=>({status:error.message}));
 assert.ok(["OUTCOME_UNKNOWN","Native write unavailable","FORBIDDEN"].includes(answer.status),answer.status);
 assert.deepEqual(w.posts,[]);
 assert.ok(w.paths.every(([method])=>method==="GET"));
});

test("the last check before the wire refuses any other request on PoC APAC",async t=>{
 const other="/api/cases/"+"d".repeat(24),write=(url,options)=>options.method==="POST"&&url===target;
 for(const [label,mutate] of Object.entries({
  "another Case":(url,o)=>write(url,o)?[other+"/comments",o]:[url,o],"the Case itself":(url,o)=>write(url,o)?["/api/cases/"+id,o]:[url,o],
  "another method":(url,o)=>write(url,o)?[url,{...o,method:"PUT"}]:[url,o],"no marker":(url,o)=>write(url,o)?[url,{...o,headers:{"Content-Type":"application/json"}}]:[url,o],
  "a followed redirect":(url,o)=>write(url,o)?[url,{...o,redirect:"follow"}]:[url,o]})){
  const w=await world(t),p=await w.parameters(),plan=await w.read("internal.soc.case_comment.plan",p);
  assert.equal(plan.status,"NATIVE_PLAN");
  const {build_revision,organization_id,case_revision,comments_revision}=plan.data,before=globalThis.fetch.mock.calls.length;
  const guard="if(restrictedBuild&&allowScopedComment){",code=catalog.browserRead.toString();
  assert.ok(code.includes(guard));
  globalThis.mutateRequest=mutate;t.after(()=>{delete globalThis.mutateRequest;});
  const faulty=(0,eval)("("+code.replace(guard,guard+"[url,options]=mutateRequest(url,options);")+")");
  const binding=createHash("sha256").update(JSON.stringify([user.user_id,owner,"root",org,null])).digest("hex");
  const result=await faulty({origin:apac,op:{id:"case.comment.create",path:"/api/cases",method:"POST"},field:"trusted_binding",expected:owner,denial:false,
   approvedBuilds:catalog.approvedBuilds,binding,parameters:{id,comment},nativeEffect:"marker",nativeCaseCommentPlan:{mode:"effect",tenant_id:tenant,
    analysis_sha256:artifact,relation_revision:p.relation_revision,build_revision,organization_id,case_revision,comments_revision}});
  assert.equal(result.status,"OUTCOME_UNKNOWN",label);
  assert.deepEqual(w.posts,[],label);
  assert.ok(globalThis.fetch.mock.calls.slice(before).every(c=>c.arguments[1].method==="GET"),label);
 }
});

test("PoC APAC reads the Alerts of a Case side by side, a few at a time, and keeps their order",async t=>{
 // One after the other, 17 Alerts took 40 s on the real product, and one analysis needs the inventory several times in 60 s.
 const w=await world(t,{alerts:17,pace:20,hold:10});
 const read=()=>w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory");
 w.paths.length=0;
 const answer=await read();
 assert.equal(answer.status,"OK",JSON.stringify(answer));
 assert.equal(w.most,10);
 assert.deepEqual(answer.data.pages[0].associated_alerts.map(a=>a.id),Array.from({length:17},(_,i)=>"alert"+(i+1)).sort());
 const asked=(url,paths=w.paths)=>paths.filter(([,u])=>u===url).length;
 assert.equal(w.paths.filter(([,url])=>url.startsWith("/api/getRecord/")).length,17);
 // Who, where and whose is asked on the way in and once more on the way out, however many Alerts there are.
 for(const url of ["/auth/getcurrentuser","/auth/is_authenticated","/auth/build_hash","/api/tenants?fields=cust_name,cust_id","/api/tenants/"+tenant])
  assert.equal(asked(url),2,url);
 const one=await world(t);one.paths.length=0;
 assert.equal((await one.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory")).status,"OK");
 for(const url of ["/auth/is_authenticated","/auth/build_hash","/api/tenants?fields=cust_name,cust_id","/api/tenants/"+tenant]){
  assert.ok(asked(url)>0,url);
  assert.equal(asked(url),asked(url,one.paths),url);
 }
 assert.ok(w.paths.every(([method])=>method==="GET"));
});

test("a Case page on PoC APAC waits for few answers one after another",async t=>{
 // PoC APAC, 2026-12-24: 39 Alerts took 25 s, because each of some eighty requests waited for the one before it, and a plan
 // with its two inventories ran out of its 60 s. The answers are the same; only what does not depend on each other goes together.
 const w=await world(t,{alerts:39,wait:5});
 w.turns=0;
 const answer=await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory");
 assert.equal(answer.status,"OK");
 assert.equal(answer.data.pages.length,2);
 assert.ok(w.turns<=13,"waited "+w.turns+" times for an answer");
 // The plan for the comment and the comment itself: at 400 ms an answer, the slowest seen there, 10 s and 11 s of their 60 s.
 const p=await w.parameters();
 w.turns=0;
 const plan=await w.read("internal.soc.case_comment.plan",p);
 assert.equal(plan.status,"NATIVE_PLAN");
 assert.ok(w.turns<=25,"waited "+w.turns+" times for a plan");
 w.turns=0;
 assert.equal((await w.effect(p,plan.data)).data.assigned_id,"new1");
 assert.ok(w.turns<=27,"waited "+w.turns+" times for a comment");
});

test("AIO reads the Alerts of a Case side by side too, and asks once at each end who asks",async t=>{
 const w=await world(t,{alerts:39,wait:5,build:"1d34e22e",origin:aio});
 w.turns=0;w.paths.length=0;
 const answer=await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id});
 assert.equal(answer.status,"OK",JSON.stringify(answer).slice(0,200));
 assert.equal(answer.data.verified_alert_count,39);
 assert.equal(w.most,10);
 const asked=url=>w.paths.filter(([,u])=>u===url).length;
 assert.equal(asked("/api/asset_events"),39);
 for(const url of ["/auth/getcurrentuser","/auth/is_authenticated","/auth/build_hash","/api/tenants?fields=cust_name,cust_id","/api/tenants/"+tenant])
  assert.equal(asked(url),2,url);
 assert.ok(w.turns<=13,"waited "+w.turns+" times for an answer");
});

test("a read nobody waits for any more ends before its next request, and the next one is served",async t=>{
 const w=await world(t,{alerts:39}),given=new AbortController(),scope={selected_tenant_id:tenant,id};
 w.change=url=>{if(url==="/api/cases/"+id)given.abort();return null;};
 const ended=await w.read("internal.soc.selected_case_inventory",scope,"soc.case.inventory",given.signal);
 assert.notEqual(ended.status,"OK");assert.equal(ended.data,undefined);
 // The page under way is finished, a second one is not begun.
 assert.ok(w.paths.filter(([,url])=>url.startsWith("/api/getRecord/")).length<=20);
 w.change=null;
 assert.equal((await w.read("internal.soc.selected_case_inventory",scope,"soc.case.inventory")).status,"OK");
});

test("one comment reads the Alerts of its Case twice: once to plan it and once more when it is written",async t=>{
 // PoC APAC, 2026-12-23: a Case of 20 Alerts was read four times in one write, 426 requests, and the 60 s ran out.
 t.mock.timers.enable({apis:["Date"],now:1_800_000_000_000});
 const w=await world(t,{alerts:20});
 const records=()=>w.paths.filter(([,url])=>url.startsWith("/api/getRecord/")).length;
 // The Core reads the inventory and asks for the plan with what it says. The plan compares the Alerts and reads none again.
 const p=await w.parameters();
 let before=records();
 const first=await w.read("internal.soc.case_comment.plan",p);
 assert.equal(first.status,"NATIVE_PLAN");
 assert.equal(records(),before);
 // When it is written, later, it is planned anew, and an inventory of that age counts for nothing.
 t.mock.timers.setTime(1_800_000_061_000);
 const plan=await w.read("internal.soc.case_comment.plan",p);
 assert.equal(plan.status,"NATIVE_PLAN");
 assert.equal(records()-before,20);
 // The send asks for the Case again, for the Alerts that belong to it, its comments and whose it is, and not for each Alert.
 before=records();
 const at=w.paths.length;
 assert.equal((await w.effect(p,plan.data)).data.assigned_id,"new1");
 assert.equal(records(),before);
 const sent=w.paths.slice(at),post=sent.findIndex(([method])=>method==="POST");
 for(const url of ["/api/cases/"+id,"/api/cases/"+id+"/alerts",target,"/auth/getcurrentuser","/api/tenants/"+tenant])
  assert.ok(sent.slice(0,post).some(([,u])=>u===url),url);
});

test("a comment the product refuses is told as refused, with its reason, once the Case is seen unchanged",async t=>{
 const send=async refuse=>{
  const w=await world(t),p=await w.parameters(),plan=await w.read("internal.soc.case_comment.plan",p);
  assert.equal(plan.status,"NATIVE_PLAN");w.refuse=refuse;
  const answer=await w.effect(p,plan.data);
  assert.equal(w.posts.length,1);
  return answer.data;
 };
 for(const status of [400,409,422])
  assert.deepEqual(await send({status,body:{message:"comment is too\nlong",errors:[{limit:10}]}}),
   {admitted:true,evaluator_status:"UPSTREAM_REFUSED",reason:'comment is too long; [{"limit":10}]'});
 // Any other answer, or a comment that is there all the same, proves nothing.
 assert.deepEqual(await send({status:500,body:{message:"x"}}),{admitted:true,evaluator_status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await send({status:400,body:{message:"x"},written:true}),{admitted:true,evaluator_status:"OUTCOME_UNKNOWN"});
});

test("an Alert that reads differently since the analysis stops the plan",async t=>{
 t.mock.timers.enable({apis:["Date"],now:1_800_000_000_000});
 const w=await world(t),p=await w.parameters();
 w.change=url=>url.startsWith("/api/getRecord/")?{data:{_id:"alert1",_index:"backing",found:true,_source:{tenantid:tenant,timestamp:1000,severity:9}}}:null;
 t.mock.timers.setTime(1_800_000_061_000);
 assert.equal((await w.read("internal.soc.case_comment.plan",p)).status,"REVISION_CHANGED");
 assert.deepEqual(w.posts,[]);
});

test("an Alert that joins or leaves the Case between the plan and the send stops the send",async t=>{
 for(const change of [url=>url==="/api/cases/"+id+"/alerts"?{data:[{_id:"alert1",_index:index},{_id:"alert2",_index:index}]}:null,
  url=>url==="/api/cases/"+id+"/alerts"?{data:[]}:null]){
  const w=await world(t),p=await w.parameters(),plan=await w.read("internal.soc.case_comment.plan",p);
  assert.equal(plan.status,"NATIVE_PLAN");
  w.change=change;
  // Said as proof that nothing left, so the Case is not held by a request that never was.
  assert.deepEqual(await w.effect(p,plan.data),{status:"NATIVE_EFFECT_QUIESCED",data:{admitted:false,evaluator_status:"REVISION_CHANGED"}});
  assert.deepEqual(w.posts,[]);
 }
});

test("the sources an analysis cites are read side by side, each with all of its own checks",async t=>{
 // One after the other, the sources of one analysis took longer than a whole call may.
 const w=await world(t,{alerts:8,pace:20,hold:6}),refs=n=>Array.from({length:n},(_,i)=>({id:"alert"+(i+1),index}));
 const read=(alerts,scoped="soc.alert.detail")=>w.read("internal.soc.selected_alert_sources",{selected_tenant_id:tenant,alerts},scoped);
 w.paths.length=0;
 const answer=await read(refs(6));
 assert.equal(answer.status,"OK",JSON.stringify(answer));
 assert.equal(w.most,6);w.hold=0;
 assert.deepEqual(answer.data.items.map(row=>row.id),refs(6).map(r=>r.id));
 const asked=url=>w.paths.filter(([,u])=>u===url).length;
 const group={open:asked("/auth/is_authenticated"),person:asked("/auth/getcurrentuser"),roster:asked("/api/tenants?fields=cust_name,cust_id")};
 // The same rows as six single reads. Each of those begins and ends with its own checks, the group once for all.
 w.paths.length=0;
 for(const [i,ref] of refs(6).entries()){
  const one=await w.read("internal.soc.selected_alert",{selected_tenant_id:tenant,...ref,include_source:true},"soc.alert.detail");
  // The reread for an analysis is about the Alert alone. The single read also tells of its original event.
  const {original_event,...alone}=one.data;
  assert.deepEqual(original_event,{state:"not_read",reason:"alert_names_no_original"});
  assert.deepEqual(alone,answer.data.items[i]);
 }
 assert.deepEqual(group,{open:2,person:2,roster:2});
 assert.equal(asked("/auth/getcurrentuser"),12);
 // More than six, none, a repeated one, another purpose: refused before anything is read.
 w.paths.length=0;
 assert.equal((await read(refs(7))).status,"INVALID_INPUT");
 assert.equal((await read([])).status,"INVALID_INPUT");
 assert.equal((await read([refs(1)[0],refs(1)[0]])).status,"INVALID_INPUT");
 assert.equal((await read(refs(2),"soc.case.inventory")).status,"INVALID_INPUT");
 assert.ok(!w.paths.some(([,url])=>url.startsWith("/api/getRecord/")));
 // One of another tenant refuses them all, and nothing is still being read afterwards.
 w.change=url=>url==="/api/getRecord/"+index+"/alert3"?{data:{_id:"alert3",_index:"backing",found:true,_source:{tenantid:"2".repeat(32),timestamp:1000}}}:null;
 const refused=await read(refs(6));
 assert.notEqual(refused.status,"OK");assert.equal(refused.data,undefined);
 w.done=true;
 await new Promise(resolve=>setTimeout(resolve,80));
 assert.equal(w.late,0);assert.equal(w.open,0);
});

test("one Alert that cannot be read refuses the whole inventory, and nothing is still being read afterwards",async t=>{
 const w=await world(t,{alerts:20,pace:20,broken:"alert12"});
 const answer=await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory");
 assert.equal(answer.status,"UPSTREAM_ERROR");
 assert.equal(answer.data,undefined);
 w.done=true;
 await new Promise(resolve=>setTimeout(resolve,80));
 assert.equal(w.late,0);assert.equal(w.open,0);
 assert.equal(w.handles,0);
 // The groups after the refusal were never asked for.
 assert.ok(w.paths.filter(([,url])=>url.startsWith("/api/getRecord/")).length<20);
});

test("a session, tenant or person that changes while the Alerts are read refuses the inventory",async t=>{
 for(const [label,status,url,answer] of [["signed out","AUTH_REQUIRED","/auth/is_authenticated",{isAuthenticated:false}],
  ["another person","AUTH_REQUIRED","/auth/getcurrentuser",{data:{...user,user_id:"u2"}}],
  ["another build","REVISION_CHANGED","/auth/build_hash",{data:"other"}],
  ["tenant gone","NOT_OBSERVED","/api/tenants?fields=cust_name,cust_id",{data:[{cust_id:"2".repeat(32),cust_name:"Other"}]}],
  ["tenant moved","FORBIDDEN","/api/tenants/"+tenant,{data:{cust_id:tenant,org_id:"org-2"}}]]){
  const w=await world(t,{alerts:7});
  w.change=path=>w.paths.some(([,u])=>u.startsWith("/api/getRecord/"))&&path===url?answer:null;
  const result=await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory");
  assert.notEqual(result.status,"OK",label);assert.equal(result.data,undefined,label);
  assert.equal(result.status,status,label);
 }
});

test("what the product refuses in the middle of a call ends it, without waiting for the check at its end",async t=>{
 for(const [code,status] of [[401,"AUTH_REQUIRED"],[403,"FORBIDDEN"]]){
  const w=await world(t,{alerts:39});let refused=0;
  w.status=url=>url.endsWith("/alert12")?(refused=w.paths.length,code):200;
  assert.deepEqual(await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory"),{status});
  assert.ok(w.paths.length-refused<=20,"went on for "+(w.paths.length-refused));
 }
});

test("a Case too large for one call is read on by the next one",async t=>{
 const w=await world(t,{alerts:90,wait:5}),scope={selected_tenant_id:tenant,id};
 const read=until=>w.read("internal.soc.selected_case_inventory",scope,"soc.case.inventory",undefined,until);
 const records=()=>w.paths.filter(([,url])=>url.startsWith("/api/getRecord/")).length;
 // Hardly any time left: one page is read, the call says that it is not finished, and nothing of it is given out.
 assert.deepEqual(await read(performance.now()+8000),{status:"READING_UNFINISHED"});
 assert.equal(records(),20);
 assert.deepEqual(await read(performance.now()+8000),{status:"READING_UNFINISHED"});
 assert.equal(records(),40);
 const whole=await read(performance.now()+60000);
 assert.equal(whole.status,"OK",JSON.stringify(whole).slice(0,200));
 assert.equal(whole.data.verified_alert_count,90);
 assert.equal(records(),90);
 // Finished is finished: the next call reads the Case from its beginning.
 assert.deepEqual(await read(performance.now()+8000),{status:"READING_UNFINISHED"});
 assert.equal(records(),110);
 // The Case got other Alerts meanwhile. What was read of it is void, and the reading starts anew.
 const names=Array.from({length:21},(_,i)=>({_id:"alert"+(i+1),_index:index}));
 w.change=url=>url==="/api/cases/"+id+"/alerts"?{data:names}:null;
 const other=await read(performance.now()+60000);
 assert.equal(other.status,"OK",JSON.stringify(other).slice(0,200));
 assert.equal(other.data.verified_alert_count,21);
 assert.equal(records(),131);
});

test("a metric that starts, stops or is replaced is a change of the Case, its running clock is not",async t=>{
 for(const metric of [{state:"done"},{stopped_at:2000},{started_at:1001},{name:"Time to Resolve"}]){
  const w=await world(t),p=await w.parameters(),plan=await w.read("internal.soc.case_comment.plan",p);
  assert.equal(plan.status,"NATIVE_PLAN",JSON.stringify(plan));
  w.metric=metric;
  const answer=await w.effect(p,plan.data);
  assert.deepEqual([answer.data?.admitted,answer.data?.evaluator_status],[false,"REVISION_CHANGED"],JSON.stringify(metric));
  assert.deepEqual(w.posts,[]);
 }
});

test("an identical concurrent comment cannot stand in for a missing receipt",async t=>{
 const w=await world(t),p=await w.parameters(),plan=await w.read("internal.soc.case_comment.plan",p);
 const result=await w.effect(p,plan.data);
 assert.equal(result.data.assigned_id,"new1");
 const mine=w.comments.pop();
 w.comments.push({...mine,_id:"other"});
 assert.equal((await w.readback(p,plan.data,null)).status,"NOT_OBSERVED");
 w.comments.push(mine);
 assert.equal((await w.readback(p,plan.data,"new1")).status,"CONFLICT");
 assert.equal(w.posts.length,1);
});

test("each failed inventory releases its page handle",async t=>{
 const w=await world(t,{broken:"alert1"});
 for(let i=0;i<2;i++){
  const result=await w.read("internal.soc.selected_case_inventory",{selected_tenant_id:tenant,id},"soc.case.inventory");
  assert.notEqual(result.status,"OK");
  assert.equal(w.handles,0);
 }
});
