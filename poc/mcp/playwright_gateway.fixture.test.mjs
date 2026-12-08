import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {createHash} from "node:crypto";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {browserRead} from "../browser/read_catalog.mjs";
import {openPlaywrightBinding} from "../browser/playwright_binding.mjs";
import {allowPlaywrightRequest} from "../browser/playwright_policy.mjs";
import {createRelayCertificate} from "../browser/pinned_browser_proxy.mjs";
import {createReadMcpServer} from "./native_read_batch.mjs";

test("synthetic Chromium login hands back one session for browser tools, PNG delivery and logout",{timeout:300000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const build="synthetic-playwright-gateway-build",fixtureDigest=createHash("sha256").update(build).digest("hex");
 let loggedIn=false,tokens=0,logouts=0,revoked=false,alertMode,searches=0,relatedMode,aggregations=0,aggregationMode,unknownRequests=0;
 const alertIndex="aella-ser-2026.12.01",alertId="alert-1";
 const alertPath="/alerts/alert/"+alertIndex+"/"+alertId;
 const timestamp=Date.UTC(2026,11,1);
 const searchWindow={start:timestamp-1000,end:timestamp+1000,offset:0,limit:2,min_score:70};
 const countWindow={start:timestamp-1000,end:timestamp+1000,min_score:70};
 const conditions={modifier:"or",conditions:[{modifier:"and",conditions:[
   {field:"event_type",type:"string",op:"==",value:["fixture-event"]}
 ]}]};
 const athDefinition={input:{search:{indices:["aella-ser-*"],reference:"query-1",aggs:{},time_range:{range:{}}}},
   condition:{compare:{"ctx.payload.hits.total.value":{gte:3}}},actions:{configured:{email:{}}}};
 const hasSession=request=>loggedIn&&request.headers.cookie?.includes("fixture_login=synthetic");
 const server=https.createServer({key,cert},(req,res)=>{
   const json=(data,status=200)=>res.writeHead(status,{"content-type":"application/json"}).end(JSON.stringify(data));
   if(req.url==="/auth/build_hash")return json({data:build});
   if(req.url==="/auth/is_authenticated")return json({isAuthenticated:!!hasSession(req)});
   if(req.url==="/auth/getcurrentuser")return hasSession(req)?
     json({data:{user_id:"fixture-id",name:"synthetic",user_role:"tenant",cust_id:"fixture-tenant",org_id:"fixture-org"}}):json({},403);
   if(req.url==="/local/login/callback"&&req.method==="POST"){
     tokens++;
     loggedIn=true;
     return res.writeHead(204,{"set-cookie":"fixture_login=synthetic; HttpOnly; Secure; Path=/"}).end();
   }
   if(req.url==="/api/auth/logout"&&req.method==="POST"&&hasSession(req)){
     logouts++;
     loggedIn=false;
     return json({});
   }
   if(req.url==="/")return res.writeHead(302,{location:"/login"}).end();
   if(req.url==="/login")return res.writeHead(200,{"content-type":"text/html"}).end(
     '<button onclick="fetch(\'/local/login/callback\',{method:\'POST\'}).then(()=>location.assign(\'/home\'))">Fixture sign in</button>');
   if(req.url==="/cases/case-detail/case-1"&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end(
       '<main>Fixture case</main><button role="tab" onclick="document.querySelector(\'#tab\').textContent=\'case timeline\'">Timeline</button>'+
       '<button role="tab">Analysis</button><output id="tab"></output>');
   if(req.url==="/alerts"&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Fixture alerts</main><button>Search</button>");
   if(req.url===alertPath&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Fixture alert detail</main>");
   if(req.url==="/api/asset_events"&&req.method==="POST"&&hasSession(req)){
     (async()=>{
       let raw="";
       for await(const chunk of req)raw+=chunk;
       const {query}=JSON.parse(raw);
       if(query.size===0){
         aggregations++;
         assert.deepEqual(query,{size:0,timeout:"2s",track_total_hits:false,
           query:{constant_score:{filter:{bool:{must:[{range:{timestamp:{gte:countWindow.start,lte:countWindow.end}}},
             {range:{score:{gte:70}}},{term:{"tenantid.keyword":"fixture-tenant"}}]}}}},
           aggs:{events_by_minute:{date_histogram:{field:"timestamp",fixed_interval:"1m",min_doc_count:1}}}});
         if(aggregationMode==="denied")return json({},403);
         return json({data:{timed_out:false,_shards:{failed:aggregationMode==="partial"?1:0},aggregations:{
           events_by_minute:{buckets:aggregationMode==="empty"?[]:[{key:timestamp,doc_count:1}]}}}});
       }
       if(Object.hasOwn(query,"from")){
         searches++;
         assert.deepEqual([query.from,query.size],[0,2]);
         assert.deepEqual(query.query.constant_score.filter.bool.must,
           [{range:{timestamp:{gte:searchWindow.start,lte:searchWindow.end}}},{range:{score:{gte:70}}},{term:{"tenantid.keyword":"fixture-tenant"}}]);
         assert.ok(query._source.includes("tenantid"));
       }else{
         assert.deepEqual(query.query.constant_score.filter.bool.must,
           [{term:{"tenantid.keyword":"fixture-tenant"}},{term:{_index:alertIndex}},{ids:{values:[alertId]}}]);
       }
       const hit={_id:alertId,_index:alertIndex,_source:{tenantid:alertMode==="foreign"?"foreign-tenant":"fixture-tenant",timestamp,score:80,private:"discard"}};
       return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:alertMode==="missing"?[]:[hit]}}});
     })().catch(()=>res.destroy());
     return;
   }
   if(["/dashboards/visualize/dash-1","/visualize/creation/dashboards/custom?dashboard=dash-1"].includes(req.url)&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end("<h1>Fixture custom dashboard</h1><output>Counter: 17</output>");
   if(req.url==="/dashboards/visualize/dash-other"&&hasSession(req))
     return res.writeHead(302,{location:"/dashboards/visualize/dash-1"}).end();
   if(req.url==="/api/custom_objects/dashboard/dash-1?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:{id:"dash-1",name:"Fixture custom dashboard",object_type:"dashboard",cust_id:"fixture-tenant",
       data:{id:"dash-1",version:"v2",charts:[{templateID:"chart-1",type:"custom",chart_type:"counter",
         density_layouts:{12:{x:1,y:0,w:3,h:1}}}]}}});
   if(req.url==="/api/custom_objects/chart/chart-1?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:{id:"chart-1",object_type:"chart",cust_id:"fixture-tenant",data:{chart_type:"counter",
       config:{index:"aella-ser-*",title:"Fixture counter",isSplit:false,isInline:false,value_field:"doc_count"},aggs:[]}}});
   if(req.url==="/api/dashboard/chart-data"&&req.method==="POST"&&hasSession(req)){
     (async()=>{
       let raw="";
       for await(const chunk of req)raw+=chunk;
       assert.deepEqual(JSON.parse(raw),{chart_id:"chart-1",dashboard_id:"dash-1",cust_id:"fixture-tenant",
         chart_dashboard_type:"custom",dimensions:{x:1,y:0,w:3,h:1},
         filters:{timeObj:{type:"absolute",from:timestamp-1000,to:timestamp}},output_params:{data:true}});
       return json({tracking:{dashboard_id:"dash-1",chart_id:"chart-1"},data:{value:17,private:"discard"}});
     })().catch(()=>res.destroy());
     return;
   }
   if(req.url==="/api/queries/query-1"&&hasSession(req))
     return json({data:{id:"query-1",type:"query",cust_id:"fixture-tenant",org_id:"fixture-org",conditions}});
   if(req.url==="/api/alert_watchers/ath-1"&&hasSession(req))
     return json({data:{id:"ath-1",name:"Fixture ATH",cust_id:"fixture-tenant",org_id:"fixture-org",
       tenants:["fixture-tenant"],tenant_grps:[],conf:JSON.stringify(athDefinition)}});
   if(req.url==="/api/queries/_test"&&req.method==="POST"&&hasSession(req)){
     (async()=>{
       let raw="";
       for await(const chunk of req)raw+=chunk;
       assert.deepEqual(JSON.parse(raw),{type:"query",cust_id:"fixture-tenant",data_source:["aella-ser-*"],
         time_range:{type:"absolute",from:timestamp/1000-1,to:timestamp/1000+1},conditions,limit:1});
       return json({data:{total:2,results:[{_source:{tenantid:"fixture-tenant",event_type:"fixture-event",timestamp,secrets:"discard"}}]}});
     })().catch(()=>res.destroy());
     return;
   }
   if(req.url==="/system/collect/sensors"&&hasSession(req))return json({},403);
   if(req.url==="/api/devices/sensor-1"&&hasSession(req))
     return json({data:{engid:"sensor-1",cust_id:"fixture-tenant",sifter_policy_id:"profile-1",sifter_policy:"fixture-policy"}});
   if(req.url==="/api/sifter_policies/profile-1?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:{id:"profile-1",name:"Fixture sensor",cust_id:"fixture-tenant",type:"",receiver_ids:["receiver-1"],
       dev_conf:JSON.stringify({ipport_groups:{HOME_NET:"[192.0.2.0/24]",EXTERNAL_NET:"any"},private:"discard"})}});
   if(req.url==="/api/enrich/private_ip_ranges?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:[{cust_id:"fixture-tenant",cidr:["198.51.100.0/24"],private:"discard"}]});
   if(req.url==="/api/enrich/custom_geo?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:[{cust_id:"fixture-tenant",ip:"192.0.2.7",latitude:"10",longitude:"-20",city:"Lab",private:"discard"}]});
   if(req.url==="/api/receivers/receiver-1?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:{id:"receiver-1",cust_id:"fixture-tenant",name:"Fixture receiver",type:"json",
       connection_status:"connected",receiver_conf:"private-fixture-config"}});
   if(req.url==="/api/receivers/denied?cust_id=fixture-tenant"&&hasSession(req))return json({},403);
   if(req.url==="/api/system-config/system_notification?cust_id=fixture-tenant"&&hasSession(req))
     return json({data:{cust_id:"fixture-tenant",key:"system_notification",val_str:JSON.stringify({
       configuration:{license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false},
       recipient:{use_recipient:true,recipients:["private-fixture@example.invalid"]}
     })}});
   if(req.url==="/api/cases/case-1"&&hasSession(req))
     return json({data:{_id:"case-1",cust_id:"fixture-tenant",status:"New",severity:"Low",size:2,private:"discard"}});
   if(req.url==="/api/cases/case-1/alerts"&&hasSession(req)){
     if(relatedMode==="denied")return json({},403);
     const item={_id:alertId,_index:alertIndex,private:"discard"};
     return json({data:relatedMode==="duplicate"?[item,item]:[item]});
   }
   if(req.url==="/home"&&hasSession(req))
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Fixture dashboard</main><button>Search</button>");
   if(req.url==="/unreviewed"&&hasSession(req)){
     unknownRequests++;
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Unreviewed data</main>");
   }
   return json({},403);
 });
 let binding,cancelledBinding,fixturePage,serverMcp,client;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   const allocate=()=>openPlaywrightBinding({origin,pin:"sha256//"+pin,account:"synthetic",loginTtlMs:15000,sessionTtlMs:600000,
     allowRequest:allowPlaywrightRequest,captureAllowed:surface=>["dashboard","case_detail","dashboard_detail"].includes(surface),
     attachHuman:async({page})=>{
       fixturePage=page;
       // Supply only this fixture's build fingerprint. The production adapter
       // continues to require its reviewed build and identity evidence.
       const evaluate=page.evaluate.bind(page);
       page.evaluate=(fn,input)=>evaluate(fn,fn===browserRead?{...input,buildDigest:fixtureDigest}:input);
       await page.getByRole("button",{name:"Fixture sign in"}).click();
       await page.waitForURL(origin+"/home");
       return {revoke:async()=>{revoked=true;return true;},close:async()=>{}};
     }});
   binding=await allocate();
   assert.equal(await fixturePage.evaluate(()=>fetch("/unreviewed",{method:"POST"}).then(response=>response.status)),403);
   assert.equal(unknownRequests,0,"the pre-proof human phase blocked an unreviewed submission with a native cookie");
   const mcp=await createReadMcpServer(binding.proof,{browserUi:binding.ui,readArtifact:binding.readArtifact,logoutCurrent:binding.logoutCurrent});
   serverMcp=mcp.server;
   const [ct,st]=InMemoryTransport.createLinkedPair();
   client=new Client({name:"playwright-fixture",version:"0.0.1"});
   await serverMcp.connect(st);
   await client.connect(ct);
   const call=async(name,arguments_={})=>JSON.parse((await client.callTool({name,arguments:arguments_})).content[0].text);
   assert.deepEqual(await call("browser_snapshot"),{status:"AUTH_REQUIRED"});
   assert.deepEqual(await call("browser_preview"),{status:"AUTH_REQUIRED"});
   assert.deepEqual(await call("browser_search_events",searchWindow),{status:"AUTH_REQUIRED"});
   assert.deepEqual(await call("browser_count_events",countWindow),{status:"AUTH_REQUIRED"});
   assert.equal(aggregations,0);
   assert.deepEqual(await call("browser_inspect_object",{kind:"case"}),{status:"AUTH_REQUIRED"});
   assert.deepEqual(await call("browser_post_install_audit"),{status:"AUTH_REQUIRED"});
   assert.equal(await binding.returnControl(),true);
   assert.equal(revoked,true);
   assert.equal(tokens,1);
   assert.deepEqual(await call("browser_navigate",{surface:"page",path:"/home"}),{status:"OK",data:{surface:"dashboard"}});
   const ready=await call("browser_ready",{target:{surface:"page",path:"/home"},
     witnesses:[{role:"button",name:"Search"}],wait_ms:1000});
   assert.equal(ready.data.state,"READY");
   assert.deepEqual(await call("browser_snapshot"),{status:"OK",data:{surface:"dashboard",controls:["search"]}});
   assert.deepEqual(await call("browser_navigate",{surface:"page",path:"/unreviewed"}),{status:"INVALID_INPUT"});
   const blockedResource=fixturePage.waitForResponse(response=>new URL(response.url()).pathname==="/unreviewed");
   await fixturePage.evaluate(()=>{
     const image=document.createElement("img");
     image.src="/unreviewed";
     document.body.append(image);
     history.pushState(null,"","/unreviewed");
   });
   assert.equal((await blockedResource).status(),403);
   assert.equal(unknownRequests,0);
   assert.deepEqual(await call("browser_observe",{view:"interactive"}),{status:"SURFACE_NOT_OBSERVED"});
   assert.deepEqual(await call("browser_preview"),{status:"SURFACE_NOT_OBSERVED"});
   assert.deepEqual(await call("browser_navigate",{surface:"dashboard"}),{status:"OK",data:{surface:"dashboard"}});
   assert.deepEqual(await binding.inspectVisibleCase(),{status:"SURFACE_NOT_OBSERVED"});
   assert.deepEqual(await call("browser_navigate",{surface:"page",path:"/cases/case-detail/case-1"}),
     {status:"OK",data:{surface:"case_detail",object:{kind:"case",id:"case-1"}}});
   assert.deepEqual(await call("browser_inspect_object",{kind:"case"}),{status:"OK",data:{id:"case-1",cust_id:"fixture-tenant",
     status:"New",severity:"Low",alert_count:2}});
   const related={kind:"case",alert:{id:alertId,index:alertIndex}};
   assert.deepEqual((await call("browser_inspect_object",related)).data.related_alert,related.alert);
   assert.deepEqual(await call("browser_inspect_object",{kind:"case",alert:{...related.alert,id:"unrelated"}}),{status:"NOT_OBSERVED"});
   relatedMode="duplicate";
   assert.deepEqual(await call("browser_inspect_object",related),{status:"UPSTREAM_ERROR"});
   relatedMode="denied";
   assert.deepEqual(await call("browser_inspect_object",related),{status:"FORBIDDEN"});
   relatedMode=null;
   alertMode="foreign";
   assert.deepEqual(await call("browser_inspect_object",related),{status:"FORBIDDEN"});
   alertMode=null;
   assert.equal((await call("browser_select",{control:"timeline"})).status,"OK");
   assert.equal(await fixturePage.locator("#tab").textContent(),"case timeline");
   const timeline=await call("browser_capture",{kind:"element",control:"timeline"});
   assert.equal(timeline.status,"OK");
   assert.deepEqual(timeline.data.scope.object,{kind:"case",id:"case-1"});
   assert.equal((await call("browser_navigate",{surface:"alerts"})).status,"OK");
   assert.deepEqual(await binding.inspectVisibleAlert(),{status:"SURFACE_NOT_OBSERVED"});
   assert.deepEqual(await call("browser_search_events",{...searchWindow,cust_id:"foreign"}),{status:"INVALID_INPUT"});
   assert.equal(searches,0);
   assert.deepEqual(await call("browser_count_events",{...countWindow,aggs:{}}),{status:"INVALID_INPUT"});
   assert.equal(aggregations,0);
   const countResult={window_start:countWindow.start,window_end:countWindow.end,completeness:"unverified"};
   assert.deepEqual(await call("browser_count_events",countWindow),
     {status:"OK",data:{items:[{minute_start:timestamp,event_count:1}],...countResult}});
   aggregationMode="empty";
   assert.deepEqual(await call("browser_count_events",countWindow),{status:"OK",data:{items:[],...countResult}});
   aggregationMode="denied";
   assert.deepEqual(await call("browser_count_events",countWindow),{status:"FORBIDDEN"});
   aggregationMode="partial";
   assert.deepEqual(await call("browser_count_events",countWindow),{status:"UPSTREAM_ERROR"});
   assert.equal(aggregations,4);
   const checked=await call("browser_search_events",searchWindow);
   assert.equal(checked.status,"OK");
   assert.deepEqual(checked.data.items,[{timestamp,score:80,alert:{id:alertId,index:alertIndex}}]);
   assert.equal(checked.data.pagination,"unstable_snapshot");
   assert.deepEqual(await call("browser_navigate",{surface:"alert_detail",...checked.data.items[0].alert}),
     {status:"OK",data:{surface:"alert_detail",object:{kind:"alert",id:alertId,index:alertIndex}}});
   assert.deepEqual(await binding.inspectVisibleAlert(),{status:"OK",data:{id:alertId,index:alertIndex,timestamp,score:80}});
   alertMode="foreign";
   assert.deepEqual(await call("browser_search_events",searchWindow),{status:"FORBIDDEN"});
   assert.deepEqual(await call("browser_inspect_object",{kind:"alert"}),{status:"FORBIDDEN"});
   alertMode="missing";
   assert.deepEqual(await binding.inspectVisibleAlert(),{status:"NOT_OBSERVED"});
   alertMode="current";
   const audit=await call("browser_post_install_audit",{inventory:false,
     alert:{id:alertId,index:alertIndex,start:timestamp-1000,end:timestamp+1000}});
   assert.equal(audit.status,"OK");
   assert.equal(audit.data.verification.detection,"ALERT_OBSERVED");
   assert.equal(audit.data.verification.configuration_readback,"NOT_RUN");
   assert.equal(audit.data.verification.notification_delivery,"NOT_RUN");
   assert.deepEqual(audit.data.observations.detection,{status:"ALERT_OBSERVED",window_start:timestamp-1000,window_end:timestamp+1000,timestamp});
   const sensorAudit=await call("browser_post_install_audit",{inventory:false,
     sensor_ids:{sensor_id:"sensor-1",profile_id:"profile-1"},private_ip:{cidr:"198.51.100.0/24"},custom_geo:{ip:"192.0.2.7"}});
   assert.deepEqual(sensorAudit.data.observations.sensor_ids,{status:"SAVED_AND_ASSIGNED",sensor_id:"sensor-1",profile_id:"profile-1",
     networks:{home:{mode:"specific",cidrs:["192.0.2.0/24"]},external:{mode:"any",cidrs:[]}},propagation:"NOT_VERIFIED"});
   assert.deepEqual(sensorAudit.data.observations.private_ip,{status:"RANGE_SAVED",cidr:"198.51.100.0/24",event_effect:"NOT_VERIFIED"});
   assert.deepEqual(sensorAudit.data.observations.custom_geo,{status:"OVERRIDE_SAVED",ip:"192.0.2.7",event_effect:"NOT_VERIFIED",
     override:{latitude:10,longitude:-20,city:"Lab",countryName:"",countryCode:"",region:""}});
   const missingEnrichment=await call("browser_post_install_audit",{inventory:false,private_ip:{cidr:"192.0.2.0/24"}});
   assert.deepEqual(missingEnrichment.data.observations.private_ip,{status:"RANGE_NOT_SAVED",cidr:"192.0.2.0/24",event_effect:"NOT_VERIFIED"});
   const notifications=await call("browser_post_install_audit",{inventory:false,notification_settings:true,receiver:{id:"receiver-1"}});
   assert.deepEqual(notifications.data.observations.notifications,{status:"OBSERVED",system_recipients_enabled:true,
     triggers:{license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false}});
   assert.equal(notifications.data.verification.notification_delivery,"NOT_RUN");
   assert.doesNotMatch(JSON.stringify(notifications),/private-fixture/u);
   assert.deepEqual(notifications.data.observations.receiver,{status:"OBSERVED",id:"receiver-1",name:"Fixture receiver",
     type:"json",connection_status:"connected",telemetry:"NOT_VERIFIED"});
   const deniedReceiver=await call("browser_post_install_audit",{inventory:false,receiver:{id:"denied"}});
   assert.deepEqual(deniedReceiver.data.observations.receiver,{status:"FORBIDDEN"});
   const time={start:timestamp-1000,end:timestamp+1000};
   const evidence={window_start:time.start,window_end:time.end,reported_total:2,match_observed:true,completeness:"unverified"};
   assert.deepEqual(await call("browser_preview_query",{kind:"saved_query",id:"query-1",...time}),
     {status:"OK",data:{id:"query-1",...evidence}});
   assert.deepEqual(await call("browser_preview_query",{kind:"ath",id:"ath-1",...time}),
     {status:"OK",data:{id:"ath-1",...evidence,minimum_hits:3,threshold_met:false}});
   assert.deepEqual(await call("browser_preview_query",{kind:"ath",id:"ath-1",...time,actions:true}),{status:"INVALID_INPUT"});
   assert.equal((await call("browser_navigate",{surface:"sensors"})).status,"FORBIDDEN");
   assert.equal((await call("browser_navigate",{surface:"dashboard"})).status,"OK");
   assert.deepEqual(await binding.inspectVisibleDashboard(),{status:"SURFACE_NOT_OBSERVED"});
   const counter={chart_id:"chart-1",start:timestamp-1000,end:timestamp,density:12};
   assert.deepEqual(await call("browser_inspect_object",{kind:"dashboard",counter}),{status:"SURFACE_NOT_OBSERVED"});
   for(const view of ["classic","hub"]){
     const object={kind:"dashboard",id:"dash-1",view};
     assert.deepEqual(await call("browser_navigate",{surface:"dashboard_detail",id:"dash-1",view}),
       {status:"OK",data:{surface:"dashboard_detail",object}});
     assert.deepEqual(await binding.inspectVisibleDashboard(),{status:"OK",data:{
       id:"dash-1",name:"Fixture custom dashboard",chart_count:1,layout:"v2"}});
     const readback=await call("browser_inspect_object",{kind:"dashboard",counter});
     assert.deepEqual(readback,{status:"OK",data:{id:"dash-1",counter:{dashboard_id:"dash-1",chart_id:"chart-1",
       value:17,window_start:counter.start,window_end:counter.end}}});
     await fixturePage.getByText("Counter: "+readback.data.counter.value,{exact:true}).waitFor({state:"visible"});
     const png=await call("browser_capture",{kind:"viewport"});
     assert.equal(png.status,"OK");
     assert.deepEqual(png.data.scope.object,object);
   }
   assert.deepEqual(await call("browser_inspect_object",{kind:"dashboard",counter:{...counter,chart_id:"unattached"}}),{status:"NOT_OBSERVED"});
   assert.deepEqual(await call("browser_inspect_object",{kind:"dashboard",counter:{...counter,dashboard_id:"foreign"}}),{status:"INVALID_INPUT"});
   assert.deepEqual(await call("browser_navigate",{surface:"dashboard_detail",id:"dash-other",view:"hub"}),
     {status:"SURFACE_NOT_OBSERVED"});
   assert.deepEqual(await call("browser_navigate",{surface:"dashboard_detail",id:"dash-1"}),{status:"INVALID_INPUT"});
   assert.equal((await call("browser_navigate",{surface:"dashboard"})).status,"OK");
   const capture=await call("browser_capture",{kind:"element",control:"search"});
   assert.equal(capture.status,"OK");
   const retrieved=(await client.readResource({uri:capture.data.uri})).contents[0];
   const bytes=Buffer.from(retrieved.blob,"base64");
   assert.equal(createHash("sha256").update(bytes).digest("hex"),capture.data.sha256);
   const preview=await client.callTool({name:"browser_preview",arguments:{}});
   assert.equal(preview.isError,false);
   assert.equal(preview.content[0].type,"image");
   assert.equal(preview.content[0].mimeType,"image/jpeg");
   assert.equal(Buffer.from(preview.content[0].data,"base64").readUInt16BE(0),0xffd8);
   const previewInfo=JSON.parse(preview.content[1].text).data;
   assert.deepEqual(previewInfo,{surface:"dashboard",width:1280,height:720,masked:false,masked_regions:0});
   assert.notEqual(preview.content[0].data,retrieved.blob);
   // A model can inspect the same capture visually; the image content is the unmodified original (no re-encoding).
   const viewed=await client.callTool({name:"artifact_view",arguments:{id:capture.data.id}});
   assert.equal(viewed.isError,false);
   assert.equal(viewed.content[0].type,"image");
   assert.equal(viewed.content[0].mimeType,"image/png");
   assert.equal(createHash("sha256").update(Buffer.from(viewed.content[0].data,"base64")).digest("hex"),capture.data.sha256);
   assert.equal((await call("logout")).status,"OK");
   assert.equal(logouts,1);
   assert.equal(fixturePage.isClosed(),true);
   assert.deepEqual(await call("browser_preview"),{status:"AUTH_REQUIRED"});
   await assert.rejects(client.readResource({uri:capture.data.uri}),/Artifact unavailable/);
   const afterLogout=await client.callTool({name:"artifact_view",arguments:{id:capture.data.id}});
   assert.equal(afterLogout.isError,true);
   assert.ok(afterLogout.content.every(item=>item.type==="text"));

   // Native readiness was observed, but the second human cancels before
   // hand-back. The pinned relay must permit only that session's logout.
   cancelledBinding=await allocate();
   assert.equal(await cancelledBinding.humanReady(),true);
   assert.deepEqual(await cancelledBinding.proof.status(),{authenticated:false});
   await cancelledBinding.cancelHuman();
   assert.equal(await cancelledBinding.returnControl(),false);
   assert.equal(tokens,2);
   assert.equal(logouts,2);
   assert.equal(loggedIn,false);
   assert.equal(fixturePage.isClosed(),true);
 }finally{
   await client?.close();
   await serverMcp?.close();
   await binding?.dispose();
   await cancelledBinding?.dispose();
   if(server.listening)await new Promise(resolve=>server.close(resolve));
 }
});
