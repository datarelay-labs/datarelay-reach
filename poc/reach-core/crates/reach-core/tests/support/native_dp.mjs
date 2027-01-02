// Synthetic loopback DP only. No real credentials, no external targets.
import https from "node:https";
import {createServer} from "node:net";
import {isDeepStrictEqual} from "node:util";
import {createInterface} from "node:readline";
import {createRelayCertificate} from "../../../../../browser/pinned_browser_proxy.mjs";
const {key,cert,pin}=await createRelayCertificate();
const build="reach-private-native-process-fixture-v1";
const selectedMode=process.argv.includes("--selected-query-read");
const configReview=process.argv.includes("--config-review");
let configFault="normal",configReads=0,configEffects=0,configAssignmentReads=0,configQueries=0;
const configProfile={id:"profile-1",cust_id:"tenant-fixture",org_id:"org-fixture",name:"Lab",type:"modular_sensor",receiver_ids:["r1"],
 dev_conf:JSON.stringify({enabled_modules:{module_list:["network traffic","log forwarder","sandbox"]},ipport_groups:{HOME_NET:"any",EXTERNAL_NET:"any"},sensor:{log_forwarder:{worker_num:2,batch_size:100,filter_list:[]}},pre_dpi:{traffic_filtering_enabled:0,traffic_filtering_select:"accept",traffic_filtering_expression:[]},dpi:{classify_enabled:1,metadata_enabled:1}})};
const configConnector={_id:"c1",name:"Lab AD",category:"idp",type:"ad",cust_id:"tenant-fixture",org_id:"org-fixture",active:true,run_on:"sensor-1",
 is_collect:true,is_respond:false,modified_at:3,conf:JSON.stringify({interval:"5",ad_domain:"example.invalid",use_ssl:true}),filter_list:[]};
const configLog={_id:"log-1",cust_id:"tenant-fixture",org_id:"org-fixture",addresses:["192.0.2.1"],ingestion_port:514,tls:false,udp:true,parser_port:5523,parser_port_name:"AIX"};
const configReceiver={id:"r1",name:"Lab",cust_id:"tenant-a",org_id:"org-fixture",type:"json",dr_name:"",ip:"receiver.example.invalid",port:8088,
 receiver_conf:JSON.stringify({transport:"http",retained_option:"preserve"})};
const reviewMode=process.argv.includes("--selected-query-review");
const compositeMode=process.argv.includes("--selected-soc-composite");
const selectedRef=tenant=>({_id:compositeMode?
  "12345678-1234-4123-8123-123456789ab"+(tenant==="tenant-a"?"a":"b")+"1797468000000-"+Buffer.from("aella-ser-fixture").toString("base64"):
  "event-"+tenant,_index:"aella-ser-fixture"});
let reviewFault="normal",reviewQueryReads=0,reviewWatcherReads=0,reviewInventoryReads=0,reviewPosts=0;
const reviewConditions={modifier:"or",conditions:[
 {modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["dns"]},{field:"score",type:"number",op:">=",value:[70]}]},
 {modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["http"]}]}]};
const sharedConditions={modifier:"or",conditions:[{modifier:"and",conditions:[
 {field:"event_name",type:"string",op:"==",value:["ade_outbytes_anomaly"],caseSensitive:false},
 {field:"mode",type:"string",op:"==",value:["device"],caseSensitive:false}]}]};

let investigationMode="normal",investigationCaseReads=0,investigationRelationReads=0,investigationAlertReads=0;
const reportPeriodMode=process.argv.includes("--report-period");
let periodRepeatedKeys=false,periodSourceDrift=false,periodSourceReads=[];
const caseEvidenceMode=process.argv.includes("--case-evidence");
let caseEvidenceFault="normal",caseEvidenceReads=0,caseEvidenceRelations=0,reviewDriftAt=null;
const evidenceRefs=tenant=>Array.from({length:caseEvidenceFault==="empty"||caseEvidenceFault==="missing"?0:caseEvidenceFault==="ten-alerts"?10:caseEvidenceFault.startsWith("large-")?36:5},(_,i)=>
  ({_id:"case-evidence-"+tenant+"-"+i,_index:caseEvidenceFault==="old-places"||caseEvidenceFault==="old-place"&&i===0?"aella-ser-Old place":i===4?"aella-ser-fixture-other":"aella-ser-fixture"}));
// Only the explicitly enabled loopback test has a writable Case and an
// explicit tenant-detail organization witness. All other selected fixtures remain read-only.
let commentFixture=false,commentWrites=0,commentFault="normal";
const labAlert={_id:"lab-alert",_index:"aella-ser-2026.12.22-tenant-a",_source:{tenantid:"tenant-a",event_status:"New",event_tags:[{tag:"keep"}]}};let alertChanges=0,alertLate=null,labType=null,typeChanges=0;
const athRows=[];let athWrites=0,athChanges=0,athChangeLost=false,athRefuse=false,athRun=null;
let alertReadbackComments;
const analystNote={_id:"analyst-note",case_id:"case-tenant-a",user:"fixture-analyst",comment:"Existing analyst note"};
let hiddenComments=[];
const fixtureComments=[analystNote];
let releaseComment;

const primaryIdentity={name:"fixture",user_id:"fixture-user",user_role:selectedMode?"root":"tenant",
 ...(selectedMode?{}:{cust_id:"tenant-fixture"}),org_id:"org-fixture"};
let athObservationChanged=false,selectedForeign=false,selectedRequests=[],selectedEffects=0,selectedDetails=[],selectedCaseReads=0,selectedWatcherPaths=[],selectedWatcherDrift=false,selectedHistoryForeign=false,selectedHistoryReads=[],selectedLifecycleQueryDrift=false,selectedLifecycleQueryReads=0,selectedEventRequests=[],selectedReportRequests=[];
const conditions={modifier:"or",conditions:[{modifier:"and",conditions:[
  {field:"event_type",type:"string",op:"==",value:["fixture-event"]}
]}]};
function definition(minutes,name="Fixture ATH",queryId="query-1",hits=2){
 const interval=minutes+"m",scheduled="{{ctx.trigger.scheduled_time}}";
 return {input:{search:{indices:["aella-ser-*"],reference:queryId,aggs:{},
   time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
   trigger:{schedule:{interval}},condition:{compare:{"ctx.payload.hits.total.value":{gte:hits}}},
   actions:{},metadata:{name,query_id:queryId,interval:{type:"m",value:minutes},actions:{}}};
}
let minutes=5,writes=0,validWrites=0,creationWrites=0,validCreations=0;
const edit=process.argv.includes("--definition-edit"),replace=process.argv.includes("--query-replacement"),manualDispatch=process.argv.includes("--manual-dispatch")||process.argv.includes("--manual-lost"),manualLost=process.argv.includes("--manual-lost"),manual=process.argv.includes("--manual-plan")||manualDispatch;
const workflow=process.argv.includes("--condition-workflow");
let workflowHoldCreate=process.argv.includes("--workflow-hold-create"),workflowHoldPreview=process.argv.includes("--workflow-hold-preview"),workflowHoldReplace=process.argv.includes("--workflow-hold-replace");
let workflowPreviewBlocked=workflow&&!workflowHoldCreate&&!workflowHoldPreview&&!workflowHoldReplace;
let dependencyMode=false,dependencyDrift=false,dependencyReads=0;
let lifecycleActive=false,lifecycleMissing=false,lifecycleDrift=false,lifecycleReads=0,lifecycleDenied=false;
let socMode="normal",socOffsets=[];
let renameWrites=0,validRenames=0,queryName="Fixture query",renameFault=process.argv.includes("--rename-lost"),renameDrift=process.argv.includes("--rename-drift");
let manualWrites=0,validManualWrites=0,previewRequests=0,validPreviews=0,previewDrift=false,queryDrift=false,previewWrongHit=false;
let previewBatchMode="off",previewCandidateDrift=false,comparisonPreviews=[];
let fixedPreviewFault="normal",fixedLeafFault="normal";
let watcherName="Fixture ATH",minimumHits=2,watcherQuery="query-1";
let recoveryWitness="exact",recoveryWitnessReads=0;
const created=new Map();
const competing=process.argv.includes("--creation-competing");
let racePath=null;
const raceAccounts=new Set(),raceWaiters=[];
async function raceInventory(path,identity,data){
 if(!competing||path!==racePath||raceAccounts.has(identity.name))return data;
 // Both independent accounts must finish preflight on the same empty-name snapshot.
 // Release the barrier only when both actual account-bound requests arrive.
 raceAccounts.add(identity.name);
 await new Promise(resolve=>{
   raceWaiters.push(resolve);
   if(raceWaiters.length===2){for(const resume of raceWaiters)resume();}
 });
 return data;
}
let fault=process.argv.includes("--post-commit-503")||process.argv.includes("--hold-post-commit");
const hold=process.argv.includes("--hold-post-commit");
// The answer of a committed change is kept back until the test asks for it.
const untilReleased=process.argv.includes("--hold-until-released");
let slowVisits=0;
let release=()=>{};
let holdCreation=process.argv.includes("--hold-creation-post-commit");
let creationResponseLost=process.argv.includes("--creation-response-lost");
let creationReadbackLost=process.argv.includes("--creation-readback-lost");
const server=https.createServer({key,cert},async(req,res)=>{
 const json=(data,status=200)=>res.writeHead(status,{"content-type":"application/json"}).end(JSON.stringify(data));
 const peer=competing&&/(?:^|;\s*)fixture_session=valid-peer(?:;|$)/u.test(req.headers.cookie??"");
 const authenticated=peer||/(?:^|;\s*)fixture_session=valid(?:;|$)/u.test(req.headers.cookie??"");
 const identity=peer?{...primaryIdentity,name:"fixture-peer",user_id:"fixture-peer-user"}:
   fixedPreviewFault==="identity-drift"?{...primaryIdentity,cust_id:"tenant-foreign"}:primaryIdentity;
 if(req.url==="/"&&req.method==="GET")
   return res.writeHead(200,{"content-type":"text/html"}).end("<main>Registered synthetic DP fixture</main>"+(selectedMode?
     '<h1 id="selected"></h1><script>document.getElementById("selected").textContent="Inherited UI tenant: "+(localStorage.getItem("selectedTenant")||"none")</script>':""));
 // The product's idle time, an hour here: only this request renews it.
 if(req.url==="/api/keep_session"&&req.method==="GET"&&authenticated){
  res.setHeader("set-cookie",`local.sessionExpire=1; Secure; Path=/; Expires=${new Date(Date.now()+3600000).toUTCString()}`);
  return json({});
 }
 if(req.url==="/auth/is_authenticated"&&req.method==="GET")return json({isAuthenticated:authenticated});
 if(req.url==="/auth/build_hash"&&req.method==="GET")return json({data:build});
 if(!authenticated)return json({},401);
 if(untilReleased&&req.url==="/slow"){
   slowVisits++;
   await new Promise(resolve=>setTimeout(resolve,500));
   return res.writeHead(200,{"content-type":"text/html"}).end("<main>Visited</main>");
 }
 if(req.url==="/auth/getcurrentuser"&&req.method==="GET")return json({data:identity});
 if(configReview){
   if(req.method==="POST"&&req.url==="/api/queries/_test"){
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     let b;try{b=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
     const leaves=b?.conditions?.conditions?.[0]?.conditions;
     const errors=leaves?.[3]?.field==="parser_err_msg";
     const expected=[
       {field:"msg_origin.source",type:"string",op:"==",value:["fixture-source"]},
       {field:"msg_origin.processor.type",type:"string",op:"==",value:["log_forwarder"]},
       {field:"msg_origin.processor.name",type:"string",op:"==",value:["AIX"]},
       errors?{field:"parser_err_msg",type:"string",op:"exists"}:{field:"event_type",type:"string",op:"==",value:["fixture-event"]}
     ];
     if(!isDeepStrictEqual(b,{type:"query",cust_id:"tenant-fixture",data_source:["aella-syslog-*"],time_range:{type:"absolute",from:100,to:200},
         conditions:{modifier:"or",conditions:[{modifier:"and",conditions:expected}]},limit:1}))return json({},400);
     configQueries++;
     if(configFault==="ingestion-auth")return json({},401);
     if(configFault==="ingestion-empty"||errors&&configFault!=="ingestion-error")return json({data:{total:0,results:[]}});
     return json({data:{total:1,results:[{_source:{tenantid:configFault==="ingestion-foreign"?"foreign":"tenant-fixture",
       timestamp:150000,event_type:"fixture-event",msg_origin:{source:"fixture-source",processor:{type:"log_forwarder",name:"AIX"}},
       ...(errors?{parser_err_msg:"synthetic parse error"}:{})}}]}});
   }
   if(req.method!=="GET"){configEffects++;return json({},403);}
   if(req.url==="/api/devices/sensor-1"){
     configAssignmentReads++;
     return json({data:{engid:"sensor-1",cust_id:"tenant-fixture",org_id:"org-fixture",
       sifter_policy_id:configFault==="assignment-mismatch"||configFault==="assignment-drift"&&configAssignmentReads>1?"profile-other":"profile-1",sifter_policy:"Lab"}});
   }
   if(req.url==="/api/sifter_policies/profile-1?cust_id=tenant-fixture"){configReads++;return json({data:configProfile});}
   if(req.url==="/api/connectors/c1"){configReads++;return configFault==="missing"?json({},404):json({data:configConnector});}
   if(req.url==="/api/connectors?"+new URLSearchParams({name:configConnector.name,category:configConnector.category,cust_id:configConnector.cust_id}))return json({data:[configConnector]});
   if(req.url==="/api/connectors/configurations")return json({data:{idp:{ad:{common_fields:[
      {field_name:"interval",type:"number",backend_validator:"positive_integer"},{field_name:"ad_domain",type:"text"},{field_name:"use_ssl",type:"boolean",dependency:"advanced_setting"}]}}}});
   if(req.url==="/api/logfwd_ingestion_ports?cust_id=tenant-fixture"){configReads++;return json({data:[{...configLog,
     ...(configFault==="drift"||configFault==="post-ingestion-drift"&&configQueries>0?{parser_port:5568,parser_port_name:"Versa"}:{}),
     ...(configFault==="foreign"?{org_id:"foreign"}:{})}]});}
   if(req.url==="/api/data_refinery")return json({data:[]});
   if(req.url==="/api/receivers/r1"){configReads++;return configFault==="missing"?json({},404):json({data:{...configReceiver,
      ...(configFault==="drift"?{port:8889}:{}),...(configFault==="foreign"?{cust_id:"tenant-b"}:{})}});}
 }
 if(selectedMode){
   if(reviewMode&&req.method!=="GET"){reviewPosts++;return json({},403);}
   // The call behind the product's own search table, one body read once: of the Alerts here, of a query's events below.
   let asked;
   if(req.method==="POST"&&req.url==="/api/queries/_test"){
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     try{asked=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
   }
   if(asked&&isDeepStrictEqual(asked.data_source,["aella-ser-*"])&&Object.hasOwn(asked,"sort")){
     // The Alerts of one tenant in a window, newest first.
     const q=asked,lte=Math.round(q.time_range?.to*1000);
     if(!lte||q.cust_id!=="tenant-a"||q.sort!=="timestamp"||q.order!=="desc")return json({},400);
     const row=(id,timestamp)=>({_id:id,_index:"stellar-index-v1-ser-000001",_source:{timestamp,tenantid:"tenant-a",stellar_index_id:labAlert._index,
       event_name:"fixture_alert",event_score:80,event_status:"New",severity:60,fidelity:70,xdr_event:{display_name:"Fixture Alert"}}});
     const rows=[row("lab-newer",lte-1000),row("lab-older",lte-2000)];
     return json({data:{total:rows.length,results:rows.slice(q.skip,q.skip+q.limit)}});
   }
   if(req.method==="POST"&&req.url==="/api/asset_events"){
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     let q;try{q=JSON.parse(Buffer.concat(chunks)).query;}catch{return json({},400);}
     const must=q?.query?.constant_score?.filter?.bool?.must;
     const tenant=must?.find(r=>Object.hasOwn(r.term??{},"tenantid.keyword"))?.term["tenantid.keyword"];
     if(!["tenant-a","tenant-b"].includes(tenant)||q.timeout!=="2s"||q.track_total_hits!==false)return json({},400);
     if(commentFixture&&q.size===1&&isDeepStrictEqual(must,[{term:{"tenantid.keyword":"tenant-a"}},{term:{_index:labAlert._index}},{ids:{values:[labAlert._id]}}])){
       // One search still answers from before the write, as the product's index does.
       const _source=alertLate??labAlert._source;alertLate=null;
       return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{...labAlert,_source}]}}});
     }
     if(caseEvidenceMode&&q.size===1){
       const ref=evidenceRefs(tenant).find(r=>isDeepStrictEqual(must,[
         {term:{"tenantid.keyword":tenant}},{term:{_index:r._index}},{ids:{values:[r._id]}}]));
       if(!ref)return json({},400);
       caseEvidenceReads++;
       // Composite references are ordered by index/id; the other index sorts first.
       const foreign=caseEvidenceFault==="late-foreign"&&caseEvidenceReads>5&&ref._id.endsWith("-3");
       return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{...ref,_source:{
         tenantid:foreign?"foreign":tenant,timestamp:1500,score:80,event_type:"fixture-event",fixture_original:"source-"+ref._id,...(caseEvidenceFault.startsWith("large-")?{fixture_padding:"x".repeat(120000)}:{})}}]}}});
     }
     const ref=selectedRef(tenant);
     const isAlert=q.size===1&&isDeepStrictEqual(must,[
       {term:{"tenantid.keyword":tenant}},{term:{_index:ref._index}},{ids:{values:[ref._id]}}]);
     // Only the composite SOC fixture has two reviewed synthetic search rows
     // in distinct SER indexes, with exact source responses.
     const batchIndex=i=>i===1?"aella-ser-fixture-other":"aella-ser-fixture";
     const batchRef=i=>({_id:"report-"+tenant+"-0-"+i,_index:batchIndex(i)});
     const batchId=compositeMode&&q.size===1?[0,1].find(i=>{
       const r=batchRef(i);
       return isDeepStrictEqual(must,[{term:{"tenantid.keyword":tenant}},
         {term:{_index:r._index}},{ids:{values:[r._id]}}]);
     }):undefined;
     if(batchId!==undefined){
       if(batchId===1&&investigationMode==="batch-comment-missing")return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[]}}});
       if(batchId===1&&investigationMode==="batch-comment-auth")return json({},401);
       const row={...batchRef(batchId),_source:{tenantid:investigationMode==="batch-foreign"&&batchId===1?"foreign":tenant,
         timestamp:120000,score:80,event_type:"fixture-event",fixture_source:investigationMode!=="batch-source-drift",
         ...(alertReadbackComments!==undefined?{comments:alertReadbackComments}:{}),
         ...(batchId===1&&investigationMode==="batch-comment-malformed"?{comments:[{comment:"malformed"}]}:{}),
         ...(batchId===1&&investigationMode==="batch-comment-limit"?{fixture_padding:"x".repeat(140000)}:{})}};
       return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[row]}}});
     }
     if(reportPeriodMode&&q.size===1){
       const index="aella-ser-fixture", id=must?.[2]?.ids?.values?.[0];
       const starts=[0,3600000], start=starts.find(start=>id==="report-"+tenant+"-"+start+"-0");
       if(start===undefined||!isDeepStrictEqual(must,[{term:{"tenantid.keyword":tenant}},{term:{_index:index}},{ids:{values:[id]}}]))return json({},400);
       periodSourceReads.push(id);
       return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[{
         _id:id,_index:index,_source:{tenantid:tenant,timestamp:start+120000,
         score:periodSourceDrift&&start===3600000?81:80,event_type:"fixture-event",fixture_exact:true}
       }]}}});
     }
     const isPage=q.size===5&&q.from===0&&isDeepStrictEqual(q.sort,[{timestamp:{order:"desc"}}])&&
       isDeepStrictEqual(must,[{range:{timestamp:{gte:1000,lte:2000}}},{range:{score:{gte:70}}},{term:{"tenantid.keyword":tenant}}]);
     const start=must?.[0]?.range?.timestamp?.gte;
     const reportScore=reportPeriodMode&&must?.[1]?.range?.score?.gte===71?71:70;
     const isReport=q.size===50&&[0,50].includes(q.from)&&(reportPeriodMode?[0,3600000,7200000]:[0,3600000]).includes(start)&&
       isDeepStrictEqual(q.sort,[{timestamp:{order:"desc"}}])&&
       isDeepStrictEqual(must,[{range:{timestamp:{gte:start,lte:start+3599999}}},{range:{score:{gte:reportScore}}},{term:{"tenantid.keyword":tenant}}]);
     if(isReport){
       selectedReportRequests.push([tenant,start,q.from]);
       const row=(i,timestamp,keyed=true)=>({...(keyed?{_id:"report-"+tenant+"-"+(periodRepeatedKeys?0:start)+"-"+i,_index:compositeMode&&start===0?batchIndex(i):"aella-ser-fixture"}:{}),
          _source:{tenantid:(selectedForeign||investigationMode==="late-foreign")&&q.from===50?"foreign":tenant,timestamp,score:80,event_type:"fixture-event"}});
       const items=q.from===0?Array.from({length:50},(_,i)=>row(i,start+120000)):
         [row(49,start+120000),row(50,start+60000),row(51,start+1000,false)];
       return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:items}}});
     }
     if(!isAlert&&!isPage)return json({},400);
     selectedEventRequests.push([tenant,isAlert?"alert":"events"]);
     if(isAlert)investigationAlertReads++;
     const row={...ref,_source:{tenantid:selectedForeign||investigationMode==="foreign-alert"?"foreign":tenant,timestamp:1500,
       score:investigationMode==="alert-drift"&&investigationAlertReads>=4?81:80,...((investigationMode==="source-drift"||investigationMode==="standalone-late-source"&&investigationAlertReads>=2)?{source_only_change:true}:{}),
       ...(isAlert&&alertReadbackComments!==undefined?{comments:alertReadbackComments}:{})}};
     return json({data:{timed_out:false,_shards:{failed:0},hits:{hits:[row]}}});
   }
   // The query of the lab ATH looks at traffic. What it matches lies an hour apart over the last days.
   const labQuery=()=>({id:"q-ath",type:"query",name:"Lab query",cust_id:"tenant-a",
     conditions:{modifier:"and",conditions:[{field:"dstport",type:"number",op:"==",value:[22]}]},metadata:{lookups:[],data_source:["aella-adr-*"]},
     in_use_ath:athRows.map(row=>({name:row.name})),in_use_chart:[],in_use_correlation:[],in_use_report:[]});
   if(commentFixture&&req.method==="GET"&&req.url==="/api/queries/q-ath")return json({data:labQuery()});
   if(commentFixture&&req.method==="GET"&&req.url==="/api/queries?cust_id=tenant-a")return json({data:[labQuery(),
     {...labQuery(),id:"q-theirs",cust_id:"tenant-b"},{...labQuery(),id:"q-old",name:"Old query",metadata:{legacy:true}}]});
   if(commentFixture&&req.method==="GET"&&req.url==="/api/custom_security_events?cust_id=tenant-a")
     return json({data:[{name:"custom_lab",display_name:"Lab type",cust_id:"tenant-a",tenants:["tenant-a"]},{name:"built_in_type",built_in:true,cust_id:"all-tenants"}]});
   if(commentFixture&&asked){
     const b=asked,hour=3600000;
     if(b.cust_id!=="tenant-a"||b.limit!==1||!isDeepStrictEqual(b.data_source,["aella-adr-*"])||!isDeepStrictEqual(b.conditions,labQuery().conditions))return json({},400);
     const from=Math.ceil(Math.round(b.time_range.from*1000)/hour),to=Math.floor(Math.round(b.time_range.to*1000)/hour),total=Math.max(0,to-from+1);
     return json({data:{total,results:total?[{_id:"hit",_index:"aella-adr-fixture",_source:{tenantid:"tenant-a",timestamp:to*hour}}]:[]}});
   }
   if(commentFixture&&req.method==="GET"&&req.url==="/api/alert_watchers?cust_id=tenant-a")
     return json({data:[{id:"Shared ATH definition",name:"Shared ATH definition",cust_id:"all-tenants",tenants:["all-tenants"]},...athRows]});
   if(commentFixture&&req.method==="GET"&&["ath-created","ath-clone"].some(id=>req.url==="/api/alert_watchers/"+id)){
     const row=athRows.find(row=>req.url.endsWith("/"+row.id));
     return row?json({data:row}):json({},404);
   }
   if(commentFixture&&req.method==="GET"&&req.url==="/api/watch_status?cust_id=tenant-a")
     return json({data:{run_history:athRows.map(row=>({track_rule_id:row.id,track_rule_name:row.name,cust_id:row.cust_id,
       ...(athRun?{last_manual:{...athRun,track_rule_id:row.id,run_type:"manual"}}:{})}))}});
   if(commentFixture&&athRows.length&&(["PUT","DELETE"].includes(req.method)&&req.url==="/api/alert_watchers/ath-created?cust_id=tenant-a"||
      req.method==="POST"&&req.url==="/api/alert_watchers/run_playbook/ath-created")){
     if(athRefuse){athRefuse=false;for await(const _ of req);return json({error:"lab refusal"},422);}
     selectedEffects++;athChanges++;
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     const text=Buffer.concat(chunks).toString();
     if(req.headers["x-isoc-native-effect"]!==undefined||(req.method==="DELETE")!==(text===""))return json({},400);
     // As the product does: a new name, or a run without the two fields its own list adds, is refused.
     const said=text===""?{}:JSON.parse(text);
     if(req.method==="PUT"&&said.name!==athRows[0].name||req.method==="POST"&&(said.hiddenNameSort!=="1"+said.name||!Array.isArray(said.tenant_names)||typeof said.is_using_built_in_detection!=="boolean"))return json({error:"refused"},422);
     if(req.method==="DELETE")athRows.shift();
     else if(req.method==="POST")athRun={run_id:"run-"+athChanges,start_ts:athChanges};
     else{const body=JSON.parse(text);if(body.cust_id!=="tenant-a")return json({},400);athRows[0]={...athRows[0],...body};}
     if(athChangeLost){athChangeLost=false;return json({},503);}
     // A positive run fixture needs the product's correlation ID.
     return json({data:{status:200,...(req.method==="POST"?{run_id:athRun.run_id}:{})}});
   }
   const types="/api/custom_security_events";
   if(commentFixture&&req.method==="GET"&&req.url==="/api/custom_security_event_name_check?display_name=Reach%20lab%20type")return json({data:{exists:labType!==null}});
   if(commentFixture&&req.method==="GET"&&req.url==="/api/xdr/killchains")return json({data:{mitre_version:"v8",xdr_version:"v1",
     killchain:{Exploration:{tactics:{Discovery:{id:"TA0007",scope:"",techniques:{"Application Window Discovery":{id:"T1010"}}}}}}}});
   if(commentFixture&&req.method==="GET"&&req.url===types+"/custom_reach_lab")return labType?json({data:labType}):json({},404);
   if(commentFixture&&req.method==="GET"&&req.url===types+"/delete_check/custom_reach_lab")return json({data:{delete:[],edit:[]}});
   if(commentFixture&&(req.method==="POST"&&req.url===types||req.method==="DELETE"&&req.url===types+"/custom_reach_lab?cust_id=tenant-a")){
     selectedEffects++;typeChanges++;
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     if(req.headers["x-isoc-native-effect"]!==undefined)return json({},400);
     labType=req.method==="DELETE"?null:{...JSON.parse(Buffer.concat(chunks)),name:"custom_reach_lab"};
     return json({data:labType??{}});
   }
   if(commentFixture&&req.method==="POST"&&req.url==="/api/events/update_batch"){
     selectedEffects++;alertChanges++;
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     const {action,bulk,data,events,...rest}=JSON.parse(Buffer.concat(chunks)),s=labAlert._source;
     if(req.headers["x-isoc-native-effect"]!==undefined||Object.keys(rest).length||bulk!=="selected-items"||
        !isDeepStrictEqual(events,[labAlert._index+"/_doc/"+labAlert._id]))return json({},400);
     alertLate=s;
     labAlert._source=action==="Status"?{...s,event_status:data.event_status}:
       {...s,event_tags:data.option==="apply"?[...s.event_tags,{tag:data.event_tag}]:s.event_tags.filter(t=>t.tag!==data.event_tag)};
     if(athChangeLost){athChangeLost=false;return json({},503);}
     return json({data:{errors:false,items:[{update:{status:200}}]}});
   }
   if(commentFixture&&req.method==="POST"&&req.url==="/api/alert_watchers"){
     const clone=athRows.length>0;selectedEffects++;if(clone)athChanges++;else athWrites++;
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     let body;try{body=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
     // The local one-shot marker must never reach the product.
     if(req.headers["x-isoc-native-effect"]!==undefined||body.active!==false||body.cust_id!=="tenant-a"||
        Object.keys(JSON.parse(body.conf).actions).length!==1)return json({},400);
     const saved={...body,_id:(clone?"d":"c").repeat(24),id:clone?"ath-clone":"ath-created",org_id:identity.org_id,recipients:[],
       query_ids:[JSON.parse(body.conf).metadata.query_id],custom_sec_events:["custom_lab"],created_timestamp:1};
     athRows.push(commentFault==="mismatch"?{...saved,active:true}:saved);
     return commentFault==="lost"?json({},503):json({data:{id:saved.id}});
   }
   if(commentFixture&&req.url==="/api/cases/case-tenant-a/comments"){
     if(req.method==="GET")return json({data:fixtureComments});
     if(req.method==="POST"){
       selectedEffects++;commentWrites++;
       const chunks=[];for await(const chunk of req)chunks.push(chunk);
       let body;try{body=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
       if(!body||Object.keys(body).length!==1||typeof body.comment!=="string"||
          Buffer.byteLength(body.comment)>4000||
          !/^DataRelay Reach \| External AI assessment \(not native AI verdict\)\nArtifact SHA-256: [a-f0-9]{64}\n/u.test(body.comment)||
          fixtureComments.length!==1)return json({},409);
       const item={_id:"fixture-ai-comment",case_id:"case-tenant-a",user:identity.user_id,comment:body.comment};
       fixtureComments.push(item);
       if(commentFault==="lost")return json({},503);
       if(commentFault==="mismatch")fixtureComments[1]={...item,comment:"different text"};
       if(["close","browser"].includes(commentFault)){
         process.stdout.write(JSON.stringify({posted:true})+"\n");
         await new Promise(resolve=>releaseComment=resolve);
       }
       return json({data:item},201);
     }
   }
   if(req.method!=="GET"){selectedEffects++;return json({},403);}
   if(req.url==="/api/tenants?fields=cust_name,cust_id")
     return json({data:["tenant-a","tenant-b"].map(id=>({cust_id:id,cust_name:"Lab "+id}))});
   if(["/api/tenants/tenant-a","/api/tenants/tenant-b"].includes(req.url))
     return json({data:{cust_id:req.url.split("/").pop(),org_id:identity.org_id}});
   const id=new URL(req.url,"https://fixture.invalid").searchParams.get("cust_id");
   if(["tenant-a","tenant-b"].includes(id)&&req.url==="/api/queries?cust_id="+id){
     selectedRequests.push(id);
     if(reviewMode){
       const own={id:"q-"+id,name:"Own",type:"query",cust_id:reviewFault==="foreign-list"?"foreign":id,org_id:identity.org_id};
       return json({data:[own,{id:"q-shared",name:"Shared",type:"query",cust_id:"all-tenants",org_id:identity.org_id,
         conditions:sharedConditions,metadata:{data_source:["aella-ser-*"],query:"fixture DSL",time_range:{type:"relative",period:"last 24 hours"},lookups:[]}}]});
     }
     return json({data:[{id:"q-"+id,name:"Own",type:"query",cust_id:selectedForeign?"foreign":id,org_id:identity.org_id},
       {id:"q-shared",name:"Shared",type:"query",cust_id:"all-tenants",org_id:identity.org_id}]});
   }
   if(reviewMode&&["/api/queries/q-tenant-a","/api/queries/q-tenant-b"].includes(req.url)){
     const tenant=req.url.slice("/api/queries/q-".length);
     reviewQueryReads++;
     const tree=structuredClone(reviewConditions);
     if(reviewFault==="query-drift"&&reviewQueryReads>=3)tree.conditions[0].conditions[1].value=[71];
     if(reviewFault==="unknown-condition")tree.conditions[0].conditions[0].unknown=true;
     const result={id:"q-"+tenant,name:"Own",type:"query",cust_id:reviewFault==="foreign-detail"?"foreign":tenant,org_id:identity.org_id,conditions:tree};
     if(reviewFault==="extended")result.metadata={data_source:["aella-ser-*"],query:"fixture DSL"};
     return json({data:result});
   }
   if(req.url==="/api/queries/q-shared"){
     selectedDetails.push("q-shared");
     if(reviewMode)return json({data:{id:"q-shared",name:"Shared",type:"query",cust_id:"all-tenants",org_id:identity.org_id,
       conditions:sharedConditions,metadata:{data_source:["aella-ser-*"],query:"fixture DSL",time_range:{type:"relative",period:"last 24 hours"},lookups:[]}}});
     return json({data:{id:"q-shared",name:"Shared",type:"query",cust_id:selectedForeign?"foreign":"all-tenants",org_id:identity.org_id,
       ...(selectedLifecycleQueryDrift?{conditions:{...conditions,drift:++selectedLifecycleQueryReads}}:{conditions:athObservationChanged?reviewConditions:conditions})}});
   }
   const watcher=(storage,id,cust,org)=>({_id:storage,id,name:id,active:false,cust_id:cust,tenants:[cust],
     per_tenant:false,tenant_grps:[],...(org?{org_id:org}:{})});
   const shared={...watcher("aaaaaaaaaaaaaaaaaaaaaaaa","Shared ATH definition","all-tenants"),
     active:athObservationChanged,conf:JSON.stringify(definition(athObservationChanged?10:5,"Shared ATH definition","q-shared",2)),query_ids:["q-shared"]};
   const own={...watcher("bbbbbbbbbbbbbbbbbbbbbbbb","Tenant A ATH","tenant-a",identity.org_id),
     conf:JSON.stringify({...definition(5,"Tenant A ATH","q-shared",2),actions:{fixture_unknown:{}}}),query_ids:["q-shared","q-missing"]};
   const grouped={...watcher("cccccccccccccccccccccccc","Grouped ATH","all-tenants"),tenant_grps:["group"]};
   if(reviewMode){
     const ownA={...watcher("dddddddddddddddddddddddd","Tenant A Review","tenant-a",identity.org_id),
       conf:JSON.stringify(definition(5,"Tenant A Review","q-tenant-a",2)),query_ids:["q-tenant-a"]};
     if(reviewFault==="custom-alert"||reviewFault==="custom-alert-drift"){
       const interval="60m",q="q-tenant-a",scheduled="{{ctx.trigger.scheduled_time}}";
       const custom={trigger:{schedule:{interval},timezone:"Asia/Seoul"},condition:{always:{}},
         input:{search:{reference:q,indices:["aella-ser-*"],aggs:{},time_range:{range:{write_time:{gte:scheduled+"||-"+interval,lte:scheduled}}}}},
         actions:{a:{condition:{compare:{"ctx.payload.hits.total.value":{gte:2}}},
           event:{name:"custom_fixture",event_combine:false,event_fidelity:1,event_severity:1,event_source:"playbook"},
           deduplication:{deduplicate:true,default_config:true,time_window:"5m",add_to_incident:false,whitelist_fields:[]},
           transform:{script:{source:"fixture-script-not-returned"}}}},
         metadata:{query_id:q,interval:{type:"m",value:60},actions:{a:"LabHits"},additionalExtractedFields:{},firewall:"[]",slack:"[]",
           conditions:JSON.stringify({c:{name:"LabHits",type:"compare_value",condition_value_path:"hits.total.value",input_comparator:"gte",input_value_type:"number",input_value:2}}),aggs:"[]"}};
       Object.assign(ownA,{recipients:[],custom_sec_events:["custom_fixture"],conf:JSON.stringify(custom)});
     }
     const ownB={...watcher("eeeeeeeeeeeeeeeeeeeeeeee","Tenant B Review","tenant-b",identity.org_id),
       conf:JSON.stringify(definition(5,"Tenant B Review","q-tenant-b",2)),query_ids:["q-tenant-b"]};
     const unresolved={...watcher("ffffffffffffffffffffffff","Unresolved Review","all-tenants"),conf:"invalid",query_ids:[]};
     if(req.url==="/api/alert_watchers"){
       reviewInventoryReads++;
       const rows=[shared,ownA,ownB,grouped,unresolved];
       if(reviewFault==="inventory-drift"&&reviewInventoryReads>=2)return json({data:rows.filter(w=>w._id!==ownA._id)});
       return json({data:rows});
     }
     const row=[shared,ownA,ownB,unresolved].find(w=>req.url==="/api/alert_watchers/"+encodeURIComponent(w.id));
     if(row){
       reviewWatcherReads++;
       if(reviewFault==="watcher-drift"&&row._id===ownA._id&&reviewWatcherReads>=7)return json({data:{...row,query_ids:["q-shared"]}});
       if(reviewFault==="watcher-denied"&&row._id===ownA._id)return json({},403);
       if(reviewFault==="custom-alert-drift"&&row._id===ownA._id&&reviewWatcherReads>=2){
         const changed=JSON.parse(row.conf);changed.actions.a.event.event_severity=2;
         return json({data:{...row,conf:JSON.stringify(changed)}});
       }
       return json({data:row});
     }
   }
   if(req.url==="/api/alert_watchers"){
     selectedWatcherPaths.push("list");
     return json({data:commentFixture&&athRows.length?[shared,own,...athRows]:[shared,own,grouped]});
   }
   if(req.url==="/api/alert_watchers/Shared%20ATH%20definition"){
     selectedWatcherPaths.push("logical");
     return json({data:{...shared,...(selectedWatcherDrift?{active:true}:{})}});
   }
   if(req.url==="/api/alert_watchers/Tenant%20A%20ATH"){
     selectedWatcherPaths.push("own-logical");
     return json({data:own});
   }
   if(["tenant-a","tenant-b"].includes(id)&&req.url==="/api/watch_status?cust_id="+id){
     selectedHistoryReads.push(id);
     const run=i=>({run_id:"Shared ATH definition:scheduled:"+i,run_type:"scheduled",config_hash:"0123456789abcdef",
       track_rule_id:shared.id,track_rule_name:shared.name,org_id:identity.org_id,start_ts:1000+i*100,end_ts:1001+i*100,
       stages:{schedule:{summary:{status:"success"}},check:{summary:{status:"failure"}},input:{},condition:{},action:{}}});
     return json({data:{run_history:[{track_rule_id:shared.id,track_rule_name:shared.name,
       cust_id:selectedHistoryForeign?"tenant-b":"all-tenants",org_id:identity.org_id,history:athObservationChanged?[run(3),run(2),{...run(1),stages:{schedule:{summary:{status:"partial"}},check:{summary:{status:"failure"}}}}]:[run(2),run(1),run(0)]}]}});
   }
   const caseRow=tenant=>({_id:"case-"+tenant,name:"Fixture case",status:"New",severity:"Low",score:30,created_at:1000,
     size:caseEvidenceMode?(caseEvidenceFault==="partial"?7:caseEvidenceFault==="missing"?2:evidenceRefs(tenant).length):1,cust_id:tenant});
   const filtered=/^\/api\/cases\?limit=50&include_details=false&cust_id=(tenant-[ab])&FROM~created_at=(\d+)&TO~created_at=(\d+)&skip=0&sort=created_at&order=desc$/.exec(req.url);
   if(filtered&&req.method==="GET"){
     selectedCaseReads++;
     const row=caseRow(filtered[1]);
     row.created_at=Number(filtered[3]);
     if(filtered[1]==="tenant-b")row.org_id=selectedForeign?"foreign-org":identity.org_id;
     return json({data:{cases:[row],total:1}});
   }
   if(req.url==="/api/cases/case-tenant-a"||req.url==="/api/cases/case-tenant-b"){
     selectedCaseReads++;
     investigationCaseReads++;
     const row=caseRow(req.url.slice("/api/cases/case-".length));
     // Case deliberately omits org_id; comment fixture proves owner via tenant detail.
     if(investigationMode==="case-drift"&&investigationCaseReads>1)row.status="In Progress";
     return json({data:row});
   }
   if(/^\/api\/cases\/case-tenant-[ab]\/alerts$/.test(req.url)){
     investigationRelationReads++;
     const tenant=req.url.slice("/api/cases/case-".length,-"/alerts".length);
     if(caseEvidenceMode){
       caseEvidenceRelations++;
       const rows=evidenceRefs(tenant);
       const late=caseEvidenceFault==="large-review-drift"&&caseEvidenceReads>=53;
       if(late&&reviewDriftAt===null)reviewDriftAt=caseEvidenceReads;
       return json({data:(caseEvidenceFault==="relation-drift"&&caseEvidenceRelations>2||late)?rows.slice(0,-1):rows});
     }
     const ref=selectedRef(tenant);
     if(investigationMode==="missing-relation"||investigationMode==="relation-drift"&&investigationRelationReads>1)return json({data:[]});
     if(investigationMode==="duplicate-relation")return json({data:[ref,ref]});
     return json({data:[ref]});
   }
   return json({},404);
 }
 if(process.argv.includes("--soc-read")){
   const row={_id:"case-1",name:"Fixture case",status:"New",severity:"High",score:85,created_at:1000,size:1,cust_id:identity.cust_id,org_id:identity.org_id};
   const ref={_id:"alert-1",_index:"aella-ser-fixture"};
   if(req.url==="/api/cases?limit=50&include_details=false"&&req.method==="GET")return json({data:{cases:[row],total:3}});
   if(req.url==="/api/cases/case-1"&&req.method==="GET")return json({data:row});
   if(req.url==="/api/cases/case-1/alerts"&&req.method==="GET")return json({data:[ref]});
   if(req.url==="/api/asset_events"&&req.method==="POST"){
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     let q;try{q=JSON.parse(Buffer.concat(chunks)).query;}catch{return json({},400);}
     const must=q?.query?.constant_score?.filter?.bool?.must;
     if(!Array.isArray(must)||!must.some(v=>v.term?.["tenantid.keyword"]===identity.cust_id))return json({},400);
     const d={timed_out:false,_shards:{failed:0}};
     if(q.size===1&&must.some(v=>isDeepStrictEqual(v.ids?.values,["alert-1"]))&&must.some(v=>v.term?._index==="aella-ser-fixture"))
       return json({data:{...d,hits:{hits:[{...ref,_source:{tenantid:identity.cust_id,timestamp:1500,score:85}}]}}});
     if(socMode==="report"||socMode==="report-foreign"){
       const range=must.find(v=>v.range?.timestamp)?.range.timestamp;
       const start=range?.gte,end=range?.lte;
       if(![0,3600000,7200000,10800000].includes(start)||end!==start+3599999||
          !must.some(v=>v.range?.score?.gte===70))return json({},400);
       if(q.size===0&&q.aggs?.events_by_minute?.date_histogram?.fixed_interval==="1m")
         return json({data:{...d,aggregations:{events_by_minute:{buckets:[{key:start,doc_count:Number.MAX_SAFE_INTEGER}]}}}});
       if(q.size!==50||!Number.isSafeInteger(q.from)||q.from<0||q.from>450||q.from%50!==0||
          !isDeepStrictEqual(q.sort,[{timestamp:{order:"desc"}}]))return json({},400);
       socOffsets.push([start,q.from]);
       const items=Array.from({length:socMode==="report"?50:1},(_,i)=>({_id:"report-"+start+"-"+(q.from+i),_index:"aella-ser-fixture",
          _source:{tenantid:socMode==="report-foreign"&&start===3600000?"foreign-fixture":identity.cust_id,
            timestamp:end,score:80,event_name:"증거".repeat(42),event_type:"x".repeat(256)}}));
       return json({data:{...d,hits:{hits:items}}});
     }
     if(!must.some(v=>isDeepStrictEqual(v.range?.timestamp,{gte:1000,lte:2000}))||!must.some(v=>v.range?.score?.gte===70))return json({},400);
     if(q.size===0&&q.aggs?.events_by_minute?.date_histogram?.fixed_interval==="1m")
       return json({data:{...d,aggregations:{events_by_minute:{buckets:[{key:0,doc_count:1}]}}}});
     if(q.size===50&&Number.isSafeInteger(q.from)&&q.from>=0&&q.from<=450&&q.from%50===0&&isDeepStrictEqual(q.sort,[{timestamp:{order:"desc"}}])){
       socOffsets.push(q.from);
       if(socMode==="full"){
         const items=Array.from({length:50},(_,i)=>({_id:"event-"+(q.from+i),_index:"aella-ser-fixture",
           _source:{tenantid:identity.cust_id,timestamp:1800,score:80,event_name:"증거".repeat(42),event_type:"x".repeat(256)}}));
         return json({data:{...d,hits:{hits:items}}});
       }
       if(![0,50].includes(q.from))return json({},400);
       const items=q.from===0?Array.from({length:50},(_,i)=>({_id:"event-"+i,_index:"aella-ser-fixture",_source:{tenantid:identity.cust_id,timestamp:1800,score:80}})):
         [{_id:"event-49",_index:"aella-ser-fixture",_source:{tenantid:identity.cust_id,timestamp:1800,score:80}},
          {_source:{tenantid:identity.cust_id,timestamp:1700,score:80}}];
       if(socMode==="foreign"&&q.from===50)items[0]._source.tenantid="foreign-fixture";
       return json({data:{...d,hits:{hits:items}}});
     }
     if(q.size===5&&q.from===0&&isDeepStrictEqual(q.sort,[{timestamp:{order:"desc"}}]))
       return json({data:{...d,hits:{hits:[{...ref,_source:{tenantid:identity.cust_id,timestamp:1500,score:85,event_type:"fixture-event"}}]}}});
     return json({},400);
   }
 }
 const query={id:"query-1",name:queryDrift?"Changed fixture query":queryName,type:"query",
     cust_id:fixedLeafFault==="foreign-query"?"tenant-foreign":identity.cust_id,
     org_id:fixedLeafFault==="foreign-query-org"?"org-foreign":identity.org_id,conditions};
 const comparisonConditions=structuredClone(conditions);
 comparisonConditions.conditions[0].conditions[0].value=["fixture-candidate"];
 if(req.url==="/api/queries/query-compare"&&req.method==="GET")
   return json({data:{...query,id:"query-compare",name:previewCandidateDrift?"Changed candidate":"Candidate fixture",conditions:comparisonConditions}});
 const watcher={id:"watcher-1",name:watcherName,cust_id:fixedLeafFault==="foreign-watcher"?"tenant-foreign":identity.cust_id,
     org_id:fixedLeafFault==="foreign-watcher-org"?"org-foreign":identity.org_id,
     tenants:[identity.cust_id],tenant_grps:[],per_tenant:false,active:lifecycleActive,conf:JSON.stringify(definition(minutes,watcherName,watcherQuery,minimumHits)),...((manual||workflow)?{query_ids:[watcherQuery]}:{})};
 if(req.url==="/api/queries?cust_id="+identity.cust_id&&req.method==="GET")return json({data:await raceInventory("/api/queries",identity,[query,...[...created.values()].filter(x=>x.type==="query")])});
 if(req.url==="/api/queries/query-1"&&req.method==="GET"){
   if(renameFault&&validRenames)return json({},503);
   return json({data:fixedPreviewFault==="foreign-query"?{...query,cust_id:"tenant-foreign"}:query});
 }
 const compoundConditions={modifier:"or",conditions:[{modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["dns"]},{field:"score",type:"number",op:">=",value:[70]}]},
   {modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["http"]},{field:"score",type:"number",op:">=",value:[80]}]}]};
 if(req.url==="/api/queries/query-compound"&&req.method==="GET")return json({data:{...query,id:"query-compound",name:"Compound fixture",conditions:compoundConditions}});
 if(req.url==="/api/alert_watchers/watcher-compare"&&req.method==="GET")
   return json({data:{...watcher,id:"watcher-compare",name:"Candidate ATH",conf:JSON.stringify(definition(5,"Candidate ATH","query-compare",2))}});
 if(req.url==="/api/alert_watchers/watcher-compound"&&req.method==="GET")return json({data:{...watcher,id:"watcher-compound",name:"Compound ATH",conf:JSON.stringify(definition(5,"Compound ATH","query-compound",2))}});
 if(req.url==="/api/queries/query-unsupported"&&req.method==="GET")return json({data:{...query,id:"query-unsupported",expressions:{unexpected:true}}});
 if(req.url==="/api/alert_watchers/watcher-unsupported"&&req.method==="GET"){
   const conf=definition(minutes);conf.actions={custom:{unknown:true}};
   return json({data:{...watcher,id:"watcher-unsupported",conf:JSON.stringify(conf)}});
 }
 if((req.url==="/api/alert_watchers"||req.url==="/api/alert_watchers?cust_id="+identity.cust_id)&&req.method==="GET")return json({data:await raceInventory("/api/alert_watchers",identity,[watcher,...(dependencyMode?[
   {...watcher,id:"watcher-compound",name:"Compound ATH"},
   {...watcher,id:"watcher-unsupported"},
 ]:[]),...[...created.values()].filter(x=>x.type!=="query")])});
 if(req.url==="/api/watch_status?cust_id="+identity.cust_id&&req.method==="GET"){
   if(lifecycleDenied)return json({},403);
   const run={track_rule_id:watcher.id,track_rule_name:watcher.name,org_id:identity.org_id,
     run_type:"manual",start_ts:validManualWrites?3000:1000,end_ts:validManualWrites?4000:2000,stages:{input:{summary:{status:"success"}},action:{summary:{status:"skipped"}}}};
   return json({data:{run_history:[{...run,cust_id:fixedLeafFault==="foreign-history"?"tenant-foreign":identity.cust_id,...(lifecycleMissing?{}:{last_manual:run}),history:[{...run,run_type:"scheduled",start_ts:900}]}]}});
 }
 if(req.url==="/api/alert_watchers/watcher-1"&&req.method==="GET"){
   if(fault&&validWrites>0)return json({},503);
   if(recoveryWitness!=="exact"){
     recoveryWitnessReads++;
     // Only the observed GET changes; actual committed effect and independent
     // PUT counters remain unchanged. Model upstream drift/foreign evidence.
     const data=structuredClone(watcher);
     switch(recoveryWitness){
       case "recipients": data.recipients=["fixture@example.invalid"];break;
       case "custom-event": data.custom_sec_events=[{id:"fixture-event"}];break;
       case "default": data.default=true;break;
       case "query-reference": data.query_ids=["another-query"];break;
       case "foreign-org": data.org_id="other-org";break;
       case "active": data.active=true;break;
       case "threshold": data.conf=JSON.stringify(definition(minutes,watcherName,watcherQuery,7));break;
       case "old-interval": data.conf=JSON.stringify(definition(5,watcherName,watcherQuery,minimumHits));break;
       default: return json({},500);
     }
     return json({data});
   }
   if(dependencyDrift&&++dependencyReads>1)return json({data:{...watcher,conf:JSON.stringify(definition(6,watcherName,watcherQuery,minimumHits))}});
   if(lifecycleDrift&&++lifecycleReads>1)return json({data:{...watcher,active:!lifecycleActive}});
   return json({data:watcher});
 }
 if(req.method==="POST"&&req.url==="/api/queries/_test"){
   previewRequests++;
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   let body;try{body=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
   const expected={type:"query",cust_id:identity.cust_id,data_source:["aella-ser-*"],time_range:{type:"absolute",from:1,to:2},conditions,limit:1};
   if(workflowHoldPreview)return;
   if(workflowPreviewBlocked)return json({},503);
   if(previewBatchMode.startsWith("compare-")){
     const from=body?.time_range?.from, second=from===3;
     if(from!==1&&!second)return json({},400);
     const scope={...expected,time_range:{type:"absolute",from,to:from+1}};
     const candidate=isDeepStrictEqual(body,{...scope,conditions:comparisonConditions});
     if(!candidate&&!isDeepStrictEqual(body,scope))return json({},400);
     validPreviews++;
     comparisonPreviews.push([candidate?"candidate":"baseline",from]);
     if(candidate&&second&&previewBatchMode==="compare-late-drift")previewCandidateDrift=true;
     const total=candidate?(second?2:1):(second?0:3);
     const event_type=candidate?"fixture-candidate":"fixture-event";
     return json({data:{total,results:total?[{_source:{tenantid:identity.cust_id,event_type,timestamp:from*1000+500}}]:[]}});
   }
   if(previewBatchMode!=="off"){
     const second=isDeepStrictEqual(body,{...expected,time_range:{type:"absolute",from:3,to:4}});
     if(!second&&!isDeepStrictEqual(body,expected))return json({},400);
     validPreviews++;
     if(second&&previewBatchMode==="late-drift")queryDrift=true;
     return second?json({data:{total:0,results:[]}}):
       json({data:{total:3,results:[{_source:{tenantid:identity.cust_id,event_type:"fixture-event",timestamp:1500}}]}});
   }
   const workflowConditions=structuredClone(created.get("query-created")?.conditions);
   const workflowCompound=workflow&&created.get("query-created")?.name==="New fixture compound query";
   if(workflowCompound){workflowConditions.conditions.reverse();for(const b of workflowConditions.conditions)b.conditions.reverse();}
   const workflowQuery=workflow&&isDeepStrictEqual(body,{...expected,conditions:workflowConditions});
   const compound=isDeepStrictEqual(body,{...expected,conditions:compoundConditions});
   if(!workflowQuery&&!compound&&!isDeepStrictEqual(body,expected))return json({},400);
   validPreviews++;
   if(previewDrift)queryDrift=true;
   const sample=(compound||workflowCompound)?{event_type:"http",score:previewWrongHit?79:80}:{event_type:workflowQuery?"dns":"fixture-event"};
   return json({data:{total:3,results:[{_source:{tenantid:fixedPreviewFault==="foreign-result"?"tenant-foreign":identity.cust_id,...sample,timestamp:1500}}]}});
 }
 // Explicitly test only the two known fixture create bodies, not arbitrary writes.
 if(req.method==="GET"&&req.url.startsWith("/api/")){
   const id=req.url.split("/").at(-1);
   if(created.has(id)){
     if(creationReadbackLost)return json({},503);
     const saved=structuredClone(created.get(id));
     if(saved.name==="New fixture compound query"){
       saved.conditions.conditions.reverse();
       for(const branch of saved.conditions.conditions)branch.conditions.reverse();
     }
     return json({data:saved});
   }
 }
 if(req.method==="POST"&&req.url.startsWith("/api/alert_watchers/run_playbook/")){
   manualWrites++;
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   let body;try{body=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
   const expected={...watcher,data:definition(5),disp_status:"Inactive",last_checked:"",last_triggered:"",query_id:"query-1",query_name:"Fixture query",is_using_built_in_detection:false};
   if(!manualDispatch||req.url!=="/api/alert_watchers/run_playbook/watcher-1"||req.headers["x-isoc-native-effect"]!==undefined||req.headers["content-type"]!=="application/json"||!isDeepStrictEqual(body,expected))return json({},400);
   validManualWrites++;
   return manualLost?json({},503):json({data:{status:200}});
 }
 if(req.method==="POST"&&["/api/queries","/api/alert_watchers"].includes(req.url)){
   creationWrites++;
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   let body;try{body=JSON.parse(Buffer.concat(chunks));}catch{return json({},400);}
   const queryCreate=req.url==="/api/queries",id=queryCreate?"query-created":"watcher-created";
   const expected=queryCreate?(body?.name==="New fixture compound query"?{name:"New fixture compound query",cust_id:identity.cust_id,conditions:{modifier:"or",conditions:[
     {modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["dns"]},{field:"score",type:"number",op:">=",value:[70]}]},
     {modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["http"]},{field:"score",type:"number",op:">=",value:[70]}]}
   ]}}:{name:"New fixture query",cust_id:identity.cust_id,conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["dns"]}]}]}}):
     {name:"New fixture ATH",conf:JSON.stringify(definition(5,"New fixture ATH","query-1")),cust_id:identity.cust_id,tenants:[identity.cust_id],tenant_grps:[],per_tenant:false,active:false,created_user:identity.name};
   if(req.headers["x-isoc-native-effect"]!==undefined||req.headers["content-type"]!=="application/json"||!isDeepStrictEqual(body,expected)||created.has(id))return json({},400);
   validCreations++;
   created.set(id,{...body,id,org_id:identity.org_id,...(queryCreate?{type:"query"}:{})});
   if(holdCreation||workflowHoldCreate)return; // fixture-owned committed POST with deliberately held response
   return creationResponseLost||competing?json({},503):json({data:{id}},201);
 }
 if(req.url==="/api/queries/query-1"&&req.method==="PUT"){
   renameWrites++;
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   if(req.headers["x-isoc-native-effect"]!==undefined||req.headers["content-type"]!=="application/json"||Buffer.concat(chunks).toString()!==JSON.stringify({name:"Renamed fixture query"})||queryName!=="Fixture query")return json({},400);
   validRenames++;queryName="Renamed fixture query";
   if(renameDrift)conditions.conditions[0].conditions[0].value=["changed-event"];
   return renameFault?json({},503):json({data:{id:"query-1"}});
 }
 if(req.url==="/api/alert_watchers/watcher-1"&&req.method==="PUT"){
   writes++;
   const chunks=[];for await(const chunk of req)chunks.push(chunk);
   const expected={name:edit?"Edited fixture ATH":"Fixture ATH",conf:JSON.stringify(workflow?definition(5,"Fixture ATH","query-created",2):replace?definition(5,"Fixture ATH","query-compound",2):edit?definition(5,"Edited fixture ATH","query-1",7):definition(8)),cust_id:identity.cust_id,
     tenants:[identity.cust_id],tenant_grps:[],per_tenant:false,active:false};
   const valid=req.headers["x-isoc-native-effect"]===undefined&&req.headers["content-type"]==="application/json"&&
      Buffer.concat(chunks).toString()===JSON.stringify(expected)&&minutes===5&&watcherName==="Fixture ATH";
   if(!valid)return json({},400);
   validWrites++;if(workflow){watcherQuery="query-created";}else if(replace){watcherQuery="query-compound";}else if(edit){watcherName="Edited fixture ATH";minimumHits=7;}else minutes=8;
   if((hold&&fault)||workflowHoldReplace)return; // committed but no response; test owns the connection
   if(untilReleased)await new Promise(resolve=>{release=resolve;});
   return fault?json({},503):json({data:{id:"watcher-1"}});
 }
 return json({},404);
});
// The same product at a second address, for a server where one of two applications is not allowed any more.
const atASecondAddress=port=>createServer(socket=>server.emit("connection",socket)).listen(port,"127.0.0.2").unref();
server.listen(0,"127.0.0.1",()=>atASecondAddress(server.address().port).once("listening",()=>process.stdout.write(JSON.stringify({port:server.address().port,pin:"sha256//"+pin,build})+"\n")));
const commands=createInterface({input:process.stdin});
commands.on("line",line=>{
 if(line.startsWith("config-review-mode ")){
   const mode=line.slice("config-review-mode ".length);
   if(["normal","drift","missing","foreign","ingestion-empty","ingestion-error","ingestion-foreign","assignment-mismatch","assignment-drift","post-ingestion-drift","ingestion-auth"].includes(mode)){configFault=mode;configReads=0;configAssignmentReads=0;configQueries=0;process.stdout.write(JSON.stringify({mode})+"\n");}
 }
 if(line==="config-review-count")process.stdout.write(JSON.stringify({reads:configReads,effects:configEffects,queries:configQueries,assignments:configAssignmentReads})+"\n");
 if(line==="ath-observation-changed"){athObservationChanged=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="selected-history-foreign"){selectedHistoryForeign=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="selected-history-normal"){selectedHistoryForeign=false;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="selected-lifecycle-query-drift"){selectedLifecycleQueryDrift=true;selectedLifecycleQueryReads=0;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="selected-watcher-drift"){selectedWatcherDrift=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="selected-foreign"){selectedForeign=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line.startsWith("investigation-mode ")){
   const mode=line.slice("investigation-mode ".length);
   if(["normal","missing-relation","duplicate-relation","foreign-alert","late-foreign","case-drift","relation-drift","alert-drift","batch-foreign","source-drift","standalone-late-source","batch-source-drift","batch-comment-missing","batch-comment-auth","batch-comment-malformed","batch-comment-limit"].includes(mode)){
     investigationMode=mode;investigationCaseReads=0;investigationRelationReads=0;investigationAlertReads=0;
     selectedReportRequests=[];
     process.stdout.write(JSON.stringify({mode})+"\n");
   }
 }
 if(line.startsWith("alert-readback ")){
   const value=JSON.parse(line.slice("alert-readback ".length));
   alertReadbackComments=value===null?undefined:value;
   process.stdout.write(JSON.stringify({ready:true})+"\n");
 }
 if(line==="release-comment")releaseComment?.();
 if(line==="duplicate-comment"){fixtureComments.push({...fixtureComments[1],_id:"second-ai-comment"});process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="single-comment"){fixtureComments.splice(2);process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="hide-comment"){hiddenComments=fixtureComments.splice(1);process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="show-comment"){fixtureComments.push(...hiddenComments,{_id:"later-analyst",case_id:"case-tenant-a",user:"other-user",comment:"A later note"});process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line.startsWith("public-comment ")){
   commentFixture=true;commentFault=line.split(" ")[1];
   process.stdout.write(JSON.stringify({ready:true})+"\n");
 }
 if(line==="case-comment-fixture"){commentFixture=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line.startsWith("ath-change-count ")){athChangeLost=line.endsWith("lose");athRefuse=line.endsWith("refuse");
  process.stdout.write(JSON.stringify({changes:athChanges,active:athRows[0]?.active??false})+"\n");}
 if(line==="type-change-count")process.stdout.write(JSON.stringify({changes:typeChanges,present:labType!==null})+"\n");
 if(line==="alert-change-count")process.stdout.write(JSON.stringify({changes:alertChanges,status:labAlert._source.event_status,
  tags:labAlert._source.event_tags.map(t=>t.tag)})+"\n");
 if(line==="ath-create-count")process.stdout.write(JSON.stringify({writes:athWrites,rows:athRows.length})+"\n");
 if(line==="case-comment-count")process.stdout.write(JSON.stringify({writes:commentWrites,effects:selectedEffects,comments:fixtureComments})+"\n");
 if(line.startsWith("case-evidence-mode ")){
   const mode=line.slice("case-evidence-mode ".length);
   if(["normal","partial","empty","missing","late-foreign","old-place","old-places","relation-drift","ten-alerts","large-bundle","large-review-drift"].includes(mode)){
     caseEvidenceFault=mode;caseEvidenceReads=0;caseEvidenceRelations=0;reviewDriftAt=null;
     process.stdout.write(JSON.stringify({mode})+"\n");
   }
 }
 if(line==="case-evidence-count")process.stdout.write(JSON.stringify({reads:caseEvidenceReads,relations:caseEvidenceRelations,effects:selectedEffects,...(reviewDriftAt===null?{}:{reviewDriftAt})})+"\n");
 if(line==="investigation-count")process.stdout.write(JSON.stringify({cases:investigationCaseReads,relations:investigationRelationReads,
   alerts:investigationAlertReads,pages:selectedReportRequests.length,effects:selectedEffects})+"\n");
 if(line.startsWith("review-mode ")){
   const mode=line.slice("review-mode ".length);
   if(["normal","foreign-list","foreign-detail","query-drift","unknown-condition","extended","inventory-drift","watcher-drift","watcher-denied","custom-alert","custom-alert-drift"].includes(mode)){
     reviewFault=mode;reviewQueryReads=0;reviewWatcherReads=0;reviewInventoryReads=0;reviewPosts=0;
     process.stdout.write(JSON.stringify({mode})+"\n");
   }
 }
 if(line==="review-count")process.stdout.write(JSON.stringify({queryReads:reviewQueryReads,watcherReads:reviewWatcherReads,inventoryReads:reviewInventoryReads,posts:reviewPosts,effects:selectedEffects})+"\n");
 if(line==="report-period-source-drift"){periodSourceDrift=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="report-period-source-count")process.stdout.write(JSON.stringify({reads:periodSourceReads,effects:selectedEffects})+"\n");
 if(line==="report-period-repeat"){periodRepeatedKeys=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="selected-count")process.stdout.write(JSON.stringify({requests:selectedRequests,effects:selectedEffects,details:selectedDetails,caseReads:selectedCaseReads,watcherPaths:selectedWatcherPaths,eventRequests:selectedEventRequests,reportRequests:selectedReportRequests,historyReads:selectedHistoryReads})+"\n");
 if(["soc-full","soc-foreign","soc-report","soc-report-foreign"].includes(line)){socMode=line.slice(4);socOffsets=[];process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="soc-offsets")process.stdout.write(JSON.stringify({offsets:socOffsets})+"\n");

 if(line==="lifecycle-active"){lifecycleActive=true;lifecycleMissing=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="lifecycle-drift"){lifecycleDrift=true;lifecycleReads=0;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="lifecycle-denied"){lifecycleDrift=false;lifecycleDenied=true;process.stdout.write(JSON.stringify({ready:true})+"\n");}

 if(competing&&(line==="arm-race-ath"||line==="arm-race-query")){
   racePath=line==="arm-race-ath"?"/api/alert_watchers":"/api/queries";
   process.stdout.write(JSON.stringify({armed:true})+"\n");
 }
 if(line==="race-proof")process.stdout.write(JSON.stringify({accounts:[...raceAccounts].sort(),creationWrites,validCreations})+"\n");
 if(line==="dependencies-on"){dependencyMode=true;process.stdout.write(JSON.stringify({enabled:true})+"\n");}
 if(line==="dependencies-drift"){dependencyDrift=true;dependencyReads=0;process.stdout.write(JSON.stringify({drift:true})+"\n");}
 if(line==="dependencies-off"){dependencyMode=false;dependencyDrift=false;process.stdout.write(JSON.stringify({enabled:false})+"\n");}
 if(line==="rename-count")process.stdout.write(JSON.stringify({renameWrites,validRenames,writes,creationWrites,manualWrites})+"\n");
 if(line==="rename-healthy"){renameFault=false;process.stdout.write(JSON.stringify({healthy:true})+"\n");}
 if(line.startsWith("fixed-leaf-fault ")){
   const next=line.slice("fixed-leaf-fault ".length);
   if(["normal","foreign-query","foreign-query-org","foreign-watcher","foreign-watcher-org","foreign-history"].includes(next)){
     fixedLeafFault=next;process.stdout.write(JSON.stringify({fault:next})+"\n");
   }
 }
 if(line.startsWith("fixed-preview-fault ")){
   const next=line.slice("fixed-preview-fault ".length);
   if(["normal","foreign-query","foreign-result","identity-drift"].includes(next)){
     fixedPreviewFault=next;process.stdout.write(JSON.stringify({fault:next})+"\n");
   }
 }
 if(line==="preview-batch-normal"||line==="preview-batch-late-drift"){previewBatchMode=line.slice(14);process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="preview-compare-normal"||line==="preview-compare-late-drift"){
   previewBatchMode=line.slice(8);process.stdout.write(JSON.stringify({ready:true})+"\n");
 }
 if(line==="preview-compare-count")process.stdout.write(JSON.stringify({comparisonPreviews,writes,manualWrites,creationWrites})+"\n");
 if(line==="preview-count")process.stdout.write(JSON.stringify({previewRequests,validPreviews,manualWrites,writes,creationWrites})+"\n");
 if(line==="preview-wrong-hit"){previewWrongHit=true;process.stdout.write(JSON.stringify({wrongHit:true})+"\n");}
 if(line==="preview-drift"){previewDrift=true;process.stdout.write(JSON.stringify({drift:true})+"\n");}
 if(line==="preview-reset"){previewDrift=false;queryDrift=false;process.stdout.write(JSON.stringify({drift:false})+"\n");}
 if(line==="manual-count")process.stdout.write(JSON.stringify({manualWrites,validManualWrites,writes,creationWrites})+"\n");
 if(line==="creation-count")process.stdout.write(JSON.stringify({creationWrites,validCreations})+"\n");
 if(line.startsWith("recovery-witness ")){
   const kind=line.slice("recovery-witness ".length);
   if(["exact","recipients","custom-event","default","query-reference","foreign-org","active","threshold","old-interval"].includes(kind)){
     recoveryWitness=kind;recoveryWitnessReads=0;
     process.stdout.write(JSON.stringify({witness:kind})+"\n");
   }
 }
 if(line==="recovery-witness-count")process.stdout.write(JSON.stringify({reads:recoveryWitnessReads,writes,validWrites,minutes})+"\n");
 if(line==="release"){release();process.stdout.write(JSON.stringify({released:true})+"\n");}
 if(line==="visits")process.stdout.write(JSON.stringify(slowVisits)+"\n");
 if(line==="count")process.stdout.write(JSON.stringify({writes,validWrites,minutes})+"\n");
 if(line==="workflow-preview-ready"){workflowPreviewBlocked=false;process.stdout.write(JSON.stringify({ready:true})+"\n");}
 if(line==="healthy"){workflowHoldCreate=false;workflowHoldPreview=false;workflowHoldReplace=false;workflowPreviewBlocked=false;fault=false;holdCreation=false;creationResponseLost=false;creationReadbackLost=false;process.stdout.write(JSON.stringify({healthy:true})+"\n");}
});
commands.on("close",()=>process.exit(0));
