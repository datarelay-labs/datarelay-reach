// D09 service path on the real stack: the real launcher process (--members-file),
// the real Gateway, real Playwright bindings and two real Chromium "member"
// browsers with separate cookie jars, against two synthetic HTTPS DPs.
// Two members connect at the same time to different DPs with their own invitation,
// DP address and DP account. It checks isolation (own links only, a foreign member
// cannot open a login viewer) and that each unverifiable hand-back is refused with
// full cleanup. The synthetic DPs cannot satisfy the production identity proof, so a
// real DP login is NOT exercised here.
import {waitForSettledPicture} from "./viewer_settle.mjs";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import http from "node:http";
import {createServer} from "node:net";
import {execFileSync,spawn} from "node:child_process";
import {mkdtemp,writeFile,readFile,rm,readdir} from "node:fs/promises";
import {readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash,randomBytes,randomUUID} from "node:crypto";
import {chromium} from "playwright";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {playwrightDeploymentPreflight} from "../cert-verify/deployment_config.mjs";
import {startServiceLauncher} from "../cert-verify/launcher.mjs";
import {openConfiguredPlaywrightRuntime} from "../cert-verify/deployment_config.mjs";
import {browserRead,buildDigest} from "./read_catalog.mjs";
import {createPlaywrightController} from "../cert-verify/playwright_controller.mjs";
import {openNativeRuntime} from "../cert-verify/runtime_service.mjs";
import {startApp} from "./generic_fixture_app.mjs";
import {fixtureMcpPostHeaders} from "./service_fixture_http.mjs";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {addMember,removeMember} from "../cert-verify/members_cli.mjs";

async function freePort(){
 const server=createServer();
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const {port}=server.address();
 await new Promise(resolve=>server.close(resolve));
 return port;
}
const listen=(server,port)=>new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const owned=async(pid,{root="/dev/shm",prefix="isoc-playwright-"}={})=>{
 const names=(await readdir(root).catch(()=>[])).filter(name=>name.startsWith(prefix));
 const mine=[];
 for(const name of names){
  const marker=await readFile(join(root,name,".isoc-owner"),"utf8").catch(()=>"");
  if(marker.startsWith(pid+" "))mine.push(name);
 }
 return mine;
};

function memorySnapshot(pid){
 const rows=execFileSync("ps",["-eo","pid=,ppid=,rss="],{encoding:"utf8"})
  .trim().split("\n").map(line=>line.trim().split(/\s+/u).map(Number));
 const tree=new Set([pid]);
 let previous;
 do{
  previous=tree.size;
  for(const [processId,parent] of rows)if(tree.has(parent))tree.add(processId);
 }while(tree.size!==previous);
 const swapKiB=[...tree].reduce((total,id)=>{
  try{return total+Number(/^VmSwap:\s+(\d+)/mu.exec(readFileSync("/proc/"+id+"/status","utf8"))?.[1]??0);}
  catch{return total;}
 },0);
 return {processes:tree.size,rssKiB:rows.reduce((total,[processId,,rss])=>total+(tree.has(processId)?rss:0),0),swapKiB};
}

function percentiles(samples){
 const sorted=[...samples].sort((a,b)=>a-b);
 return Object.fromEntries([50,95,99].map(rank=>["p"+rank,Math.round(sorted[Math.ceil(rank/100*sorted.length)-1])]));
}

async function runService(t,{authenticate=false,saturate=false,revoke=false,idle=false,reuse=false,postInstall=false,readBundle=false,useDefaultPolicy=false,genericTarget=false,openGeneric=false,transferRoundTrip=false,queuedReturn=false,wedgedRenderer=false,profileChange=null,publicRoute=false,publicSites=false}={}){
 const reviewed=!useDefaultPolicy&&!genericTarget&&!profileChange;
 const [gatewayPort,frontPort,dpPortA,dpPortB,callbackPort]=
  [await freePort(),await freePort(),await freePort(),await freePort(),reviewed?null:await freePort()];
 const dpA=await createRelayCertificate(),dpB=await createRelayCertificate(),front=await createRelayCertificate();
 const origin="https://127.0.0.1:"+frontPort;
 const redirect="https://client.example.invalid/callback";
 const callbackHost=new URL(redirect).hostname;
 const config={version:1,mode:"central",resource:origin+"/mcp",redirects:[redirect],port:gatewayPort,maxSessions:10,rustProfile:"debug"};
 const readiness=await playwrightDeploymentPreflight(config);
 if(!readiness.prerequisites_ready){
  assert.notEqual(process.env.ISOC_POLICY_FIXTURE_REQUIRED,"1",JSON.stringify(readiness));
  return t.skip("native runtime prerequisites are not installed here");
 }
 const dir=await mkdtemp(join(tmpdir(),"isoc-service-"));
 let child,browser,service,genericApp,out="",err="";
 const servers=[];
 const targets=[];
 const browserOperationTimeoutMs=3000;
 const hits={A:0,B:0},loggedIn=new Set(),logouts=[];
 let probeFault=0,loginPosts=0;
 const viewerStreams=new Set();
 const upstreamFailures=new Map();
 const mcpTraffic={received:0,finished:0,client_close_requested:0,client_closed_early:0,gateway_response_aborted:0};
 let stage="setup";
 let viewerBytes=0,reviewedPageHits=0,unreviewedEffectHits=0,historyHits=0,unlistedHits=0,embeddedHits=0;
 let uploadWrites=0,uploadedBytes=null,effectWrites=0;
 let ordinaryDocs=0,ordinaryAssets=0,ordinaryData=0,unverifiedGets=0,foreignOrdinaryQueries=0;
 const equipmentIds=["17ddc8ab-1cbc-4383-aa1b-a76673a16a01","17ddc8ab-1cbc-4383-aa1b-a76673a16a02"];
 const foreignEquipment="17ddc8ab-1cbc-4383-aa1b-a76673a16a03";
 const caseNames=new Map([["case-1","Initial"],["read-only-case","Read only"],["foreign-case","Foreign"]]);
 let caseUpdates=0,leakedEffectHeaders=0,statusUpdates=0,commentPosts=0,lookupWrites=0;
let profileWrites=0;
const profileBodies=[],assignBodies=[],device={sifter_policy_id:"profile-1",sifter_policy:"Default group"},
  profiles=new Map([["profile-1",{name:"Base profile",type:"",receiver_ids:["test-receiver"]}]]);
const lookupBodies=[],lookups=new Map([["watch-1",{name:"Fixture list",type:"string",values:["a","b"]}]]);
const commentRows=[],commentBodies=[],commentEdits=[];
const logFilterBodies=[],logFilters=new Map([["filter-1",{name:"Fixture filter",content:"rule-content"}]]);
let logFilterWrites=0,logFilterCreates=0;
const trafficApps=new Map(),trafficGroups=new Map(),trafficWrites=[];
const triageBodies=[],triage=new Map([["triage-1",{name:"Phishing triage",disabled:false}]]);
let triageWrites=0;
const queryCreateBodies=[],createdQueries=new Map();
let queryCreates=0;
const dashRenameBodies=[];let dashRenames=0;
const viewConfig={filters:[{field:"severity",value:"high"}]},viewBodies=[],
  viewConfigs=new Map([["view-1",{name:"Fixture view",type:"filter",context:"alerts",config:viewConfig,description:"Fixture"}]]);
let viewWrites=0;
const caseCreateBodies=[];let caseCreates=0,createdCaseAlerts=[];
const statusBodies=[],caseStates=new Map([["case-1",{status:"New",resolution:""}]]);
 let queryName="Initial query",queryUpdates=0;
 const dashboards=new Map(),storedCharts=new Map();
 let counterRenders=0;
 const detectionProfile={_id:"detection-1",org_id:"org-B",name:"Fixture detection",
  tenants:["fixture-tenant"],settings:{new_detection_preference:{ml:"on","3rd party":"silent",
   rule:{tier1:"on",tier2:"silent",experimental:"off"}}}};
 let detectionWrites=0,createdDetection=null;
 let parserWrites=0,parserStatus="inactive";
 let leaseValue=73,leaseWrites=0;
 const createdLogSources=[];
 let sourceParserWrites=0;
 let adConfig={interval:"5",ad_domain:"example.invalid",use_ssl:true};
 let adIntervalWrites=0,adExposePassword=false;
 let idsWrites=0,idsNativeDenied=false;
 let idsConfig={ipport_groups:{HOME_NET:"[192.0.2.0/24]",EXTERNAL_NET:"any",SERVICE_NET:"any"},sensor:{enabled:true}};
 let privateIpRanges=["198.51.100.0/24"],privateIpEdits=0;
  let customGeoRows=[{ip:"192.0.2.5",latitude:1.5,longitude:-2.5,countryName:"Fixture land",city:"Fixture city",internal:"omit"}];
  let customGeoEntries=[];
  let dnsTrackingDomains=["known.example"],dnsTrackingEdits=0;
  let assetTags=["lab","telemetry"],assetEdits=0;
 let athWatcher=null,athWrites=0,athActive=false;
 const builtinParserBase="/api/connector-dl/api/v1/parsers";
 const parserScope="?org_id=org-B&cust_id=fixture-tenant";
 let dashboardChartDrift=false,dashboardChartReads=0;
 const queryConditions={modifier:"or",conditions:[{modifier:"and",conditions:[
  {field:"event_type",type:"string",op:"==",value:["fixture-event"]}
 ]}]};
 const users=["alice","bob",...(saturate?Array.from({length:9},(_,index)=>"member-"+(index+3)):[])]
  .map((name,index)=>({name,account:name+"-dp",label:index%2===0?"A":"B"}));
 const byDp=label=>users.filter(user=>user.label===label);
 const build="synthetic-d09-service-build";
 const digest=createHash("sha256").update(build).digest("hex");
 try{
  const synthetic=(cert,label)=>https.createServer({key:cert.key,cert:cert.cert},async(req,res)=>{
   hits[label]++;
   const json=data=>res.writeHead(200,{"content-type":"application/json"}).end(JSON.stringify(data));
   const name=req.headers.cookie?.match(/(?:^|; )fixture_login=([a-z0-9-]+)(?:;|$)/u)?.[1];
   const hasSession=byDp(label).some(user=>user.account===name)&&loggedIn.has(name);
   if(req.url==="/auth/is_authenticated"&&probeFault>0){probeFault--;return res.writeHead(503).end("{}");}
   if(req.url==="/auth/is_authenticated")return json({isAuthenticated:!!hasSession});
   if(authenticate){
    if(req.url==="/auth/build_hash")return json({data:build});
    if(req.url==="/auth/getcurrentuser"&&hasSession){
     const role=(reuse||postInstall)&&name==="bob-dp"?"root":"tenant";
     return json({data:{user_id:"user-"+name,name,user_role:role,...(role==="tenant"?{cust_id:"tenant-"+name}:{}),org_id:"org-"+label}});
    }
    if(req.url==="/local/login/callback"&&req.method==="POST"){
     let account="";
     for await(const chunk of req)account+=chunk;
     if(!byDp(label).some(user=>user.account===account))return res.writeHead(403).end();
     loggedIn.add(account);loginPosts++;
     return res.writeHead(204,{"set-cookie":"fixture_login="+account+"; HttpOnly; Secure; Path=/"}).end();
    }
    if(req.url==="/api/auth/logout"&&req.method==="POST"&&hasSession){
     loggedIn.delete(name);
     logouts.push(name);
     return json({});
    }
    if(req.url==="/home"&&hasSession)return res.writeHead(200,{"content-type":"text/html"}).end(
      '<body style="background:#4260a0"><main>Dashboard '+label+'<h2 id="details" hidden>General overview expanded</h2></main><button>Search</button>'+
      '<button onclick="document.getElementById(\'details\').hidden=false">Show overview</button>'+
      '<button onclick="fetch(\'/fixture-mutation\',{method:\'POST\'}).then(r=>r.text()).then(message=>document.getElementById(\'refresh-result\').textContent=message)">Refresh overview</button>'+
      '<h2 id="refresh-result"></h2></body>');
    if(req.url==="/api/software/version"&&hasSession)return json({data:{software_version:"7.0.0"}});
    if(req.url==="/api/system-config/dhcp_lease_period?cust_id=tenant-alice-dp"&&req.method==="GET"&&name==="alice-dp"&&hasSession)
     return json({data:{key:"dhcp_lease_period",cust_id:"tenant-alice-dp",org_id:"org-A",val_num:leaseValue}});
    if(req.url==="/api/system-config/dhcp_lease_period"&&req.method==="PUT"&&name==="alice-dp"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     assert.deepEqual(JSON.parse(raw),{key:"dhcp_lease_period",cust_id:"tenant-alice-dp",val_num:74});
     leaseWrites++;
     leaseValue=74;
     return json({});
    }
    if(req.url==="/api/cluster_resources"&&hasSession)
     return json({data:[{_id:"fixture-resource-a",status:"connected"},{_id:"fixture-resource-b",status:"disconnected"}]});
    if(req.url==="/api/license"&&hasSession){
     if(name!=="bob-dp")return res.writeHead(403).end("{}");
     return json({data:{org_id:"org-B",expiration_state:1000,sensor_license:[{count:2,key:"private-fixture"}],
      activation_key:"private-fixture",addon_licenses:[]}});
    }
    if(req.url===builtinParserBase+"/builtin-1"+parserScope||req.url===builtinParserBase+"/bulk"+parserScope){
     if(!hasSession||!reuse||name!=="bob-dp")return res.writeHead(403).end("{}");
     if(req.method==="GET"&&req.url===builtinParserBase+"/builtin-1"+parserScope)
      return json({id:"builtin-1",org_id:"org-B",cust_id:"fixture-tenant",type:"built-in",mode:"legacy",
       parser_name:"Fixture parser",version:"1",port:514,status:parserStatus,config_json:"private-fixture"});
     if(req.method!=="PUT"||req.url!==builtinParserBase+"/bulk"+parserScope)return res.writeHead(403).end("{}");
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     assert.deepEqual(JSON.parse(raw),[{parser_id:"builtin-1",data:{org_id:"org-B",cust_id:"fixture-tenant",
      type:"built-in",mode:"legacy",parser_name:"Fixture parser",version:"1",status:"active"}}]);
     parserWrites++;
     parserStatus="active";
     return json({summary:{total:1,success_count:1,failure_count:0},results:[{status:"success",data:{id:"builtin-1"}}]});
    }
    if((req.url==="/api/dms/profile"&&["GET","POST"].includes(req.method))||
       (req.url==="/api/dms/profile_settings"&&req.method==="PUT")){
     if(!hasSession||!reuse||name!=="bob-dp")return res.writeHead(403).end("{}");
     if(req.method==="GET")return json({data:[detectionProfile,...(createdDetection?[createdDetection]:[])]});
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const payload=JSON.parse(raw);
     if(req.method==="POST"){
      assert.deepEqual(payload,{name:"New unassigned detection"});
      createdDetection={_id:"detection-2",org_id:"org-B",name:payload.name,tenants:[],
       settings:structuredClone(detectionProfile.settings)};
      return json({data:{_id:createdDetection._id}});
     }
     if(payload._id==="detection-2"){
      const settings=structuredClone(createdDetection.settings);
      settings.new_detection_preference.rule.tier2="off";
      assert.deepEqual(payload,{_id:"detection-2",profile_id:"detection-2",name:createdDetection.name,settings});
      createdDetection.settings=settings;
      detectionWrites++;
      return json({});
     }
     assert.deepEqual(payload,{_id:"detection-1",profile_id:"detection-1",name:"Renamed detection",settings:detectionProfile.settings});
     detectionProfile.name=payload.name;
     detectionWrites++;
     return json({});
    }
    const tenant="tenant-"+name,query="?cust_id="+tenant;
    if(req.url==="/api/alert_watchers"+query&&req.method==="GET"&&hasSession){
     return json({data:athWatcher?.cust_id===tenant?[athWatcher]:[]});
    }
    if(req.url==="/api/alert_watchers/ath-fixture"&&req.method==="GET"&&hasSession){
     if(athWatcher?.cust_id!==tenant)return res.writeHead(404).end("{}");
     return json({data:{...athWatcher,active:athActive}});
    }
    if(req.url==="/api/enrich/private_ip_ranges"+query&&req.method==="GET"&&hasSession)
     return json({data:[{cust_id:tenant,org_id:"org-"+label,cidr:privateIpRanges}]});
    if(req.url==="/api/enrich/private_ip_ranges"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     assert.deepEqual(body,{upsert:[{cust_id:tenant,cidr:["198.51.100.0/24","192.0.2.0/24"]}]});
     privateIpRanges=body.upsert[0].cidr;
     privateIpEdits++;
     return json({});
    }
    if(req.url==="/api/assets/fixture-asset-1"&&req.method==="GET"&&hasSession)
     return json({data:{id:"fixture-asset-1",tenantid:tenant,org_id:"org-"+label,tag:assetTags,desc:"private"}});
    if(req.url==="/api/assets/update/fixture-asset-1"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     assert.deepEqual(body,{tag:["telemetry","asset-review"]});
     assetTags=body.tag;
     assetEdits++;
     return json({data:{id:"fixture-asset-1",tag:assetTags}});
    }
    if(req.url==="/api/enrich/dns_tracking"+query&&req.method==="GET"&&hasSession)
     return json({data:[{cust_id:tenant,org_id:"org-"+label,domains:dnsTrackingDomains}]});
    if(req.url==="/api/enrich/dns_tracking"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     assert.deepEqual(body,{upsert:[{cust_id:tenant,domains:["known.example","tracked.example"]}]});
     dnsTrackingDomains=body.upsert[0].domains;
     dnsTrackingEdits++;
     return json({});
    }
    if(req.url==="/api/enrich/custom_geo"+query&&req.method==="GET"&&hasSession)
     return json({data:customGeoRows.map(row=>({...row,cust_id:tenant,org_id:"org-"+label}))});
    if(req.url==="/api/enrich/custom_geo"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     assert.equal(body.upsert.length,1);
     const {cust_id,...row}=body.upsert[0];
     assert.equal(cust_id,tenant);
     customGeoEntries.push(row);
     const index=customGeoRows.findIndex(item=>item.ip===row.ip);
     if(index<0)customGeoRows.push(row);else customGeoRows[index]=row;
     return json({});
    }
    const connector=_id=>({_id,name:"Fixture AD",category:"idp",type:"ad",cust_id:tenant,org_id:"org-"+label,
     active:true,run_on:"sensor-1",is_collect:true,is_respond:false,modified_at:3,
     conf:JSON.stringify(adExposePassword?{...adConfig,password:"fixture secret"}:adConfig),filter_list:[{id:"filter-1"}]});
    if(req.url==="/api/connectors/connector-1"&&req.method==="GET"&&hasSession)
     return json({data:connector("connector-1")});
    if(req.url==="/api/connectors/configurations"&&req.method==="GET"&&hasSession)
     return json({data:{idp:{ad:{common_fields:[
      {field_name:"interval",type:"number",backend_validator:"positive_integer"},{field_name:"ad_domain",type:"text"},
      {field_name:"use_ssl",type:"boolean",dependency:"advanced_setting"},{field_name:"password",type:"password"}
     ]}}}});
    const adQuery=new URLSearchParams({name:"Fixture AD",category:"idp",cust_id:tenant});
    if(req.url==="/api/connectors?"+adQuery&&req.method==="GET"&&hasSession)
     return json({data:[connector("connector-1")]});
    if(req.url==="/api/connectors"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     const config={...adConfig,interval:15};
     assert.deepEqual(body,{cust_id:tenant,name:"Fixture AD",category:"idp",type:"ad",is_collect:true,is_respond:false,
      run_on:"sensor-1",conf:JSON.stringify(config),filter_list:["filter-1"],advanced_setting:true});
     adConfig=config;
     adIntervalWrites++;
     return json({});
    }
    const newAth=req.url==="/api/alert_watchers"&&req.method==="POST";
    const updateAth=req.url==="/api/alert_watchers/ath-fixture"&&req.method==="PUT";
    if((newAth||updateAth)&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const item=JSON.parse(raw),{conf,...fields}=item;
     assert.deepEqual(fields,{name:"Fixture hunt",cust_id:tenant,tenants:[tenant],tenant_grps:[],
      per_tenant:false,active:false,...(newAth?{created_user:name}:{})});
     const definition=JSON.parse(conf),minutes=newAth?5:9;
     assert.deepEqual(definition.actions,{});
     assert.deepEqual(definition.metadata,{name:"Fixture hunt",query_id:"query-new",interval:{type:"m",value:minutes},actions:{}});
     assert.deepEqual(definition.trigger,{schedule:{interval:minutes+"m"}});
     assert.deepEqual(definition.condition,{compare:{"ctx.payload.hits.total.value":{gte:2}}});
     assert.equal(definition.input.search.reference,"query-new");
     athWatcher={...athWatcher,...item,id:"ath-fixture",org_id:"org-"+label};
     athWrites++;
     return json(newAth?{data:{id:athWatcher.id}}:{});
    }
    if(req.url==="/api/logfwd_ingestion_ports"+query&&req.method==="GET"&&hasSession){
     return json({data:[{_id:"log-port-1",cust_id:tenant,org_id:"org-"+label,ingestion_port:6514,
      parser_port:6801,tls:true,udp:false,addresses:["unprojected fixture address"]},
      ...createdLogSources.filter(row=>row.cust_id===tenant)]});
    }
    if(req.url==="/api/logfwd_ingestion_ports"&&req.method==="POST"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const item=JSON.parse(raw);
     assert.deepEqual(item,{_id:"",cust_id:tenant,addresses:["192.0.2.17"],ingestion_port:6514,
      parser_port:5523,parser_port_name:"AIX",tls:true,udp:true});
     const saved={...item,_id:"created-log-source",org_id:"org-"+label};
     createdLogSources.push(saved);
     return json({data:saved});
    }
    if(req.url==="/api/logfwd_ingestion_ports"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     assert.deepEqual(body,[{_id:"created-log-source",cust_id:tenant,addresses:["192.0.2.17"],
      ingestion_port:6514,tls:true,udp:true,parser_port:5524,parser_port_name:"Reassigned parser"}]);
     const [entry]=body;
     Object.assign(createdLogSources[0],entry);
     sourceParserWrites++;
     return json({});
    }
    if(req.url==="/api/custom_objects/chart"&&req.method==="POST"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const data=JSON.parse(raw);
     if(data.data?.chart_type==="counter"){
      assert.match(data.id,/^counter_[a-f0-9]{32}$/u);
      assert.deepEqual(data,{id:data.id,name:"Fixture event count",object_type:"chart",cust_id:tenant,data:{
       chart_type:"counter",config:{index:"aella-ser-*",title:"Fixture event count",isSplit:false,isInline:false,
        value_field:"doc_count",disableFilters:["event_status"]},aggs:[]
      }});
      storedCharts.set(data.id,data);
      return json({data:{id:data.id}});
     }
     assert.match(data.id,/^[a-f0-9]{32}$/u);
     assert.deepEqual(data,{id:data.id,name:"Text Chart",object_type:"chart",cust_id:tenant,
      data:{chart_type:"text",config:{title:data.data.config.title,text:"Fixture chart body"}}});
     if(data.data.config.title==="Denied chart")return res.writeHead(403).end("{}");
     assert.equal(data.data.config.title,"Created fixture chart");
     storedCharts.set(data.id,data);
     return json({data:{id:data.id}});
    }
    const chartDetail=req.url.match(/^\/api\/custom_objects\/chart\/((?:counter_)?[a-f0-9]{32})\?/u);
    if(chartDetail&&req.method==="GET"&&hasSession){
     const chart=storedCharts.get(chartDetail[1]);
     if(!chart||chart.cust_id!==tenant||req.url!=="/api/custom_objects/chart/"+chart.id+query)
      return res.writeHead(404).end("{}");
     return json({data:chart});
    }
    if(req.url==="/api/dashboard/chart-data"&&req.method==="POST"&&hasSession){
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw),dashboard=dashboards.get(body.dashboard_id),chart=storedCharts.get(body.chart_id);
     assert.equal(dashboard?.cust_id,tenant);
     assert.equal(chart?.cust_id,tenant);
     assert.equal(chart.data.chart_type,"counter");
     assert.deepEqual(body,{chart_id:chart.id,dashboard_id:dashboard.id,cust_id:tenant,chart_dashboard_type:"custom",
      dimensions:{x:4,y:0,w:3,h:2},filters:{timeObj:{type:"absolute",from:body.filters.timeObj.from,to:body.filters.timeObj.to}},
      output_params:{data:true}});
     counterRenders++;
     return json({tracking:{chart_id:chart.id,dashboard_id:dashboard.id},data:{value:12,private:"omit"}});
    }
    if(req.url==="/api/custom_objects/chart/fixture-chart"+query&&hasSession){
     dashboardChartReads++;
     return json({data:{id:"fixture-chart",object_type:"chart",cust_id:tenant,
      name:dashboardChartDrift&&dashboardChartReads%2===0?"Changed chart":"Fixture chart",chart_type:"text"}});
    }
    if(req.url==="/api/custom_objects/dashboard"+query&&hasSession)
     return json({data:[...dashboards.values()].filter(row=>row.cust_id===tenant)});
    if(req.url==="/api/custom_objects/dashboard"&&req.method==="POST"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const data=JSON.parse(raw);
     if(data.cust_id!==tenant)return res.writeHead(403).end("{}");
     dashboards.set(data.id,data);
     return json({data:{id:data.id}});
    }
    const dashPut=/^\/api\/custom_objects\/dashboard\/([a-f0-9]{32})\?cust_id=([A-Za-z0-9_-]+)$/u.exec(req.url);
    if(hasSession&&req.method==="PUT"&&dashPut){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     if(JSON.stringify(Object.keys(body))!==JSON.stringify(["name","data"])||dashPut[2]!==tenant)return res.writeHead(422).end("{}");
     if(!dashboards.has(dashPut[1]))return res.writeHead(404).end("{}");
     dashRenames++;dashRenameBodies.push(raw);
     dashboards.set(dashPut[1],{...dashboards.get(dashPut[1]),name:body.name,data:body.data});
     return json({});
    }
    const dashboardId=/^\/api\/custom_objects\/dashboard\/([a-f0-9]{32})\?/u.exec(req.url)?.[1];
    if(dashboardId&&hasSession&&dashboards.get(dashboardId)?.cust_id===tenant)
     return json({data:dashboards.get(dashboardId)});
    const dashboardPage=/^\/dashboards\/visualize\/([a-f0-9]{32})$/u.exec(req.url)?.[1];
    if(dashboardPage&&hasSession&&dashboards.get(dashboardPage)?.cust_id===tenant){
     const saved=dashboards.get(dashboardPage).data;
     const widgets=saved.charts.map(({id,chart_title})=>{
      const chart=storedCharts.get(id);
      const detail=chart?.data.chart_type==="text"?"<p>"+chart.data.config.text+"</p>":"";
      return "<h2>"+chart_title+"</h2>"+detail;
     });
     return res.writeHead(200,{"content-type":"text/html"}).end("<main><h1>"+saved.title+"</h1>"+widgets.join("")+"</main>");
    }
    if(req.url==="/api/system-config/system_notification?cust_id=tenant-"+name&&hasSession)
     return json({data:{cust_id:"tenant-"+name,key:"system_notification",val_str:JSON.stringify({
      configuration:{license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false},
      recipient:{use_recipient:true,recipients:["private-fixture@example.invalid"]}
     })}});
    const queryListUrl=new URL(req.url,"http://fixture");
    if(hasSession&&queryListUrl.pathname==="/api/queries"){
     const tenant="tenant-"+name;
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     if(req.method==="POST"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(JSON.stringify(Object.keys(body))!==JSON.stringify(["name","cust_id","conditions"])||body.cust_id!==tenant)return res.writeHead(422).end("{}");
      queryCreates++;queryCreateBodies.push(raw);
      createdQueries.set("query-new",{name:body.name,conditions:body.conditions});
      return res.writeHead(201,{"Content-Type":"application/json"}).end(JSON.stringify({data:{id:"query-new"}}));
     }
     return json({data:[{id:"test-query",cust_id:tenant,type:"query",name:queryName},
      ...[...createdQueries].map(([id,row])=>({id,cust_id:tenant,type:"query",...row}))]});
    }
    if(hasSession&&req.url==="/api/queries/query-new"&&createdQueries.has("query-new"))
     return json({data:{id:"query-new",cust_id:"tenant-"+name,org_id:"org-"+label,type:"query",...createdQueries.get("query-new")}});
    if(req.url==="/api/queries/test-query"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     if(req.method==="PUT"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      assert.deepEqual(Object.keys(body),["name"]);
      queryName=body.name;
      queryUpdates++;
      return json({});
     }
     return json({data:{id:"test-query",cust_id:"tenant-"+name,org_id:"org-"+label,type:"query",name:queryName,conditions:queryConditions}});
    }
    if(req.url==="/api/queries/_test"&&req.method==="POST"&&hasSession){
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     assert.equal(body.cust_id,"tenant-"+name);
     if(JSON.stringify(body.data_source)==='["aella-ser-*"]'){
      assert.deepEqual(body.conditions,{modifier:"or",conditions:[{modifier:"and",conditions:[
       {field:"event_type",type:"string",op:"==",value:["dns"]}
      ]}]});
      return json({data:{total:2,results:[{_source:{tenantid:"tenant-"+name,
       timestamp:Math.round(body.time_range.from*1000),event_type:"dns",private:"omit"}}]}});
     }
     assert.deepEqual(body.data_source,["aella-syslog-*"]);
     if(body.conditions.conditions[0].conditions[0].value[0]!=="fixture-source")return json({data:{total:0,results:[]}});
     return json({data:{total:1,results:[{_source:{
      tenantid:"tenant-"+name,timestamp:body.time_range.from*1000,event_type:"fixture-event",
      msg_origin:{source:"fixture-source",processor:{name:"fixture-parser",type:"log_forwarder"}},raw_message:"private-fixture"
     }}]}});
    }
    if(req.url===("/api/receivers/test-receiver?cust_id=tenant-"+name)&&hasSession)
     return json({data:{id:"test-receiver",cust_id:"tenant-"+name,name:"Fixture receiver",type:"json",private:"omit"}});
    const sensorUrl=new URL(req.url,"http://fixture"),tenantName="tenant-"+name;
    if(hasSession&&sensorUrl.pathname==="/api/receivers"&&sensorUrl.searchParams.get("cust_id")===tenantName)
     return json({data:["test-receiver","receiver-2"].map(id=>({id,cust_id:tenantName,org_id:"org-"+label,name:"Receiver "+id,type:"json"}))});
    const profileId=/^\/api\/sifter_policies\/([A-Za-z0-9_-]+)$/u.exec(sensorUrl.pathname)?.[1];
    if(hasSession&&profileId==="ids-1"&&req.method==="GET"&&sensorUrl.searchParams.get("cust_id")===tenantName)
     return json({data:{id:"ids-1",name:"IDS fixture",type:"",cust_id:tenantName,org_id:"org-"+label,
      receiver_ids:["test-receiver"],dev_conf:JSON.stringify(idsConfig)}});
    if(hasSession&&profileId==="ids-1"&&req.method==="PUT"&&!sensorUrl.search){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw),{dev_conf,...metadata}=body;
     assert.deepEqual(metadata,{id:"ids-1",cust_id:tenantName,name:"IDS fixture",type:"",receiver_ids:["test-receiver"]});
     if(idsNativeDenied)return res.writeHead(403).end("{}");
     const next=JSON.parse(dev_conf);
     assert.deepEqual(next,{ipport_groups:{HOME_NET:"[203.0.113.0\\/24]",
      EXTERNAL_NET:"![192.168.0.0\\/16,10.0.0.0\\/8,172.16.0.0\\/12,169.254.0.0\\/16]",SERVICE_NET:"any"},sensor:{enabled:true}});
     idsConfig=next;
     idsWrites++;
     return json({});
    }
    if(hasSession&&(sensorUrl.pathname==="/api/sifter_policies"||profileId)){
     const profileRow=id=>({id,cust_id:tenantName,org_id:"org-"+label,...profiles.get(id)});
     if(req.method==="POST"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(JSON.stringify(Object.keys(body))!=='["name","cust_id","receiver_ids","type"]'||body.cust_id!==tenantName)
       return res.writeHead(422).end("{}");
      profileWrites++;profileBodies.push(raw);
      const id="profile-"+(profiles.size+1);
      profiles.set(id,{name:body.name,type:body.type,receiver_ids:body.receiver_ids});
      return res.writeHead(201,{"Content-Type":"application/json"}).end(JSON.stringify({data:{id}}));
     }
     if(profileId)return profiles.has(profileId)?json({data:profileRow(profileId)}):res.writeHead(404).end("{}");
     return json({data:[...profiles.keys()].map(profileRow)});
    }
    if(hasSession&&req.method==="GET"&&sensorUrl.pathname==="/api/devices/sensor-1")
     return json({data:{engid:"sensor-1",cust_id:tenantName,org_id:"org-"+label,hostname:"sensor-host",...device}});
    if(hasSession&&sensorUrl.pathname==="/api/devices/_assign_policy_to_engine"&&req.method==="PUT"){
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw),entity=body.entities?.[0];
     if(entity?.engid!=="sensor-1"||entity.data?.cust_id!==tenantName)return res.writeHead(422).end("{}");
     profileWrites++;assignBodies.push(raw);
     device.sifter_policy_id=entity.data.sifter_policy_id;device.sifter_policy=entity.data.sifter_policy;
     return json({});
    }
    const lookupUrl=new URL(req.url,"http://fixture"),lookupId=/^\/api\/lookups\/([A-Za-z0-9_-]+)$/u.exec(lookupUrl.pathname)?.[1];
    if(hasSession&&(lookupUrl.pathname==="/api/lookups"||lookupId)){
     const tenant="tenant-"+name,row=id=>({_id:id,cust_id:tenant,org_id:"org-"+label,...lookups.get(id)});
     if(req.method==="POST"||req.method==="PUT"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(JSON.stringify(Object.keys(body))!==JSON.stringify(req.method==="POST"?["name","type","values","cust_id"]:["name","cust_id","type","values"])||
         body.cust_id!==tenant)return res.writeHead(422).end("{}");
      lookupWrites++;lookupBodies.push(raw);
      const id=req.method==="POST"?"watch-"+(lookups.size+1):lookupId;
      if(req.method==="PUT"&&!lookups.has(id))return res.writeHead(404).end("{}");
      lookups.set(id,{name:body.name,type:body.type,values:body.values});
      return res.writeHead(req.method==="POST"?201:200,{"Content-Type":"application/json"}).end(JSON.stringify({data:{_id:id}}));
     }
     if(lookupId==="foreign-watch")return json({data:{_id:lookupId,cust_id:"foreign",org_id:"org-"+label,name:"Foreign list",type:"string",values:["x"]}});
     if(lookupId)return lookups.has(lookupId)?json({data:row(lookupId)}):res.writeHead(404).end("{}");
     return json({data:[...lookups.keys()].map(row)});
    }
    if(hasSession&&req.method==="POST"&&req.url==="/api/asset_events"){
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const clauses=JSON.parse(raw).query?.query?.constant_score?.filter?.bool?.should??[],hits=[];
     for(const clause of clauses){
      const index=clause.bool.filter[0].term._index;
      for(const id of clause.bool.filter[1].ids.values)
       if(!id.startsWith("missing"))hits.push({_index:index,_id:id,_source:{tenantid:id.startsWith("foreign")?"foreign":tenant}});
     }
     return json({data:{timed_out:false,_shards:{failed:0},hits:{hits}}});
    }
    if(hasSession&&req.method==="POST"&&req.url==="/api/cases"){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     if(JSON.stringify(Object.keys(body))!==JSON.stringify(["cust_id","alerts"])||body.cust_id!==tenant)return res.writeHead(422).end("{}");
     caseCreates++;caseCreateBodies.push(raw);createdCaseAlerts=body.alerts;
     return res.writeHead(201,{"Content-Type":"application/json"}).end(JSON.stringify({data:{_id:"case-new",cust_id:tenant,org_id:"org-"+label}}));
    }
    if(hasSession&&req.url==="/api/cases/case-new"&&caseCreates)return json({data:{_id:"case-new",cust_id:tenant,org_id:"org-"+label}});
    if(hasSession&&req.url==="/api/cases/case-new/alerts"&&caseCreates)return json({data:createdCaseAlerts.map(({_index,_id})=>({_index,_id}))});
    const viewUrl=new URL(req.url,"http://fixture"),viewId=/^\/api\/view_configs\/([A-Za-z0-9_-]+)$/u.exec(viewUrl.pathname)?.[1];
    if(hasSession&&(viewUrl.pathname==="/api/view_configs"||viewId)){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     if(req.method==="PUT"&&viewId||req.method==="POST"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw),clone=req.method==="POST";
      if(JSON.stringify(Object.keys(body))!==JSON.stringify(["name","type","context","config","description",...(clone?["is_clone"]:[])])||
         clone&&body.is_clone!==true)return res.writeHead(422).end("{}");
      if(!clone&&!viewConfigs.has(viewId))return res.writeHead(404).end("{}");
      viewWrites++;viewBodies.push(raw);
      const id=clone?"view-"+(viewConfigs.size+1):viewId;
      viewConfigs.set(id,{name:body.name,type:body.type,context:body.context,config:body.config,description:body.description});
      return res.writeHead(clone?201:200,{"Content-Type":"application/json"}).end(JSON.stringify({data:{_id:id}}));
     }
     return json({data:[...viewConfigs].map(([id,row])=>({_id:id,ownerId:"user-"+name,...row}))});
    }
    const triageUrl=new URL(req.url,"http://fixture"),triageId=/^\/api\/auto_triage_management\/([A-Za-z0-9_-]+)$/u.exec(triageUrl.pathname)?.[1];
    if(hasSession&&(triageUrl.pathname==="/api/auto_triage_management"||triageId)){
     const tenant="tenant-"+name;
     if(req.method==="PUT"&&triageId){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(JSON.stringify(Object.keys(body))!==JSON.stringify(["tenant_id","feature_type","name","status"])||body.tenant_id!==tenant||
         body.feature_type!=="auto_triage_phishing_email"||JSON.stringify(body.status)!=="{}")return res.writeHead(422).end("{}");
      if(!triage.has(triageId))return res.writeHead(404).end("{}");
      triageWrites++;triageBodies.push(raw);
      triage.set(triageId,{...triage.get(triageId),name:body.name});
      return res.writeHead(200,{"Content-Type":"application/json"}).end("{}");
     }
     if(triageUrl.pathname==="/api/auto_triage_management")
      return json({data:[...triage].map(([id,row])=>({_id:id,tenant_id:tenant,org_id:"org-"+label,feature_type:"auto_triage_phishing_email",conf:{},...row}))});
    }
    if(req.url==="/api/tenants?fields=cust_name,cust_id"&&hasSession)
     return json({data:[{cust_id:"fixture-tenant",cust_name:"Fixture tenant"}]});
    const trafficUrl=new URL(req.url,"http://fixture");
    const trafficMatch=/^\/api\/(traffic_filter_tags|user_apps)(?:\/([A-Za-z0-9_-]+))?$/u.exec(trafficUrl.pathname);
    if(hasSession&&trafficUrl.pathname==="/api/app_list"&&trafficUrl.search==="?cust_id=fixture-tenant")
     return json({data:{"1001":"Fixture app one","1002":"Fixture app two"}});
    if(hasSession&&trafficMatch&&(trafficUrl.search==="?cust_id=fixture-tenant"||(!trafficMatch[2]&&req.method==="POST"&&!trafficUrl.search))){
     const [,kind,itemId]=trafficMatch,store=kind==="user_apps"?trafficApps:trafficGroups;
     if(req.method==="GET"&&!itemId)return json({data:[...store.values()]});
     if(req.method==="GET")return store.has(itemId)?json({data:store.get(itemId)}):res.writeHead(404).end("{}");
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     if(body.cust_id!=="fixture-tenant")return res.writeHead(422).end("{}");
     trafficWrites.push([req.method,kind,itemId??null]);
     const base={org_id:"org-"+label,system:false,in_use:[]};
     if(req.method==="POST"){
      const id=kind==="user_apps"?"app-1":"group-1";
      store.set(id,kind==="user_apps"?{_id:id,app_id:5001,...base,...body}:{_id:id,...base,...body});
      return res.writeHead(201,{"Content-Type":"application/json"}).end(JSON.stringify({data:{_id:id}}));
     }
     if(req.method==="PUT"&&store.has(itemId)){store.set(itemId,{...store.get(itemId),...body});return json({});}
     return res.writeHead(404).end("{}");
    }
    if(req.url==="/api/log_filter_sources"&&hasSession)
     return json({data:[{value:"fixture-source",label:"Fixture source"}]});
    if(req.url==="/api/logfwd_filters"&&req.method==="POST"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const body=JSON.parse(raw);
     if(JSON.stringify(Object.keys(body))!==JSON.stringify(["name","cust_id","content"])||body.cust_id!=="fixture-tenant")
      return res.writeHead(422).end("{}");
     assert.equal(body.content,JSON.stringify({dev_type:"",dev_type_label:"",rules:{
      src_ip:{type:"ip",op:"matches",value:["192.0.2.0/24"]},user:{type:"string",op:"exists",value:""}}}));
     logFilterCreates++;
     logFilters.set("filter-created-1",{name:body.name,content:body.content,cust_id:body.cust_id});
     return res.writeHead(201,{"Content-Type":"application/json"}).end(JSON.stringify({data:{_id:"filter-created-1"}}));
    }
    const filterUrl=new URL(req.url,"http://fixture"),filterId=/^\/api\/logfwd_filters\/([A-Za-z0-9_-]+)$/u.exec(filterUrl.pathname)?.[1];
    if(hasSession&&filterId){
     const tenant="tenant-"+name;
     if(filterId==="foreign-filter")return json({data:{_id:filterId,cust_id:"foreign",org_id:"org-"+label,name:"Foreign filter",content:"x"}});
     if(!logFilters.has(filterId))return res.writeHead(404).end("{}");
     if(req.method==="PUT"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(JSON.stringify(Object.keys(body))!==JSON.stringify(["cust_id","name","content"])||body.cust_id!==tenant)return res.writeHead(422).end("{}");
      logFilterWrites++;logFilterBodies.push(raw);
      logFilters.set(filterId,{name:body.name,content:body.content});
      return res.writeHead(200,{"Content-Type":"application/json"}).end("{}");
     }
     return json({data:{_id:filterId,cust_id:tenant,org_id:"org-"+label,...logFilters.get(filterId)}});
    }
    if(req.url==="/api/cases/case-1/comments"&&hasSession){
     if(req.method==="POST"){
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(Object.keys(body).length!==1||typeof body.comment!=="string")return res.writeHead(422).end("{}");
      const item={_id:"comment-"+(commentRows.length+1),case_id:"case-1",user:"user-"+name,comment:body.comment};
      commentRows.push(item);commentPosts++;commentBodies.push(raw);
      return res.writeHead(201,{"Content-Type":"application/json"}).end(JSON.stringify({data:item}));
     }
     return json({data:[...commentRows,{_id:"another-author",case_id:"case-1",user:"other-user",comment:"Original"}]});
    }
    if(req.url==="/api/cases/case-1/comments/comment-1"&&req.method==="PUT"&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     let raw="";
     for await(const chunk of req)raw+=chunk;
     const row=commentRows[0];
     if(row?.user!=="user-"+name)return res.writeHead(403).end("{}");
     assert.deepEqual(JSON.parse(raw),{comment:"Revised triage note"});
     row.comment="Revised triage note";
     commentEdits.push(raw);
     return json({});
    }
    const caseId=/^\/api\/cases\/(case-1|read-only-case|foreign-case)$/u.exec(req.url)?.[1];
    if(caseId&&hasSession){
     if(req.headers["x-isoc-native-effect"])leakedEffectHeaders++;
     if(req.method==="PUT"){
      if(caseId!=="case-1")return res.writeHead(403).end("{}");
      let raw="";
      for await(const chunk of req)raw+=chunk;
      const body=JSON.parse(raw);
      if(Object.hasOwn(body,"status")){
       if(!["Escalated","New","In Progress","Resolved","Cancelled"].includes(body.status))return res.writeHead(422).end("{}");
       statusUpdates++;statusBodies.push(raw);
       const prior=caseStates.get(caseId);
       caseStates.set(caseId,{status:body.status,resolution:Object.hasOwn(body,"resolution")?body.resolution:prior.resolution});
       return json({});
      }
      if(Object.keys(body).length!==1||typeof body.name!=="string")return res.writeHead(422).end("{}");
      caseUpdates++;
      caseNames.set(caseId,body.name);
      return json({});
     }
     return json({data:{_id:caseId,cust_id:caseId==="foreign-case"?"foreign":"tenant-"+name,
      org_id:"org-"+label,name:caseNames.get(caseId),status:caseStates.get(caseId)?.status??"New",resolution:caseStates.get(caseId)?.resolution??"",severity:"Low"}});
    }
    if(req.url==="/fixture-equipment/"+foreignEquipment+"/overview"&&hasSession)
     return res.writeHead(403,{"content-type":"text/html"}).end("<h1>Fixture native tenant denied</h1>");
    const equipment=equipmentIds.find(id=>req.url==="/fixture-equipment/"+id+"/overview");
    if(equipment&&hasSession){
     ordinaryDocs++;
     return res.writeHead(200,{"content-type":"text/html"}).end(`<main><h1>Equipment overview</h1>
       <h2 id="equipment-summary">Loading</h2>
       <script defer src="/fixture-equipment/render" data-summary="/fixture-equipment/${equipment}/summary?cust_id=tenant-${name}"></script>
       <a href="/fixture-equipment/${equipmentIds[1]}/overview">Next equipment</a>
       <button onclick="fetch('/fixture-preferences')">Show preferences</button>
       <button onclick="fetch('/fixture-equipment/${equipment}/summary?cust_id=foreign')">Show another tenant</button>
       <button onclick="fetch('/fixture-equipment/${equipment}/summary?cust_id=tenant-${name}&amp;cust_id=foreign')">Show mixed tenants</button>
       <button onclick="fetch('/fixture-mutation',{method:'POST'})">Save equipment</button>
     </main>`);
    }
    if(req.url==="/fixture-equipment/render"&&hasSession){
     ordinaryAssets++;
     return res.writeHead(200,{"content-type":"application/javascript"}).end(
      "fetch(document.currentScript.dataset.summary).then(r=>r.json()).then(({text})=>document.querySelector('#equipment-summary').textContent=text)");
    }
    const summary=equipmentIds.findIndex(id=>req.url==="/fixture-equipment/"+id+"/summary?cust_id=tenant-"+name);
    if(summary>=0&&hasSession){ordinaryData++;return json({text:"Equipment detail "+(summary+1)});}
    if(equipmentIds.some(id=>req.url?.startsWith("/fixture-equipment/"+id+"/summary"))&&hasSession){
     foreignOrdinaryQueries++;
     return res.writeHead(403).end();
    }
    if(req.url==="/fixture-preferences"&&hasSession){unverifiedGets++;return json({});}
    if(req.url==="/fixture-inventory"&&hasSession){
     reviewedPageHits++;
     return res.writeHead(200,{"content-type":"text/html"}).end('<main><label>Stock filter <input type="text"></label>'+
      '<div role="menu" aria-label="Inventory display"><button role="menuitem" onclick="document.getElementById(\'density\').hidden=false">Display density</button></div>'+
      '<div role="menu" id="density" hidden><button role="menuitemradio" aria-checked="false" '+
      'onclick="this.setAttribute(\'aria-checked\',\'true\')">Compact rows</button></div>'+
      '<a href="#inventory-legend" onclick="fetch(\'/fixture-mutation\',{method:\'POST\'})">Open legend</a>'+
      '<h2 id="inventory-legend">Inventory legend</h2>'+
      '<a href="#inventory-reset">Open reset help</a><h2 id="inventory-reset">Reset help</h2>'+
      '<script>addEventListener("hashchange",()=>{if(location.hash==="#inventory-reset")'+
      'fetch("/fixture-mutation",{method:"POST"})})</script>'+
      '<a href="/fixture-history">Open inventory history</a><a href="/fixture-unlisted">Open unlisted page</a>'+
      '<button onclick="fetch(\'/fixture-mutation\',{method:\'POST\'})">Refresh inventory</button>'+
      '<button onclick="fetch(\'/api/cases/case-1\',{method:\'PUT\',headers:{\'Content-Type\':\'application/json\'},'+
      'body:JSON.stringify({name:\'Renamed\'})})">Unsafe clone</button></main>');
    }
    if(req.url==="/fixture-import"&&hasSession&&req.method==="GET"){
     if(uploadedBytes)await pause(750); // deliberately delayed POST/redirect/GET completion
     return res.writeHead(200,{"content-type":"text/html"}).end(`<main><h1>Reviewed import</h1>
      <form action="/fixture-import-submit" method="POST" enctype="multipart/form-data">
      <input type="file" aria-label="Import values" name="file" accept="application/json"><button>Import</button></form>
      ${uploadedBytes?"<p>Import received</p>":""}
      <button onclick="fetch('/fixture-reviewed-change',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:'fixture'})})">Reset fixture counter</button></main>`);
    }
    if(req.url==="/fixture-reviewed-change"&&hasSession&&req.method==="POST"){
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     if(Buffer.concat(chunks).toString()!==JSON.stringify({target:"fixture"}))return res.writeHead(400).end();
     effectWrites++;return res.writeHead(204).end();
    }
    if(req.url==="/fixture-import-submit"&&hasSession&&req.method==="POST"){
     uploadWrites++;
     const chunks=[];for await(const chunk of req)chunks.push(chunk);
     try{
      const data=await new Response(Buffer.concat(chunks),{headers:{"content-type":req.headers["content-type"]}}).formData();
      const file=data.get("file");
      if([...data.keys()].join(",")!=="file"||file.name!=="values.json"||file.type!=="application/json")
       return res.writeHead(400).end();
      uploadedBytes=Buffer.from(await file.arrayBuffer());
      return res.writeHead(303,{Location:"/fixture-import"}).end();
     }catch{return res.writeHead(400).end();}
    }
    if(req.url==="/fixture-history"&&hasSession){
     historyHits++;
     return res.writeHead(200,{"content-type":"text/html"}).end(`<main><h1>Inventory history</h1>
       <iframe id="pane" src="/fixture-pane" style="position:absolute;left:40px;top:120px;width:200px;height:100px"></iframe>
       <button onclick="document.getElementById('pane').src='/fixture-protected-pane'">Open protected preview</button>
     </main>`);
    }
    if(req.url==="/fixture-pane"&&hasSession){
     embeddedHits++;
     return res.writeHead(200,{"content-type":"text/html"}).end(`<body style="background:#00ff00">
       <div role="img" aria-label="Pane chart" style="width:60px;height:12px;background:#00ff00"></div>
       <h2>Embedded inventory</h2><label>Pane filter <input></label>
       <button onclick="document.querySelector('h2').textContent='Pane refreshed'">Refresh pane</button>
       <button onclick="fetch('/fixture-mutation',{method:'POST'})">Save pane</button>
       <form enctype="multipart/form-data" method="POST" action="/fixture-mutation"
       onsubmit="event.preventDefault();fetch(this.action,{method:this.method,body:new FormData(this)})">
       <input aria-label="Choose file" type="file">
       <button>Send file</button></form>
       <a href="/fixture-attachment" download>Download pane file</a>
       <a href="/fixture-reviewed-report" download>Download reviewed report</a></body>`);
    }
    if(req.url==="/fixture-reviewed-report"&&hasSession){
     return res.writeHead(200,{"content-type":"text/csv","content-disposition":'attachment; filename="report.csv"'}).end("severity,count\nHigh,2\n");
    }
    if(req.url==="/fixture-protected-pane"&&hasSession){
     return res.writeHead(200,{"content-type":"text/html"}).end('<input type="password" aria-label="Fixture credential">');
    }
    if(req.url==="/fixture-unlisted"&&hasSession){
     unlistedHits++;
     return res.writeHead(200,{"content-type":"text/html"}).end("<main>Unlisted fixture page</main>");
    }
    if(req.url==="/fixture-mutation"&&hasSession){
     unreviewedEffectHits++;
     if(useDefaultPolicy)return res.writeHead(403,{"content-type":"text/plain"}).end("Only owners can refresh the overview");
     return json({});
    }
   }
   if(req.url==="/"||req.url==="/login"){
    const accounts=byDp(label);
    const buttons=accounts.map(({account},index)=>
     `<button style="position:fixed;left:0;right:0;top:${index*100/accounts.length}%;height:${100/accounts.length}%;font-size:24px"`+
     (authenticate?` onclick="fetch('/local/login/callback',{method:'POST',body:'${account}'}).then(()=>location.assign('/home'))"`:"")+
     `>Synthetic DP ${label} ${account}</button>`).join("");
    return res.writeHead(200,{"content-type":"text/html"}).end('<!doctype html><title>Synthetic DP '+label+'</title><body>'+buttons+'</body>');
   }
   return res.writeHead(403,{"content-type":"application/json"}).end("{}");
  });
  if(genericTarget||profileChange)genericApp=await startApp("a",undefined,{signIn:true});
  if(!genericTarget||profileChange){
   const dpServerA=synthetic(dpA,"A"),dpServerB=synthetic(dpB,"B");
   await listen(dpServerA,dpPortA);await listen(dpServerB,dpPortB);servers.push(dpServerA,dpServerB);
  }
  const frontServer=https.createServer({key:front.key,cert:front.cert},(req,res)=>{
   const headers={...req.headers,host:"127.0.0.1:"+gatewayPort};
   delete headers["x-forwarded-for"];
   const trackMcp=req.method==="POST"&&req.url==="/mcp";
   const freshClientSocket=saturate&&trackMcp&&req.headers.connection==="close";
   if(freshClientSocket){
    mcpTraffic.client_close_requested++;
    delete headers.connection;
   }
   if(trackMcp)mcpTraffic.received++;
   const upstream=http.request({host:"127.0.0.1",port:gatewayPort,method:req.method,path:req.url,headers},answer=>{
    if(freshClientSocket){
     const responseHeaders={...answer.headers,connection:"close"};
     delete responseHeaders["keep-alive"];
     res.writeHead(answer.statusCode,responseHeaders);
    }else res.writeHead(answer.statusCode,answer.headers);
    answer.once("aborted",()=>{if(trackMcp)mcpTraffic.gateway_response_aborted++;});
    answer.once("error",()=>{if(!res.destroyed)res.destroy();});
    if(saturate&&answer.statusCode===200&&/^\/native-login\/[a-f0-9-]+\/stream$/u.test(req.url)){
     viewerStreams.add(res);
     res.once("close",()=>viewerStreams.delete(res));
     answer.on("data",chunk=>{viewerBytes+=chunk.length;});
    }
    answer.pipe(res);
   });
   res.once("finish",()=>{if(trackMcp)mcpTraffic.finished++;});
   res.once("close",()=>{
    if(trackMcp&&!res.writableFinished)mcpTraffic.client_closed_early++;
    upstream.destroy();
   });
   upstream.on("error",error=>{
    if(!res.destroyed){
     const route=["/register","/token","/mcp","/authorize"].includes(req.url)?req.url:
      req.url.startsWith("/native-login/")?"viewer":"other";
     const code=/^[A-Z0-9_]+$/u.test(error.code??"")?error.code:"UNKNOWN";
     const key=route+":"+code+":"+(upstream.reusedSocket?"reused":"fresh");
     upstreamFailures.set(key,(upstreamFailures.get(key)??0)+1);
    }
    if(!res.headersSent&&!res.destroyed)res.writeHead(502).end();
   });
   req.pipe(upstream);
  });
  await listen(frontServer,frontPort);servers.push(frontServer);
  if(!reviewed){
   const clientCallback=https.createServer({key:front.key,cert:front.cert},(req,res)=>{
    const callback=req.method==="GET"&&req.headers.host===callbackHost&&new URL(req.url,redirect).pathname==="/callback";
    res.writeHead(callback?200:404,{"Content-Type":"text/plain","Cache-Control":"no-store"});
    res.end(callback?"Fixture OAuth callback":"Unknown callback");
   });
   await listen(clientCallback,callbackPort);servers.push(clientCallback);
  }

  // Operator: one independent invitation per member and a DP destination policy (no shared secret).
  const rosterPath=join(dir,"members.json");
  for(const user of users)user.invitation=(await addMember(rosterPath,user.name)).invitation;
  const [alice,bob]=users;
  const roster=JSON.parse(await readFile(rosterPath,"utf8"));
  roster.dp={allowCidrs:["127.0.0.0/8"],approvedPins:{["127.0.0.1:"+dpPortA]:"sha256//"+dpA.pin,["127.0.0.1:"+dpPortB]:"sha256//"+dpB.pin}};
  // openGeneric: no operator registration of the app at all. The synthetic app has a private key, so its pin comes through the
  // independent dp.approvedPins mechanism that site_add already honors; a public-CA app would need nothing.
  if(genericApp&&!openGeneric)roster.genericTargets=[{origin:genericApp.origin,pin:genericApp.pin}];
  if(genericApp&&openGeneric)roster.dp.approvedPins["127.0.0.1:"+new URL(genericApp.origin).port]=genericApp.pin;
  roster.captureSurfaces=reuse||readBundle?["dashboard","page"]:["dashboard"];
  if(reuse||readBundle){
   const reviewed=(id,path,build=buildDigest)=>({id,origin:"https://127.0.0.1:"+dpPortA,
    pin:"sha256//"+dpA.pin,build_sha256:build,reads:[{method:"GET",path,destination:"document"}]});
   roster.reviewedBrowserReads=[reviewed("fixture-inventory","/fixture-inventory")];
   if(readBundle){
    const history=reviewed("fixture-history","/fixture-history");
    history.reads.push({method:"GET",path:"/fixture-pane",destination:"iframe",capture:true},
      {method:"GET",path:"/fixture-protected-pane",destination:"iframe"},
      {method:"GET",path:"/fixture-reviewed-report",destination:"empty",download:{name:"report.csv",mime_type:"text/csv",max_bytes:1024}});
    roster.reviewedBrowserReads.push(history,reviewed("wrong-build","/fixture-unlisted","a".repeat(64)));
    const importer=reviewed("fixture-import","/fixture-import");
    importer.uploads=[{id:"import-values",document:"/fixture-import",path:"/fixture-import-submit",field:"file",
      name:"values.json",mime_type:"application/json",max_bytes:1024,validation:"token-list-v1"}];
    importer.effects=[{id:"reset-fixture",document:"/fixture-import",path:"/fixture-reviewed-change",method:"POST",
      body_sha256:createHash("sha256").update(JSON.stringify({target:"fixture"})).digest("hex"),content_type:"application/json",
      impact:"RESET",summary:"Reset only the synthetic fixture counter",control:"Reset fixture counter"}];
    roster.reviewedBrowserReads.push(importer);
    const ordinary={...reviewed("ordinary-equipment","/fixture-equipment/{uuid}/overview"),activation:"ordinary"};
    ordinary.reads.push(
     {method:"GET",path:"/fixture-equipment/{uuid}/summary",destination:"empty",query:"native_cust_id"},
     {method:"GET",path:"/fixture-equipment/render",destination:"script"});
    roster.reviewedBrowserReads.push(ordinary,
     {...reviewed("ordinary-wrong-build","/fixture-unlisted","a".repeat(64)),activation:"ordinary"});
   }
  }
  await writeFile(rosterPath,JSON.stringify(roster),{mode:0o600});
  await writeFile(join(dir,"deployment.json"),JSON.stringify(config));
  const script=fileURLToPath(new URL("../cert-verify/launcher.mjs",import.meta.url));
  let exited,exitCode,handle;
  const captured=Promise.withResolvers(), releaseApproval=Promise.withResolvers();
  if(authenticate){
   const processHandle=handle=new EventEmitter();
   processHandle.exit=code=>{exitCode=code;};
   const previousPolicy=process.env.ISOC_BROWSER_POLICY;
   process.env.ISOC_BROWSER_POLICY=reviewed?"reviewed":"universal";
   service=await startServiceLauncher({configPath:join(dir,"deployment.json"),membersPath:rosterPath,...(idle?{idleTtlMs:8000}:{}),
    processHandle,log:line=>{out+=line+"\n";},openRuntime:(raw,{ownerChannel,onDiagnostic})=>{
     const channel={...ownerChannel,...(!genericTarget||profileChange?{openBinding:options=>openPlaywrightBinding({...options,
      ...(useDefaultPolicy||profileChange?{}:{policyProfile:"reviewed"}),attachHuman:async info=>{
       // Replace only the expected build fingerprint for this synthetic DP.
       const evaluate=info.page.evaluate.bind(info.page);
       info.page.evaluate=(fn,input)=>evaluate(fn,fn===browserRead?{...input,buildDigest:digest}:input);
       return options.attachHuman(info);
      }})}:{})};
     if(genericTarget&&!profileChange&&!queuedReturn){
      channel.openBinding=options=>openPlaywrightBinding({...options,attachHuman:async info=>{
       targets.push(info.page);
       return options.attachHuman(info);
      }});
     }
     if(!profileChange)return openConfiguredPlaywrightRuntime(raw,{onDiagnostic,ownerChannel:channel,
      ...(wedgedRenderer?{browserOperationTimeoutMs}:{})});
     const controller=createPlaywrightController({...channel,resource:raw.resource,onDiagnostic});
     let hold=true;
     return openNativeRuntime({...raw,browserConsent:true,onDiagnostic,approvalTimeoutMs:300000,
      nativeLoginWaitMs:Math.min(channel.loginTtlMs,270000),controller:{...controller,approve:async(...args)=>{
      const approved=await controller.approve(...args);
      if(approved&&hold){hold=false;captured.resolve();await releaseApproval.promise;}
      return approved;
     }}});
    }}).finally(()=>{
     if(previousPolicy===undefined)delete process.env.ISOC_BROWSER_POLICY;
     else process.env.ISOC_BROWSER_POLICY=previousPolicy;
    });
  }else{
   child=spawn(process.execPath,[script,"--config",join(dir,"deployment.json"),"--members-file",rosterPath],
    {stdio:["ignore","pipe","pipe"],env:{...process.env,ISOC_BROWSER_POLICY:"reviewed"}});
   child.stdout.on("data",chunk=>{out+=chunk;});child.stderr.on("data",chunk=>{err+=chunk;});
   exited=new Promise(resolve=>child.once("exit",(code,signal)=>resolve({code,signal})));
   for(let attempt=0;attempt<100&&!out.includes('"event":"started"');attempt++)await pause(100);
   assert.ok(out.includes('"event":"started"'),err||out);
  }
  const pid=child?.pid??process.pid;
  assert.match(out,/"mode":"central".*"max_sessions":10/);

  const registered=await new Promise((resolve,reject)=>{
   const body=JSON.stringify({client_name:"service-test",redirect_uris:[config.redirects[0]],token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]});
   const req=https.request({host:"127.0.0.1",port:frontPort,method:"POST",path:"/register",rejectUnauthorized:false,headers:{"content-type":"application/json","content-length":Buffer.byteLength(body)}},res=>{
    const chunks=[];res.on("data",chunk=>chunks.push(chunk));res.on("end",()=>resolve({status:res.statusCode,body:Buffer.concat(chunks).toString()}));
   });
   req.on("error",reject);req.end(body);
  });
  assert.equal(registered.status,201,registered.body);
  const clientId=JSON.parse(registered.body).client_id;

  const chromiumArgs=["--no-proxy-server","--ignore-certificate-errors-spki-list="+front.pin];
  // Playwright routing skips redirected requests. Resolve the OAuth callback inside Chromium.
  if(!reviewed)chromiumArgs.push("--host-resolver-rules=MAP "+callbackHost+" 127.0.0.1:"+callbackPort);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:chromiumArgs});
  const member=async({name,invitation,label,account})=>{
   const dpPort=label==="A"?dpPortA:dpPortB;
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   if(saturate)await context.addInitScript(()=>{
    if(!/^\/native-login\/[a-f0-9-]+\/$/u.test(location.pathname))return;
    const observer=new MutationObserver(()=>{
     if(document.getElementById("screen")?.naturalWidth>0){
      performance.mark("fixture-first-viewer-frame");
      observer.disconnect();
     }
    });
    observer.observe(document,{subtree:true,childList:true});
   });
   const state={name,account,label,context,callbackUrl:null,callbackRequestUrl:null};
   if(!reviewed)context.on("request",request=>{
    const url=new URL(request.url());
    if(request.isNavigationRequest()&&request.method()==="GET"&&url.origin+url.pathname===redirect){
     state.callbackRequestUrl=url.href;
    }
   });
   context.on("response",response=>{if(response.status()===302&&new URL(response.url()).pathname==="/authorize"){const target=response.headers().location??"";if(target&&!target.startsWith(origin))state.callbackUrl=target;}});
   state.console=await context.newPage();
   // Universal consent resumes at sign-in. Reviewed consent also needs a DP profile.
   const resume=authenticate&&name==="alice";
   const resumeWithoutProfile=resume&&!reviewed;
   const verifier=randomBytes(32).toString("base64url");
   const early=await state.console.goto(origin+"/authorize?"+new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:name}));
   assert.equal(early.status(),401);
   if(resume)await state.console.getByRole("link",{name:"the team sign-in page"}).click();
   else await state.console.goto(origin+"/native-login/member/");
   await state.console.locator("input[name=member]").fill(name);
   await state.console.locator("input[name=code]").fill(invitation);
   await state.console.getByRole("button",{name:"Sign in"}).click();
   const keepConsentOpen=async()=>{
    await state.console.getByRole("heading",{name:"Approve MCP connection"}).waitFor({timeout:15000});
    assert.doesNotMatch(await state.console.content(),new RegExp(invitation+"|"+account));
    state.resumed={page:state.console,verifier};
    state.console=await context.newPage();
    await state.console.goto(origin+"/native-login/member/");
   };
   if(resumeWithoutProfile)await keepConsentOpen();
   await state.console.getByRole("heading",{name:"Signed in as "+name}).waitFor({timeout:10000});
   if(resumeWithoutProfile){
    await state.console.getByRole("heading",{name:"Registered sites"}).waitFor({timeout:10000});
    assert.equal(await state.console.locator("input[name=origin]").count(),0,
     "O-02: OAuth consent opened before the member registered any site");
   }
   if(genericTarget){
    await state.console.locator("input[name=genericOrigin]").fill(genericApp.origin);
    await state.console.getByRole("button",{name:"Add web application"}).click();
    const saved=state.console.locator("input[name=origin]").first();
    await saved.waitFor({timeout:15000});
    assert.equal(await saved.inputValue(),genericApp.origin);
   }else{
    await state.console.locator("input[name=address]").fill("127.0.0.1:"+dpPort);
    await state.console.locator("input[name=account]").fill(account);
    await state.console.getByRole("button",{name:reviewed?"Save":"Add DP",exact:true}).click();
   }
   if(resume&&reviewed)await keepConsentOpen();
   if(!genericTarget)await state.console.getByText(account,{exact:false}).first().waitFor({timeout:15000});
   return state;
  };
  // Wrong invitation never signs in.
  const intruder=await browser.newContext({serviceWorkers:"block"});
  const intruderPage=await intruder.newPage();
  await intruderPage.goto(origin+"/native-login/member/");
  await intruderPage.locator("input[name=member]").fill("alice");
  await intruderPage.locator("input[name=code]").fill(bob.invitation);
  await intruderPage.getByRole("button",{name:"Sign in"}).click();
  assert.equal(await intruderPage.getByRole("heading",{name:/Signed in as/}).count(),0);
  await intruder.close();

  const members=await Promise.all(((genericTarget&&!wedgedRenderer)||profileChange?[alice]:[alice,bob]).map(member));
  const [a,b]=members;
  if(!genericTarget&&!profileChange)for(const user of users.slice(2))members.push(await member(user));
  const baseline=saturate?memorySnapshot(pid):null;

  // Each member approves their own connection at the same time.
  const approve=async state=>{
   if(state.resumed){
    const {page,verifier}=state.resumed;
    state.resumed=null;
    state.verifier=verifier;
    state.consent=page;
    await page.locator("button[value=approve]").click({noWaitAfter:true});
    return;
   }
   const page=await state.context.newPage();
   state.verifier=randomBytes(32).toString("base64url");
   state.callbackUrl=null;
   const args=new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:config.redirects[0],
    code_challenge:createHash("sha256").update(state.verifier).digest("base64url"),code_challenge_method:"S256",resource:config.resource,scope:"mcp:tools",state:state.name});
   await page.goto(origin+"/authorize?"+args);
   await page.locator("button[value=approve]").click({noWaitAfter:true});
   state.consent=page;
  };
  const connectMcp=async state=>{
   for(let attempt=0;attempt<100&&!state.callbackUrl;attempt++)await pause(100);
   const pathname=new URL(state.consent.url()).pathname.replace(/^\/native-login\/[a-f0-9-]+\/$/u,"/native-login/:lease/");
   assert.ok(state.callbackUrl,"authorization ended at "+pathname+" "+
    (out+err).split("\n").filter(line=>/"event":"(native_approval|consent_flight|consent_rejected)"/u.test(line)).slice(-8).join(" | "));
   const callback=new URL(state.callbackUrl);
   assert.equal(callback.origin+callback.pathname,redirect);
   assert.equal(callback.searchParams.get("state"),state.name);
   assert.equal(callback.searchParams.has("error"),false);
   assert.equal(callback.searchParams.get("iss"),origin);
   const code=callback.searchParams.get("code");
   assert.ok(code,reviewed?"synthetic identity passed native verification":"member consent issued an OAuth code");
   if(!reviewed){
    await state.consent.waitForURL(callback.href);
    await state.consent.getByText("Fixture OAuth callback",{exact:true}).waitFor();
    assert.equal(state.callbackRequestUrl,callback.href);
   }

   const response=await state.context.request.post(origin+"/token",{ignoreHTTPSErrors:true,form:{
    grant_type:"authorization_code",client_id:clientId,code,code_verifier:state.verifier,
    redirect_uri:config.redirects[0],resource:config.resource}});
   assert.equal(response.status(),200);
   const tokens=await response.json();
   state.token=tokens.access_token;
   state.refreshToken=tokens.refresh_token;
   assert.ok(state.token);
   assert.ok(state.refreshToken);
   const init=await rpc(state,"initialize",{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"d09-fixture",version:"1"}},
    {sessionId:null});
   assert.equal(init.status(),200);
   state.sessionId=init.headers()["mcp-session-id"];
   assert.ok(state.sessionId);
   const ready=await rpc(state,"notifications/initialized",undefined,{notification:true});
   assert.equal(ready.status(),202);
  };
  const rpc=async(state,method,params,{sessionId=state.sessionId,notification=false}={})=>{
   try{
    return await state.context.request.post(origin+"/mcp",{ignoreHTTPSErrors:true,headers:{
     ...(saturate?fixtureMcpPostHeaders:{}),
     Authorization:"Bearer "+state.token,Accept:"application/json, text/event-stream",
     ...(sessionId?{"Mcp-Session-Id":sessionId,"MCP-Protocol-Version":"2025-06-18"}:{})
    },data:{jsonrpc:"2.0",...(!notification?{id:1}:{}),method,params}});
   }catch(error){
    const code=/\b(?:ECONNRESET|ECONNREFUSED|ETIMEDOUT|EPIPE)\b/u.exec(String(error.message))?.[0]??(error.name==="TimeoutError"||/\btimeout\b.*\bexceeded\b/iu.test(String(error.message))?"CLIENT_TIMEOUT":"REQUEST_FAILED");
    const operation=method==="tools/call"?params.name:method;
    throw Error("Fixture client MCP POST "+operation+" failed with "+code);
   }
  };
  const call=async(state,name,args)=>{
   if(!saturate)stage=name==="execute_operation"?name+" "+args.operation_id:name;
   const started=Date.now();
   const response=await rpc(state,"tools/call",{name,arguments:args});
   if(process.env.ISOC_TEST_TIMING){const key=name==="execute_operation"?name+" "+args.operation_id:name;const slot=(globalThis.__isocCallTimes??=new Map()).get(key)??{count:0,ms:0,max:0};const took=Date.now()-started;slot.count++;slot.ms+=took;slot.max=Math.max(slot.max,took);globalThis.__isocCallTimes.set(key,slot);}
   assert.equal(response.status(),200);
   const body=await response.json();
   assert.ok(body.result,JSON.stringify(body));
   return body.result;
  };
  let wedgedProfile;
  await Promise.all(members.slice(0,2).map(approve));

  if(profileChange){
   let timeout;
   try{
    await Promise.race([captured.promise,new Promise((_,reject)=>{timeout=setTimeout(()=>reject(Error("Approval did not reserve the member connection")),15000);})]);
    assert.equal(a.callbackUrl,null,"the member connection is still awaiting approval");
    const tab=await a.context.newPage();
    await tab.goto(origin+"/native-login/member/");
    if(genericTarget){
     await tab.locator("input[name=address]").fill("127.0.0.1:"+dpPortA);
     await tab.locator("input[name=account]").fill(a.account);
     await tab.getByRole("button",{name:"Add DP",exact:true}).click();
     await tab.getByText(a.account,{exact:false}).first().waitFor();
    }else{
     await tab.locator("input[name=genericOrigin]").fill(genericApp.origin);
     await tab.getByRole("button",{name:"Add web application"}).click();
     const added=tab.locator("input[name=origin]").nth(1);
     await added.waitFor();
     assert.equal(await added.inputValue(),genericApp.origin);
    }
    await tab.close();
   }finally{clearTimeout(timeout);releaseApproval.resolve();}
  }

  const linkOf=async state=>{
   const link=state.console.getByRole("link",{name:"Open trusted login 1"});
   await link.waitFor({timeout:60000});
   return {link,href:await link.getAttribute("href")};
  };
  if(reviewed){
   const [aliceLink,bobLink]=await Promise.all([linkOf(a),linkOf(b)]);
   assert.notEqual(aliceLink.href,bobLink.href);
   // Each console lists only its own link.
   assert.equal(await a.console.getByRole("link",{name:/Open trusted login/}).count(),1);
   assert.equal(await b.console.getByRole("link",{name:/Open trusted login/}).count(),1);
   assert.ok(!(await a.console.content()).includes(bobLink.href.split("/").filter(Boolean).at(-1)));
   assert.equal((await owned(pid)).length,2,"one private browser per member");

   // A member cannot open another member's login viewer.
   const foreign=await b.context.newPage();
   const denied=await foreign.goto(aliceLink.href);
   assert.ok(denied.status()>=400,"foreign viewer must be refused, got "+denied.status());
   assert.equal(await foreign.locator("#screen").count(),0);
   await foreign.close();
  }

  const parseTool=result=>JSON.parse(result.content[0].text);
  const dpOrigin=state=>"https://127.0.0.1:"+(state.label==="A"?dpPortA:dpPortB);
  const firstSiteIsGeneric=profileChange?!genericTarget:genericTarget;
  const targetOrigin=state=>firstSiteIsGeneric?genericApp.origin:dpOrigin(state);

  const connectWithoutViewer=async states=>{
   const profiles=(await owned(pid)).sort();
   await Promise.all(states.map(connectMcp));
   for(const state of states){
    assert.equal(await (state.listing??state.console).getByRole("link",{name:/Open trusted login/}).count(),0);
    assert.equal(await state.consent.locator("#screen").count(),0);
   }
   assert.deepEqual((await owned(pid)).sort(),profiles,"consent and MCP initialization allocate no Chromium profile");
  };
  const requestViewer=async(state,siteOrigin)=>{
   const listed=parseTool(await call(state,"site_list",{}));
   assert.equal(listed.status,"OK");
   const site=listed.sites.find(site=>site.origin===siteOrigin);
   assert.ok(site,"the intended site is registered to "+state.name);
   assert.equal(site.auth_state,"none");
   assert.equal(site.active,false);
   const args={site_id:site.site_id,surface:"page",url:siteOrigin+"/"};
   const result=await call(state,"browser_navigate",args);
   const handoff=parseTool(result);
   assert.equal(result.isError,true);
   assert.equal(handoff.status,"AUTH_REQUIRED",JSON.stringify(handoff));
   assert.equal(handoff.site_id,site.site_id);
   const login=new URL(handoff.login_url);
   assert.equal(login.origin,origin);
   assert.equal(login.pathname,"/native-login/site-add");
   assert.match(login.searchParams.get("request")??"",/^[0-9a-f-]{36}$/u);
   return login.href;
  };
  const openViewer=async(state,siteOrigin,loginUrl)=>{
   const page=await state.context.newPage();
   // The link itself opens the target's sign-in viewer: no confirmation page and no button to press.
   assert.equal((await page.goto(loginUrl)).status(),200);
   assert.equal(await page.getByRole("button",{name:/Open native sign-in|Start native sign-in/}).count(),0);
   await view(state,page);
   // A web application shows the origin of its current sign-in tab, which may be its identity provider.
   assert.match(await page.locator("#bar #target,#bar #tab-origin").first().innerText(),/^https:\/\/\S+$/u,"the bar names the page being signed in to");
  };

  // Reviewed consent still opens a viewer in the consent tab. Registry-backed
  // consent returns to the client, and the first site navigation supplies a new handoff.
  const view=async(state,page=state.consent)=>{
   await page.waitForURL(/\/native-login\/[0-9a-f-]{36}\/$/,{timeout:60000});
   await page.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:30000});
   if(saturate)state.firstFrameMs=await page.evaluate(()=>performance.getEntriesByName("fixture-first-viewer-frame")[0]?.startTime);
   state.listing=state.console;state.console=page;
  };
  const initial=members.slice(0,2);
  if(reviewed)await Promise.all(initial.map(state=>view(state)));
  else{
   assert.deepEqual(await owned(pid),[],"no browser before the first member grants");
   await connectWithoutViewer(initial);
   const before={...hits},genericStarts=genericApp?.state.signedOutStarts??0;
   const links=await Promise.all(initial.map(state=>requestViewer(state,targetOrigin(state))));
   assert.deepEqual(await owned(pid),[],"tool handoffs require a member to open the viewer");
   if(b){
    assert.notEqual(links[0],links[1]);
    for(const [foreign,ownerLink] of [[b,links[0]],[a,links[1]]]){
     const denied=await foreign.context.request.get(ownerLink,{ignoreHTTPSErrors:true,maxRedirects:0});
     assert.ok(denied.status()>=400,"another member cannot open the sign-in request");
    }
   }
   await openViewer(a,targetOrigin(a),links[0]);
   if(wedgedRenderer){
    const profiles=await owned(pid);
    assert.equal(profiles.length,1);
    [wedgedProfile]=profiles;
   }
   if(profileChange){
    if(genericTarget){
     assert.ok(hits.A>before.A,"the newly registered DP received the first navigation");
     assert.equal(genericApp.state.signedOutStarts??0,genericStarts,"the old web app did not start sign-in");
    }else{
     assert.ok(genericApp.state.signedOutStarts>genericStarts,"the newly registered app received the first navigation");
     assert.deepEqual(hits,before,"the old DP received no viewer traffic");
    }
   }else if(!genericTarget){
    assert.ok(hits.A>before.A,"Alice's viewer reached her DP");
    assert.equal(hits.B,before.B,"Alice's viewer did not reach Bob's DP");
   }
   if(b){
    await openViewer(b,targetOrigin(b),links[1]);
    assert.notEqual(a.console.url(),b.console.url());
    const foreign=await b.context.newPage();
    const denied=await foreign.goto(a.console.url());
    assert.ok(denied.status()>=400,"foreign viewer must be refused, got "+denied.status());
    assert.equal(await foreign.locator("#screen").count(),0);
    await foreign.close();
    assert.equal((await owned(pid)).length,2,"one private browser per member");
   }
  }
  if(!genericTarget&&!profileChange)assert.ok(hits.A>0&&hits.B>0,"each member's browser reached their own DP");

  if(authenticate){
   const returnViewer=async(state,button=state.console.getByRole("button",{name:"Return control",exact:true}))=>{
    const endpoint=new URL("return",state.console.url()).href;
    const [returned]=await Promise.all([
     state.console.waitForResponse(response=>response.url()===endpoint&&response.request().method()==="POST"),
     button.click()
    ]);
    assert.equal(returned.status(),204,"the viewer handed control back to MCP");
   };
   const activate=async state=>{
    const accounts=byDp(state.label);
    const index=accounts.findIndex(user=>user.account===state.account);
    const screen=state.console.locator("#screen");
    await waitForSettledPicture(state.console);
    const box=await screen.boundingBox();
    const inputStarted=performance.now();
    await screen.click({position:{x:Math.floor(box.width/2),y:Math.floor(box.height*(index+0.5)/accounts.length)}});
    if(saturate){
     await state.console.waitForFunction(()=>{
      const image=document.getElementById("screen");
      if(!image?.naturalWidth)return false;
      const canvas=new OffscreenCanvas(1,1),context=canvas.getContext("2d");
      context.drawImage(image,image.naturalWidth-2,image.naturalHeight-2,1,1,0,0,1,1);
      const [red,green,blue]=context.getImageData(0,0,1,1).data;
      return red>45&&red<85&&green>75&&green<115&&blue>140&&blue<180;
     },null,{timeout:30000});
     state.inputToChangeMs=performance.now()-inputStarted;
    }else await state.console.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0);
    for(let attempt=0;attempt<100&&!loggedIn.has(state.account);attempt++)await pause(50);
    assert.ok(loggedIn.has(state.account),"the fixture DP received the viewer click");
    if(reviewed){
     await state.console.getByRole("button",{name:"Return control"}).click();
     await connectMcp(state);
    }else await returnViewer(state);
   };
   const viewerAtCapture=a.console.url();
   const assertReplacement=async()=>{
    const firstViewer=new URL(viewerAtCapture).pathname;
    const firstProfiles=await owned(pid);
    assert.equal(firstProfiles.length,1);
    const originalOrigin=genericTarget?genericApp.origin:dpOrigin(a);
    const revoked=await a.context.request.post(origin+"/revoke",{ignoreHTTPSErrors:true,headers:{Origin:origin},
     form:{client_id:clientId,token:a.refreshToken}});
    assert.equal(revoked.status(),200);
    // Retire the site that was just used and reconnect to the original registration.
    const manager=await a.context.newPage();
    await manager.goto(origin+"/native-login/member/");
    const registrations=manager.locator('form[action="/native-login/member/sites"]');
    assert.equal(await registrations.count(),2);
    await registrations.filter({has:manager.locator('input[name="origin"][value="'+targetOrigin(a)+'"]')})
     .getByRole("button",{name:"Delete",exact:true}).click();
    assert.equal(await registrations.count(),1);
    await manager.close();
    a.console=a.listing;
    await approve(a);
    await connectWithoutViewer([a]);
    assert.deepEqual(await owned(pid),[],"revocation disposed the previous browser before the next navigation");
    const before={...hits},genericStarts=genericApp.state.signedOutStarts??0;
    await openViewer(a,originalOrigin,await requestViewer(a,originalOrigin));
    assert.notEqual(new URL(a.console.url()).pathname,firstViewer);
    assert.doesNotMatch(out,/"event":"native_approval","reason":"native_adopted"/u);
    if(genericTarget){
     assert.ok(genericApp.state.signedOutStarts>genericStarts,"the original app received the new viewer's request");
     assert.deepEqual(hits,before);
    }else{
     assert.ok(hits.A>before.A,"the original DP received the new viewer's request");
     assert.equal(genericApp.state.signedOutStarts??0,genericStarts);
    }
    const replacement=await owned(pid);
    assert.equal(replacement.length,1);
    assert.ok(!replacement.includes(firstProfiles[0]),"first browser profile disposed");
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.deepEqual(await owned(pid),[]);
   };
   if(profileChange&&genericTarget){await activate(a);await assertReplacement();return;}
   if(genericTarget||profileChange){
    const parse=result=>JSON.parse(result.content[0].text);
    const waitForFrame=async (color,state=a)=>{
     await state.console.waitForFunction(expected=>{
      const screen=document.getElementById("screen");
      if(!screen?.naturalWidth)return false;
      const canvas=new OffscreenCanvas(1,1),ctx=canvas.getContext("2d");
      ctx.drawImage(screen,screen.naturalWidth-4,screen.naturalHeight-4,1,1,0,0,1,1);
      return expected.every((value,i)=>Math.abs(value-ctx.getImageData(0,0,1,1).data[i])<12);
     },color,{timeout:15000});
    };
    const submit=async (value,state=a)=>{
     const screen=state.console.locator("#screen");
     await waitForSettledPicture(state.console);
     const {width,height,pageWidth,pageHeight}=await screen.evaluate(img=>({width:img.clientWidth,height:img.clientHeight,pageWidth:img.naturalWidth,pageHeight:img.naturalHeight}));
     // The picture is the page at the size the viewer asked for, so aim by page position: the fixture input centre is at (106,90).
     await screen.click({position:{x:106*width/pageWidth,y:90*height/pageHeight}});
     await state.console.keyboard.insertText(value);
     await state.console.keyboard.press("Enter");
    };
    if(wedgedRenderer){
     const observe=state=>call(state,"browser_observe",{view:"compact"}).then(parse);
     for(const state of [a,b]){
      await waitForFrame([64,96,128],state);
      await submit("fixture-password",state);
      await waitForFrame([128,64,96],state);
      await submit("314159",state);
      await waitForFrame([255,255,255],state);
      await returnViewer(state);
      assert.equal((await observe(state)).status,"OK");
     }
     const matchesProfile=async()=>{
      const pids=await readdir("/proc");
      return (await Promise.all(pids.filter(value=>/^\d+$/u.test(value)).map(async value=>{
       const cmdline=await readFile("/proc/"+value+"/cmdline","utf8").catch(()=>"");
       return cmdline.split("\0").includes("--user-data-dir=/dev/shm/"+wedgedProfile)?value:null;
      }))).filter(Boolean);
     };
     const roots=await matchesProfile();
     assert.ok(roots.length>0,"the wedged user's Chromium exists before timeout");
     const descendants=new Set(roots.map(Number));
     const rows=execFileSync("ps",["-eo","pid=,ppid="],{encoding:"utf8"})
      .trim().split("\n").map(row=>row.trim().split(/\s+/u).map(Number));
     let previous;
     do{
      previous=descendants.size;
      for(const [id,parent] of rows)if(descendants.has(parent))descendants.add(id);
     }while(descendants.size!==previous);
     const processIdentity=async id=>{
      const stat=await readFile("/proc/"+id+"/stat","utf8").catch(()=>"");
      if(!stat)return null;
      const fields=stat.slice(stat.lastIndexOf(")")+2).split(" ");
      return fields[0]==="Z"?null:fields[19];
     };
     const processes=await Promise.all([...descendants].map(async id=>[id,await processIdentity(id)]));
     assert.equal(targets.length,2);
     await targets[0].evaluate(()=>{setTimeout(()=>{for(;;){}},0);});
     const {site_id,page_ids:[page_id]}=parse(await call(a,"auth_status",{}));
     assert.ok(site_id&&page_id);
     const started=performance.now();
     let settled=false;
     const timedOut=call(a,"browser_observe",{view:"compact"}).finally(()=>{settled=true;});
     await Promise.all([
      (async()=>{
       await pause(100);
       assert.equal((await observe(b)).status,"OK");
       assert.equal(settled,false,"the healthy user completed while the wedged user's operation was pending");
      })(),
      (async()=>{
       const result=await timedOut;
       assert.equal(result.isError,true);
       assert.deepEqual(parse(result),{status:"OPERATION_TIMEOUT",site_id,page_id});
       const elapsed=performance.now()-started;
       assert.ok(elapsed>=browserOperationTimeoutMs-100&&elapsed<browserOperationTimeoutMs+2500,
        "configured browser operation deadline, observed "+Math.round(elapsed)+" ms");
      })()
     ]);
     // A wedged renderer ends only that site; the grant stays so the member can re-authenticate it.
     const closedStatus=parse(await call(a,"auth_status",{}));
     assert.equal(closedStatus.state,"none");
     assert.equal(closedStatus.active,false);
     assert.equal(closedStatus.authenticated,false);
     assert.deepEqual(closedStatus.page_ids,[]);
     assert.equal(parse(await call(a,"artifact_list",{})).status,"ROUTE_UNAVAILABLE");
     const until=performance.now()+15000;
     while((await owned(pid)).includes(wedgedProfile)&&performance.now()<until)await pause(50);
     const remaining=await owned(pid);
     assert.equal(remaining.length,1,"only the healthy user's binding remains");
     assert.ok(!remaining.includes(wedgedProfile));
     assert.deepEqual(await matchesProfile(),[],"no Chromium process with the wedged profile remains");
     const surviving=await Promise.all(processes.map(async([id,identity])=>
      identity!==null&&identity===await processIdentity(id)?id:null));
     assert.deepEqual(surviving.filter(id=>id!==null),[],"no live Chromium descendant remains");
     assert.equal((await observe(b)).status,"OK");
     await requestViewer(a,genericApp.origin);
     assert.deepEqual(await owned(pid),remaining,"reauthentication waits for the member to open the viewer");
     return;
    }
    stage="generic password and MFA";
    await waitForFrame([64,96,128]);
    assert.equal(genericApp.state.signedOutStarts,1);
    await submit("fixture-password");
    await waitForFrame([128,64,96]);
    if(queuedReturn){
     const held=Promise.withResolvers(),release=Promise.withResolvers();
     let returns=0;
     await a.console.route("**/native-login/*/return",route=>{
      returns++;
      return route.continue();
     });
     await a.console.route("**/native-login/*/input",async route=>{
      const {kind,text,key}=route.request().postDataJSON();
      if(kind==="text"&&text==="314159"){
       held.resolve();
       await release.promise;
      }
      if(kind==="key"&&key==="Escape"){
       return route.continue({postData:JSON.stringify({kind,key:"UnrecognizedFixtureKey"})});
      }
      return route.continue();
     });
     const returnButton=a.console.getByRole("button",{name:"Return control",exact:true});
     const mfaPost=a.console.waitForRequest(request=>request.url().endsWith("/input")&&
      request.postDataJSON()?.text==="314159",{timeout:10000});
     const refused=a.console.waitForResponse(response=>response.url().endsWith("/input")&&response.status()===422,
      {timeout:15000});
     try{
      await submit("314159");
      await mfaPost;
      await held.promise;
      await a.console.keyboard.press("Escape");
      await returnButton.click();
      assert.equal(await returnButton.isDisabled(),true);
      assert.equal(returns,0);
      assert.equal(genericApp.state.completedSignIns??0,0);
     }finally{release.resolve();}
     await refused;
     const confirm=a.console.getByRole("button",{name:"Return control without that input",exact:true});
     await confirm.waitFor({timeout:10000});
     await waitForFrame([255,255,255]);
     assert.equal(genericApp.state.completedSignIns,1,"queued verification code and Enter arrived before hand-back");
     assert.equal(returns,0,"refused input requires an explicit decision");
     const pending=parse(await call(a,"auth_status",{}));
     assert.equal(pending.state,"login_required");
     assert.equal(pending.authenticated,false);
     assert.deepEqual(pending.page_ids,[],"no page is available to MCP before confirmation");
     await returnViewer(a,confirm);
     assert.equal(returns,1);
     assert.equal(parse(await call(a,"browser_observe",{view:"compact"})).status,"OK");
     return;
    }
    await submit("314159");
    await waitForFrame([255,255,255]);
    assert.equal(genericApp.state.completedSignIns,1);
    assert.equal(genericApp.state.signedInLoads,1);
    const viewerUrl=a.console.url();
    await returnViewer(a);
    if(profileChange){await assertReplacement();return;}
    for(const name of ["authenticate","auth_status"])
     assert.equal(parse(await call(a,name,{})).state,"ready");
    const snapshot=parse(await call(a,"browser_snapshot",{}));
    assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
    assert.ok(snapshot.data.items.some(item=>item.name==="Inventory"),JSON.stringify(snapshot));

    const profiles=await owned(pid);
    assert.equal(profiles.length,1);
    const priorGrant={...a};
    await approve(a);
    await connectWithoutViewer([a]);
    assert.equal((await rpc(priorGrant,"tools/list",{})).status(),401);
    assert.match(out,/"event":"native_approval","reason":"native_adopted"/u);
    assert.deepEqual(await owned(pid),profiles);
    assert.equal(genericApp.state.completedSignIns,1);

    const target={surface:"page",path:"/preferences"};
    assert.equal(parse(await call(a,"browser_navigate",target)).status,"OK");
    const observation=parse(await call(a,"browser_observe",{view:"interactive"}));
    assert.equal(observation.status,"OK",JSON.stringify(observation));
    const button=observation.data.items.find(item=>item.name==="Save preferences");
    assert.ok(button,JSON.stringify(observation));
    const action=parse(await call(a,"browser_act_ref",{kind:"click",revision:observation.data.revision,ref:button.ref}));
    assert.equal(action.status,"OK",JSON.stringify(action));
    assert.equal(action.data.outcome,"DISPATCHED");
    assert.equal(genericApp.state.preferencePosts,1);
    assert.ok(action.data.request_failures.some(item=>item.source==="upstream"&&item.status===403),JSON.stringify(action));
    const denied=parse(await call(a,"browser_snapshot",{}));
    assert.equal(denied.status,"OK",JSON.stringify(denied));
    assert.ok(denied.data.items.some(item=>item.name==="Only owners can save preferences"),JSON.stringify(denied));

    {
     // UB05: an original far above the chunk size is delivered through the default service in ordered, verified chunks.
     assert.equal(parse(await call(a,"browser_navigate",{surface:"page",path:"/noise"})).status,"OK");
     assert.equal(targets.length,1);
     const [targetPage]=targets,screenshot=targetPage.screenshot;
     const context=targetPage.context(),newSession=context.newCDPSession;
     let original,big;
     targetPage.screenshot=async function(options){
      const bytes=await screenshot.call(this,options);
      original=Buffer.from(bytes);
      return bytes;
     };
     // A resolution preset captures through CDP without resizing the page, so record that path as well.
     context.newCDPSession=async function(...args){
      const session=await newSession.apply(this,args),send=session.send;
      session.send=async function(method,params){
       const result=await send.call(this,method,params);
       if(method==="Page.captureScreenshot")original=Buffer.from(result.data,"base64");
       return result;
      };
      return session;
     };
     try{big=parse(await call(a,"browser_capture",{kind:"viewport",resolution:"fhd"}));}
     finally{targetPage.screenshot=screenshot;context.newCDPSession=newSession;}
     assert.equal(big.status,"OK",JSON.stringify(big));
     assert.ok(big.data.bytes>2*512*1024,"the capture is large enough to need chunks: "+big.data.bytes);
     const chunkSize=512*1024,parts=[];
     for(const offset of [big.data.bytes,big.data.bytes+1]){
      const denied=await call(a,"artifact_fetch",{id:big.data.id,offset});
      assert.equal(denied.isError,true);
      assert.deepEqual(denied.content.map(item=>item.type),["text"]);
      assert.deepEqual(parse(denied),{status:"INVALID_OFFSET",site_id:big.site_id});
     }
     const captureSmall=()=>call(a,"browser_capture",{kind:"region",rect:{x:10,y:10,width:20,height:20}});
     for(let offset=0;offset<big.data.bytes;offset+=chunkSize){
      const result=await call(a,"artifact_fetch",offset===0?{id:big.data.id}:{id:big.data.id,offset});
      assert.equal(result.isError,false,JSON.stringify(result.content[1]??result.content[0]).slice(0,200));
      const bytes=Buffer.from(result.content[0].resource.blob,"base64"),info=JSON.parse(result.content[1].text);
      const length=Math.min(chunkSize,big.data.bytes-offset),complete=offset+length===big.data.bytes;
      assert.equal(bytes.length,length);
      assert.deepEqual([info.status,info.bytes,info.sha256,info.offset,info.length,info.next_offset,info.complete],
       ["OK",big.data.bytes,big.data.sha256,offset,length,complete?null:offset+length,complete]);
      assert.equal(info.chunk_sha256,createHash("sha256").update(bytes).digest("hex"));
      parts.push(bytes);
      if(offset===0){
       for(let index=0;index<7;index++)assert.equal(parse(await captureSmall()).status,"OK");
      }
      if(!complete)assert.equal(parse(await captureSmall()).status,"ARTIFACT_LIMIT","partial delivery must not free capacity");
     }
     const whole=Buffer.concat(parts);
     assert.ok(Buffer.isBuffer(original),"recorded the actual Chromium capture");
     assert.equal(whole.length,big.data.bytes);
     assert.ok(whole.equals(original),"reassembled bytes equal the original Chromium PNG");
     assert.equal(createHash("sha256").update(original).digest("hex"),big.data.sha256);
     assert.equal(parse(await captureSmall()).status,"OK","complete delivery makes room for a new capture");
     const evicted=await call(a,"artifact_fetch",{id:big.data.id});
     assert.equal(evicted.isError,true);
     const {expired_at,...expiry}=parse(evicted);
     assert.ok(Number.isFinite(Date.parse(expired_at)));
     assert.deepEqual(expiry,{status:"ARTIFACT_EXPIRED",message:"Capture it again.",site_id:big.site_id});
    }
    const spoolDirs=()=>owned(pid,{root:process.env.ISOC_FILE_SPOOL_ROOT??"/dev/shm",prefix:"isoc-files-"});
    if(transferRoundTrip){
     assert.equal((await spoolDirs()).length,1);
     const bytes=Buffer.alloc(512*1024+17,0xa5);
     const sha256=createHash("sha256").update(bytes).digest("hex");
     const staging={upload_id:randomUUID(),name:"résumé packet.pcap",mime_type:"application/x-fixture-packet",
       total_bytes:bytes.length,sha256};
     const put=async(offset,chunk)=>parse(await call(a,"file_put",{...staging,offset,data_base64:chunk.toString("base64")}));
     const size=512*1024;
     assert.equal((await put(0,bytes.subarray(0,size))).data.next_offset,size);
     const staged=(await put(size,bytes.subarray(size))).data;
     assert.equal(staged.kind,"upload");
     assert.equal((await call(a,"artifact_list",{})).isError,false);
     const target={surface:"page",path:genericApp.cfg.base+"/transfer"};
     assert.equal(parse(await call(a,"browser_navigate",target)).status,"OK");
     const seen=parse(await call(a,"browser_observe",{view:"interactive"})).data;
     const file=seen.items.find(item=>item.role==="file"&&item.name==="Hidden file");
     const upload=parse(await call(a,"browser_act_ref",{revision:seen.revision,ref:file.ref,kind:"upload",file_ids:[staged.id]}));
     assert.equal(upload.status,"OK",JSON.stringify(upload));
     assert.deepEqual(genericApp.state.received,[{name:staging.name,mime_type:staging.mime_type,bytes:bytes.length,sha256}]);
     const received=[];
     for(const offset of [0,size]){
       const reply=await call(a,"artifact_fetch",{id:staged.id,offset});
       assert.equal(reply.isError,false);
       const chunk=Buffer.from(reply.content[0].resource.blob,"base64");
       const info=JSON.parse(reply.content[1].text);
       assert.equal(info.chunk_sha256,createHash("sha256").update(chunk).digest("hex"));
       assert.equal(info.sha256,sha256);
       assert.equal(info.complete,offset===size);
       received.push(chunk);
     }
     assert.deepEqual(Buffer.concat(received),bytes);
     assert.equal((await call(a,"artifact_fetch",{id:staged.id})).isError,true);
     // Leave one partial transaction for logout to clean up.
     assert.equal((await put(0,bytes.subarray(0,size))).status,"OK");
    }
    if(publicRoute){
     // PC2: the flow of a real ChatGPT client. The public context is returned by Navigate and must stay usable by the
     // next call, even when the client refreshes its token, opens a new MCP session or ends the old one.
     const publicApp=http.createServer((request,response)=>{
      response.writeHead(200,{"Content-Type":"text/html; charset=utf-8"});
      response.end(request.url==="/next"?"<!doctype html><title>Public next</title><h1>Next page</h1><a href=\"/\">Back</a>":
       "<!doctype html><title>Public fixture</title><h1>Public page</h1><a href=\"/next\">Open next</a><button>Public action</button>");
     });
     servers.push(publicApp);
     const publicPort=await freePort();
     await listen(publicApp,publicPort);
     const publicUrl="http://127.0.0.1:"+publicPort+"/";
     const outcome=[];
     const step=async(label,run)=>{try{const value=await run();outcome.push([label,value]);return value;}catch(error){outcome.push([label,"THROWN "+String(error.message).slice(0,120)]);return null;}};
     const names=data=>data?.items?.map(item=>item.name)??[];
     const opened=parse(await call(a,"browser_navigate",{surface:"page",url:publicUrl}));
     assert.equal(opened.status,"OK",JSON.stringify(opened));
     assert.equal(opened.site_id,opened.context_id);
     const ids={site_id:opened.site_id,page_id:opened.page_id};
     const observeWith=async(argument=ids)=>{const result=parse(await call(a,"browser_observe",{view:"interactive",...argument}));return [result.status,names(result.data).includes("Public action")];};
     await step("observe in the same session",()=>observeWith());
     const refreshed=await a.context.request.post(origin+"/token",{ignoreHTTPSErrors:true,form:{
      grant_type:"refresh_token",client_id:clientId,refresh_token:a.refreshToken,resource:config.resource}});
     assert.equal(refreshed.status(),200);
     const rotated=await refreshed.json();
     a.token=rotated.access_token;a.refreshToken=rotated.refresh_token;
     await step("observe after a token refresh",()=>observeWith());
     const reconnect=async()=>{
      const init=await rpc(a,"initialize",{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"pc2-fixture",version:"1"}},{sessionId:null});
      if(init.status()!==200)throw Error("initialize "+init.status());
      a.sessionId=init.headers()["mcp-session-id"];
      assert.equal((await rpc(a,"notifications/initialized",undefined,{notification:true})).status(),202);
     };
     await step("new MCP session replaces the old one",reconnect);
     await step("observe in the replacement session",()=>observeWith());
     const ended=await a.context.request.delete(origin+"/mcp",{ignoreHTTPSErrors:true,headers:{
      Authorization:"Bearer "+a.token,"Mcp-Session-Id":a.sessionId,"MCP-Protocol-Version":"2025-06-18"}});
     outcome.push(["client ends its session",ended.status()]);
     await step("new MCP session after the old one ended",reconnect);
     await step("observe after an ended session",()=>observeWith());
     let captured;
     await step("capture by returned ids",async()=>{captured=parse(await call(a,"browser_capture",{kind:"viewport",resolution:"fhd",...ids}));return captured.status;});
     // The registered site is active here, as it is for a real client that also has a DP registered.
     await step("fetch the capture original",async()=>{
      const reply=await call(a,"artifact_fetch",{id:captured.data.id});
      return [reply.isError===true?"ERROR":"OK",reply.isError!==true&&Buffer.from(reply.content[0].resource.blob,"base64").subarray(1,4).toString()==="PNG"];
     });
     const link=parse(await call(a,"browser_observe",{view:"interactive",...ids})).data?.items?.find(item=>item.name==="Open next");
     await step("click a link by returned ids",async()=>{
      const current=parse(await call(a,"browser_observe",{view:"interactive",...ids}));
      const target=current.data?.items?.find(item=>item.name==="Open next");
      const result=parse(await call(a,"browser_act_ref",{kind:"click",revision:current.data.revision,ref:target.ref,...ids}));
      return result.status;
     });
     await step("batch navigates and observes the public page",async()=>{
      const result=parse(await call(a,"browser_batch",{steps:[{op:"navigate",args:{surface:"page",url:publicUrl}},{op:"observe",args:{view:"interactive"}}]}));
      return [result.status,result.site_id===ids.site_id,JSON.stringify(result).includes("Public action")];
     });
     assert.deepEqual(outcome,[
      ["observe in the same session",["OK",true]],
      ["observe after a token refresh",["OK",true]],
      ["new MCP session replaces the old one",undefined],
      ["observe in the replacement session",["OK",true]],
      ["client ends its session",200],
      ["new MCP session after the old one ended",undefined],
      ["observe after an ended session",["OK",true]],
      ["capture by returned ids","OK"],
      ["fetch the capture original",["OK",true]],
      ["click a link by returned ids","OK"],
      ["batch navigates and observes the public page",["OK",true,true]]
     ],JSON.stringify(outcome));
     assert.ok(link);
    }
    if(publicSites){
     // E2E-PUBLIC: the real service stack (launcher, OAuth, HTTP MCP, Chromium) against real public websites with the
     // same call chain a real client uses: Navigate -> Observe -> Act -> Observe -> Capture -> Artifact Fetch.
     const log=(...parts)=>console.error("E2EPUB",...parts.map(part=>typeof part==="string"?part:JSON.stringify(part)));
     const clip=(value,size=300)=>JSON.stringify(value)?.slice(0,size);
     const results=[];
     const observe=async(ids,view="interactive",extra={})=>parse(await call(a,"browser_observe",{view,...ids,...extra}));
     const act=async(ids,seen,item,kind,extra={})=>parse(await call(a,"browser_act_ref",{kind,revision:seen.data.revision,ref:item.ref,...ids,...extra}));
     const fetchOriginal=async id=>{
      const chunks=[];let info;
      for(let offset=0;;){
       const reply=await call(a,"artifact_fetch",{id,offset});
       if(reply.isError)return {error:clip(reply,200)};
       const chunk=Buffer.from(reply.content[0].resource.blob,"base64");
       info=JSON.parse(reply.content[1].text);chunks.push(chunk);offset+=chunk.length;
       if(info.complete)break;
      }
      return {bytes:Buffer.concat(chunks),info};
     };
     const captureAndFetch=async ids=>{
      const capture=parse(await call(a,"browser_capture",{kind:"viewport",resolution:"fhd",...ids}));
      const id=capture.data?.id??capture.data?.artifact_id;
      log("capture",clip(capture,500));
      if(capture.status!=="OK"||!id)return {capture:capture.status,fetched:false};
      const original=await fetchOriginal(id);
      if(original.error)return {capture:"OK",fetched:original.error};
      const png=original.bytes.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
      return {capture:"OK",fetched:true,png,bytes:original.bytes.length,
       sha256_matches:createHash("sha256").update(original.bytes).digest("hex")===original.info.sha256};
     };
     const textOf=value=>JSON.stringify(value??"").toLowerCase();
     const scenario=async(name,run)=>{
      const started=Date.now();
      try{const outcome=await run();results.push({name,ms:Date.now()-started,...outcome});}
      catch(error){results.push({name,ms:Date.now()-started,thrown:String(error.stack??error.message).slice(0,400)});}
      log("scenario",results.at(-1));
     };
     const open=async url=>{
      const nav=parse(await call(a,"browser_navigate",{surface:"page",url}));
      log("navigate",url,clip(nav,400));
      return {nav,ids:{site_id:nav.site_id,page_id:nav.page_id}};
     };

     await scenario("E2E-PUBLIC-01 example.com",async()=>{
      const {nav,ids}=await open("https://example.com/");
      const first=await observe(ids);log("observe",clip(first,700));
      const link=first.data?.items?.find(item=>/more information|learn more/i.test(item.name??""));
      const clicked=link?await act(ids,first,link,"click"):{status:"NO_LINK"};log("click",clip(clicked,300));
      const second=await observe(ids,"overview");log("overview",clip(second,500));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,clicked:clicked.status,after:second.status,...shot};
     });

     await scenario("E2E-PUBLIC-02 naver search",async()=>{
      const {nav,ids}=await open("https://www.naver.com/");
      const first=await observe(ids);log("observe",clip(first,900));
      const box=first.data?.items?.find(item=>["textbox","searchbox","combobox"].includes(item.role)&&/검색|search/i.test(item.name??"")) ??
       first.data?.items?.find(item=>["textbox","searchbox","combobox"].includes(item.role));
      const filled=box?await act(ids,first,box,"fill",{text:"Stellar Cyber"}):{status:"NO_SEARCH_BOX"};log("fill",clip(filled,300));
      // The fill changes the page, so press on a fresh observation of the same field.
      const again=await observe(ids);
      const same=again.data?.items?.find(item=>item.role===box?.role&&item.name===box?.name);
      const pressed=same?await act(ids,again,same,"press",{key:"Enter"}):{status:"NO_SEARCH_BOX"};log("press",clip(pressed,300));
      const second=await observe(ids,"overview");log("overview",clip(second,600));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,filled:filled.status,pressed:pressed.status,after:second.status,
       showsQuery:textOf(second).includes("stellar cyber"),...shot};
     });

     await scenario("E2E-PUBLIC-03 wikipedia network security",async()=>{
      const {nav,ids}=await open("https://en.wikipedia.org/wiki/Network_security");
      const content=await observe(ids,"content",{revision:undefined});log("content",clip(content,500));
      const first=await observe(ids);log("observe",clip(first,500));
      const link=first.data?.items?.find(item=>item.role==="link"&&/^(computer network|cryptography|firewall|authentication)/i.test(item.name??""));
      const clicked=link?await act(ids,first,link,"click"):{status:"NO_LINK"};log("click",clip(clicked,300));
      const second=await observe(ids,"overview");log("overview",clip(second,500));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,clicked:clicked.status,after:second.status,
       titled:textOf(content).includes("network security"),...shot};
     });

     await scenario("E2E-PUBLIC-04 github public repository",async()=>{
      const {nav,ids}=await open("https://github.com/octocat/Hello-World");
      const first=await observe(ids);log("observe",clip(first,900));
      const readme=first.data?.items?.find(item=>/^README/i.test(item.name??""));
      const clicked=readme?await act(ids,first,readme,"click"):{status:"NO_README"};log("click",clip(clicked,300));
      const second=await observe(ids);log("observe2",clip(second,900));
      const raw=second.data?.items?.find(item=>/download raw|^raw$/i.test(item.name??""));
      const downloaded=raw?await act(ids,second,raw,"download"):{status:"NO_RAW_LINK"};log("download",clip(downloaded,500));
      const shot=await captureAndFetch(ids);
      return {navigate:nav.status,observed:first.status,clicked:clicked.status,downloaded:downloaded.status,...shot};
     });

     console.error("E2EPUB-RESULT",JSON.stringify(results));
     // A step that did not succeed is a failed scenario. HTTP 200 from Navigate alone is not success.
     const expected={
      "E2E-PUBLIC-01 example.com":{clicked:"OK"},
      "E2E-PUBLIC-02 naver search":{filled:"OK",pressed:"OK",showsQuery:true},
      "E2E-PUBLIC-03 wikipedia network security":{clicked:"OK",titled:true},
      "E2E-PUBLIC-04 github public repository":{clicked:"OK"}
     };
     const failures=results.flatMap(result=>{
      const want={navigate:"OK",observed:"OK",after:undefined,capture:"OK",fetched:true,png:true,sha256_matches:true,...expected[result.name]};
      return Object.entries(want).filter(([key,value])=>value!==undefined&&result[key]!==value).map(([key,value])=>
       result.name+" "+key+": expected "+JSON.stringify(value)+", got "+JSON.stringify(result[key]));
     });
     assert.deepEqual(failures,[],JSON.stringify(results));
    }
    assert.equal(parse(await call(a,"logout",{})).status,"OK");
    const loggedOut=parse(await call(a,"auth_status",{}));
    assert.equal(loggedOut.state,"none");
    assert.equal(loggedOut.active,false);
    assert.equal(loggedOut.authenticated,false);
    assert.deepEqual(loggedOut.page_ids,[]);
    assert.equal(parse(await call(a,"artifact_list",{})).status,"ROUTE_UNAVAILABLE");
    if(transferRoundTrip)assert.deepEqual(await spoolDirs(),[]);
    assert.deepEqual(await owned(pid),[]);
    const revoked=await a.context.request.post(origin+"/revoke",{ignoreHTTPSErrors:true,headers:{Origin:origin},
     form:{client_id:clientId,token:a.refreshToken}});
    assert.equal(revoked.status(),200);
    if(transferRoundTrip)assert.deepEqual(await spoolDirs(),[]);
    assert.deepEqual(await owned(pid),[]);
    assert.equal((await rpc(a,"tools/list",{})).status(),401);
    const refresh=await a.context.request.post(origin+"/token",{ignoreHTTPSErrors:true,form:{
     grant_type:"refresh_token",client_id:clientId,refresh_token:a.refreshToken,resource:config.resource}});
    assert.equal(refresh.status(),400);
    assert.equal((await refresh.json()).error,"invalid_grant");
    const retired=await a.context.request.get(viewerUrl,{ignoreHTTPSErrors:true,maxRedirects:0});
    assert.ok(retired.status()>=400);
    const signedOutStarts=genericApp.state.signedOutStarts;
    a.console=a.listing;
    await approve(a);
    await connectWithoutViewer([a]);
    await openViewer(a,genericApp.origin,await requestViewer(a,genericApp.origin));
    await waitForFrame([64,96,128]);
    assert.ok(genericApp.state.signedOutStarts>signedOutStarts);
    assert.equal(genericApp.state.completedSignIns,1);
    assert.equal(service.runtime.stats().runtimeStarts,0);
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.deepEqual(await owned(pid),[]);
    return;
   }
   const measureAi=async(group,batched)=>{
    const target={surface:"dashboard"};
    const steps=[
     {op:"navigate",args:target},
     {op:"ready",args:{target,witnesses:[{role:"button",name:"Search"}],wait_ms:1500},expect:target},
     {op:"observe",args:{view:"compact"},expect:target},
     {op:"capture",args:{kind:"viewport",resolution:"fhd"},expect:target}
    ];
    const closeRequestsBefore=mcpTraffic.client_close_requested;
    const cpu=process.cpuUsage(),roundStarted=performance.now();
    const elapsed=[],sizes={png_bytes:0,observation_bytes:0};
    let calls=0;
    await Promise.all(group.map(async state=>{
     const started=performance.now();
     const invoke=async(name,args)=>{
      calls++;
      const result=await call(state,name,args);
      assert.equal(result.isError,false,result.content[0]?.text);
      return result;
     };
     const read=result=>JSON.parse(result.content[0].text);
     let results;
     if(batched){
      const batch=read(await invoke("browser_batch",{steps}));
      assert.equal(batch.data.complete,true,JSON.stringify(batch));
      results=batch.data.results;
     }else{
      results=[];
      for(const step of steps)results.push(read(await invoke("browser_"+step.op,step.args)));
     }
     assert.ok(results.every(step=>step.status==="OK"));
     assert.equal(results[1].data.state,"READY");
     assert.ok(results[2].data.items.some(item=>item.name==="Search"));
     const png=results[3].data;
     assert.deepEqual([png.width,png.height,png.mime_type],[1920,1080,"image/png"]);
     const fetched=await invoke("artifact_fetch",{id:png.id});
     const bytes=Buffer.from(fetched.content[0].resource.blob,"base64");
     assert.equal(createHash("sha256").update(bytes).digest("hex"),png.sha256);
     assert.equal(bytes.length,png.bytes);
     elapsed.push(performance.now()-started);
     sizes.png_bytes+=bytes.length;
     sizes.observation_bytes+=Buffer.byteLength(JSON.stringify(results[2].data));
    }));
    assert.equal(calls,group.length*(batched?2:5));
    if(saturate)assert.equal(mcpTraffic.client_close_requested-closeRequestsBefore,calls);
    const cpuDelta=process.cpuUsage(cpu);
    t.diagnostic(JSON.stringify({ai_active_clients:group.length,mode:batched?"batch":"separate",
      resident_bindings:10,workflow_ms:percentiles(elapsed),round_ms:Math.round(performance.now()-roundStarted),calls,...sizes,
      node_fixture_and_gateway_cpu_ms:Math.round((cpuDelta.user+cpuDelta.system)/1000),process_snapshot:memorySnapshot(pid)}));
   };
   if(!saturate)await Promise.all([activate(a),activate(b)]);
   if(useDefaultPolicy){
    const parse=result=>JSON.parse(result.content[0].text);
    const snapshot=parse(await call(a,"browser_snapshot",{}));
    assert.equal(snapshot.status,"OK",JSON.stringify(snapshot));
    const observation=parse(await call(a,"browser_observe",{view:"interactive"}));
    assert.equal(observation.status,"OK",JSON.stringify(observation));
    const button=observation.data.items.find(item=>item.name==="Refresh overview");
    assert.ok(button,"Refresh overview is visible after hand-back");
    assert.equal(unreviewedEffectHits,0);
    const action=parse(await call(a,"browser_act_ref",{kind:"click",revision:observation.data.revision,ref:button.ref}));
    assert.equal(action.status,"OK",JSON.stringify(action));
    assert.equal(action.data.outcome,"DISPATCHED");
    assert.equal(unreviewedEffectHits,1);
    assert.ok(action.data.request_failures.some(item=>item.source==="upstream"&&item.status===403),JSON.stringify(action));
    const denied=parse(await call(a,"browser_snapshot",{}));
    assert.equal(denied.status,"OK",JSON.stringify(denied));
    assert.ok(denied.data.items.some(item=>item.name==="Only owners can refresh the overview"),JSON.stringify(denied));
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.deepEqual(logouts.sort(),[a.account,b.account].sort());
    assert.deepEqual(await owned(pid),[]);
    return;
   }
   if(readBundle){
    const parse=result=>JSON.parse(result.content[0].text);
    const page={surface:"page",path:"/fixture-inventory"};
    assert.equal(parse(await call(a,"browser_navigate",page)).status,"INVALID_INPUT");
    const ordinary={surface:"page",path:"/fixture-equipment/"+equipmentIds[0]+"/overview"};
    assert.equal(parse(await call(b,"browser_navigate",ordinary)).status,"INVALID_INPUT");
    for(const path of ["/fixture-equipment/show/overview","/fixture-unlisted","/login","/api/users",
      ordinary.path+"?mode=change",ordinary.path.replace(equipmentIds[0],"{uuid}")]){
     assert.equal(parse(await call(a,"browser_navigate",{surface:"page",path})).status,"INVALID_INPUT",path);
    }
    assert.equal(parse(await call(a,"browser_navigate",ordinary)).status,"OK");
    const observeEquipment=async(name)=>{
     const ready={target:{surface:"page"},wait_ms:2000,witnesses:[{role:"heading",name}]};
     assert.equal(parse(await call(a,"browser_ready",ready)).data.state,"READY");
     const observed=parse(await call(a,"browser_observe",{view:"compact"})).data;
     assert.ok(observed.items.some(item=>item.role==="heading"&&item.name===name),name);
     return observed;
    };
    const initial=await observeEquipment("Equipment detail 1");
    const equipmentAction=(kind,name)=>call(a,"browser_act_ref",{kind,revision:initial.revision,
     ref:initial.items.find(item=>item.name===name).ref}).then(parse);
    assert.equal((await equipmentAction("click","Show preferences")).status,"EFFECT_BLOCKED");
    const otherTenant=await equipmentAction("click","Show another tenant");
    assert.equal(otherTenant.status,"EFFECT_BLOCKED");
    assert.deepEqual(otherTenant.data.blocked.map(({method,class:kind,destination})=>[method,kind,destination]),
     [["GET","read","empty"]]);
    assert.match(otherTenant.data.blocked[0].path,/^route:[a-f0-9]{24}$/u);
    assert.equal((await equipmentAction("click","Show mixed tenants")).status,"EFFECT_BLOCKED");
    assert.equal((await equipmentAction("click","Save equipment")).status,"EFFECT_BLOCKED");
    assert.deepEqual([unverifiedGets,foreignOrdinaryQueries,unreviewedEffectHits],[0,0,0]);
    assert.equal((await equipmentAction("open","Next equipment")).status,"OK");
    await observeEquipment("Equipment detail 2");
    assert.deepEqual([ordinaryDocs,ordinaryAssets,ordinaryData],[2,2,2]);
    const foreignObject={...ordinary,path:ordinary.path.replace(equipmentIds[0],foreignEquipment)};
    assert.equal(parse(await call(a,"browser_navigate",foreignObject)).status,"FORBIDDEN");
    await observeEquipment("Equipment detail 2");
    const reviewUrl=origin+"/native-login/browser-review/";
    const review=await a.context.newPage(),foreign=await b.context.newPage();
    await review.goto(reviewUrl);
    await foreign.goto(reviewUrl);
    const label="Approve all listed reads";
    assert.equal(await foreign.getByRole("button",{name:label}).count(),0);
    assert.equal(await review.getByRole("button",{name:"Approve wrong-build"}).count(),0);
    assert.equal(await review.getByRole("button",{name:"Approve ordinary-equipment"}).count(),0);
    const form=review.getByRole("button",{name:label});
    const saved=await form.evaluate(button=>Object.fromEntries(new FormData(button.form,button)));
    const rejected=await b.context.request.post(reviewUrl,{ignoreHTTPSErrors:true,headers:{Origin:origin},form:saved});
    assert.equal(rejected.status(),404);
    await form.click();
    await review.getByRole("heading",{name:"Read contract approved"}).waitFor();
    assert.equal(parse(await call(a,"browser_navigate",page)).status,"OK");
    const view=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    const act=(kind,snapshot,name)=>call(a,"browser_act_ref",{kind,revision:snapshot.revision,
     ref:snapshot.items.find(item=>item.name===name).ref}).then(parse);
    assert.equal((await act("select",view,"Display density")).data.outcome,"DISPATCHED");
    const density=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    assert.equal((await act("select",density,"Compact rows")).data.outcome,"SELECTED");
    const updated=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    assert.equal(updated.items.find(item=>item.name==="Compact rows").checked,true);
    assert.equal((await act("click",updated,"Refresh inventory")).status,"EFFECT_BLOCKED");
    assert.equal(unreviewedEffectHits,0);
    assert.equal((await act("open",updated,"Open reset help")).status,"EFFECT_BLOCKED");
    assert.equal(unreviewedEffectHits,0);
    const afterReset=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    assert.equal((await act("open",afterReset,"Open legend")).data.outcome,"OPENED");
    assert.equal(unreviewedEffectHits,0);
    assert.equal((await act("open",afterReset,"Open inventory history")).status,"STALE_REFERENCE");
    const afterLegend=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    const open=name=>act("open",afterLegend,name);
    assert.equal((await open("Open unlisted page")).status,"EFFECT_NOT_REVIEWED");
    assert.equal(unlistedHits,0);
    assert.equal((await open("Open inventory history")).status,"OK");
    const observed=parse(await call(a,"browser_observe",{view:"compact"}));
    assert.ok(observed.data.items.some(item=>item.role==="heading"&&item.name==="Inventory history"));
    assert.equal(historyHits,1);
    assert.equal(embeddedHits,1);
    assert.ok(observed.data.items.some(item=>item.name==="Embedded inventory"));
    const frameWitness={target:{surface:"page"},wait_ms:0,witnesses:[{role:"heading",name:"Embedded inventory"}]};
    assert.equal(parse(await call(a,"browser_ready",frameWitness)).data.state,"READY");
    const chart=observed.data.items.find(item=>item.name==="Pane chart");
    assert.ok(chart?.ref&&chart.capture_only);
    const captureFrame={kind:"element",revision:observed.data.revision,ref:chart.ref};
    const frameCapture=parse(await call(a,"browser_capture",captureFrame));
    assert.equal(frameCapture.status,"OK",JSON.stringify(frameCapture));
    assert.deepEqual([frameCapture.data.width,frameCapture.data.height],[60,12]);
    const frameFile=await call(a,"artifact_fetch",{id:frameCapture.data.id});
    assert.equal(createHash("sha256").update(Buffer.from(frameFile.content[0].resource.blob,"base64")).digest("hex"),
      frameCapture.data.sha256);
    const field=observed.data.items.find(item=>item.name==="Pane filter");
    const fill={kind:"fill",revision:observed.data.revision,ref:field.ref,text:"Recent inventory"};
    assert.equal(parse(await call(a,"browser_act_ref",fill)).data.outcome,"VALUE_CONFIRMED");
    assert.equal((await act("click",observed.data,"Refresh pane")).status,"OK");
    assert.equal((await act("click",observed.data,"Save pane")).status,"EFFECT_BLOCKED");
    assert.equal(unreviewedEffectHits,0);
    assert.equal((await act("click",observed.data,"Download pane file")).status,"FILE_TRANSFER_UNAVAILABLE");
    assert.equal((await act("download",observed.data,"Download pane file")).status,"FILE_TRANSFER_UNAVAILABLE");
    const reportLink=observed.data.items.find(item=>item.name==="Download reviewed report");
    const reportTool=await call(a,"browser_act_ref",{kind:"download",revision:observed.data.revision,ref:reportLink.ref});
    const report=parse(reportTool);
    assert.equal(report.status,"OK",JSON.stringify(report));
    assert.equal(report.data.name,"report.csv");
    const reportBytes=Buffer.from("severity,count\nHigh,2\n");
    assert.equal(report.data.sha256,createHash("sha256").update(reportBytes).digest("hex"));
    assert.equal(reportTool.content[1].mimeType,"text/csv");
    const reportResource=await rpc(a,"resources/read",{uri:report.data.uri});
    assert.equal((await reportResource.json()).result.contents[0].blob,reportBytes.toString("base64"));
    const otherReport=await rpc(b,"resources/read",{uri:report.data.uri});
    assert.equal((await otherReport.json()).error.code,-32602);

    assert.equal((await act("click",observed.data,"Send file")).status,"EFFECT_BLOCKED");
    assert.equal(unreviewedEffectHits,0);
    const currentPane=parse(await call(a,"browser_observe",{view:"compact"}));
    assert.ok(currentPane.data.items.some(item=>item.name==="Pane refreshed"));
    assert.equal(currentPane.data.items.find(item=>item.name==="Pane filter")?.value,"Recent inventory");
    assert.doesNotMatch(JSON.stringify(currentPane),/fixture-pane/);
    const frameButton=currentPane.data.items.find(item=>item.name==="Refresh pane");
    const frameReference={revision:currentPane.data.revision,ref:frameButton.ref};
    const inspected=parse(await call(a,"browser_inspect_ref",frameReference));
    assert.equal(inspected.status,"OK");
    assert.ok(inspected.data.box.x>=40&&inspected.data.box.y>=120,"frame refs resolve in the top viewport");
    const frameNavigation={surface:"page",path:"/fixture-pane"};
    assert.equal(parse(await call(a,"browser_navigate",frameNavigation)).status,"INVALID_INPUT");
    assert.equal(embeddedHits,1);
    const captureTool=await call(a,"browser_capture",{kind:"viewport",resolution:"fhd"});
    const capture=parse(captureTool);
    assert.equal(capture.status,"OK");
    assert.deepEqual([capture.data.width,capture.data.height],[1920,1080]);
    const resource=captureTool.content[1];
    assert.deepEqual(resource,{type:"resource_link",uri:capture.data.uri,name:capture.data.id+".png",
     mimeType:"image/png",size:capture.data.bytes});
    const downloaded=await rpc(a,"resources/read",{uri:resource.uri});
    const png=(await downloaded.json()).result.contents[0].blob;
    const delivery=await call(a,"artifact_fetch",{id:capture.data.id});
    assert.equal(png,delivery.content[0].resource.blob);
    const foreignFile=await rpc(b,"resources/read",{uri:resource.uri});
    assert.equal((await foreignFile.json()).error.code,-32602);
    assert.equal(createHash("sha256").update(Buffer.from(png,"base64")).digest("hex"),capture.data.sha256);
    // The preset renders the unchanged 1280x720 layout at scale 1.5; sample the iframe background at CSS (200,200),
    // below the Refresh pane button.
    assert.deepEqual([capture.data.render.method,capture.data.render.scale,capture.data.render.layout_changed],["C2",1.5,false]);
    const {scale}=capture.data.render;
    const pixel=await review.evaluate(async({data,x,y})=>{
     const bytes=Uint8Array.from(atob(data),character=>character.charCodeAt(0));
     const image=await createImageBitmap(new Blob([bytes],{type:"image/png"}));
     const canvas=new OffscreenCanvas(image.width,image.height),ctx=canvas.getContext("2d");
     ctx.drawImage(image,0,0);
     return Array.from(ctx.getImageData(x,y,1,1).data);
    },{data:png,x:Math.round(200*scale),y:Math.round(200*scale)});
    assert.deepEqual(pixel,[0,255,0,255],"the original PNG preserves the iframe background");
    const batch=await call(a,"browser_batch",{steps:[{op:"capture",args:{kind:"viewport"}}]});
    const batchCapture=parse(batch).data.results[0].data;
    assert.equal(batch.content[1].uri,batchCapture.uri);
    assert.equal(batch.content[1].type,"resource_link");
    const protectedButton=currentPane.data.items.find(item=>item.name==="Open protected preview");
    const action={kind:"click",revision:currentPane.data.revision,ref:protectedButton.ref};
    assert.equal(parse(await call(a,"browser_act_ref",action)).status,"OK");
    assert.equal(parse(await call(a,"browser_observe",{view:"compact"})).status,"FORBIDDEN");
    assert.equal(parse(await call(a,"browser_ready",frameWitness)).status,"FORBIDDEN");
    assert.equal(parse(await call(a,"browser_capture",{kind:"viewport"})).status,"OK","a capture is the browser rendering and is not refused for a credential frame");
    assert.equal(parse(await call(a,"browser_act_ref",fill)).status,"FORBIDDEN");
    await review.goto(reviewUrl);
    await review.getByRole("button",{name:"Revoke browser read approval"}).click();
    await review.getByRole("heading",{name:"Read approval revoked"}).waitFor();
    assert.equal(parse(await call(a,"browser_observe",{view:"compact"})).status,"SURFACE_NOT_OBSERVED");
    const revokedFile=await rpc(a,"resources/read",{uri:resource.uri});
    assert.equal((await revokedFile.json()).error.code,-32602);
    const replay=await a.context.request.post(reviewUrl,{ignoreHTTPSErrors:true,headers:{Origin:origin},form:saved});
    assert.equal(replay.status(),403);
    // Actual trusted owner file selection, one-use approval, native form
    // serialization, relay enforcement and independent product-state proof.
    await review.goto(reviewUrl);
    await review.getByRole("button",{name:label}).click();
    await review.getByRole("heading",{name:"Read contract approved"}).waitFor();
    assert.equal(parse(await call(a,"browser_navigate",{surface:"page",path:"/fixture-import"})).status,"OK");
    const importView=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    const importControl=importView.items.find(item=>item.name==="Import values");
    assert.ok(importControl?.ref,JSON.stringify(importView.items));
    const importRef={revision:importView.revision,ref:importControl.ref};
    const importAction=kind=>call(a,"browser_act_ref",{kind,...importRef}).then(parse);
    assert.equal((await importAction("upload")).status,"CONFIRMATION_REQUIRED");
    const requested=await importAction("request_upload");
    assert.equal(requested.status,"CONFIRMATION_REQUIRED",JSON.stringify(requested));
    assert.equal(uploadWrites,0);
    await review.goto(reviewUrl);
    const fileBytes=Buffer.from('["alpha","beta"]');
    await review.getByLabel("Choose import file").setInputFiles({name:"values.json",mimeType:"application/json",buffer:fileBytes});
    await review.getByRole("button",{name:"Validate import file"}).click();
    await review.getByRole("button",{name:"Approve exact file import"}).waitFor();
    assert.match(await review.locator("body").textContent(),new RegExp(createHash("sha256").update(fileBytes).digest("hex")));
    const confirm=review.getByRole("button",{name:"Approve exact file import"});
    const confirmForm=await confirm.evaluate(button=>Object.fromEntries(new FormData(button.form,button)));
    const foreignConfirm=await b.context.request.post(reviewUrl+"upload-confirm/",{ignoreHTTPSErrors:true,
      headers:{Origin:origin},form:confirmForm});
    assert.equal(foreignConfirm.status(),404);
    assert.equal((await importAction("upload")).status,"CONFIRMATION_REQUIRED");
    await confirm.click();
    await review.getByRole("heading",{name:"File import approved"}).waitFor();
    assert.equal(uploadWrites,0,"approval alone cannot write to the DP");
    const uploadStarted=performance.now();
    const imported=await importAction("upload");
    assert.ok(performance.now()-uploadStarted<15000,"reviewed upload must complete within the tool budget");
    assert.equal(imported.status,"OK",JSON.stringify(imported));
    assert.equal(imported.data.outcome,"SUBMITTED");
    assert.deepEqual(uploadedBytes,fileBytes);
    assert.equal(uploadWrites,1);
    assert.notEqual((await importAction("upload")).status,"OK");
    assert.equal(uploadWrites,1);
    const effectView=parse(await call(a,"browser_observe",{view:"interactive"})).data;
    assert.equal(effectView.reviewed_effects[0].id,"reset-fixture");
    const button=effectView.items.find(i=>i.name==="Reset fixture counter");
    const effectRef={revision:effectView.revision,ref:button.ref};
    assert.equal(parse(await call(a,"browser_act_ref",{kind:"click",...effectRef})).status,"EFFECT_BLOCKED");
    const effectAction=kind=>call(a,"browser_act_ref",{kind,...effectRef,effect_id:"reset-fixture"}).then(parse);
    assert.equal((await effectAction("execute_effect")).status,"CONFIRMATION_REQUIRED");
    assert.equal((await effectAction("request_effect")).status,"CONFIRMATION_REQUIRED");
    assert.equal(effectWrites,0);
    await review.goto(reviewUrl);
    const effectConfirm=review.getByRole("button",{name:"Approve exact DP change"});
    const effectForm=await effectConfirm.evaluate(button=>Object.fromEntries(new FormData(button.form,button)));
    assert.equal((await b.context.request.post(reviewUrl+"effect-confirm/",{ignoreHTTPSErrors:true,headers:{Origin:origin},form:effectForm})).status(),404);
    await effectConfirm.click();
    await review.getByRole("heading",{name:"DP change approved"}).waitFor();
    assert.equal(effectWrites,0);
    const submitted=await effectAction("execute_effect");
    assert.equal(submitted.status,"OK",JSON.stringify(submitted));
    assert.equal(submitted.data.verification,"REQUIRES_UI_READBACK");
    assert.equal(effectWrites,1);
    assert.notEqual((await effectAction("execute_effect")).status,"OK");
    assert.equal(effectWrites,1);
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.deepEqual(logouts.sort(),[a.account,b.account].sort());
    assert.deepEqual(await owned(pid),[]);
    return;
   }
   if(postInstall){
    const parse=result=>JSON.parse(result.content[0].text);
    const baselineNetworks={home:{mode:"specific",cidrs:["192.0.2.0/24"]},external:{mode:"any",cidrs:[]}};
    const updatedNetworks={home:{mode:"specific",cidrs:["203.0.113.0/24"]},external:{mode:"public",cidrs:[]}};
    const idsUpdate={operation_id:"sensor.ids.networks.update",parameters:{id:"ids-1",expected:baselineNetworks,networks:updatedNetworks}};
    assert.deepEqual(parse(await call(b,"execute_operation",idsUpdate)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...idsUpdate,parameters:{...idsUpdate.parameters,expected:updatedNetworks}})),
     {status:"CONFLICT"});
    idsNativeDenied=true;
    assert.deepEqual(parse(await call(a,"execute_operation",idsUpdate)),{status:"FORBIDDEN"});
    idsNativeDenied=false;
    assert.equal(idsWrites,0);
    assert.deepEqual(parse(await call(a,"execute_operation",idsUpdate)),{status:"OK",data:{id:"ids-1",networks:updatedNetworks,propagation:"NOT_VERIFIED"}});
    assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"sensor.ids.networks.read",parameters:{id:"ids-1"}})),
     {status:"OK",data:{id:"ids-1",networks:updatedNetworks,propagation:"NOT_VERIFIED"}});
    assert.equal(idsWrites,1);
    assert.equal(leakedEffectHeaders,0);
    const ports={operation_id:"ingestion.port.list",parameters:{}};
    assert.deepEqual(parse(await call(a,"execute_operation",ports)),{status:"OK",data:{
     items:[{ingestion_port:6514,parser_port:6801,tls:true,udp:false}],completeness:"unverified"}});
    assert.deepEqual(parse(await call(b,"execute_operation",ports)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...ports,parameters:{cust_id:"foreign"}})),{status:"INVALID_INPUT"});
    const contains={operation_id:"enrichment.private_ip.contains",parameters:{cidr:"192.0.2.0/24"}};
    assert.deepEqual(parse(await call(b,"execute_operation",contains)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",contains)),{status:"OK",data:{cidr:"192.0.2.0/24",range_saved:false}});
    const ranges={operation_id:"enrichment.private_ip.add",parameters:{cidr:["192.0.2.0/24"]}};
    assert.deepEqual(parse(await call(a,"execute_operation",{...ranges,parameters:{cidr:["192.0.2.256/24"]}})),{status:"INVALID_INPUT"});
    assert.deepEqual(parse(await call(a,"execute_operation",ranges)),{status:"OK",data:{range_count:2,added_count:1}});
    assert.deepEqual(parse(await call(a,"execute_operation",ranges)),{status:"UNCHANGED",data:{range_count:2,added_count:0}});
    assert.deepEqual(parse(await call(a,"execute_operation",contains)),{status:"OK",data:{cidr:"192.0.2.0/24",range_saved:true}});
    const geo={operation_id:"enrichment.custom_geo.lookup",parameters:{ip:"192.0.2.5"}};
    assert.deepEqual(parse(await call(b,"execute_operation",geo)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",geo)),{status:"OK",data:{ip:"192.0.2.5",
     override:{latitude:1.5,longitude:-2.5,countryName:"Fixture land",countryCode:"",city:"Fixture city",region:""}}});
    assert.deepEqual(parse(await call(a,"execute_operation",{...geo,parameters:{ip:"192.0.2.6"}})),
     {status:"OK",data:{ip:"192.0.2.6",override:null}});
    assert.equal(privateIpEdits,1);
    assert.equal(leakedEffectHeaders,0);
    const dns={operation_id:"enrichment.dns_tracking.add",parameters:{domains:["tracked.example"]}};
    assert.deepEqual(parse(await call(b,"execute_operation",dns)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...dns,parameters:{domains:["bad_domain!"]}})),{status:"INVALID_INPUT"});
    assert.deepEqual(parse(await call(a,"execute_operation",dns)),{status:"OK",data:{domain_count:2,added_count:1}});
    assert.deepEqual(parse(await call(a,"execute_operation",dns)),{status:"UNCHANGED",data:{domain_count:2,added_count:0}});
    assert.equal(dnsTrackingEdits,1);
    const assetRead={operation_id:"asset.tags.read",parameters:{id:"fixture-asset-1"}};
    assert.deepEqual(parse(await call(a,"execute_operation",assetRead)),{status:"OK",data:{id:"fixture-asset-1",tags:["lab","telemetry"]}});
    const assetUpdate={operation_id:"asset.tags.update",
     parameters:{id:"fixture-asset-1",expected:["telemetry","lab"],tags:["telemetry","asset-review"]}};
    for(const parameters of [{...assetUpdate.parameters,tags:["dup","dup"]},{...assetUpdate.parameters,id:"a/b"},
      {...assetUpdate.parameters,extra:1}])
     assert.deepEqual(parse(await call(a,"execute_operation",{...assetUpdate,parameters})),{status:"INVALID_INPUT"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...assetUpdate,parameters:{...assetUpdate.parameters,expected:["other"]}})),
      {status:"CONFLICT"});
    assert.equal(assetEdits,0);
    assert.deepEqual(parse(await call(a,"execute_operation",assetUpdate)),{status:"OK",data:{id:"fixture-asset-1",tags:["telemetry","asset-review"]}});
    assert.equal(assetEdits,1);
    assert.deepEqual(parse(await call(a,"execute_operation",{...assetUpdate,
     parameters:{...assetUpdate.parameters,expected:["asset-review","telemetry"]}})),
      {status:"UNCHANGED",data:{id:"fixture-asset-1",tags:["telemetry","asset-review"]}});
    assert.equal(assetEdits,1);
    const geoCreate={operation_id:"enrichment.custom_geo.create",
     parameters:{ip:"192.0.2.9",latitude:35.5,longitude:139.5,countryName:"Japan",city:"Fixture town"}};
    assert.deepEqual(parse(await call(b,"execute_operation",geoCreate)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...geoCreate,parameters:{...geoCreate.parameters,latitude:91}})),
     {status:"INVALID_INPUT"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...geoCreate,parameters:{...geoCreate.parameters,ip:"192.0.2.5"}})),
     {status:"CONFLICT"});
    assert.deepEqual(customGeoEntries,[]);
    assert.deepEqual(parse(await call(a,"execute_operation",geoCreate)),
     {status:"OK",data:{ip:"192.0.2.9",latitude:35.5,longitude:139.5}});
    assert.deepEqual(customGeoEntries,[{ip:"192.0.2.9",latitude:"35.5",longitude:"139.5",countryName:"Japan",countryCode:"JP",
     city:"Fixture town",region:""}]);
    assert.deepEqual(parse(await call(a,"execute_operation",geoCreate)),{status:"CONFLICT"});
    const geoUpdate={operation_id:"enrichment.custom_geo.coordinates.update",
     parameters:{ip:"192.0.2.9",latitude:36.5,longitude:140.5,expected_latitude:35.5,expected_longitude:139.5,
      labels:{countryName:"Sweden"},expected_labels:{countryName:"Japan"}}};
    assert.deepEqual(parse(await call(b,"execute_operation",geoUpdate)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...geoUpdate,parameters:{...geoUpdate.parameters,expected_latitude:1}})),
     {status:"CONFLICT"});
    assert.equal(customGeoEntries.length,1);
    assert.deepEqual(parse(await call(a,"execute_operation",geoUpdate)),
     {status:"OK",data:{ip:"192.0.2.9",latitude:36.5,longitude:140.5,labels:{countryName:"Sweden"}}});
    assert.deepEqual(customGeoEntries[1],{ip:"192.0.2.9",latitude:"36.5",longitude:"140.5",countryName:"Sweden",countryCode:"SE",
     city:"Fixture town",region:""});
    assert.deepEqual(parse(await call(a,"execute_operation",{...geoUpdate,parameters:{ip:"192.0.2.9",latitude:36.5,longitude:140.5,
     expected_latitude:36.5,expected_longitude:140.5}})),{status:"UNCHANGED",data:{ip:"192.0.2.9",latitude:36.5,longitude:140.5}});
    assert.deepEqual(parse(await call(a,"execute_operation",{...geoUpdate,parameters:{ip:"192.0.2.5",latitude:2,longitude:3,
     expected_latitude:1.5,expected_longitude:-2.5}})),{status:"OUTCOME_UNKNOWN"});
    assert.equal(customGeoEntries.length,2);
    assert.equal(leakedEffectHeaders,0);
    const ad={operation_id:"connector.ad.interval.update",parameters:{id:"connector-1",expected_minutes:5,interval_minutes:15}};
    assert.deepEqual(parse(await call(b,"execute_operation",ad)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...ad,parameters:{...ad.parameters,expected_minutes:4}})),
     {status:"CONFLICT"});
    adExposePassword=true;
    assert.deepEqual(parse(await call(a,"execute_operation",ad)),{status:"FORBIDDEN"});
    adExposePassword=false;
    assert.equal(adIntervalWrites,0);
    assert.deepEqual(parse(await call(a,"execute_operation",ad)),{status:"OK",
     data:{id:"connector-1",interval_minutes:15,propagation:"NOT_VERIFIED"}});
    const sameInterval={...ad,parameters:{...ad.parameters,expected_minutes:15}};
    assert.deepEqual(parse(await call(a,"execute_operation",sameInterval)),{status:"UNCHANGED",
     data:{id:"connector-1",interval_minutes:15,propagation:"NOT_VERIFIED"}});
    assert.equal(adIntervalWrites,1);
    assert.equal(leakedEffectHeaders,0);
    const logSource={operation_id:"log_source.create",parameters:{addresses:["192.0.2.17"],ingestion_port:6514,
     parser_port:5523,parser_port_name:"AIX",tls:true,udp:true}};
    assert.deepEqual(parse(await call(b,"execute_operation",logSource)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...logSource,parameters:{...logSource.parameters,tls:false}})),
     {status:"INVALID_INPUT"});
    assert.deepEqual(parse(await call(a,"execute_operation",logSource)),{status:"OK",data:{id:"created-log-source",
     ingestion_port:6514,parser_port:5523,parser_port_name:"AIX",tls:true,udp:true,address_count:1}});
    assert.deepEqual(parse(await call(a,"execute_operation",logSource)),{status:"CONFLICT"});
    assert.equal(createdLogSources.length,1);
    const parserRoute={operation_id:"log_source.parser.update",parameters:{id:"created-log-source",
     expected_port:5523,expected_name:"AIX",parser_port:5524,parser_port_name:"Reassigned parser"}};
    assert.deepEqual(parse(await call(b,"execute_operation",parserRoute)),{status:"FORBIDDEN"});
    const staleRoute={...parserRoute,parameters:{...parserRoute.parameters,expected_port:5525}};
    assert.deepEqual(parse(await call(a,"execute_operation",staleRoute)),{status:"CONFLICT"});
    assert.equal(sourceParserWrites,0);
    assert.deepEqual(parse(await call(a,"execute_operation",parserRoute)),
     {status:"OK",data:{id:"created-log-source",parser_port:5524,parser_port_name:"Reassigned parser"}});
    assert.deepEqual(parse(await call(a,"execute_operation",ports)),{status:"OK",data:{
     items:[{ingestion_port:6514,parser_port:6801,tls:true,udp:false},{ingestion_port:6514,parser_port:5524,tls:true,udp:true}],
     completeness:"unverified"}});
    assert.equal(sourceParserWrites,1);
    assert.equal(leakedEffectHeaders,0);
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.equal(exitCode,0);
    assert.deepEqual(logouts.sort(),[a.account,b.account].sort());
    assert.deepEqual(await owned(pid),[]);
    return;
   }
   if(saturate){
    const openReviewedViewer=async state=>{
     await approve(state);
     await linkOf(state);await view(state);
    };
    const active=members.slice(0,10);
    const cpu=process.cpuUsage();
    stage="open ten viewer streams";
    for(const state of active.slice(2))await openReviewedViewer(state);
    assert.equal(viewerStreams.size,10,"all trusted streams are open at once");
    const viewing=memorySnapshot(pid);
    stage="hand-back and MCP initialization";
    await Promise.all(active.map(activate));
    const viewerCpu=process.cpuUsage(cpu);
    assert.equal(viewerStreams.size,0,"hand-back closes all ten streams");
    assert.ok(active.every(state=>Number.isFinite(state.firstFrameMs)&&Number.isFinite(state.inputToChangeMs)));
    t.diagnostic(JSON.stringify({trusted_viewers:10,first_frame_ms:percentiles(active.map(state=>state.firstFrameMs)),
      input_to_changed_frame_ms:percentiles(active.map(state=>state.inputToChangeMs)),viewer_bytes:viewerBytes,
      node_fixture_and_gateway_cpu_ms:Math.round((viewerCpu.user+viewerCpu.system)/1000),viewing,streams_after_hand_back:viewerStreams.size}));
    assert.equal((await owned(pid)).length,10);
    assert.deepEqual([...loggedIn].sort(),active.map(state=>state.account).sort());
    for(const state of active)assert.equal((await call(state,"browser_snapshot",{})).isError,false);
    for(const group of [[a],active]){
     stage="MCP measurement, clients="+group.length+" separate";
     await measureAi(group,false);
     stage="MCP measurement, clients="+group.length+" batch";
     await measureAi(group,true);
    }
    const loaded=memorySnapshot(pid);
    const profiles=await owned(pid);
    const profileBytes=execFileSync("du",["-s","-B1",...profiles.map(profile=>join("/dev/shm",profile))],{encoding:"utf8"})
     .trim().split("\n").reduce((total,line)=>total+Number(line.split(/\s+/u)[0]),0);
    assert.ok(loaded.rssKiB>baseline.rssKiB);
    t.diagnostic(JSON.stringify({active:10,baseline,loaded,profileBytes}));
    const extra=members[10];
    stage="capacity refusal and recovery";
    await approve(extra);
    for(let attempt=0;attempt<100&&!extra.callbackUrl;attempt++)await pause(100);
    assert.ok(extra.callbackUrl,"over-capacity request terminates");
    const refusal=new URL(extra.callbackUrl);
    assert.equal(refusal.searchParams.get("error"),"temporarily_unavailable");
    assert.equal(refusal.searchParams.has("code"),false);
    assert.equal(await extra.console.getByRole("link",{name:/Open trusted login/}).count(),0);
    assert.equal((await owned(pid)).length,10);
    for(const state of active)assert.equal((await call(state,"browser_snapshot",{})).isError,false);
    const logout=await call(a,"logout",{});
    assert.equal(logout.isError,false,logout.content[0].text);
    for(let attempt=0;attempt<100&&(await owned(pid)).length!==9;attempt++)await pause(100);
    assert.equal((await owned(pid)).length,9);
    assert.deepEqual(logouts,[a.account]);
    assert.equal((await rpc(a,"tools/list",{})).status(),401);
    await openReviewedViewer(extra);
    await activate(extra);
    assert.equal((await call(extra,"browser_snapshot",{})).isError,false);
    for(const state of active.slice(1))assert.equal((await call(state,"browser_snapshot",{})).isError,false);
    assert.equal((await owned(pid)).length,10);
   }
   for(const [owner,foreign] of (saturate?[[members[2],members[4]],[b,members[2]]]:[[a,b],[b,a]])){
    const capture=await call(owner,"browser_capture",{kind:"viewport"});
    assert.equal(capture.isError,false);
    const {id,uri,sha256}=JSON.parse(capture.content[0].text).data;
    const fetched=await call(owner,"artifact_fetch",{id});
    assert.equal(fetched.isError,false);
    const read=await rpc(owner,"resources/read",{uri});
    const readBody=await read.json();
    assert.equal(read.status(),200);
    const original=readBody.result.contents[0].blob;
    assert.equal(fetched.content[0].resource.blob,original);
    assert.equal(createHash("sha256").update(Buffer.from(original,"base64")).digest("hex"),sha256);
    const deniedFetch=await call(foreign,"artifact_fetch",{id});
    assert.deepEqual(deniedFetch,{isError:true,content:[{type:"text",text:'{"status":"ARTIFACT_UNAVAILABLE"}'}]});
    const deniedRead=await rpc(foreign,"resources/read",{uri});
    const denial=(await deniedRead.json()).error;
    assert.equal(denial.code,-32602);
    assert.match(denial.message,/Artifact unavailable$/u);
    const foreignSession=await rpc(foreign,"resources/read",{uri},{sessionId:owner.sessionId});
    assert.equal(foreignSession.status(),404);
   }
   if(reuse){
    const priorGrant={...a};
    const profiles=(await owned(pid)).sort();
    const data=result=>JSON.parse(result.content[0].text).data;
    const previous=data(await call(a,"browser_capture",{kind:"viewport"}));
    const observation=data(await call(a,"browser_observe",{view:"interactive"}));
    const reference={revision:observation.revision,ref:observation.items.find(item=>item.name==="Search").ref};
    const parse=result=>JSON.parse(result.content[0].text);
    const observedAction=(name)=>({
     kind:"click",revision:observation.revision,ref:observation.items.find(item=>item.name===name).ref
    });
    assert.equal(parse(await call(a,"browser_act_ref",observedAction("Show overview"))).data.outcome,"DISPATCHED");
    assert.equal(parse(await call(a,"browser_act_ref",observedAction("Refresh overview"))).status,"EFFECT_BLOCKED");
    assert.equal(unreviewedEffectHits,0);
    const expanded=data(await call(a,"browser_observe",{view:"compact"}));
    assert.ok(expanded.items.some(item=>item.role==="heading"&&item.name==="General overview expanded"));
    const renameDetection=(member,expected)=>call(member,"execute_operation",{operation_id:"detection.profile.rename",
     parameters:{id:"detection-1",expected,name:"Renamed detection"}}).then(parse);
    assert.equal((await renameDetection(a,"Fixture detection")).status,"FORBIDDEN");
    assert.equal((await renameDetection(b,"Stale detection")).status,"CONFLICT");
    assert.equal(detectionWrites,0);
    const savedSettings=structuredClone(detectionProfile.settings);
    assert.deepEqual(await renameDetection(b,"Fixture detection"),
     {status:"OK",data:{id:"detection-1",name:"Renamed detection",tenant_count:1}});
    assert.equal(detectionWrites,1);
    assert.deepEqual(detectionProfile.settings,savedSettings);
    assert.deepEqual(detectionProfile.tenants,["fixture-tenant"]);
    assert.equal(leakedEffectHeaders,0);
    const activateParser=(member,expected,cust_id="fixture-tenant")=>call(member,"execute_operation",
     {operation_id:"parser.builtin.activate",parameters:{id:"builtin-1",cust_id,expected}}).then(parse);
    assert.equal((await activateParser(a,"inactive")).status,"FORBIDDEN");
    assert.equal((await activateParser(b,"inactive","all-tenants")).status,"INVALID_INPUT");
    assert.equal((await activateParser(b,"active")).status,"CONFLICT");
    assert.equal(parserWrites,0);
    assert.deepEqual(await activateParser(b,"inactive"),{status:"OK",data:{id:"builtin-1",cust_id:"fixture-tenant",
     mode:"legacy",status:"active",propagation:"NOT_VERIFIED"}});
    assert.equal(parserWrites,1);
    assert.equal(leakedEffectHeaders,0);
    const createDetection={operation_id:"detection.profile.create",parameters:{name:"New unassigned detection"}};
    assert.equal(parse(await call(a,"execute_operation",createDetection)).status,"FORBIDDEN");
    assert.equal(createdDetection,null);
    assert.deepEqual(parse(await call(b,"execute_operation",createDetection)),
     {status:"OK",data:{id:"detection-2",name:"New unassigned detection",tenant_count:0}});
    assert.equal(parse(await call(b,"execute_operation",createDetection)).status,"CONFLICT");
    assert.deepEqual(createdDetection.tenants,[]);
    const createFilter={operation_id:"log_filter.create",parameters:{name:"New filter",cust_id:"fixture-tenant",source:null,
     rules:[{field:"src_ip",type:"ip",op:"matches",value:["192.0.2.0/24"]},{field:"user",type:"string",op:"exists",value:null}]}};
    assert.equal(parse(await call(a,"execute_operation",createFilter)).status,"FORBIDDEN");
    assert.equal(parse(await call(b,"execute_operation",{...createFilter,parameters:{...createFilter.parameters,cust_id:"missing-tenant"}})).status,"NOT_OBSERVED");
    assert.equal(parse(await call(b,"execute_operation",{...createFilter,parameters:{...createFilter.parameters,rules:[]}})).status,"INVALID_INPUT");
    assert.equal(logFilterCreates,0);
    assert.deepEqual(parse(await call(b,"execute_operation",createFilter)),
     {status:"OK",data:{id:"filter-created-1",name:"New filter",cust_id:"fixture-tenant",rule_count:2,assigned:false}});
    assert.equal(logFilterCreates,1);
    const group={operation_id:"traffic.group.create",parameters:{name:" Group A ",cust_id:"fixture-tenant",apps:["1001","1002"]}};
    assert.equal(parse(await call(a,"execute_operation",group)).status,"FORBIDDEN");
    assert.equal(parse(await call(b,"execute_operation",{...group,parameters:{...group.parameters,apps:["9999"]}})).status,"NOT_OBSERVED");
    assert.equal(trafficWrites.length,0);
    assert.deepEqual(parse(await call(b,"execute_operation",group)),
     {status:"OK",data:{id:"group-1",name:"Group A",cust_id:"fixture-tenant",app_count:2,assigned:false}});
    const groupUpdate={operation_id:"traffic.group.update",parameters:{id:"group-1",cust_id:"fixture-tenant",
     expected:{name:"Stale",apps:["1001"]},name:"Group B",apps:["1001"]}};
    assert.equal(parse(await call(b,"execute_operation",groupUpdate)).status,"CONFLICT");
    assert.equal(trafficWrites.length,1);
    assert.deepEqual(parse(await call(b,"execute_operation",{...groupUpdate,
     parameters:{...groupUpdate.parameters,expected:{name:"Group A",apps:["1002","1001"]}}})),
     {status:"OK",data:{id:"group-1",name:"Group B",cust_id:"fixture-tenant",app_count:1,assigned:false}});
    assert.equal(trafficWrites.length,2);
    const criteria={proto:"tcp",is_src:false,dst_ip:"192.0.2.0/24",dst_port:"8443"};
    const application={operation_id:"traffic.application.create",parameters:{app_name:" Custom app ",cust_id:"fixture-tenant",...criteria}};
    assert.equal(parse(await call(a,"execute_operation",application)).status,"FORBIDDEN");
    assert.deepEqual(parse(await call(b,"execute_operation",application)),
     {status:"OK",data:{id:"app-1",app_id:5001,app_name:"Custom app",cust_id:"fixture-tenant",proto:"tcp",assigned:false}});
    assert.equal(parse(await call(b,"execute_operation",application)).status,"CONFLICT");
    const applicationUpdate={operation_id:"traffic.application.update",
     parameters:{id:"app-1",cust_id:"fixture-tenant",expected:criteria,criteria:{...criteria,dst_port:"9443"}}};
    assert.equal(parse(await call(b,"execute_operation",{...applicationUpdate,
     parameters:{...applicationUpdate.parameters,expected:{...criteria,dst_port:"1"}}})).status,"CONFLICT");
    assert.deepEqual(parse(await call(b,"execute_operation",applicationUpdate)),
     {status:"OK",data:{id:"app-1",app_id:5001,app_name:"Custom app",cust_id:"fixture-tenant",proto:"tcp",assigned:false}});
    assert.deepEqual(trafficWrites,[["POST","traffic_filter_tags",null],["PUT","traffic_filter_tags","group-1"],
     ["POST","user_apps",null],["PUT","user_apps","app-1"]]);
    assert.equal(leakedEffectHeaders,0);
    const preference=(member,id,expected)=>call(member,"execute_operation",{operation_id:"detection.preference.update",
     parameters:{id,preference:"tier2",expected,mode:"off"}}).then(parse);
    assert.equal((await preference(a,"detection-2","silent")).status,"FORBIDDEN");
    assert.equal((await preference(b,"detection-1","silent")).status,"FORBIDDEN");
    assert.equal((await preference(b,"detection-2","on")).status,"CONFLICT");
    assert.deepEqual(await preference(b,"detection-2","silent"),
     {status:"OK",data:{id:"detection-2",preference:"tier2",mode:"off",tenant_count:0}});
    assert.equal(detectionWrites,2);
    assert.deepEqual(createdDetection.tenants,[]);
    assert.deepEqual(createdDetection.settings.new_detection_preference.rule,{tier1:"on",tier2:"off",experimental:"off"});
    assert.equal(leakedEffectHeaders,0);
    const receiver={operation_id:"receiver.detail",parameters:{id:"test-receiver"}};
    const discovered=parse(await call(a,"search_operations",{area:"sensor"}));
    assert.deepEqual(discovered.operations.map(operation=>operation.operation_id),
      ["receiver.detail","sensor.ids.networks.read","sensor.ids.networks.update","receiver.list","sensor.profile.list","sensor.profile.assigned","sensor.profile.create","sensor.profile.clone","sensor.profile.assign"]);
    const description=parse(await call(a,"describe_operation",{operation_id:"receiver.detail"}));
    assert.deepEqual(description.parameters.required,["id"]);
    assert.deepEqual(parse(await call(a,"execute_operation",receiver)),{status:"OK",data:{id:"test-receiver",name:"Fixture receiver",type:"json"}});
    assert.deepEqual(parse(await call(a,"execute_operation",{...receiver,parameters:{...receiver.parameters,cust_id:"foreign"}})),{status:"INVALID_INPUT"});
    assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"system.version",parameters:{}})),{status:"OK",data:{software_version:"7.0.0"}});
    {
     // C02: a brief 503 from the DP's authentication endpoint says nothing about the login. The call is retryable, and
     // the same bearer, browser profile and native login keep working afterwards.
     const logins=loginPosts,loggedOut=logouts.length,profilesBefore=await owned(pid);
     probeFault=1;
     const brief=parse(await call(a,"execute_operation",{operation_id:"system.version",parameters:{}}));
     assert.notEqual(brief.status,"OK");
     assert.notEqual(brief.status,"AUTH_REQUIRED","a transient upstream failure is not an authentication verdict: "+JSON.stringify(brief));
     assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"system.version",parameters:{}})),{status:"OK",data:{software_version:"7.0.0"}});
     assert.equal(loginPosts,logins,"no new native login");assert.equal(logouts.length,loggedOut,"no DP logout");
     assert.deepEqual(await owned(pid),profilesBefore,"the same browser profile");
    }
    const lease={operation_id:"system.dhcp_lease_period",parameters:{}};
    assert.deepEqual(parse(await call(a,"execute_operation",lease)),{status:"OK",data:{val_num:73}});
    assert.deepEqual(parse(await call(b,"execute_operation",lease)),{status:"FORBIDDEN"});
    const updateLease=(member,expected)=>call(member,"execute_operation",{operation_id:"system.dhcp_lease_period.update",
     parameters:{expected,value:74}}).then(parse);
    assert.equal((await updateLease(b,73)).status,"FORBIDDEN");
    assert.equal((await updateLease(a,72)).status,"CONFLICT");
    assert.equal(leaseWrites,0);
    assert.deepEqual(await updateLease(a,73),{status:"OK",data:{val_num:74}});
    assert.deepEqual(parse(await call(a,"execute_operation",lease)),{status:"OK",data:{val_num:74}});
    assert.equal(leaseWrites,1);
    assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"system.cluster_health",parameters:{}})),
     {status:"OK",data:{connected:1,disconnected:1,completeness:"unverified"}});
    const license={operation_id:"license.overview",parameters:{}};
    assert.deepEqual(parse(await call(a,"execute_operation",license)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(b,"execute_operation",license)),{status:"OK",data:{platform_status:"valid",edition:"production",
     expiration:null,purchased_sensors:2,add_on_status_counts:{valid:0,expiring:0,expired:0,stopped:0,unknown:0}}});
    assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"sensor.ids.networks.read",parameters:{id:"ids-1"}})),
     {status:"OK",data:{id:"ids-1",networks:{home:{mode:"specific",cidrs:["192.0.2.0/24"]},
      external:{mode:"any",cidrs:[]}},propagation:"NOT_VERIFIED"}});
    assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"system.notification.settings",parameters:{}})),
     {status:"OK",data:{use_recipient:true,license_expired:true,dp_disk_space_usage:false,license_expiring:true,exceeds_license_limit:false}});
    const savedQuery={operation_id:"query.saved.detail",parameters:{id:"test-query"}};
    assert.deepEqual(parse(await call(a,"execute_operation",savedQuery)),{status:"OK",data:{id:"test-query",name:"Initial query"}});
    const renameQuery=(expected,name)=>call(a,"execute_operation",{operation_id:"query.saved.rename",parameters:{id:"test-query",expected,name}}).then(parse);
    assert.equal((await renameQuery("Wrong baseline","Renamed query")).status,"CONFLICT");
    assert.deepEqual(await renameQuery("Initial query","Renamed query"),{status:"OK",data:{id:"test-query",name:"Renamed query"}});
    assert.deepEqual(parse(await call(a,"execute_operation",savedQuery)),{status:"OK",data:{id:"test-query",name:"Renamed query"}});
    assert.equal(queryUpdates,1);
    assert.equal(leakedEffectHeaders,0);
    const start=Date.now()-2000,end=start+1000;
    const syslog={operation_id:"ingestion.syslog.verify",parameters:{
     source:"fixture-source",parser:"fixture-parser",event_type:"fixture-event",start,end
    }};
    assert.deepEqual(parse(await call(a,"execute_operation",syslog)),{status:"OK",data:{
     window_start:start,window_end:end,reported_total:1,completeness:"unverified",sample:"normalized_match"
    }});
    assert.equal(parse(await call(a,"execute_operation",{...syslog,parameters:{...syslog.parameters,source:"absent"}})).data.sample,"not_observed");
    const textChart=(member,title,text="Fixture chart body")=>call(member,"execute_operation",{operation_id:"chart.text.create",
     parameters:{title,text}}).then(parse);
    assert.equal((await textChart(b,"Created fixture chart")).status,"FORBIDDEN");
    assert.equal((await textChart(a,"Created fixture chart","<b>markup</b>")).status,"INVALID_INPUT");
    assert.equal((await textChart(a,"Denied chart")).status,"FORBIDDEN");
    const savedChart=await textChart(a,"Created fixture chart");
    assert.equal(savedChart.status,"OK",JSON.stringify(savedChart));
    assert.equal(storedCharts.size,1);
    const counter={operation_id:"chart.counter.create",parameters:{title:"Fixture event count",filter_by_event_status:false}};
    assert.deepEqual(parse(await call(b,"execute_operation",counter)),{status:"FORBIDDEN"});
    const savedCounter=parse(await call(a,"execute_operation",counter));
    assert.equal(savedCounter.status,"OK",JSON.stringify(savedCounter));
    assert.equal(savedCounter.data.chart_type,"counter");
    const chart={id:savedChart.data.id,density_layouts:Object.fromEntries([12,16,24].map(width=>[width,{x:0,y:0,w:3,h:2}]))};
    const counterChart={id:savedCounter.data.id,
     density_layouts:Object.fromEntries([12,16,24].map(width=>[width,{x:4,y:0,w:3,h:2}]))};
    const createDashboard={operation_id:"dashboard.custom.create",parameters:{name:"Audit fixture",layout:"v2",charts:[chart,counterChart]}};
    const created=parse(await call(a,"execute_operation",createDashboard));
    assert.equal(created.status,"OK",JSON.stringify(created));
    const dashboardTarget={surface:"dashboard_detail",id:created.data.id,view:"hub"};
    assert.equal(parse(await call(a,"browser_navigate",dashboardTarget)).status,"OK");
    assert.equal(parse(await call(a,"browser_ready",{target:dashboardTarget,wait_ms:1000,
     witnesses:[{role:"heading",name:"Audit fixture"},{role:"heading",name:"Created fixture chart"},
      {role:"heading",name:"Fixture event count"}]})).data?.state,"READY");
    const render={operation_id:"dashboard.counter.render",parameters:{dashboard_id:created.data.id,chart_id:savedCounter.data.id,start,end,density:12}};
    assert.deepEqual(parse(await call(b,"execute_operation",render)),{status:"FORBIDDEN"});
    assert.deepEqual(parse(await call(a,"execute_operation",{...render,parameters:{...render.parameters,chart_id:savedChart.data.id}})),
     {status:"NOT_OBSERVED"});
    assert.deepEqual(parse(await call(a,"execute_operation",render)),{status:"OK",data:{dashboard_id:created.data.id,
     chart_id:savedCounter.data.id,value:12,window_start:start,window_end:end}});
    assert.equal(counterRenders,1);
    assert.equal(parse(await call(a,"execute_operation",createDashboard)).status,"CONFLICT");
    assert.equal(dashboards.size,1);
    dashboardChartDrift=true;
    const changedPlan={...createDashboard,parameters:{...createDashboard.parameters,name:"Drift fixture",
     charts:[{...chart,id:"fixture-chart"}]}};
    assert.equal(parse(await call(a,"execute_operation",changedPlan)).status,"FORBIDDEN");
    assert.equal(dashboards.size,1,"a changed body must not reach the native create handler");
    assert.equal(leakedEffectHeaders,0);
    assert.equal(parse(await call(a,"browser_navigate",{surface:"dashboard"})).status,"OK");
    assert.deepEqual(parse(await call(a,"execute_operation",{operation_id:"dashboard.custom.move_chart",parameters:{}})),{status:"UNVERIFIED_OPERATION"});
    const target={surface:"page",path:"/fixture-inventory"};
    assert.equal(parse(await call(a,"browser_navigate",target)).status,"INVALID_INPUT");
    assert.equal(reviewedPageHits,0);
    const ownerReview=await a.context.newPage(),foreignReview=await b.context.newPage();
    const reviewUrl=origin+"/native-login/browser-review/";
    await ownerReview.goto(reviewUrl);
    await foreignReview.goto(reviewUrl);
    assert.equal(await foreignReview.getByRole("button",{name:"Approve fixture-inventory"}).count(),0);
    const staleApproval=await ownerReview.locator("form").evaluate(form=>Object.fromEntries(new FormData(form)));
    const foreignApproval=await b.context.request.post(reviewUrl,{ignoreHTTPSErrors:true,headers:{Origin:origin},
     form:{...staleApproval,contract:"fixture-inventory"}});
    assert.equal(foreignApproval.status(),404);
    await ownerReview.getByRole("button",{name:"Approve fixture-inventory"}).click();
    await ownerReview.getByRole("heading",{name:"Read contract approved"}).waitFor();
    assert.equal(parse(await call(a,"browser_navigate",target)).status,"OK");
    const generic=data(await call(a,"browser_observe",{view:"interactive"}));
    const filter=generic.items.find(item=>item.name==="Stock filter");
    const refresh=generic.items.find(item=>item.name==="Refresh inventory");
    const elementCapture={kind:"element",revision:generic.revision,ref:refresh.ref};
    const element=parse(await call(a,"browser_capture",elementCapture));
    assert.equal(element.status,"OK");
    assert.ok(element.data.width<200&&element.data.height<100);
    assert.equal((await call(a,"artifact_fetch",{id:element.data.id})).isError,false);
    assert.equal(parse(await call(a,"browser_act_ref",{kind:"fill",revision:generic.revision,ref:filter.ref,text:"Fixture"})).data.outcome,"VALUE_CONFIRMED");
    assert.equal(parse(await call(a,"browser_act_ref",{kind:"click",revision:generic.revision,ref:refresh.ref})).status,"EFFECT_BLOCKED");
    assert.equal(unreviewedEffectHits,0);
    const clone=generic.items.find(item=>item.name==="Unsafe clone");
    assert.equal(parse(await call(a,"browser_act_ref",{kind:"click",revision:generic.revision,ref:clone.ref})).status,"EFFECT_BLOCKED");
    const rename=(id,expected_name,name)=>call(a,"execute_operation",{operation_id:"case.rename",parameters:{id,expected_name,name}}).then(parse);
    assert.equal(caseUpdates,0);
    assert.equal((await rename("case-1","Stale","Renamed")).status,"CONFLICT");
    assert.equal((await rename("foreign-case","Foreign","Renamed")).status,"FORBIDDEN");
    assert.equal((await rename("read-only-case","Read only","Renamed")).status,"FORBIDDEN");
    assert.deepEqual(await rename("case-1","Initial","Renamed"),{status:"OK",data:{id:"case-1",name:"Renamed"}});
    assert.equal(caseUpdates,1);
    assert.equal(caseNames.get("case-1"),"Renamed");
    assert.equal((await rename("case-1","Initial","Renamed")).status,"CONFLICT");
    assert.equal(caseUpdates,1);
    const setStatus=(id,expected_status,expected_resolution,status,resolution)=>call(a,"execute_operation",
      {operation_id:"case.status.update",parameters:{id,expected_status,expected_resolution,status,resolution}}).then(parse);
    assert.equal((await setStatus("case-1","Escalated","","In Progress","")).status,"CONFLICT");
    assert.equal((await setStatus("foreign-case","New","","In Progress","")).status,"FORBIDDEN");
    assert.equal((await setStatus("read-only-case","New","","In Progress","")).status,"FORBIDDEN");
    assert.equal((await setStatus("case-1","New","","Cancelled","False Positive")).status,"INVALID_INPUT");
    assert.equal(statusUpdates,0);
    assert.deepEqual(await setStatus("case-1","New","","In Progress",""),
      {status:"OK",data:{id:"case-1",status:"In Progress",resolution:"",alert_update_requested:false}});
    assert.deepEqual(statusBodies,['{"status":"In Progress"}']);
    assert.equal((await setStatus("case-1","New","","Resolved","Benign")).status,"CONFLICT");
    assert.deepEqual(await setStatus("case-1","In Progress","","Resolved","Benign"),
      {status:"OK",data:{id:"case-1",status:"Resolved",resolution:"Benign",alert_update_requested:false}});
    assert.equal(statusBodies[1],'{"status":"Resolved","resolution":"Benign","update_alerts":false}');
    assert.equal(statusUpdates,2);
    const addComment=(id,comment)=>call(a,"execute_operation",{operation_id:"case.comment.create",parameters:{id,comment}}).then(parse);
    assert.equal((await addComment("foreign-case","Escalating")).status,"FORBIDDEN");
    assert.equal((await addComment("case-1","  ")).status,"INVALID_INPUT");
    assert.equal(commentPosts,0);
    assert.deepEqual(await addComment("case-1","Triage note"),{status:"OK",data:{id:"case-1",comment_id:"comment-1"}});
    assert.equal(commentPosts,1);
    assert.deepEqual(commentBodies,['{"comment":"Triage note"}']);
    const editComment=(comment_id,expected_comment,comment="Revised triage note")=>call(a,"execute_operation",{
     operation_id:"case.comment.update",parameters:{id:"case-1",comment_id,expected_comment,comment}}).then(parse);
    assert.equal((await editComment("another-author","Original")).status,"FORBIDDEN");
    assert.equal((await editComment("comment-1","Stale text")).status,"CONFLICT");
    assert.equal((await editComment("comment-1","Triage note","Triage note")).status,"UNCHANGED");
    assert.equal(commentEdits.length,0);
    assert.deepEqual(await editComment("comment-1","Triage note"),{status:"OK",data:{id:"case-1",comment_id:"comment-1"}});
    assert.equal(commentRows[0].comment,"Revised triage note");
    assert.deepEqual(commentEdits,['{"comment":"Revised triage note"}']);
    assert.equal(leakedEffectHeaders,0);
    const wl=(operation_id,parameters)=>call(a,"execute_operation",{operation_id,parameters}).then(parse);
    assert.deepEqual(await wl("watchlist.detail",{id:"watch-1"}),{status:"OK",data:{id:"watch-1",name:"Fixture list",type:"string",value_count:2}});
    assert.equal((await wl("watchlist.list",{})).data.items.length,1);
    assert.equal((await wl("watchlist.detail",{id:"foreign-watch"})).status,"FORBIDDEN");
    assert.equal((await wl("watchlist.rename",{id:"watch-1",expected:"Stale list",name:"Renamed list"})).status,"CONFLICT");
    assert.equal((await wl("watchlist.rename",{id:"foreign-watch",expected:"Foreign list",name:"Renamed list"})).status,"FORBIDDEN");
    assert.equal((await wl("watchlist.create",{name:"Bad <name>",type:"string",values:["a"]})).status,"INVALID_INPUT");
    assert.equal(lookupWrites,0);
    assert.deepEqual(await wl("watchlist.rename",{id:"watch-1",expected:"Fixture list",name:"Renamed list"}),
      {status:"OK",data:{id:"watch-1",name:"Renamed list",type:"string",value_count:2}});
    assert.match(lookupBodies[0],/^\{"name":"Renamed list","cust_id":"tenant-[A-Za-z0-9_-]+","type":"string","values":\["a","b"\]\}$/u);
    assert.deepEqual(await wl("watchlist.create",{name:"Created list",type:"ip",values:["10.0.0.1","10.0.0.2","10.0.0.3"]}),
      {status:"OK",data:{id:"watch-2",name:"Created list",type:"ip",value_count:3}});
    assert.match(lookupBodies[1],/^\{"name":"Created list","type":"ip","values":\["10\.0\.0\.1","10\.0\.0\.2","10\.0\.0\.3"\],"cust_id":"tenant-[A-Za-z0-9_-]+"\}$/u);
    assert.equal(lookupWrites,2);
    // Add and remove take only the listed values; the stored values are merged on the relay and never returned.
    const addValues=await wl("watchlist.values.add",{id:"watch-1",type:"string",values:["c","a"]});
    assert.deepEqual(addValues,{status:"OK",data:{id:"watch-1",name:"Renamed list",type:"string",value_count:3}});
    assert.match(lookupBodies[2],/^\{"name":"Renamed list","cust_id":"tenant-[A-Za-z0-9_-]+","type":"string","values":\["a","b","c"\]\}$/u);
    assert.equal(lookupWrites,3);
    assert.equal((await wl("watchlist.values.add",{id:"watch-1",type:"string",values:["a"]})).status,"UNCHANGED");
    assert.equal((await wl("watchlist.values.remove",{id:"watch-1",type:"string",values:["zz"]})).status,"UNCHANGED");
    assert.equal((await wl("watchlist.values.add",{id:"watch-1",type:"ip",values:["10.0.0.9"]})).status,"CONFLICT");
    assert.equal((await wl("watchlist.values.remove",{id:"watch-1",type:"string",values:["a","b","c"]})).status,"INVALID_INPUT");
    assert.equal((await wl("watchlist.values.add",{id:"foreign-watch",type:"string",values:["x"]})).status,"FORBIDDEN");
    assert.equal(lookupWrites,3);
    assert.deepEqual(await wl("watchlist.values.remove",{id:"watch-1",type:"string",values:["b","zz"]}),
      {status:"OK",data:{id:"watch-1",name:"Renamed list",type:"string",value_count:2}});
    assert.match(lookupBodies[3],/^\{"name":"Renamed list","cust_id":"tenant-[A-Za-z0-9_-]+","type":"string","values":\["a","c"\]\}$/u);
    assert.equal(lookupWrites,4);
    assert.equal(JSON.stringify(addValues).includes('"values"'),false);
    assert.deepEqual((await wl("receiver.list",{})).data.items.map(item=>item.id),["test-receiver","receiver-2"]);
    assert.deepEqual((await wl("sensor.profile.list",{})).data.items,[{id:"profile-1",name:"Base profile",type:"",receiver_count:1}]);
    assert.deepEqual(await wl("sensor.profile.assigned",{id:"sensor-1"}),
      {status:"OK",data:{engid:"sensor-1",profile_id:"profile-1",policy_group:"Default group"}});
    assert.equal((await wl("sensor.profile.create",{name:"Base profile",receiver_ids:["test-receiver"]})).status,"CONFLICT");
    assert.equal((await wl("sensor.profile.create",{name:"Orphan profile",receiver_ids:["missing-receiver"]})).status,"NOT_OBSERVED");
    assert.equal((await wl("sensor.profile.create",{name:"Bad <name>",receiver_ids:["test-receiver"]})).status,"INVALID_INPUT");
    assert.equal((await wl("sensor.profile.clone",{source_id:"missing-profile",name:"Copy profile"})).status,"NOT_OBSERVED");
    const current={profile_id:"profile-1",policy_group:"Default group"};
    assert.equal((await wl("sensor.profile.assign",{id:"sensor-1",expected:{...current,profile_id:"other"},assignment:current})).status,"CONFLICT");
    assert.equal(profileWrites,0);
    assert.deepEqual(await wl("sensor.profile.create",{name:"Created profile",receiver_ids:["test-receiver","receiver-2"]}),
      {status:"OK",data:{id:"profile-2",name:"Created profile",receiver_ids:["test-receiver","receiver-2"]}});
    assert.match(profileBodies[0],/^\{"name":"Created profile","cust_id":"tenant-[A-Za-z0-9_-]+","receiver_ids":\["test-receiver","receiver-2"\],"type":""\}$/u);
    assert.deepEqual(await wl("sensor.profile.clone",{source_id:"profile-1",name:"Cloned profile"}),
      {status:"OK",data:{id:"profile-3",name:"Cloned profile",source_id:"profile-1",receiver_count:1}});
    assert.match(profileBodies[1],/^\{"name":"Cloned profile","cust_id":"tenant-[A-Za-z0-9_-]+","receiver_ids":\["test-receiver"\],"type":""\}$/u);
    assert.deepEqual(await wl("sensor.profile.assign",{id:"sensor-1",expected:current,assignment:{profile_id:"profile-2",policy_group:"Default group"}}),
      {status:"OK",data:{engid:"sensor-1",profile_id:"profile-2",policy_group:"Default group",propagation:"NOT_VERIFIED"}});
    assert.match(assignBodies[0],/^\{"policy_grp":"Default group","entities":\[\{"engid":"sensor-1","name":"sensor-host","data":\{"cust_id":"tenant-[A-Za-z0-9_-]+","sifter_policy_id":"profile-2","sifter_policy":"Default group"\}\}\]\}$/u);
    assert.equal(profileWrites,3);
    const rf=(parameters)=>wl("log_filter.rename",parameters);
    assert.equal((await rf({id:"foreign-filter",expected_name:"Foreign filter",name:"Renamed filter"})).status,"FORBIDDEN");
    assert.equal((await rf({id:"missing-filter",expected_name:"Fixture filter",name:"Renamed filter"})).status,"NOT_OBSERVED");
    assert.equal((await rf({id:"filter-1",expected_name:"Stale filter",name:"Renamed filter"})).status,"CONFLICT");
    assert.equal((await rf({id:"filter-1",expected_name:"Fixture filter",name:".bad"})).status,"INVALID_INPUT");
    assert.equal(logFilterWrites,0);
    assert.deepEqual(await rf({id:"filter-1",expected_name:"Fixture filter",name:"Renamed filter"}),
      {status:"OK",data:{id:"filter-1",name:"Renamed filter"}});
    assert.match(logFilterBodies[0],/^\{"cust_id":"tenant-[A-Za-z0-9_-]+","name":"Renamed filter","content":"rule-content"\}$/u);
    assert.equal(logFilterWrites,1);
    const rt=(parameters)=>wl("auto_triage.rename",parameters);
    const triageTenant=/"cust_id":"(tenant-[A-Za-z0-9_-]+)"/u.exec(logFilterBodies[0])?.[1];
    assert.ok(triageTenant);
    assert.equal((await rt({id:"triage-1",cust_id:"foreign",expected:"Phishing triage",name:"Renamed triage"})).status,"FORBIDDEN");
    assert.equal((await rt({id:"missing-triage",cust_id:triageTenant,expected:"Phishing triage",name:"Renamed triage"})).status,"NOT_OBSERVED");
    assert.equal((await rt({id:"triage-1",cust_id:triageTenant,expected:"Stale triage",name:"Renamed triage"})).status,"CONFLICT");
    assert.equal((await rt({id:"triage-1",cust_id:triageTenant,expected:"Phishing triage",name:"  "})).status,"INVALID_INPUT");
    assert.equal(triageWrites,0);
    assert.deepEqual(await rt({id:"triage-1",cust_id:triageTenant,expected:"Phishing triage",name:"Renamed triage"}),
      {status:"OK",data:{id:"triage-1",cust_id:triageTenant,name:"Renamed triage",disabled:false}});
    assert.equal(triageBodies[0],JSON.stringify({tenant_id:triageTenant,feature_type:"auto_triage_phishing_email",name:"Renamed triage",status:{}}));
    assert.equal(triageWrites,1);
    const cq=(parameters)=>wl("query.saved.create",parameters);
    assert.equal((await cq({name:"Renamed query",event_type:"dns"})).status,"CONFLICT");
    assert.equal((await cq({name:"Bad <name>",event_type:"dns"})).status,"INVALID_INPUT");
    assert.equal((await cq({name:"New query",event_type:"  "})).status,"INVALID_INPUT");
    assert.equal(queryCreates,0);
    assert.deepEqual(await cq({name:"New query",event_type:"dns"}),{status:"OK",data:{id:"query-new",name:"New query"}});
    assert.equal(queryCreateBodies[0],JSON.stringify({name:"New query",cust_id:triageTenant,
      conditions:{modifier:"or",conditions:[{modifier:"and",conditions:[{field:"event_type",type:"string",op:"==",value:["dns"]}]}]}}));
    assert.equal(queryCreates,1);
    const schedule={name:"Fixture hunt",query_id:"query-new",interval_minutes:5,minimum_hits:2};
    const createAth={operation_id:"ath.definition.create",parameters:schedule};
    assert.equal(parse(await call(b,"execute_operation",createAth)).status,"FORBIDDEN");
    assert.equal((await wl("ath.definition.create",{...schedule,actions:{}})).status,"INVALID_INPUT");
    assert.deepEqual(await wl("ath.definition.create",schedule),{status:"OK",data:{id:"ath-fixture",name:schedule.name,active:false}});
    assert.equal((await wl("ath.definition.create",schedule)).status,"CONFLICT");
    const editAth=expected_minutes=>wl("ath.definition.schedule",{...schedule,id:"ath-fixture",expected_minutes,interval_minutes:9});
    athActive=true;
    assert.equal((await editAth(5)).status,"CONFLICT");
    athActive=false;
    assert.equal((await editAth(6)).status,"CONFLICT");
    assert.equal(athWrites,1);
    assert.deepEqual(await editAth(5),{status:"OK",data:{id:"ath-fixture",name:schedule.name,active:false,interval_minutes:9}});
    assert.equal(athWrites,2);
    const queryTest=(operation_id,id)=>wl(operation_id,{id,start,end});
    const testResult={window_start:start,window_end:end,reported_total:2,match_observed:true,completeness:"unverified"};
    assert.deepEqual(await queryTest("query.saved.test","query-new"),{status:"OK",data:{id:"query-new",...testResult}});
    assert.deepEqual(await queryTest("ath.query.preview","ath-fixture"),
     {status:"OK",data:{id:"ath-fixture",...testResult,minimum_hits:2,threshold_met:true}});
    assert.equal(athWrites,2);
    assert.equal(leakedEffectHeaders,0);
    const cc=alerts=>wl("case.create",{alerts}),ref=id=>({_index:"aella-ser-fixture",_id:id});
    assert.equal((await cc([])).status,"INVALID_INPUT");
    assert.equal((await cc([ref("alert-1"),ref("alert-1")])).status,"INVALID_INPUT");
    assert.equal((await cc([{_index:"other-index",_id:"alert-1"}])).status,"INVALID_INPUT");
    assert.equal((await cc([ref("missing-1")])).status,"NOT_OBSERVED");
    assert.equal((await cc([ref("foreign-1")])).status,"FORBIDDEN");
    assert.equal(caseCreates,0);
    assert.deepEqual(await cc([ref("alert-1"),ref("alert-2")]),{status:"OK",data:{id:"case-new",alert_count:2}});
    assert.equal(caseCreateBodies[0],JSON.stringify({cust_id:triageTenant,alerts:[ref("alert-1"),ref("alert-2")]}));
    assert.equal(caseCreates,1);
    const rv=parameters=>wl("alert.view_filter.rename",parameters),cv=parameters=>wl("alert.view_filter.clone",parameters);
    assert.equal((await rv({id:"missing-view",expected:"Fixture view",name:"Renamed view"})).status,"NOT_OBSERVED");
    assert.equal((await rv({id:"view-1",expected:"Stale view",name:"Renamed view"})).status,"CONFLICT");
    assert.equal((await cv({id:"view-1",name:"Fixture view"})).status,"CONFLICT");
    assert.equal((await rv({id:"view-1",expected:"Fixture view",name:"  "})).status,"INVALID_INPUT");
    assert.equal(viewWrites,0);
    assert.deepEqual(await rv({id:"view-1",expected:"Fixture view",name:"Renamed view"}),
      {status:"OK",data:{id:"view-1",name:"Renamed view",context:"alerts"}});
    assert.equal(viewBodies[0],JSON.stringify({name:"Renamed view",type:"filter",context:"alerts",config:viewConfig,description:"Fixture"}));
    assert.deepEqual(await cv({id:"view-1",name:"Cloned view"}),{status:"OK",data:{id:"view-2",name:"Cloned view",context:"alerts"}});
    assert.equal(viewBodies[1],JSON.stringify({name:"Cloned view",type:"filter",context:"alerts",config:viewConfig,description:"Fixture",is_clone:true}));
    assert.equal(viewWrites,2);
    const dashId=[...dashboards.keys()][0],rd=parameters=>wl("dashboard.custom.rename",parameters);
    assert.equal((await rd({id:dashId,expected_name:"Stale name",name:"Renamed dashboard"})).status,"CONFLICT");
    assert.equal((await rd({id:dashId,expected_name:"Audit fixture",name:"  "})).status,"INVALID_INPUT");
    assert.equal((await rd({id:dashId,expected_name:"Audit fixture",name:"Bad <name>"})).status,"INVALID_INPUT");
    assert.equal(dashRenames,0);
    assert.deepEqual(await rd({id:dashId,expected_name:"Audit fixture",name:"Renamed dashboard"}),
      {status:"OK",data:{id:dashId,name:"Renamed dashboard"}});
    const renamedBody=JSON.parse(dashRenameBodies[0]);
    assert.deepEqual(Object.keys(renamedBody),["name","data"]);
    assert.equal(renamedBody.name,"Renamed dashboard");
    assert.equal(renamedBody.data.title,"Renamed dashboard");
    assert.equal(renamedBody.data.id,dashId);
    assert.equal(dashRenames,1);
    assert.equal(caseUpdates,1);
    assert.equal(leakedEffectHeaders,0);
    assert.equal(reviewedPageHits,1);
    assert.equal(parse(await call(b,"browser_navigate",target)).status,"INVALID_INPUT");
    await ownerReview.goto(reviewUrl);
    await ownerReview.getByRole("button",{name:"Revoke browser read approval"}).click();
    await ownerReview.getByRole("heading",{name:"Read approval revoked"}).waitFor();
    assert.equal(parse(await call(a,"browser_observe",{view:"interactive"})).status,"SURFACE_NOT_OBSERVED");
    assert.equal(parse(await call(a,"browser_navigate",{surface:"dashboard"})).status,"OK");
    await approve(a);
    await connectMcp(a);
    assert.equal((await rpc(priorGrant,"tools/list",{})).status(),401);
    assert.match(out,/"event":"native_approval","reason":"native_adopted"/u);
    const replay=await a.context.request.post(reviewUrl,{ignoreHTTPSErrors:true,headers:{Origin:origin},
     form:{...staleApproval,contract:"fixture-inventory"}});
    assert.equal(replay.status(),403);
    assert.equal(parse(await call(a,"browser_navigate",target)).status,"INVALID_INPUT");
    assert.deepEqual((await owned(pid)).sort(),profiles,"the already signed-in native browser was reused");
    assert.deepEqual(logouts,[]);
    assert.equal(JSON.parse((await call(a,"artifact_fetch",{id:previous.id})).content[0].text).status,"ARTIFACT_UNAVAILABLE");
    assert.equal(JSON.parse((await call(a,"browser_inspect_ref",reference)).content[0].text).status,"STALE_REFERENCE");
    const fresh=data(await call(a,"browser_capture",{kind:"viewport"}));
    assert.notEqual(fresh.id,previous.id);
    assert.equal((await call(a,"artifact_fetch",{id:fresh.id})).isError,false);
   }
   if(idle){
    // Real Chromium sessions that stop being used are closed by the inactivity limit alone:
    // DP logout, browser and profile gone, token dead, nothing left for shutdown to do.
    assert.equal((await owned(pid)).length,2);
    assert.equal((await call(a,"browser_snapshot",{})).isError,false);
    for(let attempt=0;attempt<300&&(await owned(pid)).length;attempt++)await pause(100);
    assert.deepEqual(await owned(pid),[],"idle sessions are fully cleaned up");
    assert.deepEqual(logouts.sort(),[a.account,b.account].sort());
    assert.equal((await rpc(a,"tools/list",{})).status(),401);
    assert.equal((await rpc(b,"tools/list",{})).status(),401);
    // The listener keeps serving; every reservation, transport and preparation is released.
    for(let attempt=0;attempt<100&&service.runtime.health().cleanup.native_reservations!==0;attempt++)await pause(100);
    const {native_reservations,pending_native_preparation,transport}=service.runtime.health().cleanup;
    assert.deepEqual([native_reservations,pending_native_preparation,transport.active_transports,transport.disposing,transport.quarantined],[0,0,0,0,0]);
    assert.equal(await service.shutdown.stop("SIGTERM"),0);
    assert.equal(exitCode,0);
    return;
   }
   if(revoke){
    // The operator removes alice and sends SIGHUP: her running session ends at once, bob's is untouched.
    assert.equal((await owned(pid)).length,2);
    assert.equal((await call(a,"browser_snapshot",{})).isError,false);
    assert.equal(await removeMember(rosterPath,"alice"),true);
    handle.emit("SIGHUP");
    for(let attempt=0;attempt<100&&!out.includes('"event":"roster_reloaded"');attempt++)await pause(100);
    assert.match(out,/"event":"roster_reloaded"[^}]*"removed":1[^}]*"revoked":1/u);
    for(let attempt=0;attempt<100&&(await owned(pid)).length!==1;attempt++)await pause(100);
    assert.equal((await owned(pid)).length,1,"alice's browser and profile are gone");
    assert.deepEqual(logouts,[a.account],"alice was logged out of her DP");
    assert.equal((await rpc(a,"tools/list",{})).status(),401,"alice's token no longer works");
    assert.equal((await call(b,"browser_snapshot",{})).isError,false,"bob is unaffected");
    const again=await browser.newContext({serviceWorkers:"block"});
    const page=await again.newPage();
    await page.goto(origin+"/native-login/member/");
    await page.locator("input[name=member]").fill("alice");
    await page.locator("input[name=code]").fill(alice.invitation);
    await page.getByRole("button",{name:"Sign in"}).click();
    assert.equal(await page.getByRole("heading",{name:/Signed in as/}).count(),0,"a removed member cannot sign in again");
    await again.close();
   }
   assert.equal(await service.shutdown.stop("SIGTERM"),0);
   assert.equal(exitCode,0);
   assert.deepEqual(logouts.sort(),users.map(user=>user.account).sort());
   assert.deepEqual(await owned(pid),[]);
   return;
  }

  // An unverified member cannot hand back control and may cancel independently.
  const handBack=async state=>{
   assert.equal(await state.console.getByRole("button",{name:"Return control"}).isDisabled(),true);
   assert.equal(await state.console.evaluate(()=>fetch("return",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}).then(r=>r.status)),425);
   await state.console.getByRole("button",{name:"Cancel sign-in"}).click();
   await state.console.locator("#notice").waitFor({state:"visible",timeout:30000});
   assert.equal(await state.console.locator("#notice-title").innerText(),"Sign-in cancelled");
   for(let attempt=0;attempt<300&&!state.callbackUrl;attempt++)await pause(200);
   assert.ok(state.callbackUrl,state.name+" authorization ended");
   const callback=new URL(state.callbackUrl);
   assert.equal(callback.searchParams.get("state"),state.name);
   assert.equal(callback.searchParams.has("code"),false);
   assert.ok(callback.searchParams.has("error"));
  };
  await Promise.all([handBack(a),handBack(b)]);
  for(let attempt=0;attempt<50&&(await owned(pid)).length;attempt++)await pause(200);
  assert.deepEqual(await owned(pid),[]);

  // Capacity was returned: the same members can start again.
  await Promise.all([approve(a),approve(b)]);
  await Promise.all([a.console.goto(origin+"/native-login/member/"),b.console.goto(origin+"/native-login/member/")]);
  await Promise.all([linkOf(a),linkOf(b)]);

  child.kill("SIGTERM");
  const stopped=await Promise.race([exited,new Promise((_,reject)=>setTimeout(()=>reject(Error("service did not stop")),30000))]);
  assert.deepEqual(stopped,{code:0,signal:null},"launcher log tail: "+(out+err).split("\n").filter(line=>/"event":"(shutdown|consent_flight|native_approval)"/.test(line)).slice(-6).join(" | "));
  assert.deepEqual(await owned(pid),[]);
  for(const secret of [alice.invitation,bob.invitation])assert.ok(!out.includes(secret)&&!err.includes(secret));
 }catch(error){
  const relay=out.split("\n").filter(line=>line.startsWith('{"event":"browser_relay",')).slice(-6);
  t.diagnostic(JSON.stringify({stage,open_viewers:viewerStreams.size,mcp_traffic:mcpTraffic,
   upstream_failures:Object.fromEntries(upstreamFailures),ath_writes:athWrites,relay}));
  throw error;
 }finally{
  if(child&&child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");
  service?.shutdown.dispose();
  await service?.runtime.close();
  await browser?.close();
  await genericApp?.close();
  for(const server of servers)await new Promise(resolve=>{server.closeAllConnections?.();server.close(resolve);});
  await rm(dir,{recursive:true,force:true});
 }
}
test("two members connect at once to different DPs, stay isolated, and each refused hand-back is fully cleaned up",
 {timeout:180000},t=>runService(t));
test("D09 the default browser dispatches an unreviewed control after hand-back and shows the target denial",
 {timeout:180000},t=>runService(t,{authenticate:true,useDefaultPolicy:true}));
test("D09 generic target uses the viewer, adopts browser control, and cleans up on logout",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true}));
test("D09 generic target needs no genericTargets entry for the first connection and still reaches the viewer and cleans up",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,openGeneric:true}));
test("C04 default service flushes queued viewer input and asks before returning after a refusal",
 {timeout:120000},t=>runService(t,{authenticate:true,genericTarget:true,queuedReturn:true}));
test("C06 default service times out and disposes only the wedged renderer binding",
 {timeout:120000},t=>runService(t,{authenticate:true,genericTarget:true,wedgedRenderer:true}));
test("D09 original PNGs are per connection, native login survives adoption and active shutdown logs out both DPs",
 {timeout:300000},t=>runService(t,{authenticate:true,reuse:true}));
test("D09 reviewed read bundle authorizes dynamic navigation once per member connection",
 {timeout:180000},t=>runService(t,{authenticate:true,readBundle:true}));
test("D09 post-install Native configuration preserves state and tenant boundaries",
 {timeout:180000},t=>runService(t,{authenticate:true,postInstall:true}));
test("D09 ten simultaneous bindings across two DPs refuse an eleventh and recover one slot",
 {timeout:240000},t=>runService(t,{authenticate:true,saturate:true}));
test("D09 removing a member and sending SIGHUP ends that member's running session immediately and leaves others alone",
 {timeout:180000},t=>runService(t,{authenticate:true,revoke:true}));
test("D09 idle real sessions are closed by the inactivity limit with DP logout and complete cleanup",
 {timeout:180000},t=>runService(t,{authenticate:true,idle:true}));

for(const [direction,genericTarget] of [["DP to generic",false],["generic to DP",true]])
 test("D09 profile changes while approval is pending: "+direction,{timeout:180000},
  t=>runService(t,{authenticate:true,genericTarget,profileChange:direction}));

test("PC2 a public context stays usable across token refresh, MCP session replacement and an ended session, and routes inside a batch",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,publicRoute:true}));

test("E2E-PUBLIC real public websites through the real service stack",{timeout:600000,skip:process.env.ISOC_E2E_PUBLIC!=="1"},
 t=>runService(t,{authenticate:true,genericTarget:true,publicSites:true}));
test("UB10 universal service stages, attaches and fetches opaque chunks over MCP HTTP",
 {timeout:180000},t=>runService(t,{authenticate:true,genericTarget:true,transferRoundTrip:true}));

if(process.env.ISOC_TEST_TIMING)process.on("exit",()=>{
 const rows=[...(globalThis.__isocCallTimes??new Map())].sort((x,y)=>y[1].ms-x[1].ms);
 const total=rows.reduce((n,[,v])=>n+v.ms,0);
 console.error("CALL_TIMING total_ms="+total+" calls="+rows.reduce((n,[,v])=>n+v.count,0));
 for(const [key,v] of rows.slice(0,12))console.error("CALL_TIMING "+key+" n="+v.count+" ms="+v.ms+" max="+v.max);
});
