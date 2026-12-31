import {isIP} from "node:net";
import {validCasePage,validCasePageInput,selectedCaseAlertsValid,validSerReference,socReadHandlers} from "../native-api/soc_reads.mjs";

// Trusted operator identity binding around a dedicated native browser adapter.
// No identity fingerprint, user data or credentials are returned to MCP.
export function isPrivateIpCidr(value){
 if(typeof value!=="string"||!/^\d{1,3}(?:\.\d{1,3}){3}\/(?:[0-9]|[12][0-9]|3[0-2])$/u.test(value))return false;
 return value.split("/")[0].split(".").every(octet=>String(Number(octet))===octet&&Number(octet)<=255);
}
export function isCustomGeoIp(value){
 return typeof value==="string"&&/^[0-9a-f:.]+$/iu.test(value)&&isIP(value)!==0;
}
export function bindNativeIdentity(proof,expected){
 if(typeof proof?.identityBinding!=="function"||typeof proof?.status!=="function"||
    typeof expected!=="string"||!expected)throw Error("Trusted account required");
 let binding=null,invalid=false,writeInProgress=false;
 async function verify(){
   if(invalid)return {authenticated:false,binding_invalid:true};
   const snapshot=binding;
   const v=await proof.identityBinding(expected,snapshot);
   if(invalid)return {authenticated:false,binding_invalid:true};
   if(v?.authenticated===false){
     if(binding)invalid=true;
     return {authenticated:false,...(invalid?{binding_invalid:true}:{})};
   }
   if(v?.authenticated!==true||v.identity_match!==true||v.current_user_read!==true){
     if(v?.identity_match===false||binding)invalid=true;
     return {authenticated:false,...(invalid?{binding_invalid:true}:{})};
   }
   // Two initial proofs may overlap. Both must agree with the exact first
   // committed identity, not merely the originally requested username.
   if(snapshot===null){
     if(typeof v.binding!=="string"||!/^[a-f0-9]{64}$/.test(v.binding)|| (binding!==null&&binding!==v.binding)){invalid=true;return {authenticated:false,binding_invalid:true};}
     binding=v.binding;
   }else if(binding!==snapshot){invalid=true;return {authenticated:false,binding_invalid:true};}
   return {authenticated:true,current_user_read:true};
 }
 async function status(){
   if(invalid)return {authenticated:false,binding_invalid:true};
   // Once the account is bound, the session and the identity are asked for together: both have to hold, and each is a
   // reading of its own. Before that, no account is bound on the word of a session that is not signed in.
   const identity=binding===null?null:verify();
   identity?.catch(()=>{});
   const v=await proof.status();
   if(invalid)return {authenticated:false,binding_invalid:true};
   if(v?.authenticated===false){if(binding)invalid=true;return {authenticated:false,...(invalid?{binding_invalid:true}:{})};}
   if(v?.authenticated!==true)throw Error("Unrecognized native status");
   return await(identity??verify());
 }
 // Trusted acceptance runner only. Do not register these candidates as tools.
 // The native evaluator checks exact build and identity again before and
 // after the read. Keep the fingerprint in this closure, never in results.
 async function inspectSystemCandidate(id){
   if(!["system.version","system.info"].includes(id)||typeof proof.inspectSystem!=="function")return {status:"UNVERIFIED_OPERATION"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const value=await proof.inspectSystem(id,expected,binding);
     if(value?.status==="AUTH_REQUIRED"){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(value?.status==="FORBIDDEN")return {status:"FORBIDDEN"};
     if(value?.status!=="OK")return {status:"UPSTREAM_ERROR"};
     if(id==="system.version"&&typeof value.data?.software_version==="string"&&/^[0-9][A-Za-z0-9._-]{0,95}$/.test(value.data.software_version))return {status:"OK",data:{software_version:value.data.software_version}};
     if(id==="system.info"&&typeof value.data?.is_dark_site==="boolean")return {status:"OK",data:{is_dark_site:value.data.is_dark_site}};
     return {status:"UPSTREAM_ERROR"};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 // Candidate-only native roster or explicit selection evidence. No public
 // operation or downstream effect authority is established by roster membership.
 // All tenants this account sees at this moment, asked of the DP and kept nowhere.
 async function readTenantRoster(){
   if(typeof proof.inspectTenants!=="function")return {status:"UNVERIFIED_OPERATION"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const v=await proof.inspectTenants(expected,binding,Object.freeze({whole_roster:true}));
     if(v?.status==="AUTH_REQUIRED"){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(["FORBIDDEN","LIMIT_EXCEEDED","UNSUPPORTED_BUILD"].includes(v?.status))return {status:v.status};
     const d=v?.data;
     if(v?.status!=="OK"||!["root","partner","tenant"].includes(d?.role)||d.source!=="native_roster"||
        !Number.isSafeInteger(d.observed_at)||!Array.isArray(d.items)||
        !d.items.every(row=>typeof row?.cust_id==="string"&&typeof row.cust_name==="string"))return {status:"UPSTREAM_ERROR"};
     return {status:"OK",data:{items:d.items.map(({cust_id,cust_name})=>({cust_id,cust_name})),role:d.role,
       source:"native_roster",observed_at:d.observed_at}};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 async function inspectTenantCandidate(parameters=null){
   const selected=parameters!==null;
   if(selected&&(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"selected_tenant_id")||
      typeof parameters.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(parameters.selected_tenant_id)||
      ["all","all-tenants","all_tenants","root","root_tenant"].includes(parameters.selected_tenant_id.toLowerCase())))
     return {status:"INVALID_INPUT"};
   const selection=selected?Object.freeze({selected_tenant_id:parameters.selected_tenant_id}):null;
   if(typeof proof.inspectTenants!=="function")return {status:"UNVERIFIED_OPERATION"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const v=await proof.inspectTenants(expected,binding,selection);
     if(v?.status==="AUTH_REQUIRED"){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(["FORBIDDEN","LIMIT_EXCEEDED"].includes(v?.status)||selected&&v?.status==="NOT_OBSERVED")return {status:v.status};
     if(selected){
       const d=v?.data;
       if(v?.status!=="OK"||!d||Object.getPrototypeOf(d)!==Object.prototype||
          Reflect.ownKeys(d).length!==4||d.selected_tenant_id!==selection.selected_tenant_id||
          !["root","partner","tenant"].includes(d.role)||d.source!=="native_roster"||d.authorization!=="unverified")
         return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{selected_tenant_id:d.selected_tenant_id,role:d.role,
         source:"native_roster",authorization:"unverified"}};
     }
     if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(v.data.items)||v.data.items.length>100)return {status:"UPSTREAM_ERROR"};
     const items=[],seen=new Set();let rootSeen=false;
     for(const row of v.data.items){
       // The empty root sentinel counts toward the input limit, never membership.
       if(row?.cust_name==="root_tenant"){
         if(row.cust_id!==""||Object.getPrototypeOf(row)!==Object.prototype||
            Reflect.ownKeys(row).length!==2||!Object.hasOwn(row,"cust_id")||
            !Object.hasOwn(row,"cust_name")||rootSeen)return {status:"UPSTREAM_ERROR"};
         rootSeen=true;
         continue;
       }
       if(!row||typeof row.cust_id!=="string"||! /^[A-Za-z0-9_-]{1,128}$/.test(row.cust_id)||
         typeof row.cust_name!=="string"||!row.cust_name||Buffer.byteLength(row.cust_name)>256||
         /[\x00-\x1f\x7f-\x9f]/u.test(row.cust_name)||seen.has(row.cust_id))return {status:"UPSTREAM_ERROR"};
       seen.add(row.cust_id);items.push({cust_id:row.cust_id,cust_name:row.cust_name});
     }
     return {status:"OK",data:{items,completeness:"unverified"}};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 // Reviewed inventory reads, trusted in-process candidate only.
 async function inspectInventoryCandidate(id,parameters=null){
   if(["report.config.readback","connector.readback","alert.view_filter.readback"].includes(id)){
     if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"id"))return {status:"INVALID_INPUT"};
     const objectId=parameters.id;
     if(typeof objectId!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(objectId))return {status:"INVALID_INPUT"};
     const listId=id==="connector.readback"?"connector.list":id==="alert.view_filter.readback"?"alert.view_filter.list":"report.config.list";
     const result=await inspectInventoryCandidate(listId);
     if(result.status!=="OK")return result;
     const item=result.data.items.find(row=>row._id===objectId);
     return item?{status:"OK",data:item}:{status:"NOT_OBSERVED"};
   }
   if(!["tenant.rbac.inventory","tip.feed.status","asset.tags.read","watchlist.list","watchlist.detail","traffic.application.list","traffic.group.list","connector.list","dashboard.custom.detail","dashboard.custom.list","dashboard.counter.render","receiver.list","receiver.detail","parser.list","ingestion.port.list","ingestion.syslog.verify","ingestion.syslog.errors","query.saved.list","query.saved.detail","query.saved.test","ath.query.preview","ath.run.history","alert.watcher.list","alert.watcher.detail","ids.custom.exists","case.list","case.detail","report.config.list","detection.list","alert.view_filter.list","sensor.record","sensor.profile.assigned","sensor.ids.networks.read","sensor.profile.list","system.cluster_health","storage.external.list","system.dhcp_lease_period","system.notification.settings","sensor.profile.defaults","sensor.profile.template.default","license.phishing_usage","license.overview","user.preferences","alert.list","event.recent","event.search","event.count_by_minute","alert.detail","data.enrichment"].includes(id)||typeof proof.inspectInventory!=="function")return {status:"UNVERIFIED_OPERATION"};
   let search=null,enrichmentType=null,enrichmentSelector=null,detailId=null,caseAlert=null;
   const syslogErrors=id==="ingestion.syslog.errors";
   if(id==="ingestion.syslog.verify"||syslogErrors){
     const p=parameters,keys=["source","parser","start","end",...(syslogErrors?[]:["event_type"])];
     const scalar=value=>typeof value==="string"&&!!value.trim()&&Buffer.byteLength(value)<=256&&
       !/[\x00-\x1f\x7f-\x9f]/u.test(value);
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
        !keys.every(key=>Object.hasOwn(p,key))||![p.source,p.parser,...(syslogErrors?[]:[p.event_type])].every(scalar)||
        !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||
        p.end-p.start>3600000||p.end>Date.now())return {status:"INVALID_INPUT"};
     search=Object.freeze({...p});
   }else if(["query.saved.test","ath.query.preview"].includes(id)){
     const p=parameters,keys=["id","start","end"];
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
        !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
        !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||
        p.end-p.start>3600000||p.end>Date.now())return {status:"INVALID_INPUT"};
     search=Object.freeze({id:p.id,start:p.start,end:p.end});
   }else if((["query.saved.list","case.list","alert.watcher.list"].includes(id)&&parameters!==null)||
      (["query.saved.detail","case.detail","alert.watcher.detail"].includes(id)&&Object.hasOwn(parameters??{},"selected_tenant_id"))){
     const p=parameters,detail=id.endsWith(".detail"),hasAlert=id==="case.detail"&&Object.hasOwn(p??{},"alert");
     const includeAlerts=id==="case.detail"&&Object.hasOwn(p??{},"include_alerts");
     const alertPage=includeAlerts&&(Object.hasOwn(p,"offset")||Object.hasOwn(p,"expected_revision"));
     const sourcePage=includeAlerts&&Object.hasOwn(p,"include_source");
     const list=id==="case.list";
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||(list?
        !validCasePageInput(p)||Reflect.ownKeys(p).some(k=>!["selected_tenant_id","offset","from_created_at","to_created_at"].includes(k)):
        Reflect.ownKeys(p).length!==1+Number(detail)+Number(hasAlert)+Number(includeAlerts)+2*Number(alertPage)+Number(sourcePage))||
        (sourcePage&&(!alertPage||p.include_source!==true))||
        (includeAlerts&&(hasAlert||p.include_alerts!==true))||
        (alertPage&&(!Number.isSafeInteger(p.offset)||p.offset<(sourcePage?0:1)||p.offset>999||
          typeof p.expected_revision!=="string"||!/^[a-f0-9]{64}$/.test(p.expected_revision)))||
        (detail&&(typeof p.id!=="string"||!(id==="alert.watcher.detail"?/^[a-f0-9]{24}$/:/^[A-Za-z0-9_-]{1,128}$/).test(p.id)))||
        !Object.hasOwn(p,"selected_tenant_id")||typeof p.selected_tenant_id!=="string"||
        !/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
        ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase()))return {status:"INVALID_INPUT"};
     if(hasAlert){
       const a=p.alert;
       if(!a||Object.getPrototypeOf(a)!==Object.prototype||Reflect.ownKeys(a).length!==2||
          !validSerReference(a.id,a.index))return {status:"INVALID_INPUT"};
       caseAlert=Object.freeze({id:a.id,index:a.index});
     }
     search=Object.freeze(list?{...p}:{selected_tenant_id:p.selected_tenant_id,...(detail?{id:p.id}:{}),...(caseAlert?{alert:caseAlert}:{}),...(includeAlerts?{include_alerts:true}:{}) ,...(alertPage?{offset:p.offset,expected_revision:p.expected_revision}:{}) ,...(sourcePage?{include_source:true}:{})});
   }else if(id==="tenant.rbac.inventory"){
     const p=parameters;
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
        !Object.hasOwn(p,"cust_id")||typeof p.cust_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.cust_id))
       return {status:"INVALID_INPUT"};
     search=Object.freeze({cust_id:p.cust_id});
   }else if(id==="tip.feed.status"){
     const p=parameters;
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(key=>!["id","since"].includes(key))||
        !Object.hasOwn(p,"id"))return {status:"INVALID_INPUT"};
     search=Object.freeze({...p});
   }else if(id==="asset.tags.read"){
     const p=parameters;
     const selected=Object.hasOwn(p??{},"selected_tenant_id");
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==(selected?2:1)||!Object.hasOwn(p,"id")||
       (selected&&(typeof p.id!=="string"||!/^[A-Za-z0-9:._-]{1,200}$/.test(p.id)||[".",".."].includes(p.id)||
       typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
       ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase()))))
       return {status:"INVALID_INPUT"};
     search=Object.freeze({id:p.id,...(selected?{selected_tenant_id:p.selected_tenant_id}:{})});
   }else if(id==="dashboard.counter.render"){
     const p=parameters,keys=["dashboard_id","chart_id","start","end"];
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(key=>![...keys,"density"].includes(key))||
        !keys.every(key=>Object.hasOwn(p,key)))return {status:"INVALID_INPUT"};
     search=Object.freeze({...p});
   }else if(id==="ath.run.history"){
     const p=parameters;
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
        !["id","kind"].every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
        !["manual","scheduled"].includes(p.kind))return {status:"INVALID_INPUT"};
     search=Object.freeze({id:p.id,kind:p.kind});
   }else if(id==="alert.list"){
     if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||!socReadHandlers["internal.soc.selected_alerts"].checkInput(parameters))
       return {status:"INVALID_INPUT"};
     search=Object.freeze({...parameters});
   }else if(id==="alert.detail"){
     const p=parameters,selected=Object.hasOwn(p??{},"selected_tenant_id"),source=Object.hasOwn(p??{},"include_source");
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==(selected?3:2)+Number(source)||
        (source&&(!selected||p.include_source!==true))||
        (selected&&(typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
         ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())))||
        !Object.hasOwn(p,"id")||!Object.hasOwn(p,"index")||(selected?!validSerReference(p.id,p.index):
        typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||typeof p.index!=="string"||!/^aella-ser-[a-z0-9_.-]+$/u.test(p.index)))return {status:"INVALID_INPUT"};
     search=Object.freeze({id:p.id,index:p.index,...(selected?{selected_tenant_id:p.selected_tenant_id}:{}),...(source?{include_source:true}:{})});
   }else if(["event.search","event.count_by_minute"].includes(id)){
     const p=parameters,list=id==="event.search";
     const selected=list&&Object.hasOwn(p??{},"selected_tenant_id");
     const required=list?["start","end","limit","offset",...(selected?["selected_tenant_id"]:[])]:["start","end"];
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(k=>![...required,"min_score"].includes(k))||
        (selected&&(typeof p.selected_tenant_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.selected_tenant_id)||
         ["all","all-tenants","all_tenants","root","root_tenant"].includes(p.selected_tenant_id.toLowerCase())))||
        !required.every(k=>Object.hasOwn(p,k))||
        !Number.isSafeInteger(p.start)||!Number.isSafeInteger(p.end)||p.start<0||p.end<=p.start||
        p.end-p.start>3600000||p.end>Date.now()||
        (list&&(!Number.isSafeInteger(p.limit)||p.limit<1||p.limit>50||
         !Number.isSafeInteger(p.offset)||p.offset<0||p.offset+p.limit>500))||
        (Object.hasOwn(p,"min_score")&&(!Number.isFinite(p.min_score)||p.min_score<0||p.min_score>100)))return {status:"INVALID_INPUT"};
     search=Object.freeze({...p});
   }else if(["receiver.detail","query.saved.detail","alert.watcher.detail","dashboard.custom.detail","sensor.profile.assigned","sensor.ids.networks.read","case.detail","watchlist.detail"].includes(id)){
     const hasAlert=id==="case.detail"&&Object.hasOwn(parameters??{},"alert");
     if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
        Reflect.ownKeys(parameters).length!==(hasAlert?2:1)||!Object.hasOwn(parameters,"id"))return {status:"INVALID_INPUT"};
     detailId=parameters.id;
     if(typeof detailId!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(detailId))return {status:"INVALID_INPUT"};
     if(hasAlert){
       const alert=parameters.alert;
       if(!alert||Object.getPrototypeOf(alert)!==Object.prototype||Reflect.ownKeys(alert).length!==2||
          !Object.hasOwn(alert,"id")||!Object.hasOwn(alert,"index")||typeof alert.id!=="string"||
          !/^[A-Za-z0-9_-]{1,128}$/u.test(alert.id)||typeof alert.index!=="string"||
          !/^aella-ser-[a-z0-9_.-]{1,123}$/u.test(alert.index))return {status:"INVALID_INPUT"};
       caseAlert=Object.freeze({id:alert.id,index:alert.index});
     }
   }else if(["traffic.application.list","traffic.group.list"].includes(id)&&parameters!==null){
     const p=parameters;
     if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||
        !Object.hasOwn(p,"cust_id")||typeof p.cust_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.cust_id)||
        p.cust_id==="all-tenants")return {status:"INVALID_INPUT"};
     search=Object.freeze({cust_id:p.cust_id});
   }else if(id==="data.enrichment"&&parameters!==null){
     const keys=["cidr","ip"].filter(key=>Object.hasOwn(parameters??{},key));
     if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
        keys.length>1||Reflect.ownKeys(parameters).length!==1+keys.length||!Object.hasOwn(parameters,"type"))return {status:"INVALID_INPUT"};
     enrichmentType=parameters.type;
     if(!["dns_tracking","private_ip_ranges","custom_geo"].includes(enrichmentType))return {status:"INVALID_INPUT"};
     if(keys[0]==="cidr"){
       if(enrichmentType!=="private_ip_ranges"||!isPrivateIpCidr(parameters.cidr))return {status:"INVALID_INPUT"};
       enrichmentSelector={cidr:parameters.cidr};
     }
     if(keys[0]==="ip"){
       if(enrichmentType!=="custom_geo"||!isCustomGeoIp(parameters.ip))return {status:"INVALID_INPUT"};
       enrichmentSelector={ip:parameters.ip};
     }
   }else if(parameters!==null)return {status:"INVALID_INPUT"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const v=await proof.inspectInventory(id,expected,binding,detailId?{id:detailId,...(caseAlert?{alert:caseAlert}:{})}:
       enrichmentType?{type:enrichmentType,...enrichmentSelector}:search);
     if(v?.status==="AUTH_REQUIRED"){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(["FORBIDDEN","LIMIT_EXCEEDED","DEFINITION_UNSUPPORTED","DEADLINE_REACHED"].includes(v?.status))return {status:v.status};
     if(["query.saved.list","query.saved.detail"].includes(id)&&search?.selected_tenant_id){
       if(["NOT_OBSERVED","REVISION_CHANGED"].includes(v?.status))return {status:v.status};
       const d=v?.data;
       if(v?.status!=="OK"||!d||Reflect.ownKeys(d).length!==4||d.selected_tenant_id!==search.selected_tenant_id||
          d.completeness!=="unverified"||d.execution_authority!=="unverified"||!Array.isArray(d.items)||d.items.length>1000)
         return {status:"UPSTREAM_ERROR"};
       const seen=new Set(),items=[];
       for(const row of d.items){
         if(!row||Reflect.ownKeys(row).length!==3||typeof row.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.id)||
            seen.has(row.id)||typeof row.name!=="string"||!row.name.trim()||Buffer.byteLength(row.name)>256||
            /[\x00-\x1f\x7f-\x9f]/u.test(row.name)||!["selected","shared"].includes(row.scope))
           return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);items.push({id:row.id,name:row.name,scope:row.scope});
       }
       if(search.id&&(items.length!==1||items[0].id!==search.id))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{selected_tenant_id:d.selected_tenant_id,items,completeness:"unverified",execution_authority:"unverified"}};
     }
     if(["alert.watcher.list","alert.watcher.detail"].includes(id)&&search?.selected_tenant_id){
       if(["NOT_OBSERVED","REVISION_CHANGED"].includes(v?.status))return {status:v.status};
       const d=v?.data;
       if(v?.status!=="OK"||!d||Reflect.ownKeys(d).length!==5||d.selected_tenant_id!==search.selected_tenant_id||
          d.coverage!=="explicit_assignment_projection"||d.completeness!=="unverified"||d.execution_authority!=="unverified"||
          !Array.isArray(d.items)||d.items.length>1000)return {status:"UPSTREAM_ERROR"};
       const seen=new Set(),logical=new Set(),items=[];
       for(const row of d.items){
         if(!row||Reflect.ownKeys(row).length!==6||typeof row.id!=="string"||!/^[a-f0-9]{24}$/.test(row.id)||seen.has(row.id)||
            typeof row.logical_id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9 _-]{0,127}$/.test(row.logical_id)||row.logical_id!==row.logical_id.trim()||logical.has(row.logical_id)||
            typeof row.name!=="string"||!row.name.trim()||Buffer.byteLength(row.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(row.name)||
            typeof row.active!=="boolean"||!["selected","shared"].includes(row.scope)||!["matched","not_returned"].includes(row.organization_evidence))
           return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);logical.add(row.logical_id);
         items.push({id:row.id,logical_id:row.logical_id,name:row.name,active:row.active,scope:row.scope,organization_evidence:row.organization_evidence});
       }
       if(search.id&&(items.length!==1||items[0].id!==search.id))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{selected_tenant_id:search.selected_tenant_id,items,coverage:"explicit_assignment_projection",
         completeness:"unverified",execution_authority:"unverified"}};
     }
     if(["case.list","case.detail"].includes(id)&&search?.selected_tenant_id){
       if(["NOT_OBSERVED","REVISION_CHANGED"].includes(v?.status))return {status:v.status};
       const d=v?.data,tenant=search.selected_tenant_id;
       const state=row=>["New","In Progress","Escalated","Resolved","Cancelled"].includes(row.status)&&
          ["Low","Medium","High","Critical"].includes(row.severity)&&row.cust_id===tenant&&
          ["matched","not_returned"].includes(row.organization_evidence);
       if(v?.status!=="OK"||!d||d.selected_tenant_id!==tenant||d.execution_authority!=="unverified")return {status:"UPSTREAM_ERROR"};
       if(id==="case.detail"&&search.include_alerts){
         // The registered SOC engine independently checks the descriptor;
         // this boundary also refuses an invalid or unexpected projection.
         if(!selectedCaseAlertsValid({id:search.id,selected_tenant_id:tenant,...(search.offset!==undefined?{offset:search.offset,expected_revision:search.expected_revision}:{}),...(search.include_source===true?{include_source:true}:{})},d))
           return {status:"UPSTREAM_ERROR"};
         return {status:"OK",data:d};
       }
       if(id==="case.detail"){
         if(Reflect.ownKeys(d).length!==8+Number(Boolean(caseAlert))||d.id!==search.id||!state(d)||!Number.isSafeInteger(d.alert_count)||d.alert_count<0||
            (caseAlert?d.alert_count===0||!d.related_alert||Reflect.ownKeys(d.related_alert).length!==2||
              d.related_alert.id!==caseAlert.id||d.related_alert.index!==caseAlert.index:Object.hasOwn(d,"related_alert")))return {status:"UPSTREAM_ERROR"};
         return {status:"OK",data:{id:d.id,cust_id:tenant,status:d.status,severity:d.severity,alert_count:d.alert_count,
           selected_tenant_id:tenant,organization_evidence:d.organization_evidence,execution_authority:"unverified",
           ...(caseAlert?{related_alert:caseAlert}:{})}};
       }
       if(!validCasePage(search,d)||Reflect.ownKeys(d).length!==12+Number(d.has_more)||
          !Array.isArray(d.items)||d.items.length>50||d.observed_count!==d.items.length)return {status:"UPSTREAM_ERROR"};
       const seen=new Set(),items=[];
       for(const row of d.items){
         if(!row||Reflect.ownKeys(row).length!==9||!(row.case_number===null||Number.isSafeInteger(row.case_number)&&row.case_number>=0)||!state(row)||typeof row._id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row._id)||
            seen.has(row._id)||typeof row.name!=="string"||!row.name||Buffer.byteLength(row.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(row.name)||
            !Number.isFinite(row.score)||Math.abs(row.score)>Number.MAX_SAFE_INTEGER||!Number.isSafeInteger(row.created_at)||row.created_at<0)
           return {status:"UPSTREAM_ERROR"};
         seen.add(row._id);items.push({_id:row._id,case_number:row.case_number,name:row.name,status:row.status,severity:row.severity,score:row.score,
           created_at:row.created_at,cust_id:tenant,organization_evidence:row.organization_evidence});
       }
       return {status:"OK",data:{...d,items}};
     }
     if(id==="case.detail"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const row=v?.data;
       if(v?.status!=="OK"||row?.id!==detailId||typeof row.cust_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.cust_id)||
          !["New","In Progress","Escalated","Resolved","Cancelled"].includes(row.status)||
          !["Low","Medium","High","Critical"].includes(row.severity)||
          !Number.isSafeInteger(row.alert_count)||row.alert_count<0)return {status:"UPSTREAM_ERROR"};
       if(caseAlert&&(row.related_alert?.id!==caseAlert.id||row.related_alert.index!==caseAlert.index))
         return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{id:detailId,cust_id:row.cust_id,status:row.status,severity:row.severity,
         alert_count:row.alert_count,...(caseAlert?{related_alert:caseAlert}:{})}};
     }
     if(id==="tenant.rbac.inventory"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data;
       if(v?.status!=="OK"||d?.cust_id!==search.cust_id||d.completeness!=="unverified"||
          !Array.isArray(d.items)||!Array.isArray(d.profiles))return {status:"UPSTREAM_ERROR"};
       const ident=value=>typeof value==="string"&&/^[A-Za-z0-9_.:-]{1,128}$/.test(value);
       const assignments=new Map(),profiles=new Map(),referenced=new Set();
       for(const row of d.items){
         if(!ident(row?.user_id)||!ident(row.profile_id)||assignments.has(row.user_id))return {status:"UPSTREAM_ERROR"};
         assignments.set(row.user_id,row.profile_id);
         referenced.add(row.profile_id);
       }
       for(const row of d.profiles){
         if(!referenced.has(row?.profile_id)||profiles.has(row.profile_id)||
            (row.display_name!==null&&(typeof row.display_name!=="string"||!row.display_name.trim()||
              /[\x00-\x1f\x7f-\x9f]/u.test(row.display_name))))return {status:"UPSTREAM_ERROR"};
         profiles.set(row.profile_id,row.display_name);
       }
       if(profiles.size!==referenced.size)return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{cust_id:search.cust_id,completeness:"unverified",
         items:Array.from(assignments,([user_id,profile_id])=>({user_id,profile_id})),
         profiles:Array.from(profiles,([profile_id,display_name])=>({profile_id,display_name}))}};
     }
     if(id==="ingestion.syslog.verify"||syslogErrors){
       const d=v?.data;
       const observed=syslogErrors?["parser_error","empty_error_field"]:["parser_error","normalized_match"];
       if(v?.status!=="OK"||d?.window_start!==search.start||d.window_end!==search.end||
          !Number.isSafeInteger(d.reported_total)||d.reported_total<0||
          !(d.reported_total===0?d.sample==="not_observed":observed.includes(d.sample))||
          d.completeness!=="unverified")return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{window_start:search.start,window_end:search.end,reported_total:d.reported_total,
         completeness:"unverified",sample:d.sample}};
     }
     if(id==="tip.feed.status"){
       if(["NOT_OBSERVED","INVALID_INPUT"].includes(v?.status))return {status:v.status};
       const d=v?.data;
       if(v?.status!=="OK"||d?.id!==search.id||typeof d.enabled!=="boolean"||
          !["success","disabled","error","unavailable"].includes(d.feed_status)||
          (d.last_ingestion!==null&&(!Number.isSafeInteger(d.last_ingestion)||d.last_ingestion<1)))
         return {status:"UPSTREAM_ERROR"};
       const {since}=search;
       const result={id:d.id,enabled:d.enabled,feed_status:d.feed_status,last_ingestion:d.last_ingestion};
       if(since===undefined)return {status:"OK",data:result};
       const ingestion_after_since=d.last_ingestion!==null&&d.last_ingestion>since?"OBSERVED":"NOT_OBSERVED";
       return d.since===since&&d.ingestion_after_since===ingestion_after_since?
         {status:"OK",data:{...result,since,ingestion_after_since}}:{status:"UPSTREAM_ERROR"};
     }
     if(id==="asset.tags.read"){
       if(["NOT_OBSERVED","INVALID_INPUT"].includes(v?.status))return {status:v.status};
       const d=v?.data;
       if(v?.status!=="OK"||d?.id!==search.id||!Array.isArray(d.tags)||
          ![...d.tags].every(tag=>typeof tag==="string")||new Set(d.tags).size!==d.tags.length)
         return {status:"UPSTREAM_ERROR"};
       if(search.selected_tenant_id!==undefined){
         if(d.selected_tenant_id!==search.selected_tenant_id||d.tenantid!==search.selected_tenant_id||
           d.execution_authority!=="unverified"||d.completeness!=="unverified"||d.tags.length>100||
           d.tags.some(t=>!t.trim()||Buffer.byteLength(t)>256||/[\x00-\x1f\x7f-\x9f]/u.test(t)))return {status:"UPSTREAM_ERROR"};
         return {status:"OK",data:{id:d.id,tags:[...d.tags],selected_tenant_id:d.selected_tenant_id,
           tenantid:d.tenantid,execution_authority:"unverified",completeness:"unverified"}};
       }
       return {status:"OK",data:{id:d.id,tags:[...d.tags]}};
     }
     if(id==="dashboard.counter.render"){
       if(["NOT_OBSERVED","INVALID_INPUT"].includes(v?.status))return {status:v.status};
       const d=v?.data;
       if(v?.status!=="OK"||d?.chart_id!==search.chart_id||d.dashboard_id!==search.dashboard_id||
          !Number.isSafeInteger(d.value)||d.value<0||d.window_start!==search.start||d.window_end!==search.end)
         return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{chart_id:d.chart_id,dashboard_id:d.dashboard_id,value:d.value,
         window_start:d.window_start,window_end:d.window_end}};
     }
     if(id==="ath.run.history"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data;
       if(v?.status!=="OK"||d?.id!==search.id||d.kind!==search.kind||
          !Number.isSafeInteger(d.start_ts)||d.start_ts<1||!Number.isSafeInteger(d.end_ts)||d.end_ts<d.start_ts||
          !d.stages||Object.getPrototypeOf(d.stages)!==Object.prototype)return {status:"UPSTREAM_ERROR"};
       const stages={};
       for(const stage of ["schedule","check","input","condition","action"]){
         if(!Object.hasOwn(d.stages,stage))continue;
         if(!["success","failure","partial","skipped"].includes(d.stages[stage]))return {status:"UPSTREAM_ERROR"};
         stages[stage]=d.stages[stage];
       }
       if(!Object.keys(stages).length)return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{id:d.id,kind:d.kind,start_ts:d.start_ts,end_ts:d.end_ts,stages}};
     }
     if(["query.saved.test","ath.query.preview"].includes(id)){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data;
       if(v?.status!=="OK"||d?.id!==search.id||d.window_start!==search.start||d.window_end!==search.end||
          !Number.isSafeInteger(d.reported_total)||d.reported_total<0||d.match_observed!==(d.reported_total>0)||
          d.completeness!=="unverified")return {status:"UPSTREAM_ERROR"};
       const preview=id==="ath.query.preview";
       if(preview&&(!Number.isSafeInteger(d.minimum_hits)||d.minimum_hits<1||
          d.threshold_met!==(d.reported_total>=d.minimum_hits)))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{id:search.id,window_start:search.start,window_end:search.end,
         reported_total:d.reported_total,match_observed:d.match_observed,completeness:"unverified",
         ...(preview?{minimum_hits:d.minimum_hits,threshold_met:d.threshold_met}:{})}};
     }
     if(id==="sensor.ids.networks.read"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const data=v?.data;
       const project=network=>{
         if(!["any","private","public","specific"].includes(network?.mode)||!Array.isArray(network.cidrs)||
            (network.mode==="specific"?network.cidrs.length===0:network.cidrs.length!==0)||
            ![...network.cidrs].every(cidr=>typeof cidr==="string"&&/^[0-9.]+(?:\/[0-9]{1,2})?$/.test(cidr)))return null;
         return {mode:network.mode,cidrs:[...network.cidrs]};
       };
       const home=project(data?.networks?.home),external=project(data?.networks?.external);
       if(v?.status!=="OK"||data?.id!==detailId||data.propagation!=="NOT_VERIFIED"||!home||!external)
         return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{id:detailId,networks:{home,external},propagation:"NOT_VERIFIED"}};
     }
     if(id==="sensor.profile.list"){
       const rows=v?.data?.items;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set();
       const text=x=>typeof x==="string"&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       for(const row of rows){
         if(typeof row?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.id)||seen.has(row.id)||
            !text(row.name)||!row.name.trim()||!text(row.type)||
            !Number.isSafeInteger(row.receiver_count)||row.receiver_count<0)return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);items.push({id:row.id,name:row.name,type:row.type,receiver_count:row.receiver_count});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="sensor.profile.assigned"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data,token=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       if(v?.status!=="OK"||d?.engid!==detailId||!token(d.profile_id)||!token(d.policy_group))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{engid:detailId,profile_id:d.profile_id,policy_group:d.policy_group}};
     }
     if(["traffic.application.list","traffic.group.list"].includes(id)){
       const d=v?.data,application=id==="traffic.application.list";
       if(v?.status!=="OK"||d?.completeness!=="unverified"||!Array.isArray(d.items))return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set(),token=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
       const text=value=>typeof value==="string"&&!!value.trim()&&Buffer.byteLength(value)<=256&&
         !/[\x00-\x1f\x7f-\x9f]/u.test(value);
       for(const row of d.items){
         if(!token(row?.id)||seen.has(row.id)||!token(row.cust_id)||row.cust_id==="all-tenants"||
            (search&&row.cust_id!==search.cust_id)||!text(row.name)||
            (typeof row.assigned!=="boolean"&&(application||row.assigned!==null))||
            (application?(!Number.isSafeInteger(row.app_id)||row.app_id<1||!["http","https","tcp","udp","any"].includes(row.proto)):
              (!Number.isSafeInteger(row.app_count)||row.app_count<0)))return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);
         items.push({id:row.id,cust_id:row.cust_id,name:row.name,assigned:row.assigned,
           ...(application?{app_id:row.app_id,proto:row.proto}:{app_count:row.app_count})});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(["watchlist.list","watchlist.detail"].includes(id)){
       if(detailId&&v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data;
       if(v?.status!=="OK"||(detailId?d?.id!==detailId:d?.completeness!=="unverified"||!Array.isArray(d.items)))
         return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set();
       for(const row of detailId?[d]:d.items){
         if(typeof row?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.id)||seen.has(row.id)||
            typeof row.name!=="string"||!row.name.trim()||Buffer.byteLength(row.name)>256||
            /[\x00-\x1f\x7f-\x9f]/u.test(row.name)||!["number","string","ip","date"].includes(row.type)||
            !Number.isSafeInteger(row.value_count)||row.value_count<0||row.value_count>2000)
           return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);
         items.push({id:row.id,name:row.name,type:row.type,value_count:row.value_count});
       }
       return {status:"OK",data:detailId?items[0]:{items,completeness:"unverified"}};
     }
     if(id==="dashboard.custom.list"){
       const d=v?.data;
       if(v?.status!=="OK"||d?.completeness!=="unverified"||!Array.isArray(d.items))return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set();
       for(const row of d.items){
         if(typeof row?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(row.id)||seen.has(row.id)||
            typeof row.name!=="string"||!row.name.trim()||Buffer.byteLength(row.name)>256||
            /[\x00-\x1f\x7f-\x9f]/u.test(row.name))return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);
         items.push({id:row.id,name:row.name});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="dashboard.custom.detail"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data;
       if(v?.status!=="OK"||d?.id!==detailId||typeof d.name!=="string"||!d.name.trim()||Buffer.byteLength(d.name)>256||
          /[\x00-\x1f\x7f-\x9f]/u.test(d.name)||!Number.isSafeInteger(d.chart_count)||d.chart_count<0||
          !["classic","v2"].includes(d.layout))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{id:detailId,name:d.name,chart_count:d.chart_count,layout:d.layout}};
     }
     if(id==="ids.custom.exists")return v?.status==="OK"&&typeof v.data?.exists==="boolean"?{status:"OK",data:{exists:v.data.exists}}:{status:"UPSTREAM_ERROR"};
     if(id==="data.enrichment"){
       if(enrichmentSelector?.cidr){
         if(v?.status!=="OK"||v.data?.cidr!==enrichmentSelector.cidr||typeof v.data.range_saved!=="boolean")
           return {status:"UPSTREAM_ERROR"};
         return {status:"OK",data:{cidr:enrichmentSelector.cidr,range_saved:v.data.range_saved}};
       }
       if(enrichmentSelector?.ip){
         const ip=enrichmentSelector.ip,point=v?.data?.override;
         if(v?.status!=="OK"||v.data?.ip!==ip)return {status:"UPSTREAM_ERROR"};
         if(point===null)return {status:"OK",data:{ip,override:null}};
         if(!Number.isFinite(point?.latitude)||Math.abs(point.latitude)>90||
            !Number.isFinite(point.longitude)||Math.abs(point.longitude)>180)return {status:"UPSTREAM_ERROR"};
         const labels={};
         for(const field of ["countryName","countryCode","city","region"]){
           const value=point[field];
           if(typeof value!=="string"||Buffer.byteLength(value)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value))return {status:"UPSTREAM_ERROR"};
           labels[field]=value;
         }
         return {status:"OK",data:{ip,override:{latitude:point.latitude,longitude:point.longitude,...labels}}};
       }
       const rows=v?.data?.items,types=enrichmentType?[enrichmentType]:["dns_tracking","private_ip_ranges","custom_geo"];
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows)||rows.length!==types.length)return {status:"UPSTREAM_ERROR"};
       const items=[];
       for(let i=0;i<types.length;i++){
         const row=rows[i];
         if(row?.type!==types[i]||!Number.isSafeInteger(row.configuration_rows)||row.configuration_rows<0||row.configuration_rows>100)return {status:"UPSTREAM_ERROR"};
         items.push({type:types[i],configuration_rows:row.configuration_rows});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="alert.list"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       if(v?.status!=="OK"||!socReadHandlers["internal.soc.selected_alerts"].checkResult(search,v.data))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:structuredClone(v.data)};
     }
     if(id==="alert.detail"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data;
       if(v?.status!=="OK"||d?.id!==search.id||d.index!==search.index||
          !Number.isSafeInteger(d.timestamp)||d.timestamp<0)return {status:"UPSTREAM_ERROR"};
       if(search.selected_tenant_id&&(d.selected_tenant_id!==search.selected_tenant_id||d.tenantid!==search.selected_tenant_id||
          d.execution_authority!=="unverified"||Reflect.ownKeys(d).some(k=>!["id","index","timestamp","score","severity","selected_tenant_id","tenantid","execution_authority",...(search.include_source===true?["source","source_fidelity","original_event"]:["facts"])].includes(k))||
          !socReadHandlers["internal.soc.selected_alert"].checkResult(search,d)))
         return {status:"UPSTREAM_ERROR"};
       const data={id:search.id,index:search.index,timestamp:d.timestamp,...(search.selected_tenant_id?{selected_tenant_id:search.selected_tenant_id,tenantid:d.tenantid,execution_authority:"unverified"}:{}),
         ...(search.include_source===true?{source:d.source,source_fidelity:d.source_fidelity,...(Object.hasOwn(d,"original_event")?{original_event:d.original_event}:{})}:Object.hasOwn(d,"facts")?{facts:structuredClone(d.facts)}:{})};
       for(const field of ["score","severity"]){
         if(!Object.hasOwn(d,field))continue;
         const n=d[field];
         if(!Number.isFinite(n)||Math.abs(n)>Number.MAX_SAFE_INTEGER)return {status:"UPSTREAM_ERROR"};
         data[field]=n;
       }
       return {status:"OK",data};
     }
     if(id==="event.count_by_minute"){
       const d=v?.data,step=60000,first=Math.floor(search.start/step)*step,last=Math.floor(search.end/step)*step;
       if(v?.status!=="OK"||d?.window_start!==search.start||d.window_end!==search.end||d.completeness!=="unverified"||
          !Array.isArray(d.items)||d.items.length>(last-first)/step+1)return {status:"UPSTREAM_ERROR"};
       const items=[];
       let previous=first-step;
       for(const row of d.items){
         if(!Number.isSafeInteger(row?.minute_start)||row.minute_start<=previous||row.minute_start>last||row.minute_start%step!==0||
            !Number.isSafeInteger(row.event_count)||row.event_count<1)return {status:"UPSTREAM_ERROR"};
         previous=row.minute_start;
         items.push({minute_start:row.minute_start,event_count:row.event_count});
       }
       return {status:"OK",data:{items,window_start:search.start,window_end:search.end,completeness:"unverified"}};
     }
     if(["event.recent","event.search"].includes(id)){
       const d=v?.data,start=d?.window_start,end=d?.window_end;
       if(search?.selected_tenant_id&&v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       if(search?.selected_tenant_id&&(d?.selected_tenant_id!==search.selected_tenant_id||d.execution_authority!=="unverified"||
          Reflect.ownKeys(d).length!==9))return {status:"UPSTREAM_ERROR"};
       if(v?.status!=="OK"||d?.completeness!=="unverified"||!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||(search?(start!==search.start||end!==search.end||d.offset!==search.offset||d.limit!==search.limit||d.pagination!=="unstable_snapshot"):end-start!==15*60*1000)||
         !Array.isArray(d.items)||d.items.length>(search?.limit??50))return {status:"UPSTREAM_ERROR"};
       const items=[],text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       for(const row of d.items){
         if(!row||!Number.isSafeInteger(row.timestamp)||row.timestamp<start||row.timestamp>end)return {status:"UPSTREAM_ERROR"};
         if(search&&Object.hasOwn(search,"min_score")&&(!Number.isFinite(row.score)||row.score<search.min_score))return {status:"UPSTREAM_ERROR"};
         if(search?.selected_tenant_id&&(row.tenantid!==search.selected_tenant_id||
           Reflect.ownKeys(row).some(k=>!["timestamp","tenantid","event_name","event_type","score","severity","alert"].includes(k))))return {status:"UPSTREAM_ERROR"};
         const out={timestamp:row.timestamp,...(search?.selected_tenant_id?{tenantid:row.tenantid}:{})};
         if(search&&Object.hasOwn(row,"alert")){
           const {alert}=row;
           if(!alert||(search.selected_tenant_id?!validSerReference(alert.id,alert.index):typeof alert.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/u.test(alert.id)||
              typeof alert.index!=="string"||!/^aella-ser-[a-z0-9_.-]{1,123}$/u.test(alert.index)))return {status:"UPSTREAM_ERROR"};
           out.alert={id:alert.id,index:alert.index};
         }
         for(const key of ["event_name","event_type","score","severity"]){
           if(!Object.hasOwn(row,key))continue;
           if((key==="event_name"||key==="event_type")?!text(row[key]):!Number.isFinite(row[key])||Math.abs(row[key])>Number.MAX_SAFE_INTEGER)return {status:"UPSTREAM_ERROR"};
           out[key]=row[key];
         }
         items.push(out);
       }
       return {status:"OK",data:{items,window_start:start,window_end:end,...(search?{offset:search.offset,limit:search.limit,pagination:"unstable_snapshot"}:{}),completeness:"unverified",
         ...(search?.selected_tenant_id?{selected_tenant_id:search.selected_tenant_id,execution_authority:"unverified"}:{})}};
     }
     if(["query.saved.list","query.saved.detail","alert.watcher.list","alert.watcher.detail"].includes(id)){
       const watcher=["alert.watcher.list","alert.watcher.detail"].includes(id);
       if(detailId&&v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       if(detailId&&(v?.status!=="OK"||v.data?.id!==detailId))return {status:"UPSTREAM_ERROR"};
       const rows=detailId?[v.data]:v?.data?.items,text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       if(v?.status!=="OK"||(!detailId&&v.data?.completeness!=="unverified")||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set();
       for(const row of rows){
         if(!row||!text(row.id)||!text(row.name)||seen.has(row.id)||(watcher&&typeof row.active!=="boolean"))return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);items.push({id:row.id,name:row.name,...(watcher?{active:row.active}:{})});
       }
       return {status:"OK",data:detailId?items[0]:{items,completeness:"unverified"}};
     }
     if(id==="alert.view_filter.list"){
       const rows=v?.data?.items;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
       const text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       const seen=new Set(),items=[];
       for(const row of rows){
         if(!row||!text(row._id)||!text(row.name)||!text(row.context)||seen.has(row._id))return {status:"UPSTREAM_ERROR"};
         seen.add(row._id);items.push({_id:row._id,name:row.name,context:row.context});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="ingestion.port.list"){
       const rows=v?.data?.items;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
       const items=[];
       for(const row of rows){
         if(![514,6514,443].includes(row?.ingestion_port)||!Number.isSafeInteger(row.parser_port)||
            typeof row.tls!=="boolean"||typeof row.udp!=="boolean")return {status:"UPSTREAM_ERROR"};
         items.push({ingestion_port:row.ingestion_port,parser_port:row.parser_port,tls:row.tls,udp:row.udp});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="receiver.list"||detailId){
       if(detailId&&v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       if(detailId&&(v?.status!=="OK"||v.data?.id!==detailId))return {status:"UPSTREAM_ERROR"};
       const rows=detailId?[v.data]:v?.data?.items;
       if(v?.status!=="OK"||(!detailId&&v.data?.completeness!=="unverified")||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set();
       const text=value=>typeof value==="string"&&value.length>0&&Buffer.byteLength(value)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
       for(const row of rows){
         if(!row||!text(row.id)||seen.has(row.id)||!text(row.name)||!text(row.type))return {status:"UPSTREAM_ERROR"};
         seen.add(row.id);
         const item={id:row.id,name:row.name,type:row.type};
         if(Object.hasOwn(row,"connection_status")){
           if(!text(row.connection_status))return {status:"UPSTREAM_ERROR"};
           item.connection_status=row.connection_status;
         }
         items.push(item);
       }
       return {status:"OK",data:detailId?items[0]:{items,completeness:"unverified"}};
     }
     if(id==="system.notification.settings"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       if(v?.status!=="OK")return {status:"UPSTREAM_ERROR"};
       const out={};
       for(const flag of ["use_recipient","license_expired","dp_disk_space_usage","license_expiring","exceeds_license_limit"]){
         if(typeof v.data?.[flag]!=="boolean")return {status:"UPSTREAM_ERROR"};
         out[flag]=v.data[flag];
       }
       return {status:"OK",data:out};
     }
     if(id==="system.dhcp_lease_period"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       return v?.status==="OK"&&Number.isFinite(v.data?.val_num)?{status:"OK",data:{val_num:v.data.val_num}}:{status:"UPSTREAM_ERROR"};
     }
     if(id==="storage.external.list"){
       const rows=v?.data?.items;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows))return {status:"UPSTREAM_ERROR"};
       const items=[];
       const text=value=>typeof value==="string"&&value.length>0&&Buffer.byteLength(value)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
       for(const row of rows){
         if(!row||!text(row.name)||!["br","ie","cs"].includes(row.mode)||
            !["nfs","s3","scp","azure","oci","general_s3"].includes(row.type))return {status:"UPSTREAM_ERROR"};
         const item={name:row.name,type:row.type,mode:row.mode};
         if(Object.hasOwn(row,"status")){
           if(!text(row.status))return {status:"UPSTREAM_ERROR"};
           item.status=row.status;
         }
         for(const key of ["disk_free_in_bytes","disk_used_in_bytes","disk_used_in_percent"]){
           if(!Object.hasOwn(row,key))continue;
           const value=row[key];
           if(!Number.isFinite(value)||value< -1||(key==="disk_used_in_percent"?value>100:!Number.isSafeInteger(value)))return {status:"UPSTREAM_ERROR"};
           item[key]=value;
         }
         items.push(item);
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="system.cluster_health"){
       const d=v?.data;
       if(v?.status!=="OK"||d?.completeness!=="unverified"||![d.connected,d.disconnected].every(n=>Number.isSafeInteger(n)&&n>=0))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{connected:d.connected,disconnected:d.disconnected,completeness:"unverified"}};
     }
     if(id==="license.overview"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data,states=["valid","expiring","expired","stopped"];
       const count=value=>Number.isSafeInteger(value)&&value>=0;
       if(v?.status!=="OK"||!states.includes(d?.platform_status)||
          !["free_tier","qa","trial","production"].includes(d.edition)||
          (d.expiration!==null&&!Number.isSafeInteger(d.expiration))||
          (d.purchased_sensors!==null&&!count(d.purchased_sensors)))return {status:"UPSTREAM_ERROR"};
       const keys=[...states,"unknown"],counts=d.add_on_status_counts;
       if(!counts||!keys.every(key=>count(counts[key])))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{platform_status:d.platform_status,edition:d.edition,expiration:d.expiration,
         purchased_sensors:d.purchased_sensors,add_on_status_counts:Object.fromEntries(keys.map(key=>[key,counts[key]]))}};
     }
     if(id==="license.phishing_usage"){
       const total=v?.data?.total_usage,enabled=v?.data?.enabled_tenant_count;
       if(v?.status!=="OK"||!Number.isSafeInteger(total)||total<0||!Number.isSafeInteger(enabled)||enabled<0)return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{total_usage:total,enabled_tenant_count:enabled}};
     }
     if(id==="sensor.profile.template.default"){
       if(v?.status==="NOT_OBSERVED")return {status:"NOT_OBSERVED"};
       const d=v?.data,text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       if(v?.status!=="OK"||![d?.version,d?.release,d?.volume_level].every(text))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{version:d.version,release:d.release,volume_level:d.volume_level}};
     }
     if(id==="sensor.profile.defaults"){
       const size=v?.data?.mt_max_file_size;
       return v?.status==="OK"&&Number.isSafeInteger(size)&&size>=0?{status:"OK",data:{mt_max_file_size:size}}:{status:"UPSTREAM_ERROR"};
     }
     if(id==="user.preferences"){
       const d=v?.data,text=(x,max)=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=max&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       if(v?.status!=="OK"||!d||!text(d.timezone,128)||!text(d.language,32)||
         typeof d.use24HourTime!=="boolean"||![0,1].includes(d.startOfWeek))return {status:"UPSTREAM_ERROR"};
       return {status:"OK",data:{timezone:d.timezone,language:d.language,use24HourTime:d.use24HourTime,startOfWeek:d.startOfWeek}};
     }
     if(id==="sensor.record"){
       const rows=v?.data?.items;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows)||rows.length>500)return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set();
       for(const row of rows){
         if(!row||typeof row.engid!=="string"||! /^[A-Za-z0-9_.:-]{1,128}$/.test(row.engid)||seen.has(row.engid)||
           !Number.isSafeInteger(row.observed_records)||row.observed_records<0)return {status:"UPSTREAM_ERROR"};
         seen.add(row.engid);items.push({engid:row.engid,observed_records:row.observed_records});
       }
       return {status:"OK",data:{items,completeness:"unverified"}};
     }
     if(id==="detection.list"){
       const rows=v?.data?.items,total=v?.data?.reported_total;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows)||rows.length>50||!Number.isSafeInteger(total)||total<rows.length)return {status:"UPSTREAM_ERROR"};
       const items=[],seen=new Set(),text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
       for(const row of rows){
         if(!row||typeof row.detection_id!=="string"||! /^[A-Za-z0-9_.:-]{1,128}$/.test(row.detection_id)||seen.has(row.detection_id)||
           !text(row.name)||!["Ready","Disabled","Error"].includes(row.status)||!["RULE","3rd party"].includes(row.type))return {status:"UPSTREAM_ERROR"};
         seen.add(row.detection_id);items.push({detection_id:row.detection_id,name:row.name,status:row.status,type:row.type});
       }
       return {status:"OK",data:{items,reported_total:total,completeness:"unverified"}};
     }
     if(["case.list","report.config.list"].includes(id)){
       const isCase=id==="case.list",rows=v?.data?.items,total=v?.data?.reported_total;
       if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(rows)||rows.length>(isCase?50:100)||!Number.isSafeInteger(total)||total<rows.length)return {status:"UPSTREAM_ERROR"};
       const text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x),ident=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
       const items=[],seen=new Set();
       for(const row of rows){
         if(!row||typeof row!=="object"||Array.isArray(row)||!text(row.name))return {status:"UPSTREAM_ERROR"};
         if(isCase){
           if(!ident(row._id)||seen.has(row._id)||!["Escalated","New","In Progress","Resolved","Cancelled"].includes(row.status)||
             !["Low","Medium","High","Critical"].includes(row.severity)||!Number.isFinite(row.score)||
             Math.abs(row.score)>Number.MAX_SAFE_INTEGER||!Number.isSafeInteger(row.created_at)||row.created_at<0)return {status:"UPSTREAM_ERROR"};
           seen.add(row._id);items.push({_id:row._id,name:row.name,status:row.status,severity:row.severity,score:row.score,created_at:row.created_at});
         }else{
           const out={name:row.name};
           if(Object.hasOwn(row,"_id")){if(!ident(row._id)||seen.has(row._id))return {status:"UPSTREAM_ERROR"};seen.add(row._id);out._id=row._id;}
           for(const key of ["processing_status","version"]){
             if(!Object.hasOwn(row,key))continue;
             if(!text(row[key]))return {status:"UPSTREAM_ERROR"};out[key]=row[key];
           }
           items.push(out);
         }
       }
       return {status:"OK",data:{items,reported_total:total,completeness:"unverified"}};
     }
     if(v?.status!=="OK"||v.data?.completeness!=="unverified"||!Array.isArray(v.data.items)||v.data.items.length>100)return {status:"UPSTREAM_ERROR"};
     const items=[],seen=new Set(),text=x=>typeof x==="string"&&x.length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
     for(const row of v.data.items){
       if(!row||typeof row!=="object"||Array.isArray(row))return {status:"UPSTREAM_ERROR"};
       if(id==="parser.list"){
         if(!text(row.parser_name)||!Number.isSafeInteger(row.port)||row.port<1||row.port>65535)return {status:"UPSTREAM_ERROR"};
         items.push({parser_name:row.parser_name,port:row.port});
       }else{
         if(typeof row._id!=="string"||! /^[A-Za-z0-9_-]{1,128}$/.test(row._id)||!text(row.name)||seen.has(row._id))return {status:"UPSTREAM_ERROR"};
         const out={_id:row._id,name:row.name};seen.add(row._id);
         for(const key of ["category","type","is_collect","is_respond"]){
           if(!Object.hasOwn(row,key))continue;
           if((key==="category"||key==="type")?!text(row[key]):typeof row[key]!=="boolean")return {status:"UPSTREAM_ERROR"};
           out[key]=row[key];
         }
         items.push(out);
       }
     }
     return {status:"OK",data:{items,completeness:"unverified"}};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 // Private lab acceptance only; caller supplies admin-discovered references
 // in the same process, not model parameters or a public tool.
 async function inspectRoleCandidate(targets=null){
   if(typeof proof.inspectRole!=="function")return {status:"UNVERIFIED_OPERATION"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const value=await proof.inspectRole(expected,binding,targets);
     if(value?.report?.binding_invalid===true||value?.report?.authenticated===false){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(value?.report?.authenticated!==true)return {status:"UPSTREAM_ERROR"};
     return {status:"OK",report:value.report,targets:value.targets??null};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 // Explicit lab-only chart acceptance adapter. The private coordinator
 // supplies fixed action names and native-discovered object references.
 async function inspectChartCandidate(action,custId,target,baseline){
   const write=["validate","change","deny","restore"].includes(action);
   if(typeof proof.inspectChart!=="function"||!["discover","read","validate","change","deny","restore"].includes(action))return {status:"UNVERIFIED_OPERATION"};
   let dispatched=false;
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     dispatched=true;
     const value=await proof.inspectChart(expected,binding,action,custId,target,baseline);
     if(value?.status==="AUTH_REQUIRED"||value?.status==="ROLE_MISMATCH"){invalid=true;return {status:value.status};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:write?"OUTCOME_UNKNOWN":"AUTH_REQUIRED"};
     return value;
   }catch{return {status:write&&dispatched?"OUTCOME_UNKNOWN":invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 async function updateDhcpLeaseCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !Object.hasOwn(parameters,"expected")||!Object.hasOwn(parameters,"value"))return {status:"INVALID_INPUT"};
   const {expected:previous,value}=parameters;
   if(!Number.isFinite(previous)||!Number.isFinite(value))return {status:"INVALID_INPUT"};
   return dispatchWrite("updateDhcpLease",{expected:previous,value},previous===value,
     result=>result?.val_num===value?{val_num:value}:null);
 }
 async function renameSavedQueryCandidate(parameters){
   const validName=x=>typeof x==="string"&&/^[A-Za-z0-9_. -]+$/.test(x)&&x.trim().length>0&&Buffer.byteLength(x)<=256;
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==3||
      !["id","expected","name"].every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected:previous,name:desired}=parameters;
   if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!validName(previous)||!validName(desired))return {status:"INVALID_INPUT"};
   const expectedName=previous.trim(),name=desired.trim();
   return dispatchWrite("renameSavedQuery",{id,expected:expectedName,name},expectedName===name,
     result=>result?.id===id&&result.name===name?{id,name}:null);
 }
 async function createSavedQueryCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !Object.hasOwn(parameters,"name")||!Object.hasOwn(parameters,"event_type"))return {status:"INVALID_INPUT"};
   const {name:requestedName,event_type}=parameters;
   if(typeof requestedName!=="string"||!/^[A-Za-z0-9_. -]{1,256}$/.test(requestedName)||!requestedName.trim()||
      typeof event_type!=="string"||!event_type.trim()||Buffer.byteLength(event_type)>256||/[\x00-\x1f\x7f-\x9f]/u.test(event_type))return {status:"INVALID_INPUT"};
   const name=requestedName.trim();
   return dispatchWrite("createSavedQuery",{name,event_type},false,result=>{
     const id=result?.id;
     return typeof id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(id)&&result.name===name?{id,name}:null;
   });
 }
 async function renameDashboardCandidate(parameters){
   const keys=["id","expected_name","name"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,expected_name,name}=parameters,targetName=name.trim();
   return dispatchWrite("renameDashboard",{id,expected_name,name},targetName===expected_name,result=>
      result?.id===id&&result.name===targetName?{id,name:targetName}:null);
 }
 async function createDashboardCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).some(key=>!["name","chart","charts","layout"].includes(key))||
      !Object.hasOwn(parameters,"name"))return {status:"INVALID_INPUT"};
   const requestedName=parameters.name;
   if(typeof requestedName!=="string"||!/^[\p{L}\p{N}_ .():&/\-]+$/u.test(requestedName)||
      !requestedName.trim()||Buffer.byteLength(requestedName)>256)return {status:"INVALID_INPUT"};
   const name=requestedName.trim();
   const input={name};
   const hasChart=Object.hasOwn(parameters,"chart"),hasCharts=Object.hasOwn(parameters,"charts");
   if(hasChart&&hasCharts)return {status:"INVALID_INPUT"};
   const charts=hasCharts?parameters.charts:hasChart?[parameters.chart]:[];
   if(!Array.isArray(charts))return {status:"INVALID_INPUT"};
   const layout=Object.hasOwn(parameters,"layout")?parameters.layout:"classic";
   if(layout!=="classic"&&layout!=="v2")return {status:"INVALID_INPUT"};
   const snapshots=[],seen=new Set();
   const positions=["col_start","col_end","row_start","row_end"],densities=["12","16","24"];
   for(const chart of charts){
     if(!chart||Object.getPrototypeOf(chart)!==Object.prototype||
        !Object.hasOwn(chart,"id")||typeof chart.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(chart.id)||seen.has(chart.id))return {status:"INVALID_INPUT"};
     if(layout==="classic"){
       if(Reflect.ownKeys(chart).length!==5||
          !positions.every(k=>Object.hasOwn(chart,k)&&Number.isSafeInteger(chart[k])&&chart[k]>=0)||
          chart.col_end<=chart.col_start||chart.row_end<=chart.row_start)return {status:"INVALID_INPUT"};
       snapshots.push(Object.freeze({id:chart.id,col_start:chart.col_start,col_end:chart.col_end,row_start:chart.row_start,row_end:chart.row_end}));
     }else{
       const grids=chart.density_layouts;
       if(Reflect.ownKeys(chart).length!==2||!Object.hasOwn(chart,"density_layouts")||!grids||
          Object.getPrototypeOf(grids)!==Object.prototype||Reflect.ownKeys(grids).length!==densities.length)return {status:"INVALID_INPUT"};
       const density_layouts={};
       for(const width of densities){
         const grid=Object.hasOwn(grids,width)?grids[width]:null;
         if(!grid||Object.getPrototypeOf(grid)!==Object.prototype||Reflect.ownKeys(grid).length!==4||
            !["x","y","w","h"].every(k=>Object.hasOwn(grid,k)&&Number.isSafeInteger(grid[k]))||
            grid.x<0||grid.y<0||grid.w<=0||grid.h<=0||grid.x+grid.w>Number(width))return {status:"INVALID_INPUT"};
         density_layouts[width]=Object.freeze({x:grid.x,y:grid.y,w:grid.w,h:grid.h});
       }
       snapshots.push(Object.freeze({id:chart.id,density_layouts:Object.freeze(density_layouts)}));
     }
     seen.add(chart.id);
   }
   if(hasChart)input.chart=snapshots[0];
   if(hasCharts)input.charts=Object.freeze(snapshots);
   if(Object.hasOwn(parameters,"layout"))input.layout=layout;
   return dispatchWrite("createDashboard",input,false,result=>{
     const id=result?.id;
     return typeof id==="string"&&/^[a-f0-9]{32}$/.test(id)&&result.name===name?{id,name}:null;
   });
 }
 async function moveDashboardChartCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype)return {status:"INVALID_INPUT"};
   const hasDensity=Object.hasOwn(parameters,"density"),density=hasDensity?parameters.density:null;
   if(hasDensity&&![12,16,24].includes(density))return {status:"INVALID_INPUT"};
   const keys=hasDensity?["x","y","w","h"]:["col_start","col_end","row_start","row_end"];
   const validId=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
   const validPlacement=x=>x&&Object.getPrototypeOf(x)===Object.prototype&&Reflect.ownKeys(x).length===keys.length&&
     keys.every(k=>Object.hasOwn(x,k)&&Number.isSafeInteger(x[k])&&x[k]>=0)&&(hasDensity?
       x.w>0&&x.h>0&&x.x+x.w<=density:x.col_end>x.col_start&&x.row_end>x.row_start);
   if(Reflect.ownKeys(parameters).length!==(hasDensity?5:4)||
      !["id","chart_id","expected","placement"].every(k=>Object.hasOwn(parameters,k)))return {status:"INVALID_INPUT"};
   const {id,chart_id,expected,placement}=parameters;
   if(!validId(id)||!validId(chart_id)||!validPlacement(expected)||!validPlacement(placement))return {status:"INVALID_INPUT"};
   const before=Object.freeze({...expected}),after=Object.freeze({...placement});
   const unchanged=keys.every(key=>before[key]===after[key]);
   const layout=hasDensity?{density}:{};
   return dispatchWrite("moveDashboardChart",{id,chart_id,expected:before,placement:after,...layout},unchanged,result=>{
     if(result?.id!==id||result.chart_id!==chart_id||result.density!==layout.density||
        !keys.every(key=>result.placement?.[key]===after[key]))return null;
     return {id,chart_id,placement:after,...layout};
   });
 }
 async function createCounterChartCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !["title","filter_by_event_status"].every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {title,filter_by_event_status}=parameters;
   return dispatchWrite("createCounterChart",{title,filter_by_event_status},false,result=>
     typeof result?.id==="string"&&/^counter_[a-f0-9]{32}$/.test(result.id)&&result.title===title&&result.chart_type==="counter"?
       {id:result.id,title,chart_type:"counter"}:null);
 }
 async function createTextChartCandidate(parameters){
   const plain=(v,max)=>typeof v==="string"&&v.trim().length>0&&Buffer.byteLength(v)<=max&&
     !/[<>&\x00-\x08\x0b-\x1f\x7f-\x9f]/u.test(v);
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !Object.hasOwn(parameters,"title")||!Object.hasOwn(parameters,"text"))return {status:"INVALID_INPUT"};
   const {title,text}=parameters;
   if(!plain(title,256)||!plain(text,262144)||/[\r\n]/u.test(title))return {status:"INVALID_INPUT"};
   return dispatchWrite("createTextChart",{title,text},false,result=>{
     const id=result?.id;
     return typeof id==="string"&&/^[a-f0-9]{32}$/.test(id)&&result.title===title?{id,title}:null;
   });
 }
 function cloneViewFilterCandidate(parameters){return writeViewFilter(parameters,false);}
 function renameViewFilterCandidate(parameters){return writeViewFilter(parameters,true);}
 async function writeViewFilter(parameters,rename){
   const text=x=>typeof x==="string"&&x.trim().length>0&&Buffer.byteLength(x)<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(x);
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==(rename?3:2)||
      !Object.hasOwn(parameters,"id")||!Object.hasOwn(parameters,"name"))return {status:"INVALID_INPUT"};
   const {id,name,expected:previous}=parameters;
   if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!text(name)||(rename&&(!Object.hasOwn(parameters,"expected")||!text(previous))))return {status:"INVALID_INPUT"};
   return dispatchWrite(rename?"renameViewFilter":"cloneViewFilter",{id,name,...(rename?{expected:previous}:{})},rename&&previous===name,result=>{
     const createdId=result?.id;
     return typeof createdId==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(createdId)&&(rename?createdId===id:createdId!==id)&&
       result.name===name&&text(result.context)?{id:createdId,name,context:result.context}:null;
   });
 }
 function createAthDefinitionCandidate(parameters){return writeAthDefinition(parameters,false);}
 async function runAthManualCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !["id","expected_name"].every(key=>Object.hasOwn(parameters,key))||
      typeof parameters.id!=="string"||typeof parameters.expected_name!=="string")return {status:"INVALID_INPUT"};
   const {id,expected_name}=parameters;
   return dispatchWrite("runAthManual",{id,expected_name},false,result=>{
     const {kind,start_ts,end_ts,stages,history}=result??{};
     const allowedStages=["schedule","check","input","condition","action"];
     if(result?.id!==id||kind!=="manual"||history!=="ADVANCED"||
        !Number.isSafeInteger(start_ts)||start_ts<1||!Number.isSafeInteger(end_ts)||end_ts<start_ts||
        !stages||Object.getPrototypeOf(stages)!==Object.prototype||!Object.keys(stages).length||
        !Reflect.ownKeys(stages).every(key=>allowedStages.includes(key)&&["success","failure","partial","skipped"].includes(stages[key])))
       return null;
     return {id,kind,start_ts,end_ts,stages:{...stages},history};
   });
 }
 function updateAthScheduleCandidate(parameters){return writeAthDefinition(parameters,true);}
 async function writeAthDefinition(parameters,schedule){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==(schedule?6:4)||
      !["name","query_id","interval_minutes","minimum_hits"].every(k=>Object.hasOwn(parameters,k)))return {status:"INVALID_INPUT"};
   const {name,query_id,interval_minutes,minimum_hits}=parameters;
   if(typeof name!=="string"||!name.trim()||Buffer.byteLength(name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(name)||
      typeof query_id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(query_id)||
      !Number.isSafeInteger(interval_minutes)||interval_minutes<1||!Number.isSafeInteger(minimum_hits)||minimum_hits<1)return {status:"INVALID_INPUT"};
   const normalizedName=name.trim();
   const input={name:normalizedName,query_id,interval_minutes,minimum_hits};
   if(schedule){
     const {id,expected_minutes}=parameters;
     if(!Object.hasOwn(parameters,"id")||!Object.hasOwn(parameters,"expected_minutes")||
        typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!Number.isSafeInteger(expected_minutes)||expected_minutes<1)return {status:"INVALID_INPUT"};
     Object.assign(input,{id,expected_minutes});
   }
   return dispatchWrite(schedule?"updateAthSchedule":"createAthDefinition",input,schedule&&input.expected_minutes===interval_minutes,result=>{
     const id=result?.id;
     if(schedule&&(id!==input.id||result?.interval_minutes!==interval_minutes))return null;
     return typeof id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(id)&&result.name===normalizedName&&result.active===false?
       {id,name:normalizedName,active:false,...(schedule?{interval_minutes}:{})}:null;
   });
 }
 async function assignSensorProfileCandidate(parameters){
   const validId=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
   const profile=x=>x&&Object.getPrototypeOf(x)===Object.prototype&&Reflect.ownKeys(x).length===2&&
     Object.hasOwn(x,"profile_id")&&Object.hasOwn(x,"policy_group")&&validId(x.profile_id)&&
     typeof x.policy_group==="string"&&x.policy_group.trim().length>0&&Buffer.byteLength(x.policy_group)<=256&&
     !/[\x00-\x1f\x7f-\x9f]/u.test(x.policy_group);
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==3||
      !["id","expected","assignment"].every(k=>Object.hasOwn(parameters,k)))return {status:"INVALID_INPUT"};
   const {id,expected:previous,assignment}=parameters;
   if(!validId(id)||!profile(previous)||!profile(assignment))return {status:"INVALID_INPUT"};
   const expectedProfile=Object.freeze({...previous}),nextProfile=Object.freeze({...assignment});
   const matches=(a,b)=>a?.profile_id===b.profile_id&&a?.policy_group===b.policy_group;
   return dispatchWrite("assignSensorProfile",{id,expected:expectedProfile,assignment:nextProfile},matches(expectedProfile,nextProfile),result=>{
     if(result?.engid!==id||!matches(result,nextProfile)||result.propagation!=="NOT_VERIFIED")return null;
     return {engid:id,...nextProfile,propagation:"NOT_VERIFIED"};
   });
 }
 async function createSensorProfileCandidate(parameters){
   const validId=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !Object.hasOwn(parameters,"name")||!Object.hasOwn(parameters,"receiver_ids"))return {status:"INVALID_INPUT"};
   const {name,receiver_ids}=parameters;
   if(typeof name!=="string"||!/^[A-Za-z0-9 _.():&-]+$/.test(name)||!name.trim()||Buffer.byteLength(name)>256||
      !Array.isArray(receiver_ids)||!receiver_ids.length)return {status:"INVALID_INPUT"};
   const ids=Object.freeze([...receiver_ids]);
   if(!ids.every(validId)||new Set(ids).size!==ids.length)return {status:"INVALID_INPUT"};
   return dispatchWrite("createSensorProfile",{name,receiver_ids:ids},false,result=>{
     const stored=result?.receiver_ids;
     if(!validId(result?.id)||result.name!==name||!Array.isArray(stored)||stored.length!==ids.length)return null;
     const savedReceivers=new Set(stored);
     if(savedReceivers.size!==ids.length||!ids.every(id=>savedReceivers.has(id)))return null;
     return {id:result.id,name,receiver_ids:ids};
   });
 }
 async function createWatchlistCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==3||
      !["name","type","values"].every(k=>Object.hasOwn(parameters,k)))return {status:"INVALID_INPUT"};
   const {name,type,values}=parameters;
   if(typeof name!=="string"||!name.trim()||!/^[A-Za-z0-9 _.()-]+$/.test(name)||
      !["number","string","ip","date"].includes(type)||!Array.isArray(values)||!values.length||values.length>2000)
     return {status:"INVALID_INPUT"};
   const entries=Object.freeze([...values]);
   if(new Set(entries).size!==entries.length||!entries.every(value=>type==="number"?Number.isFinite(value):typeof value==="string"&&value.length>0))
     return {status:"INVALID_INPUT"};
   return dispatchWrite("createWatchlist",{name,type,values:entries},false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        result.name!==name||result.type!==type||result.value_count!==entries.length)return null;
     return {id:result.id,name,type,value_count:entries.length};
   });
 }
 async function renameWatchlistCandidate(parameters){
   const validName=value=>typeof value==="string"&&value.trim()&&/^[A-Za-z0-9 _.()-]+$/.test(value);
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==3||
      !["id","expected","name"].every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected,name}=parameters;
   if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!validName(expected)||!validName(name))
     return {status:"INVALID_INPUT"};
   return dispatchWrite("renameWatchlist",{id,expected,name},expected===name,result=>{
     if(result?.id!==id||result.name!==name||!["number","string","ip","date"].includes(result.type)||
        !Number.isSafeInteger(result.value_count)||result.value_count<0)return null;
     return {id,name,type:result.type,value_count:result.value_count};
   });
 }
 async function updateWatchlistValuesCandidate(parameters){
   if(parameters&&Object.getPrototypeOf(parameters)===Object.prototype&&Object.hasOwn(parameters,"mode")){
     // Add or remove listed values; the stored values stay inside the browser and relay.
     if(Reflect.ownKeys(parameters).length!==4||!["id","type","mode","values"].every(key=>Object.hasOwn(parameters,key)))
       return {status:"INVALID_INPUT"};
     const {id,type,mode,values}=parameters;
     if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!["number","string","ip","date"].includes(type)||
        !["add","remove"].includes(mode)||!Array.isArray(values)||!values.length||values.length>2000||new Set(values).size!==values.length||
        !values.every(value=>type==="number"?Number.isFinite(value):typeof value==="string"&&value.length>0))
       return {status:"INVALID_INPUT"};
     const listed=Object.freeze([...values]);
     return dispatchWrite("updateWatchlistValues",{id,type,mode,values:listed},null,result=>{
       if(result?.id!==id||typeof result.name!=="string"||!result.name.trim()||!/^[A-Za-z0-9 _.()-]+$/.test(result.name)||
          result.type!==type||!Number.isSafeInteger(result.value_count)||result.value_count<1||result.value_count>2000||
          (mode==="add"&&result.value_count<listed.length))return null;
       return {id,name:result.name,type,value_count:result.value_count};
     });
   }
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==4||
      !["id","type","expected","values"].every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,type,expected,values}=parameters;
   if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||!["number","string","ip","date"].includes(type))
     return {status:"INVALID_INPUT"};
   const valid=entries=>Array.isArray(entries)&&entries.length>0&&entries.length<=2000&&
     new Set(entries).size===entries.length&&[...entries].every(value=>type==="number"?Number.isFinite(value):typeof value==="string"&&value.length>0);
   if(!valid(expected)||!valid(values))return {status:"INVALID_INPUT"};
   const previous=Object.freeze([...expected]),next=Object.freeze([...values]),previousSet=new Set(previous);
   const unchanged=previous.length===next.length&&next.every(value=>previousSet.has(value));
   return dispatchWrite("updateWatchlistValues",{id,type,expected:previous,values:next},unchanged,result=>{
     if(result?.id!==id||typeof result.name!=="string"||!result.name.trim()||!/^[A-Za-z0-9 _.()-]+$/.test(result.name)||
        result.type!==type||result.value_count!==next.length)return null;
     return {id,name:result.name,type,value_count:next.length};
   });
 }
 async function cloneSensorProfileCandidate(parameters){
   const validId=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !["source_id","name"].every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {source_id,name}=parameters;
   if(!validId(source_id)||typeof name!=="string"||!name.trim()||!/^[A-Za-z0-9 _.():&-]+$/.test(name)||
      Buffer.byteLength(name)>256)return {status:"INVALID_INPUT"};
   return dispatchWrite("cloneSensorProfile",{source_id,name},false,result=>{
     if(!validId(result?.id)||result.id===source_id||result.source_id!==source_id||result.name!==name||
        !Number.isSafeInteger(result.receiver_count)||result.receiver_count<1)return null;
     return {id:result.id,name,source_id,receiver_count:result.receiver_count};
   });
 }
 async function updateReceiverEndpointCandidate(parameters){
   const hasFields=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
     Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
   const endpointKeys=value=>value&&Object.hasOwn(value,"data_analyzer")?["data_analyzer","transport"]:
     ["host","port","transport"];
   if(!hasFields(parameters,["id","expected","endpoint"])||typeof parameters.id!=="string"||
      !hasFields(parameters.endpoint,endpointKeys(parameters.endpoint))||
      !hasFields(parameters.expected,endpointKeys(parameters.expected)))
     return {status:"INVALID_INPUT"};
   const {id}=parameters,endpoint={...parameters.endpoint},expected={...parameters.expected};
   return dispatchWrite("updateReceiverEndpoint",{id,endpoint,expected},null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&hasFields(result.endpoint,endpointKeys(endpoint))&&
     Object.entries(endpoint).every(([key,value])=>result.endpoint[key]===value)?
       {id,endpoint,propagation:"NOT_VERIFIED"}:null);
 }
 async function createReceiverCandidate(parameters){
   const packet=parameters?.type==="packet";
   const managed=parameters?.type==="json"&&Object.hasOwn(parameters,"data_analyzer");
   const keys=["name","type","transport",...(managed?["data_analyzer"]:["host","port"]),
     ...(packet?["engine_id","vxlan1_id"]:[])];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const request={...parameters};
   return dispatchWrite("createReceiver",request,false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        keys.some(key=>result[key]!==request[key]))return null;
     return {id:result.id,...request};
   });
 }
 async function createLogSourceCandidate(p){
   const keys=["addresses","ingestion_port","parser_port","parser_port_name","tls","udp"];
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
      !keys.every(key=>Object.hasOwn(p,key))||!Array.isArray(p.addresses)||!p.addresses.length||
      ![...p.addresses].every(value=>typeof value==="string"&&value.trim()&&!/[\s\x00-\x1f\x7f]/u.test(value))||
      new Set(p.addresses).size!==p.addresses.length||
      ![514,6514,443].includes(p.ingestion_port)||!Number.isInteger(p.parser_port)||p.parser_port<1||p.parser_port>65535||
      typeof p.parser_port_name!=="string"||!p.parser_port_name.trim()||/[\x00-\x1f\x7f]/u.test(p.parser_port_name)||
      typeof p.tls!=="boolean"||typeof p.udp!=="boolean"||
      (p.ingestion_port!==514&&!p.tls)||(p.ingestion_port!==443&&!p.udp))return {status:"INVALID_INPUT"};
   const {addresses,...configuration}=p;
   const request={...configuration,addresses:Object.freeze([...addresses])};
   return dispatchWrite("createLogSource",request,false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        Object.entries(configuration).some(([key,value])=>result[key]!==value)||result.address_count!==request.addresses.length)return null;
     return {id:result.id,...configuration,address_count:request.addresses.length};
   });
 }
 async function enableTipFeedCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !["id","expected_enabled"].every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected_enabled}=parameters;
   return dispatchWrite("enableTipFeed",{id,expected_enabled},expected_enabled,result=>
     result?.id===id&&result.enabled===true&&result.ingestion==="NOT_VERIFIED"?{id,enabled:true,ingestion:"NOT_VERIFIED"}:null);
 }
 async function updateAssetTagsCandidate(parameters){
   const keys=["id","expected","tags"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key))||!Array.isArray(parameters.expected)||!Array.isArray(parameters.tags))
     return {status:"INVALID_INPUT"};
   const {id}=parameters,expected=[...parameters.expected],tags=[...parameters.tags];
   return dispatchWrite("updateAssetTags",{id,expected,tags},null,result=>
     result?.id===id&&Array.isArray(result.tags)&&result.tags.length===tags.length&&
     tags.every((tag,index)=>result.tags[index]===tag)?{id,tags}:null);
 }
 async function updateLogSourceMetadataCandidate(parameters){
   const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
     Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
   const fields=value=>exact(value,["label","tags"])&&Array.isArray(value.tags);
   if(!exact(parameters,["ip","port","expected","metadata"])||!fields(parameters.metadata)||
      (parameters.expected!==null&&!fields(parameters.expected)))return {status:"INVALID_INPUT"};
   const clone=value=>({...value,tags:[...value.tags]});
   const {ip,port}=parameters,metadata=clone(parameters.metadata),expected=parameters.expected===null?null:clone(parameters.expected);
   return dispatchWrite("updateLogSourceMetadata",{ip,port,expected,metadata},null,result=>
     result?.ip===ip&&result.port===port&&result.label===metadata.label&&result.tag_count===metadata.tags.length&&
     result.propagation==="NOT_VERIFIED"?{ip,port,label:result.label,tag_count:result.tag_count,propagation:"NOT_VERIFIED"}:null);
 }
 async function addLogSourceAddressesCandidate(p){
   const keys=["id","expected","addresses"];
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
      !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
      !Array.isArray(p.expected)||!Array.isArray(p.addresses)||
      ![...p.expected,...p.addresses].every(value=>typeof value==="string"))
     return {status:"INVALID_INPUT"};
   const {id}=p,expected=Object.freeze([...p.expected]),addresses=Object.freeze([...p.addresses]);
   return dispatchWrite("addLogSourceAddresses",{id,expected,addresses},null,(result,status)=>{
     const added=result?.added_count;
     if(result?.id!==id||!Number.isSafeInteger(added)||added<0||added>addresses.length||
        (status==="UNCHANGED")!==(added===0)||result.address_count!==expected.length+added)return null;
     return {id,address_count:result.address_count,added_count:added};
   });
 }
 async function updateLogSourceParserCandidate(p){
   const validPort=value=>Number.isInteger(value)&&value>=1&&value<=65535;
   const validName=value=>typeof value==="string"&&value.trim()&&!/[\x00-\x1f\x7f]/u.test(value);
   const keys=["id","expected_port","expected_name","parser_port","parser_port_name"];
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==keys.length||
      !keys.every(key=>Object.hasOwn(p,key))||typeof p.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
      !validPort(p.expected_port)||!validPort(p.parser_port)||!validName(p.expected_name)||!validName(p.parser_port_name))
     return {status:"INVALID_INPUT"};
   const {id,expected_port,expected_name,parser_port,parser_port_name}=p;
   const unchanged=expected_port===parser_port&&expected_name===parser_port_name;
   return dispatchWrite("updateLogSourceParser",{id,expected_port,expected_name,parser_port,parser_port_name},unchanged,result=>{
     if(result?.id!==id||result.parser_port!==parser_port||result.parser_port_name!==parser_port_name)return null;
     return {id,parser_port,parser_port_name};
   });
 }
 async function updateNotificationFlagCandidate(p){
   const flags=["license_expired","dp_disk_space_usage","license_expiring","exceeds_license_limit","use_recipient"];
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==3||
      !["flag","expected","value"].every(key=>Object.hasOwn(p,key))||!flags.includes(p.flag)||
      typeof p.expected!=="boolean"||typeof p.value!=="boolean")return {status:"INVALID_INPUT"};
   const {flag,expected,value}=p;
   return dispatchWrite("updateNotificationFlag",{flag,expected,value},expected===value,result=>
     result?.flag===flag&&result.value===value?{flag,value}:null);
 }
 async function updateNotificationRecipientsCandidate(p){
   const valid=entries=>Array.isArray(entries)&&new Set(entries).size===entries.length&&
     [...entries].every(value=>typeof value==="string"&&/^[^\s,@\x00-\x1f\x7f-\x9f]+@[^\s,@\x00-\x1f\x7f-\x9f]+$/u.test(value));
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==2||
      !["expected","recipients"].every(key=>Object.hasOwn(p,key))||!valid(p.expected)||!valid(p.recipients))
     return {status:"INVALID_INPUT"};
   const expected=Object.freeze([...p.expected]),recipients=Object.freeze([...p.recipients]);
   const unchanged=expected.length===recipients.length&&expected.every((entry,index)=>entry===recipients[index]);
   return dispatchWrite("updateNotificationRecipients",{expected,recipients},unchanged,result=>
     result?.recipient_count===recipients.length?{recipient_count:recipients.length}:null);
 }
 async function addPrivateIpRangesCandidate(p){
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||!Object.hasOwn(p,"cidr")||
      !Array.isArray(p.cidr)||!p.cidr.length||new Set(p.cidr).size!==p.cidr.length||![...p.cidr].every(isPrivateIpCidr))
     return {status:"INVALID_INPUT"};
   const cidr=Object.freeze([...p.cidr]);
   return dispatchWrite("addPrivateIpRanges",{cidr},null,(result,status)=>{
     if(!Number.isSafeInteger(result?.range_count)||!Number.isSafeInteger(result.added_count)||
        result.range_count<cidr.length||result.added_count<0||result.added_count>cidr.length||(status==="UNCHANGED")!==(result.added_count===0))return null;
     return {range_count:result.range_count,added_count:result.added_count};
   });
 }
 async function addDnsTrackingDomainsCandidate(p){
   const validDomain=value=>typeof value==="string"&&value.length>0&&value.replace(/\.$/,"").length<=253&&
     value.replace(/\.$/,"").split(".").every(label=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).length!==1||!Object.hasOwn(p,"domains")||
      !Array.isArray(p.domains)||!p.domains.length||new Set(p.domains).size!==p.domains.length||![...p.domains].every(validDomain))
     return {status:"INVALID_INPUT"};
   const domains=Object.freeze([...p.domains]);
   return dispatchWrite("addDnsTrackingDomains",{domains},null,(result,status)=>{
     if(!Number.isSafeInteger(result?.domain_count)||!Number.isSafeInteger(result.added_count)||
        result.domain_count<domains.length||result.added_count<0||result.added_count>domains.length||
        (status==="UNCHANGED")!==(result.added_count===0))return null;
     return {domain_count:result.domain_count,added_count:result.added_count};
   });
 }
 async function createCustomGeoOverrideCandidate(p){
   const fields=["ip","latitude","longitude","countryName","countryCode","city","region"];
   const ip=value=>{
     if(typeof value!=="string")return false;
     if(/^[0-9a-f:.]+$/i.test(value)&&value.includes(":")){
       try{return new URL("http://["+value+"]/").hostname.length>0;}catch{return false;}
     }
     const parts=value.split(".");
     return parts.length===4&&parts.every(part=>/^\d{1,3}$/.test(part)&&String(Number(part))===part&&Number(part)<=255);
   };
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||Reflect.ownKeys(p).some(key=>!fields.includes(key))||
      !fields.slice(0,3).every(key=>Object.hasOwn(p,key))||!ip(p.ip)||
      !Number.isFinite(p.latitude)||Math.abs(p.latitude)>90||!Number.isFinite(p.longitude)||Math.abs(p.longitude)>180||
      fields.slice(3).some(key=>Object.hasOwn(p,key)&&(typeof p[key]!=="string"||/[\x00-\x1f\x7f]/u.test(p[key]))))return {status:"INVALID_INPUT"};
   const {ip:address,latitude,longitude}=p;
   return dispatchWrite("createCustomGeoOverride",{...p},false,result=>
     result?.ip===address&&result.latitude===latitude&&result.longitude===longitude?{ip:address,latitude,longitude}:null);
 }
 async function updateCustomGeoCoordinatesCandidate(p){
   const ip=value=>{
     if(typeof value!=="string")return false;
     if(/^[0-9a-f:.]+$/i.test(value)&&value.includes(":")){
       try{return new URL("http://["+value+"]/").hostname.length>0;}catch{return false;}
     }
     const parts=value.split(".");
     return parts.length===4&&parts.every(part=>/^\d{1,3}$/.test(part)&&String(Number(part))===part&&Number(part)<=255);
   };
   const keys=["ip","latitude","longitude","expected_latitude","expected_longitude"];
   if(!p||Object.getPrototypeOf(p)!==Object.prototype||
      Reflect.ownKeys(p).some(key=>![...keys,"labels","expected_labels"].includes(key))||
      !keys.every(key=>Object.hasOwn(p,key))||!ip(p.ip)||
      ![p.latitude,p.expected_latitude].every(v=>Number.isFinite(v)&&Math.abs(v)<=90)||
      ![p.longitude,p.expected_longitude].every(v=>Number.isFinite(v)&&Math.abs(v)<=180))
     return {status:"INVALID_INPUT"};
   const {ip:address,latitude,longitude,expected_latitude,expected_longitude,labels,expected_labels}=p;
   const validLabels=value=>value&&Object.getPrototypeOf(value)===Object.prototype&&
     Reflect.ownKeys(value).length>0&&Reflect.ownKeys(value).every(key=>["city","region","countryName"].includes(key)&&
       typeof value[key]==="string"&&!/[\x00-\x1f\x7f]/u.test(value[key]));
   const editLabels=Object.hasOwn(p,"labels")||Object.hasOwn(p,"expected_labels");
   if(editLabels&&(!validLabels(labels)||!validLabels(expected_labels)||Object.keys(labels).length!==Object.keys(expected_labels).length||
      !Object.keys(labels).every(key=>Object.hasOwn(expected_labels,key))))return {status:"INVALID_INPUT"};
   const labelsMatch=(actual,requested)=>actual&&Object.getPrototypeOf(actual)===Object.prototype&&
     Reflect.ownKeys(actual).length===Object.keys(requested).length&&
     Object.entries(requested).every(([key,value])=>Object.hasOwn(actual,key)&&actual[key]===value);
   const parameters=editLabels?{...p,labels:{...labels},expected_labels:{...expected_labels}}:{...p};
   const unchanged=latitude===expected_latitude&&longitude===expected_longitude&&(!editLabels||labelsMatch(expected_labels,labels));
   return dispatchWrite("updateCustomGeoCoordinates",parameters,unchanged,result=>
     result?.ip===address&&result.latitude===latitude&&result.longitude===longitude&&
     (!editLabels||labelsMatch(result.labels,parameters.labels))?
       {ip:address,latitude,longitude,...(editLabels?{labels:parameters.labels}:{})}:null);
 }
 async function createCaseCandidate(parameters){
   let input;
   try{input=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   if(!input||!Array.isArray(input.alerts))return {status:"INVALID_INPUT"};
   return dispatchWrite("createCase",input,false,result=>
     typeof result?.id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(result.id)&&result.alert_count===input.alerts.length?
        {id:result.id,alert_count:result.alert_count}:null);
 }
 function createCaseCommentCandidate(parameters){return writeCaseComment(parameters,false);}
 function updateCaseCommentCandidate(parameters){return writeCaseComment(parameters,true);}
 function writeCaseComment(parameters,update){
   const keys=update?["id","comment_id","expected_comment","comment"]:["id","comment"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,comment,comment_id,expected_comment}=parameters;
   return dispatchWrite(update?"updateCaseComment":"createCaseComment",{...parameters},update&&comment===expected_comment,result=>
     result?.id===id&&typeof result.comment_id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(result.comment_id)&&
        (!update||result.comment_id===comment_id)?{id,comment_id:result.comment_id}:null);
 }
 async function updateCaseStatusCandidate(parameters){
   const keys=["id","expected_status","expected_resolution","status","resolution"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,expected_status,expected_resolution,status,resolution}=parameters;
   return dispatchWrite("updateCaseStatus",{id,expected_status,expected_resolution,status,resolution},
     expected_status===status&&expected_resolution===resolution,result=>
       result?.id===id&&result.status===status&&result.resolution===resolution&&result.alert_update_requested===false?
         {id,status,resolution,alert_update_requested:false}:null);
 }
 async function renameCaseCandidate(parameters){
   const keys=["id","expected_name","name"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected_name,name}=parameters;
   if(typeof id!=="string"||typeof expected_name!=="string"||typeof name!=="string")return {status:"INVALID_INPUT"};
   const trimmed=name.trim();
   return dispatchWrite("renameCase",{id,expected_name,name},trimmed===expected_name,result=>
     result?.id===id&&result.name===trimmed?{id,name:trimmed}:null);
 }
 async function updateAdIntervalCandidate(parameters){
   const keys=["id","expected_minutes","interval_minutes"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected_minutes,interval_minutes}=parameters;
   if(typeof id!=="string"||![expected_minutes,interval_minutes].every(value=>Number.isSafeInteger(value)&&value>0))
     return {status:"INVALID_INPUT"};
   return dispatchWrite("updateAdInterval",{id,expected_minutes,interval_minutes},expected_minutes===interval_minutes,result=>
     result?.id===id&&result.interval_minutes===interval_minutes&&result.propagation==="NOT_VERIFIED"?
       {id,interval_minutes,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateConnectorFiltersCandidate(parameters){
   const keys=["id","expected","filter_ids"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key))||!Array.isArray(parameters.expected)||!Array.isArray(parameters.filter_ids))
     return {status:"INVALID_INPUT"};
   const {id,expected,filter_ids}=parameters;
   const selection=[...filter_ids];
   return dispatchWrite("updateConnectorFilters",{id,expected:[...expected],filter_ids:selection},null,result=>{
     if(result?.id!==id||result.propagation!=="NOT_VERIFIED"||!Array.isArray(result.filter_ids)||
        result.filter_ids.length!==selection.length||!selection.every((value,index)=>result.filter_ids[index]===value))return null;
     return {id,filter_ids:selection,propagation:"NOT_VERIFIED"};
   });
 }
 async function testAdConnectorCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==1||
      !Object.hasOwn(parameters,"id")||typeof parameters.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(parameters.id))
     return {status:"INVALID_INPUT"};
   const {id}=parameters;
   return dispatchWrite("testAdConnector",{id},false,result=>
     result?.id===id&&["PASSED","FAILED"].includes(result.connectivity)&&result.ingestion==="NOT_VERIFIED"?
       {id,connectivity:result.connectivity,ingestion:"NOT_VERIFIED"}:null);
 }
 async function activateConnectorCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==2||
      !Object.hasOwn(parameters,"id")||!Object.hasOwn(parameters,"expected_active")||
      typeof parameters.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(parameters.id)||
      typeof parameters.expected_active!=="boolean")return {status:"INVALID_INPUT"};
   const {id,expected_active}=parameters;
   return dispatchWrite("activateConnector",{id,expected_active},expected_active,result=>
     result?.id===id&&result.active===true?{id,active:true}:null);
 }
 async function updateRecipientTimezoneCandidate(parameters){
   const keys=["id","expected","timezone"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected,timezone}=parameters;
   return dispatchWrite("updateRecipientTimezone",{id,expected,timezone},expected===timezone,result=>
     result?.id===id&&result.timezone===timezone&&result.delivery==="NOT_VERIFIED"?
       {id,timezone,delivery:"NOT_VERIFIED"}:null);
 }
 async function createEmailRecipientCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).some(key=>!["name","email","timezone"].includes(key))||
      typeof parameters.name!=="string")return {status:"INVALID_INPUT"};
   const request={...parameters,name:parameters.name.trim()};
   return dispatchWrite("createEmailRecipient",request,false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        result.name!==request.name||result.type!=="email")return null;
     return {id:result.id,name:result.name,type:"email"};
   });
 }
 async function updateSystemTimezoneCandidate(parameters){
   const keys=["expected_offset_minutes","utc_offset_minutes"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {expected_offset_minutes,utc_offset_minutes}=parameters;
   return dispatchWrite("updateSystemTimezone",{expected_offset_minutes,utc_offset_minutes},
     expected_offset_minutes===utc_offset_minutes,result=>
       result?.utc_offset_minutes===utc_offset_minutes&&result.propagation==="NOT_VERIFIED"?
         {utc_offset_minutes,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateOrganizationAiSettingCandidate(parameters){
   const keys=["setting","expected","value"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {setting,expected,value}=parameters;
   return dispatchWrite("updateOrganizationAiSetting",{setting,expected,value},expected===value,result=>
     result?.setting===setting&&result.value===value&&result.propagation==="NOT_VERIFIED"?
       {setting,value,propagation:"NOT_VERIFIED"}:null);
 }
 async function changeReportScheduleDayCandidate(parameters){
   const keys=["id","frequency","expected_day","day"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,frequency,expected_day,day}=parameters;
   return dispatchWrite("changeReportScheduleDay",{id,frequency,expected_day,day},expected_day===day,result=>
     result?.id===id&&result.frequency===frequency&&result.day===day&&result.delivery==="NOT_VERIFIED"?
       {id,frequency,day,delivery:"NOT_VERIFIED"}:null);
 }
 async function rescheduleReportCandidate(parameters){
   const keys=["id","expected_send_time","send_time"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)))return {status:"INVALID_INPUT"};
   const {id,expected_send_time,send_time}=parameters;
   return dispatchWrite("rescheduleReport",{id,expected_send_time,send_time},expected_send_time===send_time,result=>
     result?.id===id&&result.send_time===send_time&&result.delivery==="NOT_VERIFIED"?
       {id,send_time,delivery:"NOT_VERIFIED"}:null);
 }
 async function createReportScheduleCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      !Array.isArray(parameters.recipients)||typeof parameters.name!=="string")return {status:"INVALID_INPUT"};
   const request={...parameters,name:parameters.name.trim(),recipients:Object.freeze([...parameters.recipients])};
   return dispatchWrite("createReportSchedule",request,false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        result.name!==request.name||result.dashboard_id!==request.dashboard_id||
        result.report_frequency!==request.report_frequency)return null;
     return {id:result.id,name:result.name,dashboard_id:result.dashboard_id,report_frequency:result.report_frequency};
   });
 }
 async function updateSensorLogFiltersCandidate(parameters){
   const keys=["id","expected","filter_ids"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key))||!Array.isArray(parameters.expected)||!Array.isArray(parameters.filter_ids))
     return {status:"INVALID_INPUT"};
   const {id}=parameters,expected=[...parameters.expected],filter_ids=[...parameters.filter_ids];
   return dispatchWrite("updateSensorLogFilters",{id,expected,filter_ids},null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&Array.isArray(result.filter_ids)&&
     result.filter_ids.length===filter_ids.length&&filter_ids.every((filter,index)=>result.filter_ids[index]===filter)?
       {id,filter_ids,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateSensorBuffersCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==3||!["id","expected","sizes"].every(key=>Object.hasOwn(parameters,key))||
      typeof parameters.id!=="string")return {status:"INVALID_INPUT"};
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   const {id,sizes}=request;
   return dispatchWrite("updateSensorBuffers",request,null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&JSON.stringify(result.sizes)===JSON.stringify(sizes)?
       {id,sizes,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateSensorForwardingCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==3||!["id","expected","settings"].every(key=>Object.hasOwn(parameters,key))||
      typeof parameters.id!=="string")return {status:"INVALID_INPUT"};
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   const {id,settings}=request;
   return dispatchWrite("updateSensorForwarding",request,null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&JSON.stringify(result.settings)===JSON.stringify(settings)?
       {id,settings,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateSensorTrafficFilterCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==3||!["id","expected","settings"].every(key=>Object.hasOwn(parameters,key))||
      typeof parameters.id!=="string")return {status:"INVALID_INPUT"};
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   const {id,settings}=request;
   return dispatchWrite("updateSensorTrafficFilter",request,null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&JSON.stringify(result.settings)===JSON.stringify(settings)?
       {id,settings,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateSensorNetworkTuningCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==3||!["id","expected","settings"].every(key=>Object.hasOwn(parameters,key))||
      typeof parameters.id!=="string")return {status:"INVALID_INPUT"};
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   const {id,settings}=request;
   return dispatchWrite("updateSensorNetworkTuning",request,null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&JSON.stringify(result.settings)===JSON.stringify(settings)?
       {id,settings,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateSensorLogForwarderCandidate(parameters){
   const base=["enabled","worker_count","batch_size"],switches=["compression_enabled","raw_log_capture"];
   const hasFields=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
     Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
   if(!hasFields(parameters,["id","expected","settings"])||typeof parameters.id!=="string"||
      !parameters.settings||typeof parameters.settings!=="object")return {status:"INVALID_INPUT"};
   const fields=[...base,...switches.filter(key=>Object.hasOwn(parameters.settings,key))];
   if(!hasFields(parameters.expected,fields)||!hasFields(parameters.settings,fields))return {status:"INVALID_INPUT"};
   const {id}=parameters,expected={...parameters.expected},settings={...parameters.settings};
   return dispatchWrite("updateSensorLogForwarder",{id,expected,settings},null,result=>
     result?.id===id&&result.propagation==="NOT_VERIFIED"&&hasFields(result.settings,fields)&&
     fields.every(key=>result.settings[key]===settings[key])?{id,settings,propagation:"NOT_VERIFIED"}:null);
 }
 async function updateSensorIdsNetworksCandidate(parameters){
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   if(!request||typeof request.id!=="string"||!request.expected||!request.networks)return {status:"INVALID_INPUT"};
   return dispatchWrite("updateSensorIdsNetworks",request,null,result=>{
     if(result?.id!==request.id||result.propagation!=="NOT_VERIFIED"||
        JSON.stringify(result.networks)!==JSON.stringify(request.networks))return null;
     return {id:request.id,networks:request.networks,propagation:"NOT_VERIFIED"};
   });
 }
 async function renameLogFilterCandidate(parameters){
   const keys=["id","expected_name","name"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,expected_name,name}=parameters,targetName=name.trim();
   return dispatchWrite("renameLogFilter",{id,expected_name,name},targetName===expected_name,result=>
     result?.id===id&&result.name===targetName?{id,name:targetName}:null);
 }
 async function createLogFilterCandidate(parameters){
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   if(!request||typeof request.name!=="string"||typeof request.cust_id!=="string"||!Array.isArray(request.rules))
     return {status:"INVALID_INPUT"};
   return dispatchWrite("createLogFilter",request,false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        result.name!==request.name.trim()||result.cust_id!==request.cust_id||
        result.rule_count!==request.rules.length||result.assigned!==false)return null;
     return {id:result.id,name:result.name,cust_id:result.cust_id,rule_count:result.rule_count,assigned:false};
   });
 }
 async function updateSystemRuleDescriptionCandidate(parameters){
   const keys=["id","cust_id","expected","description"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,cust_id,expected,description}=parameters;
   return dispatchWrite("updateSystemRuleDescription",{id,cust_id,expected,description},expected===description,result=>
     result?.id===id&&result.cust_id===cust_id&&result.description===description?{id,cust_id,description}:null);
 }
 async function createClusterHealthRuleCandidate(parameters){
   const keys=["name","description","enabled"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>Object.hasOwn(parameters,key))||
      typeof parameters.name!=="string"||typeof parameters.description!=="string"||
      typeof parameters.enabled!=="boolean")return {status:"INVALID_INPUT"};
   const {name,description,enabled}=parameters;
   return dispatchWrite("createClusterHealthRule",{name,description,enabled},false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        result.name!==name.trim()||result.enabled!==enabled)return null;
     return {id:result.id,name:result.name,enabled};
   });
 }
 async function renameAutoTriageCandidate(parameters){
   const keys=["id","cust_id","expected","name"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>typeof parameters[key]==="string"&&Object.hasOwn(parameters,key)))
     return {status:"INVALID_INPUT"};
   const {id,cust_id,expected:previous,name}=parameters;
   const next=name.trim();
   return dispatchWrite("renameAutoTriage",{id,cust_id,expected:previous,name},previous===next,result=>{
     if(result?.id!==id||result.cust_id!==cust_id||result.name!==next||typeof result.disabled!=="boolean")return null;
     return {id,cust_id,name:next,disabled:result.disabled};
   });
 }
 async function updateAlertSuppressionCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype)return {status:"INVALID_INPUT"};
   const keys=["scope","expected_hours","hours",...(parameters.scope==="profile"?["profile_id"]:[])];
   if(Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>Object.hasOwn(parameters,key)))
     return {status:"INVALID_INPUT"};
   const request={...parameters},{scope,profile_id,hours,expected_hours}=request;
   return dispatchWrite("updateAlertSuppression",request,expected_hours===hours,result=>
     result?.scope===scope&&result.profile_id===profile_id&&result.hours===hours&&result.propagation==="NOT_VERIFIED"?
       {scope,...(scope==="profile"?{profile_id}:{}),hours,propagation:"NOT_VERIFIED"}:null);
 }
 async function assignDetectionProfileCandidate(parameters){
   const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
     Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
   if(!exact(parameters,["profile_id","tenants"])||!Array.isArray(parameters.tenants)||
      ![...parameters.tenants].every(row=>exact(row,["tenant_id","expected_profile_id"])))
     return {status:"INVALID_INPUT"};
   const {profile_id}=parameters,tenants=parameters.tenants.map(row=>({...row}));
   const changed_count=tenants.filter(row=>row.expected_profile_id!==profile_id).length,tenant_count=tenants.length;
   return dispatchWrite("assignDetectionProfile",{profile_id,tenants},changed_count===0,result=>
     result?.profile_id===profile_id&&result.tenant_count===tenant_count&&result.changed_count===changed_count&&
     result.propagation==="NOT_VERIFIED"?{profile_id,tenant_count,changed_count,propagation:"NOT_VERIFIED"}:null);
 }
 async function createDetectionProfileCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"name")||
      typeof parameters.name!=="string")return {status:"INVALID_INPUT"};
   const name=parameters.name.trim();
   return dispatchWrite("createDetectionProfile",{name},false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        result.name!==name||result.tenant_count!==0)return null;
     return {id:result.id,name,tenant_count:0};
   });
 }
 async function updateDetectionPreferenceCandidate(parameters){
   const keys=["id","preference","expected","mode"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==keys.length||!keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))
     return {status:"INVALID_INPUT"};
   const {id,preference,expected,mode}=parameters;
   return dispatchWrite("updateDetectionPreference",{id,preference,expected,mode},expected===mode,result=>
     result?.id===id&&result.preference===preference&&result.mode===mode&&result.tenant_count===0?
       {id,preference,mode,tenant_count:0}:null);
 }
 async function renameDetectionProfileCandidate(parameters){
   const keys=["id","expected","name"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))
     return {status:"INVALID_INPUT"};
   const {id,expected,name}=parameters;
   return dispatchWrite("renameDetectionProfile",{id,expected,name},expected===name.trim(),result=>
     result?.id===id&&result.name===name.trim()&&Number.isSafeInteger(result.tenant_count)&&result.tenant_count>=0?
       {id,name:result.name,tenant_count:result.tenant_count}:null);
 }
 async function writeParserDraft(parameters,finalize){
   const keys=["cust_id","parser_name","raw_log","config_json",...(finalize?["id"]:[])];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key))||typeof parameters.cust_id!=="string"||
      typeof parameters.parser_name!=="string"||(finalize&&typeof parameters.id!=="string"))return {status:"INVALID_INPUT"};
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   const {cust_id,parser_name}=request,status=finalize?"inactive":"draft";
   return dispatchWrite(finalize?"finalizeParserDraft":"saveParserDraft",request,false,result=>
     typeof result?.id==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(result.id)&&(!finalize||result.id===request.id)&&
     result.cust_id===cust_id&&result.parser_name===parser_name&&result.status===status&&
     result.sample_validation==="SUCCESS"&&result.deployment==="NOT_RUN"?
       {id:result.id,cust_id,parser_name,status,sample_validation:"SUCCESS",deployment:"NOT_RUN"}:null);
 }
 const saveParserDraftCandidate=parameters=>writeParserDraft(parameters,false);
 const finalizeParserDraftCandidate=parameters=>writeParserDraft(parameters,true);
 async function activateApprovedParserCandidate(parameters){
   const keys=["id","cust_id","parser_name","expected"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))return {status:"INVALID_INPUT"};
   const {id,cust_id,parser_name,expected}=parameters;
   return dispatchWrite("activateApprovedParser",{id,cust_id,parser_name,expected},expected==="active",result=>
     result?.id===id&&result.cust_id===cust_id&&result.parser_name===parser_name&&result.status==="active"&&
     result.propagation==="NOT_VERIFIED"?{id,cust_id,parser_name,status:"active",propagation:"NOT_VERIFIED"}:null);
 }
 async function activateBuiltinParserCandidate(parameters){
   const keys=["id","cust_id","expected"];
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      Reflect.ownKeys(parameters).length!==keys.length||
      !keys.every(key=>Object.hasOwn(parameters,key)&&typeof parameters[key]==="string"))
     return {status:"INVALID_INPUT"};
   const {id,cust_id,expected}=parameters;
   return dispatchWrite("activateBuiltinParser",{id,cust_id,expected},expected==="active",result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||result.cust_id!==cust_id||
        !["legacy","modular"].includes(result.mode)||(result.mode==="legacy"&&result.id!==id)||
        result.status!=="active"||result.propagation!=="NOT_VERIFIED")return null;
     return {id:result.id,cust_id,mode:result.mode,status:"active",propagation:"NOT_VERIFIED"};
   });
 }
 async function updateTrafficApplicationCandidate(parameters){
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   if(!request||typeof request.id!=="string"||typeof request.cust_id!=="string"||!request.criteria)
     return {status:"INVALID_INPUT"};
   return dispatchWrite("updateTrafficApplication",request,null,result=>{
     if(result?.id!==request.id||!Number.isSafeInteger(result.app_id)||result.app_id<1||
        typeof result.app_name!=="string"||result.cust_id!==request.cust_id||result.proto!==request.criteria.proto||
        result.assigned!==false)return null;
     return {id:result.id,app_id:result.app_id,app_name:result.app_name,cust_id:result.cust_id,proto:result.proto,assigned:false};
   });
 }
 async function createTrafficApplicationCandidate(parameters){
   if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
      !Reflect.ownKeys(parameters).every(key=>typeof key==="string")||
      typeof parameters.app_name!=="string"||typeof parameters.cust_id!=="string")
     return {status:"INVALID_INPUT"};
   const request={...parameters};
   return dispatchWrite("createTrafficApplication",request,false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||
        !Number.isSafeInteger(result.app_id)||result.app_id<1||result.app_name!==request.app_name.trim()||
        result.cust_id!==request.cust_id||result.proto!==request.proto||result.assigned!==false)return null;
     return {id:result.id,app_id:result.app_id,app_name:result.app_name,cust_id:result.cust_id,proto:result.proto,assigned:false};
   });
 }
 function createTrafficGroupCandidate(parameters){return writeTrafficGroup(parameters,false);}
 function updateTrafficGroupCandidate(parameters){return writeTrafficGroup(parameters,true);}
 async function writeTrafficGroup(parameters,updating){
   let request;
   try{request=structuredClone(parameters);}catch{return {status:"INVALID_INPUT"};}
   if(!request||typeof request.name!=="string"||typeof request.cust_id!=="string"||!Array.isArray(request.apps))
     return {status:"INVALID_INPUT"};
   return dispatchWrite(updating?"updateTrafficGroup":"createTrafficGroup",request,updating?null:false,result=>{
     if(typeof result?.id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(result.id)||updating&&result.id!==request.id||
        result.name!==request.name.trim()||result.cust_id!==request.cust_id||
        result.app_count!==request.apps.length||result.assigned!==false)return null;
     return {id:result.id,name:result.name,cust_id:result.cust_id,app_count:result.app_count,assigned:false};
   });
 }
 async function dispatchWrite(method,parameters,unchanged,project){
   if(invalid)return {status:"AUTH_REQUIRED"};
   if(writeInProgress)return {status:"WRITE_IN_PROGRESS"};
   writeInProgress=true;
   let dispatched=false;
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     dispatched=true;
     const result=await proof[method](expected,binding,Object.freeze(parameters));
     if(result?.status==="AUTH_REQUIRED"){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"OUTCOME_UNKNOWN"};
     if(["renameDashboard","runAthManual","renameCase","updateCaseStatus","createCaseComment","updateCaseComment","createCase","updateRecipientTimezone","updateSystemRuleDescription","updateSystemTimezone","updateOrganizationAiSetting","rescheduleReport","changeReportScheduleDay","enableTipFeed","updateAssetTags","updateLogSourceMetadata","createCounterChart","updateAlertSuppression","assignDetectionProfile","updateSensorLogFilters","updateSensorBuffers","updateSensorNetworkTuning","updateSensorTrafficFilter","updateSensorForwarding","updateSensorLogForwarder","updateReceiverEndpoint","updateConnectorFilters","updateAdInterval","createEmailRecipient","createTrafficGroup","updateTrafficGroup","createTrafficApplication","updateTrafficApplication","activateBuiltinParser","activateApprovedParser","saveParserDraft","finalizeParserDraft","createDetectionProfile","renameDetectionProfile","updateDetectionPreference","renameAutoTriage","createClusterHealthRule","createLogFilter","renameLogFilter","updateSensorIdsNetworks","createReportSchedule","createWatchlist","renameWatchlist","updateWatchlistValues","createReceiver","createLogSource","addLogSourceAddresses","updateLogSourceParser","updateNotificationFlag","updateNotificationRecipients","addPrivateIpRanges","addDnsTrackingDomains","createCustomGeoOverride","updateCustomGeoCoordinates"].includes(method)&&result?.status==="INVALID_INPUT")return {status:"INVALID_INPUT"};
     if(method==="createCase"&&result?.status==="UPSTREAM_ERROR")return {status:"UPSTREAM_ERROR"};
     if(["updateAssetTags","runAthManual"].includes(method)&&result?.status==="PENDING_READBACK"&&result.data?.id===parameters.id)
       return {status:"PENDING_READBACK",data:{id:parameters.id}};
     if(["saveParserDraft","finalizeParserDraft"].includes(method)&&result?.status==="VALIDATION_FAILED")return {status:"VALIDATION_FAILED"};
     if(method==="runAthManual"&&result?.status==="EXECUTION_FAILED")return {status:"EXECUTION_FAILED"};
     if(["FORBIDDEN","CONFLICT","NOT_OBSERVED","OUTCOME_UNKNOWN"].includes(result?.status))return {status:result.status};
     if(unchanged===null?["OK","UNCHANGED"].includes(result?.status):result?.status===(unchanged?"UNCHANGED":"OK")){
       const data=project(result.data,result.status);
       if(data)return {status:result.status,data};
     }
     return {status:"OUTCOME_UNKNOWN"};
   }catch{return {status:dispatched?"OUTCOME_UNKNOWN":"UPSTREAM_ERROR"};}
   finally{writeInProgress=false;}
 }
 return Object.freeze({status,compareVisibleIdentifier:()=>verify(),inspectSystemCandidate,inspectTenantCandidate,readTenantRoster,inspectInventoryCandidate,
   ...(typeof proof.createTrafficGroup==="function"?{createTrafficGroupCandidate}:{}),
   ...(typeof proof.updateTrafficGroup==="function"?{updateTrafficGroupCandidate}:{}),
   ...(typeof proof.updateTrafficApplication==="function"?{updateTrafficApplicationCandidate}:{}),
   ...(typeof proof.createTrafficApplication==="function"?{createTrafficApplicationCandidate}:{}),
   ...(typeof proof.finalizeParserDraft==="function"?{finalizeParserDraftCandidate}:{}),
   ...(typeof proof.saveParserDraft==="function"?{saveParserDraftCandidate}:{}),
   ...(typeof proof.activateApprovedParser==="function"?{activateApprovedParserCandidate}:{}),
   ...(typeof proof.activateBuiltinParser==="function"?{activateBuiltinParserCandidate}:{}),
   ...(typeof proof.updateAlertSuppression==="function"?{updateAlertSuppressionCandidate}:{}),
   ...(typeof proof.assignDetectionProfile==="function"?{assignDetectionProfileCandidate}:{}),
   ...(typeof proof.createDetectionProfile==="function"?{createDetectionProfileCandidate}:{}),
   ...(typeof proof.renameDetectionProfile==="function"?{renameDetectionProfileCandidate}:{}),
   ...(typeof proof.updateDetectionPreference==="function"?{updateDetectionPreferenceCandidate}:{}),
   ...(typeof proof.renameAutoTriage==="function"?{renameAutoTriageCandidate}:{}),
   ...(typeof proof.updateSystemRuleDescription==="function"?{updateSystemRuleDescriptionCandidate}:{}),
   ...(typeof proof.createClusterHealthRule==="function"?{createClusterHealthRuleCandidate}:{}),
   ...(typeof proof.renameLogFilter==="function"?{renameLogFilterCandidate}:{}),
   ...(typeof proof.createLogFilter==="function"?{createLogFilterCandidate}:{}),
   ...(typeof proof.updateSensorLogFilters==="function"?{updateSensorLogFiltersCandidate}:{}),
   ...(typeof proof.updateSensorBuffers==="function"?{updateSensorBuffersCandidate}:{}),
   ...(typeof proof.updateSensorForwarding==="function"?{updateSensorForwardingCandidate}:{}),
   ...(typeof proof.updateSensorTrafficFilter==="function"?{updateSensorTrafficFilterCandidate}:{}),
   ...(typeof proof.updateSensorNetworkTuning==="function"?{updateSensorNetworkTuningCandidate}:{}),
   ...(typeof proof.updateSensorLogForwarder==="function"?{updateSensorLogForwarderCandidate}:{}),
   ...(typeof proof.updateSensorIdsNetworks==="function"?{updateSensorIdsNetworksCandidate}:{}),
   ...(typeof proof.updateRecipientTimezone==="function"?{updateRecipientTimezoneCandidate}:{}),
   ...(typeof proof.createEmailRecipient==="function"?{createEmailRecipientCandidate}:{}),
   ...(typeof proof.updateSystemTimezone==="function"?{updateSystemTimezoneCandidate}:{}),
   ...(typeof proof.updateOrganizationAiSetting==="function"?{updateOrganizationAiSettingCandidate}:{}),
   ...(typeof proof.changeReportScheduleDay==="function"?{changeReportScheduleDayCandidate}:{}),
   ...(typeof proof.rescheduleReport==="function"?{rescheduleReportCandidate}:{}),
   ...(typeof proof.createReportSchedule==="function"?{createReportScheduleCandidate}:{}),
   ...(typeof proof.updateCaseStatus==="function"?{updateCaseStatusCandidate}:{}),
   ...(typeof proof.createCaseComment==="function"?{createCaseCommentCandidate}:{}),
   ...(typeof proof.updateCaseComment==="function"?{updateCaseCommentCandidate}:{}),
   ...(typeof proof.createCase==="function"?{createCaseCandidate}:{}),
   ...(typeof proof.renameCase==="function"?{renameCaseCandidate}:{}),
   ...(typeof proof.updateAdInterval==="function"?{updateAdIntervalCandidate}:{}),
   ...(typeof proof.updateConnectorFilters==="function"?{updateConnectorFiltersCandidate}:{}),
   ...(typeof proof.testAdConnector==="function"?{testAdConnectorCandidate}:{}),
   ...(typeof proof.activateConnector==="function"?{activateConnectorCandidate}:{}),
   ...(typeof proof.updateDhcpLease==="function"?{updateDhcpLeaseCandidate}:{}),
   ...(typeof proof.renameSavedQuery==="function"?{renameSavedQueryCandidate}:{}),
   ...(typeof proof.createSavedQuery==="function"?{createSavedQueryCandidate}:{}),
   ...(typeof proof.createDashboard==="function"?{createDashboardCandidate}:{}),
   ...(typeof proof.renameDashboard==="function"?{renameDashboardCandidate}:{}),
   ...(typeof proof.moveDashboardChart==="function"?{moveDashboardChartCandidate}:{}),
   ...(typeof proof.renameViewFilter==="function"?{renameViewFilterCandidate}:{}),
   ...(typeof proof.cloneViewFilter==="function"?{cloneViewFilterCandidate}:{}),
   ...(typeof proof.createCounterChart==="function"?{createCounterChartCandidate}:{}),
   ...(typeof proof.createTextChart==="function"?{createTextChartCandidate}:{}),
   ...(typeof proof.createAthDefinition==="function"?{createAthDefinitionCandidate}:{}),
   ...(typeof proof.runAthManual==="function"?{runAthManualCandidate}:{}),
   ...(typeof proof.updateAthSchedule==="function"?{updateAthScheduleCandidate}:{}),
   ...(typeof proof.assignSensorProfile==="function"?{assignSensorProfileCandidate}:{}),
   ...(typeof proof.updateWatchlistValues==="function"?{updateWatchlistValuesCandidate}:{}),
   ...(typeof proof.renameWatchlist==="function"?{renameWatchlistCandidate}:{}),
   ...(typeof proof.createWatchlist==="function"?{createWatchlistCandidate}:{}),
   ...(typeof proof.updateCustomGeoCoordinates==="function"?{updateCustomGeoCoordinatesCandidate}:{}),
   ...(typeof proof.createCustomGeoOverride==="function"?{createCustomGeoOverrideCandidate}:{}),
   ...(typeof proof.addDnsTrackingDomains==="function"?{addDnsTrackingDomainsCandidate}:{}),
   ...(typeof proof.addPrivateIpRanges==="function"?{addPrivateIpRangesCandidate}:{}),
   ...(typeof proof.updateNotificationRecipients==="function"?{updateNotificationRecipientsCandidate}:{}),
   ...(typeof proof.updateNotificationFlag==="function"?{updateNotificationFlagCandidate}:{}),
   ...(typeof proof.enableTipFeed==="function"?{enableTipFeedCandidate}:{}),
   ...(typeof proof.updateAssetTags==="function"?{updateAssetTagsCandidate}:{}),
   ...(typeof proof.updateLogSourceMetadata==="function"?{updateLogSourceMetadataCandidate}:{}),
   ...(typeof proof.addLogSourceAddresses==="function"?{addLogSourceAddressesCandidate}:{}),
   ...(typeof proof.updateLogSourceParser==="function"?{updateLogSourceParserCandidate}:{}),
   ...(typeof proof.createLogSource==="function"?{createLogSourceCandidate}:{}),
   ...(typeof proof.updateReceiverEndpoint==="function"?{updateReceiverEndpointCandidate}:{}),
   ...(typeof proof.createReceiver==="function"?{createReceiverCandidate}:{}),
   ...(typeof proof.cloneSensorProfile==="function"?{cloneSensorProfileCandidate}:{}),
   ...(typeof proof.createSensorProfile==="function"?{createSensorProfileCandidate}:{}),
   ...(typeof proof.inspectRole==="function"?{inspectRoleCandidate}:{}),
   ...(typeof proof.inspectChart==="function"?{inspectChartCandidate}:{})});
}
