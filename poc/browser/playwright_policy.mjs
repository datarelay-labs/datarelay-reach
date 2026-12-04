// Browser-side and API effects use the same reviewed path registry. This
// policy runs in the private HTTPS relay, including for redirected requests.
import {matchBrowserSurface} from "./dp_browser_surfaces.mjs";
const loginPages=new Set(["/","/login","/local/login","/checkAuthentication","/landing","/mfaverify","/mfasetup"]);
const identity=new Set(["/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser"]);
const loginReads=new Set(["/auth/is_authenticated_first_vector","/auth/is_sso_user","/auth/is_global_sso"]);
const loginPosts=new Set(["/auth/is_account_locked","/auth/get_user_login_strategy","/auth/getmfakey",
 "/local/login/callback","/totp/verify","/backupcode/verify"]);
// The DP web UI and the reviewed native catalog name the same read differently. An alias resolves to one canonical
// route before any rule is consulted, so it can neither gain a rule its canonical route lacks nor shed a constraint.
const routeAliases=Object.freeze({"/api/software_version":"/api/software/version"});
export const canonicalRoute=pathname=>Object.hasOwn(routeAliases,pathname)?routeAliases[pathname]:pathname;
// Application-shell configuration the DP UI reads on every page (UI build 1d34e22e). Exact routes only.
const shellReads=new Set(["/api/ui-settings","/api/ui-settings/support_portal","/api/tenant_groups","/api/global_tenant_group",
 "/api/running_mode/deployment_mode","/api/running_mode/forensic","/api/organization_name"]);
const readApis=new Set(["/api/tenants","/api/cases","/api/software/version","/api/system_info","/api/user-settings","/api/devices","/api/get_sensor_record","/api/license","/api/cluster_resources","/api/external_storages","/api/receivers",
 "/api/sifter_policies","/api/connectors","/api/logfwd_ingestion_ports","/api/dms/v2/detections","/api/report-configs",
 "/api/system-config/system_notification","/api/queries","/api/cust_log/parsers","/api/view_configs","/api/enrich/private_ip_ranges",
 "/api/enrich/dns_tracking","/api/enrich/custom_geo","/api/watch_status","/api/alert_watchers","/api/custom_objects/dashboard","/api/lookups","/api/log_filter_sources","/api/auto_triage_management","/api/user_apps","/api/traffic_filter_tags"]);
const dashboardResource=/^\/api\/custom_objects\/(?:dashboard|chart)\/[A-Za-z0-9_-]{1,128}$/u;
const lookupResource=/^\/api\/lookups\/[A-Za-z0-9_-]{1,128}$/u;
const connectorDetail=/^\/api\/connectors\/(?!activate$|connection_test$|configurations$)[A-Za-z0-9_-]{1,128}$/u;
const logFilterResource=/^\/api\/logfwd_filters\/[A-Za-z0-9_-]{1,128}$/u;
const watcherResource=/^\/api\/alert_watchers\/(?!run_playbook$)[A-Za-z0-9_-]+$/u;
const savedQueryResource=/^\/api\/queries\/(?!_test$)[A-Za-z0-9_-]{1,128}$/u;
const receiverResource=/^\/api\/receivers\/[A-Za-z0-9_-]{1,128}$/u;
const assetResource=/^\/api\/assets\/(?!update(?:\/|$))(?:[A-Za-z0-9._-]|%3A){1,200}$/u;
const trafficResource=/^\/api\/(?:user_apps|traffic_filter_tags)\/[A-Za-z0-9_-]{1,128}$/u;
const tenantQuery=/^\?cust_id=[A-Za-z0-9_-]{1,128}$/u;
const builtinParserDetail=/^\/api\/connector-dl\/api\/v1\/parsers\/(?!bulk$)[A-Za-z0-9_-]{1,128}$/u;
const parserScopeQuery=/^\?org_id=[A-Za-z0-9_-]{1,128}&cust_id=(?!all-tenants$)[A-Za-z0-9_-]{1,128}$/u;
const readPosts=new Set(["/api/asset_events","/api/queries/_test","/api/dashboard/chart-data"]);
const staticAsset=/^\/(?:[A-Za-z0-9_-]+\.(?:js|css|ico)|assets\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.(?:js|css|json|svg|png|gif|webp|woff2?|ttf))$/i;
// Hashed build fonts and images served by the DP UI. Browser-set fetch metadata must show a same-origin load.
const mediaAsset=/^\/media\/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:woff2?|ttf|otf|svg|png|gif|webp|jpe?g|ico)$/i;
const staticResource=(path,fetchSite)=>staticAsset.test(path)||mediaAsset.test(path)&&(fetchSite===undefined||fetchSite==="same-origin"||fetchSite==="none");
const caseResource=/^\/api\/cases\/[A-Za-z0-9_-]+(?:\/(?:alerts|details|graph|comments|activity))?$/;
function sensorReadResource(url){
 if(/^\/api\/devices\/[A-Za-z0-9_-]{1,128}$/u.test(url.pathname))return !url.search;
 return /^\/api\/sifter_policies\/[A-Za-z0-9_-]{1,128}$/u.test(url.pathname)&&tenantQuery.test(url.search);
}

function json(body,contentType){
 if(typeof contentType!=="string"||!/^application\/json(?:\s*;|$)/i.test(contentType))return null;
 try{
   const value=JSON.parse(body.toString("utf8"));
   return value&&Object.getPrototypeOf(value)===Object.prototype?value:null;
 }catch{return null;}
}

function allowLoginSubmission(path,method,search){
 return !search&&(method==="POST"&&loginPosts.has(path)||method==="PUT"&&path==="/auth/mfa_failed");
}

// Recovery evidence is narrower than the admission policy: only existing
// reviewed data reads, never login, document navigation, or effect grants.
export function reviewedInitializationRead(request){
 const {url,method,fetchDest,fetchSite,nativeEffect}=request;
 if(fetchDest!=="empty"||fetchSite!=="same-origin"||nativeEffect!==undefined||
    !url.pathname.startsWith("/api/")||url.pathname.startsWith("/api/auth/")||
    !["GET","HEAD","POST"].includes(method)||
    (method==="POST"&&!readPosts.has(url.pathname)))return false;
 return allowPlaywrightRequest({...request,mode:"HUMAN_VERIFIED",humanVerified:true});
}

// The pinned relay admits native login rendering and navigation without registering paths. Only reviewed
// submissions are admitted, including in the interval between the DP creating a session and native identity proof.
export function allowPlaywrightRequest({url,method,mode,contentType,body,fetchDest,fetchSite,nativeEffect,humanVerified=false}){
 const path=canonicalRoute(url.pathname);
 // An alias is valid only exactly as the DP UI sends it: no query, whatever its canonical route tolerates.
 if(path!==url.pathname&&url.search!=="")return false;
 const verifiedPhase=mode==="HUMAN_VERIFIED"||mode==="VERIFYING"&&humanVerified===true;
 const verifiedData=verifiedPhase&&fetchDest==="empty"&&fetchSite==="same-origin"&&nativeEffect===undefined;
 if(mode==="HUMAN")return method==="GET"||method==="HEAD"||allowLoginSubmission(path,method,url.search);
 // Browser-set fetch metadata is authoritative: a request the page did not issue from this origin is never a reviewed AI read.
 if(mode==="AI"&&fetchSite!==undefined&&fetchSite!=="same-origin"&&fetchSite!=="none")return false;
 if(method==="GET"||method==="HEAD"){
   if(identity.has(path))return !url.search;
   if(["HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING"].includes(mode)&&
     (loginPages.has(path)||loginReads.has(path)||staticResource(path,fetchSite)||
      /^\/api\/custom-logos\/[A-Za-z0-9_-]+$/.test(path)||matchBrowserSurface(path,url.search)!==null))return true;
   if((mode==="AI"||verifiedData)&&!(body?.length>0))return matchBrowserSurface(path,url.search)!==null||readApis.has(path)||caseResource.test(path)||
     watcherResource.test(path)||(!url.search&&savedQueryResource.test(path))||(!url.search&&shellReads.has(path))||(path==="/api/software_license"&&(!url.search||tenantQuery.test(url.search)))||dashboardResource.test(path)||
     lookupResource.test(path)||(trafficResource.test(path)&&tenantQuery.test(url.search))||(path==="/api/app_list"&&tenantQuery.test(url.search))||(!url.search&&assetResource.test(path)&&![".",".."].includes(path.slice(12)))||(!url.search&&(logFilterResource.test(path)||path==="/api/dms/profile"))||
     (!url.search&&(path==="/api/connectors/configurations"||connectorDetail.test(path)))||
     (receiverResource.test(path)&&(!url.search||tenantQuery.test(url.search)))||
     (path==="/api/system-config/dhcp_lease_period"&&tenantQuery.test(url.search))||
     (builtinParserDetail.test(path)&&parserScopeQuery.test(url.search))||
     sensorReadResource(url)||staticResource(path,fetchSite);
   return false;
 }
 if((mode==="HUMAN_AUTHENTICATED"||mode==="HUMAN_VERIFIED")&&allowLoginSubmission(path,method,url.search))return true;
 if((mode==="AI"||verifiedData)&&method==="POST"&&readPosts.has(path)){
   return !url.search&&json(body,contentType)!==null;
 }
 if(mode==="CLEANUP"&&method==="POST"&&path==="/api/auth/logout"&&!url.search){
   const input=json(body,contentType);
   return input!==null&&Object.keys(input).length===3&&input.Module==="User"&&input.Activity==="Logout"&&input.Data===null;
 }
 return false;
}
