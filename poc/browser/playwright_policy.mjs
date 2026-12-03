// Browser-side and API effects use the same reviewed path registry. This
// policy runs in the private HTTPS relay, including for redirected requests.
import {matchBrowserSurface} from "./playwright_navigation.mjs";
import {classifyRequest} from "./effect_gate.mjs";
const loginPages=new Set(["/","/login","/local/login","/checkAuthentication","/landing","/mfaverify","/mfasetup"]);
const identity=new Set(["/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser"]);
const loginReads=new Set(["/auth/is_authenticated_first_vector","/auth/is_sso_user","/auth/is_global_sso"]);
const loginPosts=new Set(["/auth/is_account_locked","/auth/get_user_login_strategy","/auth/getmfakey",
 "/local/login/callback","/totp/verify","/backupcode/verify"]);
const readApis=new Set(["/api/tenants","/api/cases","/api/software/version","/api/system_info","/api/user-settings","/api/devices","/api/get_sensor_record","/api/license","/api/cluster_resources","/api/external_storages","/api/receivers",
 "/api/sifter_policies","/api/connectors","/api/logfwd_ingestion_ports","/api/dms/v2/detections","/api/report-configs",
 "/api/system-config/system_notification","/api/queries","/api/cust_log/parsers","/api/view_configs","/api/enrich/private_ip_ranges",
 "/api/enrich/dns_tracking","/api/enrich/custom_geo","/api/watch_status","/api/alert_watchers","/api/custom_objects/dashboard","/api/lookups","/api/user_apps","/api/traffic_filter_tags"]);
const dashboardResource=/^\/api\/custom_objects\/(?:dashboard|chart)\/[A-Za-z0-9_-]{1,128}$/u;
const lookupResource=/^\/api\/lookups\/[A-Za-z0-9_-]{1,128}$/u;
const watcherResource=/^\/api\/alert_watchers\/(?!run_playbook$)[A-Za-z0-9_-]+$/u;
const savedQueryResource=/^\/api\/queries\/(?!_test$)[A-Za-z0-9_-]{1,128}$/u;
const receiverResource=/^\/api\/receivers\/[A-Za-z0-9_-]{1,128}$/u;
const tenantQuery=/^\?cust_id=[A-Za-z0-9_-]{1,128}$/u;
const readPosts=new Set(["/api/asset_events","/api/queries/_test","/api/dashboard/chart-data"]);
const staticAsset=/^\/(?:[A-Za-z0-9_-]+\.(?:js|css|ico)|assets\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.(?:js|css|json|svg|png|gif|webp|woff2?|ttf))$/i;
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

// HUMAN is the unauthenticated sign-in phase: the viewer is an ordinary browser on the approved destination, so
// the application boots normally (any method) and the DP server enforces authentication. The destination, TLS,
// redirect, size, upgrade and download limits stay in the relay. Once native identity is verified the phase is
// HUMAN_VERIFIED, which keeps the former narrow policy until hand-back (no data surface before the AI phase).
// AI additionally allows browser-native rendering resources (script, style, font, image, media) by fetch metadata.
export function allowPlaywrightRequest({url,method,mode,contentType,body,fetchDest,fetchSite}){
 const path=url.pathname;
 if(mode==="HUMAN")return true;
 if(mode==="AI"&&classifyRequest({method,fetchDest,fetchSite:fetchSite??"same-origin"})==="render")return true;
 if(method==="GET"||method==="HEAD"){
   if(identity.has(path))return !url.search;
   if(mode==="HUMAN_VERIFIED")return loginPages.has(path)||loginReads.has(path)||staticAsset.test(path)||
     /^\/api\/custom-logos\/[A-Za-z0-9_-]+$/.test(path)||matchBrowserSurface(path,url.search)!==null;
   if(mode==="AI")return matchBrowserSurface(path,url.search)!==null||readApis.has(path)||caseResource.test(path)||
     watcherResource.test(path)||(!url.search&&savedQueryResource.test(path))||dashboardResource.test(path)||
     lookupResource.test(path)||(receiverResource.test(path)&&(!url.search||tenantQuery.test(url.search)))||
     sensorReadResource(url)||staticAsset.test(path);
   return false;
 }
 if(mode==="HUMAN_VERIFIED"){
   if(url.search)return false;
   return method==="POST"&&loginPosts.has(path)||method==="PUT"&&path==="/auth/mfa_failed";
 }
 if(mode==="AI"&&method==="POST"&&readPosts.has(path)){
   return !url.search&&json(body,contentType)!==null;
 }
 if(mode==="CLEANUP"&&method==="POST"&&path==="/api/auth/logout"&&!url.search){
   const input=json(body,contentType);
   return input!==null&&Object.keys(input).length===3&&input.Module==="User"&&input.Activity==="Logout"&&input.Data===null;
 }
 return false;
}
