import {test} from "node:test";
import assert from "node:assert/strict";
import {allowPlaywrightRequest} from "./playwright_policy.mjs";

test("built-in parser detail is a scoped read and the bulk path requires a private effect permit",()=>{
 const allow=(path,method="GET",mode="AI")=>allowPlaywrightRequest({url:new URL(path,"https://fixture.invalid"),method,mode});
 const base="/api/connector-dl/api/v1/parsers";
 const scope="?org_id=fixture&cust_id=tenant";
 assert.equal(allow(base+"/fixture"+scope),true);
 assert.equal(allow(base+"/fixture"),false);
 assert.equal(allow(base+"/fixture?org_id=fixture&cust_id=all-tenants"),false);
 assert.equal(allow(base+"/fixture"+scope+"&extra=1"),false);
 assert.equal(allow(base+"/fixture"+scope,"GET","HUMAN_VERIFIED"),false);
 assert.equal(allow(base+"/bulk"+scope),false);
 assert.equal(allow(base+"/bulk"+scope,"PUT"),false);
});

test("AD interval preflight reads exact connector metadata and leaves effects behind a private permit",()=>{
 const allow=(path,method="GET",mode="AI")=>allowPlaywrightRequest({url:new URL(path,"https://fixture.invalid"),method,mode});
 for(const path of ["/api/connectors/fixture","/api/connectors/configurations"]){
   assert.equal(allow(path),true);
   assert.equal(allow(path+"?cust_id=other"),false);
   assert.equal(allow(path,"GET","HUMAN_VERIFIED"),false);
   assert.equal(allow(path,"PUT"),false);
 }
 assert.equal(allow("/api/connectors/connection_test"),false);
 assert.equal(allow("/api/connectors/activate"),false);
 assert.equal(allow("/api/connectors","PUT"),false);
});

test("Playwright permits native login, read POSTs, and exact current-session cleanup by phase",()=>{
 const allow=(path,method="GET",mode="AI",body=null)=>{
   const contentType=body===null?undefined:"application/json";
   return allowPlaywrightRequest({url:new URL(path,"https://fixture.invalid"),method,mode,
     contentType,body:Buffer.from(body===null?"":JSON.stringify(body))});
 };
 assert.equal(allow("/local/login/callback","POST","HUMAN_VERIFIED"),true);
 assert.equal(allow("/totp/verify","POST","AI"),false);
 assert.equal(allow("/auth/reset_password","POST","HUMAN_VERIFIED"),false);
 assert.equal(allow("/auth/build_hash"),true);
 assert.equal(allow("/cases"),true);
 assert.equal(allow("/api/cases/fixture/alerts"),true);
 assert.equal(allow("/api/cases/fixture","PUT","AI",{}),false);
 for(const path of ["/api/devices/sensor-1","/api/sifter_policies/profile-1?cust_id=fixture"]){
   assert.equal(allow(path),true);
   assert.equal(allow(path,"GET","HUMAN_VERIFIED"),false);
   assert.equal(allow(path,"PUT","AI",{}),false);
 }
 assert.equal(allow("/api/devices/sensor-1?cust_id=foreign"),false);
 assert.equal(allow("/api/sifter_policies/profile-1"),false);
 assert.equal(allow("/api/sifter_policies/profile-1?cust_id=fixture&extra=true"),false);
 for(const path of ["/api/receivers/receiver-1","/api/receivers/receiver-1?cust_id=fixture"]){
   assert.equal(allow(path),true);
   assert.equal(allow(path,"GET","HUMAN_VERIFIED"),false);
   assert.equal(allow(path,"PUT","AI",{}),false);
 }
 assert.equal(allow("/api/receivers/receiver-1?cust_id=fixture&extra=true"),false);
 assert.equal(allow("/api/receivers/receiver-1/details"),false);
 assert.equal(allow("/api/unknown","GET","AI"),false);
 assert.equal(allow("/dashboards/visualize/dash-1"),true);
 assert.equal(allow("/visualize/creation/dashboards/custom?dashboard=dash-1"),true);
 assert.equal(allow("/visualize/creation/dashboards/custom?dashboard=dash-1&edit=true"),false);
 assert.equal(allow("/visualize/creation/dashboards/custom"),false);
 assert.equal(allow("/api/custom_objects/dashboard/dash-1?cust_id=fixture"),true);
 assert.equal(allow("/api/custom_objects/chart/chart-1?cust_id=fixture"),true);
 assert.equal(allow("/api/custom_objects/dashboard/dash-1","PUT","AI",{}),false);
 for(const path of ["/api/dms/profile","/api/cust_log/parsers","/api/user_apps?cust_id=fixture","/api/traffic_filter_tags","/api/lookups?cust_id=fixture","/api/lookups/fixture-id","/api/logfwd_filters/fixture-id","/api/auto_triage_management?cust_id=fixture","/api/queries","/api/view_configs","/api/enrich/private_ip_ranges",
   "/api/enrich/dns_tracking","/api/log_filter_sources","/api/enrich/custom_geo","/api/custom_objects/dashboard?cust_id=fixture","/api/watch_status?cust_id=fixture","/api/alert_watchers/fixture-id"]){
   assert.equal(allow(path),true,path);
   assert.equal(allow(path,"POST","AI",{}),false,path);
   assert.equal(allow(path,"PUT","AI",{}),false,path);
 }
 // One Asset read by identifier (colons arrive percent-encoded); never with a query, a sub-path or a write.
 for(const path of ["/api/assets/tenant-a_02%3A00%3A00%3A00%3A00%3A01","/api/assets/asset-1"]){
   assert.equal(allow(path),true,path);
   assert.equal(allow(path,"GET","HUMAN_VERIFIED"),false,path);
   assert.equal(allow(path,"POST","AI",{}),false,path);
   assert.equal(allow(path,"PUT","AI",{}),false,path);
 }
 for(const path of ["/api/assets","/api/assets/","/api/assets/asset-1?cust_id=other","/api/assets/update/asset-1","/api/assets/update",
   "/api/assets/asset-1/extra","/api/assets/..","/api/assets/%2F","/api/assets/a%2Fb"])
   assert.equal(allow(path),false,path);
 // Tenant-scoped application catalog and one custom Application or Group, never without the tenant query.
 for(const path of ["/api/app_list?cust_id=fixture","/api/user_apps/app-1?cust_id=fixture","/api/traffic_filter_tags/group-1?cust_id=fixture"]){
   assert.equal(allow(path),true,path);
   assert.equal(allow(path,"PUT","AI",{}),false,path);
   assert.equal(allow(path,"DELETE","AI",{}),false,path);
 }
 for(const path of ["/api/app_list","/api/user_apps/app-1","/api/traffic_filter_tags/group-1","/api/app_list?cust_id=a&x=1",
   "/api/user_apps/app-1/extra?cust_id=fixture"])
   assert.equal(allow(path),false,path);
 assert.equal(allow("/api/alert_watchers/run_playbook"),false);
 assert.equal(allow("/api/logfwd_filters"),false);
 assert.equal(allow("/api/logfwd_filters/fixture-id?cust_id=fixture"),false);
 assert.equal(allow("/api/logfwd_filters/fixture-id","GET","HUMAN_VERIFIED"),false);
 assert.equal(allow("/api/queries/query-1"),true);
 assert.equal(allow("/api/queries/query-1","GET","HUMAN_VERIFIED"),false);
 assert.equal(allow("/api/queries/query-1","PUT","AI",{}),false);
 assert.equal(allow("/api/queries/query-1?cust_id=foreign"),false);
 assert.equal(allow("/api/queries/_test"),false);
 assert.equal(allow("/api/queries/_test","POST","AI",{}),true);
 assert.equal(allow("/api/enrich/vendor-secret"),false);
 assert.equal(allow("/api/unknown","POST","AI",{}),false);
 assert.equal(allow("/api/asset_events","POST","AI",{}),true);
 assert.equal(allow("/api/asset_events","POST","AI",[]),false);
 const logout={Module:"User",Activity:"Logout",Data:null};
 assert.equal(allow("/api/auth/logout","POST","CLEANUP",logout),true);
 assert.equal(allow("/api/auth/logout","POST","AI",logout),false);
 assert.equal(allow("/api/auth/logout?clear_all_user_sessions","POST","CLEANUP",logout),false);
 assert.equal(allow("/auth/getcurrentuser","GET","CLEANUP"),true);
});

test("sign-in phase boots the application like an ordinary browser, then narrows once native identity is verified",()=>{
 const url=path=>new URL(path,"https://fixture.invalid");
 for(const [path,method] of [["/media/font.woff2","GET"],["/api/system_info","GET"],["/api/ui-settings-default","GET"],
   ["/new/route/never/registered","GET"],["/totp/verify","POST"],["/local/login/callback","POST"]])
   assert.equal(allowPlaywrightRequest({url:url(path),method,mode:"HUMAN",body:Buffer.alloc(0)}),true,path);
 for(const [path,method] of [["/vendor/analytics/events","POST"],["/local/login/callback?redirect=extra","POST"],
   ["/auth/reset_password","POST"],["/api/unknown","PUT"]])
   assert.equal(allowPlaywrightRequest({url:url(path),method,mode:"HUMAN",body:Buffer.alloc(0)}),false,path);
 for(const [path,method] of [["/api/system_info","GET"],["/api/cases","GET"],["/vendor/analytics/events","POST"],["/auth/reset_password","POST"]])
   assert.equal(allowPlaywrightRequest({url:url(path),method,mode:"HUMAN_VERIFIED",body:Buffer.alloc(0)}),false,path);
 assert.equal(allowPlaywrightRequest({url:url("/auth/getcurrentuser"),method:"GET",mode:"HUMAN_VERIFIED"}),true);
});

test("AI mode requires a reviewed contract for resources and unknown navigation",()=>{
 const ai=(path,method,fetchDest)=>allowPlaywrightRequest({url:new URL(path,"https://fixture.invalid"),method,mode:"AI",fetchDest,fetchSite:"same-origin",body:Buffer.alloc(0)});
 for(const dest of ["font","image","script","style","audio"])assert.equal(ai("/media/any.bin","GET",dest),false,dest);
 assert.equal(ai("/assets/fixture.png","GET","image"),true);
 assert.equal(ai("/api/unknown","GET","image"),false);
 assert.equal(ai("/api/unknown","GET","empty"),false);
 assert.equal(ai("/api/unknown","GET","document"),false);
 assert.equal(ai("/media/any.bin","POST","image"),false);
 assert.equal(ai("/media/any.bin","GET",undefined),false);
 assert.equal(allowPlaywrightRequest({url:new URL("/media/a.png","https://fixture.invalid"),method:"GET",mode:"AI",fetchDest:"image",fetchSite:"cross-site"}),false);
});

test("verified browser initialization shares reviewed data reads across hand-back",()=>{
 const allowed=(path,mode,extra={})=>allowPlaywrightRequest({
   url:new URL(path,"https://fixture.invalid"),mode,method:"GET",
   fetchDest:"empty",fetchSite:"same-origin",body:Buffer.alloc(0),...extra});
 const chart={method:"POST",contentType:"application/json",body:Buffer.from('{"chart":"fixture"}')};
 for(const [mode,humanVerified] of [["HUMAN_VERIFIED",true],["VERIFYING",true],["AI",false]]){
   const phase={humanVerified};
   for(const path of ["/api/system_info","/api/software/version","/api/user-settings"])
     assert.equal(allowed(path,mode,phase),true,path);
   assert.equal(allowed("/api/dashboard/chart-data",mode,{...phase,...chart}),true);
   assert.equal(allowed("/api/dashboard/chart-data",mode,{...phase,...chart,body:Buffer.from("[]")}),false);
   assert.equal(allowed("/api/dashboard/chart-data?extra=1",mode,{...phase,...chart}),false);
   assert.equal(allowed("/api/unknown",mode,phase),false);
   assert.equal(allowed("/api/unknown",mode,{...phase,...chart}),false);
   assert.equal(allowed("/api/cases",mode,{...phase,method:"DELETE"}),false);
 }
 for(const mode of ["HUMAN_AUTHENTICATED","VERIFYING"]){
   assert.equal(allowed("/api/system_info",mode),false);
   assert.equal(allowed("/api/dashboard/chart-data",mode,chart),false);
 }
 for(const extra of [{fetchSite:"cross-site"},{fetchDest:"document"},{nativeEffect:"download"},{body:Buffer.from("x")}])
   assert.equal(allowed("/api/system_info","HUMAN_VERIFIED",extra),false);
 assert.equal(allowed("/api/dashboard/chart-data","HUMAN_VERIFIED",{...chart,fetchDest:"image"}),false);
 assert.equal(allowed("/api/dashboard/chart-data","HUMAN_VERIFIED",{...chart,fetchSite:"cross-site"}),false);
 assert.equal(allowed("/totp/verify","VERIFYING",{...chart,humanVerified:true}),false);
});
