import {test} from "node:test";
import assert from "node:assert/strict";
import {allowPlaywrightRequest} from "./playwright_policy.mjs";

test("Playwright permits native login, read POSTs, and exact current-session cleanup by phase",()=>{
 const allow=(path,method="GET",mode="AI",body=null)=>{
   const contentType=body===null?undefined:"application/json";
   return allowPlaywrightRequest({url:new URL(path,"https://fixture.invalid"),method,mode,
     contentType,body:Buffer.from(body===null?"":JSON.stringify(body))});
 };
 assert.equal(allow("/local/login/callback","POST","HUMAN"),true);
 assert.equal(allow("/totp/verify","POST","AI"),false);
 assert.equal(allow("/auth/reset_password","POST","HUMAN"),false);
 assert.equal(allow("/auth/build_hash"),true);
 assert.equal(allow("/cases"),true);
 assert.equal(allow("/api/cases/fixture/alerts"),true);
 assert.equal(allow("/api/cases/fixture","PUT","AI",{}),false);
 for(const path of ["/api/devices/sensor-1","/api/sifter_policies/profile-1?cust_id=fixture"]){
   assert.equal(allow(path),true);
   assert.equal(allow(path,"GET","HUMAN"),false);
   assert.equal(allow(path,"PUT","AI",{}),false);
 }
 assert.equal(allow("/api/devices/sensor-1?cust_id=foreign"),false);
 assert.equal(allow("/api/sifter_policies/profile-1"),false);
 assert.equal(allow("/api/sifter_policies/profile-1?cust_id=fixture&extra=true"),false);
 for(const path of ["/api/receivers/receiver-1","/api/receivers/receiver-1?cust_id=fixture"]){
   assert.equal(allow(path),true);
   assert.equal(allow(path,"GET","HUMAN"),false);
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
 for(const path of ["/api/cust_log/parsers","/api/user_apps?cust_id=fixture","/api/traffic_filter_tags","/api/lookups?cust_id=fixture","/api/lookups/fixture-id","/api/queries","/api/view_configs","/api/enrich/private_ip_ranges",
   "/api/enrich/dns_tracking","/api/enrich/custom_geo","/api/custom_objects/dashboard?cust_id=fixture","/api/watch_status?cust_id=fixture","/api/alert_watchers/fixture-id"]){
   assert.equal(allow(path),true,path);
   assert.equal(allow(path,"POST","AI",{}),false,path);
   assert.equal(allow(path,"PUT","AI",{}),false,path);
 }
 assert.equal(allow("/api/alert_watchers/run_playbook"),false);
 assert.equal(allow("/api/queries/query-1"),true);
 assert.equal(allow("/api/queries/query-1","GET","HUMAN"),false);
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
