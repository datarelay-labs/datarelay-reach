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
 assert.equal(allow("/api/unknown","GET","AI"),false);
 assert.equal(allow("/api/unknown","POST","AI",{}),false);
 assert.equal(allow("/api/asset_events","POST","AI",{}),true);
 assert.equal(allow("/api/asset_events","POST","AI",[]),false);
 const logout={Module:"User",Activity:"Logout",Data:null};
 assert.equal(allow("/api/auth/logout","POST","CLEANUP",logout),true);
 assert.equal(allow("/api/auth/logout","POST","AI",logout),false);
 assert.equal(allow("/api/auth/logout?clear_all_user_sessions","POST","CLEANUP",logout),false);
 assert.equal(allow("/auth/getcurrentuser","GET","CLEANUP"),true);
});
