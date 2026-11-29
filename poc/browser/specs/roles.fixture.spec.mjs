import {test,expect} from "@playwright/test";
import {createHash} from "node:crypto";
import {browserRoleRead,summarizeRoles} from "../tenant_role_proof.mjs";
test("designated synthetic accounts, projected tenant list and explicit own/foreign metadata",async({page,context})=>{
 const origin="https://fixture.invalid",build="fixture-build",digest=createHash("sha256").update(build).digest("hex");
 const A={cust_name:"MCP-Test-A",cust_id:"fixture-A"},B={cust_name:"MCP-Test-B",cust_id:"fixture-B"};
 let who="admin",calls=0,active=true,actualBuild=build,leak=false;
 const profiles={admin:{user_role:"root",priv_profile_name:"Super Admin"},"mcp-reader":{user_role:"root",priv_profile_name:"User"},"mcp-tenant":{user_role:"tenant",priv_profile_name:"User"}};
 await context.route("**/*",async r=>{
   const u=new URL(r.request().url());
   if(u.origin!==origin||r.request().method()!=="GET")return r.abort();
   const respond=(status,body)=>r.fulfill({status,contentType:"application/json",body:JSON.stringify(body)});
   if(u.pathname==="/")return r.fulfill({contentType:"text/html",body:"<title>Fixture only</title>"});
   if(u.pathname==="/auth/build_hash")return respond(200,{data:actualBuild});
   if(u.pathname==="/auth/is_authenticated")return respond(200,{isAuthenticated:active});
   if(u.pathname==="/auth/getcurrentuser")return respond(200,{data:{name:who,...profiles[who],extra:"not returned"}});
   calls++;
   if(u.pathname==="/api/tenants"){
      expect(u.searchParams.get("fields")).toBe("cust_name,cust_id");
      return respond(200,{data:who==="mcp-tenant"&&!leak?[A]:[A,B]});
   }
   if(u.pathname==="/api/tenants/fixture-A")return respond(200,{data:A});
   if(u.pathname==="/api/tenants/fixture-B")return who==="mcp-tenant"&&!leak?respond(403,{}):respond(200,{data:B});
   return respond(404,{});
 });
 await page.goto(origin);
 const run=(role,targets=null)=>page.evaluate(browserRoleRead,{origin,digest,role,targets});
 const admin=await run("admin");
 expect(admin.targets).toEqual(["fixture-A","fixture-B"]);
 who="mcp-reader";
 const reader=await run(who,admin.targets);
 expect(reader.targets).toBeNull();
 who="mcp-tenant";
 const tenant=await run(who,admin.targets);
 expect(summarizeRoles({admin:admin.report,"mcp-reader":reader.report,"mcp-tenant":tenant.report})).toEqual({
   admin_reference:true,root_user_read:true,tenant_identity_scope:true,tenant_own_metadata_read:true,
   tenant_other_metadata_not_listed:true,tenant_other_metadata_denied:true,write_test:"NOT_RUN",business_data_scope:"NOT_RUN"});
 expect(tenant.report.tenant_b_http).toBe(403);
 expect(JSON.stringify(tenant.report)).not.toContain("fixture-B");
 const before=calls;
 const mismatch=await run("admin");
 expect(mismatch.report.identity_match).toBe(false);expect(calls).toBe(before);
 active=false;expect((await run(who)).report.authenticated).toBe(false);expect(calls).toBe(before);
 active=true;actualBuild="changed";await expect(run(who)).rejects.toThrow("Unsupported build");expect(calls).toBe(before);
 actualBuild=build;leak=true;
 const wrong=await run(who,admin.targets);
 expect(summarizeRoles({admin:admin.report,"mcp-reader":reader.report,"mcp-tenant":wrong.report}).tenant_other_metadata_denied).toBe(false);
 expect(summarizeRoles({admin:admin.report,"mcp-reader":reader.report,"mcp-tenant":wrong.report}).tenant_other_metadata_not_listed).toBe(false);
});
