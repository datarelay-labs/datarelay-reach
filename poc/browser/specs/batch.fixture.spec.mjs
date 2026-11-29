import {test,expect} from "@playwright/test";
import {createHash} from "node:crypto";
import {browserRead,operation} from "../read_catalog.mjs";
import {requestCurrentSessionLogout} from "../native_logout.mjs";
import {verifyNativeLogout} from "../logout_proof.mjs";
import {runNativeReadBatch} from "../../mcp/native_read_batch.mjs";

test("synthetic Chromium + SDK batch uses one native logout and denies subsequent reads",async({page,context})=>{
 const origin="https://fixture.invalid",build="fixture-build";
 const digest=createHash("sha256").update(build).digest("hex");
 let active=true,logoutCount=0,currentReads=0;
 await context.route("**/*",async r=>{
   const u=new URL(r.request().url());
   if(u.origin!==origin)return r.abort();
   const method=r.request().method();
   const respond=(status,body)=>r.fulfill({status,contentType:"application/json",body:JSON.stringify(body)});
   if(u.pathname==="/"&&method==="GET")return r.fulfill({contentType:"text/html",body:"<title>Fixture only</title>"});
   if(u.pathname==="/auth/build_hash"&&method==="GET")return respond(200,{data:build});
   if(u.pathname==="/auth/is_authenticated"&&method==="GET")return respond(200,{isAuthenticated:active});
   if(u.pathname==="/auth/getcurrentuser"&&method==="GET"){
     currentReads++;
     return active?respond(200,{data:{name:"fixture",unrelated:"never exposed"}}):respond(403,{});
   }
   if(u.pathname==="/api/auth/logout"&&method==="POST"){
     expect(u.search).toBe("");
     expect(r.request().postDataJSON()).toEqual({Module:"User",Activity:"Logout",Data:null});
     logoutCount++;active=false;
     return respond(200,{});
   }
   return respond(404,{});
 });
 await page.goto(origin);
 const read=(id,denial=false)=>page.evaluate(browserRead,{origin,op:operation(id),
   field:"name_or_email",expected:null,denial,buildDigest:digest});
 const proof={status:()=>read("auth.status"),compareVisibleIdentifier:()=>read("user.current"),
   verifyLoggedOutDenial:()=>read("user.current",true)};
 const result=await runNativeReadBatch(proof,()=>requestCurrentSessionLogout(page,origin,proof),verifyNativeLogout);
 expect(result).toEqual({mcp_sdk_connected:true,mcp_tools_verified:true,mcp_native_read:true,
  mcp_invalid_input_denied:true,mcp_unknown_operation_denied:true,logout_request:"HTTP_SUCCESS",
  native_logout_verified:true,post_logout_read_denied:true,mcp_post_logout_denied:true,logout_check:"PASS"});
 expect(logoutCount).toBe(1);expect(currentReads).toBe(2);
 expect(await requestCurrentSessionLogout(page,origin,proof)).toBe("ALREADY_ANONYMOUS");
 expect(logoutCount).toBe(1);
});
