import {test,expect} from "@playwright/test";
import {createHash} from "node:crypto";
import {browserRead,operation} from "../read_catalog.mjs";

test("read catalog evaluator gates build, session and exact identity; returns only bounded projections",async({page,context})=>{
  const origin="https://fixture.invalid";
  let authenticated=false, build="fixture-build", userCalls=0, preferenceCalls=0, mode="normal",userId="fixture-id",scope="root",custId="fixture-A",systemCalls=0,systemMode="normal";
  const digest=createHash("sha256").update(build).digest("hex");
  await context.route("**/*",async r=>{
    const u=new URL(r.request().url());
    if(u.origin!==origin||r.request().method()!=="GET") return r.abort();
    const respond=(status,body)=>r.fulfill({status,contentType:"application/json",body:JSON.stringify(body)});
    if(u.pathname==="/") return r.fulfill({contentType:"text/html",body:"<title>Fixture only</title>"});
    if(u.pathname==="/auth/build_hash") return respond(200,{data:build});
    if(u.pathname==="/auth/is_authenticated") return respond(200,{isAuthenticated:authenticated});
    if(u.pathname==="/api/user-settings"){
      preferenceCalls++;
      if(!authenticated)return respond(403,{});
      return respond(200,{locale:{timezone:"UTC",language:"en"},settings:{unrelated:"not returned"}});
    }
    if(["/api/software/version","/api/system_info"].includes(u.pathname)){
      systemCalls++;
      if(systemMode==="forbidden")return respond(403,{});
      if(systemMode==="change-account")userId="changed-after-read";
      if(systemMode==="expire")authenticated=false;
      if(systemMode==="malformed")return respond(200,{data:{software_version:"<unexpected>",is_dark_site:2}});
      return respond(200,{data:{software_version:"7.0.0s",is_dark_site:1,token:"fixture-secret",uid:"private-id",most_recent_upgrade:{secret:"fixture-secret"}}});
    }
    if(u.pathname==="/auth/getcurrentuser"){
      userCalls++;
      if(!authenticated)return respond(401,{});
      if(mode==="oversize")return respond(200,{data:{name:"fixture",extra:"x".repeat(270000)}});
      return respond(200,{data:{name:"fixture",email:"fixture@example.invalid",user_id:userId,user_role:scope,cust_id:custId,unrelated:"not returned"}});
    }
    return respond(404,{});
  });
  await page.goto(origin);
  const run=(id,extra={})=>page.evaluate(browserRead,{origin,op:operation(id),field:"name",expected:"fixture",denial:false,buildDigest:digest,...extra});
  await expect(run("user.current",{op:{id:"user.current",method:"GET",path:"/other"}})).rejects.toThrow("Unsupported PoC operation");
  const prefs=(extra={})=>page.evaluate(browserRead,{origin,
    op:{id:"candidate.user.preferences",path:"/api/user-settings",method:"GET"},
    field:"UTC",expected:"en",denial:false,buildDigest:digest,...extra});
  expect(await prefs()).toEqual({preferences_read:false,timezone_match:false,language_match:false});
  expect(preferenceCalls).toBe(0);
  expect(await run("auth.status")).toEqual({authenticated:false});
  expect(await run("user.current")).toEqual({authenticated:false,identity_match:false});
  expect(userCalls).toBe(0);
  expect(await run("user.current",{denial:true})).toEqual({denied:true});
  authenticated=true;
  expect(await prefs()).toEqual({preferences_read:true,timezone_match:true,language_match:true});
  expect(await prefs({field:"Asia/Seoul",expected:"ko"})).toEqual({preferences_read:true,timezone_match:false,language_match:false});
  expect(await run("user.current")).toEqual({authenticated:true,current_user_read:true,identity_match:true});
  expect(await run("user.current",{expected:"Fixture"})).toEqual({authenticated:true,current_user_read:true,identity_match:false});
  expect(await run("user.current",{field:"email",expected:"fixture@example.invalid"})).toEqual({authenticated:true,current_user_read:true,identity_match:true});
  expect(await run("user.current",{field:"name_or_email",expected:"fixture"})).toEqual({authenticated:true,current_user_read:true,identity_match:true});
  expect(await run("user.current",{field:"name_or_email",expected:"fixture@example.invalid"})).toEqual({authenticated:true,current_user_read:true,identity_match:true});
  expect(await run("user.current",{field:"name_or_email",expected:null})).toEqual({authenticated:true,current_user_read:true,identity_match:false});
  expect(await run("user.current",{field:"name_or_email",expected:"fixture/fixture@example.invalid/fixture"})).toEqual({authenticated:true,current_user_read:true,identity_match:false});
  const bound=await run("user.current",{field:"trusted_binding"});
  expect(bound.identity_match).toBe(true);
  expect(bound.binding).toMatch(/^[a-f0-9]{64}$/);
  expect(await run("user.current",{field:"trusted_binding",binding:bound.binding})).toEqual({authenticated:true,current_user_read:true,identity_match:true});
  const candidate=(id,extra={})=>page.evaluate(browserRead,{origin,op:{id,path:id==="system.version"?"/api/software/version":"/api/system_info",method:"GET"},field:"trusted_binding",expected:"fixture",binding:bound.binding,denial:false,buildDigest:digest,...extra});
  expect(await candidate("system.version")).toEqual({status:"OK",data:{software_version:"7.0.0s"}});
  expect(await candidate("system.info")).toEqual({status:"OK",data:{is_dark_site:true}});
  systemMode="forbidden";
  expect(await candidate("system.info")).toEqual({status:"FORBIDDEN"});
  systemMode="malformed";
  expect(await candidate("system.version")).toEqual({status:"UPSTREAM_ERROR"});
  expect(await candidate("system.info")).toEqual({status:"UPSTREAM_ERROR"});
  systemMode="change-account";
  expect(await candidate("system.info")).toEqual({status:"AUTH_REQUIRED"});
  userId="fixture-id";systemMode="expire";
  expect(await candidate("system.version")).toEqual({status:"AUTH_REQUIRED"});
  authenticated=true;systemMode="normal";
  const beforeSystem=systemCalls;
  expect(await candidate("system.info",{expected:"wrong"})).toEqual({status:"AUTH_REQUIRED"});
  await expect(candidate("system.info",{binding:null})).rejects.toThrow("Existing native identity required");
  await expect(candidate("system.info",{op:{id:"system.info",path:"/connect/api/v1/system_info",method:"GET"}})).rejects.toThrow("Unsupported PoC operation");
  expect(systemCalls).toBe(beforeSystem);
  userId="other-id";
  expect((await run("user.current",{field:"trusted_binding",binding:bound.binding})).identity_match).toBe(false);
  userId="fixture-id";custId="fixture-B";
  expect((await run("user.current",{field:"trusted_binding",binding:bound.binding})).identity_match).toBe(false);
  custId="fixture-A";scope="tenant";
  expect((await run("user.current",{field:"trusted_binding",binding:bound.binding})).identity_match).toBe(false);
  scope="root";userId="";
  expect((await run("user.current",{field:"trusted_binding"})).identity_match).toBe(false);
  userId="fixture-id";
  await expect(run("user.current",{denial:true})).rejects.toThrow("Expected unauthenticated");
  mode="oversize";
  await expect(run("user.current")).rejects.toThrow("Response too large");
  mode="normal"; build="different";
  const before=userCalls, prefsBefore=preferenceCalls;
  await expect(run("user.current")).rejects.toThrow("Unsupported product build");
  expect(userCalls).toBe(before);
  await expect(prefs()).rejects.toThrow("Unsupported product build");
  expect(preferenceCalls).toBe(prefsBefore);
  build="fixture-build"; authenticated=false;
  expect(await run("user.current",{denial:true})).toEqual({denied:true});
});
