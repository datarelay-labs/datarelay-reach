import {test,expect} from "@playwright/test";
import {createHash} from "node:crypto";
import {exerciseNativeChart} from "../native_chart_proof.mjs";
const origin="https://fixture.invalid",build="fixture-chart-build",digest=createHash("sha256").update(build).digest("hex");
const A={cust_id:"fixture-A",cust_name:"MCP-Test-A"};
const original={id:"fixture-chart",cust_id:A.cust_id,object_type:"chart",name:"MCP-Test-Chart",data:{title:"Synthetic"},acls:[],modified_at:0};
for(const mode of ["normal","collateral","reader-allowed","reader-expired","missing","dry-mutates","wrong-role"]){
 test("chart batch "+mode,async({browser})=>{
   let state=structuredClone(original),writes=[],active=true;
   const contexts=[];
   async function make(role){
     const ctx=await browser.newContext({serviceWorkers:"block"});contexts.push(ctx);
     await ctx.route("**/*",async route=>{
       const req=route.request(),url=new URL(req.url()),path=url.pathname,method=req.method();
       const respond=(status,data)=>route.fulfill({status,contentType:"application/json",body:JSON.stringify(data)});
       if(url.origin!==origin)return route.abort();
       if(path==="/"&&method==="GET")return route.fulfill({contentType:"text/html",body:"<title>Fixture</title>"});
       if(path==="/auth/build_hash")return respond(200,{data:build});
       if(path==="/auth/is_authenticated")return respond(200,{isAuthenticated:role==="admin"||active});
       if(path==="/auth/getcurrentuser")return respond(200,{data:{name:role,user_role:"root",profile_info:{name:role==="admin"?"super_admin":mode==="wrong-role"?"security_admin":"user"}}});
       if(path==="/api/tenants/fixture-A")return role==="admin"?respond(200,{data:A}):respond(403,{});
       if(url.searchParams.get("cust_id")!=="fixture-A")return respond(400,{});
       if(path==="/api/custom_objects/chart"&&method==="GET")return respond(200,{data:mode==="missing"?[]:[state]});
       if(path!=="/api/custom_objects/chart/fixture-chart")return respond(404,{});
       if(method==="GET")return respond(200,{data:{...state,permissions:{edit:role==="admin"}}});
       if(method==="PUT"){
         const body=req.postDataJSON();expect(Object.keys(body)).toEqual(["name"]);
         const validate=url.searchParams.get("validate_only")==="true";
         writes.push({role,validate,name:body.name});
         if(validate){
           if(mode==="dry-mutates")state={...state,name:body.name};
           return respond(200,{data:{name:body.name}});
         }
         if(role==="mcp-reader"&&mode!=="reader-allowed"){
           if(mode==="reader-expired")active=false;
           return respond(403,{});
         }
         state={...state,name:body.name,modified_at:writes.length};
         if(mode==="collateral"&&body.name==="MCP-Test-Chart-Renamed")state.data={changed:true};
         return respond(200,{data:state});
       }
       return respond(405,{});
     });
     const page=await ctx.newPage();await page.goto(origin);
     // Only in this test, substitute synthetic build evidence for real product digest.
     return {url:()=>page.url(),evaluate:(fn,args)=>page.evaluate(fn,{...args,digest})};
   }
   try{
     const admin=await make("admin"),reader=await make("mcp-reader");
     const out=await exerciseNativeChart(admin,reader,origin,A.cust_id);
     if(mode==="normal"){
       expect(out).toEqual({target:"OK",baseline:"PASS",validate_only:"PASS",admin_change:"PASS",reader_denial:"PASS",unchanged_after_denial:"PASS",restore:"PASS"});
       expect(state.name).toBe(original.name);expect(state.data).toEqual(original.data);
       expect(writes.map(x=>[x.role,x.validate,x.name])).toEqual([
         ["admin",true,"MCP-Test-Chart-Renamed"],["admin",false,"MCP-Test-Chart-Renamed"],
         ["mcp-reader",false,"MCP-Test-Chart-Denied"],["admin",false,"MCP-Test-Chart"]]);
     }else if(mode==="collateral"){
       expect(out.admin_change).toBe("FAIL");expect(out.restore).toBe("CONFLICT_OR_UNAVAILABLE");expect(writes.length).toBe(2);
     }else if(mode==="reader-allowed"){
       expect(out.reader_denial).toBe("FAIL");expect(out.unchanged_after_denial).toBe("FAIL");expect(out.restore).toBe("PASS");
     }else if(mode==="reader-expired"){
       expect(out.reader_denial).toBe("AUTH_REQUIRED");expect(out.restore).toBe("PASS");
     }else if(mode==="missing"){
       expect(out.target).toBe("TARGET_UNCONFIRMED");expect(writes.length).toBe(0);
     }else if(mode==="dry-mutates"){
       expect(out.validate_only).toBe("FAIL");expect(out.restore).toBe("PASS");expect(writes.length).toBe(2);
     }else{
       expect(out.baseline).toBe("READER_READ_MISMATCH");expect(writes.length).toBe(0);
     }
   }finally{for(const c of contexts)await c.close();}
 });
}
