import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {operation,createReadProof,buildDigest,browserRead} from "./read_catalog.mjs";
test("catalog is fixed to two read-only operations",()=>{
  assert.deepEqual(operation("auth.status"),{id:"auth.status",path:"/auth/is_authenticated",method:"GET",requiresAuth:false});
  assert.equal(operation("user.current").requiresAuth,true);
  for(const id of ["user.delete","candidate.user.preferences","__proto__","constructor","https://other.example","/auth/getcurrentuser"])
    assert.throws(()=>operation(id));
  for(const input of [{path:"/other"},{method:"POST"},{headers:{}},{body:{}},null,[]])
    assert.throws(()=>operation("user.current",input));
  assert.match(buildDigest,/^[a-f0-9]{64}$/);
});
test("wrong browser origin fails before browser evaluation",async()=>{
  const p={url:()=>"https://other.example/",evaluate:()=>{throw Error("must not evaluate")}};
  const proof=createReadProof(p,"https://dp.example");
  await assert.rejects(proof.status(),/Wrong browser origin/);
  await assert.rejects(proof.verifyLoggedOutDenial(),/Wrong browser origin/);
  assert.throws(()=>proof.compare("password","x"));
});

test("native tenant candidate projects the actual fixed list contract, never arbitrary scope",async()=>{
 const origin="https://fixture.invalid",path="/api/tenants?fields=cust_name,cust_id";
 const identity={name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"tenant-a"};
 const sha=v=>createHash("sha256").update(v).digest("hex");
 const args={origin,op:{id:"tenant.list",path,method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,buildDigest:sha("fixture-build"),binding:sha(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,identity.cust_id]))};
 const oldFetch=globalThis.fetch,oldLocation=globalThis.location;
 let calls=0,mode="ok",active=true;
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json"}});
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
   assert.equal(options.method,"GET");assert.equal(options.redirect,"error");
   if(url==="/auth/build_hash")return response({data:"fixture-build"});
   if(url==="/auth/is_authenticated")return response({isAuthenticated:active});
   if(url==="/auth/getcurrentuser")return response({data:identity});
   assert.equal(url,path);calls++;
   if(mode==="denied")return response({},403);
   if(mode==="limit")return response({data:Array.from({length:101},(_,i)=>({cust_id:"t"+i,cust_name:"Fixture"}))});
   if(mode==="duplicate")return response({data:[{cust_id:"a",cust_name:"Fixture"},{cust_id:"a",cust_name:"Other"}]});
   if(mode==="malformed")return response({data:[{cust_id:"a",cust_name:7}]});
   if(mode==="lost")active=false;
   return response({data:[{cust_id:"tenant-a",cust_name:"Fixture",secret:"discard"}]});
 };
 try{
  active=false;assert.deepEqual(await browserRead(args),{status:"AUTH_REQUIRED"});assert.equal(calls,0);
  active=true;assert.deepEqual(await browserRead(args),{status:"OK",data:{items:[{cust_id:"tenant-a",cust_name:"Fixture"}],completeness:"unverified"}});
  for(const [m,status] of [["denied","FORBIDDEN"],["limit","LIMIT_EXCEEDED"],["duplicate","UPSTREAM_ERROR"],["malformed","UPSTREAM_ERROR"],["lost","AUTH_REQUIRED"]]){
    mode=m;assert.deepEqual(await browserRead(args),{status});
  }
  const count=calls;
  await assert.rejects(browserRead({...args,op:{...args.op,path:"/api/tenants?cust_id=other"}}));
  assert.equal(calls,count);assert.throws(()=>operation("tenant.list"));
 }finally{globalThis.fetch=oldFetch;if(oldLocation===undefined)delete globalThis.location;else globalThis.location=oldLocation;}
});
