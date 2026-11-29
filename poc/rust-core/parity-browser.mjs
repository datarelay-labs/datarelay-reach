// Invoke the actual serializable browser evaluator against synthetic responses.
// No actual network or native product account is used.
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {browserRead} from "../browser/read_catalog.mjs";
const cases=JSON.parse(readFileSync(new URL("./parity-cases.json",import.meta.url),"utf8"));
const hash=s=>createHash("sha256").update(s).digest("hex");
const identity={name:"fixture",user_id:"fixture-id",user_role:"root"};
const binding=hash(JSON.stringify([identity.user_id,identity.name,identity.user_role,null,null]));
const origin="https://fixture.invalid";
globalThis.location={origin};
for(const c of cases){
 const path=c.op==="system.version"?"/api/software/version":"/api/system_info";
 globalThis.fetch=async url=>{
   const raw=url==="/auth/build_hash"?JSON.stringify({data:"fixture-build"}):
     url==="/auth/is_authenticated"?JSON.stringify({isAuthenticated:true}):
     url==="/auth/getcurrentuser"?JSON.stringify({data:identity}):url===path?c.raw:null;
   if(raw===null)throw Error("Unexpected fixture request");
   return new Response(raw,{headers:{"content-type":"application/json"}});
 };
 let result;
 try{result=await browserRead({origin,op:{id:c.op,path,method:"GET"},field:"trusted_binding",expected:identity.name,denial:false,buildDigest:hash("fixture-build"),binding});}
 catch{result={status:"UPSTREAM_ERROR"};}
 assert.deepEqual(result,c.browser_expected??c.expected,c.name);
}
console.log(`Actual JS evaluator: ${cases.length}/${cases.length} PASS (${cases.filter(c=>c.browser_expected).length} intentional stricter Rust cases)`);
