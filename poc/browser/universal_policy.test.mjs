import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {fileURLToPath} from "node:url";
import {createEffectGate} from "./effect_gate.mjs";
import {POLICY_PROFILES,allowUniversalRequest,isPolicyProfile} from "./universal_policy.mjs";

const req=(method,path,extra={})=>({method,url:new URL(path,"https://target.invalid"),body:Buffer.alloc(0),fetchDest:"empty",fetchSite:"same-origin",...extra});

test("universal admission adds no path, method or effect rule in any live phase",()=>{
 for(const mode of ["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI","CLEANUP"])
   assert.equal(allowUniversalRequest({mode}),true,mode);
 assert.equal(allowUniversalRequest({mode:"CLOSED"}),false);
 assert.equal(allowUniversalRequest({mode:"NOPE"}),false);
 assert.equal(allowUniversalRequest(),false);
 assert.deepEqual([...POLICY_PROFILES],["reviewed","universal"]);
 assert.equal(isPolicyProfile("universal"),true);
 assert.equal(isPolicyProfile("allow-all"),false);
});

test("an effect gate over the universal adapter blocks nothing and records no denial",()=>{
 const gate=createEffectGate({adapter:()=>allowUniversalRequest({mode:"AI"})});
 const release=gate.arm();
 for(const request of [req("GET","/anything/new?x=1"),req("POST","/api/never/registered",{body:Buffer.from("{}")}),
   req("PUT","/api/x/1",{body:Buffer.from("{}")}),req("DELETE","/api/x/1"),req("GET","/img.png",{fetchDest:"image"}),
   req("GET","/doc",{fetchDest:"document",fetchSite:"none"})])
   assert.equal(gate.allow(request),true,request.method+" "+request.url.pathname);
 release();
 assert.deepEqual(gate.drainBlocked(),[]);
 assert.equal(gate.stats().blocked,0);
});

// UB09 ratchet: Core modules must not import product-adapter modules. Existing violations are listed explicitly and
// may only shrink; a new Core-to-adapter import fails this test.
test("Core modules do not import adapter modules (UB09 ratchet)",async()=>{
 const adapters=/^(?:dp_browser_surfaces|read_catalog|reviewed_[a-z_]+|public_native_operations|bound_identity|tenant_role_proof|native_chart_proof|planned_body_permit|playwright_policy)\.mjs$/;
 const core=["universal_policy.mjs","pinned_browser_proxy.mjs","pinned_transport.mjs","effect_gate.mjs","request_diagnostics.mjs",
   "request_path_label.mjs","playwright_semantics.mjs","session_artifacts.mjs"];
 const knownViolations=new Set(["pinned_browser_proxy.mjs>reviewed_download.mjs","session_artifacts.mjs>reviewed_download.mjs"]);
 const found=new Set();
 for(const file of core){
   const text=await readFile(fileURLToPath(new URL("./"+file,import.meta.url)),"utf8");
   for(const match of text.matchAll(/^import\s[^;]*?from\s+"\.\/([^"]+\.mjs)"/gmu))
     if(adapters.test(match[1]))found.add(file+">"+match[1]);
 }
 assert.deepEqual([...found].filter(item=>!knownViolations.has(item)),[],"new Core to adapter import");
 assert.deepEqual([...knownViolations].filter(item=>!found.has(item)),[],"remove resolved violation from the list");
});
