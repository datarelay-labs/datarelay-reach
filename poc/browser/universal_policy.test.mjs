import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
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
 const adapters=/^(?:dp_adapter|dp_session_auth|dp_browser_surfaces|dp_browser_tools|read_catalog|reviewed_[a-z_]+|public_native_operations|bound_identity|tenant_role_proof|native_chart_proof|[a-z_]+_permit|playwright_policy|post_install_audit)\.mjs$/;
 const core=["universal_policy.mjs","pinned_browser_proxy.mjs","pinned_transport.mjs","effect_gate.mjs","request_diagnostics.mjs",
   "request_path_label.mjs","playwright_semantics.mjs","session_artifacts.mjs","playwright_session.mjs",
   "playwright_navigation.mjs","download_format.mjs","playwright_capture.mjs","playwright_protected_view.mjs","../mcp/browser_tools.mjs"];
 const knownViolations=new Set();
 const found=new Set();
 for(const file of core){
   const source=await readFile(new URL(file,import.meta.url),"utf8");
   const imports=/^(?:import|export)\s+[^;'"]*?\bfrom\s*['"]([^'"]+)['"]|^import\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]/gmu;
   for(const [,staticImport,sideEffect,dynamicImport] of source.matchAll(imports)){
     const imported=(staticImport??sideEffect??dynamicImport).split("/").at(-1);
     if(adapters.test(imported))found.add(file+">"+imported);
   }
 }
 assert.deepEqual([...found].filter(item=>!knownViolations.has(item)),[],"new Core to adapter import");
 assert.deepEqual([...knownViolations].filter(item=>!found.has(item)),[],"remove resolved violation from the list");
});
