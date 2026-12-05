import {init,parse} from "es-module-lexer";
import {adapterData,adapterFile} from "./adapter_boundary_fixture.mjs";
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

// Traverse the reusable modules below the conditional production wiring. The resolver test
// also exercises the production wiring itself under the generic admissions profile.
async function adapterDependencies(roots,read=url=>readFile(url,"utf8")){
 await init;
 const visited=new Set(),violations=[];
 async function visit(url){
   if(visited.has(url.href))return;
   visited.add(url.href);
   const source=await read(url);
   const [imports]=parse(source,url.pathname);
   for(const entry of imports){
     if(entry.d===-2)continue; // import.meta
     if(entry.n===undefined){
       violations.push(url.pathname+": computed import "+source.slice(entry.ss,entry.se));
       continue;
     }
     if(adapterFile(entry.n)){
       violations.push(url.pathname+" > "+entry.n);
       continue;
     }
     if(entry.n.startsWith(".")||entry.n.startsWith("file:")||entry.n.startsWith("/")){
       const target=new URL(entry.n,url);
       if(/\.[cm]?js$/u.test(target.pathname))await visit(target);
     }
   }
   // Review literal file paths outside import declarations as well (for example, readFile(new URL(...))).
   for(const match of source.matchAll(/(["'`])([^"'`\r\n]+\.json)\1/gu)){
     if(adapterData.test(match[2])&&!imports.some(entry=>entry.ss<=match.index&&match.index<entry.se))
       violations.push(url.pathname+" > "+match[2]);
   }
 }
 for(const url of roots)await visit(url);
 return violations;
}

test("Core modules do not import adapter modules (UB09 ratchet)",async()=>{
 const roots=["./browser_binding.mjs","../cert-verify/browser_controller.mjs","../mcp/browser_gateway.mjs",
   "../mcp/member_channel.mjs","../mcp/dp_target.mjs","../mcp/browser_http.mjs"];
 assert.deepEqual(await adapterDependencies(roots.map(file=>new URL(file,import.meta.url))),[]);
});

test("UB09 closure detects planted adapter dependency edges",async()=>{
 const cases=[
   ["  import './dp_adapter.mjs';",{}],
   ["import './download_format.mjs';",{}],
   ["export {adapter} from './dp_adapter.mjs';",{}],
   ["import('./dp_adapter.mjs');",{}],
   ["import './helper.mjs';",{"helper.mjs":"import './dp_adapter.mjs';"}],
   ['import(`./${name}.mjs`);',{}],
   ["readFile(new URL('./dp_ui_api_vocabulary.json',import.meta.url));",{}]
 ];
 for(const [entry,files] of cases){
   const sources={"entry.mjs":entry,...files};
   const violations=await adapterDependencies([new URL("file:///fixture/entry.mjs")],
     url=>sources[url.pathname.split("/").at(-1)]);
   assert.equal(violations.length,1,entry);
 }
});
