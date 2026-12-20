import {createRequestPathLabel} from "./dp_request_labels.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {classifyRequest,describeRequest,createEffectGate} from "./effect_gate.mjs";

const req=(method,path,extra={})=>({method,url:new URL("https://app.test"+path),fetchDest:"empty",fetchSite:"same-origin",...extra});

test("classification uses method and browser fetch metadata, never a path", () => {
 assert.equal(classifyRequest({method:"GET",fetchDest:"script",fetchSite:"same-origin"}),"render");
 assert.equal(classifyRequest({method:"GET",fetchDest:"font",fetchSite:"same-origin"}),"render");
 assert.equal(classifyRequest({method:"GET",fetchDest:"document",fetchSite:"same-origin"}),"navigation");
 assert.equal(classifyRequest({method:"GET",fetchDest:"empty",fetchSite:"same-origin"}),"read");
 assert.equal(classifyRequest({method:"POST",fetchDest:"empty",fetchSite:"same-origin"}),"effect");
 assert.equal(classifyRequest({method:"GET",fetchDest:"image",fetchSite:"cross-site"}),"effect");
 assert.equal(classifyRequest({method:"GET",fetchDest:"object",fetchSite:"same-origin"}),"effect");
});

test("descriptors never carry query values, bodies or identifiers", () => {
 const item=describeRequest(req("POST","/api/orders/8f14e45f-ceea-467f-a0e2-5f3e5c6d7a11/delete?token=secret",{body:Buffer.from("password=x")}),true);
 assert.deepEqual([item.method,item.armed,item.body_bytes],["POST",true,10]);
 assert.match(item.path,/^route:[a-f0-9]{24}$/u);
 assert.ok(!JSON.stringify(item).includes("secret")&&!JSON.stringify(item).includes("password"));
});

test("declared trust: renders, reads and effects require a declaration or grant", () => {
 const gate=createEffectGate();
 assert.equal(gate.allow(req("GET","/a.js",{fetchDest:"script"})),false);
 assert.equal(gate.allow(req("GET","/data")),false);
 assert.equal(gate.allow(req("POST","/data",{body:Buffer.from("{}")})),false);
 assert.equal(gate.drainBlocked().length,3);
 gate.permitReads(["/data"]);
 assert.equal(gate.allow(req("GET","/data/list")),true);
 assert.equal(gate.allow(req("GET","/data/logo",{fetchDest:"image"})),true);
 assert.equal(gate.allow(req("GET","/database")),false,"scope matches path segments, not string prefixes");
 assert.equal(gate.allow(req("GET","/data/list",{body:Buffer.from("x")})),false);
});

test("unknown GET and resource requests stay denied before, during and after an action", () => {
 let now=1000;
 const gate=createEffectGate({graceMs:500,now:()=>now});
 assert.equal(gate.allow(req("GET","/anything")),false);
 const release=gate.arm();
 assert.equal(gate.allow(req("GET","/anything")),false);
 release();
 assert.equal(gate.allow(req("GET","/anything")),false,"grace window after the lease");
 now+=501;
 assert.equal(gate.allow(req("GET","/anything")),false);
 assert.equal(gate.allow(req("GET","/anything",{fetchDest:"image"})),false);
});

test("exact grants bind method, path, query and body, and are single use and bounded", () => {
 let now=0;
 const gate=createEffectGate({now:()=>now});
 gate.grant({method:"POST",path:"/x",body:"{\"id\":1}",ttlMs:1000});
 assert.equal(gate.allow(req("POST","/x",{body:Buffer.from("{\"id\":2}")})),false);
 assert.equal(gate.allow(req("PUT","/x",{body:Buffer.from("{\"id\":1}")})),false);
 assert.equal(gate.allow(req("POST","/x?y=1",{body:Buffer.from("{\"id\":1}")})),false);
 assert.equal(gate.allow(req("POST","/x",{body:Buffer.from("{\"id\":1}")})),true);
 assert.equal(gate.allow(req("POST","/x",{body:Buffer.from("{\"id\":1}")})),false,"single use");
 gate.grant({method:"POST",path:"/x",body:"{}",ttlMs:1000});
 now+=1001;
 assert.equal(gate.allow(req("POST","/x",{body:Buffer.from("{}")})),false,"expired");
 assert.throws(()=>gate.grant({method:"POST",path:"x"}),/Invalid/);
 assert.throws(()=>gate.permitReads(["/a/../b"]),/Invalid/);
});

test("an adapter can declare requests; the gate never contains product routes", () => {
 const gate=createEffectGate({adapter:request=>request.url.pathname==="/declared"});
 assert.equal(gate.allow(req("GET","/declared")),true);
 assert.equal(gate.allow(req("GET","/other")),false);
 assert.throws(()=>createEffectGate({adapter:"x"}),/Invalid/);
 gate.close();
 assert.equal(gate.drainBlocked().length,0);
});

test("a native relay permit requires the private marker, exact bytes and content type",()=>{
 const gate=createEffectGate();
 const nativeEffect="34c7b7c1-5602-4ea3-8379-8fed73db28b4";
 const body=Buffer.from('{"name":"Reviewed"}');
 const revoke=gate.grant({method:"PUT",path:"/api/cases/case-1",body,nativeEffect});
 assert.equal(gate.allow(req("PUT","/api/cases/case-1",{body,contentType:"application/json"})),false);
 assert.equal(gate.allow(req("PUT","/api/cases/case-1",{body,nativeEffect,contentType:"text/plain"})),false);
 assert.equal(gate.allow(req("PUT","/api/cases/case-2",{body,nativeEffect,contentType:"application/json"})),false);
 assert.equal(gate.allow(req("PUT","/api/cases/case-1",{body,nativeEffect,contentType:"application/json"})),true);
 assert.equal(gate.allow(req("PUT","/api/cases/case-1",{body,nativeEffect,contentType:"application/json"})),false);
 revoke();
});

test("unknown path labels are stable only inside one binding and known public labels stay literal",()=>{
 const a=createEffectGate({labelPath:createRequestPathLabel()}),b=createEffectGate();
 const request=req("GET","/fixture/sample-id/data?scope=private",{fetchSite:"cross-site"});
 a.allow(request);a.allow(req("GET","/fixture/sample-id/data?scope=other",{fetchSite:"cross-site"}));b.allow(request);
 const [first,second]=a.drainBlocked(),[foreign]=b.drainBlocked();
 assert.equal(first.path,second.path);
 assert.notEqual(first.path,foreign.path);
 assert.match(first.path,/^route:[a-f0-9]{24}$/u);
 assert.equal(first.class,"effect");
 assert.doesNotMatch(JSON.stringify(first),/sample-id|private/);
 a.allow(req("GET","/api/software_version?scope=private"));
 assert.equal(a.drainBlocked()[0].path,"/api/software_version");
});
