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
 assert.deepEqual([item.method,item.path,item.armed,item.body_bytes],["POST","/api/orders/?/delete",true,10]);
 assert.ok(!JSON.stringify(item).includes("secret")&&!JSON.stringify(item).includes("password"));
});

test("declared trust: render passes, everything else is refused and recorded until granted or scoped", () => {
 const gate=createEffectGate();
 assert.equal(gate.allow(req("GET","/a.js",{fetchDest:"script"})),true);
 assert.equal(gate.allow(req("GET","/data")),false);
 assert.equal(gate.allow(req("POST","/data",{body:Buffer.from("{}")})),false);
 assert.equal(gate.drainBlocked().length,2);
 gate.permitReads(["/data"]);
 assert.equal(gate.allow(req("GET","/data/list")),true);
 assert.equal(gate.allow(req("GET","/database")),false,"scope matches path segments, not string prefixes");
 assert.equal(gate.allow(req("GET","/data/list",{body:Buffer.from("x")})),false);
});

test("protocol trust: reads pass outside an action lease and are refused inside it", () => {
 let now=1000;
 const gate=createEffectGate({readTrust:"protocol",graceMs:500,now:()=>now});
 assert.equal(gate.allow(req("GET","/anything")),true);
 const release=gate.arm();
 assert.equal(gate.allow(req("GET","/anything")),false);
 release();
 assert.equal(gate.allow(req("GET","/anything")),false,"grace window after the lease");
 now+=501;
 assert.equal(gate.allow(req("GET","/anything")),true);
 assert.equal(gate.allow(req("POST","/anything",{body:Buffer.from("{}")})),false,"unsafe methods never ride on protocol trust");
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
