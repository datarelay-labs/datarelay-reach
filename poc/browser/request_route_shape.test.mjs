import test from "node:test";
import assert from "node:assert/strict";
import {createRequestPathLabel,isRequestPathLabel,isRequestRouteShape,routeShape} from "./dp_request_labels.mjs";
import {sanitizeRequestDiagnostic,createRequestDiagnostics} from "./request_diagnostics.mjs";

test("route shape reveals only fixed DP route vocabulary and masks every other segment",()=>{
 assert.equal(routeShape("/api/custom_objects/dashboard/0123456789abcdef"),"/api/custom_objects/dashboard/:x");
 assert.equal(routeShape("/api/tenant_groups"),"/api/tenant_groups");
 assert.equal(routeShape("/api/cases/abc-123/alerts"),"/api/cases/:x/alerts");
 assert.equal(routeShape("/api/ui-settings/support_portal"),"/api/ui-settings/support_portal");
 // Identifiers, queries and unknown words never appear.
 assert.equal(routeShape("/api/zz-customer-acme-internal"),"/api/:x");
 assert.equal(routeShape("/api/assets/10.20.30.40"),"/api/assets/:x");
 assert.equal(routeShape("/api/a/b/c/d/e/f/g/h"),null);
 assert.equal(routeShape("/media/font.woff2"),null);
 assert.equal(routeShape("/native-login/abcdef"),null);
 assert.equal(routeShape("/api/"),null);
 assert.equal(isRequestRouteShape("/api/cases/:x"),true);
 for(const bad of ["/api/cases/abc","/api/Cases","/etc/passwd","/api/cases?x=1","/api/:x/".padEnd(120,"a"),"",null,undefined,"route:"+"a".repeat(24)])
   assert.equal(isRequestRouteShape(bad),false,String(bad));
});

test("diagnostics carry a route shape beside the keyed alias and refuse unsafe shapes",()=>{
 const events=[];
 const labels={labelPath:createRequestPathLabel(),validPath:isRequestPathLabel,validShape:isRequestRouteShape,routeShape};
 const record=createRequestDiagnostics(event=>events.push(event),labels);
 record({request:{url:new URL("https://dp.invalid/api/custom_objects/chart/AbC123xyz?secret=1"),method:"GET",fetchDest:"empty",fetchSite:"same-origin"},
   mode:"HUMAN_VERIFIED",source:"policy",reason:"denied",status:403,ms:3});
 assert.equal(events.length,1);
 assert.match(events[0].path,/^route:[a-f0-9]{24}$/u);
 assert.equal(events[0].shape,"/api/custom_objects/chart/:x");
 assert.equal(JSON.stringify(events[0]).includes("AbC123xyz"),false);
 assert.equal(JSON.stringify(events[0]).includes("secret"),false);
 const base={event:"browser_request",binding:"a".repeat(24),mode:"AI",method:"GET",path:"route:"+"b".repeat(24),category:"read",destination:"empty",source:"policy",reason:"denied",status:403,ms:1};
 assert.equal(sanitizeRequestDiagnostic({...base,shape:"/api/cases/:x"},labels)?.shape,"/api/cases/:x");
 assert.equal(sanitizeRequestDiagnostic({...base,shape:"/api/cases/real-id-1"},labels),null);
 assert.equal("shape" in sanitizeRequestDiagnostic(base),false);
 const label=createRequestPathLabel();
 assert.equal(isRequestPathLabel(label("/api/tenant_groups")),true);
});
