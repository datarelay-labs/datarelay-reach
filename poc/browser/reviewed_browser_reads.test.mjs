import {test} from "node:test";
import assert from "node:assert/strict";
import {reviewedBrowserReads,createReviewedBrowserScope} from "./reviewed_browser_reads.mjs";
import {buildDigest} from "./read_catalog.mjs";

const origin="https://fixture.invalid",pin="sha256//"+Buffer.alloc(32).toString("base64");
const objectId="17ddc8ab-1cbc-4383-aa1b-a76673a16a01";
const document="/equipment/"+objectId+"/overview",data="/equipment/"+objectId+"/summary";
const get=(path,destination)=>({method:"GET",path,destination});
const ordinary={id:"equipment",origin,pin,build_sha256:buildDigest,activation:"ordinary",
 reads:[get("/equipment/{uuid}/overview","document"),get("/equipment/{uuid}/summary","empty")]};
const manual={id:"manual",origin,pin,build_sha256:buildDigest,reads:[get("/specific-page","document")]};

test("ordinary reviewed route families become available after native hand-back without granting unrelated reads",()=>{
 const scope=createReviewedBrowserScope(reviewedBrowserReads([ordinary,manual]),origin,pin);
 const request=(path,extras={})=>scope.allow({url:new URL(path,origin),method:"GET",fetchSite:"same-origin",fetchDest:"empty",...extras});
 assert.equal(scope.document(document),false);
 assert.equal(request(data),false);
 assert.deepEqual(scope.choices(),[{id:"manual",pages:["/specific-page"]}]);
 scope.enableOrdinary();
 assert.equal(scope.document(document),true);
 assert.equal(request(data),true);
 assert.equal(request(document,{fetchDest:"document",fetchSite:"none"}),true);
 assert.equal(scope.document("/specific-page"),false);
 for(const path of ["/equipment/purge/overview","/equipment/{uuid}/overview",document+"?mode=write",document+"/extra"])
  assert.equal(scope.document(path),false,path);
 for(const options of [{method:"POST"},{method:"HEAD"},{body:Buffer.from("body")},{fetchSite:"cross-site"},{fetchDest:"script"}])
  assert.equal(request(data,options),false);
 for(const path of [data+"?mode=write","https://other.invalid"+data,"/equipment/ui-preferences","/login","/auth/getcurrentuser"])
  assert.equal(request(path),false,path);
 assert.equal(scope.frame(origin+document),false);
 assert.equal(scope.activate("equipment"),false);
 assert.equal(scope.activate("manual"),true);
 assert.equal(scope.document("/specific-page"),true);
 scope.clear();
 assert.equal(scope.document("/specific-page"),false);
 assert.equal(scope.document(document),true);
});

test("ordinary browser contracts match the exact DP origin, pin and reviewed build",()=>{
 for(const [candidate,target,actualPin] of [
  [ordinary,"https://other.invalid",pin],
  [ordinary,origin,"sha256//"+Buffer.alloc(32,1).toString("base64")],
  [{...ordinary,build_sha256:"0".repeat(64)},origin,pin]
 ]){
  const scope=createReviewedBrowserScope(reviewedBrowserReads([candidate]),target,actualPin);
  scope.enableOrdinary();
  assert.equal(scope.document(document),false);
 }
});

test("ordinary read rules reject wildcard syntax, credentials routes, iframe and mutating methods",()=>{
 for(const read of [get("/equipment/*","document"),get("/equipment/{unknown}","document"),
  get("/equipment/a{uuid}","document"),get("/login","document"),get("/","document"),
  get("/auth/entry","empty"),get("/local/entry","script"),get("/api/auth/logout","empty"),get("/api/users","document"),
  get("/equipment/help","iframe"),{method:"POST",path:"/equipment/ui-preferences",destination:"empty"}]){
  assert.throws(()=>reviewedBrowserReads([{...ordinary,reads:[...ordinary.reads,read]}]),/Invalid reviewed browser request/);
 }
});
