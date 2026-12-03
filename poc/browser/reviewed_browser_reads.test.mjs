import {test} from "node:test";
import {createHash} from "node:crypto";
import assert from "node:assert/strict";
import {reviewedBrowserReads,createReviewedBrowserScope} from "./reviewed_browser_reads.mjs";
import {createReviewedUpload,matchesReviewedMultipart} from "./reviewed_upload.mjs";
import {createReviewedDownload,validDownloadBytes} from "./reviewed_download.mjs";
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


test("a reviewed ordinary GET query requires exactly the verified tenant and no other input",()=>{
 const rule={...get("/equipment/{uuid}/summary","empty"),query:"native_cust_id"};
 const contracts=reviewedBrowserReads([{...ordinary,reads:[ordinary.reads[0],rule]},manual]);
 const request=(scope,search)=>scope.allow({url:new URL(data+search,origin),method:"GET",fetchSite:"same-origin",fetchDest:"empty"});
 const tenant="tenant-fixture";
 const tenantDigest=createHash("sha256").update(tenant).digest("hex");
 const scope=createReviewedBrowserScope(contracts,origin,pin);
 assert.equal(request(scope,"?cust_id="+tenant),false);
 scope.enableOrdinary(tenantDigest);
 assert.equal(request(scope,"?cust_id="+tenant),true);
 for(const search of ["","?cust_id=foreign","?cust_id=all-tenants","?cust_id="+tenant+"&cust_id=foreign",
  "?cust_id="+tenant+"&other=x","?cust_id=tenant%2Dfixture","?cust_id="+tenant+"&","?%63ust_id="+tenant])
  assert.equal(request(scope,search),false,search);
 scope.close();
 assert.equal(request(scope,"?cust_id="+tenant),false);
 const unscoped=createReviewedBrowserScope(contracts,origin,pin);
 unscoped.enableOrdinary();
 assert.equal(unscoped.document(document),true);
 assert.equal(request(unscoped,"?cust_id="+tenant),false);
 for(const invalid of [{...manual,reads:[...manual.reads,rule]},
  {...ordinary,reads:[ordinary.reads[0],{...rule,destination:"script"}]},
  {...ordinary,reads:[ordinary.reads[0],{...rule,method:"HEAD"}]}])
  assert.throws(()=>reviewedBrowserReads([invalid]),/Invalid reviewed browser request/);
});

test("frame pixel capture requires a separate exact reviewed opt-in and current member approval",()=>{
 const path="/embedded-report",frame={method:"GET",path,destination:"iframe"};
 const contract={...manual,reads:[...manual.reads,frame,{...frame,path:"/embedded-chart",capture:true}]};
 const scope=createReviewedBrowserScope(reviewedBrowserReads([contract]),origin,pin);
 assert.equal(scope.frame(origin+path),false);
 assert.equal(scope.captureFrame(origin+"/embedded-chart"),false);
 assert.deepEqual(scope.choices(),[{id:"manual",pages:["/specific-page"],capture_frames:["/embedded-chart"]}]);
 assert.equal(scope.activate("manual"),true);
 assert.equal(scope.frame(origin+path),true);
 assert.equal(scope.captureFrame(origin+path),false);
 assert.equal(scope.captureFrame(origin+"/embedded-chart"),true);
 for(const url of [origin+"/embedded-chart?private=fixture",origin+"/embedded-chart#x","https://other.invalid/embedded-chart"])
   assert.equal(scope.captureFrame(url),false);
 scope.clear();
 assert.equal(scope.captureFrame(origin+"/embedded-chart"),false);
 for(const read of [{...frame,capture:false},{...frame,capture:true,method:"HEAD"},
  {...frame,capture:true,path:"/auth/login"},{...frame,capture:true,path:"/api/users"},{...frame,capture:true,destination:"document"}])
   assert.throws(()=>reviewedBrowserReads([{...manual,reads:[...manual.reads,read]}]),/Invalid reviewed browser request/);
});

test("reviewed download contracts require active exact one-use browser permits and verify original content",()=>{
 const path="/api/fixture-export",spec={name:"report.csv",mime_type:"text/csv",max_bytes:1024};
 const rule={method:"GET",path,destination:"empty",download:spec};
 const scope=createReviewedBrowserScope(reviewedBrowserReads([{...manual,reads:[...manual.reads,rule]}]),origin,pin);
 const url=origin+path,downloads=createReviewedDownload({contractFor:scope.downloadContract});
 assert.equal(downloads.begin(url),null);
 assert.equal(scope.activate("manual"),true);
 assert.deepEqual(scope.choices()[0].downloads,[{path,...spec}]);
 assert.equal(scope.allow({url:new URL(url),method:"GET",fetchSite:"same-origin",fetchDest:"empty"}),false);
 for(const wrong of [url+"?id=foreign",url+"#fragment","https://other.invalid"+path])
   assert.equal(downloads.begin(wrong),null);
 const permit=downloads.begin(url);
 const request={url:new URL(url),method:"GET",fetchSite:"same-origin",fetchDest:"empty",nativeEffect:permit.marker};
 assert.equal(downloads.allow({...request,method:"POST"}),false);
 assert.equal(downloads.allow({...request,nativeEffect:"download-other"}),false);
 assert.equal(downloads.allow(request),true);
 assert.equal(downloads.allow(request),false);
 const body=Buffer.from("severity,count\nHigh,2\n");
 const response={status:200,headers:{"content-disposition":'attachment; filename="report.csv"',"content-type":"text/csv; charset=utf-8"},body};
 for(const bad of [{...response,status:302},{...response,headers:{...response.headers,"content-type":"text/html"}},
  {...response,headers:{...response.headers,"content-disposition":'attachment; filename="other.csv"'}},
  {...response,body:Buffer.alloc(1025,65)},{...response,body:Buffer.from([255,254])}]){
   assert.equal(downloads.accept(request,bad),false);
 }
 assert.equal(downloads.accept(request,response),true);
 assert.deepEqual(permit.take().bytes,body);
 assert.equal(permit.take(),null);
 assert.equal(downloads.accept(request,response),false);
 permit.close();
 const next=downloads.begin(url);
 assert.equal(downloads.allow({...request,nativeEffect:next.marker}),true);
 scope.clear();
 assert.equal(downloads.accept({...request,nativeEffect:next.marker},response),false);
 assert.equal(next.take(),null);
 downloads.close();
 assert.equal(validDownloadBytes(Buffer.from("not-json"),{name:"a.json",mime_type:"application/json",max_bytes:10}),false);
 for(const bad of [{...rule,method:"POST"},{...rule,download:{...spec,name:"../report.csv"}},
  {...rule,download:{...spec,mime_type:"application/octet-stream"}},{...rule,download:{...spec,max_bytes:99999999}}])
   assert.throws(()=>reviewedBrowserReads([{...manual,reads:[...manual.reads,bad]}]),/Invalid reviewed browser request/);
});

test("single-file data import requires exact bytes, current reference and one trusted approval",()=>{
 const contract={id:"import-data",document:"/specific-page",path:"/api/import-data",field:"file",name:"values.json",
   mime_type:"application/json",max_bytes:1024,validation:"token-list-v1"};
 const scopes=createReviewedBrowserScope(reviewedBrowserReads([{...manual,uploads:[contract]}]),origin,pin);
 let now=100;
 const upload=createReviewedUpload({origin,contractFor:scopes.uploadContract,clock:()=>now});
 const target={document:origin+contract.document,action:origin+contract.path,field:"file",
   revision:"fixture-revision",ref:"fixture-ref",account:"a".repeat(64)};
 const bytes=Buffer.from('["alpha","beta"]');
 assert.equal(upload.request(target),null);
 assert.equal(scopes.activate("manual"),true);
 const pending=upload.request(target);
 assert.equal(pending.state,"AWAITING_FILE");
 assert.equal(upload.begin(target),null);
 for(const [name,data] of [["other.json",bytes],["values.json",Buffer.from('["alpha","alpha"]')],
  ["values.json",Buffer.from('{"code":"not-a-data-list"}')],["values.json",Buffer.from('["invalid space"]')]])
  assert.equal(upload.select(pending.id,name,data),false);
 assert.equal(upload.select(pending.id,"values.json",bytes),true);
 assert.equal(upload.begin(target),null);
 assert.equal(upload.decide(pending.id,"APPROVE"),true);
 assert.equal(upload.begin({...target,ref:"foreign"}),null);
 const permit=upload.begin(target);
 assert.ok(permit);
 assert.equal(upload.begin(target),null);
 const boundary="fixture-boundary";
 const body=Buffer.concat([Buffer.from('--'+boundary+'\r\nContent-Disposition: form-data; name="file"; filename="values.json"\r\nContent-Type: application/json\r\n\r\n'),bytes,
  Buffer.from('\r\n--'+boundary+'--\r\n')]);
 const request={method:"POST",url:new URL(target.action),fetchSite:"same-origin",contentType:"multipart/form-data; boundary="+boundary,body};
 assert.equal(matchesReviewedMultipart(request,contract,bytes),true);
 assert.equal(upload.allow({...request,body:Buffer.concat([body,Buffer.from("extra")])}),false);
 assert.equal(upload.allow({...request,fetchSite:"cross-site"}),false);
 assert.equal(upload.allow(request),true);
 assert.equal(upload.allow(request),false);
 upload.observe(request,{status:303});
 assert.equal(permit.response(),303);
 permit.close();
 assert.equal(upload.view(),null);
 const next=upload.request(target);
 assert.equal(upload.select(next.id,"values.json",bytes),true);
 assert.equal(upload.decide(next.id,"DENY"),true);
 assert.equal(upload.begin(target),null);
 const expired=upload.request(target);
 now+=120000;
 assert.equal(upload.select(expired.id,"values.json",bytes),false);
 const last=upload.request(target);
 scopes.clear();
 assert.equal(upload.select(last.id,"values.json",bytes),false);
 upload.close();
});
