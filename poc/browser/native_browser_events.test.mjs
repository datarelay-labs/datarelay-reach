import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import {announced,createDownloadResponses} from "./file_transfer.mjs";
import {observeNativeBrowser,observeNativeDownloadHeaders} from "./native_browser_events.mjs";
import {sanitizeRequestDiagnostic} from "./request_diagnostics.mjs";

const origin="https://fixture.invalid";
const request=(path,type,error)=>({
 url:()=>origin+path,method:()=>"GET",resourceType:()=>type,failure:()=>({errorText:error}),isNavigationRequest:()=>type==="document"
});
const response=(request,status,headers={})=>({request:()=>request,status:()=>status,url:request.url,headers:()=>headers});

test("UB11 browser evidence preserves native status, masks routes and ignores download aborts",()=>{
 const context=new EventEmitter(),downloadResponses=createDownloadResponses(),events=[],failures=[];
 let mode="HUMAN",loginFailures=0;
 observeNativeBrowser(context,{origin,mode:()=>mode,onDiagnostic:event=>events.push(event),downloadResponses,
   onLoginResourceFailure:()=>loginFailures++,onFailure:event=>failures.push(event)});
 const script=request("/private-path.js?secret=token","script");
 context.emit("request",script);
 mode="AI";
 context.emit("response",response(script,522));
 context.emit("response",response(request("/native-denial","fetch"),403));
 context.emit("requestfailed",request("/interrupted","xhr","net::ERR_CONNECTION_RESET"));
 context.emit("requestfailed",request("/attachment","document","net::ERR_ABORTED"));
 context.emit("requestfailed",{...script,url:()=>"https://foreign.invalid/secret"});
 assert.equal(loginFailures,1);
 assert.deepEqual(failures.map(({mode,source,status})=>[mode,source,status]),
   [["HUMAN","upstream",522],["AI","upstream",403],["AI","relay",502]]);
 assert.deepEqual(events.filter(event=>event.kind==="browser_relay").map(event=>event.reason),["connection_reset"]);
 const masked=events.filter(event=>event.kind==="browser_request").map(event=>sanitizeRequestDiagnostic(event));
 assert.ok(masked.every(event=>/^route:[a-f0-9]{24}$/u.test(event.path)));
 assert.doesNotMatch(JSON.stringify(events),/private-path|secret|interrupted|foreign\.invalid/u);
});

test("a refused request is named in the failure record by method, destination, route alias and duration, never by its URL",()=>{
 const context=new EventEmitter(),failures=[],events=[];
 observeNativeBrowser(context,{origin,mode:()=>"AI",onDiagnostic:event=>events.push(event),downloadResponses:createDownloadResponses(),
   onLoginResourceFailure:()=>{},onFailure:event=>failures.push(event)});
 const read=request("/api/alerts/search?tenant=acme&token=secret-value","fetch");
 context.emit("request",read);
 context.emit("response",response(read,403));
 assert.equal(failures.length,1);
 const [failure]=failures;
 assert.deepEqual({method:failure.method,destination:failure.destination,status:failure.status,source:failure.source,category:failure.category},
   {method:"GET",destination:"empty",status:403,source:"upstream",category:"read"},JSON.stringify(failure));
 assert.match(failure.path,/^route:[a-f0-9]{24}$/u);
 assert.ok(Number.isInteger(failure.ms)&&failure.ms>=0);
 // The alias is the one the journal event carries, so a failure shown to the AI can be matched to the relay's own line.
 const journal=events.find(event=>event.kind==="browser_request");
 assert.equal(failure.path,journal.path);
 assert.doesNotMatch(JSON.stringify(failure),/alerts|acme|secret|token|search/u);
});

test("UB11 download metadata uses AI-phase response headers and CDP navigation fallbacks",async()=>{
 const context=new EventEmitter(),downloadResponses=createDownloadResponses();
 const session=new EventEmitter();
 session.send=async method=>assert.equal(method,"Network.enable");
 context.newCDPSession=async()=>session;
 let mode="HUMAN";
 const options={origin,mode:()=>mode,downloadResponses,onLoginResourceFailure:()=>{}};
 observeNativeBrowser(context,options);
 await observeNativeDownloadHeaders(context,{},options);
 const item=request("/download?secret","document");
 context.emit("response",response(item,200,{"content-type":"text/html"}));
 assert.equal(downloadResponses.take(item.url()),undefined);
 mode="AI";
 context.emit("response",response(item,200,{"content-type":"text/html"}));
 session.emit("Network.requestWillBeSent",{requestId:"x",request:{url:item.url()}});
 session.emit("Network.responseReceivedExtraInfo",{requestId:"x",statusCode:200,
   headers:{"Content-Type":"application/custom","Content-Disposition":'attachment; filename="example.zip"'}});
 assert.equal(downloadResponses.take(item.url()),"application/custom");
 assert.equal(downloadResponses.take(item.url()),undefined);
 const fetch=request("/native-download","fetch");
 context.emit("response",response(fetch,201,{"content-type":"application/native","content-disposition":"attachment"}));
 assert.equal(downloadResponses.take(fetch.url()),"application/native");
});

// Public-site E2E follow-up: a failed browser request used to be reported as relay transport 502 whatever Chromium
// said, so a DNS failure, a refused connection and a blocked beacon looked the same. The 502 is not an HTTP status
// from anywhere; the class says what actually failed, from a fixed vocabulary (no URL, no raw error text).
test("P1 relay a failed browser request carries a fixed failure class and never its raw error text",()=>{
 const cases=[["net::ERR_NAME_NOT_RESOLVED","dns_failed"],["net::ERR_CONNECTION_REFUSED","connection_refused"],
  ["net::ERR_ADDRESS_UNREACHABLE","unreachable"],["net::ERR_INTERNET_DISCONNECTED","unreachable"],
  ["net::ERR_CONNECTION_CLOSED","upstream_closed"],["net::ERR_EMPTY_RESPONSE","upstream_closed"],["net::ERR_HTTP2_PROTOCOL_ERROR","upstream_closed"],
  ["net::ERR_CERT_AUTHORITY_INVALID","tls_verification"],["net::ERR_SSL_PROTOCOL_ERROR","tls_verification"],
  ["net::ERR_BLOCKED_BY_CLIENT","blocked"],["net::ERR_BLOCKED_BY_ORB","blocked"],
  ["net::ERR_TIMED_OUT","deadline"],["net::ERR_CONNECTION_TIMED_OUT","deadline"],["net::ERR_CONNECTION_RESET","connection_reset"],
  ["net::ERR_TUNNEL_CONNECTION_FAILED","unreachable"],["net::ERR_PROXY_CONNECTION_FAILED","unreachable"],["net::ERR_CONNECTION_FAILED","unreachable"],
  ["net::ERR_CONNECTION_ABORTED","connection_reset"],["net::ERR_UNSAFE_PORT","blocked"],["net::ERR_TOO_MANY_REDIRECTS","blocked"],
  ["net::ERR_FAILED","request_failed"],["net::ERR_SOMETHING_NEW_secret-text","request_failed"],[undefined,"request_failed"]];
 for(const [text,expected] of cases){
  const context=new EventEmitter(),events=[],failures=[];
  observeNativeBrowser(context,{origin,mode:()=>"AI",onDiagnostic:event=>events.push(event),downloadResponses:createDownloadResponses(),
    onLoginResourceFailure:()=>{},onFailure:event=>failures.push(event)});
  context.emit("requestfailed",request("/private-route?token=secret","fetch",text));
  assert.deepEqual(events.filter(event=>event.kind==="browser_relay").map(event=>event.reason),[expected],String(text));
  const [record]=events.filter(event=>event.kind==="browser_request").map(event=>sanitizeRequestDiagnostic(event));
  assert.ok(record,"the request record passes the fixed vocabulary: "+text);
  assert.equal(record.reason,expected==="request_failed"?"transport":expected);
  assert.equal(record.status,502,"the status is the relay's synthetic one, not an HTTP response");
  // The tool-facing failure record keeps its fixed shape (mode, source, status, category); the class lives in the diagnostics.
  assert.deepEqual(failures.map(({source,status})=>({source,status})),[{source:"relay",status:502}],String(text));
  assert.ok(failures.every(item=>!Object.hasOwn(item,"reason")),"request_failures keep their fixed shape");
  assert.doesNotMatch(JSON.stringify([events,failures]),/private-route|token|secret|SOMETHING_NEW|ERR_/u);
 }
});

// Real use (POC APAC, 2026-12-19): a Case's alert table was refused with the upstream's HTTP 403 three times in a row while another
// tenant's Case loaded through the same route. Nothing said whether the refusal was the application's own answer or a gateway's
// page; the kind of answer (one fixed word, from its content type alone) tells the two apart.
test("an upstream refusal says whether the answer was JSON, HTML, text, empty or other, and never what it said",()=>{
 const context=new EventEmitter(),events=[],failures=[];
 observeNativeBrowser(context,{origin,mode:()=>"AI",onDiagnostic:event=>events.push(event),downloadResponses:createDownloadResponses(),
   onLoginResourceFailure:()=>{},onFailure:event=>failures.push(event)});
 for(const [path,type] of [["/api/a","application/json; charset=utf-8"],["/api/b","text/html"],["/api/c","text/plain"],["/api/d",undefined],["/api/e","application/octet-stream"],["/api/f","application/problem+json"]]){
  const r=request(path,"fetch");
  context.emit("request",r);
  context.emit("response",response(r,403,type===undefined?{}:{"content-type":type,"x-secret":"private-value"}));
 }
 assert.deepEqual(failures.map(event=>event.reply),["json","html","text","empty","other","json"]);
 assert.deepEqual(events.filter(event=>event.kind==="browser_request").map(event=>event.reply),["json","html","text","empty","other","json"]);
 assert.doesNotMatch(JSON.stringify([events,failures]),/private-value|charset/u);
});

test("same-address downloads keep each page's length, and overlapping ones may have any of theirs",async t=>{
 const responses=createDownloadResponses(),url=origin+"/file";
 let now=1000;
 t.mock.method(Date,"now",()=>now);
 async function tab(){
   const page={},session=new EventEmitter();
   session.send=async()=>{};
   await observeNativeDownloadHeaders({newCDPSession:async()=>session},page,{origin,mode:()=>"AI",downloadResponses:responses});
   return {
     start(requestId){
       session.emit("Network.requestWillBeSent",{requestId,request:{url},type:"Document"});
     },
     headers(requestId,length){
       session.emit("Network.responseReceivedExtraInfo",{requestId,statusCode:200,
         headers:{"Content-Disposition":"attachment","Content-Length":String(length),"Content-Type":"text/plain"}});
       session.emit("Network.loadingFailed",{requestId,errorText:"net::ERR_ABORTED"});
     },
     take:()=>responses.take(url,true,page).from.map(item=>item.bytes),
     failed(requestId,errorText){session.emit("Network.loadingFailed",{requestId,errorText});},
     fits:(size)=>announced(responses.take(url,true,page).from,size)
   };
 }
 const a=await tab(),b=await tab();
 a.start("1");b.start("1");
 a.headers("1",3);b.headers("1",7);
 assert.deepEqual(a.take(),[3]);
 assert.deepEqual(b.take(),[7]);
 a.start("2");a.headers("2",5);
 now+=10001;
 a.start("3");a.headers("3",9);
 assert.deepEqual(a.take(),[9],"the older announcement is over, and is not the length of a later file");
 a.start("4");a.start("5");
 a.headers("5",12);
 assert.equal(a.fits(3),false,"only the one that was answered can be the source");
 assert.equal(a.fits(12),true);
 a.headers("4",4);
 assert.equal(a.fits(4),true);
 a.start("6");a.headers("6",11);
 assert.equal(a.fits(4),false,"an answer is good for one file");
 a.start("6b");a.headers("6b",11);
 assert.deepEqual(a.take(),[11]);
 // One that is handed over without an answer has no length anybody knows. One that failed is no file.
 a.start("7");a.failed("7","net::ERR_ABORTED");
 assert.equal(a.fits(1),true);
 now+=10001;
 a.start("8");a.failed("8","net::ERR_CONNECTION_RESET");
 a.start("9");a.headers("9",12);
 assert.equal(a.fits(3),false);
 // Too many at once cannot be told apart. When they are over, a length counts again.
 for(let n=0;n<33;n++)a.start("m"+n);
 a.start("10");a.headers("10",12);
 assert.deepEqual([3,5].map(a.fits),[true,true]);
 now+=10001;
 a.start("11");a.headers("11",12);
 assert.equal(a.fits(3),false);
 for(let n=0;n<100;n++){
   a.start("n"+n);a.headers("n"+n,8);
   assert.deepEqual(a.take(),[8]);
 }
});
