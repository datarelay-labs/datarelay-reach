import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import {createDownloadResponses} from "./file_transfer.mjs";
import {observeNativeBrowser,observeNativeDownloadHeaders} from "./native_browser_events.mjs";
import {sanitizeRequestDiagnostic} from "./request_diagnostics.mjs";

const origin="https://fixture.invalid";
const request=(path,type,error)=>({
 url:()=>origin+path,method:()=>"GET",resourceType:()=>type,failure:()=>({errorText:error})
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
