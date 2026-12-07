import {publicWebUrl} from "./same_site.mjs";
import {createRequestDiagnostics} from "./request_diagnostics.mjs";

const fetchDestinations={document:"document",script:"script",stylesheet:"style",font:"font",
 image:"image",media:"video",manifest:"manifest",xhr:"empty",fetch:"empty",eventsource:"empty"};
const sameOrigin=(url,origin)=>url.startsWith("https:")&&URL.canParse(url)&&new URL(url).origin===origin;
const attachment=value=>typeof value==="string"&&/^\s*attachment(?:\s*;|\s*$)/iu.test(value);

export function observeNativeBrowser(context,{origin,publicContext=false,mode,labelPath,onDiagnostic,onFailure,onLoginResourceFailure,downloadResponses}){
 const report=createRequestDiagnostics(onDiagnostic,{labelPath,onFailure});
 const started=new WeakMap(),reported=new Map();
 context.on("request",request=>started.set(request,{time:performance.now(),mode:mode()}));

 function record(request,source,reason,status){
   if(!(publicContext?publicWebUrl(request.url()):sameOrigin(request.url(),origin)))return;
   const info=started.get(request);
   const fetchDest=fetchDestinations[request.resourceType()]??"other";
   const requestMode=info?.mode??mode();
   if(requestMode==="HUMAN"&&status>=500&&["script","document"].includes(fetchDest))
     onLoginResourceFailure();
   report({request:{url:new URL(request.url()),method:request.method(),fetchDest},
     mode:requestMode,source,reason,status,ms:performance.now()-(info?.time??performance.now())});
 }

 context.on("response",response=>{
   const request=response.request(),status=response.status(),url=response.url();
   if(mode()==="AI"&&status>=200&&status<300&&(publicContext?publicWebUrl(url):sameOrigin(url,origin))){
     const headers=response.headers();
     downloadResponses.note(url,headers["content-type"],attachment(headers["content-disposition"]));
   }
   // Preserve native authorization denials and server errors in tool results.
   if(status>=400)record(request,"upstream","http",status);
 });
 context.on("requestfailed",request=>{
   const failure=request.failure()?.errorText;
   // Chromium reports a navigation handed to the download manager as aborted.
   if(failure==="net::ERR_ABORTED"||!(publicContext?publicWebUrl(request.url()):sameOrigin(request.url(),origin)))return;
   const reason=failure==="net::ERR_TIMED_OUT"?"deadline":
     failure==="net::ERR_CONNECTION_RESET"?"connection_reset":"request_failed";
   const now=performance.now();
   if(now-(reported.get(reason)??-Infinity)>=1000){
     reported.set(reason,now);
     try{onDiagnostic?.({kind:"browser_relay",phase:"upstream",reason,
       ms:Math.max(0,Math.round(now-(started.get(request)?.time??now)))});}catch{}
   }
   record(request,"relay","transport",502);
 });
}

// Chromium can hand a navigation to its download manager before Playwright
// emits a response. Use network header evidence for that case when available.
export async function observeNativeDownloadHeaders(context,page,{origin,publicContext=false,mode,downloadResponses}){
 const session=await context.newCDPSession(page);
 const requests=new Map();
 session.on("Network.requestWillBeSent",({requestId,request})=>{
   requests.delete(requestId);
   if(mode()!=="AI"||!(publicContext?publicWebUrl(request.url):sameOrigin(request.url,origin)))return;
   if(requests.size>=128)requests.delete(requests.keys().next().value);
   requests.set(requestId,request.url);
 });
 session.on("Network.responseReceivedExtraInfo",({requestId,statusCode,headers})=>{
   const url=requests.get(requestId);
   if(!url||mode()!=="AI"||statusCode<200||statusCode>=300)return;
   const lower=Object.fromEntries(Object.entries(headers).map(([name,value])=>[name.toLowerCase(),value]));
   downloadResponses.note(url,lower["content-type"],attachment(lower["content-disposition"]));
 });
 for(const event of ["Network.loadingFinished","Network.loadingFailed"])
   session.on(event,({requestId})=>requests.delete(requestId));
 await session.send("Network.enable");
}
