import {publicWebUrl} from "./same_site.mjs";
import {createRequestDiagnostics,replyKind} from "./request_diagnostics.mjs";

const fetchDestinations={document:"document",script:"script",stylesheet:"style",font:"font",
 image:"image",media:"video",manifest:"manifest",xhr:"empty",fetch:"empty",eventsource:"empty"};
// Chromium's error text says what failed; the diagnostics keep only a class from a fixed vocabulary (never the text,
// which can carry hostnames), so a DNS failure, a refused connection and a blocked beacon are no longer one thing.
const failureClasses=[
 [/^net::ERR_(?:TIMED_OUT|CONNECTION_TIMED_OUT)$/u,"deadline"],
 [/^net::ERR_CONNECTION_(?:RESET|ABORTED)$/u,"connection_reset"],
 [/^net::ERR_(?:CERT_|SSL_|BAD_SSL_)/u,"tls_verification"],
 [/^net::ERR_(?:NAME_NOT_RESOLVED|NAME_RESOLUTION_FAILED|DNS_)/u,"dns_failed"],
 [/^net::ERR_CONNECTION_REFUSED$/u,"connection_refused"],
 [/^net::ERR_(?:ADDRESS_UNREACHABLE|INTERNET_DISCONNECTED|NETWORK_CHANGED|CONNECTION_FAILED|TUNNEL_CONNECTION_FAILED|PROXY_CONNECTION_FAILED)$/u,"unreachable"],
 [/^net::ERR_(?:CONNECTION_CLOSED|EMPTY_RESPONSE|INCOMPLETE_CHUNKED_ENCODING|CONTENT_LENGTH_MISMATCH|HTTP2_|QUIC_)/u,"upstream_closed"],
 [/^net::ERR_(?:BLOCKED_BY_|UNSAFE_PORT$|TOO_MANY_REDIRECTS$)/u,"blocked"]];
export const classifyBrowserFailure=text=>typeof text==="string"?failureClasses.find(([pattern])=>pattern.test(text))?.[1]??"request_failed":"request_failed";
const sameOrigin=(url,origin)=>url.startsWith("https:")&&URL.canParse(url)&&new URL(url).origin===origin;
const attachment=value=>typeof value==="string"&&/^\s*attachment(?:\s*;|\s*$)/iu.test(value);

export function observeNativeBrowser(context,{origin,publicContext=false,mode,labelPath,onDiagnostic,onFailure,onLoginResourceFailure,onDocumentRequest,downloadResponses}){
 const report=createRequestDiagnostics(onDiagnostic,{labelPath,onFailure});
 const started=new WeakMap(),reported=new Map();
 context.on("request",request=>{
   started.set(request,{time:performance.now(),mode:mode()});
   if(mode()!=="HUMAN"||!request.isNavigationRequest())return;
   // A request that has no frame yet, or none at all, is not the document of a page the person sees.
   let frame;
   try{frame=request.frame();}catch{return;}
   if(!frame.parentFrame())onDocumentRequest?.(frame.page(),request.method());
 });

 function record(request,source,reason,status,reply){
   if(!(publicContext?publicWebUrl(request.url()):sameOrigin(request.url(),origin)))return;
   const info=started.get(request);
   const fetchDest=fetchDestinations[request.resourceType()]??"other";
   const requestMode=info?.mode??mode();
   if(requestMode==="HUMAN"&&status>=500&&["script","document"].includes(fetchDest))
     onLoginResourceFailure();
   report({request:{url:new URL(request.url()),method:request.method(),fetchDest},
     mode:requestMode,source,reason,status,reply,ms:performance.now()-(info?.time??performance.now())});
 }

 context.on("response",response=>{
   const request=response.request(),status=response.status(),url=response.url();
   if(mode()==="AI"&&status>=200&&status<300&&(publicContext?publicWebUrl(url):sameOrigin(url,origin))){
     const headers=response.headers();
     downloadResponses.note(url,headers["content-type"],attachment(headers["content-disposition"]),headers);
   }
   // Preserve native authorization denials and server errors in tool results.
   if(status>=400)record(request,"upstream","http",status,replyKind(response.headers()?.["content-type"]));
 });
 context.on("requestfailed",request=>{
   const failure=request.failure()?.errorText;
   // Chromium reports a navigation handed to the download manager as aborted.
   if(failure==="net::ERR_ABORTED"||!(publicContext?publicWebUrl(request.url()):sameOrigin(request.url(),origin)))return;
   const reason=classifyBrowserFailure(failure);
   const now=performance.now();
   if(now-(reported.get(reason)??-Infinity)>=1000){
     reported.set(reason,now);
     try{onDiagnostic?.({kind:"browser_relay",phase:"upstream",reason,
       ms:Math.max(0,Math.round(now-(started.get(request)?.time??now)))});}catch{}
   }
   record(request,"relay",reason==="request_failed"?"transport":reason,502);
 });
}

// Chromium can hand a navigation to its download manager before Playwright
// emits a response. Use network header evidence for that case when available.
export async function observeNativeDownloadHeaders(context,page,{origin,publicContext=false,mode,downloadResponses}){
 const session=await context.newCDPSession(page);
 const requests=new Map();
 session.on("Network.requestWillBeSent",({requestId,request,type})=>{
   const redirected=requests.get(requestId);
   if(redirected?.download)downloadResponses.finished(redirected.url,page,redirected.download);
   requests.delete(requestId);
   if(mode()!=="AI"||!(publicContext?publicWebUrl(request.url):sameOrigin(request.url,origin)))return;
   if(requests.size>=128){
     const [oldest,item]=requests.entries().next().value;
     if(item.download)downloadResponses.finished(item.url,page,item.download,true);
     requests.delete(oldest);
   }
   requests.set(requestId,{url:request.url,download:type==="Document"?downloadResponses.begin(request.url,page):undefined});
 });
 session.on("Network.responseReceivedExtraInfo",({requestId,statusCode,headers})=>{
   const {url,download}=requests.get(requestId)??{};
   if(!url||mode()!=="AI"||statusCode<200||statusCode>=300)return;
   const lower=Object.fromEntries(Object.entries(headers).map(([name,value])=>[name.toLowerCase(),value]));
   downloadResponses.note(url,lower["content-type"],attachment(lower["content-disposition"]),lower,download);
 });
 session.on("Network.loadingFinished",({requestId})=>{
   const item=requests.get(requestId);
   if(item?.download)downloadResponses.finished(item.url,page,item.download);
   requests.delete(requestId);
 });
 // Chromium reports a navigation handed to the download manager as aborted.
 session.on("Network.loadingFailed",({requestId,errorText})=>{
   const item=requests.get(requestId);
   if(item?.download)downloadResponses.finished(item.url,page,item.download,errorText==="net::ERR_ABORTED");
   requests.delete(requestId);
 });
 await session.send("Network.enable");
}
