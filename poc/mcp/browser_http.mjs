// Private HTTP transport boundary. No built-in token issuer or public listener.
// Trusted caller must supply a per-request authorization validator and a new
// isolated adapter for each approved connection. Never accept MCP session ID
// as authentication. No token/authorization header logging or persistence.
import http from "node:http";
import {randomUUID} from "node:crypto";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const MAX_BODY=65536, MAX_FILE_PUT_BODY=768*1024;
function canonicalHttpsOrigin(value){
 try{const u=new URL(value);return u.protocol==="https:"&&u.origin===value&&!u.username&&!u.password;}
 catch{return false;}
}
export async function openBrowserHttp({authorize,createBinding,createProductMcpServer,maxSessions=4,allowedOrigins=[],resourceMetadataUrl=null,authRouter=null,port=0,onReject=null,allocationTimeoutMs=10000,cleanupTimeoutMs=5000,browserOperationTimeoutMs=120000}={}){
 if(resourceMetadataUrl!==null){const u=new URL(resourceMetadataUrl);if(u.protocol!=="https:"||u.username||u.password||u.hash||u.search||u.href!==resourceMetadataUrl)throw Error("Invalid trusted resource metadata URL");}
 if(![allocationTimeoutMs,cleanupTimeoutMs].every(n=>Number.isSafeInteger(n)&&n>=1&&n<=120000)||!Number.isSafeInteger(port)||port<0||port>65535||(authRouter!==null&&typeof authRouter!=="function"))throw Error("Invalid trusted listener configuration");
 if(!Number.isSafeInteger(browserOperationTimeoutMs)||browserOperationTimeoutMs<1||browserOperationTimeoutMs>600000)throw Error("Invalid trusted browser operation deadline");
 if(typeof authorize!=="function"||typeof createBinding!=="function"||
 !Number.isSafeInteger(maxSessions)||maxSessions<1||maxSessions>20||
 !Array.isArray(allowedOrigins)||allowedOrigins.some(x=>typeof x!=="string"||!canonicalHttpsOrigin(x)))throw Error("Trusted HTTP configuration required");
 const origins=new Set(allowedOrigins);
 const entries=new Map(),owners=new Set(),pending=new Set(),sockets=new Set(),disposing=new Set(),allocations=new Map();
 // Failed/missing cleanup must never make room for a second native binding.
 const quarantined=new Set();
 async function disposeBinding(owner,binding){
   try{if(typeof binding?.dispose!=="function")throw Error("Disposal unavailable");await binding.dispose();return true;}
   catch{quarantined.add(owner);return false;}
 }
 let bound,closing=false,listenerClosed=false,closePromise;
 const recentFaults=new Map();
 // Fixed-vocabulary session and tool-list diagnostics. No identifiers, tokens or schema text are recorded.
 const diagnostic=event=>{if(typeof onReject!=="function")return;try{onReject(event);}catch{}};
 // Short fixed-alphabet label of the asking MCP client (initialize clientInfo.name only, never the version),
 // so a served tool list or a tool outcome can be attributed to a client from the journal.
 const clientLabel=info=>typeof info?.name==="string"?info.name.toLowerCase().replace(/[^a-z0-9._-]/gu,"-").slice(0,32)||undefined:undefined;
 const callDiagnostic=(client,event)=>{
   if(typeof event?.tool!=="string"||typeof event.status!=="string")return;
   diagnostic({kind:"mcp_call",...(client===undefined?{}:{client}),tool:event.tool,status:event.status,
     ...(Number.isSafeInteger(event.elapsed_ms)&&event.elapsed_ms>=0?{ms:event.elapsed_ms}:{})});
 };
 function transportFault(phase,reason,started,detail={}){
   if(typeof onReject!=="function")return;
   const now=performance.now(),key=phase+" "+reason+" "+(detail.method??"");
   if(now-(recentFaults.get(key)??-Infinity)<1000)return;
   recentFaults.set(key,now);
   try{onReject({kind:"mcp_transport",phase,reason,...detail,...(started===undefined?{}:{ms:Math.round(now-started)})});}catch{}
 }
 const reject=(res,status,reason="request_rejected",message=null)=>{
   if(typeof onReject==="function")try{onReject({status,reason});}catch{}if(res.destroyed)return;if(res.headersSent){res.end();return;}
   res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store","Connection":"close",
     ...(status===401&&resourceMetadataUrl?{"WWW-Authenticate":'Bearer resource_metadata="'+resourceMetadataUrl+'", scope="mcp:tools"'}:{})});
   res.end(JSON.stringify(message!==null?{jsonrpc:"2.0",error:{code:-32000,message},id:null}:{error:status===401?"authentication_required":"MCP request rejected"}));};
 // Fixed, client-actionable guidance for a refused session request (no request material).
 const SESSION_REQUIRED="Bad Request: Mcp-Session-Id header required; send an initialize request first";
 const SESSION_GONE="Session not found; send a new initialize request without the old session id";
 const tokenPattern=/^Bearer [A-Za-z0-9._~+\/-]+=*$/;
 const identity=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
 async function body(req,staging){
   if(req.method!=="POST")return undefined;
   if(!/^application\/json(?:\s*;|$)/i.test(req.headers["content-type"]??""))throw Error("CONTENT");
   const cap=staging?MAX_FILE_PUT_BODY:MAX_BODY;
   const n=req.headers["content-length"];
   if(n!==undefined&&(!/^\d+$/.test(n)||Number(n)>cap))throw Error("SIZE");
   const chunks=[];let size=0;
   // Read bounded body without passing an unbounded request to the SDK.
   for await(const chunk of req){size+=chunk.length;if(size>cap)throw Error("SIZE");chunks.push(chunk);}
   const parsed=JSON.parse(Buffer.concat(chunks).toString("utf8"));
   if(size>MAX_BODY&&(Array.isArray(parsed)||parsed?.method!=="tools/call"||parsed.params?.name!=="file_put"))
     throw Error("SIZE");
   return parsed;
 }
 const listener=http.createServer({maxHeaderSize:8192,headersTimeout:10000,requestTimeout:15000},async(req,res)=>{
   let fresh=null,binding=null,detached=false,phase="authorize";
   const started=performance.now();
   // Track a vanished client from the first moment: a disconnect during authorization, body parsing or
   // replacement of a previous session must never cause a (unreachable) replacement allocation.
   let clientGone=false,onClientGone=null;
   res.once("close",()=>{if(!res.writableFinished){clientGone=true;onClientGone?.();}});
   if(req.url==="/mcp")res.once("close",()=>{
     if(!res.writableFinished)transportFault(phase,closing?"shutdown":"response_incomplete",started,{method:req.method,headers_sent:res.headersSent});
   });
   res.setHeader("Cache-Control","no-store");
   try{
     if(closing||!bound||req.headers.host!==bound.host||
       (req.headers.origin!==undefined&&req.headers.origin!==bound.origin&&!origins.has(req.headers.origin)))return reject(res,403,"host_or_origin");
     if(req.url!=="/mcp"){
       // The same private listener may mount only the trusted OAuth router and the
       // trusted native-login subtree (its own routes authenticate the owner).
       const path=req.url?.split("?")[0];
       if(authRouter&&(["/.well-known/oauth-protected-resource","/.well-known/oauth-protected-resource/mcp","/.well-known/oauth-authorization-server","/authorize","/register","/token","/revoke"].includes(path)||path.startsWith("/native-login/"))){
         authRouter(req,res);return;
       }
       return reject(res,404);
     }
     if(!["POST","GET","DELETE"].includes(req.method))return reject(res,405,"method");
     const auth=req.headers.authorization;
     if(typeof auth!=="string"||auth.length>4096||!tokenPattern.test(auth))return reject(res,401,"missing_or_invalid_bearer");
     let owner;
     try{owner=await authorize(auth.slice(7));}catch{return reject(res,401);}
     if(!identity(owner))return reject(res,401,"token_not_authorized");
     if(closing)return reject(res,503);
     const sid=req.headers["mcp-session-id"];
     let entry=sid?entries.get(sid):undefined;
     if(sid!==undefined&&(!identity(sid)||!entry||entry.owner!==owner))return reject(res,404,"session_not_found",SESSION_GONE);
     let parsed;
     phase="body";
     try{parsed=await body(req,entry?.staging===true||entry?.workspace?.qualified()===true);}catch(e){return reject(res,e.message==="SIZE"?413:e.message==="CONTENT"?415:400);}
     if(closing)return reject(res,503);
     if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
     if(entry){
       phase="authorize";
       try{if(await authorize(auth.slice(7))!==owner)return reject(res,401);}catch{return reject(res,401);}
       if(closing||entries.get(sid)!==entry)return reject(res,404,"session_not_found",SESSION_GONE);
       if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
       if(req.method==="POST"){
         let finish;
         const completed=new Promise(resolve=>{finish=resolve;});
         const settled=()=>{res.off("finish",settled);res.off("close",settled);entry.responses.delete(completed);entry.inflight.delete(res);finish();};
         entry.responses.add(completed);entry.inflight.add(res);
         res.once("finish",settled);
         res.once("close",settled);
       }
       phase="rpc";
       await entry.transport.handleRequest(req,res,parsed);return;}
     if(req.method!=="POST"||parsed?.method!=="initialize"){
       // Fixed vocabulary only: the HTTP method and, for POST, a known JSON-RPC method name.
       const known=["tools/call","tools/list","notifications/initialized","ping","resources/list","prompts/list"];
       const rpc=typeof parsed?.method==="string"&&known.includes(parsed.method)?parsed.method.replace(/[^a-z]+/gu,"_"):"other";
       return reject(res,400,"session_required_"+(["POST","GET","DELETE"].includes(req.method)?req.method.toLowerCase():"other")+(req.method==="POST"?"_"+rpc:""),SESSION_REQUIRED);
     }
     // A client that reconnects (a new conversation or tab) without ending its old MCP session is the same
     // authenticated connection: the new session supersedes the old one rather than locking it out. The
     // native binding is owned by the OAuth connection, so only the old MCP session is closed here.
     if(owners.has(owner)&&!pending.has(owner)&&!quarantined.has(owner)){
       const previous=[...entries.values()].find(candidate=>candidate.owner===owner);
       if(previous){
         diagnostic({kind:"mcp_session",reason:"superseded",ms:Math.round(performance.now()-started)});
         // A tool call still running on the old session can never be delivered once its transport closes:
         // answer it with the fixed stale-session guidance instead of leaving the client's request hanging.
         const stranded=[...previous.inflight];
         await previous.server.close().catch(()=>{});
         await previous.dispose().catch(()=>{});
         for(const stale of stranded)if(!stale.headersSent&&!stale.writableEnded&&!stale.destroyed)reject(stale,404,"session_superseded",SESSION_GONE);
         if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
         if(closing)return reject(res,503);
         try{if(await authorize(auth.slice(7))!==owner)return reject(res,401);}catch{return reject(res,401);}
       }
     }
     if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
     if(closing)return reject(res,503);
     if(owners.has(owner)||pending.has(owner)||quarantined.has(owner))return reject(res,409,"session_exists");
     if(new Set([...owners,...pending,...quarantined]).size>=maxSessions)return reject(res,429,"capacity");
     phase="allocation";
     pending.add(owner);
     const controller=new AbortController();
     let abort,done;
     const stopped=new Promise(resolve=>{abort=()=>resolve({aborted:true});});
     const flight={reason:null,done:new Promise(resolve=>{done=resolve;}),cancel:reason=>{
       if(flight.reason===null){flight.reason=reason;controller.abort();abort();}
     }};
     allocations.set(owner,flight);
     const settled=Promise.resolve().then(()=>createBinding(owner,{signal:controller.signal}))
       .then(binding=>({binding}),()=>({error:true}));
     onClientGone=()=>flight.cancel("disconnected");
     const deadline=setTimeout(()=>flight.cancel("deadline"),allocationTimeoutMs);
     const cancelled=()=>controller.signal.aborted||closing;
     const rejectCancelled=()=>reject(res,closing||flight.reason==="shutdown"?503:flight.reason==="revoked"?401:504,"allocation_"+flight.reason);
     const finishAllocation=()=>{pending.delete(owner);if(allocations.get(owner)===flight)allocations.delete(owner);done();};
     async function reauthorize(){
       if(cancelled())return false;
       const result=await Promise.race([Promise.resolve().then(()=>authorize(auth.slice(7))).then(value=>({value}),()=>({error:true})),stopped]);
       return !cancelled()&&result.value===owner;
     }
     try{
       const result=await Promise.race([settled,stopped]);
       if(result.aborted||cancelled()){
         detached=true;flight.cancel(closing?"shutdown":"deadline");
         // Keep the reservation until a late allocation has actually disposed.
         // A rejected factory owns its partial cleanup by contract.
         void settled.then(async r=>{if(r.binding)await disposeBinding(owner,r.binding);}).finally(finishAllocation);
         return rejectCancelled();
       }
       if(result.error||!result.binding)throw Error("Native binding allocation failed");
       binding=result.binding;
       if(!await reauthorize())return cancelled()?rejectCancelled():reject(res,401);
       if(cancelled())return rejectCancelled();
       if(typeof binding.dispose!=="function")throw Error("Trusted disposal required");
       const createServer=typeof binding.browserControlAvailable==="function"?createBrowserMcpServer:createProductMcpServer;
       const client=clientLabel(parsed?.params?.clientInfo);
       const {server,gateway}=await createServer(binding.proof,{name:"isoc-private-http-poc",logoutCurrent:binding.logoutCurrent,logoutBrowser:binding.logoutBrowser,oauthScope:authRouter?"mcp:tools":null,onInvalidated:binding.onInvalidated,readTimeoutMs:binding.readTimeoutMs,browserOperationTimeoutMs,onAudit:event=>{try{binding.onAudit?.(event);}finally{callDiagnostic(client,event);}},onToolsListed:info=>diagnostic({kind:"mcp_tools",...(client===undefined?{}:{client}),...info}),initiallyAuthenticated:binding.initiallyAuthenticated,executionBackend:binding.executionBackend??null,readArtifact:binding.readArtifact??null,browserUi:binding.browserUi??null,policyProfile:binding.policyProfile,browserControlAvailable:binding.browserControlAvailable,navigationRecoverable:binding.navigationRecoverable,executeNativeOperation:binding.executeNativeOperation??null,...(binding.workspace?{workspace:binding.workspace,primarySite:binding.primarySite,closeWorkspaceSite:binding.closeWorkspaceSite}:{})});
       const transport=new StreamableHTTPServerTransport({sessionIdGenerator:()=>randomUUID(),enableJsonResponse:true,
         onsessioninitialized:async id=>{
           if(!await reauthorize()||cancelled())throw Error("Authorization no longer valid");
           entries.set(id,fresh);owners.add(owner);
           diagnostic({kind:"mcp_session",reason:"initialized",ms:Math.round(performance.now()-started)});
         }});
       let disposePromise;
       fresh={owner,server,gateway,transport,workspace:binding.workspace,staging:binding.policyProfile==="universal"&&typeof binding.browserUi?.file_put==="function",
         responses:new Set(),inflight:new Set(),dispose:()=>{
         if(!disposePromise){
           diagnostic({kind:"mcp_session",reason:"closed"});
           gateway.close();
           if(transport.sessionId)entries.delete(transport.sessionId);
           disposePromise=Promise.resolve().then(()=>disposeBinding(owner,binding)).finally(()=>{
             owners.delete(owner);disposing.delete(disposePromise);
           });
           disposing.add(disposePromise);
         }
         return disposePromise;
       }};
       server.onclose=()=>{void fresh.dispose().catch(()=>{});};
       await server.connect(transport);
       if(cancelled())return rejectCancelled();
       phase="rpc";
       await transport.handleRequest(req,res,parsed);
     }finally{
       clearTimeout(deadline);onClientGone=null;
       try{
         if(fresh&&(cancelled()||entries.get(fresh.transport.sessionId)!==fresh)){await fresh.server.close().catch(()=>{});await fresh.dispose();}
         else if(!fresh&&binding){await disposeBinding(owner,binding);}
       }finally{if(!detached)finishAllocation();}
     }
   }catch{if(fresh){await fresh.server.close().catch(()=>{});await fresh.dispose().catch(()=>{});}reject(res,500);}
 });
 listener.on("connection",s=>{
   sockets.add(s);
   s.once("close",()=>sockets.delete(s));
   if(sockets.size>32){transportFault("socket","capacity");s.destroy();}
 });
 listener.on("clientError",(error,s)=>{
   transportFault("socket",error.code==="ECONNRESET"?"connection_reset":"protocol_error");
   s.destroy();
 });
 await new Promise((resolve,reject)=>{listener.once("error",reject);listener.listen(port,"127.0.0.1",resolve);});
 bound=new URL("http://127.0.0.1:"+listener.address().port+"/mcp");
 async function waitCleanup(tasks){
   if(!tasks.length)return;
   let timer;
   try{await Promise.race([Promise.allSettled(tasks),new Promise(resolve=>{timer=setTimeout(resolve,cleanupTimeoutMs);})]);}
   finally{clearTimeout(timer);}
 }
 // Trusted service inspection only; never exposed as an MCP operation.
 function cleanupStatus(){
   const openSockets=[...sockets].filter(s=>!s.destroyed).length;
   return Object.freeze({listener_closed:listenerClosed,open_sockets:openSockets,active_transports:entries.size,
     pending_allocations:allocations.size,disposing:disposing.size,quarantined:quarantined.size,
     complete:listenerClosed&&entries.size===0&&owners.size===0&&pending.size===0&&allocations.size===0&&disposing.size===0&&quarantined.size===0&&openSockets===0});
 }
 return Object.freeze({url:bound.href,cleanupStatus,revokeOwner:async(owner,{drainResponses=false}={})=>{
   const flight=allocations.get(owner);flight?.cancel("revoked");
   const targets=[...entries.values()].filter(e=>e.owner===owner);
   // A terminal tool can finish sending its result after its credentials have
   // already been invalidated. Other revocations close the transport immediately.
   if(drainResponses)await waitCleanup(targets.flatMap(entry=>[...entry.responses]));
   // Invalidate synchronously, before waiting on any adapter or transport.
   // The reservation remains held by dispose() until actual cleanup settles.
   const tasks=targets.flatMap(e=>[e.dispose(),Promise.resolve().then(()=>e.server.close())]);
   if(flight)tasks.push(flight.done);
   await waitCleanup(tasks);
 },close:()=>{
   if(!closePromise){closing=true;closePromise=(async()=>{
     const flights=[...allocations.values()];for(const f of flights)f.cancel("shutdown");
     const all=[...entries.values()];
     const tasks=all.flatMap(e=>[e.dispose(),Promise.resolve().then(()=>e.server.close())]);
     const cleanup=waitCleanup([...new Set([...tasks,...disposing,...flights.map(f=>f.done)])]);
     for(const s of sockets)s.destroy();
     await new Promise(resolve=>listener.close(resolve));listenerClosed=true;
     await cleanup;
   })();}
   return closePromise;
 }});
}
