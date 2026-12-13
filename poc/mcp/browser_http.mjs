import {isReferrerlessDesktopPost} from "./desktop_login.mjs";
import {createCallTiming,currentCallTiming,finishCallTiming,measurePhase,runCallTiming} from "./call_timing.mjs";
import {SUPPORTED_PROTOCOL_VERSIONS} from "@modelcontextprotocol/sdk/types.js";
import {browserOutcomeReason} from "./browser_outcome_reason.mjs";
// Private HTTP transport boundary. No built-in token issuer or public listener.
// Trusted caller must supply a per-request authorization validator and a new
// isolated adapter for each approved connection. Never accept MCP session ID
// as authentication. No token/authorization header logging or persistence.
import http from "node:http";
import {createHmac,randomBytes,randomUUID} from "node:crypto";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const MAX_BODY=65536, MAX_FILE_PUT_BODY=768*1024;
function canonicalHttpsOrigin(value){
 try{const u=new URL(value);return u.protocol==="https:"&&u.origin===value&&!u.username&&!u.password;}
 catch{return false;}
}
export async function openBrowserHttp({authorize,createBinding,createProductMcpServer,maxSessions=4,maxSessionsPerOwner=8,allowedOrigins=[],resourceMetadataUrl=null,authRouter=null,desktopLoginEnabled=false,port=0,onReject=null,allocationTimeoutMs=10000,cleanupTimeoutMs=5000,browserOperationTimeoutMs=120000}={}){
 if(resourceMetadataUrl!==null){const u=new URL(resourceMetadataUrl);if(u.protocol!=="https:"||u.username||u.password||u.hash||u.search||u.href!==resourceMetadataUrl)throw Error("Invalid trusted resource metadata URL");}
 if(![allocationTimeoutMs,cleanupTimeoutMs].every(n=>Number.isSafeInteger(n)&&n>=1&&n<=120000)||!Number.isSafeInteger(port)||port<0||port>65535||(authRouter!==null&&typeof authRouter!=="function"))throw Error("Invalid trusted listener configuration");
 if(!Number.isSafeInteger(browserOperationTimeoutMs)||browserOperationTimeoutMs<1||browserOperationTimeoutMs>600000)throw Error("Invalid trusted browser operation deadline");
 if(typeof authorize!=="function"||typeof createBinding!=="function"||
 !Number.isSafeInteger(maxSessions)||maxSessions<1||maxSessions>20||
 !Number.isSafeInteger(maxSessionsPerOwner)||maxSessionsPerOwner<1||maxSessionsPerOwner>20||
 !Array.isArray(allowedOrigins)||allowedOrigins.some(x=>typeof x!=="string"||!canonicalHttpsOrigin(x)))throw Error("Trusted HTTP configuration required");
 const origins=new Set(allowedOrigins);
 const sessionSalt=randomBytes(32);
 const sessionHash=id=>createHmac("sha256",sessionSalt).update(id).digest("hex").slice(0,12);
 const entries=new Map(),owners=new Set(),pending=new Set(),sockets=new Set(),disposing=new Set(),allocations=new Map();
 // Failed/missing cleanup must never make room for a second native binding.
 const quarantined=new Set();
 // Sessions of one connection share its native binding; the binding ends only with the connection's last session.
 const groups=new Map();
 function release(owner,group){
   if(group.sessions.size>0||(group.joining>0&&!group.closed&&!closing))return Promise.resolve(true);
   if(!group.ending){
     group.closed=true;
     const ending=Promise.resolve().then(()=>disposeBinding(owner,group.binding)).finally(()=>{
       if(groups.get(owner)===group)groups.delete(owner);
       owners.delete(owner);disposing.delete(ending);
     });
     group.ending=ending;disposing.add(ending);
   }
   return group.ending;
 }
 async function openSession(owner,binding,parsed,started,confirm,orphan,expected=null){
   const createServer=typeof binding.browserControlAvailable==="function"?createBrowserMcpServer:createProductMcpServer;
   const client=clientLabel(parsed?.params?.clientInfo);
       const {server,gateway}=await createServer(binding.proof,{name:"isoc-private-http-poc",logoutCurrent:binding.logoutCurrent,logoutBrowser:binding.logoutBrowser,oauthScope:authRouter?"mcp:tools":null,onInvalidated:binding.onInvalidated,readTimeoutMs:binding.readTimeoutMs,browserOperationTimeoutMs,onAudit:event=>{try{binding.onAudit?.(event);}finally{callDiagnostic(client,event);}},onToolsListed:info=>diagnostic({kind:"mcp_tools",...(client===undefined?{}:{client}),...info}),initiallyAuthenticated:binding.initiallyAuthenticated,executionBackend:binding.executionBackend??null,readArtifact:binding.readArtifact??null,browserUi:binding.browserUi??null,browserControlAvailable:binding.browserControlAvailable,navigationRecoverable:binding.navigationRecoverable,executeNativeOperation:binding.executeNativeOperation??null,...(binding.workspace?{workspace:binding.workspace,primarySite:binding.primarySite,closeWorkspaceSite:binding.closeWorkspaceSite,...(binding.desktop?{desktop:binding.desktop}:{})}:{})});
   let fresh;
   const transport=new StreamableHTTPServerTransport({sessionIdGenerator:()=>randomUUID(),enableJsonResponse:true,
     onsessioninitialized:async id=>{
       if(!await confirm())throw Error("Authorization no longer valid");
       let group=groups.get(owner);
       if(group?group.binding!==binding||group.closed||group!==(expected??group):expected!==null)throw Error("Connection binding changed");
       if(!group){group={binding,sessions:new Set(),joining:0,reserved:0,closed:false,ending:null};groups.set(owner,group);}
       fresh.group=group;group.sessions.add(fresh);
       entries.set(id,fresh);owners.add(owner);
       diagnostic({kind:"mcp_session",reason:"initialized",ms:Math.round(performance.now()-started),...(group.sessions.size>1?{concurrent:group.sessions.size}:{})});
     }});
   let disposePromise;
   fresh={owner,server,gateway,transport,workspace:binding.workspace,staging:typeof binding.browserUi?.file_put==="function",
     responses:new Set(),inflight:new Set(),requestIds:new Set(),calls:new Map(),lastUsed:performance.now(),group:null,dispose:()=>{
     if(!disposePromise){
       diagnostic({kind:"mcp_session",reason:"closed"});
       gateway.close();
       for(const call of fresh.calls.values())logCall(call,"TRANSPORT_CLOSING");
       fresh.calls.clear();
       if(transport.sessionId&&entries.get(transport.sessionId)===fresh)entries.delete(transport.sessionId);
       if(fresh.group){fresh.group.sessions.delete(fresh);disposePromise=release(owner,fresh.group);}
       else disposePromise=Promise.resolve().then(orphan);
     }
     return disposePromise;
   }};
   server.onclose=()=>{void fresh.dispose().catch(()=>{});};
   await server.connect(transport);
   const receive=transport.onmessage;
   transport.onmessage=(message,extra)=>{
     if(message.method!=="tools/call"||message.id===undefined)return receive?.(message,extra);
     const request=currentCallTiming();
     const call=Object.assign(createCallTiming(request?.phases),{
       started:request?.started??performance.now(),response:request?.res,requestId:message.id, requestIdKind:typeof message.id, protocol:fresh.protocol,
       sessionHash:sessionHash(transport.sessionId), tool:"unknown"
     });
     fresh.calls.set(message.id,call);
     return runCallTiming(call,()=>receive?.(message,extra));
   };
   const send=transport.send.bind(transport);
   transport.send=async(message,options)=>{
     if(SUPPORTED_PROTOCOL_VERSIONS.includes(message.result?.protocolVersion))fresh.protocol=message.result.protocolVersion;
     const call=currentCallTiming();
     if(!call||!Object.hasOwn(call,"requestId")||message.id!==call.requestId)return send(message,options);
     const result=message.result;
     if(result)message={...message,result:{...result,_meta:{...result._meta,...finishCallTiming(call)}}};
     else if(message.error){
       const data=message.error.data;
       const plain=data!==null&&typeof data==="object"&&!Array.isArray(data);
       message={...message,error:{...message.error,data:{
         ...(plain?data:data===undefined?{}:{detail:data}),effect:call.dispatched?"unknown":"none",...finishCallTiming(call)
       }}};
     }
     call.sending=true;
     let status=call.status??(result?.isError?"ERROR":result?"OK":"RPC_ERROR");
     try{
       await measurePhase("response_serialize",()=>send(message,options));
       // In JSON-response mode send() only queues the body: a client that already closed its request never gets it.
       if(call.response?.destroyed&&!call.response.writableFinished)status="RESPONSE_UNDELIVERED";
     }
     catch(error){status="RESPONSE_FAILED";throw error;}
     finally{
       fresh.calls.delete(message.id);
       logCall(call,status);
     }
   };
   // Stream cancellation is request-scoped. Only an actual transport close releases the session.
   const ended=transport.onclose;
   transport.onclose=()=>{try{ended?.();}finally{void fresh.dispose().catch(()=>{});}};
   return fresh;
 }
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
 function logCall(call,status){
   if(call.reported)return;
   call.reported=true;
   diagnostic({kind:"mcp_call_timing",tool:call.tool,status,ms:Math.round(performance.now()-call.started),...finishCallTiming(call),
     session_hash:call.sessionHash,request_id_kind:call.requestIdKind,protocol_version:call.protocol});
 }
 const callDiagnostic=(client,event)=>{
   if(typeof event?.tool!=="string"||typeof event.status!=="string")return;
   const timing=currentCallTiming();
   if(timing&&Object.hasOwn(timing,"requestId")){
     timing.status=event.status;
   }
   const reason=browserOutcomeReason(event.tool,event.status,event.reason);
   diagnostic({kind:"mcp_call",...(client===undefined?{}:{client}),tool:event.tool,status:event.status,
     ...(reason?{reason}:{}),...(Number.isSafeInteger(event.elapsed_ms)&&event.elapsed_ms>=0?{ms:event.elapsed_ms}:{})});
 };
 function transportFault(phase,reason,started,detail={}){
   if(typeof onReject!=="function")return;
   const now=performance.now(),key=phase+" "+reason+" "+(detail.method??"");
   if(now-(recentFaults.get(key)??-Infinity)<1000)return;
   recentFaults.set(key,now);
   try{onReject({kind:"mcp_transport",phase,reason,...detail,...(started===undefined?{}:{ms:Math.round(now-started)})});}catch{}
 }
 const reject=(res,status,reason="request_rejected",message=null,effect="none")=>{
   const code=["session_not_found","session_superseded"].includes(reason)?"SESSION_GONE":reason==="revoked"?"AUTH_REQUIRED":reason==="session_capacity"?"SESSION_CAPACITY":status===503?"TRANSPORT_CLOSING":
     reason==="request_id_in_use"?"REQUEST_ID_IN_USE":reason.startsWith("session_required")?"SESSION_REQUIRED":"TRANSPORT_ERROR";
   if(status===503)message="MCP transport is closing; initialize a new session when the service is available";
   if(typeof onReject==="function")try{onReject({status,reason});}catch{}if(res.destroyed||res.writableEnded)return;if(res.headersSent){res.end();return;}
   res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store","Connection":"close",
     ...(reason==="session_capacity"?{"Retry-After":String(CAPACITY_RETRY_SECONDS)}:{}),
     ...(status===401&&resourceMetadataUrl?{"WWW-Authenticate":'Bearer resource_metadata="'+resourceMetadataUrl+'", scope="mcp:tools"'}:{})});
   res.end(JSON.stringify(message!==null?{jsonrpc:"2.0",error:{code:-32000,message,data:{status:code,effect}},id:res.rpcId??null}:status===401?{error:"authentication_required"}:{error:"MCP request rejected",effect}));};
 // Fixed, client-actionable guidance for a refused session request (no request material).
 const SESSION_REQUIRED="Bad Request: Mcp-Session-Id header required; send an initialize request first";
 const SESSION_GONE="Session not found; send a new initialize request without the old session id";
 // Every session of this connection is held by a client that is waiting on it: nothing is taken away, the newcomer retries.
 const CAPACITY_RETRY_SECONDS=5;
 const SESSION_CAPACITY="Session capacity reached: every session of this connection is in use by a running call; retry initialize after "+CAPACITY_RETRY_SECONDS+" seconds or when a call completes";
 const REVOKED="The MCP authorization for this connection was revoked; authorize again, then send a new initialize request";
 // The original request is still running and may already have acted: resending it could repeat its effect.
 const REQUEST_ID_IN_USE="A request with this JSON-RPC id is still in progress and may already have acted; do not resend it, read the state once it completes";
 const tokenPattern=/^Bearer [A-Za-z0-9._~+\/-]+=*$/;
 const identity=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
 async function body(req,staging,phases){
   if(req.method!=="POST")return undefined;
   if(!/^application\/json(?:\s*;|$)/i.test(req.headers["content-type"]??""))throw Error("CONTENT");
   const cap=staging?MAX_FILE_PUT_BODY:MAX_BODY;
   const n=req.headers["content-length"];
   if(n!==undefined&&(!/^\d+$/.test(n)||Number(n)>cap))throw Error("SIZE");
   const chunks=[];let size=0;
   const receiving=performance.now();
   // Read bounded body without passing an unbounded request to the SDK.
   for await(const chunk of req){size+=chunk.length;if(size>cap)throw Error("SIZE");chunks.push(chunk);}
   phases.http_receive=performance.now()-receiving;
   const parsing=performance.now();
   const parsed=JSON.parse(Buffer.concat(chunks).toString("utf8"));
   phases.body_parse=performance.now()-parsing;
   if(size>MAX_BODY&&(Array.isArray(parsed)||parsed?.method!=="tools/call"||parsed.params?.name!=="file_put"))
     throw Error("SIZE");
   return parsed;
 }
 const listener=http.createServer({maxHeaderSize:8192,headersTimeout:10000,requestTimeout:15000},async(req,res)=>{
   let fresh=null,binding=null,detached=false,phase="authorize";
   const started=performance.now(),phases={};
   // Track a vanished client from the first moment: a disconnect during authorization, body parsing or
   // replacement of a previous session must never cause a (unreachable) replacement allocation.
   let clientGone=false,onClientGone=null;
   res.once("close",()=>{if(!res.writableFinished){clientGone=true;onClientGone?.();}});
   if(req.url==="/mcp")res.once("close",()=>{
     if(!res.writableFinished)transportFault(phase,closing?"shutdown":"response_incomplete",started,{method:req.method,headers_sent:res.headersSent});
   });
   res.setHeader("Cache-Control","no-store");
   try{
     if(!bound||req.headers.host!==bound.host||
       (req.headers.origin!==undefined&&req.headers.origin!==bound.origin&&!origins.has(req.headers.origin)&&
        !(desktopLoginEnabled&&isReferrerlessDesktopPost(req.method,req.url,req.headers))))return reject(res,403,"host_or_origin");
     if(closing)return req.url==="/mcp"?reject(res,503,"shutdown"):reject(res,403,"host_or_origin");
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
     phases.authorize=performance.now()-started;
     if(!identity(owner))return reject(res,401,"token_not_authorized");
     if(closing)return reject(res,503);
     const sid=req.headers["mcp-session-id"];
     const lookup=performance.now();
     const entry=sid?entries.get(sid):undefined;
     phases.session_lookup=performance.now()-lookup;
     if(sid!==undefined&&(!identity(sid)||!entry||entry.owner!==owner))return reject(res,404,"session_not_found",SESSION_GONE);
     if(entry){
       // Busy from the first byte: an idle-session eviction must never pick a session whose request is still being read
       // or authorized, nor one holding an open stream.
       const held=entry;held.pending=(held.pending??0)+1;held.lastUsed=performance.now();
       let freed=false;const free=()=>{res.off("finish",free);res.off("close",free);if(!freed){freed=true;held.pending--;}};
       res.once("finish",free);res.once("close",free);
     }
     let parsed;
     phase="body";
     try{parsed=await body(req,entry?.staging===true||entry?.workspace?.qualified()===true,phases);}catch(e){return reject(res,e.message==="SIZE"?413:e.message==="CONTENT"?415:400);}
     if(closing)return reject(res,503);
     if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
     if(entry){
       phase="authorize";
       const reauthorize=performance.now();
       try{if(await authorize(auth.slice(7))!==owner)return reject(res,401);}catch{return reject(res,401);}
       phases.authorize+=performance.now()-reauthorize;
       if(closing)return reject(res,503,"shutdown");
       if(entries.get(sid)!==entry)return reject(res,404,"session_not_found",SESSION_GONE);
       if(entry.group.closed)return entry.group.revoked?reject(res,401,"revoked",REVOKED):reject(res,503,"shutdown");
       entry.lastUsed=performance.now();
       if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
       const ids=(Array.isArray(parsed)?parsed:[parsed]).map(message=>message?.id)
         .filter(id=>typeof id==="number"||typeof id==="string");
       const unique=new Set(ids);
       if(unique.size!==ids.length||ids.some(id=>entry.requestIds.has(id)))
         return reject(res,409,"request_id_in_use",REQUEST_ID_IN_USE,"unknown");
       for(const id of ids)entry.requestIds.add(id);
       // A refusal of this admitted request names it, so a client can settle the call it is waiting on.
       if(!Array.isArray(parsed)&&ids.length===1)res.rpcId=ids[0];
       if(req.method==="POST"){
         let finish;
         const completed=new Promise(resolve=>{finish=resolve;});
         const settled=()=>{res.off("finish",settled);res.off("close",settled);entry.responses.delete(completed);entry.inflight.delete(res);finish();};
         entry.responses.add(completed);entry.inflight.add(res);
         res.once("finish",settled);
         res.once("close",settled);
       }
       phase="rpc";
       try{
         await runCallTiming({phases,started,res},()=>entry.transport.handleRequest(req,res,parsed));
       }finally{
         for(const id of ids){
           entry.requestIds.delete(id);
           const unfinished=entry.calls.get(id);
           if(unfinished&&!unfinished.sending){
             logCall(unfinished,"RESPONSE_FAILED");
             entry.calls.delete(id);
           }
         }
       }
       return;
     }
     if(req.method!=="POST"||parsed?.method!=="initialize"){
       // Fixed vocabulary only: the HTTP method and, for POST, a known JSON-RPC method name.
       const known=["tools/call","tools/list","notifications/initialized","ping","resources/list","prompts/list"];
       const rpc=typeof parsed?.method==="string"&&known.includes(parsed.method)?parsed.method.replace(/[^a-z]+/gu,"_"):"other";
       return reject(res,400,"session_required_"+(["POST","GET","DELETE"].includes(req.method)?req.method.toLowerCase():"other")+(req.method==="POST"?"_"+rpc:""),SESSION_REQUIRED);
     }
     // One OAuth connection may hold several MCP sessions at once: clients such as ChatGPT open a few in parallel
     // (a new conversation, a tab, a retry). They share the connection's one native binding, so a new session never
     // closes another that is still in use. A request that arrives while the connection's first session is still
     // being allocated waits for it and then joins it, instead of being refused.
     // Each wait is followed by a fresh decision, so requests released together by one allocation or one ending
     // binding join the connection's next session instead of being refused. The loop is bounded.
     let waitedFlight=false,waitedEnding=false;
     for(let round=0;round<3;round++){
       if(!waitedFlight&&pending.has(owner)&&!groups.has(owner)&&!quarantined.has(owner)){
         waitedFlight=true;
         const flight=allocations.get(owner);
         if(flight){let timer;await Promise.race([flight.done,new Promise(resolve=>{timer=setTimeout(resolve,allocationTimeoutMs);})]);clearTimeout(timer);}
         if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
         if(closing)return reject(res,503);
         continue;
       }
       const group=groups.get(owner);
       if(group&&group.closed&&group.ending){
         if(waitedEnding)break;
         waitedEnding=true;
         await waitCleanup([group.ending]);
         if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
         if(closing)return reject(res,503);
         continue;
       }
       if(group&&!quarantined.has(owner)){
         group.joining++;
         let joined=null,reserved=false;
         try{
           // Past the per-connection bound, make room by closing the least recently used session no client is waiting on.
           // A call still running whose client connection is gone counts as idle. A session a connected client is
           // waiting on is never taken away: when every session is like that the newcomer is refused with retry
           // guidance. Joins already past this point hold a reserved place, so parallel joins cannot exceed the bound.
           const working=s=>s.inflight.size>0||(s.pending??0)>0;
           const live=()=>[...group.sessions].filter(s=>!s.evicting);
           while(live().length>0&&live().length+group.reserved>=maxSessionsPerOwner){
             const victim=live().filter(s=>!working(s)).sort((a,b)=>a.lastUsed-b.lastUsed)[0];
             if(!victim)return reject(res,429,"session_capacity",SESSION_CAPACITY);
             victim.evicting=true;
             diagnostic({kind:"mcp_session",reason:"evicted",ms:Math.round(performance.now()-started)});
             const stranded=[...victim.inflight];
             await victim.server.close().catch(()=>{});
             await victim.dispose().catch(()=>{});
             for(const stale of stranded)if(!stale.headersSent&&!stale.writableEnded&&!stale.destroyed)reject(stale,404,"session_superseded",SESSION_GONE,"unknown");
           }
           // Every remaining place is held by joins still in progress: refuse rather than exceed the bound.
           if(live().length+group.reserved>=maxSessionsPerOwner)return reject(res,429,"session_limit");
           group.reserved++;reserved=true;
           if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
           if(closing)return reject(res,503);
           phase="authorize";
           try{if(await authorize(auth.slice(7))!==owner)return reject(res,401);}catch{return reject(res,401);}
           if(closing)return reject(res,503);
           if(group.closed)return reject(res,401);
           phase="allocation";
           joined=await openSession(owner,group.binding,parsed,started,async()=>{
             try{return !closing&&!group.closed&&await authorize(auth.slice(7))===owner;}catch{return false;}
           },()=>{},group);
           if(clientGone||res.destroyed)return reject(res,408,"client_disconnected");
           phase="rpc";
           await joined.transport.handleRequest(req,res,parsed);
           return;
         }finally{
           group.joining--;
           if(reserved)group.reserved--;
           try{
             if(joined&&entries.get(joined.transport.sessionId)!==joined){await joined.server.close().catch(()=>{});await joined.dispose().catch(()=>{});}
           }finally{
             if(group.sessions.size===0)await release(owner,group).catch(()=>{});
           }
         }
       }
       break;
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
       fresh=await openSession(owner,binding,parsed,started,async()=>await reauthorize()&&!cancelled(),()=>disposeBinding(owner,binding));
       if(cancelled())return rejectCancelled();
       phase="rpc";
       await fresh.transport.handleRequest(req,res,parsed);
     }finally{
       clearTimeout(deadline);onClientGone=null;
       try{
         if(fresh&&(cancelled()||entries.get(fresh.transport.sessionId)!==fresh)){await fresh.server.close().catch(()=>{});await fresh.dispose();}
         else if(!fresh&&binding){await disposeBinding(owner,binding);}
       }finally{if(!detached)finishAllocation();}
     }
   }catch{if(fresh){await fresh.server.close().catch(()=>{});await fresh.dispose().catch(()=>{});}reject(res,500,"transport_failed","MCP request failed",phase==="rpc"?"unknown":"none");}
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
   // Invalidate synchronously, before waiting on any response, adapter or transport, so no session joins meanwhile.
   // The reservation remains held by dispose() until actual cleanup settles.
   const group=groups.get(owner);if(group){group.closed=true;group.revoked=true;}
   // A terminal tool can finish sending its result after its credentials have
   // already been invalidated. Other revocations close the transport immediately.
   if(drainResponses)await waitCleanup([...entries.values()].filter(e=>e.owner===owner).flatMap(entry=>[...entry.responses]));
   const targets=[...entries.values()].filter(e=>e.owner===owner);
   for(const entry of targets)for(const response of entry.inflight)
     reject(response,401,"revoked",REVOKED,"unknown");
   const tasks=targets.flatMap(e=>[e.dispose(),Promise.resolve().then(()=>e.server.close())]);
   if(group)tasks.push(release(owner,group));
   if(flight)tasks.push(flight.done);
   await waitCleanup(tasks);
 },close:()=>{
   if(!closePromise){closing=true;closePromise=(async()=>{
     const flights=[...allocations.values()];for(const f of flights)f.cancel("shutdown");
     const all=[...entries.values()];
     for(const entry of all)for(const response of entry.inflight)
       reject(response,503,"shutdown",null,"unknown");
     const tasks=all.flatMap(e=>[e.dispose(),Promise.resolve().then(()=>e.server.close())]);
     for(const [owner,group] of groups){group.closed=true;tasks.push(release(owner,group));}
     const cleanup=waitCleanup([...new Set([...tasks,...disposing,...flights.map(f=>f.done)])]);
     const stopped=new Promise(resolve=>listener.close(resolve));
     await waitCleanup([stopped]);
     for(const s of sockets)s.destroy();
     await stopped;listenerClosed=true;
     await cleanup;
   })();}
   return closePromise;
 }});
}
