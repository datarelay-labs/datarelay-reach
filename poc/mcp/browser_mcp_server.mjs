import {createCallTiming,currentCallTiming,finishCallTiming,measurePhase,runCallTiming} from "./call_timing.mjs";
import {browserOutcomeReason} from "./browser_outcome_reason.mjs";
import {lstat,readdir} from "node:fs/promises";
import {join} from "node:path";
import {createSessionStateStore} from "../browser/session_state.mjs";
import {fileChunk as artifactChunkLimit,mimeValue} from "../browser/file_spool.mjs";
// Private in-process SDK feasibility probe. No listener or session export.
import {createHash,randomUUID} from "node:crypto";
import {Server} from "@modelcontextprotocol/sdk/server/index.js";
import {errorContract} from "./error_contract.mjs";
import {annotateTools,toolAnnotations} from "./tool_annotations.mjs";
import {CallToolRequestSchema,ErrorCode,ListResourcesRequestSchema,ListToolsRequestSchema,McpError,ReadResourceRequestSchema} from "@modelcontextprotocol/sdk/types.js";
import {browserRoute,browserTools,routedBrowserTool,registeredWorkspaceTools,workspaceTools} from "./browser_tools.mjs";
import {publicWebUrl} from "../browser/same_site.mjs";
import {siteAliasLimit} from "./site_registry.mjs";
import {bindingReadiness} from "./native_login_ready.mjs";
const artifactChunkMin=1024;
export const empty={type:"object",properties:{},additionalProperties:false};
const authTool={name:"auth_status",description:"Read native authentication state",inputSchema:empty};
const genericLogoutTool={name:"logout",description:"End this work session's browser for a site (name it with site_id). Other work sessions and the saved sign-in are not touched, as with site_close. Only with all_work_sessions: true is the member signed out of the site: its browser ends in every work session and the saved sign-in is forgotten, so the person has to sign in again. To finish a whole job call work_close",inputSchema:{type:"object",properties:{all_work_sessions:{type:"boolean",const:true,description:"Sign the member out of the site in every work session and forget the saved sign-in"}},additionalProperties:false}};
const artifactLifetimeDescription="Omit work_session for a kept original from an ended Work. A preview in chat is not evidence. For evidence or a file, use artifact_retain before closing Work, then artifact_fetch. Never describe reconstructed bytes as the original. Compare SHA-256.";
const artifactTools=[
 {name:"artifact_fetch",description:"Fetch original bytes. Set limit to 1–512 KiB in bytes (default 512 KiB). Start at offset 0, base64-decode each blob, verify chunk_sha256, append in order and pass next_offset as offset until complete. Verify the joined bytes against sha256. Use artifact_view to see PNG/JPEG images. "+artifactLifetimeDescription,
   inputSchema:{type:"object",properties:{id:{type:"string",format:"uuid"},
     offset:{type:"integer",minimum:0,maximum:2**31-1},
     limit:{type:"integer",minimum:artifactChunkMin,maximum:artifactChunkLimit}},required:["id"],additionalProperties:false}},
 {name:"artifact_view",description:"View a saved PNG or JPEG if it fits the preview limit. Use artifact_fetch for the original bytes. "+artifactLifetimeDescription,
   inputSchema:{type:"object",properties:{id:{type:"string",format:"uuid"}},required:["id"],additionalProperties:false}}
];
export async function openSessionPersistence({directory,registry,memberIds,maxAgeMs,periodicMs,onDiagnostic}){
 try{
   if(!directory||!registry||typeof memberIds!=="function")throw Error();
   async function check(path,test,missing=false){
     const info=await lstat(path).catch(error=>{
       if(missing&&error.code==="ENOENT")return null;
       throw error;
     });
     if(info&&!test(info))throw Error();
   }
   const key=join(directory,"state.key");
   const privateDirectory=info=>info.isDirectory()&&(info.mode&0o777)===0o700;
   const privateKey=info=>info.isFile()&&(info.mode&0o777)===0o600&&info.size===32;
   await check(directory,privateDirectory,true);
   await check(key,privateKey,true);
   const store=await createSessionStateStore({directory});
   await check(key,privateKey);
   for(const entry of await readdir(directory,{withFileTypes:true})){
     if(entry.name==="state.key")continue;
     if(!/^[a-f0-9]{64}$/u.test(entry.name))throw Error();
     await check(join(directory,entry.name),privateDirectory);
   }
   const registered=new Map(memberIds().map(member=>[
     createHash("sha256").update(member).digest("hex"),new Set(registry.list(member).map(site=>site.site_id))
   ]));
   await store.sweep(hash=>registered.get(hash)??new Set());
   return Object.freeze({store,maxAgeMs,periodicMs,onDiagnostic});
 }catch{
   throw Object.assign(Error("Invalid deployment configuration: session state directory or key is unusable"),
     {code:"INVALID_SESSION_STATE_CONFIG"});
 }
}
export function createBrowserMcpServer(proof,{name="isoc-native-session-poc",logoutCurrent=null,logoutBrowser=null,logoutTimeoutMs=60000,oauthScope=null,onInvalidated=()=>{},readTimeoutMs=30000,browserOperationTimeoutMs=120000,onAudit=()=>{},onToolsListed=()=>{},initiallyAuthenticated=false,executionBackend=null,readArtifact=null,browserUi=null,browserBackend="inproc",executeNativeOperation=null,browserControlAvailable=null,navigationRecoverable=()=>false,workspace=null,primarySite=null,closeWorkspaceSite=null,desktop=null}={},adapter=null){
 if(executeNativeOperation!==null&&typeof executeNativeOperation!=="function")throw Error("Trusted native dispatcher required");
 if(readArtifact!==null&&typeof readArtifact!=="function")throw Error("Trusted artifact reader required");
 if(!Number.isSafeInteger(logoutTimeoutMs)||logoutTimeoutMs<1||logoutTimeoutMs>120000)throw Error("Invalid trusted logout deadline");
 if(!Number.isSafeInteger(browserOperationTimeoutMs)||browserOperationTimeoutMs<1||browserOperationTimeoutMs>600000)throw Error("Invalid trusted browser operation deadline");
 if(executionBackend!==null&&(typeof executionBackend?.invoke!=="function"||typeof executionBackend?.active!=="function"))throw Error("Trusted execution backend required");
 // A transport reconnect must not close the owner-bound Rust runtime.
 // Only the trusted enrollment owner can dispose that runtime.
 let transportClosed=false;
 const generic=browserControlAvailable!==null;
 const {tools=[authTool],nativeHelperTools=[],createReadGateway,publicNativeOperations=[],ids=[],executableCatalog=[],
   searchOperations,searchSchema,validDownloadSpec,validDownloadBytes}=adapter??{};
 const gateway=generic||executionBackend?{close:()=>{transportClosed=true;}}:createReadGateway(proof,{onInvalidated,timeoutMs:readTimeoutMs,onAudit,initiallyAuthenticated});
 if(generic&&typeof browserControlAvailable!=="function")throw Error("Trusted browser control check required");
 if(logoutBrowser!==null&&(!generic||typeof logoutBrowser!=="function"))throw Error("Trusted browser cleanup required");
 const browserFirst=typeof browserUi?.observe==="function"&&typeof browserUi?.act_ref==="function";
 // Each tool call is one client round trip whose cost the gateway cannot lower, so a sequence that is already known is one call.
 const batchAdvice="When the next steps are already known (navigate, ready, observe; fill, press Enter, observe) send them as one browser_batch of up to twelve steps, and add then_observe to an action whose result you will look at next. A batch stops at the first failed step and never replays a step, and each step it saves is a client round trip.";
 const instructions=browserFirst?[
   "Start with browser_observe on the current page.",
   "Use browser_act_ref with current references to navigate and operate observed controls: an action names the ref and the revision of the observation that gave it, so keep both. Verify visible results before reporting success.",
   ...(typeof browserUi.batch==="function"?[batchAdvice]:[]),
   ...(typeof browserUi.act_point==="function"?[
     "For visual targets without a ref, use browser_act_point with CSS viewport coordinates from a capture or preview of the same observation revision."
   ]:[]),
   ...(readArtifact?["For evidence, use browser_capture and read the original PNG resource. The live preview is for visual inspection."]:[])
 ].join(" "):workspace?.publicContext?
   "Use browser_navigate with an absolute HTTP or HTTPS URL to open a public page. Use site_list for registered sites and page handles."+
     " "+batchAdvice:undefined;
 const server=new Server({name,version:"0.0.1"},{capabilities:{tools:{},...(readArtifact||workspace?{resources:{}}:{})},instructions});
 const lifecycle=executionBackend!==null||typeof logoutCurrent==="function";
 let logoutResult;
 let promotedBusy=false,promotedTimedOut=false,operationTimedOut=false;
 async function dispatchPromoted(id,parameters){
   if(promotedTimedOut||!canUseBinding())return {status:"AUTH_REQUIRED"};
   if(promotedBusy)return {status:"LIMIT_EXCEEDED"};
   promotedBusy=true;
   let timer;
   const write=promotedById.get(id)?.operation.effect==="write";
   try{
     return await Promise.race([executeNativeOperation(id,parameters),new Promise(resolve=>{
       timer=setTimeout(()=>{
         promotedTimedOut=true;
         resolve({status:write?"OUTCOME_UNKNOWN":"UPSTREAM_TIMEOUT"});
         try{onInvalidated("UPSTREAM_TIMEOUT");}catch{}
       },readTimeoutMs);
     })]);
   }catch{return {status:write?"OUTCOME_UNKNOWN":"UPSTREAM_ERROR"};}
   finally{clearTimeout(timer);promotedBusy=false;}
 }
 // The Browser tools and the Native API helper tools are independent: each is listed only when the binding supplies it.
 const availableBrowserTools=new Map([...(generic?browserTools:[]),...(executeNativeOperation?nativeHelperTools:[])]
   .filter(tool=>typeof browserUi?.[tool.operation]==="function").map(tool=>[tool.name,tool]));
 const promoted=executeNativeOperation?publicNativeOperations:[];
 const promotedById=new Map(promoted.map(description=>[description.operation.operation_id,description]));
 const runtimeCatalog=[...executableCatalog,...promoted.map(description=>description.operation)];
 const nativeSurface=tool=>{
   if(tool.name==="search_operations")return {...tool,description:"Search executable Native operations",
     inputSchema:{...searchSchema,properties:{...searchSchema.properties,area:{type:"string",
       enum:[...new Set([...searchSchema.properties.area.enum,...runtimeCatalog.map(operation=>operation.area)])]}}}};
   if(tool.name==="describe_operation")return {...tool,description:"Describe an executable Native operation",
     inputSchema:{...tool.inputSchema,properties:{operation_id:{type:"string",enum:[...ids,...promotedById.keys()]}}}};
   if(tool.name==="execute_operation")return {...tool,description:"Execute a described Native operation under the current session",
     inputSchema:{type:"object",oneOf:runtimeCatalog.map(operation=>({
       ...tool.inputSchema,properties:{operation_id:{const:operation.operation_id},
         parameters:promotedById.get(operation.operation_id)?.parameters??empty}
     }))}};
   return tool;
 };
 const runtimeTools=generic?[{...tools[0],description:"Check whether control of the web application browser is available"},
   ...(promoted.length?tools.slice(1).map(nativeSurface):[])]:
 promoted.length?tools.map(nativeSurface):tools;
 const listed=generic?[...runtimeTools,
  {name:"authenticate",description:"Check browser control. Sign in to the web application through the trusted viewer",inputSchema:empty},
  ...(logoutBrowser?[genericLogoutTool]:[])]:
 lifecycle?[...runtimeTools,
  {name:"authenticate",description:"Check native sign-in status; authentication uses the trusted web interface, never credentials in tools",inputSchema:empty},
  {name:"logout",description:"Close this binding and log out only this native session",inputSchema:empty}]: [...runtimeTools];
 if(readArtifact)listed.push(...artifactTools);
 for(const {operation,...tool} of availableBrowserTools.values())listed.push(tool);
 const emptyArgs=v=>v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===0;
 async function lifecycleCall(name,args){
   if(!emptyArgs(args))return {status:"INVALID_INPUT"};
   if(name==="authenticate"){
     if(["CLOSED","EXPIRED"].includes(gateway.state()))return {status:"AUTH_REQUIRED",action:"RECONNECT_VIA_WEB_LOGIN"};
     const r=await gateway.invoke("auth_status");
     if(r.status!=="OK")return r;
     if(gateway.state()==="EXPIRED")return {status:"AUTH_REQUIRED",action:"RECONNECT_VIA_WEB_LOGIN"};
     return {status:"OK",authenticated:r.authenticated,action:r.authenticated?"NONE":"SIGN_IN_VIA_TRUSTED_WEB"};
   }
   if(!logoutResult){
     if(!generic){
       gateway.close();
       try{onInvalidated("LOGOUT");}catch{}
     }
     logoutResult=(async()=>{
       let timer;
       try{
         const r=await Promise.race([Promise.resolve().then(generic?logoutBrowser:logoutCurrent),new Promise(resolve=>{
           timer=setTimeout(()=>resolve(null),logoutTimeoutMs);
         })]);
         if(generic)return r===true?{status:"OK",browser_cleanup_complete:true}:{status:"OUTCOME_UNKNOWN"};
         return r?.native_logout_verified===true&&r?.post_logout_read_denied===true?
           {status:"OK",native_logout_verified:true,post_logout_read_denied:true}:
           {status:"OUTCOME_UNKNOWN"};
       }catch{return {status:"OUTCOME_UNKNOWN"};}
       finally{clearTimeout(timer);}
     })();
   }
   return logoutResult;
 }
 const schemes=oauthScope===null?null:[{type:"oauth2",scopes:[oauthScope]}];
 const canUseBinding=()=>!transportClosed&&!operationTimedOut&&(generic?!logoutResult:
   executionBackend?executionBackend.active():!["CLOSED","EXPIRED"].includes(gateway.state()));
 const operationExpired=Symbol("operation expired");
 function invalidateOperation(){
   if(operationTimedOut)return;
   operationTimedOut=true;
   gateway.close();
   try{onInvalidated("OPERATION_TIMEOUT");}catch{}
 }
 async function withOperationDeadline(operation){
   let timer;
   try{
     return await Promise.race([operation,new Promise(resolve=>{
       timer=setTimeout(()=>resolve(operationExpired),browserOperationTimeoutMs);
     })]);
   }finally{clearTimeout(timer);}
 }
 const canReadArtifact=()=>readArtifact&&canUseBinding();
 const artifactId=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
 const artifactScheme="isoc-artifact://capture/",downloadScheme="isoc-artifact://download/",uploadScheme="isoc-artifact://upload/";
 function artifactDescriptor(item){
   if(typeof item?.id!=="string"||!artifactId.test(item.id)||!Number.isSafeInteger(item.bytes)||item.bytes<0)return null;
   if(generic&&["upload","download"].includes(item.kind)&&item.uri==="isoc-artifact://"+item.kind+"/"+item.id&&
      typeof item.name==="string"&&mimeValue(item.mime_type)&&/^[a-f0-9]{64}$/u.test(item.sha256))
     return {uri:item.uri,name:item.name,mimeType:item.mime_type,spooled:true};
   if(item.bytes>0&&item.mime_type==="image/png"&&item.bytes<=8*1024*1024&&
      (item.uri===undefined||item.uri===artifactScheme+item.id))
     return {uri:artifactScheme+item.id,name:item.id+".png",mimeType:"image/png"};
   const spec={name:item.name,mime_type:item.mime_type,max_bytes:item.bytes};
   if(item.uri===downloadScheme+item.id&&validDownloadSpec?.(spec)&&typeof item.sha256==="string"&&/^[a-f0-9]{64}$/u.test(item.sha256))
     return {uri:item.uri,name:item.name,mimeType:item.mime_type,spec};
   return null;
 }
 // Vision previews must stay small enough for a model context; the original file is delivered separately.
 const artifactPreviewLimit=3*1024*1024;
 // Whole-file reads (resources/read and artifact_view) copy and encode up to 8 MiB each. Their number per binding is
 // bounded, so parallel readers cannot retain several large responses at once; excess readers get a typed busy
 // result that points at the chunked artifact_fetch path. Slots are released on completion and on error.
 const maxWholeReads=2;let wholeReads=0;
 async function artifactRead(id,options={}){
   if(typeof id!=="string"||!artifactId.test(id)||!canReadArtifact())return {status:"ARTIFACT_UNAVAILABLE"};
   const whole=options.whole===true;
   if(whole&&wholeReads>=maxWholeReads)return {status:"ARTIFACT_READ_BUSY",use:"artifact_fetch"};
   if(whole)wholeReads++;
   try{
     const read=await withOperationDeadline(artifactReadUnbounded(id,options));
     if(read!==operationExpired)return read;
     invalidateOperation();
     return {status:"ARTIFACT_UNAVAILABLE"};
   }finally{if(whole)wholeReads--;}
 }
 async function artifactReadUnbounded(id,{previewLimit=null,offset,limit,whole=false,uri=null}={}){
   if(typeof id!=="string"||!artifactId.test(id)||!canReadArtifact())return {status:"ARTIFACT_UNAVAILABLE"};
   const chunkSize=limit??artifactChunkLimit;
   const readSize=previewLimit??chunkSize;
   let result;
   try{
     result=generic?await readArtifact(id,{deferDelivery:true,
       ...(typeof browserUi?.file_put==="function"?{offset:whole?undefined:offset??0,limit:readSize}:{})}):await readArtifact(id);
   }catch{return {status:"ARTIFACT_UNAVAILABLE"};}
   if(result?.status==="ARTIFACT_EXPIRED"&&canReadArtifact()&&
      (uri===null||uri==="isoc-artifact://"+result.kind+"/"+id)){
     const {status,expired_at,message}=result;
     return {status,expired_at,message};
   }
   if(result?.status==="ARTIFACT_READ_BUSY")return {status:result.status,use:"artifact_fetch"};
   // The store answers one read at a time per binding. A read that arrives meanwhile is retryable, and the artifact is still
   // there: it must not be reported as unavailable.
   if(result?.status==="BROWSER_BUSY")return {status:"BROWSER_BUSY"};
   if(["INVALID_OFFSET","AUTH_REQUIRED"].includes(result?.status)&&typeof browserUi?.file_put==="function")
     return {status:result.status};
   const {metadata,bytes,range_start}=result?.data??{};
   try{
     const descriptor=artifactDescriptor(metadata);
     if(!canReadArtifact()||result?.status!=="OK"||metadata?.id!==id||!descriptor||
        (uri!==null&&descriptor.uri!==uri)||!Buffer.isBuffer(bytes)||
        (descriptor.spooled?range_start!==(offset??0)||bytes.length!==Math.min(readSize,metadata.bytes-range_start):bytes.length!==metadata.bytes))return {status:"ARTIFACT_UNAVAILABLE"};
     if(descriptor.spec&&(!validDownloadBytes(bytes,descriptor.spec)||createHash("sha256").update(bytes).digest("hex")!==metadata.sha256))
       return {status:"ARTIFACT_UNAVAILABLE"};
     if(previewLimit!==null&&!["image/png","image/jpeg"].includes(descriptor.mimeType))return {status:"ARTIFACT_UNAVAILABLE"};
     if(previewLimit!==null&&bytes.length>previewLimit)return {status:"PREVIEW_TOO_LARGE"};
     if(offset!==undefined&&(!Number.isSafeInteger(offset)||offset<0||offset>=metadata.bytes&&!(descriptor.spooled&&metadata.bytes===0&&offset===0)))return {status:"INVALID_OFFSET"};
     const summary={id,bytes:metadata.bytes};
     for(const key of ["width","height","sha256"])if(metadata[key]!==undefined)summary[key]=metadata[key];
     if(descriptor.spec||descriptor.spooled)Object.assign(summary,{name:descriptor.name,mime_type:descriptor.mimeType,uri:descriptor.uri});
     if(!whole&&!descriptor.spooled&&summary.sha256===undefined)summary.sha256=createHash("sha256").update(bytes).digest("hex");
     const partial=!whole&&(descriptor.spooled||offset!==undefined||limit!==undefined||bytes.length>chunkSize);
     const start=partial?offset??0:0;
     const body=partial&&!descriptor.spooled?bytes.subarray(start,Math.min(bytes.length,start+chunkSize)):bytes;
     const next=start+body.length<metadata.bytes?start+body.length:null;
     const read={status:"OK",summary,uri:descriptor.uri,mimeType:descriptor.mimeType,
       // A partial payload is an opaque chunk, as on the Web MCP: never label it as a decodable PNG or document.
       resource:{uri:descriptor.uri+(partial?"?offset="+start:""),mimeType:partial&&!(start===0&&next===null)?"application/octet-stream":descriptor.mimeType,blob:body.toString("base64")},
       chunk:partial?{offset:start,length:body.length,chunk_sha256:createHash("sha256").update(body).digest("hex"),next_offset:next,complete:next===null}:null};
     if(previewLimit===null||!descriptor.spooled)result.acknowledge?.(start,body.length);
     return read;
   }finally{if(Buffer.isBuffer(bytes))bytes.fill(0);}
 }
 async function artifactResource(uri,scheme){
   const [id,query,...rest]=uri.slice(scheme.length).split("?");
   if(rest.length)return null;
   const range=generic&&scheme!==artifactScheme&&typeof query==="string"&&/^offset=(?:0|[1-9][0-9]{0,15})$/u.test(query);
   if(query!==undefined&&!range)return null;
   const read=await artifactRead(id,range?{offset:Number(query.slice(7)),uri:scheme+id}:{whole:true,uri});
   if(["ARTIFACT_READ_BUSY","ARTIFACT_EXPIRED"].includes(read.status))return read;
   return read.status==="OK"&&read.resource.uri===uri?read.resource:null;
 }
 async function readResource({params}){
   const scheme=[artifactScheme,downloadScheme,...(generic?[uploadScheme]:[])].find(s=>params.uri.startsWith(s));
   const resource=scheme?await artifactResource(params.uri,scheme):null;
   if(resource?.status==="ARTIFACT_READ_BUSY")throw new McpError(ErrorCode.InternalError,"Artifact read busy; fetch large artifacts in chunks with artifact_fetch",{status:"ARTIFACT_READ_BUSY",use:"artifact_fetch"});
   if(resource?.status==="ARTIFACT_EXPIRED")throw new McpError(ErrorCode.InvalidParams,resource.message,resource);
   if(!resource)throw new McpError(ErrorCode.InvalidParams,"Artifact unavailable");
   return {contents:[resource]};
 }
 // Completion contract shared with the ISOC Web MCP (same names and meanings, so one client workflow and one
 // materializer serve both). The legacy keys bytes, offset, length, next_offset and complete keep their meaning;
 // is_final_chunk is true at end of file, payload_complete only when this single payload is the whole file.
 function deliveryInfo(id,read,limit){
   const {summary,resource}=read; // read.mimeType is the original file type; resource.mimeType is opaque for chunks
   const chunk=read.chunk??{offset:0,length:summary.bytes,chunk_sha256:summary.sha256,next_offset:null,complete:true};
   const whole=chunk.offset===0&&chunk.complete;
   const filename=summary.name??id+".png";
   return {status:"OK",...summary,...chunk,uri:read.uri,name:filename,width:summary.width??null,height:summary.height??null,
     content_kind:"file",offset_unit:"bytes",filename,mime_type:read.mimeType,
     total_bytes:summary.bytes,revision:summary.sha256,chunk_bytes:chunk.length,truncated:!chunk.complete,
     payload_filename:whole?filename:filename+"."+(summary.sha256===undefined?"":summary.sha256+".")+chunk.offset+".bin",
     payload_kind:whole?"complete_file":"byte_chunk",payload_complete:whole,is_final_chunk:chunk.complete,transfer_complete:chunk.complete,
     chunk_limit_bytes:limit,
     continuation:chunk.next_offset===null?null:{id,offset:chunk.next_offset,revision:summary.sha256},
     resource_uri:resource.uri};
 }
 async function callTool({params},context,pageUi=null){
   const args=params.arguments??{};
   const started=Date.now();
   if(readArtifact&&(params.name==="artifact_fetch"||params.name==="artifact_view")){
     const view=params.name==="artifact_view";
     const keys=args&&Object.getPrototypeOf(args)===Object.prototype?Reflect.ownKeys(args):[];
     const shaped=keys.includes("id")&&keys.every(key=>key==="id"||!view&&["offset","limit"].includes(key));
     const validLimit=!keys.includes("limit")||
       Number.isInteger(args.limit)&&args.limit>=artifactChunkMin&&args.limit<=artifactChunkLimit;
     const read=!shaped?{status:"ARTIFACT_UNAVAILABLE"}:!validLimit?{status:"INVALID_INPUT"}:
       await artifactRead(args.id,view?{previewLimit:artifactPreviewLimit,whole:true}:{offset:args.offset,limit:args.limit});
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:params.name,operation:null,status:read.status,
       elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
     if(read.status!=="OK")return toolResult(read);
     if(view)return {isError:false,content:[{type:"image",data:read.resource.blob,mimeType:read.resource.mimeType},
       {type:"text",text:JSON.stringify({status:"OK",...read.summary})}]};
     const info=deliveryInfo(args.id,read,args.limit??artifactChunkLimit);
     return {isError:false,content:[{type:"resource",resource:read.resource},{type:"text",text:JSON.stringify(info)}],structuredContent:info};
   }
   const browserTool=availableBrowserTools.get(params.name);
   if(browserTool){
     let result={status:"AUTH_REQUIRED"}, deadlineEffect;
     if(canUseBinding()){
       try{
         // A renderer that stays alive but stops answering must not hold the operation, and the member's HTTP
         // request, until browser expiry: the operation has its own deadline. Its late result is discarded, and the
         // binding is invalidated so the bearer is revoked and the slot is freed by the normal terminal cleanup.
         const ui=pageUi??browserUi;
         const operation=Promise.resolve().then(()=>browserTool.operation==="snapshot"&&emptyArgs(args)?
           ui.snapshot():browserBackend==="worker"?
             ui[browserTool.operation](args,{signal:context.signal,deadlineMs:Math.max(1,browserOperationTimeoutMs-1100)}):
             ui[browserTool.operation](args));
         result=await withOperationDeadline(operation);
         if(result===operationExpired){
           invalidateOperation();
           result={status:"OPERATION_TIMEOUT"};
           // A timed-out action can have reached the page even when its result never arrived.
           const readOnly=toolAnnotations[browserTool.name]?.readOnlyHint===true||
             browserTool.operation==="dialog"&&args.action==="status";
           deadlineEffect=readOnly?"none":"unknown";
           operation.then(late=>{if(Buffer.isBuffer(late?.image))late.image.fill(0);},()=>{});
         }else if(!canUseBinding()&&!(browserBackend==="worker"&&result.status==="OUTCOME_UNKNOWN")){
           if(Buffer.isBuffer(result.image))result.image.fill(0);
           result={status:"AUTH_REQUIRED"};
         }
       }catch{
         // An observation that threw on a live browser is a projection failure the client can retry; a browser that
         // is gone is reported as such, so the client recovers the browser instead of observing again.
         const live=generic&&["observe","snapshot"].includes(browserTool.operation)&&
           await Promise.resolve().then(()=>browserControlAvailable()).then(value=>value===true,()=>false);
         result=live?{status:"OBSERVATION_FAILED",data:{reason:"projection_failed"}}:{status:"BROWSER_UNAVAILABLE"};
       }
     }
     const reason=browserOutcomeReason(browserTool.name,result.status,result.data?.reason);
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:browserTool.name,operation:null,
       status:result.status,...(reason?{reason}:{}),elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
     if(browserTool.operation==="preview"&&result.status==="OK"){
       const {image,data}=result;
       if(!Buffer.isBuffer(image)||image.length<4||image.length>512*1024||image.readUInt16BE(0)!==0xffd8||
          image.readUInt16BE(image.length-2)!==0xffd9){
         if(Buffer.isBuffer(image))image.fill(0);
         return toolResult({status:"BROWSER_UNAVAILABLE"});
       }
       try{return {isError:false,content:[{type:"image",mimeType:"image/jpeg",data:image.toString("base64")},
         {type:"text",text:JSON.stringify({status:"OK",data})}]};}
       finally{image.fill(0);}
     }
     const content=[resultText(result,deadlineEffect)];
     const version=context.requestInfo?.headers["mcp-protocol-version"];
     if(result.status==="OK"&&canReadArtifact()&&typeof version==="string"&&/^\d{4}-\d{2}-\d{2}$/u.test(version)&&version>="2025-06-18"){
       const captures=["capture","act_ref"].includes(browserTool.operation)?[result.data]:
         browserTool.operation==="batch"?result.data?.results?.filter(step=>["capture","act_ref"].includes(step.op)&&step.status==="OK").map(step=>step.data)??[]:[];
       const transfers=browserTool.operation==="batch"?
         result.data?.results?.flatMap(step=>step.data?.downloads??[])??[]:
         result.data?.downloads??(browserTool.operation==="file_put"?[result.data]:[]);
       for(const item of [...captures.flatMap(capture=>capture?.tiles??[capture]),...transfers]){
         const descriptor=artifactDescriptor(item);
         if(!descriptor||item.uri!==descriptor.uri)continue;
         content.push({type:"resource_link",uri:descriptor.uri,name:descriptor.name,mimeType:descriptor.mimeType,size:item.bytes});
       }
     }
     return {isError:result.status!=="OK",content};
   }
   if(generic&&!listed.some(tool=>tool.name===params.name))
     return toolResult({status:"UNVERIFIED_OPERATION"});
   let body;
   const promotedOperation=typeof args.operation_id==="string"?promotedById.get(args.operation_id):null;
   if(promoted.length&&(params.name==="search_operations"||
      promotedOperation&&["describe_operation","execute_operation"].includes(params.name))){
     try{
       if(params.name==="search_operations")body={status:"OK",...searchOperations(args,runtimeCatalog)};
       else if(params.name==="describe_operation")body=Object.keys(args).length===1?{status:"OK",...promotedOperation}:{status:"INVALID_INPUT"};
       else if(Object.keys(args).length!==2||!Object.hasOwn(args,"parameters"))body={status:"INVALID_INPUT"};
       else body=await dispatchPromoted(args.operation_id,args.parameters);
     }catch{body={status:"INVALID_INPUT"};}
     if(params.name==="execute_operation"&&!["UPSTREAM_TIMEOUT","OUTCOME_UNKNOWN"].includes(body.status)&&!canUseBinding())
       body={status:"AUTH_REQUIRED"};
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:params.name,
       operation:promotedOperation?.operation.operation_id??null,status:body.status,elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
     return toolResult(body);
   }
   if(generic&&["authenticate","auth_status","logout"].includes(params.name)){
     if(!emptyArgs(args))body={status:"INVALID_INPUT"};
     else if(params.name==="logout")body=await lifecycleCall(params.name,args);
     else{
       let available=false,recoverable=false;
       try{
         if(!transportClosed&&!logoutResult){
           available=await browserControlAvailable()===true;
           recoverable=!available&&params.name==="auth_status"&&
             (navigationRecoverable()===true||workspace?.authStatus(primarySite?.id)?.action==="NAVIGATE_TO_APPROVED_SITE");
         }
       }catch{}
       body=transportClosed||logoutResult?{status:"AUTH_REQUIRED",action:"RECONNECT_VIA_WEB_LOGIN"}:
         {status:"OK",...primarySite?.browserSettings,browser_control_available:available,action:available?"NONE":recoverable?"NAVIGATE_TO_APPROVED_SITE":"RETURN_CONTROL_VIA_TRUSTED_VIEWER"};
     }
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:params.name,
       operation:null,status:body.status,elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
   }else if(executionBackend){
     try{body=transportClosed||!executionBackend.active()?{status:"AUTH_REQUIRED"}:await executionBackend.invoke(params.name,args);}
     catch{body={status:"UPSTREAM_ERROR"};}
     // Disconnected transport may not deliver a late native result.
     if(transportClosed)body={status:"AUTH_REQUIRED"};
     const tool=listed.some(t=>t.name===params.name)?params.name:"unknown";
     const operation=["describe_operation","execute_operation"].includes(tool)&&ids.includes(args.operation_id)?args.operation_id:null;
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool,operation,status:body.status,elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
   }else{
     body=lifecycle&&["authenticate","logout"].includes(params.name)?await lifecycleCall(params.name,args):await gateway.invoke(params.name,args);
     if(lifecycle&&["authenticate","logout"].includes(params.name))gateway.recordLifecycle(params.name,body.status,started);
   }
   return toolResult(body);
 }
 const local={listed,callTool,readResource,close:()=>gateway.close()};
 const handlers=workspace?workspaceHandlers({workspace,primarySite,local,closeWorkspaceSite,onAudit,desktop,
   createSiteServer(binding,site){
     const controlAvailable=binding.browserControlAvailable??(async()=>await bindingReadiness(binding)===true);
     return createBrowserMcpServer(binding.proof,{
       browserUi:binding.ui,browserBackend:binding.browserBackend,readArtifact:binding.readArtifact??null,
       executeNativeOperation:binding.executeNativeOperation??null,
       browserControlAvailable:controlAvailable,navigationRecoverable:binding.navigationRecoverable,browserOperationTimeoutMs,
       logoutBrowser:()=>workspace.closeBinding(site,"closed_logout"),
       initiallyAuthenticated:true,
       onInvalidated:()=>void workspace.closeBinding(site),onAudit:event=>onAudit({...event,site_id:site.id})
     },binding.executeNativeOperation?adapter:null).handlers;
   }}):local;
 if(readArtifact||workspace){
   server.setRequestHandler(ListResourcesRequestSchema,async()=>({resources:[]}));
   server.setRequestHandler(ReadResourceRequestSchema,handlers.readResource);
 }
 server.setRequestHandler(ListToolsRequestSchema,async()=>{
   const tools=annotateTools(await (handlers.listTools?.()??listed));
   try{
     const digest=value=>createHash("sha256").update(JSON.stringify(value)).digest("hex");
     onToolsListed({digest:digest(tools).slice(0,16),tools:tools.map(tool=>({name:tool.name,digest:digest([tool.description,tool.inputSchema]).slice(0,10)}))});
   }catch{}
   return {tools:schemes?tools.map(t=>({...t,securitySchemes:schemes,_meta:{securitySchemes:schemes}})):tools};
 });
 const timedToolNames=new Set([...listed,...browserTools,...registeredWorkspaceTools,...workspaceTools,...(desktop?.tools??[])].map(tool=>tool.name));
 server.setRequestHandler(CallToolRequestSchema,async(request,context)=>{
   const call=currentCallTiming();
   if(call){
     const name=request.params.name;
     if(timedToolNames.has(name))call.tool=name;
     call.dispatched=true;
     const result=await handlers.callTool(request,context);
     if(!call.status||Boolean(result.isError)!==(call.status!=="OK")){
       const text=result.content?.find(item=>item.type==="text")?.text;
       if(text)try{
         const {status}=JSON.parse(text);
         if(typeof status==="string"&&/^[A-Z][A-Z0-9_]{1,47}$/.test(status))call.status=status;
       }catch{}
     }
     return result;
   }
   const local=createCallTiming();
   const result=await runCallTiming(local,()=>handlers.callTool(request,context));
   return {...result,_meta:{...result._meta,...finishCallTiming(local)}};
 });
 server.onclose=handlers.close;
 return {server,gateway:workspace?Object.freeze({...gateway,close:handlers.close}):gateway,handlers};
}

const qualifiedUri=(uri,site)=>uri.replace(/^(isoc-artifact:\/\/(?:capture|download|upload)\/)/u,"$1"+site+"/");
function withErrorContract(body, effect) {
 if(Object.hasOwn(body,"error"))return body;
 const {status,data}=body;
 const error=errorContract(status,{
   reason:data?.reason??body.reason,
   credential_isolation:data?.credential_isolation??body.credential_isolation,
   effect:effect??data?.effect??body.effect
 });
 return error?{...body,error}:body;
}

const resultText=(body,effect)=>({type:"text",text:measurePhase("response_serialize",()=>JSON.stringify(withErrorContract(body,effect)))});
const toolResult=body=>({isError:body.status!=="OK",content:[resultText(body)]});

function workspaceHandlers({workspace,primarySite,local,closeWorkspaceSite,onAudit,desktop,createSiteServer}){
 const children=new Map(),active=workspace.access(),registered=workspace.registered,publicContext=workspace.publicContext;
 let closed=false;
 const track=(route,call)=>workspace.track(route,call,()=>closed);
 async function serverFor(site){
   if(site===primarySite)return local;
   if(!children.has(site)){
     const remove=()=>{
       const entry=children.get(site);
       children.delete(site);
       if(entry)void entry.child.then(child=>child?.close());
     };
     const child=site.binding.then(binding=>{
       if(closed||!workspace.live({site}))return null;
       try{return createSiteServer(binding,site);}
       catch{
         try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:null,operation:null,
           status:"SITE_SERVER_INIT_FAILED",site_id:site.id});}catch{}
         void workspace.closeBinding(site,"closed_error");
         return null;
       }
     },()=>{void workspace.closeBinding(site);return null;});
     children.set(site,{child,remove});
     site.controller.signal.addEventListener("abort",remove,{once:true});
   }
   return children.get(site).child;
 }
 const stillLive=route=>!closed&&workspace.live(route);
 // A completed call may report its own page closure while the same site and grant are still live.
 function returnedPageClosure(result,{page,...siteRoute},payload){
   if(page===undefined||!stillLive(siteRoute))return false;
   const body=payload??JSON.parse(result.content.find(item=>item.type==="text")?.text??"null");
   const step=body?.data?.results?.at(-1)??body;
   return step?.data?.reason==="page_closed"&&
     (step.status==="BROWSER_UNAVAILABLE"||step.status==="OUTCOME_UNVERIFIED"&&
       step.data.outcome_facts?.page_closed===true&&step.data.outcome_facts?.dispatched===true);
 }
 async function closeSite(id,reason,implicit=false){
   const cleanup=workspace.closeSite(id,reason);
   if(!cleanup)return toolResult({status:"SITE_UNAVAILABLE"});
   if(!implicit)workspace.qualify();
   const clean=await (closeWorkspaceSite?closeWorkspaceSite(cleanup):cleanup);
   return toolResult({status:clean===true?"OK":"OUTCOME_UNKNOWN",...(implicit?{}:{site_id:id})});
 }
 function annotate(result,{site,page},name){
   const scope={site_id:site.id,...(site.publicContext?{context_id:site.id}:{}),...(page===undefined?{}:{page_id:page})};
   function artifact(item){
     if(typeof item?.uri==="string"&&item.uri.startsWith("isoc-artifact://")){
       item.uri=qualifiedUri(item.uri,site.id);
       Object.assign(item,scope);
     }
   }
   function data(value){
     artifact(value);
     if(Array.isArray(value?.tiles))value.tiles.forEach(artifact);
     if(Array.isArray(value?.artifacts))value.artifacts.forEach(artifact);
     if(Array.isArray(value?.downloads))value.downloads.forEach(artifact);
     if(Array.isArray(value?.results))for(const step of value.results){
       artifact(step.data);
       if(Array.isArray(step.data?.tiles))step.data.tiles.forEach(artifact);
       if(Array.isArray(step.data?.downloads))step.data.downloads.forEach(artifact);
     }
   }
   let hasText=false,annotated=null;
   const content=result.content.map(item=>{
     if(item.type==="resource_link")return {...item,uri:qualifiedUri(item.uri,site.id)};
     if(item.type==="resource")return {...item,resource:{...item.resource,uri:qualifiedUri(item.resource.uri,site.id)}};
     if(item.type!=="text")return item;
     hasText=true;
     const body=JSON.parse(item.text);
     if(name==="artifact_fetch"||name==="artifact_view")artifact(body);
     else if(browserRoute(name))data(body.data);
     // The delivery contract names the next resource and the next request; both must stay inside this site.
     if(typeof body.resource_uri==="string")body.resource_uri=qualifiedUri(body.resource_uri,site.id);
     if(body.continuation)body.continuation={...body.continuation,site_id:site.id};
     annotated=withErrorContract({...body,...scope,...(site.publicContext&&name==="browser_navigate"&&body.data?{facts:body.data}:{})});
     return {...item,text:JSON.stringify(annotated)};
   });
   if(!hasText)content.push({type:"text",text:JSON.stringify({status:"OK",...scope})});
   // structuredContent is the same object as the text block, so a client reading either sees one qualified contract.
   return {...result,content,...(result.structuredContent!==undefined&&annotated?{structuredContent:annotated}:{})};
 }
 async function publicCall(name,args,context){
   const {site_id,page_id,...input}=args;
   const kind=browserRoute(name);
   const status=publicContext.status();
   if(name==="site_close"&&site_id&&site_id===status.context_id){
     if(Object.keys(input).length||page_id!==undefined)return toolResult({status:"INVALID_INPUT"});
     return closeSite(site_id,"closed_by_request");
   }
   const routeByPage=page_id!==undefined&&site_id===undefined&&workspace.resolve(undefined,page_id,true,name==="browser_navigate");
   if(page_id!==undefined&&site_id===undefined&&!routeByPage)
     return toolResult({status:typeof page_id==="string"?"ROUTE_UNAVAILABLE":"INVALID_INPUT"});
   const registeredPage=routeByPage&&!routeByPage.site.publicContext?routeByPage.site.id:null;
   const byPublicId=site_id!==undefined&&site_id===status.context_id;
   // A batch that starts with an absolute public URL is a public browse. Without this it fell through to the
   // registered site (INVALID_INPUT, or AUTH_REQUIRED while that site is not signed in).
   if(name==="browser_batch"&&site_id===undefined&&page_id===undefined){
     const first=Array.isArray(input.steps)?input.steps[0]:null;
     const destination=first?.op==="navigate"&&typeof first.args?.url==="string"&&first.args.url.length<=2048&&publicWebUrl(first.args.url);
     if(destination&&!publicContext.registeredOrigin(destination.origin)){
       const opened=await publicContext.open();
       if(opened.status!=="OK")return toolResult(opened);
       return dispatchPublic(workspace.resolve(opened.id,publicContext.status().page_ids[0],true),name,input,context);
     }
   }
   if(name==="browser_navigate"&&Object.hasOwn(input,"url")){
     const destination=typeof input.url==="string"&&input.url.length<=2048&&publicWebUrl(input.url);
     if(!destination||
        Object.keys(input).some(key=>!["url","surface","expect"].includes(key))||
        Object.hasOwn(input,"surface")&&input.surface!=="page"||
        page_id!==undefined&&typeof page_id!=="string")return toolResult({status:"INVALID_INPUT"});
     input.surface="page";
     if(registeredPage||site_id!==undefined&&!byPublicId)
       return callRegistered(name,{...args,...input,site_id:registeredPage??site_id},context);
     if(page_id!==undefined&&!routeByPage&&!workspace.resolve(site_id,page_id,true))
       return toolResult({status:"ROUTE_UNAVAILABLE"});
     const registeredId=publicContext.registeredOrigin(destination.origin);
     if(registeredId)return callRegistered(name,{...input,site_id:registeredId},context);
     if(!byPublicId&&!routeByPage){
       const opened=await publicContext.open();
       if(opened.status!=="OK")return toolResult(opened);
       return dispatchPublic(workspace.resolve(opened.id,publicContext.status().page_ids[0],true),name,input,context);
     }
   }else if(!byPublicId&&!routeByPage&&["artifact_fetch","artifact_view"].includes(name)&&site_id===undefined&&page_id===undefined&&status.context_id){
     // An artifact id names one file of this connection. The public context's captures live in its own store, so look
     // there first even while a registered site is active, then fall back to the registered site.
     const found=await dispatchPublic(workspace.resolve(status.context_id,undefined,false),name,input,context);
     const reason=found.isError===true?(()=>{try{return JSON.parse(found.content.find(item=>item.type==="text")?.text??"null")?.status;}catch{return null;}})():null;
     // Absent from the public store (or the context is closing): the registered site may own it.
     return ["ARTIFACT_UNAVAILABLE","ROUTE_UNAVAILABLE"].includes(reason)?null:found;
   }else if(!byPublicId&&!routeByPage&&!(site_id===undefined&&status.context_id&&
     (kind==="page"||["artifact_fetch","artifact_view","artifact_list","file_put"].includes(name))&&
     !registered.list().some(site=>site.active)))return null;
   if(!kind||page_id!==undefined&&kind!=="page")return toolResult({status:"INVALID_INPUT"});
   if(registeredPage)return callRegistered(name,{...args,site_id:registeredPage},context);
   return dispatchPublic(routeByPage||workspace.resolve(status.context_id,page_id,kind==="page"),name,input,context);
 }
 async function dispatchPublic(route,name,input,context){
   if(!route?.site.publicContext)return toolResult({status:"ROUTE_UNAVAILABLE"});
   const target=await serverFor(route.site);
   if(!target||!stillLive(route)||!target.listed.some(tool=>tool.name===name))return toolResult({status:"ROUTE_UNAVAILABLE"});
   const result=await track(route,()=>target.callTool({params:{name,arguments:input}},context,route.ui));
   if(!result)return toolResult({status:"ROUTE_UNAVAILABLE"});
   const payload=JSON.parse(result.content.find(item=>item.type==="text")?.text??"null");
   const workerLoss=route.site.browserBackend==="worker"&&payload?.status==="OUTCOME_UNKNOWN"&&active()&&!closed;
   if(!stillLive(route)&&!workerLoss&&!returnedPageClosure(result,route,payload))return toolResult({status:"ROUTE_UNAVAILABLE"});
   if(payload?.registered_site_id){
     const id=payload.registered_site_id;
     if(!active()||closed)return toolResult({status:"AUTH_REQUIRED"});
     const destination=publicWebUrl(payload.registered_url);
     if(destination&&publicContext.registeredOrigin(destination.origin)===id)
       return callRegistered("browser_navigate",{site_id:id,surface:"page",url:destination.href,
         ...(Object.hasOwn(input,"expect")?{expect:input.expect}:{})},context);
     const site=await registered.activate(id);
     if(site.status!=="OK")return toolResult(site);
     return toolResult(site.auth_state==="ready"?
       {status:"ROUTE_UNAVAILABLE",site_id:id,reason:"use_registered_context",page_ids:site.page_ids}:
       {status:"AUTH_REQUIRED",site_id:id,login_url:registered.loginLink(id)});
   }
   return annotate(result,route,name);
 }
    // Sign-in state for the person-facing link: a signed-in site carries no link; any other state carries the stable
   // link that opens the site's own sign-in screen.
   function signInState(id,status=registered.status(id)){
     const current=status??registered.status(id);
     if(!current)return {status:"SITE_UNAVAILABLE"};
     const {login_url:_ticket,...rest}=current;
     const withControl=rest.control==="human"?{...rest,control_url:registered.loginLink(id)}:rest;
     return rest.auth_state==="ready"?withControl:{...withControl,login_url:registered.loginLink(id)};
   }
   async function callRegistered(name,args,context){
   if(name==="site_list"){
     if(Object.keys(args).length)return toolResult({status:"INVALID_INPUT"});
     const sites=registered.list().map(site=>site.login_url?signInState(site.site_id,site):site),publicStatus=publicContext?.status();
     return toolResult({status:"OK",sites,...(publicStatus?{public_context:publicStatus,pages:[
       ...sites.flatMap(site=>site.page_ids.map(page_id=>({page_id,site_id:site.site_id}))),
       ...publicStatus.page_ids.map(page_id=>({page_id,context_id:publicStatus.context_id}))
     ]}:{})});
   }
   if(name==="site_add"){
     const batch=Object.hasOwn(args,"sites");
     if(batch&&Object.keys(args).length!==1)return toolResult({status:"INVALID_INPUT"});
     // A site that is already registered is reused, so naming it again never creates a second registration.
     const known=batch?null:registered.find(args);
     const result=known?{status:"OK",sites:[known]}:await registered.add(batch?args.sites:[args],active);
     if(result.status!=="OK")return toolResult(result);
     // A single site is prepared now: a stored session is restored, otherwise its sign-in is ready to open.
     // A batch stays lazy; each link prepares its own site when the person opens it.
     const prepared=batch?null:await registered.prepare(result.sites[0].site_id);
     const sites=result.sites.map(site=>signInState(site.site_id));
     return toolResult(batch?{status:"OK",sites}:{status:"OK",...sites[0],...(prepared&&!["OK","AUTH_REQUIRED"].includes(prepared.status)?{prepare_status:prepared.status}:{})});
   }
   if(name==="site_login"&&args.origin!==undefined){
     const {force,...entry}=args;
     if(args.site_id!==undefined||force!==undefined&&typeof force!=="boolean")return toolResult({status:"INVALID_INPUT"});
     const known=registered.find(entry);
     const added=known?{status:"OK",sites:[known]}:await registered.add([entry],active);
     if(added.status!=="OK")return toolResult(added);
     const id=added.sites[0].site_id;
     // Naming an origin never closes another working session to make room; the result lists them instead.
     const result=await registered.prepare(id,force===true?"redo":undefined);
     return toolResult(result.status==="OK"?signInState(id,result):{...result,site_id:id});
   }
   const kind=browserRoute(name);
   if(!kind&&!registeredWorkspaceTools.some(tool=>tool.name===name))return null;
   const {site_id,page_id,...input}=args;
   if(site_id!==undefined&&(typeof site_id!=="string"||site_id.length>siteAliasLimit)||
      page_id!==undefined&&(kind!=="page"||typeof page_id!=="string"))return toolResult({status:"INVALID_INPUT"});
   // A page id already identifies a site in this connection. An explicit site selector still has to match it.
   const pageRoute=site_id===undefined&&page_id!==undefined?workspace.resolve(undefined,page_id,true,true):null;
   if(site_id===undefined&&page_id!==undefined&&!pageRoute)return toolResult({status:"ROUTE_UNAVAILABLE"});
   const selected=registered.select(site_id??pageRoute?.site.id);
   if(selected.status!=="OK"){
     if(publicContext&&site_id===undefined&&!registered.list().some(site=>site.active)){
       if(["artifact_fetch","artifact_view"].includes(name))return toolResult({status:"ARTIFACT_UNAVAILABLE"});
       if(name==="logout"){
         if(Object.keys(input).length||page_id!==undefined)return toolResult({status:"INVALID_INPUT"});
         if(!publicContext.status().context_id)return toolResult({status:"AUTH_REQUIRED"});
         return toolResult({status:await publicContext.disconnect()===true?"OK":"OUTCOME_UNKNOWN"});
       }
     }
     return toolResult(selected);
   }
   const id=selected.site.site_id;
   const current=registered.status(id);
   // Keep the primary connection's wire format until the caller uses workspace routing.
   const implicit=site_id===undefined&&page_id===undefined&&id===primarySite?.id&&!workspace.qualified();
   if(name==="site_request_control"){
     if(site_id===undefined||Object.keys(input).length)return toolResult({status:"INVALID_INPUT"});
     const result=await registered.requestControl(id);
     return toolResult(result.status==="OK"?{...signInState(id,result),status:"OK"}:result);
   }
   if(name==="site_update"||name==="site_remove"){
     if(site_id===undefined||name==="site_remove"&&Object.keys(input).length)return toolResult({status:"INVALID_INPUT"});
     const result=await registered.change(id,name==="site_remove"?null:input,{
       current:active,close:id=>closeWorkspaceSite?closeWorkspaceSite(registered.close(id)):registered.close(id)});
     return toolResult(result.site?{status:"OK",...registered.status(id)}:result);
   }
   if(["site_close","site_login","auth_status","authenticate","logout"].includes(name)){
     const forced=name==="site_login"&&input.force===true;
     if(name==="site_login"&&Object.hasOwn(input,"force")&&typeof input.force!=="boolean")return toolResult({status:"INVALID_INPUT"});
     if(name==="site_login")delete input.force;
     if(site_id===undefined&&page_id===undefined&&id===primarySite?.id&&["auth_status","authenticate","logout"].includes(name)&&workspace.authStatus(id)&&(!workspace.canRestore||workspace.resolve(id,undefined,false)?.site===primarySite))return null;
     if(Object.keys(input).some(key=>key!=="signed_out"||name!=="authenticate"||input[key]!==true))
       return toolResult({status:"INVALID_INPUT"});
     if(name==="site_close"||name==="logout"){
       const cleanup=registered.close(id,name==="logout"?"closed_logout":"closed_by_request");
       const clean=await (closeWorkspaceSite?closeWorkspaceSite(cleanup):cleanup);
       // A logout that names no site ends the whole connection's browser state, public context included.
       const publicClean=name==="logout"&&site_id===undefined&&page_id===undefined&&publicContext?await publicContext.disconnect():true;
       return toolResult({status:clean===true&&publicClean!==false?"OK":"OUTCOME_UNKNOWN",...(implicit?{}:{site_id:id})});
     }
     if(name==="auth_status"){
       // The short form of the primary site's status says no more than the full one: a restored sign-in stays unconfirmed.
       if(implicit&&workspace.canRestore)return toolResult({status:"OK",authenticated:current.auth_state==="ready",
         ...(current.timezone_id?{timezone_id:current.timezone_id,locale:current.locale}:{}),
         ...(current.auth_evidence?{auth_evidence:current.auth_evidence}:{}),...(current.auth_note?{auth_note:current.auth_note}:{})});
       // The person gets one stable link for one sign-in, never the internal request ticket or a viewer address.
       return toolResult({status:"OK",...current,...(current.login_url?{login_url:registered.loginLink(id)}:{}),authenticated:current.auth_state==="ready"});
     }
     const result=await registered.activate(id,input.signed_out===true?"expired":forced?"redo":undefined);
     if(implicit&&workspace.canRestore){
       const {site_id:_siteId,...output}=result;
       if(output.login_url||output.status==="OK"&&output.auth_state!=="ready")output.login_url=registered.loginLink(id);
       return toolResult(output);
     }
     if(name==="site_login"&&result.status==="OK")return toolResult(signInState(id,result));
     // A raw viewer address works only while that viewer lives and only with the member session, so the person is
     // always given the stable link, which reaches the current viewer after the member sign-in.
     return toolResult(result.login_url||(result.status==="OK"&&result.auth_state!=="ready")?
       {...result,login_url:registered.loginLink(id)}:result);
   }
   async function requiresLogin(expired=false){
     const result=await registered.activate(id,expired?"expired":undefined);
     return toolResult(["OK","AUTH_REQUIRED"].includes(result.status)?{status:"AUTH_REQUIRED",...(implicit?{}:{site_id:id}),login_url:registered.loginLink(id)}:result);
   }
   const unavailable=()=>toolResult(implicit?{status:"ROUTE_UNAVAILABLE"}:{status:"ROUTE_UNAVAILABLE",site_id:id});
   if(current.control==="human"&&(kind==="page"||name==="file_put"))
     return toolResult({status:"HUMAN_CONTROL",...(implicit?{}:{site_id:id}),control_url:registered.loginLink(id)});
   if(current.auth_state!=="ready"&&!(current.auth_state==="unavailable"&&name==="browser_navigate"&&
       workspace.resolve(id,page_id,true,true)?.recovering)){
     if(current.auth_state==="unavailable")return toolResult({status:"ROUTE_UNAVAILABLE",site_id:id,
       ...(workspace.resolve(id,page_id,true,true)?.recovering?{action:"NAVIGATE_TO_APPROVED_SITE"}:{})});
     if(kind!=="page"||implicit&&primarySite?.reason&&primarySite?.reason!=="closed_expired"&&
        !(workspace.canRestore&&["closed_idle","closed_by_request"].includes(primarySite.reason)))
       return unavailable();
     const activated=await registered.activate(id);
     if(activated.status!=="OK"||activated.auth_state!=="ready")
       return toolResult(activated.status==="OK"||activated.status==="AUTH_REQUIRED"?
         {status:"AUTH_REQUIRED",...(implicit?{}:{site_id:id}),login_url:registered.loginLink(id)}:activated);
   }
   const route=measurePhase("route_resolve",()=>workspace.resolve(id,page_id,kind==="page",true));
   if(!route)return unavailable();
   if(route.recovering&&name!=="browser_navigate")return toolResult(implicit?{status:"AUTH_REQUIRED"}:
     {status:"ROUTE_UNAVAILABLE",site_id:id,action:"NAVIGATE_TO_APPROVED_SITE"});
   const target=await serverFor(route.site);
   if(!target||!stillLive(route))return unavailable();
   if(!target.listed.some(tool=>tool.name===name))return toolResult({status:"UNVERIFIED_OPERATION",...(implicit?{}:{site_id:id})});
   const result=await track(route,()=>target.callTool({params:{name,arguments:input}},context,route.ui));
   const body=result?.content.find(item=>item.type==="text");
   const payload=body&&JSON.parse(body.text);
   if(payload?.status==="AUTH_REQUIRED"&&(!implicit||payload.native_sign_in===true||
      primarySite?.reason==="closed_expired")){
     if(payload.native_sign_in!==true&&workspace.resolve(id,page_id,true,true)?.recovering)
       return toolResult({status:"ROUTE_UNAVAILABLE",site_id:id});
     if(!active()||closed)return toolResult({status:"AUTH_REQUIRED",site_id:id});
     return requiresLogin(workspace.live({site:route.site}));
   }
   // A renderer timeout synchronously retires its route. Return the bounded
   // deadline result to the active caller even though that route has closed.
   if(payload?.status==="OPERATION_TIMEOUT"&&result.isError===true&&active()&&!closed)
     return toolResult({status:"OPERATION_TIMEOUT",...(implicit?{}:{site_id:id,...(route.page===undefined?{}:{page_id:route.page})}),error:payload.error});
   if(!result||!stillLive(route)&&!(implicit&&result.isError===true)&&!returnedPageClosure(result,route,payload))return unavailable();
   return implicit?result:annotate(result,route,name);
 }
 return {
   listTools:async()=>{
     if(closed||!active())return [];
     const primary=registered||workspace.live({site:primarySite})?local.listed:local.listed.filter(tool=>["auth_status","authenticate"].includes(tool.name));
     const tools=new Map(primary.map(tool=>[tool.name,routedBrowserTool(tool,!!registered,!!publicContext)]));
     if(publicContext){
       for(const {operation,...tool} of browserTools){
         tools.set(tool.name,routedBrowserTool(tool,true,true));
       }
     }
     if(publicContext){
       // Advertise their lifecycle and artifact operations before a binding opens.
       for(const tool of [genericLogoutTool,...artifactTools])
         if(!tools.has(tool.name))tools.set(tool.name,routedBrowserTool(tool,true,true));
     }
     for(const {site_id} of workspace.list()){
       const route=workspace.resolve(site_id,undefined,false);
       if(!route||route.site===primarySite)continue;
       const child=await serverFor(route.site);
       if(child&&stillLive(route))for(const tool of child.listed)if(!tools.has(tool.name))tools.set(tool.name,routedBrowserTool(tool,!!registered,!!publicContext));
     }
     return [...tools.values(),...(registered?registeredWorkspaceTools:workspaceTools),...(desktop?.tools??[])];
   },
   callTool:async(request,context)=>{
     if(closed)return toolResult({status:"AUTH_REQUIRED"});
     // An ended grant keeps the original contract: auth_status reports unauthenticated, not an error.
     // In site-lifecycle mode auth_status still reports the masked site state (for example closed_logout).
     if(!active()&&!(workspace.siteLifecycle&&request.params.name==="auth_status"))
       return toolResult(request.params.name==="auth_status"?{status:"OK",authenticated:false}:{status:"AUTH_REQUIRED"});
     const {name}=request.params,args=request.params.arguments??{};
     if(desktop?.tools.some(tool=>tool.name===name)){
       const started=performance.now();
       const result=await desktop.call(name,args);
       try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:name,operation:null,status:result.status,elapsed_ms:Math.round(performance.now()-started)});}catch{}
       return {...toolResult(result),isError:!["OK","ACTIVE"].includes(result.status)};
     }
     if(registered){
       if(publicContext){
         const result=await publicCall(name,args,context);
         if(result)return result;
       }
       const result=await callRegistered(name,args,context);
       if(result)return result;
     }
     if(name==="site_list"||name==="site_add"){
       if(Object.keys(args).length)return toolResult({status:"INVALID_INPUT"});
       return toolResult(name==="site_add"?workspace.requestSite():{status:"OK",sites:workspace.list()});
     }
     if(name==="site_close"||name==="logout"&&(Object.hasOwn(args,"site_id")||workspace.siteLifecycle&&!workspace.qualified())){
       const id=Object.hasOwn(args,"site_id")?args.site_id:(name==="logout"&&workspace.siteLifecycle&&!workspace.qualified()&&primarySite?.id);
       if(typeof id!=="string"||Object.keys(args).some(key=>key!=="site_id"))return toolResult({status:"INVALID_INPUT"});
       const closing=await closeSite(id,name==="logout"?"closed_logout":"closed_by_request",!!registered&&args.site_id===undefined);
       if(name==="logout"&&!Object.hasOwn(args,"site_id")&&publicContext)await publicContext.disconnect();
       return closing;
     }
     const kind=browserRoute(name);
     const explicit=Object.hasOwn(args,"site_id")||Object.hasOwn(args,"page_id");
     const scoped=workspace.qualified()||explicit;
     if(["auth_status","authenticate"].includes(name)&&(scoped||workspace.siteLifecycle||Object.hasOwn(args,"signed_out"))){
       const {site_id,signed_out,...extra}=args;
       if(Object.keys(extra).length||site_id!==undefined&&typeof site_id!=="string"||
          signed_out!==undefined&&(name!=="authenticate"||signed_out!==true))return toolResult({status:"INVALID_INPUT"});
       // With no live site to resolve, a lone remaining (closed) site is still the one the caller means.
       const known=workspace.list();
       const id=site_id??(!workspace.qualified()?primarySite?.id:workspace.resolve(undefined,undefined,false)?.site.id??
        (known.length===1?known[0].site_id:undefined));
       if(!id)return toolResult({status:"SITE_REQUIRED"});
       const site=signed_out?await workspace.reauthenticate(id):workspace.authStatus(id);
       if(!site)return toolResult({status:"SITE_UNAVAILABLE"});
       const {reauthentication_unavailable,action,browser_control_available,...state}=site;
       const hint=name==="auth_status"&&action?{action,browser_control_available}:{};
       return toolResult({status:reauthentication_unavailable?"REAUTH_UNAVAILABLE":"OK",...state,...hint,authenticated:site.state==="ready"});
     }
     if(!kind&&explicit)return toolResult({status:"INVALID_INPUT"});
     // Keep the original proof/lifecycle handlers on the primary binding.
     if(!scoped){
       const page=kind==="page"?workspace.resolve(primarySite?.id,undefined,true,true):null;
       if(page?.recovering&&name!=="browser_navigate")return toolResult({status:"AUTH_REQUIRED"});
       if(kind==="page"&&!page&&primarySite?.phase==="ai")return toolResult({status:"ROUTE_UNAVAILABLE"});
       const route=page??workspace.resolve(primarySite?.id,undefined,false);
       // Lifecycle tools keep the original proof/lifecycle handlers even when the primary site is not routable
       // (for example an expired grant before the first call still reports authenticated:false).
       const lifecycle=["logout","auth_status","authenticate"].includes(name);
       if(!lifecycle&&!route)return toolResult({status:"ROUTE_UNAVAILABLE"});
       const result=lifecycle?await local.callTool(request,context):
         await track(route,()=>local.callTool(request,context,page?.ui));
       // A plain logout ends the connection's browser state, including the public context (it is no longer
       // closed as a side effect of the MCP session ending).
       if(name==="logout"&&publicContext)await publicContext.disconnect();
       // A closure during the call may still deliver the call's own error (for example UPSTREAM_TIMEOUT), never late data.
       if(!lifecycle&&(!result||(!stillLive(route)&&result.isError!==true&&!returnedPageClosure(result,route))))
         return toolResult({status:"ROUTE_UNAVAILABLE"});
       return result;
     }
     if(name==="logout")return toolResult({status:"SITE_REQUIRED"});
     const {site_id,page_id,...input}=args;
     const route=measurePhase("route_resolve",()=>workspace.resolve(kind?site_id:primarySite?.id,page_id,kind==="page",true));
     if(route?.recovering&&name!=="browser_navigate")return toolResult({status:"AUTH_REQUIRED"});
     if(!route)return toolResult({status:"ROUTE_UNAVAILABLE"});
     const target=await serverFor(route.site);
     if(!target||!stillLive(route))return toolResult({status:"ROUTE_UNAVAILABLE"});
     if(!target.listed.some(tool=>tool.name===name))return toolResult({status:"UNVERIFIED_OPERATION"});
     const result=await track(route,()=>target.callTool({params:{name,arguments:input}},context,route.ui));
     if(!result||!stillLive(route)&&!returnedPageClosure(result,route))return toolResult({status:"ROUTE_UNAVAILABLE"});
     return kind?annotate(result,route,name):result;
   },
   readResource:async request=>{
     if(!active())throw new McpError(ErrorCode.InvalidParams,"Artifact unavailable");
     const uri=request.params.uri;
     const match=/^(isoc-artifact:\/\/(?:capture|download|upload)\/)([a-f0-9-]{36})\/(.+)$/u.exec(uri);
     if(!match&&primarySite&&!workspace.qualified()&&!closed){
       const route=measurePhase("route_resolve",()=>workspace.resolve(primarySite?.id,undefined,false));
       const result=route&&await track(route,()=>local.readResource(request));
       if(result&&stillLive(route))return result;
       throw new McpError(ErrorCode.InvalidParams,"Artifact unavailable");
     }
     const route=match&&workspace.resolve(match[2],undefined,false);
     const target=route&&await serverFor(route.site);
     const unavailable=()=>new McpError(ErrorCode.InvalidParams,"Artifact unavailable");
     if(!target||!stillLive(route))throw unavailable();
     const result=await track(route,()=>target.readResource({params:{uri:match[1]+match[3]}}));
     if(!result||!stillLive(route))throw unavailable();
     const {contents}=result;
     return {contents:contents.map(resource=>({...resource,uri:qualifiedUri(resource.uri,route.site.id)}))};
   },
   close:()=>{
     if(closed)return;
     closed=true;
     local.close();
     for(const [site,entry] of children){
       site.controller.signal.removeEventListener("abort",entry.remove);
       entry.remove();
     }
   }
 };
}
