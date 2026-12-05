import {mimeValue} from "../browser/file_spool.mjs";
// Private in-process SDK feasibility probe. No listener or session export.
import {createHash,randomUUID} from "node:crypto";
import {Server} from "@modelcontextprotocol/sdk/server/index.js";
import {CallToolRequestSchema,ErrorCode,ListResourcesRequestSchema,ListToolsRequestSchema,McpError,ReadResourceRequestSchema} from "@modelcontextprotocol/sdk/types.js";
import {browserTools} from "./browser_tools.mjs";
export const empty={type:"object",properties:{},additionalProperties:false};
const authTool={name:"auth_status",description:"Read native authentication state",inputSchema:empty};
export function createBrowserMcpServer(proof,{name="isoc-native-session-poc",logoutCurrent=null,logoutBrowser=null,logoutTimeoutMs=60000,oauthScope=null,onInvalidated=()=>{},readTimeoutMs=30000,browserOperationTimeoutMs=120000,onAudit=()=>{},initiallyAuthenticated=false,executionBackend=null,readArtifact=null,browserUi=null,executeNativeOperation=null,policyProfile="reviewed",browserControlAvailable=null}={},adapter=null){
 if(executeNativeOperation!==null&&typeof executeNativeOperation!=="function")throw Error("Trusted native dispatcher required");
 if(readArtifact!==null&&typeof readArtifact!=="function")throw Error("Trusted artifact reader required");
 if(!Number.isSafeInteger(logoutTimeoutMs)||logoutTimeoutMs<1||logoutTimeoutMs>120000)throw Error("Invalid trusted logout deadline");
 if(!Number.isSafeInteger(browserOperationTimeoutMs)||browserOperationTimeoutMs<1||browserOperationTimeoutMs>600000)throw Error("Invalid trusted browser operation deadline");
 if(executionBackend!==null&&(typeof executionBackend?.invoke!=="function"||typeof executionBackend?.active!=="function"))throw Error("Trusted execution backend required");
 // A transport reconnect must not close the owner-bound Rust runtime.
 // Only the trusted enrollment owner can dispose that runtime.
 let transportClosed=false;
 const universal=policyProfile==="universal";
 const generic=browserControlAvailable!==null;
 const {tools=[authTool],reviewedBrowserTools,createReadGateway,publicNativeOperations,ids=[],executableCatalog=[],
   searchOperations,searchSchema,validDownloadSpec,validDownloadBytes}=adapter??{};
 const gateway=generic||executionBackend?{close:()=>{transportClosed=true;}}:createReadGateway(proof,{onInvalidated,timeoutMs:readTimeoutMs,onAudit,initiallyAuthenticated});
 if(generic&&(!universal||typeof browserControlAvailable!=="function"))throw Error("Trusted browser control check required");
 if(logoutBrowser!==null&&(!generic||typeof logoutBrowser!=="function"))throw Error("Trusted browser cleanup required");
 const browserFirst=typeof browserUi?.observe==="function"&&typeof browserUi?.act_ref==="function";
 const instructions=browserFirst?[
   universal?"Start with browser_observe on the current page.":"Start DP web workflows with browser_observe on the current authorized page.",
   "Use browser_act_ref with current references to navigate and operate observed controls. Verify visible results before reporting success.",
   ...(universal?[]:["Use verified Native operations to optimize structured search or exact readback."]),
   ...(readArtifact?["For evidence, use browser_capture and read the original PNG resource. The live preview is for visual inspection."]:[])
 ].join(" "):undefined;
 const server=new Server({name,version:"0.0.1"},{capabilities:{tools:{},...(readArtifact?{resources:{}}:{})},instructions});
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
 const availableBrowserTools=new Map((universal?browserTools:reviewedBrowserTools).filter(tool=>typeof browserUi?.[tool.operation]==="function")
   .map(tool=>[tool.name,tool]));
 const promoted=!universal&&executeNativeOperation?publicNativeOperations:[];
 const promotedById=new Map(promoted.map(description=>[description.operation.operation_id,description]));
 const runtimeCatalog=[...executableCatalog,...promoted.map(description=>description.operation)];
 const runtimeTools=generic?[{...tools[0],description:"Check whether control of the web application browser is available"}]:
 universal?[tools[0]]:promoted.length?tools.map(tool=>{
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
 }):tools;
 const listed=generic?[...runtimeTools,
  {name:"authenticate",description:"Check browser control. Sign in to the web application through the trusted viewer",inputSchema:empty},
  ...(logoutBrowser?[{name:"logout",description:"Revoke this connection and remove its isolated browser profile",inputSchema:empty}]:[])]:
 lifecycle?[...runtimeTools,
  {name:"authenticate",description:"Check native sign-in status; authentication uses the trusted web interface, never credentials in tools",inputSchema:empty},
  {name:"logout",description:"Close this binding and log out only this native session",inputSchema:empty}]: [...runtimeTools];
 if(readArtifact)listed.push({name:"artifact_fetch",description:(universal?"Fetch original file bytes from this browser session.":"Fetch original PNG evidence or an explicitly reviewed downloaded file from this authorized browser session.")+" Files above 512 KiB arrive in ordered chunks: pass the returned next_offset as offset until complete is true, concatenate the chunks unmodified and compare the whole-file sha256",
   inputSchema:{type:"object",properties:{id:{type:"string",format:"uuid"},offset:{type:"integer",minimum:0,maximum:8388608}},required:["id"],additionalProperties:false}});
 if(readArtifact)listed.push({name:"artifact_view",description:"Inspect a saved original report capture from this session. Use artifact_fetch to retrieve the original file or browser_preview to inspect the live viewport.",
   inputSchema:{type:"object",properties:{id:{type:"string",format:"uuid"}},required:["id"],additionalProperties:false}});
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
   if(universal&&["upload","download"].includes(item.kind)&&item.uri==="isoc-artifact://"+item.kind+"/"+item.id&&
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
 // Spool reads and chunked capture responses use this range size.
 const artifactChunkLimit=512*1024;
 // Whole-file reads (resources/read and artifact_view) copy and encode up to 8 MiB each. Their number per binding is
 // bounded, so parallel readers cannot retain several large responses at once; excess readers get a typed busy
 // result that points at the chunked artifact_fetch path. Slots are released on completion and on error.
 const maxWholeReads=2;let wholeReads=0;
 async function artifactRead(id,options={}){
   if(options.whole!==true)return artifactReadUnbounded(id,options);
   if(typeof id!=="string"||!artifactId.test(id)||!canReadArtifact())return {status:"ARTIFACT_UNAVAILABLE"};
   if(wholeReads>=maxWholeReads)return {status:"ARTIFACT_READ_BUSY",use:"artifact_fetch"};
   wholeReads++;
   try{
     const read=await withOperationDeadline(artifactReadUnbounded(id,options));
     if(read!==operationExpired)return read;
     invalidateOperation();
     return {status:"ARTIFACT_UNAVAILABLE"};
   }finally{wholeReads--;}
 }
 async function artifactReadUnbounded(id,{previewLimit=null,offset,whole=false,uri=null}={}){
   if(typeof id!=="string"||!artifactId.test(id)||!canReadArtifact())return {status:"ARTIFACT_UNAVAILABLE"};
   let result;
   try{
     result=universal?await readArtifact(id,{deferDelivery:true,
       ...(typeof browserUi?.file_put==="function"?{offset:whole?undefined:offset??0,limit:artifactChunkLimit}:{})}):await readArtifact(id);
   }catch{return {status:"ARTIFACT_UNAVAILABLE"};}
   if(result?.status==="ARTIFACT_READ_BUSY")return {status:result.status,use:"artifact_fetch"};
   if(["INVALID_OFFSET","AUTH_REQUIRED"].includes(result?.status)&&typeof browserUi?.file_put==="function")
     return {status:result.status};
   const {metadata,bytes,range_start}=result?.data??{};
   try{
     const descriptor=artifactDescriptor(metadata);
     if(!canReadArtifact()||result?.status!=="OK"||metadata?.id!==id||!descriptor||
        (uri!==null&&descriptor.uri!==uri)||!Buffer.isBuffer(bytes)||
        (descriptor.spooled?range_start!==(offset??0)||bytes.length!==Math.min(artifactChunkLimit,metadata.bytes-range_start):bytes.length!==metadata.bytes))return {status:"ARTIFACT_UNAVAILABLE"};
     if(descriptor.spec&&(!validDownloadBytes(bytes,descriptor.spec)||createHash("sha256").update(bytes).digest("hex")!==metadata.sha256))
       return {status:"ARTIFACT_UNAVAILABLE"};
     if(previewLimit!==null&&(descriptor.spooled||descriptor.mimeType!=="image/png"))return {status:"ARTIFACT_UNAVAILABLE"};
     if(previewLimit!==null&&bytes.length>previewLimit)return {status:"PREVIEW_TOO_LARGE"};
     if(offset!==undefined&&(!Number.isSafeInteger(offset)||offset<0||offset>=metadata.bytes&&!(descriptor.spooled&&metadata.bytes===0&&offset===0)))return {status:"INVALID_OFFSET"};
     const summary={id,bytes:metadata.bytes};
     for(const key of ["width","height","sha256"])if(metadata[key]!==undefined)summary[key]=metadata[key];
     if(descriptor.spec||descriptor.spooled)Object.assign(summary,{name:descriptor.name,mime_type:descriptor.mimeType,uri:descriptor.uri});
     const partial=!whole&&(descriptor.spooled||offset!==undefined||bytes.length>artifactChunkLimit);
     const start=partial?offset??0:0;
     const body=partial&&!descriptor.spooled?bytes.subarray(start,Math.min(bytes.length,start+artifactChunkLimit)):bytes;
     const next=start+body.length<metadata.bytes?start+body.length:null;
     const read={status:"OK",summary,
       resource:{uri:descriptor.uri+(partial?"?offset="+start:""),mimeType:descriptor.mimeType,blob:body.toString("base64")},
       chunk:partial?{offset:start,length:body.length,chunk_sha256:createHash("sha256").update(body).digest("hex"),next_offset:next,complete:next===null}:null};
     result.acknowledge?.(start,body.length);
     return read;
   }finally{if(Buffer.isBuffer(bytes))bytes.fill(0);}
 }
 async function artifactResource(uri,scheme){
   const [id,query,...rest]=uri.slice(scheme.length).split("?");
   if(rest.length)return null;
   const range=universal&&scheme!==artifactScheme&&typeof query==="string"&&/^offset=(?:0|[1-9][0-9]{0,15})$/u.test(query);
   if(query!==undefined&&!range)return null;
   const read=await artifactRead(id,range?{offset:Number(query.slice(7)),uri:scheme+id}:{whole:true,uri});
   if(read.status==="ARTIFACT_READ_BUSY")return read;
   return read.status==="OK"&&read.resource.uri===uri?read.resource:null;
 }
 if(readArtifact){
   server.setRequestHandler(ListResourcesRequestSchema,async()=>({resources:[]}));
   server.setRequestHandler(ReadResourceRequestSchema,async({params})=>{
     const scheme=[artifactScheme,downloadScheme,...(universal?[uploadScheme]:[])].find(s=>params.uri.startsWith(s));
     const resource=scheme?await artifactResource(params.uri,scheme):null;
     if(resource?.status==="ARTIFACT_READ_BUSY")throw new McpError(ErrorCode.InternalError,"Artifact read busy; fetch large artifacts in chunks with artifact_fetch",{status:"ARTIFACT_READ_BUSY",use:"artifact_fetch"});
     if(!resource)throw new McpError(ErrorCode.InvalidParams,"Artifact unavailable");
     return {contents:[resource]};
   });
 }
 server.setRequestHandler(ListToolsRequestSchema,async()=>({tools:schemes?
   listed.map(t=>({...t,securitySchemes:schemes,_meta:{securitySchemes:schemes}})):listed}));
 server.setRequestHandler(CallToolRequestSchema,async({params},context)=>{
   const args=params.arguments??{};
   const started=Date.now();
   if(readArtifact&&(params.name==="artifact_fetch"||params.name==="artifact_view")){
     const view=params.name==="artifact_view";
     const keys=args&&Object.getPrototypeOf(args)===Object.prototype?Reflect.ownKeys(args):[];
     const shaped=Object.hasOwn(args,"id")&&(keys.length===1||(!view&&keys.length===2&&Object.hasOwn(args,"offset")));
     const read=shaped?await artifactRead(args.id,view?{previewLimit:artifactPreviewLimit,whole:true}:{offset:args.offset}):
       {status:"ARTIFACT_UNAVAILABLE"};
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:params.name,operation:null,status:read.status,
       elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
     if(read.status!=="OK")return {isError:true,content:[{type:"text",text:JSON.stringify({status:read.status,...(read.use?{use:read.use}:{})})}]};
     return view?{isError:false,content:[{type:"image",data:read.resource.blob,mimeType:"image/png"},
       {type:"text",text:JSON.stringify({status:"OK",...read.summary})}]}:
       {isError:false,content:[{type:"resource",resource:read.resource},
         ...(read.chunk||read.summary.name?[{type:"text",text:JSON.stringify({status:"OK",...read.summary,...read.chunk})}]:[])]};
   }
   const browserTool=availableBrowserTools.get(params.name);
   if(browserTool){
     let result={status:"AUTH_REQUIRED"};
     if(canUseBinding()){
       try{
         // A renderer that stays alive but stops answering must not hold the operation, and the member's HTTP
         // request, until browser expiry: the operation has its own deadline. Its late result is discarded, and the
         // binding is invalidated so the bearer is revoked and the slot is freed by the normal terminal cleanup.
         const operation=Promise.resolve().then(()=>browserTool.operation==="snapshot"&&emptyArgs(args)?
           browserUi.snapshot():browserUi[browserTool.operation](args));
         result=await withOperationDeadline(operation);
         if(result===operationExpired){
           invalidateOperation();
           result={status:"OPERATION_TIMEOUT"};
           operation.then(late=>{if(Buffer.isBuffer(late?.image))late.image.fill(0);},()=>{});
         }else if(!canUseBinding()){
           if(Buffer.isBuffer(result.image))result.image.fill(0);
           result={status:"AUTH_REQUIRED"};
         }
       }catch{result={status:"BROWSER_UNAVAILABLE"};}
     }
     try{onAudit({request_id:randomUUID(),timestamp:new Date().toISOString(),tool:browserTool.name,operation:null,
       status:result.status,elapsed_ms:Math.max(0,Date.now()-started)});}catch{}
     if(browserTool.operation==="preview"&&result.status==="OK"){
       const {image,data}=result;
       if(!Buffer.isBuffer(image)||image.length<4||image.length>512*1024||image.readUInt16BE(0)!==0xffd8||
          image.readUInt16BE(image.length-2)!==0xffd9){
         if(Buffer.isBuffer(image))image.fill(0);
         return {isError:true,content:[{type:"text",text:JSON.stringify({status:"BROWSER_UNAVAILABLE"})}]};
       }
       try{return {isError:false,content:[{type:"image",mimeType:"image/jpeg",data:image.toString("base64")},
         {type:"text",text:JSON.stringify({status:"OK",data})}]};}
       finally{image.fill(0);}
     }
     const content=[{type:"text",text:JSON.stringify(result)}];
     const version=context.requestInfo?.headers["mcp-protocol-version"];
     if(result.status==="OK"&&canReadArtifact()&&typeof version==="string"&&/^\d{4}-\d{2}-\d{2}$/u.test(version)&&version>="2025-06-18"){
       const captures=["capture","act_ref"].includes(browserTool.operation)?[result.data]:
         browserTool.operation==="batch"?result.data?.results?.filter(step=>["capture","act_ref"].includes(step.op)&&step.status==="OK").map(step=>step.data)??[]:[];
       const transfers=browserTool.operation==="batch"?
         result.data?.results?.flatMap(step=>step.data?.downloads??[])??[]:
         result.data?.downloads??(browserTool.operation==="file_put"?[result.data]:[]);
       for(const item of [...captures,...transfers]){
         const descriptor=artifactDescriptor(item);
         if(!descriptor||item.uri!==descriptor.uri)continue;
         content.push({type:"resource_link",uri:descriptor.uri,name:descriptor.name,mimeType:descriptor.mimeType,size:item.bytes});
       }
     }
     return {isError:result.status!=="OK",content};
   }
   if(universal&&!listed.some(tool=>tool.name===params.name))
     return {isError:true,content:[{type:"text",text:JSON.stringify({status:"UNVERIFIED_OPERATION"})}]};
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
     return {isError:body.status!=="OK",content:[{type:"text",text:JSON.stringify(body)}]};
   }
   if(generic&&["authenticate","auth_status","logout"].includes(params.name)){
     if(!emptyArgs(args))body={status:"INVALID_INPUT"};
     else if(params.name==="logout")body=await lifecycleCall(params.name,args);
     else{
       let available=false;
       try{available=!transportClosed&&!logoutResult&&await browserControlAvailable()===true;}catch{}
       body=transportClosed||logoutResult?{status:"AUTH_REQUIRED",action:"RECONNECT_VIA_WEB_LOGIN"}:
         {status:"OK",browser_control_available:available,action:available?"NONE":"RETURN_CONTROL_VIA_TRUSTED_VIEWER"};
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
   return {isError:body.status!=="OK",content:[{type:"text",text:JSON.stringify(body)}]};
 });
 server.onclose=()=>{transportClosed=true;gateway.close();};
 return {server,gateway};
}
