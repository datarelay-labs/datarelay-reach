// Private in-process SDK feasibility probe. No listener or session export.
import {createHash,randomUUID} from "node:crypto";
import {Server} from "@modelcontextprotocol/sdk/server/index.js";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {CallToolRequestSchema,ErrorCode,ListResourcesRequestSchema,ListToolsRequestSchema,McpError,ReadResourceRequestSchema} from "@modelcontextprotocol/sdk/types.js";
import {validDownloadSpec,validDownloadBytes} from "../browser/reviewed_download.mjs";
import {browserTools} from "./browser_tools.mjs";
import {browserTools as reviewedBrowserTools} from "./dp_browser_tools.mjs";
import {createReadGateway} from "./read_gateway.mjs";

import {publicNativeOperations} from "./public_native_operations.mjs";
import {executableIds as ids,executableCatalog,searchOperations,searchSchema} from "./catalog_registry.mjs";
const empty={type:"object",properties:{},additionalProperties:false};
const tools=[
 {name:"auth_status",description:"Read native authentication state",inputSchema:empty},
 {name:"search_operations",description:"Search and paginate verified read-only PoC operations",inputSchema:searchSchema},
 {name:"describe_operation",description:"Describe a fixed PoC operation",inputSchema:{type:"object",properties:{operation_id:{type:"string",enum:ids}},required:["operation_id"],additionalProperties:false}},
 {name:"execute_operation",description:"Run a fixed read-only PoC operation",inputSchema:{
   type:"object",properties:{operation_id:{type:"string",enum:ids},parameters:empty},
   required:["operation_id","parameters"],additionalProperties:false}}
];
export function createReadMcpServer(proof,{name="isoc-native-session-poc",logoutCurrent=null,logoutBrowser=null,logoutTimeoutMs=60000,oauthScope=null,onInvalidated=()=>{},readTimeoutMs=30000,onAudit=()=>{},initiallyAuthenticated=false,executionBackend=null,readArtifact=null,browserUi=null,executeNativeOperation=null,policyProfile="reviewed",browserControlAvailable=null}={}){
 if(executeNativeOperation!==null&&typeof executeNativeOperation!=="function")throw Error("Trusted native dispatcher required");
 if(readArtifact!==null&&typeof readArtifact!=="function")throw Error("Trusted artifact reader required");
 if(!Number.isSafeInteger(logoutTimeoutMs)||logoutTimeoutMs<1||logoutTimeoutMs>120000)throw Error("Invalid trusted logout deadline");
 if(executionBackend!==null&&(typeof executionBackend?.invoke!=="function"||typeof executionBackend?.active!=="function"))throw Error("Trusted execution backend required");
 // A transport reconnect must not close the owner-bound Rust runtime.
 // Only the trusted enrollment owner can dispose that runtime.
 let transportClosed=false;
 const universal=policyProfile==="universal";
 const generic=browserControlAvailable!==null;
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
 let promotedBusy=false,promotedTimedOut=false;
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
 if(readArtifact)listed.push({name:"artifact_fetch",description:(universal?"Fetch an original PNG from this browser session.":"Fetch original PNG evidence or an explicitly reviewed downloaded file from this authorized browser session.")+" Files above 512 KiB arrive in ordered chunks: pass the returned next_offset as offset until complete is true, concatenate the chunks unmodified and compare the whole-file sha256",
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
 const canUseBinding=()=>!transportClosed&&(generic?!logoutResult:
   executionBackend?executionBackend.active():!["CLOSED","EXPIRED"].includes(gateway.state()));
 const canReadArtifact=()=>readArtifact&&canUseBinding();
 const artifactId=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
 const artifactScheme="isoc-artifact://capture/",downloadScheme="isoc-artifact://download/";
 function artifactDescriptor(item){
   if(typeof item?.id!=="string"||!artifactId.test(item.id)||!Number.isSafeInteger(item.bytes)||item.bytes<1)return null;
   if(item.mime_type==="image/png"&&item.bytes<=8*1024*1024&&
      (item.uri===undefined||item.uri===artifactScheme+item.id))
     return {uri:artifactScheme+item.id,name:item.id+".png",mimeType:"image/png"};
   const spec={name:item.name,mime_type:item.mime_type,max_bytes:item.bytes};
   if(item.uri===downloadScheme+item.id&&validDownloadSpec(spec)&&typeof item.sha256==="string"&&/^[a-f0-9]{64}$/u.test(item.sha256))
     return {uri:item.uri,name:item.name,mimeType:item.mime_type,spec};
   return null;
 }
 // Vision previews must stay small enough for a model context; the original file is delivered separately.
 const artifactPreviewLimit=3*1024*1024;
 // Original files above this size are delivered in ordered chunks; resources/read stays whole-file.
 const artifactChunkLimit=512*1024;
 async function artifactRead(id,{previewLimit=null,offset,whole=false}={}){
   if(typeof id!=="string"||!artifactId.test(id)||!canReadArtifact())return {status:"ARTIFACT_UNAVAILABLE"};
   let result;
   try{result=universal?await readArtifact(id,{deferDelivery:true}):await readArtifact(id);}catch{return {status:"ARTIFACT_UNAVAILABLE"};}
   const {metadata,bytes}=result?.data??{};
   try{
     const descriptor=artifactDescriptor(metadata);
     if(!canReadArtifact()||result?.status!=="OK"||metadata?.id!==id||!descriptor||
        !Buffer.isBuffer(bytes)||bytes.length!==metadata.bytes)return {status:"ARTIFACT_UNAVAILABLE"};
     if(descriptor.spec&&(!validDownloadBytes(bytes,descriptor.spec)||createHash("sha256").update(bytes).digest("hex")!==metadata.sha256))
       return {status:"ARTIFACT_UNAVAILABLE"};
     if(previewLimit!==null&&descriptor.mimeType!=="image/png")return {status:"ARTIFACT_UNAVAILABLE"};
     if(previewLimit!==null&&bytes.length>previewLimit)return {status:"PREVIEW_TOO_LARGE"};
     if(offset!==undefined&&(!Number.isSafeInteger(offset)||offset<0||offset>=bytes.length))return {status:"INVALID_OFFSET"};
     const summary={id,bytes:bytes.length};
     for(const key of ["width","height","sha256"])if(metadata[key]!==undefined)summary[key]=metadata[key];
     if(descriptor.spec)Object.assign(summary,{name:descriptor.name,mime_type:descriptor.mimeType,uri:descriptor.uri});
     const partial=!whole&&(offset!==undefined||bytes.length>artifactChunkLimit);
     const start=partial?offset??0:0,body=partial?bytes.subarray(start,Math.min(bytes.length,start+artifactChunkLimit)):bytes;
     const next=start+body.length<bytes.length?start+body.length:null;
     const read={status:"OK",summary,
       resource:{uri:descriptor.uri+(partial?"?offset="+start:""),mimeType:descriptor.mimeType,blob:body.toString("base64")},
       chunk:partial?{offset:start,length:body.length,chunk_sha256:createHash("sha256").update(body).digest("hex"),next_offset:next,complete:next===null}:null};
     result.acknowledge?.(start,body.length);
     return read;
   }finally{if(Buffer.isBuffer(bytes))bytes.fill(0);}
 }
 const artifactResource=async(uri,id)=>{const read=await artifactRead(id,{whole:true});return read.status==="OK"&&read.resource.uri===uri?read.resource:null;};
 if(readArtifact){
   server.setRequestHandler(ListResourcesRequestSchema,async()=>({resources:[]}));
   server.setRequestHandler(ReadResourceRequestSchema,async({params})=>{
     const scheme=[artifactScheme,downloadScheme].find(s=>params.uri.startsWith(s));
     const resource=scheme?await artifactResource(params.uri,params.uri.slice(scheme.length)):null;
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
     if(read.status!=="OK")return {isError:true,content:[{type:"text",text:JSON.stringify({status:read.status})}]};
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
         result=browserTool.operation==="snapshot"&&emptyArgs(args)?
           await browserUi.snapshot():await browserUi[browserTool.operation](args);
         if(!canUseBinding()){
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
       for(const item of captures){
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
export async function withNativeReadClient(proof,run){
 const {server,gateway}=createReadMcpServer(proof);
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"isoc-native-batch-runner",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const call=async(name,args={})=>{
     const r=await client.callTool({name,arguments:args},undefined,{timeout:30000});
     return JSON.parse(r.content[0].text);
   };
   return await run(client,call);
 }finally{gateway.close();await client.close().catch(()=>{});await server.close().catch(()=>{});}
}

export async function runNativeReadBatch(proof,logoutOnce,verifyLogout){
 const out={mcp_sdk_connected:false,mcp_tools_verified:false,mcp_native_read:false,
   mcp_invalid_input_denied:false,mcp_unknown_operation_denied:false,
   logout_request:"NOT_RUN",native_logout_verified:false,post_logout_read_denied:false,
   mcp_post_logout_denied:false};
 let logoutDone=false;
 async function finish(){
   if(logoutDone)return;
   logoutDone=true;
   try{out.logout_request=await logoutOnce();}catch{out.logout_request="OUTCOME_UNKNOWN";}
   try{Object.assign(out,await verifyLogout(proof));}catch{out.logout_check="STATUS_UNAVAILABLE";}
 }
 try{
   await withNativeReadClient(proof,async(client,call)=>{
     out.mcp_sdk_connected=true;
     try {
       const list=await client.listTools();
       const discovered=await call("search_operations");
       const described=await call("describe_operation",{operation_id:"user.current"});
       out.mcp_tools_verified=list.tools.map(t=>t.name).join(",")==="auth_status,search_operations,describe_operation,execute_operation"&&
         discovered.status==="OK"&&discovered.operations?.map(x=>x.operation_id).join(",")==="auth.status,user.current"&&
         described.status==="OK"&&described.operation?.verification==="poc-only";
       const status=await call("auth_status");
       if(status.status==="OK"&&status.authenticated===true){
         const read=await call("execute_operation",{operation_id:"user.current",parameters:{}});
         out.mcp_native_read=read.status==="OK"&&read.current_user_read===true;
       }
       out.mcp_invalid_input_denied=(await call("execute_operation",{operation_id:"user.current",parameters:{unexpected:true}})).status==="INVALID_INPUT";
       out.mcp_unknown_operation_denied=(await call("execute_operation",{operation_id:"unregistered",parameters:{}})).status==="UNVERIFIED_OPERATION";
     }finally{await finish();}
     if(out.native_logout_verified){
       out.mcp_post_logout_denied=(await call("execute_operation",{operation_id:"user.current",parameters:{}})).status==="AUTH_REQUIRED";
     }
   });
 }catch{out.batch_error="MCP_BATCH_INCOMPLETE";}
 finally{await finish();}
 return out;
}
