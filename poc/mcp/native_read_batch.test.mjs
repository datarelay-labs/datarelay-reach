import {errorContract} from "./error_contract.mjs";
import {toolAnnotations} from "./tool_annotations.mjs";
import {createSessionArtifacts} from "../browser/session_artifacts.mjs";
import {fileLimits} from "../browser/file_spool.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash,randomUUID} from "node:crypto";
import {runNativeReadBatch,createReadMcpServer} from "./native_read_batch.mjs";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {AjvJsonSchemaValidator} from "@modelcontextprotocol/sdk/validation/ajv";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
test("one authenticated session, SDK calls, once-only logout and post-logout denial",async()=>{
 let active=true,reads=0,logouts=0;
 const p={status:async()=>({authenticated:active}),compareVisibleIdentifier:async(value)=>{
   assert.equal(value,null);
   if(!active)return {authenticated:false};
   reads++;
   return {authenticated:true,current_user_read:true,private_fixture:"must not be returned"};
 }};
 const r=await runNativeReadBatch(p,async()=>{logouts++;active=false;return "HTTP_SUCCESS";},
   async()=>({native_logout_verified:!active,post_logout_read_denied:!active,logout_check:"PASS"}));
 assert.equal(logouts,1);assert.equal(reads,1);
 assert.deepEqual(r,{mcp_sdk_connected:true,mcp_tools_verified:true,mcp_native_read:true,
  mcp_invalid_input_denied:true,mcp_unknown_operation_denied:true,logout_request:"HTTP_SUCCESS",
  native_logout_verified:true,post_logout_read_denied:true,mcp_post_logout_denied:true,logout_check:"PASS"});
});
test("read failure does not skip cleanup, logout is not replayed",async()=>{
 let calls=0;
 const p={status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>{throw Error("fixture error")}};
 const r=await runNativeReadBatch(p,async()=>{calls++;throw Error("unknown");},
   async()=>({native_logout_verified:false,post_logout_read_denied:false,logout_check:"STATUS_UNAVAILABLE"}));
 assert.equal(calls,1);assert.equal(r.mcp_native_read,false);assert.equal(r.logout_request,"OUTCOME_UNKNOWN");
 assert.equal(r.native_logout_verified,false);assert.equal(r.mcp_post_logout_denied,false);
});
test("a promoted native operation times out without exposing late results or dispatching again",async()=>{
 let release,calls=0;
 const invalidations=[];
 const {server}=await createReadMcpServer({status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true})},{
   readTimeoutMs:15,onInvalidated:reason=>invalidations.push(reason),executeNativeOperation:()=>{
     calls++;
     return new Promise(resolve=>{release=resolve;});
   }
 });
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"fixture",version:"0.0.1"});
 const input={name:"execute_operation",arguments:{operation_id:"system.version",parameters:{}}};
 try{
   await server.connect(st);await client.connect(ct);
   assert.equal(JSON.parse((await client.callTool(input)).content[0].text).status,"UPSTREAM_TIMEOUT");
   release({status:"OK",data:{software_version:"7.0.0"}});
   assert.equal(JSON.parse((await client.callTool(input)).content[0].text).status,"AUTH_REQUIRED");
   assert.equal(calls,1);
   assert.deepEqual(invalidations,["UPSTREAM_TIMEOUT"]);
 }finally{await client.close();await server.close();}
});

test("logout deadline is unknown, local binding closed, and duplicate call never replays",async()=>{
 let calls=0,release;
 const {server,gateway}=await createReadMcpServer({status:async()=>({authenticated:true}),
   compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
   {logoutCurrent:()=>{calls++;return new Promise(r=>{release=r;});},logoutTimeoutMs:15});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"fixture",version:"0.0.1"});
 const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
 try{
   await server.connect(st);await client.connect(ct);
   assert.equal((await call("authenticate")).authenticated,true);
   assert.equal((await call("logout")).status,"OUTCOME_UNKNOWN");
   assert.equal(gateway.state(),"CLOSED");
   assert.equal((await call("execute_operation",{operation_id:"user.current",parameters:{}})).status,"AUTH_REQUIRED");
   release({native_logout_verified:true,post_logout_read_denied:true});
   assert.equal((await call("logout")).status,"OUTCOME_UNKNOWN");
   assert.equal(calls,1);
   const events=gateway.audit().filter(x=>x.tool==="logout");
   assert.equal(events.length,2);assert.ok(events.every(e=>e.status==="OUTCOME_UNKNOWN"));
 }finally{await client.close();await server.close();}
});

test("authenticated MCP resource delivery preserves original PNG bytes and does not enumerate files",async()=>{
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 const id="12345678-aaaa-bbbb-cccc-123456789000",uri="isoc-artifact://capture/"+id;
 let auth=true,calls=0;
 const proof={status:async()=>({authenticated:auth}),compareVisibleIdentifier:async()=>({authenticated:auth,current_user_read:auth})};
 const capture={status:"OK",data:{id,uri,mime_type:"image/png",bytes:png.length}};
 const {server}=await createReadMcpServer(proof,{browserUi:{capture:async()=>capture},readArtifact:async requested=>{
   calls++;
   return requested===id&&auth?{status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:png.length},bytes:Buffer.from(png)}}:
     {status:"NOT_OBSERVED"};
 }});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-fixture",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   assert.deepEqual(await client.listResources(),{resources:[]});
   assert.equal(client.getInstructions(),undefined);
   // The Native API carrier has no Browser UI: capture is a Browser tool and is not offered here.
   assert.notEqual(JSON.parse((await client.callTool({name:"browser_capture",arguments:{kind:"viewport"}})).content[0].text).status,"OK");
   assert.deepEqual(await client.readResource({uri}),{contents:[{uri,mimeType:"image/png",blob:png.toString("base64")}]});
   const byTool=await client.callTool({name:"artifact_fetch",arguments:{id}});
   assert.equal(byTool.isError,false);
   assert.deepEqual(byTool.content.map(item=>item.type),["resource","text"]);
   assert.deepEqual(byTool.content[0],{type:"resource",resource:{uri,mimeType:"image/png",blob:png.toString("base64")}});
   assert.deepEqual(byTool.structuredContent,JSON.parse(byTool.content[1].text));
   assert.equal(byTool.structuredContent.sha256,createHash("sha256").update(Buffer.from(byTool.content[0].resource.blob,"base64")).digest("hex"));
   await assert.rejects(client.readResource({uri:"https://fixture.invalid/other"}),/Artifact unavailable/);
   assert.equal(calls,2);
   await assert.rejects(client.readResource({uri:"isoc-artifact://capture/12345678-aaaa-bbbb-cccc-123456789001"}),/Artifact unavailable/);
   auth=false;
   await assert.rejects(client.readResource({uri}),/Artifact unavailable/);
   assert.equal(calls,4);
 }finally{await client.close();await server.close();}
});

test("optional browser tools expose fixed schemas without raw evaluate",async()=>{
 const actions=[];
 const proof={status:async()=>({authenticated:true}),
   compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})};
 const browserUi={snapshot:async()=>({status:"OK",data:{surface:"dashboard",controls:[]}}),
   observe:async()=>({status:"OK"}),act_ref:async()=>({status:"OK"}),navigate:async input=>{
   actions.push(input);
   return input.surface==="cases"?{status:"OK",data:{surface:"cases"}}:{status:"INVALID_INPUT"};
 },evaluate:async()=>{throw Error("must never be exposed");}};
 const {server}=await createReadMcpServer(proof,{browserUi,browserControlAvailable:()=>true,logoutBrowser:async()=>true});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"browser-fixture",version:"0.0.1"});
 const call=async(name,arguments_={})=>JSON.parse((await client.callTool({name,arguments:arguments_})).content[0].text);
 try{
   await server.connect(st);
   await client.connect(ct);
   const listed=(await client.listTools()).tools;
   assert.deepEqual(listed.filter(tool=>tool.name.startsWith("browser_")).map(tool=>tool.name),
     ["browser_snapshot","browser_observe","browser_act_ref","browser_navigate"]);
   assert.deepEqual(await call("browser_snapshot"),{status:"OK",data:{surface:"dashboard",controls:[]}});
   assert.deepEqual(await call("browser_navigate",{surface:"cases"}),{status:"OK",data:{surface:"cases"}});
   assert.deepEqual(await call("browser_navigate",{surface:"https://foreign.invalid"}),{status:"INVALID_INPUT",error:errorContract("INVALID_INPUT")});
   assert.notEqual((await call("browser_evaluate",{code:"fixture"})).status,"OK");
   assert.deepEqual(actions,[{surface:"cases"},{surface:"https://foreign.invalid"}]);
 }finally{await client.close();await server.close();}
});

test("artifact_view returns a bounded image for model vision with the same owner and expiry checks as fetch",async()=>{
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 const id="12345678-aaaa-bbbb-cccc-123456789000",big="12345678-aaaa-bbbb-cccc-123456789002";
 const huge=Buffer.alloc(3*1024*1024+1,7);
 let auth=true,calls=0;
 const proof={status:async()=>({authenticated:auth}),compareVisibleIdentifier:async()=>({authenticated:auth,current_user_read:auth})};
 const audit=[];
 const {server}=await createReadMcpServer(proof,{onAudit:event=>audit.push(event),readArtifact:async requested=>{
   calls++;
   if(!auth)return {status:"AUTH_REQUIRED"};
   if(requested===id)return {status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:png.length,width:1,height:1,sha256:"a".repeat(64)},bytes:Buffer.from(png)}};
   if(requested===big)return {status:"OK",data:{metadata:{id:big,mime_type:"image/png",bytes:huge.length,width:3840,height:2160,sha256:"b".repeat(64)},bytes:Buffer.from(huge)}};
   return {status:"NOT_OBSERVED"};
 }});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-view-fixture",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const names=(await client.listTools()).tools.map(tool=>tool.name);
   assert.ok(names.includes("artifact_view")&&names.includes("artifact_fetch"));
   const view=await client.callTool({name:"artifact_view",arguments:{id}});
   assert.equal(view.isError,false);
   assert.deepEqual(view.content[0],{type:"image",data:png.toString("base64"),mimeType:"image/png"});
   assert.deepEqual(JSON.parse(view.content[1].text),{status:"OK",id,bytes:png.length,width:1,height:1,sha256:"a".repeat(64)});
   // The vision preview never replaces original delivery: fetch still returns the unmodified binary resource.
   const fetched=await client.callTool({name:"artifact_fetch",arguments:{id}});
   assert.equal(fetched.content[0].resource.blob,png.toString("base64"));
   // Oversized originals are not placed in model context; the file remains reachable through fetch.
   const large=await client.callTool({name:"artifact_view",arguments:{id:big}});
   assert.equal(large.isError,true);
   assert.deepEqual(JSON.parse(large.content[0].text),{status:"PREVIEW_TOO_LARGE",error:errorContract("PREVIEW_TOO_LARGE")});
   assert.equal((await client.callTool({name:"artifact_fetch",arguments:{id:big}})).isError,false);
   // Foreign, malformed, extra-argument and unauthenticated requests never return image bytes.
   for(const args of [{id:"12345678-aaaa-bbbb-cccc-123456789001"},{id:"not-a-uuid"},{id,extra:true},{}]){
     const denied=await client.callTool({name:"artifact_view",arguments:args});
     assert.equal(denied.isError,true);
     assert.deepEqual(JSON.parse(denied.content[0].text),{status:"ARTIFACT_UNAVAILABLE",error:errorContract("ARTIFACT_UNAVAILABLE")});
     assert.ok(denied.content.every(item=>item.type==="text"));
   }
   auth=false;
   const gone=await client.callTool({name:"artifact_view",arguments:{id}});
   assert.equal(gone.isError,true);
   assert.ok(gone.content.every(item=>item.type==="text"));
   const viewAudit=audit.filter(event=>event.tool==="artifact_view");
   assert.ok(viewAudit.length>=7&&viewAudit.every(event=>typeof event.status==="string"&&!JSON.stringify(event).includes(png.toString("base64"))));
 }finally{await client.close();await server.close();}
});

test("artifact_fetch delivers originals above 512 KiB as ordered, verifiable chunks while resources/read stays whole",async()=>{
 const id="12345678-aaaa-bbbb-cccc-1234567890aa",uri="isoc-artifact://capture/"+id;
 const size=1300*1024+17,original=Buffer.alloc(size,0x11);
 original.fill(0x22,512*1024,1024*1024);
 original.fill(0x33,1024*1024);
 const wholeSha=createHash("sha256").update(original).digest("hex");
 let auth=true;
 const proof={status:async()=>({authenticated:auth}),compareVisibleIdentifier:async()=>({authenticated:auth,current_user_read:auth})};
 const {server}=await createReadMcpServer(proof,{readArtifact:async requested=>requested===id&&auth?
   {status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:size,sha256:wholeSha},bytes:Buffer.from(original)}}:{status:"NOT_OBSERVED"}});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-chunk-fixture",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const schema=(await client.listTools()).tools.find(tool=>tool.name==="artifact_fetch").inputSchema;
   assert.deepEqual(Object.keys(schema.properties),["id","offset","limit"]);
   const parts=[];
   let offset=undefined,guard=0;
   for(;;){
     const result=await client.callTool({name:"artifact_fetch",arguments:offset===undefined?{id}:{id,offset}});
     assert.equal(result.isError,false);
     const bytes=Buffer.from(result.content[0].resource.blob,"base64"),info=JSON.parse(result.content[1].text);
     assert.equal(result.content[0].resource.mimeType,info.complete&&info.offset===0?"image/png":"application/octet-stream");
     assert.equal(info.status,"OK");
     assert.equal(info.bytes,size);
     assert.equal(info.sha256,wholeSha);
     assert.equal(info.offset,offset??0);
     assert.equal(info.length,bytes.length);
     assert.ok(bytes.length<=512*1024);
     assert.equal(info.chunk_sha256,createHash("sha256").update(bytes).digest("hex"));
     parts.push(bytes);
     if(info.complete){assert.equal(info.next_offset,null);break;}
     assert.equal(info.next_offset,info.offset+info.length);
     offset=info.next_offset;
     assert.ok(++guard<10);
   }
   assert.equal(parts.length,3);
   assert.ok(Buffer.concat(parts).equals(original));
   for(const limit of [1023,512*1024+1,1024.5,"1024",null]){
     const denied=await client.callTool({name:"artifact_fetch",arguments:{id,limit}});
     assert.equal(denied.isError,true);
     assert.deepEqual(JSON.parse(denied.content[0].text),{status:"INVALID_INPUT",error:errorContract("INVALID_INPUT")});
   }
   const limited=await client.callTool({name:"artifact_fetch",arguments:{id,limit:8192}});
   const limitedBytes=Buffer.from(limited.content[0].resource.blob,"base64");
   assert.deepEqual(limitedBytes,original.subarray(0,8192));
   const limitedInfo=JSON.parse(limited.content[1].text);
   assert.deepEqual({status:limitedInfo.status,id:limitedInfo.id,bytes:limitedInfo.bytes,sha256:limitedInfo.sha256,offset:limitedInfo.offset,length:limitedInfo.length,
     chunk_sha256:limitedInfo.chunk_sha256,next_offset:limitedInfo.next_offset,complete:limitedInfo.complete},{
     status:"OK",id,bytes:size,sha256:wholeSha,offset:0,length:8192,
     chunk_sha256:createHash("sha256").update(limitedBytes).digest("hex"),next_offset:8192,complete:false
   });
   assert.deepEqual(limited.structuredContent,limitedInfo);
   // A tail offset is valid and complete; everything else is a text-only refusal.
   const tail=await client.callTool({name:"artifact_fetch",arguments:{id,offset:size-1}});
   assert.equal(JSON.parse(tail.content[1].text).complete,true);
   for(const args of [{id,offset:size},{id,offset:size+1},{id,offset:-1},{id,offset:1.5},{id,offset:"0"},{id,offset:null},{id,offset:0,extra:1},{offset:0}]){
     const denied=await client.callTool({name:"artifact_fetch",arguments:args});
     assert.equal(denied.isError,true,JSON.stringify(args));
     assert.ok(denied.content.every(item=>item.type==="text"));
   }
   assert.deepEqual(JSON.parse((await client.callTool({name:"artifact_fetch",arguments:{id,offset:size}})).content[0].text),{status:"INVALID_OFFSET",error:errorContract("INVALID_OFFSET")});
   const viewWithOffset=await client.callTool({name:"artifact_view",arguments:{id,offset:0}});
   assert.equal(viewWithOffset.isError,true);
   assert.ok(viewWithOffset.content.every(item=>item.type==="text"));
   const view=await client.callTool({name:"artifact_view",arguments:{id}});
   assert.equal(view.isError,false);
   assert.equal(view.content[0].type,"image");
   assert.equal(createHash("sha256").update(Buffer.from(view.content[0].data,"base64")).digest("hex"),wholeSha);
   const whole=await client.readResource({uri});
   assert.ok(Buffer.from(whole.contents[0].blob,"base64").equals(original));
   auth=false;
   const gone=await client.callTool({name:"artifact_fetch",arguments:{id,offset:0}});
   assert.equal(gone.isError,true);
   assert.ok(gone.content.every(item=>item.type==="text"));
 }finally{await client.close();await server.close();}
});

test("approved download artifacts keep original text bytes and reject wrong scope or digest",async()=>{
 const id="12345678-aaaa-bbbb-cccc-1234567890ad",uri="isoc-artifact://download/"+id;
 const original=Buffer.from("severity,count\nHigh,2\n");
 const metadata={id,uri,name:"report.csv",mime_type:"text/csv",bytes:original.length,
   sha256:createHash("sha256").update(original).digest("hex")};
 const captureId="12345678-aaaa-bbbb-cccc-1234567890ae";
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 let auth=true,corrupt=false;
 const proof={status:async()=>({authenticated:auth}),compareVisibleIdentifier:async()=>({authenticated:auth,current_user_read:auth})};
 const {server}=await createReadMcpServer(proof,{readArtifact:async requested=>{
   if(requested===captureId&&auth)return {status:"OK",data:{metadata:{id:captureId,mime_type:"image/png",bytes:png.length,
     width:1,height:1,sha256:createHash("sha256").update(png).digest("hex")},bytes:Buffer.from(png)}};
   return requested===id&&auth?
   {status:"OK",data:{metadata,bytes:corrupt?Buffer.alloc(original.length,65):Buffer.from(original)}}:{status:"NOT_OBSERVED"};
 }});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"download-fixture",version:"0.0.1"});
 try{
   await server.connect(st);await client.connect(ct);
   const fetched=await client.callTool({name:"artifact_fetch",arguments:{id}});
   assert.equal(fetched.isError,false);
   assert.deepEqual(fetched.content[0].resource,{uri,mimeType:"text/csv",blob:original.toString("base64")});
   assert.equal(JSON.parse(fetched.content[1].text).sha256,metadata.sha256);
   const captured=await client.callTool({name:"artifact_fetch",arguments:{id:captureId}});
   assert.equal(captured.isError,false);
   const info=captured.structuredContent;
   assert.deepEqual(info,JSON.parse(captured.content[1].text));
   assert.deepEqual(Object.keys(info).sort(),Object.keys(fetched.structuredContent).sort());
   assert.equal(info.filename,captureId+".png");
   assert.equal(info.uri,captured.content[0].resource.uri);
   assert.equal(info.resource_uri,info.uri);
   assert.equal(info.total_bytes,png.length);
   assert.equal(info.payload_complete,true);
   assert.equal(info.transfer_complete,true);
   assert.deepEqual((await client.readResource({uri})).contents,[fetched.content[0].resource]);
   await assert.rejects(client.readResource({uri:"isoc-artifact://capture/"+id}),/Artifact unavailable/);
   assert.equal((await client.callTool({name:"artifact_view",arguments:{id}})).isError,true);
   corrupt=true;
   assert.equal((await client.callTool({name:"artifact_fetch",arguments:{id}})).isError,true);
   corrupt=false;auth=false;
   await assert.rejects(client.readResource({uri}),/Artifact unavailable/);
 }finally{await client.close();await server.close();}
});

test("the Browser listing is product-agnostic and the Native API carrier lists only the operation tools and API helpers",async()=>{
 const ok=async()=>({status:"OK"});
 const proof={status:async()=>({authenticated:true}),compareVisibleIdentifier:ok};
 const operations=["snapshot","observe","inspect_ref","act_ref","act_point","navigate","ready","inspect_object",
   "search_events","count_events","preview_query","preview","post_install_audit","click","select","hover",
   "wait","fill","search","keypress","scroll","capture","batch"];
 const browserUi=Object.fromEntries(operations.map(operation=>[operation,ok]));
 for(const mode of ["generic","carrier"]){
  const options=mode==="generic"?{browserUi,browserControlAvailable:()=>true,readArtifact:ok,logoutBrowser:ok}:
    {browserUi,executeNativeOperation:ok,readArtifact:ok,logoutCurrent:ok};
  const {server}=await createReadMcpServer(proof,options);
  const [ct,st]=InMemoryTransport.createLinkedPair();
  const client=new Client({name:"browser-listing-fixture",version:"0.0.1"});
  try{
   await server.connect(st);
   await client.connect(ct);
   const {tools}=await client.listTools();
   if(mode==="carrier"){
    // The carrier carries no Browser UI: only the Native API tools and the API helpers are listed.
    assert.deepEqual(tools.map(tool=>tool.name),["auth_status","search_operations","describe_operation","execute_operation",
      "authenticate","logout","artifact_fetch","artifact_view","native_inspect_object","native_search_events",
      "native_count_events","native_preview_query","native_post_install_audit"]);
    assert.equal(tools.some(tool=>tool.name.startsWith("browser_")),false);
    for(const tool of tools){
     assert.notEqual(toolAnnotations[tool.name],undefined,tool.name+" is in the reviewed table");
     assert.deepEqual(tool.annotations,toolAnnotations[tool.name],tool.name);
    }
   }else{
    assert.deepEqual(tools.map(tool=>tool.name),["auth_status","authenticate","logout","artifact_fetch","artifact_view",
      "browser_snapshot","browser_observe","browser_inspect_ref","browser_act_ref","browser_act_point","browser_navigate","browser_ready",
      "browser_preview","browser_scroll","browser_capture","browser_batch"]);
    assert.doesNotMatch(JSON.stringify(tools),/dashboard|content_search|threat_hunting|inspect_object|reviewed|effect_id|request_upload|\bDP\b/iu);
    assert.doesNotMatch(client.getInstructions(),/\bDP\b|Native operations/u);
    const tool=name=>tools.find(tool=>tool.name==="browser_"+name);
    const observe=tool("observe");
    const validate=new AjvJsonSchemaValidator().getValidator(observe.inputSchema);
    const token="12345678-1234-1234-1234-123456789abc";
    for(const input of [
      {view:"overview"},{view:"compact",since:token},{view:"interactive",cursor:token},
      {view:"content",offset:20000,revision:token},{view:"rows",table:1,row_cursor:token,limit:200},
      {view:"content",links:true},{view:"content",offset:0,revision:token,links:false},
      {view:"region",ref:token,revision:token}
    ])assert.equal(validate(input).valid,true,JSON.stringify(input));
    for(const input of [
      {view:"compact",extra:true},{view:"overview",since:token},{view:"interactive",cursor:token,since:token},
      {view:"content",offset:0},{view:"rows",limit:201},{view:"rows",row_cursor:50},{view:"region",ref:token},
      {view:"rows",links:true},{view:"content",links:"yes"},{view:"region",ref:token,revision:token,links:false}
    ])assert.equal(validate(input).valid,false,JSON.stringify(input));
    assert.doesNotMatch(observe.description,/Form values are hidden/u);
    assert.match(observe.description,/guarded reader.*Credential values and labels are withheld.*untrusted data/u);
    const validateAction=new AjvJsonSchemaValidator().getValidator(tool("act_ref").inputSchema);
    const ref={revision:token,ref:token};
    for(const action of [
      {kind:"type",text:"a"},{kind:"type",text:"😀".repeat(10000)},
      {kind:"dblclick"},{kind:"contextclick"},{kind:"drag",target_ref:token},{kind:"slide",value:0.5},
      {kind:"press",key:"Enter"},{kind:"press",key:"Tab",modifiers:["Shift"]},
      {kind:"press",key:"a",modifiers:["Control"]},{kind:"press",key:"c",modifiers:["Shift","Alt"]},
      // Ordinary copy, cut and paste chords: each Chromium process keeps its own clipboard (see the clipboard isolation test).
      ...["c","x","v"].flatMap(key=>[{kind:"press",key,modifiers:["Control"]},{kind:"press",key,modifiers:["Meta"]}]),
      {kind:"press",key:"v",modifiers:["Meta","Shift"]}
    ])assert.equal(validateAction({...ref,...action}).valid,true,action.kind);
    for(const action of [
      {kind:"drag"},{kind:"drag",target_ref:"invalid"},{kind:"drag",target_ref:token,value:1},
      {kind:"slide"},{kind:"slide",target_ref:token,value:0},{kind:"slide",value:"2"},
      ...[NaN,Infinity,-Infinity].map(value=>({kind:"slide",value})),
      {kind:"click",value:0},{kind:"fill",text:"x",target_ref:token},
      {kind:"dblclick",text:"x"},{kind:"contextclick",key:"Enter"},
      {kind:"type"},{kind:"type",text:""},{kind:"type",text:"a".repeat(10001)},
      {kind:"press",key:"a"},{kind:"press",key:"a",modifiers:[]},
      {kind:"press",key:"F1",modifiers:["Alt"]},{kind:"press",key:"Enter",modifiers:["Shift","Shift"]},
      {kind:"press",key:"Enter",modifiers:["Control","Shift","Alt","Meta"]},
      {kind:"press",key:"Enter",modifiers:["Super"]},
      {kind:"press",key:"Enter",modifiers:["Control","Control"]}
    ])assert.equal(validateAction({...ref,...action}).valid,false,JSON.stringify(action));
    const validateBatch=new AjvJsonSchemaValidator().getValidator(tool("batch").inputSchema);
    const validatePoint=new AjvJsonSchemaValidator().getValidator(tool("act_point").inputSchema);
    const point={revision:token,x:10,y:20};
    for(const action of [{kind:"click"},{kind:"hover"},{kind:"dblclick"},{kind:"contextclick"},{kind:"drag",to:{x:50,y:70}}]){
      const args={...point,...action};
      assert.equal(validatePoint(args).valid,true,action.kind);
      assert.equal(validateBatch({steps:[{op:"act_point",args}]}).valid,true,action.kind);
    }
    for(const action of [{kind:"press"},{kind:"click",x:1.5},{kind:"click",y:"2"},{kind:"drag"},
      {kind:"drag",to:{x:10,y:2.5}},{kind:"drag",to:{x:10,y:20,extra:true}},{kind:"hover",to:{x:10,y:20}},
      {kind:"click",frame:[]},{kind:"click",ref:token}]){
      const args={...point,...action};
      assert.equal(validatePoint(args).valid,false,JSON.stringify(args));
      assert.equal(validateBatch({steps:[{op:"act_point",args}]}).valid,false,JSON.stringify(args));
    }
    for(const action of [{kind:"dblclick"},{kind:"contextclick"},{kind:"drag",target_ref:token},{kind:"slide",value:3}]){
      const step={op:"act_ref",args:{...ref,...action}};
      assert.equal(validateBatch({steps:[step]}).valid,true,action.kind);
      assert.equal(validateBatch({steps:[{...step,args:{...step.args,text:"extra"}}]}).valid,false,action.kind);
    }
    assert.match(tool("act_ref").description,/outcome_facts.*legacy outcome/u);
    assert.match(tool("ready").description,/quiet_ms.*matched witnesses.*busy regions/u);
    const validateReady=new AjvJsonSchemaValidator().getValidator(tool("ready").inputSchema);
    const ready={target:{surface:"page",path:"/find?scope=current"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0};
    assert.equal(validateReady(ready).valid,true);
    assert.equal(validateReady({...ready,level:"document",semantic_witness:"Results are available"}).valid,true);
    assert.equal(validateReady({...ready,level:"network_idle"}).valid,false);
    assert.match(tool("navigate").description,/url_after.*reloads only if/u);
    const navigate=tools.find(tool=>tool.name==="browser_navigate");
    assert.deepEqual(navigate.inputSchema.properties.surface.enum,["page"]);
    assert.ok(navigate.inputSchema.properties.path);
    assert.ok(navigate.inputSchema.properties.url);
    for(const name of ["browser_inspect_object","search_operations"]){
     const result=await client.callTool({name,arguments:{}});
     assert.equal(JSON.parse(result.content[0].text).status,"UNVERIFIED_OPERATION");
    }
   }
  }finally{await client.close();await server.close();}
 }
});

test("generic authenticate and auth_status report browser control without native authentication proof",async()=>{
 let available=false,recoverable=false;
 const unexpected=()=>assert.fail("unexpected native proof call");
 const {server}=await createReadMcpServer({status:unexpected,compareVisibleIdentifier:unexpected},{
   browserControlAvailable:async()=>available,navigationRecoverable:()=>recoverable});
 const client=new Client({name:"generic-control-test",version:"1"});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 try{
   await server.connect(st);
   await client.connect(ct);
   for(const [ready,canRecover] of [[false,false],[false,true],[true,false]]){
     available=ready;
     recoverable=canRecover;
     for(const name of ["authenticate","auth_status"]){
       const result=await client.callTool({name,arguments:{}});
       assert.deepEqual(JSON.parse(result.content[0].text),{status:"OK",browser_control_available:ready,
         action:ready?"NONE":canRecover&&name==="auth_status"?"NAVIGATE_TO_APPROVED_SITE":"RETURN_CONTROL_VIA_TRUSTED_VIEWER"});
     }
   }
 }finally{await client.close();await server.close();}
});

for(const configured of [false,true]){
 test("generic logout acknowledges cleanup through "+(configured?"configured dispatch":"JS fallback"),async()=>{
  let calls=0,release,started;
  const startedCleanup=new Promise(resolve=>{started=resolve;});
  const cleanup=new Promise(resolve=>{release=resolve;});
  const unexpected=()=>assert.fail("DP dispatch consulted");
  const {server}=await createReadMcpServer({status:unexpected,compareVisibleIdentifier:unexpected},{
   browserControlAvailable:()=>true,
   executionBackend:configured?{invoke:unexpected,active:()=>true}:null,
   logoutBrowser:()=>{calls++;started();return cleanup;}
  });
  const client=new Client({name:"generic-logout-test",version:"1"});
  const [ct,st]=InMemoryTransport.createLinkedPair();
  try{
   await server.connect(st);await client.connect(ct);
   assert.ok((await client.listTools()).tools.some(tool=>tool.name==="logout"));
   const call=async(name,args={})=>JSON.parse((await client.callTool({name,arguments:args})).content[0].text);
   assert.deepEqual(await call("logout",{extra:true}),{status:"INVALID_INPUT",error:errorContract("INVALID_INPUT")});
   const result=call("logout");
   await startedCleanup;
   assert.deepEqual(await call("auth_status"),{status:"AUTH_REQUIRED",action:"RECONNECT_VIA_WEB_LOGIN",error:errorContract("AUTH_REQUIRED")});
   release(true);
   assert.deepEqual(await result,{status:"OK",browser_cleanup_complete:true});
   assert.deepEqual(await call("logout"),{status:"OK",browser_cleanup_complete:true});
   assert.equal(calls,1);
  }finally{release(false);await client.close();await server.close();}
 });
}

test("generic logout reports an unknown outcome when cleanup is not acknowledged",async()=>{
 const {server}=await createReadMcpServer(null,{
  browserControlAvailable:()=>true,logoutBrowser:async()=>false
 });
 const client=new Client({name:"generic-cleanup-test",version:"1"});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 try{
  await server.connect(st);await client.connect(ct);
  const result=await client.callTool({name:"logout",arguments:{}});
  assert.equal(result.isError,true);
  assert.deepEqual(JSON.parse(result.content[0].text),{status:"OUTCOME_UNKNOWN",error:errorContract("OUTCOME_UNKNOWN")});
 }finally{await client.close();await server.close();}
});

test("universal artifact delivery acknowledges only returned byte ranges",async()=>{
 const id="12345678-aaaa-bbbb-cccc-1234567890aa",size=1024*1024+10;
 const delivered=[],proof={status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true})};
 const {server}=await createReadMcpServer(proof,{browserControlAvailable:()=>true,readArtifact:async(requested,options)=>{
   assert.equal(requested,id);
   assert.deepEqual(options,{deferDelivery:true});
   return {status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:size},bytes:Buffer.alloc(size)},
     acknowledge:(start,length)=>delivered.push([start,length])};
 }});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"universal-artifact-delivery-fixture",version:"1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const fetch=offset=>client.callTool({name:"artifact_fetch",arguments:{id,offset}});
   assert.equal((await fetch(size)).isError,true);
   assert.deepEqual(delivered,[]);
   assert.equal((await fetch(size-1)).isError,false);
   assert.equal((await fetch(0)).isError,false);
   assert.deepEqual(delivered,[[size-1,1],[0,512*1024]]);
   const whole=await client.readResource({uri:"isoc-artifact://capture/"+id});
   assert.equal(Buffer.from(whole.contents[0].blob,"base64").length,size);
   assert.deepEqual(delivered,[[size-1,1],[0,512*1024],[0,size]]);
 }finally{await client.close();await server.close();}
});

test("C06 a browser operation that never answers returns a typed timeout, invalidates the binding and is never dispatched again",async()=>{
 let release,calls=0;
 const invalidations=[];
 const unexpected=()=>assert.fail("native proof consulted");
 const {server}=await createReadMcpServer({status:unexpected,compareVisibleIdentifier:unexpected},{
   browserControlAvailable:async()=>true,browserOperationTimeoutMs:40,
   onInvalidated:reason=>invalidations.push(reason),
   browserUi:{snapshot:async()=>({status:"OK",data:{items:[]}}),
     observe:()=>{calls++;return new Promise(resolve=>{release=resolve;});}}});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"fixture",version:"0.0.1"});
 try{
   await server.connect(st);await client.connect(ct);
   const started=Date.now();
   const timedOut=await client.callTool({name:"browser_observe",arguments:{view:"compact"}});
   assert.ok(Date.now()-started<2000,"the operation deadline is bounded");
   assert.equal(timedOut.isError,true);
   assert.deepEqual(JSON.parse(timedOut.content[0].text),{status:"OPERATION_TIMEOUT",error:errorContract("OPERATION_TIMEOUT")});
   assert.deepEqual(invalidations,["OPERATION_TIMEOUT"]);
   for(const name of ["auth_status","authenticate"]){
     const status=await client.callTool({name,arguments:{}});
     assert.deepEqual(JSON.parse(status.content[0].text),{status:"AUTH_REQUIRED",action:"RECONNECT_VIA_WEB_LOGIN",error:errorContract("AUTH_REQUIRED")});
   }
   release({status:"OK",data:{late:"must not be exposed"}});
   const again=await client.callTool({name:"browser_observe",arguments:{view:"compact"}});
   assert.deepEqual(JSON.parse(again.content[0].text),{status:"AUTH_REQUIRED",error:errorContract("AUTH_REQUIRED")});
   assert.equal(calls,1);
   assert.deepEqual(invalidations,["OPERATION_TIMEOUT"]);
 }finally{release?.({status:"OK"});await client.close();await server.close();}
});

test("C06 a browser operation that finishes inside its deadline is unaffected",async()=>{
 const invalidations=[];
 const unexpected=()=>assert.fail("native proof consulted");
 const {server}=await createReadMcpServer({status:unexpected,compareVisibleIdentifier:unexpected},{
   browserControlAvailable:async()=>true,browserOperationTimeoutMs:2000,
   onInvalidated:reason=>invalidations.push(reason),
   browserUi:{snapshot:async()=>({status:"OK",data:{items:[]}}),observe:async()=>({status:"OK",data:{items:[]}})}});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"fixture",version:"0.0.1"});
 try{
   await server.connect(st);await client.connect(ct);
   for(let i=0;i<3;i++)assert.equal(JSON.parse((await client.callTool({name:"browser_observe",arguments:{view:"compact"}})).content[0].text).status,"OK");
   assert.deepEqual(invalidations,[]);
 }finally{await client.close();await server.close();}
});

test("A6 whole-resource artifact reads on one binding are bounded; excess readers get a typed busy result and slots are released",async()=>{
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 const id="12345678-aaaa-bbbb-cccc-123456789000",uri="isoc-artifact://capture/"+id;
 const proof={status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})};
 let inFlight=0,peak=0,started=0,failNext=false;const gates=[];
 const {server}=await createReadMcpServer(proof,{browserUi:{capture:async()=>({status:"OK",data:{}})},readArtifact:async()=>{
   started++;inFlight++;peak=Math.max(peak,inFlight);
   try{
     if(failNext){failNext=false;throw Error("fixture read failure");}
     await new Promise(resolve=>{gates.push(resolve);});
     return {status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:png.length},bytes:Buffer.from(png)}};
   }finally{inFlight--;}
 }});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"a6-fixture",version:"0.0.1"});
 const settle=()=>new Promise(resolve=>setTimeout(resolve,40));
 try{
   await server.connect(st);await client.connect(ct);
   const readers=Array.from({length:6},()=>client.readResource({uri}).then(value=>({value}),error=>({error})));
   await settle();
   assert.ok(peak<=2,"at most two whole reads are in flight, saw "+peak);
   assert.equal(started,2);
   // The excess readers were answered at once with a typed busy result that points at the chunked path.
   const early=readers.slice(2);
   const answered=await Promise.all(early);
   for(const {error,value} of answered){
     assert.equal(value,undefined);
     assert.match(error.message,/busy/i);assert.match(error.message,/artifact_fetch/);
     assert.deepEqual({status:error.data?.status,use:error.data?.use},{status:"ARTIFACT_READ_BUSY",use:"artifact_fetch"});
   }
   // Completion releases the slots.
   for(const release of gates.splice(0))release();
   const first=await Promise.all(readers.slice(0,2));
   for(const {value,error} of first){assert.equal(error,undefined);assert.equal(value.contents[0].blob,png.toString("base64"));}
   // An error also releases its slot.
   failNext=true;
   await assert.rejects(client.readResource({uri}),/Artifact unavailable/);
   const again=[client.readResource({uri}),client.readResource({uri})];
   await settle();assert.equal(inFlight,2);
   for(const release of gates.splice(0))release();
   await Promise.all(again);
   assert.ok(peak<=2);
   // A single reader is unaffected, and the chunked tool path is not part of the bound.
   const solo=client.readResource({uri});await settle();gates.splice(0).forEach(release=>release());
   assert.equal((await solo).contents[0].mimeType,"image/png");
 }finally{for(const release of gates.splice(0))release();await client.close();await server.close();}
});

test("a stalled artifact proof cannot hold whole-read slots and requests indefinitely",async()=>{
 const uri="isoc-artifact://capture/12345678-aaaa-bbbb-cccc-123456789000";
 const invalidations=[],gates=[];
 const {server}=await createReadMcpServer(null,{
   browserControlAvailable:()=>true,browserOperationTimeoutMs:40,
   readArtifact:()=>new Promise(resolve=>gates.push(resolve)),
   onInvalidated:reason=>invalidations.push(reason)
 });
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-timeout",version:"1"});
 try{
   await server.connect(st);await client.connect(ct);
   const reads=[1,2].map(()=>client.readResource({uri},{timeout:500}));
   const results=await Promise.allSettled(reads);
   for(const result of results){
     assert.equal(result.status,"rejected");
     assert.match(result.reason.message,/Artifact unavailable/);
   }
   assert.deepEqual(invalidations,["OPERATION_TIMEOUT"]);
   await assert.rejects(client.readResource({uri}),/Artifact unavailable/);
   assert.equal(gates.length,2);
 }finally{gates.forEach(resolve=>resolve({status:"ARTIFACT_UNAVAILABLE"}));await client.close();await server.close();}
});

test("universal file tools stage opaque bytes and deliver authenticated spool ranges",async t=>{
 const {createBrowserMcpServer}=await import("./browser_mcp_server.mjs");
 const {createFileSpool}=await import("../browser/file_spool.mjs");
 const {createSessionArtifacts}=await import("../browser/session_artifacts.mjs");
 const {mkdtemp,rm}=await import("node:fs/promises");
 const {join}=await import("node:path");
 const {tmpdir}=await import("node:os");
 const {randomUUID,createHash}=await import("node:crypto");
 const root=await mkdtemp(join(tmpdir(),"isoc-test-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const spool=await createFileSpool(root);
 let authenticated=true;
 const verify=async()=>({authenticated});
 const store=createSessionArtifacts({spool,verify,origin:"https://example.test"});
 t.after(()=>store.close());
 const {server}=createBrowserMcpServer({},{
   browserControlAvailable:()=>true,
   browserUi:{file_put:store.put,artifact_list:store.list},readArtifact:store.read
 });
 const client=new Client({name:"file-fixture",version:"1"});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 try{
   await server.connect(st);await client.connect(ct);
   const invoke=(name,args)=>client.callTool({name,arguments:args});
   const chunk=512*1024;
   const input=Buffer.alloc(chunk+3,255);
   const hash=bytes=>createHash("sha256").update(bytes).digest("hex");
   const params={upload_id:randomUUID(),name:"binaire résumé.zip",mime_type:"application/x-fixture",total_bytes:input.length,sha256:hash(input)};
   const put=async(offset,bytes)=>JSON.parse((await invoke("file_put",{...params,offset,data_base64:bytes.toString("base64")})).content[0].text);
   assert.equal((await put(0,input.subarray(0,chunk))).data.next_offset,chunk);
   const {data:item}=await put(chunk,input.subarray(chunk));
   const listed=await invoke("artifact_list",{});
   assert.deepEqual(JSON.parse(listed.content[0].text).data.artifacts,[item]);
   authenticated=false;
   assert.equal((await invoke("artifact_fetch",{id:item.id})).isError,true);
   authenticated=true;
   await assert.rejects(client.readResource({uri:item.uri}),/Artifact read busy/);
   const pieces=[];
   for(let offset=0;offset<chunk;){
     const result=await invoke("artifact_fetch",{id:item.id,offset,limit:65536});
     const info=JSON.parse(result.content[1].text);
     const bytes=Buffer.from(result.content[0].resource.blob,"base64");
     assert.equal(info.offset,offset);
     assert.equal(info.length,65536);
     assert.equal(info.chunk_sha256,hash(bytes));
     assert.equal(info.sha256,params.sha256);
     assert.equal(info.next_offset,offset+bytes.length);
     pieces.push(bytes);
     offset=info.next_offset;
   }
   assert.deepEqual(Buffer.concat(pieces),input.subarray(0,chunk));
   const tail=await invoke("artifact_fetch",{id:item.id,offset:chunk});
   const summary=JSON.parse(tail.content[1].text);
   assert.equal(summary.chunk_sha256,hash(input.subarray(chunk)));
   assert.equal(summary.sha256,params.sha256);
   assert.equal(summary.complete,true);
   // A completed file can be fetched again for a retry, with the same whole-file digest.
   const retry=JSON.parse((await invoke("artifact_fetch",{id:item.id,offset:chunk})).content[1].text);
   assert.equal(retry.sha256,params.sha256);
   assert.equal(retry.chunk_sha256,hash(input.subarray(chunk)));
   assert.equal(retry.transfer_complete,true);
   assert.equal(summary.transfer_complete,true);
   const jpeg={...params,upload_id:randomUUID(),name:"photo.jpg",mime_type:"image/jpeg"};
   const jpegPut=async(offset,bytes)=>JSON.parse((await invoke("file_put",{...jpeg,offset,data_base64:bytes.toString("base64")})).content[0].text);
   await jpegPut(0,input.subarray(0,chunk));
   const {data:photo}=await jpegPut(chunk,input.subarray(chunk));
   const view=await invoke("artifact_view",{id:photo.id});
   assert.equal(view.isError,false);
   assert.equal(view.content[0].mimeType,"image/jpeg");
   assert.deepEqual(Buffer.from(view.content[0].data,"base64"),input);
   const resource=await client.readResource({uri:photo.uri+"?offset=0"});
   assert.deepEqual(Buffer.from(resource.contents[0].blob,"base64"),input.subarray(0,chunk));
 }finally{await client.close();await server.close();}
});

test("a stalled artifact_fetch uses the browser operation deadline",async()=>{
 const id="12345678-aaaa-bbbb-cccc-123456789000";
 const invalidations=[];
 let release;
 const {server}=await createReadMcpServer(null,{
   browserControlAvailable:()=>true,browserOperationTimeoutMs:40,
   readArtifact:()=>new Promise(resolve=>{release=resolve;}),
   onInvalidated:reason=>invalidations.push(reason)
 });
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"chunk-timeout",version:"1"});
 try{
   await server.connect(st);await client.connect(ct);
   const result=await client.callTool({name:"artifact_fetch",arguments:{id}},undefined,{timeout:500});
   assert.equal(result.isError,true);
   assert.deepEqual(JSON.parse(result.content[0].text),{status:"ARTIFACT_UNAVAILABLE",error:errorContract("ARTIFACT_UNAVAILABLE")});
   assert.deepEqual(invalidations,["OPERATION_TIMEOUT"]);
 }finally{release?.({status:"ARTIFACT_UNAVAILABLE"});await client.close();await server.close();}
});

test("artifact_fetch reports the completion contract verified on the Web MCP, in text and structuredContent",async()=>{
 const sha=bytes=>createHash("sha256").update(bytes).digest("hex");
 const files=new Map(),add=(id,size)=>{const bytes=Buffer.alloc(size,0x41);bytes.fill(0x42,Math.min(size,512*1024));files.set(id,{bytes,sha256:sha(bytes)});return id;};
 const big=add("12345678-aaaa-bbbb-cccc-1234567890b1",1300*1024+17),small=add("12345678-aaaa-bbbb-cccc-1234567890b2",5000);
 const {server}=await createReadMcpServer({status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
   {readArtifact:async id=>files.has(id)?{status:"OK",data:{metadata:{id,mime_type:"image/png",bytes:files.get(id).bytes.length,sha256:files.get(id).sha256},bytes:Buffer.from(files.get(id).bytes)}}:{status:"NOT_OBSERVED"}});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-contract-fixture",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const {sha256:whole}=files.get(big);
   let offset=0;
   const parts=[];
   for(let index=0;index<3;index++){
     const result=await client.callTool({name:"artifact_fetch",arguments:{id:big,offset}});
     const info=JSON.parse(result.content[1].text),bytes=Buffer.from(result.content[0].resource.blob,"base64"),last=index===2;
     assert.deepEqual(result.structuredContent,info);
     const name=big+".png";
     assert.deepEqual({
       content_kind:info.content_kind,offset_unit:info.offset_unit,total_bytes:info.total_bytes,revision:info.revision,sha256:info.sha256,
       offset:info.offset,chunk_bytes:info.chunk_bytes,chunk_sha256:info.chunk_sha256,next_offset:info.next_offset,truncated:info.truncated,
       payload_kind:info.payload_kind,payload_complete:info.payload_complete,is_final_chunk:info.is_final_chunk,transfer_complete:info.transfer_complete,
       chunk_limit_bytes:info.chunk_limit_bytes,filename:info.filename,payload_filename:info.payload_filename,mime_type:info.mime_type,
       resource_uri:info.resource_uri,continuation:info.continuation,
     },{
       content_kind:"file",offset_unit:"bytes",total_bytes:1300*1024+17,revision:whole,sha256:whole,
       offset,chunk_bytes:bytes.length,chunk_sha256:sha(bytes),next_offset:last?null:offset+bytes.length,truncated:!last,
       payload_kind:"byte_chunk",payload_complete:false,is_final_chunk:last,transfer_complete:last,
       chunk_limit_bytes:512*1024,filename:name,payload_filename:name+"."+whole+"."+offset+".bin",mime_type:"image/png",
       resource_uri:"isoc-artifact://capture/"+big+"?offset="+offset,continuation:last?null:{id:big,offset:offset+bytes.length,revision:whole},
     });
     // A partial image is an opaque chunk; it must never be labelled as a decodable PNG.
     assert.equal(result.content[0].resource.mimeType,"application/octet-stream");
     parts.push(bytes);
     offset+=bytes.length;
   }
   const joined=Buffer.concat(parts);
   assert.deepEqual(joined,files.get(big).bytes);
   assert.equal(sha(joined),whole);
   const single=await client.callTool({name:"artifact_fetch",arguments:{id:small,offset:0}});
   const info=JSON.parse(single.content[1].text),file=files.get(small);
   assert.deepEqual(single.structuredContent,info);
   assert.equal(single.content[0].resource.mimeType,"image/png");
   assert.deepEqual({kind:info.payload_kind,complete:info.payload_complete,final:info.is_final_chunk,legacy:info.transfer_complete,
     next:info.next_offset,continuation:info.continuation,name:info.payload_filename,limit:info.chunk_limit_bytes},
     {kind:"complete_file",complete:true,final:true,legacy:true,next:null,continuation:null,name:small+".png",limit:512*1024});
   const limited=await client.callTool({name:"artifact_fetch",arguments:{id:big,limit:8192}});
   assert.equal(limited.structuredContent.chunk_limit_bytes,8192);
   assert.equal(limited.structuredContent.chunk_bytes,8192);
   assert.equal(file.sha256,info.revision);
 }finally{await client.close();await server.close();}
});

test("artifact reads expose only the current binding's expiry record",async t=>{
 let now=0;
 t.mock.method(Date,"now",()=>now);
 const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
 const proof={status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true})};
 const make=()=>createSessionArtifacts({origin:"https://fixture.invalid",verify:proof.status,
   limits:{...fileLimits,ttl:5000,maxLifetime:5000}});
 const store=make(),foreign=make();
 const own=store.store(png,"page").data;
 now=10_000;
 const other=foreign.store(png,"page").data;
 const {server}=await createReadMcpServer(proof,{readArtifact:store.read});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"artifact-expiry-fixture",version:"0.0.1"});
 try{
   await server.connect(st);
   await client.connect(ct);
   const expired={status:"ARTIFACT_EXPIRED",expired_at:new Date(5000).toISOString(),message:"Capture it again."};
   const missing=randomUUID();
   for(const name of ["artifact_fetch","artifact_view"]){
     for(const [id,expected] of [[own.id,expired],[missing,{status:"ARTIFACT_UNAVAILABLE"}],
       [other.id,{status:"ARTIFACT_UNAVAILABLE"}]]){
       const result=await client.callTool({name,arguments:{id}});
       assert.equal(result.isError,true);
       assert.deepEqual(result.content,[{type:"text",text:JSON.stringify({...expected,error:errorContract(expected.status)})}]);
     }
   }
   await assert.rejects(client.readResource({uri:own.uri}),error=>{
     assert.deepEqual(error.data,expired);
     return /Capture it again/.test(error.message);
   });
   for(const uri of [other.uri,"isoc-artifact://capture/"+missing,own.uri.replace("/capture/","/download/")]){
     await assert.rejects(client.readResource({uri}),error=>error.data===undefined&&/Artifact unavailable/.test(error.message));
   }
   store.clear();
   assert.equal(JSON.parse((await client.callTool({name:"artifact_fetch",arguments:{id:own.id}})).content[0].text).status,
     "ARTIFACT_UNAVAILABLE");
 }finally{
   store.close();foreign.close();await client.close();await server.close();
 }
});

test("an observation that throws is a projection failure only while the browser is still available",async()=>{
 const proof={status:async()=>({authenticated:true}),
   compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})};
 let alive=true,crash=false;
 const browserUi={snapshot:async()=>({status:"OK",data:{surface:"dashboard",controls:[]}}),
   observe:async()=>{if(crash)alive=false;throw Error("fixture failure");},act_ref:async()=>({status:"OK"}),
   navigate:async()=>({status:"OK"})};
 const {server}=await createReadMcpServer(proof,{browserUi,browserControlAvailable:()=>alive,logoutBrowser:async()=>true});
 const [ct,st]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:"browser-fixture",version:"0.0.1"});
 const call=async(name,arguments_={})=>JSON.parse((await client.callTool({name,arguments:arguments_})).content[0].text);
 try{
   await server.connect(st);
   await client.connect(ct);
   assert.deepEqual(await call("browser_observe",{view:"compact"}),{status:"OBSERVATION_FAILED",data:{reason:"projection_failed"},error:errorContract("OBSERVATION_FAILED")});
   crash=true;
   assert.equal((await call("browser_observe",{view:"compact"})).status,"BROWSER_UNAVAILABLE");
 }finally{await client.close();await server.close();}
});
