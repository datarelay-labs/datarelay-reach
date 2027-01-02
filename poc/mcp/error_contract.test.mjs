import assert from "node:assert/strict";
import {readFileSync,readdirSync} from "node:fs";
import {test} from "node:test";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {errorContract,OK_LIKE,STATUS_CONTRACTS} from "./error_contract.mjs";

test("every MCP and browser status literal has an explicit error contract or OK-like entry",()=>{
 const missing=[];
 for(const directory of [new URL("./",import.meta.url),new URL("../browser/",import.meta.url)]){
   for(const file of readdirSync(directory)){
     if(!file.endsWith(".mjs")||file.endsWith(".test.mjs"))continue;
     const source=readFileSync(new URL(file,directory),"utf8");
     for(const [,status] of source.matchAll(/(?:\bstatus|["']status["'])\s*:\s*["']([^"'\n]+)["']/gu)){
       if(!OK_LIKE.includes(status)&&!Object.hasOwn(STATUS_CONTRACTS,status))missing.push(file+" "+status);
     }
   }
 }
 assert.deepEqual([...new Set(missing)],[]);
 for(const status of OK_LIKE)assert.equal(errorContract(status),undefined,status);
});

test("error contracts use fixed guidance and distinguish denial, loading, sign-in and deadlines",()=>{
 for(const [status,data,classification,retry] of [
   ["FORBIDDEN",{},"denied","never"],
   ["FORBIDDEN",{credential_isolation:"unavailable"},"isolation_unproven","after_observe"],
   ["STALE_REFERENCE",{},"stale_reference","after_observe"],
   ["STILL_LOADING",{credential_isolation:"unavailable"},"loading","after_wait"],
   ["AUTH_REQUIRED",{},"auth_required","after_user"],
   ["CONTROL_NOT_READY",{},"auth_required","after_user"],
   // An element that cannot take the action is not a request for the person to return control (MCP-12).
   ["ELEMENT_NOT_ACTIONABLE",{reason:"not_editable"},"conflict","after_observe"],
   ["INVALID_INPUT",{},"invalid_argument","after_fix"],
   // A page that does not answer is not a credential-isolation refusal (MCP-01).
   ["BROWSER_UNAVAILABLE",{reason:"page_unresponsive"},"unavailable","after_wait"],
   ["CAPACITY_WAIT",{reason:"class_full",place:2,retry_after_s:5},"busy","after_wait"],
   ["STILL_LOADING",{reason:"page_busy",busy_ms:9000},"loading","after_wait"],
   ["OUTCOME_UNVERIFIED",{reason:"page_busy",busy_ms:9000},"effect_unverified","after_wait"],
   ["OPERATION_TIMEOUT",{effect:"none"},"deadline","after_wait"],
   ["OPERATION_TIMEOUT",{effect:"unknown"},"deadline","after_observe"],
   ["DEADLINE_REACHED",{effect:"dispatched"},"deadline","after_observe"],
   ["NATIVE_CREATION_RECEIPT",{},"effect_unverified","never"],
   ["NATIVE_EFFECT_QUIESCED",{},"effect_unverified","never"],
   ["NATIVE_MANUAL_ACK",{},"effect_unverified","never"],
   ["ACKNOWLEDGED_UNVERIFIED",{},"effect_unverified","never"],
   ["UPSTREAM_ERROR",{},"upstream","after_wait"]
 ]){
   const expected=errorContract(status,data);
   assert.equal(expected.class,classification,status);
   assert.equal(expected.retry,retry,status);
   assert.ok(Object.isFrozen(expected));
   assert.deepEqual(errorContract(status,{reason:"private marker",...data}),expected);
 }
});

test("an unverified or unknown action must be observed before any repeat",()=>{
 for(const status of ["OUTCOME_UNVERIFIED","OUTCOME_UNKNOWN","UNVERIFIED_OPERATION"]){
   for(const reason of [undefined,"document_loading","credential_isolation_unavailable"]){
     const error=errorContract(status,{effect:"dispatched",reason,credential_isolation:"unavailable"});
     assert.equal(error.class,"effect_unverified",status);
     assert.equal(error.retry,"after_observe",status);
     assert.match(error.next,/may have been carried out and must not be repeated before observing the page/u);
   }
 }
});

async function connect(t, options){
 const {server}=createBrowserMcpServer(null,{browserControlAvailable:()=>true,...options});
 const client=new Client({name:"error-contract-test",version:"1"});
 const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
 t.after(async()=>{await client.close();await server.close();});
 await server.connect(serverTransport);
 await client.connect(clientTransport);
 return async (name,args={})=>{
   const result=await client.callTool({name,arguments:args});
   return {result,body:JSON.parse(result.content[0].text)};
 };
}

test("generic tool and artifact bodies append guidance and preserve existing errors",async t=>{
 const data={effect:"dispatched",reason:"document_loading"};
 const call=await connect(t,{
   browserUi:{
     snapshot:()=>({status:"OK",data:{}}),
     observe:()=>({status:"FORBIDDEN",error:null}),
     act_ref:()=>({status:"OUTCOME_UNVERIFIED",data})
   },
   readArtifact:async()=>({status:"ARTIFACT_EXPIRED"})
 });
 const action=await call("browser_act_ref");
 assert.equal(action.result.isError,true);
 assert.deepEqual(action.result.content.map(({type})=>type),["text"]);
 assert.deepEqual(Object.keys(action.body),["status","data","error"]);
 assert.deepEqual(action.body,{status:"OUTCOME_UNVERIFIED",data,error:errorContract("OUTCOME_UNVERIFIED",data)});
 assert.deepEqual((await call("browser_observe")).body,{status:"FORBIDDEN",error:null});
 assert.deepEqual((await call("artifact_fetch",{id:"00000000-0000-4000-8000-000000000000"})).body,
   {status:"ARTIFACT_EXPIRED",error:errorContract("ARTIFACT_EXPIRED")});
 assert.deepEqual((await call("browser_snapshot")).body,{status:"OK",data:{}});
 assert.deepEqual((await call("unknown")).body,{status:"UNVERIFIED_OPERATION",error:errorContract("UNVERIFIED_OPERATION")});
});

test("a timed-out browser action requires observation even without effect data in the body",async t=>{
 const call=await connect(t,{
   browserUi:{act_ref:()=>new Promise(()=>{})},
   browserOperationTimeoutMs:20
 });
 const {result,body}=await call("browser_act_ref");
 assert.equal(result.isError,true);
 assert.deepEqual(body,{status:"OPERATION_TIMEOUT",error:errorContract("OPERATION_TIMEOUT",{effect:"unknown"})});
});

test("an unavailable operation leaves approved reads available without retry or login",()=>{
 assert.deepEqual(errorContract("OPERATION_UNAVAILABLE_ON_BUILD"),{
  class:"operation_unavailable_on_build",retry:"never",
  next:"This operation is not available on this product build. Other approved read operations remain available."
 });
});
