import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {Readable} from "node:stream";
import http from "node:http";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {openBrowserHttp} from "./browser_http.mjs";

// R20 P0/P1 evidence: a served tool list and a tool outcome must be attributable to the MCP client that
// asked, so a client that keeps an old tool snapshot (or a client-side stale reference) can be told apart
// from a server fault using the journal alone. Only a short fixed alphabet is ever recorded.
async function fixture(t,{audit}={}){
 let request,captured;
 t.mock.method(http,"createServer",(_options,handler)=>{
   request=handler;
   const server=new EventEmitter();
   server.listen=(_port,_host,ready)=>ready();
   server.address=()=>({port:1234});
   server.close=done=>done();
   return server;
 });
 t.mock.method(StreamableHTTPServerTransport.prototype,"handleRequest",async function(_req,res){
   this._webStandardTransport.sessionId="fixture-session";
   await this._webStandardTransport._onsessioninitialized(this.sessionId);
   res.writableFinished=true;
   res.emit("finish");
 });
 const events=[];
 const h=await openBrowserHttp({
   authorize:async()=>"owner",
   onReject:event=>events.push(event),
   createBinding:async()=>({proof:{},dispose:async()=>{},onAudit:audit}),
   createProductMcpServer:async(_proof,options)=>{
     captured=options;
     return {server:{connect:async()=>{},close:async()=>{}},gateway:{close(){}}};
   }
 });
 function initialize(clientInfo){
   const body={method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},...(clientInfo===undefined?{}:{clientInfo})}};
   const req=Readable.from([Buffer.from(JSON.stringify(body))]);
   Object.assign(req,{url:"/mcp",method:"POST",headers:{host:"127.0.0.1:1234",authorization:"Bearer fixture",
     "content-type":"application/json"}});
   const res=Object.assign(new EventEmitter(),{setHeader(){},writeHead(status){this.status=status;},
     end(body){this.body=body;this.emit("finish");}});
   return request(req,res);
 }
 return {h,events,initialize,options:()=>captured};
}

test("the tool list and each tool outcome are labelled with the asking client",async t=>{
 const audited=[];
 const {h,events,initialize,options}=await fixture(t,{audit:event=>audited.push(event)});
 try{
   await initialize({name:"openai-mcp",version:"1.0.0"});
   options().onToolsListed({digest:"0123456789abcdef",tools:[]});
   const event={request_id:"r",timestamp:"2026-12-09T00:00:00Z",tool:"browser_act_ref",operation:null,
     status:"STALE_REFERENCE",reason:"link_changed",elapsed_ms:42,site_id:"s"};
   options().onAudit(event);
   assert.deepEqual(audited,[event],"the existing audit sink still receives the whole event");
   assert.equal(events.find(item=>item.kind==="mcp_tools").client,"openai-mcp");
   assert.deepEqual(events.find(item=>item.kind==="mcp_call"),
     {kind:"mcp_call",client:"openai-mcp",tool:"browser_act_ref",status:"STALE_REFERENCE",reason:"link_changed",ms:42});
 }finally{await h.close();}
});

test("a client label is reduced to a short fixed alphabet and is absent when the client sent none",async t=>{
 const cases=[
  [{name:"Claude Code",version:"2.0"},"claude-code"],
  [{name:"Evil <script>/secret?token=abc"},"evil--script--secret-token-abc"],
  [{name:"x".repeat(80)},"x".repeat(32)],
  [{name:42},undefined],
  [{},undefined],
  [undefined,undefined]
 ];
 for(const [clientInfo,label] of cases){
   const {h,events,initialize,options}=await fixture(t);
   try{
     await initialize(clientInfo);
     options().onToolsListed({digest:"0123456789abcdef",tools:[]});
     options().onAudit({tool:"auth_status",status:"OK",elapsed_ms:1});
     for(const kind of ["mcp_tools","mcp_call"]){
       const event=events.find(item=>item.kind===kind);
       assert.equal(event.client,label,kind+" "+JSON.stringify(clientInfo));
       assert.equal(Object.hasOwn(event,"client"),label!==undefined,kind);
     }
   }finally{await h.close();}
 }
});

test("session diagnostics keep their fixed shape",async t=>{
 const {h,events,initialize}=await fixture(t);
 try{
   await initialize({name:"openai-mcp",version:"1.0.0"});
   for(const event of events.filter(item=>item.kind==="mcp_session")){
     // A session step names its reason and, for initialization and supersession, the server time it took: nothing else.
     assert.deepEqual(Object.keys(event).filter(key=>key!=="ms").sort(),["kind","reason"]);
     if("ms" in event)assert.ok(Number.isSafeInteger(event.ms)&&event.ms>=0);
   }
 }finally{await h.close();}
});
