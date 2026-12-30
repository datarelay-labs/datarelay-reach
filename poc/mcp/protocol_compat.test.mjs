import {test} from "node:test";
import assert from "node:assert/strict";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {openPrivateHttp} from "./private_http.mjs";

// F-01: this server runs the 2025-era Streamable HTTP protocol (SDK 1.x, per-connection binding).
// A 2026-07-28 client probes with a stateless request first and must fall back to `initialize`
// ONLY when the 400 body is not a recognized modern error (codes -32020..-32099). These checks keep
// that fallback working until the stateless profile is implemented (see ROADMAP).
const MODERN="2026-07-28";
const meta={"io.modelcontextprotocol/protocolVersion":MODERN,"io.modelcontextprotocol/clientInfo":{name:"fixture",version:"1"},"io.modelcontextprotocol/clientCapabilities":{}};
const headers=(extra={},token="k0")=>({"Content-Type":"application/json",Accept:"application/json, text/event-stream",Authorization:"Bearer "+token,...extra});
async function json(response){const text=await response.text();try{return JSON.parse(text);}catch{return text;}}
test("a 2026-07-28 client can fall back to the 2025 handshake and existing clients are unaffected",{timeout:20000},async()=>{
 const h=await openPrivateHttp({maxSessions:6,authorize:async token=>/^k[0-9a-z]*$/u.test(token)?"owner-"+token:null,
  createBinding:async()=>({proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
   readArtifact:async()=>({status:"NOT_OBSERVED"}),dispose:async()=>{}})});
 const url=new URL(h.url);
 try{
  // Modern, stateless probe: not served, and not mistaken for a modern server.
  const probe=await fetch(url,{method:"POST",headers:headers({"MCP-Protocol-Version":MODERN,"Mcp-Method":"tools/list"}),
   body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list",params:{_meta:meta}})});
  assert.equal(probe.status,400);
  const body=await json(probe);
  const code=body?.error?.code;
  assert.ok(code===undefined||!(code<=-32020&&code>=-32099),"must not look like a modern error: "+JSON.stringify(body).slice(0,200));
  // server/discover is not implemented here; it must fail cleanly, never hang or crash.
  const discover=await fetch(url,{method:"POST",headers:headers({"MCP-Protocol-Version":MODERN,"Mcp-Method":"server/discover"}),
   body:JSON.stringify({jsonrpc:"2.0",id:2,method:"server/discover",params:{_meta:meta}})});
  assert.ok(discover.status>=400&&discover.status<500,String(discover.status));await discover.body.cancel();
  // The fallback handshake offering the new version negotiates down to the newest era this server speaks.
  const init=await fetch(url,{method:"POST",headers:headers({},"k1"),body:JSON.stringify({jsonrpc:"2.0",id:3,method:"initialize",
   params:{protocolVersion:MODERN,capabilities:{},clientInfo:{name:"fixture",version:"1"}}})});
  assert.equal(init.status,200);
  const text=await init.text();
  assert.match(text,/"protocolVersion":"2025-11-25"/u);
  assert.ok(init.headers.get("mcp-session-id"));
  // Legacy-era clients of every supported revision keep working.
  for(const [name,version] of [["current","2025-11-25"],["previous","2025-06-18"]]){
   const client=new Client({name:"legacy-"+name,version:"1"});
   const transport=new StreamableHTTPClientTransport(url,{requestInit:{headers:{Authorization:"Bearer k"+(version==="2025-11-25"?"2":"3")}}});
   await client.connect(transport);
   assert.ok((await client.listTools()).tools.length>0,name);
   await client.close();
  }
  // GET without a session is refused promptly rather than left open.
  const get=await fetch(url,{headers:{Authorization:"Bearer k4",Accept:"text/event-stream"},signal:AbortSignal.timeout(5000)});
  assert.ok(get.status>=400&&get.status<500,String(get.status));await get.body.cancel();
 }finally{await h.close();}
});

test("a client that reconnects without closing its old session gets a second session on the same binding instead of being locked out",{timeout:20000},async()=>{
 let creates=0,disposes=0;
 const h=await openPrivateHttp({maxSessions:1,authorize:async token=>/^k[0-9a-z]*$/u.test(token)?"owner-"+token:null,
  createBinding:async()=>{creates++;return {proof:{status:async()=>({authenticated:false}),compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})},
   readArtifact:async()=>({status:"NOT_OBSERVED"}),dispose:async()=>{disposes++;}};}});
 const url=new URL(h.url);
 const init=async(token,id)=>fetch(url,{method:"POST",headers:headers({},token),body:JSON.stringify({jsonrpc:"2.0",id,method:"initialize",
  params:{protocolVersion:"2025-11-25",capabilities:{},clientInfo:{name:"fixture",version:"1"}}})});
 const list=(token,sid)=>fetch(url,{method:"POST",headers:headers({"Mcp-Session-Id":sid,"MCP-Protocol-Version":"2025-11-25"},token),body:JSON.stringify({jsonrpc:"2.0",id:9,method:"tools/list"})});
 try{
  const first=await init("k0",1);assert.equal(first.status,200);const one=first.headers.get("mcp-session-id");await first.body.cancel();
  assert.equal((await (await list("k0",one)).status),200);
  const second=await init("k0",2);assert.equal(second.status,200,"the same connection may start a new MCP session");
  const two=second.headers.get("mcp-session-id");await second.body.cancel();
  assert.notEqual(one,two);
  const old=await list("k0",one);assert.equal(old.status,200,"the earlier session stays usable");await old.body.cancel();
  const fresh=await list("k0",two);assert.equal(fresh.status,200);await fresh.body.cancel();
  assert.equal(creates,1);assert.equal(disposes,0,"both sessions share the connection's one binding");
  // Capacity still counts connections: another connection cannot take the single slot.
  const other=await init("k1",3);assert.equal(other.status,429);await other.body.cancel();
 }finally{await h.close();}
});
