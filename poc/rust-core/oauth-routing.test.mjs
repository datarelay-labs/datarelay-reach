// TEST ONLY: real SDK OAuth HTTP endpoints -> existing provider -> trusted
// fixture owner mapping -> actual Rust OwnerRouter via inherited stdio.
// No bearer, PKCE secret, native account or credential crosses child IPC.
import {test} from "node:test";
import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {fileURLToPath} from "node:url";
import express from "../mcp/node_modules/express/index.js";
import {mcpAuthRouter} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/server/auth/router.js";
import {Client} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import {StreamableHTTPClientTransport} from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js";
import {createEnrollmentProvider} from "../mcp/enrollment_provider.mjs";
const binary=fileURLToPath(new URL("./target/debug/examples/oauth_boundary_fixture",import.meta.url));
const resource="https://fixture.invalid/mcp",callback="https://client.invalid/callback";
const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"fixture",version:"1"}}};
const note={jsonrpc:"2.0",method:"notifications/initialized"};
const tool=(id,name,args={})=>({jsonrpc:"2.0",id,method:"tools/call",params:{name,arguments:args}});
function bridge(){
 const child=spawn(binary,[],{stdio:["pipe","pipe","ignore"],env:{LANG:"C"}});const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const exited=new Promise(resolve=>{child.once("error",()=>resolve(false));child.once("close",code=>resolve(code===0));});child.stdin.on("error",()=>{});
 let tail=Promise.resolve();function request(v){const pending=tail.then(async()=>{const wire=JSON.stringify(v)+"\n";assert.ok(Buffer.byteLength(wire)<=131072);await new Promise((resolve,reject)=>child.stdin.write(wire,e=>e?reject(e):resolve()));const n=await lines.next();assert.equal(n.done,false);assert.ok(n.value.length<=131072);return JSON.parse(n.value);});tail=pending.catch(()=>{});return pending;}
 return {request,async close(){try{assert.equal((await request({cmd:"close"})).ok,true);child.stdin.end();assert.equal(await exited,true);}finally{child.kill();}},kill:()=>child.kill()};
}
test("OAuth SDK routes each validated grant to its isolated Rust SDK lease",{timeout:20000},async()=>{
 const b=bridge();let server,e,sdkClient;const owners=new Map();let serial=0,allow=false,proof=true,disposed=0;
 async function revoke(id){const owner=owners.get(id);if(owner!==undefined){owners.delete(id);assert.equal((await b.request({cmd:"revoke",owner})).ok,true);disposed++;}}
 try{
 e=createEnrollmentProvider({resource,allowedRedirects:[callback],maxGrants:2,approve:async req=>{
  if(!allow||!proof)return false;const owner=++serial;const r=await b.request({cmd:"attach",owner});if(!r.ok)return false;owners.set(req.connection_id,owner);return true;
 },validateGrant:async id=>proof&&owners.has(id),onAbandon:revoke,onRevoke:revoke});
 const app=express();app.disable("x-powered-by");app.use(mcpAuthRouter({provider:e.provider,issuerUrl:new URL("https://fixture.invalid/"),resourceServerUrl:new URL(resource),scopesSupported:["mcp:tools"]}));
 app.all("/mcp",express.json({limit:65536}),async(req,res)=>{
  const token=req.get("authorization")?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];const id=token&&await e.authorizeToken(token);const owner=id&&owners.get(id);
  if(!owner)return res.status(401).json({error:"authentication_required"});
  if(!["POST","DELETE"].includes(req.method))return res.status(405).end();
  const r=await b.request({cmd:"request",owner,method:req.method,sid:req.get("mcp-session-id")??null,protocol:req.get("mcp-protocol-version")??null,body:req.body??null});
  if(r.sid)res.set("mcp-session-id",r.sid);res.set("cache-control","no-store");if(r.rpc)return res.status(r.status).json(r.rpc);return res.status(r.status).end();
 });
 server=await new Promise(resolve=>{const s=app.listen(0,"127.0.0.1",()=>resolve(s));});const base="http://127.0.0.1:"+server.address().port;
 const post=(path,params,json=false)=>fetch(base+path,{method:"POST",redirect:"manual",headers:{"Content-Type":json?"application/json":"application/x-www-form-urlencoded"},body:json?JSON.stringify(params):new URLSearchParams(params)});
 const reg=await post("/register",{redirect_uris:[callback],token_endpoint_auth_method:"none"},true);assert.equal(reg.status,201);const c=await reg.json();const verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
 const params={client_id:c.client_id,redirect_uri:callback,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
 const auth=async()=>new URL((await fetch(base+"/authorize?"+new URLSearchParams(params),{redirect:"manual"})).headers.get("location"));
 const exchange=code=>post("/token",{grant_type:"authorization_code",client_id:c.client_id,code,code_verifier:verifier,redirect_uri:callback,resource});
 const grant=async()=>{const a=await auth();assert.ok(a.searchParams.get("code"));const r=await exchange(a.searchParams.get("code"));assert.equal(r.status,200);return r.json();};
 const rpc=(token,body,sid)=>fetch(base+"/mcp",{method:"POST",headers:{"Content-Type":"application/json",...(token?{Authorization:"Bearer "+token}:{}),...(sid?{"Mcp-Session-Id":sid}:{})},body:JSON.stringify(body)});
 const connect=async t=>{const r=await rpc(t,init);assert.equal(r.status,200);const sid=r.headers.get("mcp-session-id");assert.ok(sid);assert.equal((await r.json()).result.protocolVersion,"2025-06-18");assert.equal((await rpc(t,note,sid)).status,202);return sid;};
 const call=async(t,sid,id,name,args={})=>{const r=await rpc(t,tool(id,name,args),sid);assert.equal(r.status,200);return JSON.parse((await r.json()).result.content[0].text);};
 assert.equal((await rpc(null,init)).status,401);assert.equal((await auth()).searchParams.get("error"),"access_denied");allow=true;proof=false;assert.equal((await auth()).searchParams.get("error"),"access_denied");assert.equal(serial,0);
 proof=true;const abandoned=await auth();proof=false;assert.equal((await exchange(abandoned.searchParams.get("code"))).status,400);assert.equal(disposed,1);proof=true;
 const a=await grant(),sa=await connect(a.access_token),c2=await grant();
 sdkClient=new Client({name:"actual-js-sdk",version:"1"});const sdkTransport=new StreamableHTTPClientTransport(new URL(base+"/mcp"),{requestInit:{headers:{Authorization:"Bearer "+c2.access_token}}});
 await sdkClient.connect(sdkTransport);const sb=sdkTransport.sessionId;assert.ok(sb);assert.notEqual(sa,sb);assert.equal(sdkTransport.protocolVersion,"2025-11-25");assert.equal((await sdkClient.listTools()).tools.length,6);
 assert.deepEqual(JSON.parse((await sdkClient.callTool({name:"execute_operation",arguments:{operation_id:"user.current",parameters:{}}})).content[0].text),{status:"OK",current_user_read:true});
 const mismatch=await fetch(base+"/mcp",{method:"POST",headers:{Authorization:"Bearer "+c2.access_token,"Content-Type":"application/json","Mcp-Session-Id":sb,"MCP-Protocol-Version":"2025-06-18"},body:JSON.stringify(tool(9,"auth_status"))});assert.equal(mismatch.status,400);
 assert.equal((await rpc(a.access_token,tool(2,"auth_status"),sb)).status,404);assert.equal((await rpc("invalid",tool(2,"auth_status"),sa)).status,401);
 assert.deepEqual(await call(a.access_token,sa,3,"execute_operation",{operation_id:"user.current",parameters:{}}),{status:"OK",current_user_read:true});
 assert.equal((await call(c2.access_token,sb,4,"auth_status")).authenticated,true);
 const rr=await post("/token",{grant_type:"refresh_token",client_id:c.client_id,refresh_token:a.refresh_token,resource});assert.equal(rr.status,200);const next=await rr.json();// A request already in flight on the previous token may finish within the short grace.
 assert.equal((await rpc(a.access_token,tool(5,"auth_status"),sa)).status,200);assert.equal((await call(next.access_token,sa,6,"auth_status")).authenticated,true);
 assert.equal((await post("/revoke",{client_id:c.client_id,token:next.refresh_token})).status,200);assert.equal(disposed,2);assert.equal((await rpc(next.access_token,tool(7,"auth_status"),sa)).status,401);assert.equal((await call(c2.access_token,sb,8,"auth_status")).authenticated,true);
 await sdkTransport.terminateSession();await sdkClient.close();sdkClient=null;
 const sb2=await connect(c2.access_token);assert.notEqual(sb,sb2);assert.equal((await rpc(c2.access_token,tool(9,"auth_status"),sb)).status,404);
 await e.close();e=null;assert.equal(disposed,3);await b.close();
 }finally{try{await sdkClient?.close().catch(()=>{});await e?.close();}finally{b.kill();if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}}}
});
