// Operator-only loopback health probe. No credentials, redirects, product
// requests, or response bodies are logged. A transport PASS is not DP login.
import http from "node:http";
import {validateDeploymentConfig} from "./deployment_config.mjs";
const MAX_BODY=16384,TIMEOUT=3000;
function get(port,path){
 return new Promise((resolve,reject)=>{
  let timer,done=false;
  const finish=(error,result)=>{if(done)return;done=true;clearTimeout(timer);if(error)reject(error);else resolve(result);};
  const req=http.request({hostname:"127.0.0.1",port,path,method:"GET",agent:false,
    headers:{Accept:"application/json, text/event-stream",Connection:"close"}},res=>{
    const chunks=[];let count=0;
    res.on("data",chunk=>{count+=chunk.length;if(count>MAX_BODY){finish(Error("BODY_LIMIT"));res.destroy();req.destroy();}else chunks.push(chunk);});
    res.on("end",()=>finish(null,{status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));
    res.on("error",()=>finish(Error("RESPONSE_ERROR")));
    res.on("aborted",()=>finish(Error("RESPONSE_ERROR")));
  });
  req.on("error",()=>finish(Error("CONNECT_ERROR")));
  timer=setTimeout(()=>{finish(Error("TIMEOUT"));req.destroy();},TIMEOUT);
  req.end();
 });
}
function json(r){
 if(r.status!==200||!/^application\/json(?:\s*;|$)/i.test(r.headers["content-type"]??""))throw Error("INVALID_METADATA");
 return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(r.body));
}
function exactArray(v,expected){return Array.isArray(v)&&v.length===expected.length&&expected.every(x=>v.includes(x));}
export async function checkDeploymentHealth(raw){
 const c=validateDeploymentConfig(raw),origin=new URL(c.resource).origin;
 const result={mode:c.mode,port:c.port,resource_metadata:false,issuer_metadata:false,anonymous_denied:false,transport_ready:false,native_login_verified:false};
 // Each request is fixed, loopback-only and carries no authorization.
 const [rm,am,anon]=await Promise.allSettled([
   get(c.port,"/.well-known/oauth-protected-resource/mcp"),
   get(c.port,"/.well-known/oauth-authorization-server"),
   get(c.port,"/mcp")
 ]);
 try{
  const m=json(rm.value);
  result.resource_metadata=m.resource===c.resource&&exactArray(m.authorization_servers,[origin])&&
   exactArray(m.bearer_methods_supported,["header"])&&exactArray(m.scopes_supported,["mcp:tools"]);
 }catch{}
 try{
  const m=json(am.value);
  result.issuer_metadata=m.issuer===origin&&m.authorization_endpoint===origin+"/authorize"&&
   m.token_endpoint===origin+"/token"&&m.registration_endpoint===origin+"/register"&&
   m.revocation_endpoint===origin+"/revoke"&&exactArray(m.code_challenge_methods_supported,["S256"]);
 }catch{}
 try{
  const r=anon.value;
  result.anonymous_denied=r.status===401&&r.headers["www-authenticate"]===
   'Bearer resource_metadata="'+origin+'/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"';
 }catch{}
 result.transport_ready=result.resource_metadata&&result.issuer_metadata&&result.anonymous_denied;
 return Object.freeze(result);
}
